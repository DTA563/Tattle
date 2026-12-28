use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

const DNS_HEADER_LEN: usize = 12;
const MAX_COMPRESSION_JUMPS: usize = 16;
const MAX_RR_COUNT: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDnsPacket {
    pub queries: Vec<String>,
    /// Resolved (hostname, ip) pairs. Question QNAMEs resolved via CNAME chains
    /// are listed before raw intermediate target names.
    pub records: Vec<(String, IpAddr)>,
}

/// Parse an RFC 1035 DNS response packet (UDP payload, no length prefix).
///
/// Supports `A`, `AAAA`, and `CNAME` resource records as well as `0xC0`
/// name compression pointers with a bounded jump guard against pointer loops.
pub fn parse_dns_packet(buf: &[u8]) -> Option<ParsedDnsPacket> {
    if buf.len() < DNS_HEADER_LEN {
        return None;
    }

    let flags_hi = buf[2];
    let flags_lo = buf[3];
    // Require QR=1 (response) and RCODE=0 (no error).
    if (flags_hi & 0x80) == 0 || (flags_lo & 0x0F) != 0 {
        return None;
    }

    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    if qdcount > MAX_RR_COUNT || ancount == 0 {
        return None;
    }

    let mut pos = DNS_HEADER_LEN;
    let mut queries = Vec::with_capacity(qdcount);
    for _ in 0..qdcount {
        let (qname, next_pos) = parse_dns_name(buf, pos)?;
        pos = next_pos.checked_add(4)?; // skip QTYPE + QCLASS
        if pos > buf.len() {
            return None;
        }
        if !qname.is_empty() {
            queries.push(qname);
        }
    }

    let mut direct_ips: Vec<(String, IpAddr)> = Vec::new();
    let mut cnames: HashMap<String, String> = HashMap::new();
    let limit = ancount.min(MAX_RR_COUNT);

    for _ in 0..limit {
        let (owner, next_pos) = match parse_dns_name(buf, pos) {
            Some(v) => v,
            None => break,
        };
        if next_pos + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[next_pos], buf[next_pos + 1]]);
        let rclass = u16::from_be_bytes([buf[next_pos + 2], buf[next_pos + 3]]);
        let rdlen = u16::from_be_bytes([buf[next_pos + 8], buf[next_pos + 9]]) as usize;
        let rdata_start = next_pos + 10;
        let rdata_end = match rdata_start.checked_add(rdlen) {
            Some(end) if end <= buf.len() => end,
            _ => break,
        };

        if rclass == 1 {
            match rtype {
                1 if rdlen == 4 => {
                    let ip = Ipv4Addr::new(
                        buf[rdata_start],
                        buf[rdata_start + 1],
                        buf[rdata_start + 2],
                        buf[rdata_start + 3],
                    );
                    direct_ips.push((owner, IpAddr::V4(ip)));
                }
                28 if rdlen == 16 => {
                    let octets: [u8; 16] = buf[rdata_start..rdata_end].try_into().ok()?;
                    let ip = Ipv6Addr::from(octets);
                    let normalized = ip
                        .to_ipv4_mapped()
                        .map(IpAddr::V4)
                        .unwrap_or(IpAddr::V6(ip));
                    direct_ips.push((owner, normalized));
                }
                5 => {
                    if let Some((target, _)) = parse_dns_name(buf, rdata_start) {
                        if !owner.is_empty() && !target.is_empty() {
                            cnames.insert(owner, target);
                        }
                    }
                }
                _ => {}
            }
        }

        pos = rdata_end;
    }

    if direct_ips.is_empty() {
        return None;
    }

    let mut records: Vec<(String, IpAddr)> = Vec::new();
    let mut seen: HashSet<(String, IpAddr)> = HashSet::new();

    // First map any question QNAME whose CNAME chain leads to a resolved IP.
    for qname in &queries {
        let mut chain = HashSet::new();
        let mut current = qname.as_str();
        let mut hops = 0;
        while hops < MAX_COMPRESSION_JUMPS {
            chain.insert(current.to_string());
            match cnames.get(current) {
                Some(next) if !chain.contains(next) => {
                    current = next.as_str();
                    hops += 1;
                }
                _ => break,
            }
        }

        for (owner, ip) in &direct_ips {
            if chain.contains(owner) && seen.insert((qname.clone(), *ip)) {
                records.push((qname.clone(), *ip));
            }
        }
    }

    // Fallback: if single-question packet contains an A/AAAA without an explicit CNAME bridge,
    // still retain the direct owner records (and map QNAME when owners match case-insensitively).
    for (owner, ip) in direct_ips {
        if !owner.is_empty() && seen.insert((owner.clone(), ip)) {
            records.push((owner, ip));
        }
    }

    Some(ParsedDnsPacket { queries, records })
}

fn parse_dns_name(buf: &[u8], start_offset: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start_offset;
    let mut next_offset_after_name: Option<usize> = None;
    let mut jumps = 0;

    loop {
        if pos >= buf.len() {
            return None;
        }
        let len = buf[pos];
        if len == 0 {
            let end = next_offset_after_name.unwrap_or(pos + 1);
            return Some((labels.join("."), end));
        }

        match len & 0xC0 {
            0xC0 => {
                if pos + 1 >= buf.len() {
                    return None;
                }
                jumps += 1;
                if jumps > MAX_COMPRESSION_JUMPS {
                    return None;
                }
                if next_offset_after_name.is_none() {
                    next_offset_after_name = Some(pos + 2);
                }
                let ptr = (((len & 0x3F) as usize) << 8) | (buf[pos + 1] as usize);
                if ptr >= buf.len() {
                    return None;
                }
                pos = ptr;
            }
            0x00 => {
                let label_len = len as usize;
                let label_start = pos + 1;
                let label_end = label_start.checked_add(label_len)?;
                if label_end > buf.len() {
                    return None;
                }
                let label = std::str::from_utf8(&buf[label_start..label_end]).ok()?;
                labels.push(label.to_ascii_lowercase());
                pos = label_end;
            }
            _ => return None,
        }
    }
}

/// Parse `/etc/hosts` formatted text into IP -> primary hostname mappings.
pub fn parse_etc_hosts(content: &str) -> HashMap<IpAddr, String> {
    let mut map = HashMap::new();
    for line in content.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        let mut parts = stripped.split_whitespace();
        let Some(ip_str) = parts.next() else {
            continue;
        };
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        if let Some(host) = parts.next() {
            let clean = host.trim_end_matches('.').to_ascii_lowercase();
            if !clean.is_empty() {
                map.entry(ip).or_insert(clean);
            }
        }
    }
    map
}

/// Parse nameserver IP addresses from `/etc/resolv.conf`.
pub fn parse_resolv_conf(content: &str) -> HashSet<IpAddr> {
    let mut servers = HashSet::new();
    for line in content.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        let mut parts = stripped.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(ip_str) = parts.next() {
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    servers.insert(ip);
                }
            }
        }
    }
    servers
}

/// Load system nameserver IPs from `/etc/resolv.conf` on Unix systems.
pub fn load_system_resolvers() -> HashSet<IpAddr> {
    let mut resolvers = HashSet::new();
    if let Ok(content) = std::fs::read_to_string("/etc/resolv.conf") {
        resolvers.extend(parse_resolv_conf(&content));
    }
    resolvers
}

/// Thread-local IP-to-hostname cache populated from `/etc/hosts` and observed DNS responses.
#[derive(Debug, Default, Clone)]
pub struct DnsCache {
    ip_to_host: HashMap<IpAddr, String>,
    seen_lookups: HashSet<(String, IpAddr)>,
}

impl DnsCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_system_hosts() -> Self {
        let mut cache = Self::new();
        let hosts_path = if cfg!(windows) {
            Path::new(r"C:\Windows\System32\drivers\etc\hosts")
        } else {
            Path::new("/etc/hosts")
        };
        if let Ok(content) = std::fs::read_to_string(hosts_path) {
            for (ip, host) in parse_etc_hosts(&content) {
                cache.insert(ip, host);
            }
        }
        cache
    }

    pub fn insert(&mut self, ip: IpAddr, hostname: String) {
        let clean = hostname.trim_end_matches('.').to_ascii_lowercase();
        if !clean.is_empty() {
            self.ip_to_host.entry(ip).or_insert(clean);
        }
    }

    /// Insert or update an IP-to-hostname mapping, preferring exact SNI hostnames
    /// when a connection reveals the TLS server name directly.
    pub fn insert_preferred(&mut self, ip: IpAddr, hostname: String) {
        let clean = hostname.trim_end_matches('.').to_ascii_lowercase();
        if !clean.is_empty() {
            self.ip_to_host.insert(ip, clean);
        }
    }

    pub fn lookup(&self, ip: &IpAddr) -> Option<&str> {
        self.ip_to_host.get(ip).map(String::as_str)
    }

    /// Parse a DNS response packet, update the cache, and return newly learned
    /// `(hostname, resolved_ips)` groups suitable for `TraceEvent::DnsLookup`.
    pub fn ingest_packet(&mut self, buf: &[u8]) -> Vec<(String, Vec<IpAddr>)> {
        let Some(parsed) = parse_dns_packet(buf) else {
            return Vec::new();
        };
        self.ingest_records(parsed.records)
    }

    /// Parse one or more NUL-delimited `systemd-resolved` varlink JSON responses,
    /// update the cache, and return newly learned `(hostname, resolved_ips)` groups.
    pub fn ingest_varlink(&mut self, buf: &[u8]) -> Vec<(String, Vec<IpAddr>)> {
        let Some(parsed) = parse_varlink_resolve_response(buf) else {
            return Vec::new();
        };
        self.ingest_records(parsed.records)
    }

    fn ingest_records(&mut self, records: Vec<(String, IpAddr)>) -> Vec<(String, Vec<IpAddr>)> {
        let mut new_by_host: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
        for (host, ip) in records {
            // Preserve the first (highest-priority, e.g. QNAME) mapping for each IP.
            self.insert(ip, host.clone());
            if self.seen_lookups.insert((host.clone(), ip)) {
                new_by_host.entry(host).or_default().push(ip);
            }
        }

        new_by_host.into_iter().collect()
    }
}

/// Parse NUL-delimited `systemd-resolved` varlink JSON responses from
/// `/run/systemd/resolve/io.systemd.Resolve`.
pub fn parse_varlink_resolve_response(buf: &[u8]) -> Option<ParsedDnsPacket> {
    let mut queries = Vec::new();
    let mut records = Vec::new();
    let mut seen: HashSet<(String, IpAddr)> = HashSet::new();

    for frame in buf.split(|&b| b == 0) {
        if frame.is_empty() {
            continue;
        }
        let Ok(text) = std::str::from_utf8(frame) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(text.trim()) else {
            continue;
        };
        let Some(params) = val.get("parameters") else {
            continue;
        };
        let Some(raw_name) = params
            .get("name")
            .or_else(|| params.get("canonicalName"))
            .or_else(|| params.get("hostname"))
            .and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        let host = raw_name.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            continue;
        }
        let Some(addresses) = params
            .get("addresses")
            .and_then(serde_json::Value::as_array)
        else {
            continue;
        };

        let mut added_any = false;
        for entry in addresses {
            let Some(family) = entry.get("family").and_then(serde_json::Value::as_u64) else {
                continue;
            };
            let Some(bytes_val) = entry.get("address").and_then(serde_json::Value::as_array) else {
                continue;
            };
            let bytes: Option<Vec<u8>> = bytes_val
                .iter()
                .map(|b| b.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            let Some(bytes) = bytes else {
                continue;
            };
            let ip = match (family, bytes.as_slice()) {
                (2, [a, b, c, d]) => IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)),
                (10, octets) if octets.len() == 16 => {
                    let Ok(arr): Result<[u8; 16], _> = octets.try_into() else {
                        continue;
                    };
                    let v6 = Ipv6Addr::from(arr);
                    v6.to_ipv4_mapped()
                        .map(IpAddr::V4)
                        .unwrap_or(IpAddr::V6(v6))
                }
                _ => continue,
            };
            if seen.insert((host.clone(), ip)) {
                records.push((host.clone(), ip));
                added_any = true;
            }
        }
        if added_any && !queries.contains(&host) {
            queries.push(host);
        }
    }

    if records.is_empty() {
        None
    } else {
        Some(ParsedDnsPacket { queries, records })
    }
}

/// Extract the Server Name Indication (SNI) hostname from a TLS ClientHello record.
///
/// Tolerates truncated first writes as long as the `server_name` extension bytes
/// are already present in `buf`. Rejects empty strings, IP literals, and non-hostname chars.
pub fn parse_tls_client_hello_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 43 {
        return None;
    }
    // TLS record header: type=Handshake (0x16), legacy major=0x03, minor<=0x04.
    if buf[0] != 0x16 || buf[1] != 0x03 || buf[2] > 0x04 {
        return None;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let record_end = buf.len().min(5usize.checked_add(record_len)?);
    if record_end < 10 {
        return None;
    }

    // Handshake header: msg_type=ClientHello (0x01), 3-byte length.
    if buf[5] != 0x01 {
        return None;
    }
    let hs_len = ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
    let body_end = record_end.min(9usize.checked_add(hs_len)?);

    // Skip legacy_version (2) + random (32).
    let mut pos = 9usize.checked_add(34)?;
    if pos >= body_end {
        return None;
    }

    // Skip session_id.
    let session_id_len = buf[pos] as usize;
    pos = pos.checked_add(1 + session_id_len)?;
    if pos + 2 > body_end {
        return None;
    }

    // Skip cipher_suites.
    let cipher_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos = pos.checked_add(2 + cipher_len)?;
    if pos + 1 > body_end {
        return None;
    }

    // Skip compression_methods.
    let comp_len = buf[pos] as usize;
    pos = pos.checked_add(1 + comp_len)?;
    if pos + 2 > body_end {
        return None;
    }

    // Extensions block.
    let ext_total = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    let ext_end = body_end.min(pos.checked_add(ext_total)?);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        let this_ext_end = pos.checked_add(ext_len)?;
        if this_ext_end > ext_end {
            // Even if the full record is truncated, attempt to parse server_name if present.
            if ext_type != 0x0000 {
                break;
            }
        }
        let avail_end = this_ext_end.min(ext_end);
        if ext_type == 0x0000 {
            if pos + 2 > avail_end {
                return None;
            }
            let list_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
            pos += 2;
            let list_end = avail_end.min(pos.checked_add(list_len)?);
            while pos + 3 <= list_end {
                let name_type = buf[pos];
                let name_len = u16::from_be_bytes([buf[pos + 1], buf[pos + 2]]) as usize;
                pos += 3;
                let name_end = pos.checked_add(name_len)?;
                if name_end > list_end {
                    return None;
                }
                if name_type == 0x00 {
                    let raw = std::str::from_utf8(&buf[pos..name_end]).ok()?;
                    let host = raw.trim_end_matches('.').to_ascii_lowercase();
                    if is_valid_sni_hostname(&host) {
                        return Some(host);
                    }
                    return None;
                }
                pos = name_end;
            }
            return None;
        }
        pos = this_ext_end;
    }

    None
}

fn is_valid_sni_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.parse::<IpAddr>().is_ok() {
        return false;
    }
    host.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && !host.starts_with('.')
        && !host.contains("..")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    fn build_header(qdcount: u16, ancount: u16, is_response: bool) -> Vec<u8> {
        let mut hdr = vec![0u8; 12];
        hdr[0] = 0x12;
        hdr[1] = 0x34;
        hdr[2] = if is_response { 0x81 } else { 0x01 };
        hdr[3] = if is_response { 0x80 } else { 0x00 };
        hdr[4..6].copy_from_slice(&qdcount.to_be_bytes());
        hdr[6..8].copy_from_slice(&ancount.to_be_bytes());
        hdr
    }

    #[test]
    fn parses_compressed_a_and_aaaa_answers() {
        let mut pkt = build_header(1, 2, true);
        let qname_offset = pkt.len();
        pkt.extend_from_slice(&encode_name("registry.npmjs.org"));
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN

        // Answer 1: compressed pointer to qname, A 104.16.25.34
        pkt.extend_from_slice(&[0xC0, qname_offset as u8]);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[104, 16, 25, 34]);

        // Answer 2: compressed pointer to qname, AAAA 2606:4700::6810:1922
        pkt.extend_from_slice(&[0xC0, qname_offset as u8]);
        pkt.extend_from_slice(&28u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&60u32.to_be_bytes());
        pkt.extend_from_slice(&16u16.to_be_bytes());
        let v6: Ipv6Addr = "2606:4700::6810:1922".parse().unwrap();
        pkt.extend_from_slice(&v6.octets());

        let mut cache = DnsCache::new();
        let learned = cache.ingest_packet(&pkt);
        assert_eq!(learned.len(), 1);
        assert_eq!(learned[0].0, "registry.npmjs.org");
        assert_eq!(
            cache.lookup(&IpAddr::V4(Ipv4Addr::new(104, 16, 25, 34))),
            Some("registry.npmjs.org")
        );
        assert_eq!(cache.lookup(&IpAddr::V6(v6)), Some("registry.npmjs.org"));
    }

    #[test]
    fn maps_cname_chain_ip_back_to_question_qname() {
        let mut pkt = build_header(1, 2, true);
        let qname_offset = pkt.len();
        pkt.extend_from_slice(&encode_name("files.pythonhosted.org"));
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());

        // Answer 1: CNAME -> dualstack.python.map.fastly.net
        pkt.extend_from_slice(&[0xC0, qname_offset as u8]);
        pkt.extend_from_slice(&5u16.to_be_bytes()); // CNAME
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&300u32.to_be_bytes());
        let target = encode_name("dualstack.python.map.fastly.net");
        pkt.extend_from_slice(&(target.len() as u16).to_be_bytes());
        let cname_target_offset = pkt.len();
        pkt.extend_from_slice(&target);

        // Answer 2: dualstack... -> A 151.101.0.223
        pkt.extend_from_slice(&[0xC0, cname_target_offset as u8]);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&300u32.to_be_bytes());
        pkt.extend_from_slice(&4u16.to_be_bytes());
        pkt.extend_from_slice(&[151, 101, 0, 223]);

        let mut cache = DnsCache::new();
        cache.ingest_packet(&pkt);
        assert_eq!(
            cache.lookup(&IpAddr::V4(Ipv4Addr::new(151, 101, 0, 223))),
            Some("files.pythonhosted.org")
        );
    }

    #[test]
    fn rejects_pointer_loop_and_truncated_packets() {
        assert!(parse_dns_packet(&[0, 1, 2]).is_none());

        let mut loop_pkt = build_header(1, 1, true);
        loop_pkt.extend_from_slice(&[0xC0, 0x0C]); // self-referencing pointer at offset 12
        loop_pkt.extend_from_slice(&[0, 1, 0, 1]);
        assert!(parse_dns_packet(&loop_pkt).is_none());

        // Query (QR=0) must be ignored
        let mut query = build_header(1, 1, false);
        query.extend_from_slice(&encode_name("example.com"));
        query.extend_from_slice(&[0, 1, 0, 1]);
        assert!(parse_dns_packet(&query).is_none());
    }

    #[test]
    fn parses_etc_hosts_and_resolv_conf() {
        let hosts = "
# comment line
127.0.0.1 localhost localhost.localdomain
10.0.0.5 internal.corp.local # inline comment
";
        let map = parse_etc_hosts(hosts);
        assert_eq!(
            map.get(&IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            Some(&"localhost".to_string())
        );
        assert_eq!(
            map.get(&IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))),
            Some(&"internal.corp.local".to_string())
        );

        let resolv = "
search example.local
nameserver 127.0.0.53
nameserver 8.8.8.8
";
        let servers = parse_resolv_conf(resolv);
        assert!(servers.contains(&IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53))));
        assert!(servers.contains(&IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    }

    #[test]
    fn parses_varlink_resolve_ipv4_ipv6_and_mapped_responses() {
        let frame1 = br#"{"parameters":{"name":"github.com.","addresses":[{"family":2,"address":[140,82,121,4]},{"family":10,"address":[0,0,0,0,0,0,0,0,0,0,255,255,140,82,121,5]}]}}"#;
        let frame2 = br#"{"parameters":{"canonicalName":"pypi.org","addresses":[{"family":10,"address":[42,4,78,66,0,0,0,0,0,0,0,0,0,0,2,35]}]}}"#;
        let mut buf = Vec::new();
        buf.extend_from_slice(b"not-json\0");
        buf.extend_from_slice(frame1);
        buf.push(0);
        buf.extend_from_slice(frame2);
        buf.push(0);

        let mut cache = DnsCache::new();
        let learned = cache.ingest_varlink(&buf);
        assert_eq!(learned.len(), 2);
        assert_eq!(
            cache.lookup(&IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4))),
            Some("github.com")
        );
        assert_eq!(
            cache.lookup(&IpAddr::V4(Ipv4Addr::new(140, 82, 121, 5))),
            Some("github.com")
        );
        let expected_v6 = IpAddr::V6(Ipv6Addr::from([
            42, 4, 78, 66, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 35,
        ]));
        assert_eq!(cache.lookup(&expected_v6), Some("pypi.org"));
        assert!(parse_varlink_resolve_response(b"{bad\0").is_none());
    }

    fn build_tls_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        let mut sni_ext_data = Vec::new();
        let list_len = (1 + 2 + sni_bytes.len()) as u16;
        sni_ext_data.extend_from_slice(&list_len.to_be_bytes());
        sni_ext_data.push(0x00); // host_name
        sni_ext_data.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext_data.extend_from_slice(sni_bytes);

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_ext_data.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext_data);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy_version
        body.extend_from_slice(&[0xAA; 32]); // random
        body.push(0); // session_id_len
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(1);
        body.push(0); // null compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(&extensions);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let hs_len = body.len();
        hs.push(((hs_len >> 16) & 0xFF) as u8);
        hs.push(((hs_len >> 8) & 0xFF) as u8);
        hs.push((hs_len & 0xFF) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(0x16); // Handshake
        rec.extend_from_slice(&[0x03, 0x01]); // record version
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn parses_tls_client_hello_sni_and_rejects_invalid_inputs() {
        let hello = build_tls_client_hello("Registry.NPMJS.org.");
        assert_eq!(
            parse_tls_client_hello_sni(&hello),
            Some("registry.npmjs.org".to_string())
        );
        assert!(parse_tls_client_hello_sni(&hello[..20]).is_none());
        assert!(
            parse_tls_client_hello_sni(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").is_none()
        );

        let ip_sni = build_tls_client_hello("104.16.25.34");
        assert!(parse_tls_client_hello_sni(&ip_sni).is_none());

        let mut cache = DnsCache::new();
        let ip = IpAddr::V4(Ipv4Addr::new(104, 16, 25, 34));
        cache.insert(ip, "generic.cdn.example".to_string());
        cache.insert_preferred(ip, "registry.npmjs.org".to_string());
        assert_eq!(cache.lookup(&ip), Some("registry.npmjs.org"));
    }
}

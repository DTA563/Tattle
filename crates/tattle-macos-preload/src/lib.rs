//! macOS DYLD_INSERT_LIBRARIES interpose dylib for non-SIP processes.

#[cfg(target_os = "macos")]
mod macos {
    use std::cell::{Cell, RefCell};
    use std::ffi::{CStr, CString};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};

    use libc::{c_char, c_int, c_void, mode_t, pid_t, sockaddr, socklen_t};
    use serde::Serialize;

    static TATTLE_READY: AtomicBool = AtomicBool::new(false);

    #[no_mangle]
    pub extern "C" fn tattle_mark_ready() {
        TATTLE_READY.store(true, Ordering::Release);
    }

    const MAX_PATH_BUF: usize = 1024;
    const MAX_ARGV_SCAN: usize = 128;
    const MAX_ENV_SCAN: usize = 4096;
    const MAX_ADDRINFO_WALK: usize = 64;

    const ENV_SOCK: &[u8] = b"TATTLE_IPC_SOCK\0";
    const ENV_CAPTURE_ENV: &[u8] = b"TATTLE_CAPTURE_ENV\0";
    const ENV_INTERACTIVE: &[u8] = b"TATTLE_INTERACTIVE\0";
    const ENV_DYLD_INSERT: &[u8] = b"DYLD_INSERT_LIBRARIES\0";

    const PRESERVED_KEYS: &[&str] = &[
        "DYLD_INSERT_LIBRARIES",
        "TATTLE_IPC_SOCK",
        "TATTLE_CAPTURE_ENV",
        "TATTLE_INTERACTIVE",
    ];

    extern "C" {
        fn tattle_real_open(path: *const c_char, oflag: c_int, mode: mode_t) -> c_int;
        fn tattle_real_openat(fd: c_int, path: *const c_char, oflag: c_int, mode: mode_t) -> c_int;
        fn tattle_real_unlink(path: *const c_char) -> c_int;
        fn tattle_real_connect(
            socket: c_int,
            address: *const sockaddr,
            address_len: socklen_t,
        ) -> c_int;
        fn tattle_real_getaddrinfo(
            hostname: *const c_char,
            servname: *const c_char,
            hints: *const libc::addrinfo,
            res: *mut *mut libc::addrinfo,
        ) -> c_int;
        fn tattle_real_getenv(name: *const c_char) -> *mut c_char;
        fn tattle_real_posix_spawn(
            pid: *mut pid_t,
            path: *const c_char,
            file_actions: *const c_void,
            attrp: *const c_void,
            argv: *const *mut c_char,
            envp: *const *mut c_char,
        ) -> c_int;
        fn tattle_real_posix_spawnp(
            pid: *mut pid_t,
            file: *const c_char,
            file_actions: *const c_void,
            attrp: *const c_void,
            argv: *const *mut c_char,
            envp: *const *mut c_char,
        ) -> c_int;
        fn tattle_real_execve(
            path: *const c_char,
            argv: *const *mut c_char,
            envp: *const *mut c_char,
        ) -> c_int;
    }

    #[derive(Serialize)]
    struct WireMessage<'a> {
        gate: bool,
        event: WireEvent<'a>,
    }

    #[derive(Serialize)]
    #[serde(tag = "type", rename_all = "snake_case")]
    enum WireEvent<'a> {
        ProcessSpawn {
            pid: u32,
            ppid: u32,
            executable: &'a str,
            argv: Vec<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            context_label: Option<String>,
        },
        FileRead {
            pid: u32,
            path: &'a str,
            succeeded: bool,
        },
        FileWrite {
            pid: u32,
            path: &'a str,
            created: bool,
            succeeded: bool,
        },
        FileDelete {
            pid: u32,
            path: &'a str,
            succeeded: bool,
        },
        NetConnect {
            pid: u32,
            ip: String,
            port: u16,
            proto: &'a str,
        },
        DnsLookup {
            pid: u32,
            hostname: &'a str,
            resolved_ips: Vec<String>,
        },
    }

    struct ThreadIpc {
        pid: pid_t,
        fd: c_int,
    }

    impl ThreadIpc {
        const fn empty() -> Self {
            Self { pid: 0, fd: -1 }
        }

        fn ensure_connected(&mut self) -> c_int {
            let cur_pid = unsafe { libc::getpid() };
            if self.fd >= 0 && self.pid == cur_pid {
                return self.fd;
            }
            if self.fd >= 0 {
                unsafe {
                    libc::close(self.fd);
                }
                self.fd = -1;
            }
            self.pid = cur_pid;

            let sock_path_ptr = unsafe { tattle_real_getenv(ENV_SOCK.as_ptr().cast()) };
            if sock_path_ptr.is_null() {
                return -1;
            }
            let path_bytes = unsafe { CStr::from_ptr(sock_path_ptr) }.to_bytes();
            if path_bytes.is_empty() {
                return -1;
            }

            let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            if fd < 0 {
                return -1;
            }

            unsafe {
                let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                let on: c_int = 1;
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_NOSIGPIPE,
                    (&on as *const c_int).cast(),
                    std::mem::size_of::<c_int>() as socklen_t,
                );
            }

            let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            if path_bytes.len() >= addr.sun_path.len() {
                unsafe {
                    libc::close(fd);
                }
                return -1;
            }
            addr.sun_len = std::mem::size_of::<libc::sockaddr_un>() as u8;
            addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
            for (dst, &src) in addr.sun_path.iter_mut().zip(path_bytes.iter()) {
                *dst = src as c_char;
            }

            let rc = unsafe {
                tattle_real_connect(
                    fd,
                    (&addr as *const libc::sockaddr_un).cast(),
                    std::mem::size_of::<libc::sockaddr_un>() as socklen_t,
                )
            };
            if rc != 0 {
                unsafe {
                    libc::close(fd);
                }
                return -1;
            }

            self.fd = fd;
            fd
        }

        fn close(&mut self) {
            if self.fd >= 0 {
                unsafe {
                    libc::close(self.fd);
                }
                self.fd = -1;
            }
        }
    }

    impl Drop for ThreadIpc {
        fn drop(&mut self) {
            self.close();
        }
    }

    thread_local! {
        static IN_HOOK: Cell<bool> = const { Cell::new(false) };
        static IPC: RefCell<ThreadIpc> = const { RefCell::new(ThreadIpc::empty()) };
    }

    struct ReentrancyGuard;

    impl ReentrancyGuard {
        fn enter() -> Option<Self> {
            // Never touch TLS or malloc before dyld completes libSystem initialization.
            if !TATTLE_READY.load(Ordering::Acquire) {
                return None;
            }
            IN_HOOK.with(|flag| {
                if flag.get() {
                    None
                } else {
                    flag.set(true);
                    Some(Self)
                }
            })
        }
    }

    impl Drop for ReentrancyGuard {
        fn drop(&mut self) {
            IN_HOOK.with(|flag| flag.set(false));
        }
    }

    #[inline]
    unsafe fn get_errno() -> c_int {
        *libc::__error()
    }

    #[inline]
    unsafe fn set_errno(val: c_int) {
        *libc::__error() = val;
    }

    unsafe fn env_is_one(key: &[u8]) -> bool {
        let ptr = tattle_real_getenv(key.as_ptr().cast());
        if ptr.is_null() {
            return false;
        }
        CStr::from_ptr(ptr).to_bytes() == b"1"
    }

    unsafe fn write_all_fd(fd: c_int, mut buf: &[u8]) -> bool {
        while !buf.is_empty() {
            let n = libc::write(fd, buf.as_ptr().cast(), buf.len());
            if n < 0 {
                if get_errno() == libc::EINTR {
                    continue;
                }
                return false;
            }
            if n == 0 {
                return false;
            }
            buf = &buf[n as usize..];
        }
        true
    }

    unsafe fn read_decision_byte(fd: c_int) -> bool {
        let mut byte: u8 = b'A';
        loop {
            let n = libc::read(fd, (&mut byte as *mut u8).cast(), 1);
            if n < 0 {
                if get_errno() == libc::EINTR {
                    continue;
                }
                return true;
            }
            if n == 0 {
                return true;
            }
            return byte != b'D';
        }
    }

    fn emit_event(event: WireEvent<'_>) {
        let msg = WireMessage { gate: false, event };
        let Ok(mut payload) = serde_json::to_vec(&msg) else {
            return;
        };
        payload.push(b'\n');

        IPC.with(|cell| {
            let mut ipc = cell.borrow_mut();
            let fd = ipc.ensure_connected();
            if fd < 0 {
                return;
            }
            if !unsafe { write_all_fd(fd, &payload) } {
                ipc.close();
            }
        });
    }

    /// Returns `true` if allowed, `false` if denied by the tracer.
    fn gate_event(event: WireEvent<'_>) -> bool {
        let msg = WireMessage { gate: true, event };
        let Ok(mut payload) = serde_json::to_vec(&msg) else {
            return true;
        };
        payload.push(b'\n');

        IPC.with(|cell| {
            let mut ipc = cell.borrow_mut();
            let fd = ipc.ensure_connected();
            if fd < 0 {
                return true;
            }
            if !unsafe { write_all_fd(fd, &payload) } {
                ipc.close();
                return true;
            }
            unsafe { read_decision_byte(fd) }
        })
    }

    unsafe fn resolve_path(dirfd: Option<c_int>, raw: *const c_char) -> Option<String> {
        if raw.is_null() {
            return None;
        }
        let rel = CStr::from_ptr(raw).to_string_lossy();
        if rel.is_empty() {
            return None;
        }
        if rel.starts_with('/') {
            return Some(rel.into_owned());
        }

        let mut buf = [0u8; MAX_PATH_BUF];
        let base = if let Some(fd) = dirfd {
            if fd != libc::AT_FDCWD {
                if libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) == 0 {
                    Some(
                        CStr::from_ptr(buf.as_ptr().cast())
                            .to_string_lossy()
                            .into_owned(),
                    )
                } else {
                    None
                }
            } else {
                getcwd_string(&mut buf)
            }
        } else {
            getcwd_string(&mut buf)
        };

        match base {
            Some(dir) if !dir.is_empty() => {
                if dir.ends_with('/') {
                    Some(format!("{dir}{rel}"))
                } else {
                    Some(format!("{dir}/{rel}"))
                }
            }
            _ => Some(rel.into_owned()),
        }
    }

    unsafe fn getcwd_string(buf: &mut [u8; MAX_PATH_BUF]) -> Option<String> {
        let p = libc::getcwd(buf.as_mut_ptr().cast(), buf.len());
        if p.is_null() {
            return None;
        }
        Some(CStr::from_ptr(p).to_string_lossy().into_owned())
    }

    fn classify_open_flags(oflag: c_int) -> (bool, bool, bool) {
        let accmode = oflag & libc::O_ACCMODE;
        let is_read = accmode == libc::O_RDONLY || accmode == libc::O_RDWR;
        let is_write = accmode == libc::O_WRONLY
            || accmode == libc::O_RDWR
            || (oflag & (libc::O_CREAT | libc::O_TRUNC | libc::O_APPEND)) != 0;
        let created = (oflag & libc::O_CREAT) != 0;
        (is_read, is_write, created)
    }

    unsafe fn handle_open_common(
        dirfd: Option<c_int>,
        path: *const c_char,
        oflag: c_int,
        mode: mode_t,
    ) -> c_int {
        let call_real = || match dirfd {
            Some(fd) => tattle_real_openat(fd, path, oflag, mode),
            None => tattle_real_open(path, oflag, mode),
        };

        let Some(_guard) = ReentrancyGuard::enter() else {
            return call_real();
        };

        let saved_errno = get_errno();
        let resolved = resolve_path(dirfd, path);
        let (is_read, is_write, created) = classify_open_flags(oflag);
        let interactive = env_is_one(ENV_INTERACTIVE);
        let pid = libc::getpid() as u32;

        if interactive {
            if let Some(ref p) = resolved {
                if is_read
                    && !gate_event(WireEvent::FileRead {
                        pid,
                        path: p,
                        succeeded: false,
                    })
                {
                    set_errno(libc::EACCES);
                    return -1;
                }
                if is_write
                    && !gate_event(WireEvent::FileWrite {
                        pid,
                        path: p,
                        created,
                        succeeded: false,
                    })
                {
                    set_errno(libc::EACCES);
                    return -1;
                }
            }
        }

        set_errno(saved_errno);
        let ret = call_real();
        let post_errno = get_errno();

        if let Some(ref p) = resolved {
            let succeeded = ret >= 0;
            if is_read {
                emit_event(WireEvent::FileRead {
                    pid,
                    path: p,
                    succeeded,
                });
            }
            if is_write {
                emit_event(WireEvent::FileWrite {
                    pid,
                    path: p,
                    created,
                    succeeded,
                });
            }
        }

        set_errno(post_errno);
        ret
    }

    unsafe fn parse_sockaddr(
        address: *const sockaddr,
        address_len: socklen_t,
    ) -> Option<(IpAddr, u16)> {
        if address.is_null() || (address_len as usize) < std::mem::size_of::<libc::sa_family_t>() {
            return None;
        }
        let family = (*address).sa_family as c_int;
        match family {
            libc::AF_INET => {
                if (address_len as usize) < std::mem::size_of::<libc::sockaddr_in>() {
                    return None;
                }
                let sin = &*(address.cast::<libc::sockaddr_in>());
                let port = u16::from_be(sin.sin_port);
                if port == 0 {
                    return None;
                }
                let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                Some((IpAddr::V4(ip), port))
            }
            libc::AF_INET6 => {
                if (address_len as usize) < std::mem::size_of::<libc::sockaddr_in6>() {
                    return None;
                }
                let sin6 = &*(address.cast::<libc::sockaddr_in6>());
                let port = u16::from_be(sin6.sin6_port);
                if port == 0 {
                    return None;
                }
                let v6 = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                let ip = v6
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6));
                Some((ip, port))
            }
            _ => None,
        }
    }

    unsafe fn socket_proto(fd: c_int) -> &'static str {
        let mut socktype: c_int = 0;
        let mut len = std::mem::size_of::<c_int>() as socklen_t;
        if libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut socktype as *mut c_int).cast(),
            &mut len,
        ) == 0
        {
            match socktype {
                libc::SOCK_DGRAM => "udp",
                libc::SOCK_STREAM => "tcp",
                _ => "tcp",
            }
        } else {
            "tcp"
        }
    }

    unsafe fn collect_argv(argv: *const *mut c_char) -> Vec<String> {
        let mut out = Vec::new();
        if argv.is_null() {
            return out;
        }
        for i in 0..MAX_ARGV_SCAN {
            let p = *argv.add(i);
            if p.is_null() {
                break;
            }
            out.push(CStr::from_ptr(p).to_string_lossy().into_owned());
        }
        out
    }

    struct PreservedEnv {
        _owned: Vec<CString>,
        ptrs: Vec<*mut c_char>,
    }

    unsafe fn build_preserved_envp(envp: *const *mut c_char) -> Option<PreservedEnv> {
        if envp.is_null() {
            return None;
        }

        let mut ptrs: Vec<*mut c_char> = Vec::new();
        let mut present = [false; PRESERVED_KEYS.len()];

        for i in 0..MAX_ENV_SCAN {
            let p = *envp.add(i);
            if p.is_null() {
                break;
            }
            let bytes = CStr::from_ptr(p).to_bytes();
            for (idx, key) in PRESERVED_KEYS.iter().enumerate() {
                let kb = key.as_bytes();
                if bytes.len() > kb.len() && bytes.starts_with(kb) && bytes[kb.len()] == b'=' {
                    present[idx] = true;
                }
            }
            ptrs.push(p);
        }

        let mut owned: Vec<CString> = Vec::new();
        let key_cnames: [&[u8]; 4] = [ENV_DYLD_INSERT, ENV_SOCK, ENV_CAPTURE_ENV, ENV_INTERACTIVE];

        for (idx, key) in PRESERVED_KEYS.iter().enumerate() {
            if present[idx] {
                continue;
            }
            let val_ptr = tattle_real_getenv(key_cnames[idx].as_ptr().cast());
            if val_ptr.is_null() {
                continue;
            }
            let val = CStr::from_ptr(val_ptr).to_bytes();
            let mut entry = Vec::with_capacity(key.len() + 1 + val.len());
            entry.extend_from_slice(key.as_bytes());
            entry.push(b'=');
            entry.extend_from_slice(val);
            if let Ok(cstr) = CString::new(entry) {
                owned.push(cstr);
            }
        }

        if owned.is_empty() {
            return None;
        }

        for cstr in &owned {
            ptrs.push(cstr.as_ptr() as *mut c_char);
        }
        ptrs.push(ptr::null_mut());

        Some(PreservedEnv {
            _owned: owned,
            ptrs,
        })
    }

    #[no_mangle]
    pub unsafe extern "C" fn tattle_hook_open(
        path: *const c_char,
        oflag: c_int,
        mode: mode_t,
    ) -> c_int {
        handle_open_common(None, path, oflag, mode)
    }

    #[no_mangle]
    pub unsafe extern "C" fn tattle_hook_openat(
        fd: c_int,
        path: *const c_char,
        oflag: c_int,
        mode: mode_t,
    ) -> c_int {
        handle_open_common(Some(fd), path, oflag, mode)
    }

    #[no_mangle]
    pub unsafe extern "C" fn tattle_hook_unlink(path: *const c_char) -> c_int {
        let Some(_guard) = ReentrancyGuard::enter() else {
            return tattle_real_unlink(path);
        };

        let saved_errno = get_errno();
        let resolved = resolve_path(None, path);
        let interactive = env_is_one(ENV_INTERACTIVE);
        let pid = libc::getpid() as u32;

        if interactive {
            if let Some(ref p) = resolved {
                if !gate_event(WireEvent::FileDelete {
                    pid,
                    path: p,
                    succeeded: false,
                }) {
                    set_errno(libc::EACCES);
                    return -1;
                }
            }
        }

        set_errno(saved_errno);
        let ret = tattle_real_unlink(path);
        let post_errno = get_errno();

        if let Some(ref p) = resolved {
            emit_event(WireEvent::FileDelete {
                pid,
                path: p,
                succeeded: ret == 0,
            });
        }

        set_errno(post_errno);
        ret
    }

    #[no_mangle]
    pub unsafe extern "C" fn tattle_hook_connect(
        socket: c_int,
        address: *const sockaddr,
        address_len: socklen_t,
    ) -> c_int {
        let Some(_guard) = ReentrancyGuard::enter() else {
            return tattle_real_connect(socket, address, address_len);
        };

        let saved_errno = get_errno();
        let parsed = parse_sockaddr(address, address_len);
        let proto = if parsed.is_some() {
            socket_proto(socket)
        } else {
            "tcp"
        };
        let pid = libc::getpid() as u32;

        if let Some((ip, port)) = parsed {
            let ip_str = ip.to_string();
            if env_is_one(ENV_INTERACTIVE)
                && !gate_event(WireEvent::NetConnect {
                    pid,
                    ip: ip_str.clone(),
                    port,
                    proto,
                })
            {
                set_errno(libc::ECONNREFUSED);
                return -1;
            }

            set_errno(saved_errno);
            let ret = tattle_real_connect(socket, address, address_len);
            let post_errno = get_errno();

            emit_event(WireEvent::NetConnect {
                pid,
                ip: ip_str,
                port,
                proto,
            });

            set_errno(post_errno);
            ret
        } else {
            set_errno(saved_errno);
            tattle_real_connect(socket, address, address_len)
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn tattle_hook_getaddrinfo(
        hostname: *const c_char,
        servname: *const c_char,
        hints: *const libc::addrinfo,
        res: *mut *mut libc::addrinfo,
    ) -> c_int {
        let Some(_guard) = ReentrancyGuard::enter() else {
            return tattle_real_getaddrinfo(hostname, servname, hints, res);
        };

        let ret = tattle_real_getaddrinfo(hostname, servname, hints, res);
        let post_errno = get_errno();

        if ret == 0 && !hostname.is_null() && !res.is_null() && !(*res).is_null() {
            let host = CStr::from_ptr(hostname).to_string_lossy().into_owned();
            if !host.is_empty() {
                let mut resolved_ips = Vec::new();
                let mut cur = *res;
                let mut hops = 0usize;
                while !cur.is_null() && hops < MAX_ADDRINFO_WALK {
                    let ai = &*cur;
                    if let Some((ip, _)) = parse_sockaddr_ip_only(ai.ai_addr, ai.ai_addrlen) {
                        let s = ip.to_string();
                        if !resolved_ips.contains(&s) {
                            resolved_ips.push(s);
                        }
                    }
                    cur = ai.ai_next;
                    hops += 1;
                }

                if !resolved_ips.is_empty() {
                    emit_event(WireEvent::DnsLookup {
                        pid: libc::getpid() as u32,
                        hostname: &host,
                        resolved_ips,
                    });
                }
            }
        }

        set_errno(post_errno);
        ret
    }

    unsafe fn parse_sockaddr_ip_only(
        address: *const sockaddr,
        address_len: socklen_t,
    ) -> Option<(IpAddr, u16)> {
        if address.is_null() || (address_len as usize) < std::mem::size_of::<libc::sa_family_t>() {
            return None;
        }
        let family = (*address).sa_family as c_int;
        match family {
            libc::AF_INET => {
                if (address_len as usize) < std::mem::size_of::<libc::sockaddr_in>() {
                    return None;
                }
                let sin = &*(address.cast::<libc::sockaddr_in>());
                let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                Some((IpAddr::V4(ip), u16::from_be(sin.sin_port)))
            }
            libc::AF_INET6 => {
                if (address_len as usize) < std::mem::size_of::<libc::sockaddr_in6>() {
                    return None;
                }
                let sin6 = &*(address.cast::<libc::sockaddr_in6>());
                let v6 = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                let ip = v6
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6));
                Some((ip, u16::from_be(sin6.sin6_port)))
            }
            _ => None,
        }
    }

    fn write_u32_decimal(mut n: u32, out: &mut [u8], pos: &mut usize) -> bool {
        let mut digits = [0u8; 10];
        let mut len = 0usize;
        if n == 0 {
            digits[0] = b'0';
            len = 1;
        } else {
            while n > 0 {
                digits[len] = b'0' + (n % 10) as u8;
                n /= 10;
                len += 1;
            }
        }
        if *pos + len > out.len() {
            return false;
        }
        for i in (0..len).rev() {
            out[*pos] = digits[i];
            *pos += 1;
        }
        true
    }

    fn emit_env_access_stack(pid: u32, key: &[u8]) {
        let mut buf = [0u8; 512];
        let mut pos = 0usize;
        let prefix = b"{\"gate\":false,\"event\":{\"type\":\"env_access\",\"pid\":";
        let mid = b",\"key\":\"";
        let suffix = b"\",\"source\":\"getenv_call\"}}\n";
        if prefix.len() >= buf.len() {
            return;
        }
        buf[..prefix.len()].copy_from_slice(prefix);
        pos += prefix.len();
        if !write_u32_decimal(pid, &mut buf, &mut pos) {
            return;
        }
        if pos + mid.len() >= buf.len() {
            return;
        }
        buf[pos..pos + mid.len()].copy_from_slice(mid);
        pos += mid.len();

        for &b in key {
            if b == b'"' || b == b'\\' {
                if pos + 2 > buf.len() - suffix.len() {
                    return;
                }
                buf[pos] = b'\\';
                buf[pos + 1] = b;
                pos += 2;
            } else if (0x20..0x7f).contains(&b) {
                if pos + 1 > buf.len() - suffix.len() {
                    return;
                }
                buf[pos] = b;
                pos += 1;
            }
        }

        if pos + suffix.len() > buf.len() {
            return;
        }
        buf[pos..pos + suffix.len()].copy_from_slice(suffix);
        pos += suffix.len();
        let payload = &buf[..pos];

        IPC.with(|cell| {
            let mut ipc = cell.borrow_mut();
            let fd = ipc.ensure_connected();
            if fd < 0 {
                return;
            }
            if !unsafe { write_all_fd(fd, payload) } {
                ipc.close();
            }
        });
    }

    #[no_mangle]
    pub unsafe extern "C" fn tattle_hook_getenv(name: *const c_char) -> *mut c_char {
        let Some(_guard) = ReentrancyGuard::enter() else {
            return tattle_real_getenv(name);
        };

        let saved_errno = get_errno();
        if !name.is_null() && env_is_one(ENV_CAPTURE_ENV) {
            let bytes = CStr::from_ptr(name).to_bytes();
            if !bytes.is_empty() && !bytes.starts_with(b"TATTLE_") {
                emit_env_access_stack(libc::getpid() as u32, bytes);
            }
        }

        set_errno(saved_errno);
        tattle_real_getenv(name)
    }

    unsafe fn extract_envp_context(envp: *const *mut c_char) -> Option<String> {
        if envp.is_null() {
            return None;
        }
        let mut npm_ev: Option<String> = None;
        let mut npm_pkg: Option<String> = None;
        let mut cargo_pkg: Option<String> = None;
        let mut has_out_dir = false;
        let mut has_cargo = false;
        let mut has_pip_build = false;

        let mut i = 0usize;
        while i < MAX_ENV_SCAN {
            let ptr = *envp.add(i);
            if ptr.is_null() {
                break;
            }
            let entry = CStr::from_ptr(ptr).to_string_lossy();
            if let Some((k, v)) = entry.split_once('=') {
                if !v.is_empty() {
                    match k {
                        "npm_lifecycle_event" => npm_ev = Some(v.to_string()),
                        "npm_package_name" => npm_pkg = Some(v.to_string()),
                        "CARGO_PKG_NAME" => cargo_pkg = Some(v.to_string()),
                        "OUT_DIR" => has_out_dir = true,
                        "CARGO" => has_cargo = true,
                        "PIP_BUILD_TRACKER" | "PEP517_BUILD_BACKEND" => has_pip_build = true,
                        _ => {}
                    }
                }
            }
            i += 1;
        }

        match (npm_ev, npm_pkg) {
            (Some(ev), Some(pkg)) => return Some(format!("{ev}: {pkg}")),
            (Some(ev), None) => return Some(ev),
            (None, Some(pkg)) => return Some(pkg),
            (None, None) => {}
        }
        if let Some(pkg) = cargo_pkg {
            if has_out_dir {
                return Some(format!("build.rs: {pkg}"));
            }
            if has_cargo {
                return Some(format!("cargo: {pkg}"));
            }
        }
        if has_pip_build {
            return Some("pip-build".to_string());
        }
        None
    }

    #[no_mangle]
    pub unsafe extern "C" fn tattle_hook_posix_spawn(
        pid: *mut pid_t,
        path: *const c_char,
        file_actions: *const c_void,
        attrp: *const c_void,
        argv: *const *mut c_char,
        envp: *const *mut c_char,
    ) -> c_int {
        let Some(_guard) = ReentrancyGuard::enter() else {
            return tattle_real_posix_spawn(pid, path, file_actions, attrp, argv, envp);
        };

        let preserved = build_preserved_envp(envp);
        let effective_envp = preserved.as_ref().map(|p| p.ptrs.as_ptr()).unwrap_or(envp);

        let ret = tattle_real_posix_spawn(pid, path, file_actions, attrp, argv, effective_envp);
        let post_errno = get_errno();

        if ret == 0 && !pid.is_null() && !path.is_null() {
            let exec = CStr::from_ptr(path).to_string_lossy().into_owned();
            let args = collect_argv(argv);
            let context_label = extract_envp_context(envp);
            emit_event(WireEvent::ProcessSpawn {
                pid: *pid as u32,
                ppid: libc::getpid() as u32,
                executable: &exec,
                argv: args,
                context_label,
            });
        }

        set_errno(post_errno);
        ret
    }

    #[no_mangle]
    pub unsafe extern "C" fn tattle_hook_posix_spawnp(
        pid: *mut pid_t,
        file: *const c_char,
        file_actions: *const c_void,
        attrp: *const c_void,
        argv: *const *mut c_char,
        envp: *const *mut c_char,
    ) -> c_int {
        let Some(_guard) = ReentrancyGuard::enter() else {
            return tattle_real_posix_spawnp(pid, file, file_actions, attrp, argv, envp);
        };

        let preserved = build_preserved_envp(envp);
        let effective_envp = preserved.as_ref().map(|p| p.ptrs.as_ptr()).unwrap_or(envp);

        let ret = tattle_real_posix_spawnp(pid, file, file_actions, attrp, argv, effective_envp);
        let post_errno = get_errno();

        if ret == 0 && !pid.is_null() && !file.is_null() {
            let exec = CStr::from_ptr(file).to_string_lossy().into_owned();
            let args = collect_argv(argv);
            let context_label = extract_envp_context(envp);
            emit_event(WireEvent::ProcessSpawn {
                pid: *pid as u32,
                ppid: libc::getpid() as u32,
                executable: &exec,
                argv: args,
                context_label,
            });
        }

        set_errno(post_errno);
        ret
    }

    #[no_mangle]
    pub unsafe extern "C" fn tattle_hook_execve(
        path: *const c_char,
        argv: *const *mut c_char,
        envp: *const *mut c_char,
    ) -> c_int {
        let Some(_guard) = ReentrancyGuard::enter() else {
            return tattle_real_execve(path, argv, envp);
        };

        let saved_errno = get_errno();
        if !path.is_null() {
            let exec = CStr::from_ptr(path).to_string_lossy().into_owned();
            let args = collect_argv(argv);
            let context_label = extract_envp_context(envp);
            emit_event(WireEvent::ProcessSpawn {
                pid: libc::getpid() as u32,
                ppid: libc::getppid() as u32,
                executable: &exec,
                argv: args,
                context_label,
            });
        }

        let preserved = build_preserved_envp(envp);
        let effective_envp = preserved.as_ref().map(|p| p.ptrs.as_ptr()).unwrap_or(envp);

        set_errno(saved_errno);
        tattle_real_execve(path, argv, effective_envp)
    }
}

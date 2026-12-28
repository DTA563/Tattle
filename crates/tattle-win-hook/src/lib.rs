//! Windows IAT hooking DLL injected into traced child processes.

#[cfg(target_os = "windows")]
mod iat;

#[cfg(target_os = "windows")]
mod windows_hook {
    use std::collections::HashMap;
    use std::ffi::{c_char, c_int, c_void, CStr};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicUsize, Ordering};
    use std::sync::{Mutex, OnceLock};

    use serde::Serialize;
    use windows_sys::core::{PCSTR, PCWSTR, PSTR, PWSTR};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, SetLastError, BOOL, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
        GENERIC_ALL, GENERIC_READ, GENERIC_WRITE, HANDLE, HMODULE, INVALID_HANDLE_VALUE, TRUE,
    };
    use windows_sys::Win32::Networking::WinSock::{
        WSASetLastError, ADDRINFOA, ADDRINFOW, AF_INET, AF_INET6, SOCKADDR, SOCKADDR_IN,
        SOCKADDR_IN6, SOCKET, SOCKET_ERROR, SOCK_DGRAM, SOCK_STREAM, SOL_SOCKET, SO_TYPE, WSABUF,
        WSAECONNREFUSED,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, CREATE_ALWAYS, CREATE_NEW, FILE_APPEND_DATA,
        FILE_READ_DATA, FILE_WRITE_DATA, OPEN_ALWAYS, OPEN_EXISTING, TRUNCATE_EXISTING,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
    use windows_sys::Win32::System::LibraryLoader::{
        DisableThreadLibraryCalls, LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE,
        LOAD_LIBRARY_AS_IMAGE_RESOURCE,
    };
    use windows_sys::Win32::System::Memory::{
        VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
    };
    use windows_sys::Win32::System::Threading::{
        CreateRemoteThread, GetCurrentProcessId, ResumeThread, TlsAlloc, TlsGetValue, TlsSetValue,
        WaitForSingleObject, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
        STARTUPINFOA, STARTUPINFOW,
    };

    #[link(name = "kernel32")]
    extern "system" {
        fn GetEnvironmentVariableW(lp_name: PCWSTR, lp_buffer: PWSTR, n_size: u32) -> u32;
    }

    use crate::iat::{patch_all_modules, HookTargets};

    const DLL_PROCESS_ATTACH: u32 = 1;
    const TLS_OUT_OF_INDEXES: u32 = u32::MAX;
    const REMOTE_INJECT_TIMEOUT_MS: u32 = 5_000;

    static OUR_MODULE: AtomicUsize = AtomicUsize::new(0);
    static TLS_INDEX: AtomicU32 = AtomicU32::new(TLS_OUT_OF_INDEXES);
    static PIPE_HANDLE: AtomicIsize = AtomicIsize::new(-1);
    static CAPTURE_ENV: AtomicBool = AtomicBool::new(false);
    static INTERACTIVE: AtomicBool = AtomicBool::new(false);

    static PIPE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    static DNS_CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    static CONNECTED_SOCKETS: OnceLock<Mutex<HashMap<usize, String>>> = OnceLock::new();
    static CONNECTED_SOCKET_COUNT: AtomicUsize = AtomicUsize::new(0);

    fn pipe_lock() -> &'static Mutex<()> {
        PIPE_LOCK.get_or_init(|| Mutex::new(()))
    }

    fn dns_cache() -> &'static Mutex<HashMap<String, String>> {
        DNS_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn connected_sockets() -> &'static Mutex<HashMap<usize, String>> {
        CONNECTED_SOCKETS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    #[derive(Serialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    enum HookEvent<'a> {
        FileRead {
            pid: u32,
            path: &'a str,
            succeeded: bool,
            gate: bool,
        },
        FileWrite {
            pid: u32,
            path: &'a str,
            created: bool,
            succeeded: bool,
            gate: bool,
        },
        FileDelete {
            pid: u32,
            path: &'a str,
            succeeded: bool,
            gate: bool,
        },
        NetConnect {
            pid: u32,
            ip: &'a str,
            port: u16,
            proto: &'a str,
            hostname: Option<&'a str>,
            gate: bool,
        },
        DnsLookup {
            pid: u32,
            hostname: &'a str,
            resolved_ips: &'a [String],
        },
        EnvAccess {
            pid: u32,
            key: &'a str,
            source: &'a str,
        },
        ProcessSpawn {
            pid: u32,
            ppid: u32,
            executable: &'a str,
            argv: &'a [String],
            #[serde(skip_serializing_if = "Option::is_none")]
            context_label: Option<&'a str>,
        },
    }

    type FnCreateFileW = unsafe extern "system" fn(
        PCWSTR,
        u32,
        u32,
        *const SECURITY_ATTRIBUTES,
        u32,
        u32,
        HANDLE,
    ) -> HANDLE;
    type FnCreateFileA = unsafe extern "system" fn(
        PCSTR,
        u32,
        u32,
        *const SECURITY_ATTRIBUTES,
        u32,
        u32,
        HANDLE,
    ) -> HANDLE;
    type FnDeleteFileW = unsafe extern "system" fn(PCWSTR) -> BOOL;
    type FnDeleteFileA = unsafe extern "system" fn(PCSTR) -> BOOL;
    type FnLoadLibraryW = unsafe extern "system" fn(PCWSTR) -> HMODULE;
    type FnLoadLibraryA = unsafe extern "system" fn(PCSTR) -> HMODULE;
    type FnLoadLibraryExW = unsafe extern "system" fn(PCWSTR, HANDLE, u32) -> HMODULE;
    type FnLoadLibraryExA = unsafe extern "system" fn(PCSTR, HANDLE, u32) -> HMODULE;
    type FnCreateProcessW = unsafe extern "system" fn(
        PCWSTR,
        PWSTR,
        *const SECURITY_ATTRIBUTES,
        *const SECURITY_ATTRIBUTES,
        BOOL,
        u32,
        *const c_void,
        PCWSTR,
        *const STARTUPINFOW,
        *mut PROCESS_INFORMATION,
    ) -> BOOL;
    type FnCreateProcessA = unsafe extern "system" fn(
        PCSTR,
        PSTR,
        *const SECURITY_ATTRIBUTES,
        *const SECURITY_ATTRIBUTES,
        BOOL,
        u32,
        *const c_void,
        PCSTR,
        *const STARTUPINFOA,
        *mut PROCESS_INFORMATION,
    ) -> BOOL;
    type FnGetEnvVarW = unsafe extern "system" fn(PCWSTR, PWSTR, u32) -> u32;
    type FnGetEnvVarA = unsafe extern "system" fn(PCSTR, PSTR, u32) -> u32;
    type FnConnect = unsafe extern "system" fn(SOCKET, *const SOCKADDR, c_int) -> c_int;
    type FnWsaConnect = unsafe extern "system" fn(
        SOCKET,
        *const SOCKADDR,
        c_int,
        *const WSABUF,
        *mut WSABUF,
        *const c_void,
        *const c_void,
    ) -> c_int;
    type FnSend = unsafe extern "system" fn(SOCKET, *const u8, c_int, c_int) -> c_int;
    type FnWsaSend = unsafe extern "system" fn(
        SOCKET,
        *const WSABUF,
        u32,
        *mut u32,
        u32,
        *mut c_void,
        *const c_void,
    ) -> c_int;
    type FnGetAddrInfo =
        unsafe extern "system" fn(PCSTR, PCSTR, *const ADDRINFOA, *mut *mut ADDRINFOA) -> c_int;
    type FnGetAddrInfoW =
        unsafe extern "system" fn(PCWSTR, PCWSTR, *const ADDRINFOW, *mut *mut ADDRINFOW) -> c_int;
    type FnGetSockOpt =
        unsafe extern "system" fn(SOCKET, c_int, c_int, *mut c_char, *mut c_int) -> c_int;

    fn hook_targets() -> &'static HookTargets {
        static TARGETS: OnceLock<HookTargets> = OnceLock::new();
        TARGETS.get_or_init(|| HookTargets {
            real_create_file_w: AtomicUsize::new(0),
            hook_create_file_w: hook_create_file_w as *const () as usize,
            real_create_file_a: AtomicUsize::new(0),
            hook_create_file_a: hook_create_file_a as *const () as usize,
            real_delete_file_w: AtomicUsize::new(0),
            hook_delete_file_w: hook_delete_file_w as *const () as usize,
            real_delete_file_a: AtomicUsize::new(0),
            hook_delete_file_a: hook_delete_file_a as *const () as usize,
            real_load_library_w: AtomicUsize::new(0),
            hook_load_library_w: hook_load_library_w as *const () as usize,
            real_load_library_a: AtomicUsize::new(0),
            hook_load_library_a: hook_load_library_a as *const () as usize,
            real_load_library_ex_w: AtomicUsize::new(0),
            hook_load_library_ex_w: hook_load_library_ex_w as *const () as usize,
            real_load_library_ex_a: AtomicUsize::new(0),
            hook_load_library_ex_a: hook_load_library_ex_a as *const () as usize,
            real_create_process_w: AtomicUsize::new(0),
            hook_create_process_w: hook_create_process_w as *const () as usize,
            real_create_process_a: AtomicUsize::new(0),
            hook_create_process_a: hook_create_process_a as *const () as usize,
            real_get_env_var_w: AtomicUsize::new(0),
            hook_get_env_var_w: hook_get_environment_variable_w as *const () as usize,
            real_get_env_var_a: AtomicUsize::new(0),
            hook_get_env_var_a: hook_get_environment_variable_a as *const () as usize,
            real_connect: AtomicUsize::new(0),
            hook_connect: hook_connect as *const () as usize,
            real_wsa_connect: AtomicUsize::new(0),
            hook_wsa_connect: hook_wsa_connect as *const () as usize,
            real_send: AtomicUsize::new(0),
            hook_send: hook_send as *const () as usize,
            real_wsa_send: AtomicUsize::new(0),
            hook_wsa_send: hook_wsa_send as *const () as usize,
            real_getaddrinfo: AtomicUsize::new(0),
            hook_getaddrinfo: hook_getaddrinfo as *const () as usize,
            real_get_addr_info_w: AtomicUsize::new(0),
            hook_get_addr_info_w: hook_get_addr_info_w as *const () as usize,
            real_getsockopt: AtomicUsize::new(0),
        })
    }

    struct ReentrancyGuard {
        active: bool,
    }

    impl ReentrancyGuard {
        unsafe fn enter() -> Option<Self> {
            let idx = TLS_INDEX.load(Ordering::Acquire);
            if idx == TLS_OUT_OF_INDEXES {
                return None;
            }
            let saved_err = GetLastError();
            let val = TlsGetValue(idx) as usize;
            if val != 0 {
                SetLastError(saved_err);
                return None;
            }
            TlsSetValue(idx, std::ptr::NonNull::<c_void>::dangling().as_ptr());
            SetLastError(saved_err);
            Some(Self { active: true })
        }
    }

    impl Drop for ReentrancyGuard {
        fn drop(&mut self) {
            if self.active {
                let idx = TLS_INDEX.load(Ordering::Acquire);
                if idx != TLS_OUT_OF_INDEXES {
                    unsafe {
                        let saved_err = GetLastError();
                        TlsSetValue(idx, std::ptr::null());
                        SetLastError(saved_err);
                    }
                }
            }
        }
    }

    unsafe fn read_env_raw(name: &str) -> Option<String> {
        let wide_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut buf = vec![0u16; 1024];
        let len = GetEnvironmentVariableW(wide_name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32);
        if len == 0 {
            return None;
        }
        if len as usize >= buf.len() {
            buf.resize(len as usize + 1, 0);
            let len2 =
                GetEnvironmentVariableW(wide_name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32);
            if len2 == 0 || len2 as usize >= buf.len() {
                return None;
            }
            return Some(String::from_utf16_lossy(&buf[..len2 as usize]));
        }
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }

    unsafe fn read_pcwstr(ptr: PCWSTR) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while len < 32768 {
            if *ptr.add(len) == 0 {
                break;
            }
            len += 1;
        }
        Some(String::from_utf16_lossy(std::slice::from_raw_parts(
            ptr, len,
        )))
    }

    unsafe fn read_pcstr(ptr: PCSTR) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let bytes = CStr::from_ptr(ptr as *const c_char).to_bytes();
        Some(String::from_utf8_lossy(bytes).into_owned())
    }

    fn clean_win_path(raw: &str) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with(r"\\.\pipe\") {
            return None;
        }
        let stripped_dev = lower.strip_prefix(r"\\.\").unwrap_or(&lower);
        if matches!(stripped_dev, "conout$" | "conin$" | "con" | "nul") {
            return None;
        }
        let cleaned = if let Some(rest) = trimmed.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{rest}")
        } else if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
            rest.to_string()
        } else {
            trimmed.to_string()
        };
        if cleaned.is_empty() {
            return None;
        }
        let cleaned_lower = cleaned.to_ascii_lowercase();
        if matches!(cleaned_lower.as_str(), "conout$" | "conin$" | "con" | "nul") {
            return None;
        }
        Some(cleaned)
    }

    fn send_event(event: &HookEvent<'_>, wait_reply: bool) -> bool {
        let handle = PIPE_HANDLE.load(Ordering::Acquire) as HANDLE;
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return true;
        }
        let Ok(mut payload) = serde_json::to_vec(event) else {
            return true;
        };
        payload.push(b'\n');

        let _lock = match pipe_lock().lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };

        unsafe {
            let mut total = 0usize;
            while total < payload.len() {
                let mut written: u32 = 0;
                let ok = WriteFile(
                    handle,
                    payload[total..].as_ptr(),
                    (payload.len() - total) as u32,
                    &mut written,
                    std::ptr::null_mut(),
                );
                if ok == 0 || written == 0 {
                    return true;
                }
                total += written as usize;
            }

            if !wait_reply {
                return true;
            }

            let mut reply: [u8; 1] = *b"A";
            let mut read_bytes: u32 = 0;
            let ok = ReadFile(
                handle,
                reply.as_mut_ptr(),
                1,
                &mut read_bytes,
                std::ptr::null_mut(),
            );
            if ok == 0 || read_bytes == 0 {
                return true;
            }
            reply[0] != b'D'
        }
    }

    fn classify_file_open(access: u32, creation_disp: u32) -> Option<bool> {
        let is_write =
            (access & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_ALL)) != 0
                || matches!(
                    creation_disp,
                    CREATE_NEW | CREATE_ALWAYS | OPEN_ALWAYS | TRUNCATE_EXISTING
                );
        if is_write {
            return Some(true);
        }
        let is_read = (access & (GENERIC_READ | FILE_READ_DATA)) != 0;
        if is_read {
            return Some(false);
        }
        None
    }

    unsafe fn handle_create_file_common<F>(
        raw_path: Option<String>,
        access: u32,
        creation_disp: u32,
        call_real: F,
    ) -> HANDLE
    where
        F: FnOnce() -> HANDLE,
    {
        let Some(clean_path) = raw_path.and_then(|p| clean_win_path(&p)) else {
            return call_real();
        };
        let Some(is_write) = classify_file_open(access, creation_disp) else {
            return call_real();
        };
        let pid = GetCurrentProcessId();
        let interactive = INTERACTIVE.load(Ordering::Acquire);

        if interactive {
            let allowed = if is_write {
                let created = matches!(creation_disp, CREATE_NEW | CREATE_ALWAYS | OPEN_ALWAYS);
                send_event(
                    &HookEvent::FileWrite {
                        pid,
                        path: &clean_path,
                        created,
                        succeeded: true,
                        gate: true,
                    },
                    true,
                )
            } else {
                send_event(
                    &HookEvent::FileRead {
                        pid,
                        path: &clean_path,
                        succeeded: true,
                        gate: true,
                    },
                    true,
                )
            };
            if !allowed {
                SetLastError(ERROR_ACCESS_DENIED);
                return INVALID_HANDLE_VALUE;
            }
            return call_real();
        }

        let handle = call_real();
        let saved_err = GetLastError();
        let succeeded = handle != INVALID_HANDLE_VALUE;
        if is_write {
            let created = succeeded
                && (matches!(creation_disp, CREATE_NEW | CREATE_ALWAYS)
                    || (creation_disp == OPEN_ALWAYS && saved_err != ERROR_ALREADY_EXISTS));
            send_event(
                &HookEvent::FileWrite {
                    pid,
                    path: &clean_path,
                    created,
                    succeeded,
                    gate: false,
                },
                false,
            );
        } else {
            send_event(
                &HookEvent::FileRead {
                    pid,
                    path: &clean_path,
                    succeeded,
                    gate: false,
                },
                false,
            );
        }
        SetLastError(saved_err);
        handle
    }

    unsafe extern "system" fn hook_create_file_w(
        lp_file_name: PCWSTR,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *const SECURITY_ATTRIBUTES,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: HANDLE,
    ) -> HANDLE {
        let real_addr = hook_targets().real_create_file_w.load(Ordering::Acquire);
        let real_fn: FnCreateFileW = std::mem::transmute(real_addr);
        let call_real = || {
            real_fn(
                lp_file_name,
                dw_desired_access,
                dw_share_mode,
                lp_security_attributes,
                dw_creation_disposition,
                dw_flags_and_attributes,
                h_template_file,
            )
        };
        let Some(_guard) = ReentrancyGuard::enter() else {
            return call_real();
        };
        handle_create_file_common(
            read_pcwstr(lp_file_name),
            dw_desired_access,
            dw_creation_disposition,
            call_real,
        )
    }

    unsafe extern "system" fn hook_create_file_a(
        lp_file_name: PCSTR,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *const SECURITY_ATTRIBUTES,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: HANDLE,
    ) -> HANDLE {
        let real_addr = hook_targets().real_create_file_a.load(Ordering::Acquire);
        let real_fn: FnCreateFileA = std::mem::transmute(real_addr);
        let call_real = || {
            real_fn(
                lp_file_name,
                dw_desired_access,
                dw_share_mode,
                lp_security_attributes,
                dw_creation_disposition,
                dw_flags_and_attributes,
                h_template_file,
            )
        };
        let Some(_guard) = ReentrancyGuard::enter() else {
            return call_real();
        };
        handle_create_file_common(
            read_pcstr(lp_file_name),
            dw_desired_access,
            dw_creation_disposition,
            call_real,
        )
    }

    unsafe fn handle_delete_file_common<F>(raw_path: Option<String>, call_real: F) -> BOOL
    where
        F: FnOnce() -> BOOL,
    {
        let Some(clean_path) = raw_path.and_then(|p| clean_win_path(&p)) else {
            return call_real();
        };
        let pid = GetCurrentProcessId();
        if INTERACTIVE.load(Ordering::Acquire) {
            let allowed = send_event(
                &HookEvent::FileDelete {
                    pid,
                    path: &clean_path,
                    succeeded: true,
                    gate: true,
                },
                true,
            );
            if !allowed {
                SetLastError(ERROR_ACCESS_DENIED);
                return 0;
            }
            return call_real();
        }
        let ret = call_real();
        let saved_err = GetLastError();
        send_event(
            &HookEvent::FileDelete {
                pid,
                path: &clean_path,
                succeeded: ret != 0,
                gate: false,
            },
            false,
        );
        SetLastError(saved_err);
        ret
    }

    unsafe extern "system" fn hook_delete_file_w(lp_file_name: PCWSTR) -> BOOL {
        let real_addr = hook_targets().real_delete_file_w.load(Ordering::Acquire);
        let real_fn: FnDeleteFileW = std::mem::transmute(real_addr);
        let call_real = || real_fn(lp_file_name);
        let Some(_guard) = ReentrancyGuard::enter() else {
            return call_real();
        };
        handle_delete_file_common(read_pcwstr(lp_file_name), call_real)
    }

    unsafe extern "system" fn hook_delete_file_a(lp_file_name: PCSTR) -> BOOL {
        let real_addr = hook_targets().real_delete_file_a.load(Ordering::Acquire);
        let real_fn: FnDeleteFileA = std::mem::transmute(real_addr);
        let call_real = || real_fn(lp_file_name);
        let Some(_guard) = ReentrancyGuard::enter() else {
            return call_real();
        };
        handle_delete_file_common(read_pcstr(lp_file_name), call_real)
    }

    unsafe fn parse_sockaddr(addr: *const SOCKADDR, len: c_int) -> Option<(IpAddr, u16)> {
        if addr.is_null() || len < 4 {
            return None;
        }
        let family = (*addr).sa_family;
        if family == AF_INET && (len as usize) >= std::mem::size_of::<SOCKADDR_IN>() {
            let sin = &*(addr as *const SOCKADDR_IN);
            let port = u16::from_be(sin.sin_port);
            if port == 0 {
                return None;
            }
            let raw = sin.sin_addr.S_un.S_addr.to_ne_bytes();
            let ip = IpAddr::V4(Ipv4Addr::from(raw));
            Some((ip, port))
        } else if family == AF_INET6 && (len as usize) >= std::mem::size_of::<SOCKADDR_IN6>() {
            let sin6 = &*(addr as *const SOCKADDR_IN6);
            let port = u16::from_be(sin6.sin6_port);
            if port == 0 {
                return None;
            }
            let raw = sin6.sin6_addr.u.Byte;
            let v6 = Ipv6Addr::from(raw);
            let ip = v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6));
            Some((ip, port))
        } else {
            None
        }
    }

    unsafe fn socket_proto(s: SOCKET) -> &'static str {
        let addr = hook_targets().real_getsockopt.load(Ordering::Acquire);
        if addr == 0 {
            return "tcp";
        }
        let getsockopt_fn: FnGetSockOpt = std::mem::transmute(addr);
        let mut sock_type: c_int = 0;
        let mut opt_len: c_int = std::mem::size_of::<c_int>() as c_int;
        if getsockopt_fn(
            s,
            SOL_SOCKET as c_int,
            SO_TYPE as c_int,
            (&mut sock_type as *mut c_int) as *mut c_char,
            &mut opt_len,
        ) == 0
        {
            match sock_type {
                x if x == SOCK_STREAM as c_int => "tcp",
                x if x == SOCK_DGRAM as c_int => "udp",
                _ => "other",
            }
        } else {
            "tcp"
        }
    }

    unsafe fn handle_connect_common<F>(
        s: SOCKET,
        name: *const SOCKADDR,
        namelen: c_int,
        call_real: F,
    ) -> c_int
    where
        F: FnOnce() -> c_int,
    {
        let Some((ip, port)) = parse_sockaddr(name, namelen) else {
            return call_real();
        };
        let ip_str = ip.to_string();
        let proto = socket_proto(s);
        let hostname = dns_cache()
            .lock()
            .ok()
            .and_then(|m| m.get(&ip_str).cloned());
        let pid = GetCurrentProcessId();

        if INTERACTIVE.load(Ordering::Acquire) {
            let allowed = send_event(
                &HookEvent::NetConnect {
                    pid,
                    ip: &ip_str,
                    port,
                    proto,
                    hostname: hostname.as_deref(),
                    gate: true,
                },
                true,
            );
            if !allowed {
                WSASetLastError(WSAECONNREFUSED);
                return SOCKET_ERROR;
            }
            return call_real();
        }

        let ret = call_real();
        let saved_err = GetLastError();
        if proto == "tcp" && port != 0 && port != 53 {
            if let Ok(mut map) = connected_sockets().lock() {
                if map.len() < 2048 {
                    let prev = map.insert(s, ip_str.clone());
                    if prev.is_none() {
                        CONNECTED_SOCKET_COUNT.fetch_add(1, Ordering::Release);
                    }
                }
            }
        }
        send_event(
            &HookEvent::NetConnect {
                pid,
                ip: &ip_str,
                port,
                proto,
                hostname: hostname.as_deref(),
                gate: false,
            },
            false,
        );
        SetLastError(saved_err);
        ret
    }

    fn parse_tls_client_hello_sni(buf: &[u8]) -> Option<String> {
        if buf.len() < 43 || buf[0] != 0x16 || buf[1] != 0x03 || buf[2] > 0x04 {
            return None;
        }
        let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        let record_end = buf.len().min(5usize.checked_add(record_len)?);
        if record_end < 10 || buf[5] != 0x01 {
            return None;
        }
        let hs_len = ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
        let body_end = record_end.min(9usize.checked_add(hs_len)?);
        let mut pos = 9usize.checked_add(34)?;
        if pos >= body_end {
            return None;
        }
        let session_id_len = buf[pos] as usize;
        pos = pos.checked_add(1 + session_id_len)?;
        if pos + 2 > body_end {
            return None;
        }
        let cipher_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos = pos.checked_add(2 + cipher_len)?;
        if pos + 1 > body_end {
            return None;
        }
        let comp_len = buf[pos] as usize;
        pos = pos.checked_add(1 + comp_len)?;
        if pos + 2 > body_end {
            return None;
        }
        let ext_total = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos += 2;
        let ext_end = body_end.min(pos.checked_add(ext_total)?);
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
            let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
            pos += 4;
            let this_ext_end = pos.checked_add(ext_len)?;
            if this_ext_end > ext_end && ext_type != 0x0000 {
                break;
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
                        if !host.is_empty()
                            && host.len() <= 253
                            && host.parse::<IpAddr>().is_err()
                            && !host.starts_with('.')
                            && !host.contains("..")
                            && host.bytes().all(|b| {
                                b.is_ascii_lowercase()
                                    || b.is_ascii_digit()
                                    || b == b'-'
                                    || b == b'.'
                            })
                        {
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

    unsafe fn inspect_outgoing_tls_sni(s: SOCKET, buf: *const u8, len: usize) {
        if CONNECTED_SOCKET_COUNT.load(Ordering::Acquire) == 0 || buf.is_null() || len < 43 {
            return;
        }
        let ip_opt = connected_sockets().lock().ok().and_then(|mut map| {
            let removed = map.remove(&s);
            if removed.is_some() {
                CONNECTED_SOCKET_COUNT.fetch_sub(1, Ordering::Release);
            }
            removed
        });
        let Some(ip_str) = ip_opt else {
            return;
        };
        let slice = std::slice::from_raw_parts(buf, len.min(512));
        if let Some(sni) = parse_tls_client_hello_sni(slice) {
            if let Ok(mut cache) = dns_cache().lock() {
                cache.insert(ip_str.clone(), sni.clone());
            }
            send_event(
                &HookEvent::DnsLookup {
                    pid: GetCurrentProcessId(),
                    hostname: &sni,
                    resolved_ips: &[ip_str],
                },
                false,
            );
        }
    }

    unsafe extern "system" fn hook_send(
        s: SOCKET,
        buf: *const u8,
        len: c_int,
        flags: c_int,
    ) -> c_int {
        let real_addr = hook_targets().real_send.load(Ordering::Acquire);
        let real_fn: FnSend = std::mem::transmute(real_addr);
        if let Some(_guard) = ReentrancyGuard::enter() {
            let saved_err = GetLastError();
            if len > 0 {
                inspect_outgoing_tls_sni(s, buf, len as usize);
            }
            SetLastError(saved_err);
        }
        real_fn(s, buf, len, flags)
    }

    unsafe extern "system" fn hook_wsa_send(
        s: SOCKET,
        lp_buffers: *const WSABUF,
        dw_buffer_count: u32,
        lp_number_of_bytes_sent: *mut u32,
        dw_flags: u32,
        lp_overlapped: *mut c_void,
        lp_completion_routine: *const c_void,
    ) -> c_int {
        let real_addr = hook_targets().real_wsa_send.load(Ordering::Acquire);
        let real_fn: FnWsaSend = std::mem::transmute(real_addr);
        if let Some(_guard) = ReentrancyGuard::enter() {
            let saved_err = GetLastError();
            if !lp_buffers.is_null() && dw_buffer_count > 0 {
                let first = &*lp_buffers;
                if first.len > 0 && !first.buf.is_null() {
                    inspect_outgoing_tls_sni(s, first.buf as *const u8, first.len as usize);
                }
            }
            SetLastError(saved_err);
        }
        real_fn(
            s,
            lp_buffers,
            dw_buffer_count,
            lp_number_of_bytes_sent,
            dw_flags,
            lp_overlapped,
            lp_completion_routine,
        )
    }

    unsafe extern "system" fn hook_connect(
        s: SOCKET,
        name: *const SOCKADDR,
        namelen: c_int,
    ) -> c_int {
        let real_addr = hook_targets().real_connect.load(Ordering::Acquire);
        let real_fn: FnConnect = std::mem::transmute(real_addr);
        let call_real = || real_fn(s, name, namelen);
        let Some(_guard) = ReentrancyGuard::enter() else {
            return call_real();
        };
        handle_connect_common(s, name, namelen, call_real)
    }

    unsafe extern "system" fn hook_wsa_connect(
        s: SOCKET,
        name: *const SOCKADDR,
        namelen: c_int,
        lp_caller_data: *const WSABUF,
        lp_callee_data: *mut WSABUF,
        lp_sqos: *const c_void,
        lp_gqos: *const c_void,
    ) -> c_int {
        let real_addr = hook_targets().real_wsa_connect.load(Ordering::Acquire);
        let real_fn: FnWsaConnect = std::mem::transmute(real_addr);
        let call_real = || {
            real_fn(
                s,
                name,
                namelen,
                lp_caller_data,
                lp_callee_data,
                lp_sqos,
                lp_gqos,
            )
        };
        let Some(_guard) = ReentrancyGuard::enter() else {
            return call_real();
        };
        handle_connect_common(s, name, namelen, call_real)
    }

    unsafe fn record_dns_results(hostname_opt: Option<String>, ips: Vec<String>) {
        let Some(raw_host) = hostname_opt else {
            return;
        };
        let host = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || host.parse::<IpAddr>().is_ok() || ips.is_empty() {
            return;
        }
        if let Ok(mut cache) = dns_cache().lock() {
            for ip in &ips {
                cache.entry(ip.clone()).or_insert_with(|| host.clone());
            }
        }
        send_event(
            &HookEvent::DnsLookup {
                pid: GetCurrentProcessId(),
                hostname: &host,
                resolved_ips: &ips,
            },
            false,
        );
    }

    unsafe extern "system" fn hook_getaddrinfo(
        node_name: PCSTR,
        service_name: PCSTR,
        hints: *const ADDRINFOA,
        result: *mut *mut ADDRINFOA,
    ) -> c_int {
        let real_addr = hook_targets().real_getaddrinfo.load(Ordering::Acquire);
        let real_fn: FnGetAddrInfo = std::mem::transmute(real_addr);
        let call_real = || real_fn(node_name, service_name, hints, result);
        let Some(_guard) = ReentrancyGuard::enter() else {
            return call_real();
        };
        let ret = call_real();
        let saved_err = GetLastError();
        if ret == 0 && !result.is_null() {
            let mut ips = Vec::new();
            let mut cur = *result;
            let mut steps = 0usize;
            while !cur.is_null() && steps < 64 {
                if let Some((ip, _)) =
                    parse_sockaddr_ip_only((*cur).ai_addr, (*cur).ai_addrlen as c_int)
                {
                    let s = ip.to_string();
                    if !ips.contains(&s) {
                        ips.push(s);
                    }
                }
                cur = (*cur).ai_next;
                steps += 1;
            }
            record_dns_results(read_pcstr(node_name), ips);
        }
        SetLastError(saved_err);
        ret
    }

    unsafe extern "system" fn hook_get_addr_info_w(
        node_name: PCWSTR,
        service_name: PCWSTR,
        hints: *const ADDRINFOW,
        result: *mut *mut ADDRINFOW,
    ) -> c_int {
        let real_addr = hook_targets().real_get_addr_info_w.load(Ordering::Acquire);
        let real_fn: FnGetAddrInfoW = std::mem::transmute(real_addr);
        let call_real = || real_fn(node_name, service_name, hints, result);
        let Some(_guard) = ReentrancyGuard::enter() else {
            return call_real();
        };
        let ret = call_real();
        let saved_err = GetLastError();
        if ret == 0 && !result.is_null() {
            let mut ips = Vec::new();
            let mut cur = *result;
            let mut steps = 0usize;
            while !cur.is_null() && steps < 64 {
                if let Some((ip, _)) =
                    parse_sockaddr_ip_only((*cur).ai_addr, (*cur).ai_addrlen as c_int)
                {
                    let s = ip.to_string();
                    if !ips.contains(&s) {
                        ips.push(s);
                    }
                }
                cur = (*cur).ai_next;
                steps += 1;
            }
            record_dns_results(read_pcwstr(node_name), ips);
        }
        SetLastError(saved_err);
        ret
    }

    unsafe fn parse_sockaddr_ip_only(addr: *const SOCKADDR, len: c_int) -> Option<(IpAddr, u16)> {
        if addr.is_null() || len < 4 {
            return None;
        }
        let family = (*addr).sa_family;
        if family == AF_INET && (len as usize) >= std::mem::size_of::<SOCKADDR_IN>() {
            let sin = &*(addr as *const SOCKADDR_IN);
            let raw = sin.sin_addr.S_un.S_addr.to_ne_bytes();
            Some((IpAddr::V4(Ipv4Addr::from(raw)), u16::from_be(sin.sin_port)))
        } else if family == AF_INET6 && (len as usize) >= std::mem::size_of::<SOCKADDR_IN6>() {
            let sin6 = &*(addr as *const SOCKADDR_IN6);
            let v6 = Ipv6Addr::from(sin6.sin6_addr.u.Byte);
            let ip = v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6));
            Some((ip, u16::from_be(sin6.sin6_port)))
        } else {
            None
        }
    }

    unsafe extern "system" fn hook_get_environment_variable_w(
        lp_name: PCWSTR,
        lp_buffer: PWSTR,
        n_size: u32,
    ) -> u32 {
        let real_addr = hook_targets().real_get_env_var_w.load(Ordering::Acquire);
        let real_fn: FnGetEnvVarW = std::mem::transmute(real_addr);
        let Some(_guard) = ReentrancyGuard::enter() else {
            return real_fn(lp_name, lp_buffer, n_size);
        };
        if CAPTURE_ENV.load(Ordering::Acquire) {
            if let Some(key) = read_pcwstr(lp_name) {
                if !key.is_empty() && !key.starts_with("TATTLE_") {
                    send_event(
                        &HookEvent::EnvAccess {
                            pid: GetCurrentProcessId(),
                            key: &key,
                            source: "getenv_call",
                        },
                        false,
                    );
                }
            }
        }
        real_fn(lp_name, lp_buffer, n_size)
    }

    unsafe extern "system" fn hook_get_environment_variable_a(
        lp_name: PCSTR,
        lp_buffer: PSTR,
        n_size: u32,
    ) -> u32 {
        let real_addr = hook_targets().real_get_env_var_a.load(Ordering::Acquire);
        let real_fn: FnGetEnvVarA = std::mem::transmute(real_addr);
        let Some(_guard) = ReentrancyGuard::enter() else {
            return real_fn(lp_name, lp_buffer, n_size);
        };
        if CAPTURE_ENV.load(Ordering::Acquire) {
            if let Some(key) = read_pcstr(lp_name) {
                if !key.is_empty() && !key.starts_with("TATTLE_") {
                    send_event(
                        &HookEvent::EnvAccess {
                            pid: GetCurrentProcessId(),
                            key: &key,
                            source: "getenv_call",
                        },
                        false,
                    );
                }
            }
        }
        real_fn(lp_name, lp_buffer, n_size)
    }

    unsafe fn maybe_repatch_after_load(hmod: HMODULE, flags: u32) {
        if hmod.is_null() || ((hmod as usize) & 0x3) != 0 {
            return;
        }
        let non_exec_flags = LOAD_LIBRARY_AS_DATAFILE
            | LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE
            | LOAD_LIBRARY_AS_IMAGE_RESOURCE;
        if (flags & non_exec_flags) != 0 {
            return;
        }
        let our = OUR_MODULE.load(Ordering::Acquire) as HMODULE;
        patch_all_modules(our, hook_targets());
    }

    unsafe extern "system" fn hook_load_library_w(lp_lib_file_name: PCWSTR) -> HMODULE {
        let real_addr = hook_targets().real_load_library_w.load(Ordering::Acquire);
        let real_fn: FnLoadLibraryW = std::mem::transmute(real_addr);
        let Some(_guard) = ReentrancyGuard::enter() else {
            return real_fn(lp_lib_file_name);
        };
        let hmod = real_fn(lp_lib_file_name);
        let saved_err = GetLastError();
        maybe_repatch_after_load(hmod, 0);
        SetLastError(saved_err);
        hmod
    }

    unsafe extern "system" fn hook_load_library_a(lp_lib_file_name: PCSTR) -> HMODULE {
        let real_addr = hook_targets().real_load_library_a.load(Ordering::Acquire);
        let real_fn: FnLoadLibraryA = std::mem::transmute(real_addr);
        let Some(_guard) = ReentrancyGuard::enter() else {
            return real_fn(lp_lib_file_name);
        };
        let hmod = real_fn(lp_lib_file_name);
        let saved_err = GetLastError();
        maybe_repatch_after_load(hmod, 0);
        SetLastError(saved_err);
        hmod
    }

    unsafe extern "system" fn hook_load_library_ex_w(
        lp_lib_file_name: PCWSTR,
        h_file: HANDLE,
        dw_flags: u32,
    ) -> HMODULE {
        let real_addr = hook_targets()
            .real_load_library_ex_w
            .load(Ordering::Acquire);
        let real_fn: FnLoadLibraryExW = std::mem::transmute(real_addr);
        let Some(_guard) = ReentrancyGuard::enter() else {
            return real_fn(lp_lib_file_name, h_file, dw_flags);
        };
        let hmod = real_fn(lp_lib_file_name, h_file, dw_flags);
        let saved_err = GetLastError();
        maybe_repatch_after_load(hmod, dw_flags);
        SetLastError(saved_err);
        hmod
    }

    unsafe extern "system" fn hook_load_library_ex_a(
        lp_lib_file_name: PCSTR,
        h_file: HANDLE,
        dw_flags: u32,
    ) -> HMODULE {
        let real_addr = hook_targets()
            .real_load_library_ex_a
            .load(Ordering::Acquire);
        let real_fn: FnLoadLibraryExA = std::mem::transmute(real_addr);
        let Some(_guard) = ReentrancyGuard::enter() else {
            return real_fn(lp_lib_file_name, h_file, dw_flags);
        };
        let hmod = real_fn(lp_lib_file_name, h_file, dw_flags);
        let saved_err = GetLastError();
        maybe_repatch_after_load(hmod, dw_flags);
        SetLastError(saved_err);
        hmod
    }

    unsafe fn inject_dll(h_process: HANDLE, dll_path: &str) {
        let load_lib_addr = hook_targets().real_load_library_w.load(Ordering::Acquire);
        if load_lib_addr == 0 || dll_path.is_empty() {
            return;
        }
        let wide: Vec<u16> = dll_path.encode_utf16().chain(std::iter::once(0)).collect();
        let byte_len = wide.len() * std::mem::size_of::<u16>();
        let remote_mem = VirtualAllocEx(
            h_process,
            std::ptr::null(),
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if remote_mem.is_null() {
            return;
        }
        let mut written: usize = 0;
        let ok = WriteProcessMemory(
            h_process,
            remote_mem,
            wide.as_ptr() as *const c_void,
            byte_len,
            &mut written,
        );
        if ok != 0 && written == byte_len {
            let start_fn: unsafe extern "system" fn(*mut c_void) -> u32 =
                std::mem::transmute(load_lib_addr);
            let h_thread = CreateRemoteThread(
                h_process,
                std::ptr::null(),
                0,
                Some(start_fn),
                remote_mem,
                0,
                std::ptr::null_mut(),
            );
            if !h_thread.is_null() {
                WaitForSingleObject(h_thread, REMOTE_INJECT_TIMEOUT_MS);
                CloseHandle(h_thread);
            }
        }
        VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
    }

    unsafe fn merge_tattle_env_block(
        lp_environment: *const c_void,
        is_unicode: bool,
    ) -> Option<Vec<u16>> {
        if lp_environment.is_null() {
            return None;
        }
        let mut entries: Vec<(String, String)> = Vec::new();
        if is_unicode {
            let mut ptr = lp_environment as *const u16;
            loop {
                if *ptr == 0 {
                    break;
                }
                let mut len = 0usize;
                while *ptr.add(len) != 0 {
                    len += 1;
                }
                let line = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
                if let Some((k, v)) = line.split_once('=') {
                    entries.push((k.to_string(), v.to_string()));
                }
                ptr = ptr.add(len + 1);
            }
        } else {
            let mut ptr = lp_environment as *const c_char;
            loop {
                if *ptr == 0 {
                    break;
                }
                let cstr = CStr::from_ptr(ptr);
                let line = cstr.to_string_lossy();
                if let Some((k, v)) = line.split_once('=') {
                    entries.push((k.to_string(), v.to_string()));
                }
                ptr = ptr.add(cstr.to_bytes().len() + 1);
            }
        }

        let keys_to_preserve = [
            "TATTLE_WIN_PIPE",
            "TATTLE_WIN_HOOK_DLL",
            "TATTLE_CAPTURE_ENV",
            "TATTLE_INTERACTIVE",
        ];
        for key in keys_to_preserve {
            if let Some(val) = read_env_raw(key) {
                entries.retain(|(k, _)| !k.eq_ignore_ascii_case(key));
                entries.push((key.to_string(), val));
            }
        }

        let mut block: Vec<u16> = Vec::new();
        for (k, v) in entries {
            block.extend(format!("{k}={v}").encode_utf16());
            block.push(0);
        }
        block.push(0);
        Some(block)
    }

    fn split_simple_cmdline(cmdline: &str) -> Vec<String> {
        let mut args = Vec::new();
        let mut chars = cmdline.chars().peekable();
        while let Some(&c) = chars.peek() {
            if c.is_whitespace() {
                chars.next();
                continue;
            }
            let mut arg = String::new();
            let mut in_quotes = false;
            for ch in chars.by_ref() {
                match ch {
                    '"' => in_quotes = !in_quotes,
                    c if c.is_whitespace() && !in_quotes => break,
                    other => arg.push(other),
                }
            }
            if !arg.is_empty() {
                args.push(arg);
            }
        }
        args
    }

    unsafe fn detect_package_context() -> Option<String> {
        let npm_ev = read_env_raw("npm_lifecycle_event").filter(|s| !s.is_empty());
        let npm_pkg = read_env_raw("npm_package_name").filter(|s| !s.is_empty());
        match (npm_ev, npm_pkg) {
            (Some(ev), Some(pkg)) => return Some(format!("{ev}: {pkg}")),
            (Some(ev), None) => return Some(ev),
            (None, Some(pkg)) => return Some(pkg),
            (None, None) => {}
        }
        if let Some(pkg) = read_env_raw("CARGO_PKG_NAME").filter(|s| !s.is_empty()) {
            if read_env_raw("OUT_DIR").is_some_and(|s| !s.is_empty()) {
                return Some(format!("build.rs: {pkg}"));
            }
            if read_env_raw("CARGO").is_some_and(|s| !s.is_empty()) {
                return Some(format!("cargo: {pkg}"));
            }
        }
        if read_env_raw("PIP_BUILD_TRACKER").is_some_and(|s| !s.is_empty())
            || read_env_raw("PEP517_BUILD_BACKEND").is_some_and(|s| !s.is_empty())
        {
            return Some("pip-build".to_string());
        }
        None
    }

    unsafe fn emit_process_spawn(
        child_pid: u32,
        app_name: Option<String>,
        cmd_line: Option<String>,
    ) {
        let argv = cmd_line
            .as_deref()
            .map(split_simple_cmdline)
            .unwrap_or_default();
        let executable = app_name
            .filter(|s| !s.is_empty())
            .or_else(|| argv.first().cloned())
            .unwrap_or_default();
        let context_label = detect_package_context();
        send_event(
            &HookEvent::ProcessSpawn {
                pid: child_pid,
                ppid: GetCurrentProcessId(),
                executable: &executable,
                argv: &argv,
                context_label: context_label.as_deref(),
            },
            false,
        );
    }

    unsafe extern "system" fn hook_create_process_w(
        lp_application_name: PCWSTR,
        lp_command_line: PWSTR,
        lp_process_attributes: *const SECURITY_ATTRIBUTES,
        lp_thread_attributes: *const SECURITY_ATTRIBUTES,
        b_inherit_handles: BOOL,
        dw_creation_flags: u32,
        lp_environment: *const c_void,
        lp_current_directory: PCWSTR,
        lp_startup_info: *const STARTUPINFOW,
        lp_process_information: *mut PROCESS_INFORMATION,
    ) -> BOOL {
        let real_addr = hook_targets().real_create_process_w.load(Ordering::Acquire);
        let real_fn: FnCreateProcessW = std::mem::transmute(real_addr);
        let Some(_guard) = ReentrancyGuard::enter() else {
            return real_fn(
                lp_application_name,
                lp_command_line,
                lp_process_attributes,
                lp_thread_attributes,
                b_inherit_handles,
                dw_creation_flags,
                lp_environment,
                lp_current_directory,
                lp_startup_info,
                lp_process_information,
            );
        };

        let caller_suspended = (dw_creation_flags & CREATE_SUSPENDED) != 0;
        let is_unicode_env = (dw_creation_flags & CREATE_UNICODE_ENVIRONMENT) != 0;
        let patched_env = merge_tattle_env_block(lp_environment, is_unicode_env);
        let (env_ptr, flags) = match &patched_env {
            Some(buf) => (
                buf.as_ptr() as *const c_void,
                dw_creation_flags | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            ),
            None => (lp_environment, dw_creation_flags | CREATE_SUSPENDED),
        };

        let ret = real_fn(
            lp_application_name,
            lp_command_line,
            lp_process_attributes,
            lp_thread_attributes,
            b_inherit_handles,
            flags,
            env_ptr,
            lp_current_directory,
            lp_startup_info,
            lp_process_information,
        );
        let saved_err = GetLastError();
        if ret != 0 && !lp_process_information.is_null() {
            let pi = &*lp_process_information;
            if let Some(dll_path) = read_env_raw("TATTLE_WIN_HOOK_DLL") {
                inject_dll(pi.hProcess, &dll_path);
            }
            emit_process_spawn(
                pi.dwProcessId,
                read_pcwstr(lp_application_name),
                read_pcwstr(lp_command_line),
            );
            if !caller_suspended {
                ResumeThread(pi.hThread);
            }
        }
        SetLastError(saved_err);
        ret
    }

    unsafe extern "system" fn hook_create_process_a(
        lp_application_name: PCSTR,
        lp_command_line: PSTR,
        lp_process_attributes: *const SECURITY_ATTRIBUTES,
        lp_thread_attributes: *const SECURITY_ATTRIBUTES,
        b_inherit_handles: BOOL,
        dw_creation_flags: u32,
        lp_environment: *const c_void,
        lp_current_directory: PCSTR,
        lp_startup_info: *const STARTUPINFOA,
        lp_process_information: *mut PROCESS_INFORMATION,
    ) -> BOOL {
        let real_addr = hook_targets().real_create_process_a.load(Ordering::Acquire);
        let real_fn: FnCreateProcessA = std::mem::transmute(real_addr);
        let Some(_guard) = ReentrancyGuard::enter() else {
            return real_fn(
                lp_application_name,
                lp_command_line,
                lp_process_attributes,
                lp_thread_attributes,
                b_inherit_handles,
                dw_creation_flags,
                lp_environment,
                lp_current_directory,
                lp_startup_info,
                lp_process_information,
            );
        };

        let caller_suspended = (dw_creation_flags & CREATE_SUSPENDED) != 0;
        let is_unicode_env = (dw_creation_flags & CREATE_UNICODE_ENVIRONMENT) != 0;
        let patched_env = merge_tattle_env_block(lp_environment, is_unicode_env);
        let (env_ptr, flags) = match &patched_env {
            Some(buf) => (
                buf.as_ptr() as *const c_void,
                dw_creation_flags | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
            ),
            None => (lp_environment, dw_creation_flags | CREATE_SUSPENDED),
        };

        let ret = real_fn(
            lp_application_name,
            lp_command_line,
            lp_process_attributes,
            lp_thread_attributes,
            b_inherit_handles,
            flags,
            env_ptr,
            lp_current_directory,
            lp_startup_info,
            lp_process_information,
        );
        let saved_err = GetLastError();
        if ret != 0 && !lp_process_information.is_null() {
            let pi = &*lp_process_information;
            if let Some(dll_path) = read_env_raw("TATTLE_WIN_HOOK_DLL") {
                inject_dll(pi.hProcess, &dll_path);
            }
            emit_process_spawn(
                pi.dwProcessId,
                read_pcstr(lp_application_name),
                read_pcstr(lp_command_line),
            );
            if !caller_suspended {
                ResumeThread(pi.hThread);
            }
        }
        SetLastError(saved_err);
        ret
    }

    unsafe fn init_hook(hinst_dll: HMODULE) {
        DisableThreadLibraryCalls(hinst_dll);
        OUR_MODULE.store(hinst_dll as usize, Ordering::Release);

        let tls = TlsAlloc();
        if tls != TLS_OUT_OF_INDEXES {
            TLS_INDEX.store(tls, Ordering::Release);
        }

        let _guard = ReentrancyGuard::enter();

        if let Some(v) = read_env_raw("TATTLE_CAPTURE_ENV") {
            CAPTURE_ENV.store(v == "1", Ordering::Release);
        }
        if let Some(v) = read_env_raw("TATTLE_INTERACTIVE") {
            INTERACTIVE.store(v == "1", Ordering::Release);
        }

        if let Some(pipe_path) = read_env_raw("TATTLE_WIN_PIPE") {
            let wide: Vec<u16> = pipe_path.encode_utf16().chain(std::iter::once(0)).collect();
            let handle = CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
                PIPE_HANDLE.store(handle as isize, Ordering::Release);
            }
        }

        patch_all_modules(hinst_dll, hook_targets());
    }

    #[no_mangle]
    pub unsafe extern "system" fn DllMain(
        hinst_dll: HMODULE,
        fdw_reason: u32,
        _lpv_reserved: *mut c_void,
    ) -> BOOL {
        if fdw_reason == DLL_PROCESS_ATTACH {
            init_hook(hinst_dll);
        }
        TRUE
    }
}

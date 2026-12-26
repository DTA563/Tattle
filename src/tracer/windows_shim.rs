use std::collections::BTreeMap;
use std::ffi::c_void;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::Deserialize;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_BROKEN_PIPE, ERROR_PIPE_CONNECTED, GENERIC_READ,
    GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, CreateRemoteThread, GetExitCodeProcess, ResumeThread, WaitForSingleObject,
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, INFINITE, PROCESS_INFORMATION, STARTUPINFOW,
};

use crate::dns::DnsCache;
use crate::events::{
    EnvAccessSource, NetProto, ProcessInfo, RecordedEvent, TraceEvent, TraceSummary,
};
use crate::policy::Policy;
use crate::tracer::{DecisionHook, TraceAction, Tracer, TracerConfig, TracerError};

const PIPE_BUFFER_SIZE: u32 = 64 * 1024;
const REMOTE_INJECT_TIMEOUT_MS: u32 = 5_000;
const PIPE_DRAIN_MAX_WAIT: Duration = Duration::from_millis(300);

static PIPE_NONCE: AtomicU64 = AtomicU64::new(1);

pub struct WindowsShimTracer;

impl WindowsShimTracer {
    pub fn new() -> Self {
        Self
    }
}

impl Default for WindowsShimTracer {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum HookEvent {
    FileRead {
        pid: u32,
        path: String,
        succeeded: bool,
        #[serde(default)]
        gate: bool,
    },
    FileWrite {
        pid: u32,
        path: String,
        created: bool,
        succeeded: bool,
        #[serde(default)]
        gate: bool,
    },
    FileDelete {
        pid: u32,
        path: String,
        succeeded: bool,
        #[serde(default)]
        gate: bool,
    },
    NetConnect {
        pid: u32,
        ip: String,
        port: u16,
        proto: String,
        hostname: Option<String>,
        #[serde(default)]
        gate: bool,
    },
    DnsLookup {
        pid: u32,
        hostname: String,
        resolved_ips: Vec<String>,
    },
    EnvAccess {
        pid: u32,
        key: String,
        source: String,
    },
    ProcessSpawn {
        pid: u32,
        ppid: u32,
        executable: String,
        argv: Vec<String>,
    },
}

struct TracerState {
    next_seq: u64,
    start: Instant,
    events: Vec<RecordedEvent>,
    processes: BTreeMap<u32, ProcessInfo>,
    dns_cache: DnsCache,
}

impl TracerState {
    fn new() -> Self {
        Self {
            next_seq: 1,
            start: Instant::now(),
            events: Vec::new(),
            processes: BTreeMap::new(),
            dns_cache: DnsCache::from_system_hosts(),
        }
    }

    fn record(&mut self, event: TraceEvent) {
        if let TraceEvent::ProcessSpawn {
            pid,
            ppid,
            executable,
            argv,
            ..
        } = &event
        {
            let comm = Path::new(executable)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| executable.to_string_lossy().into_owned());
            self.processes.entry(*pid).or_insert_with(|| ProcessInfo {
                pid: *pid,
                ppid: Some(*ppid),
                comm,
                argv: argv.clone(),
                context_label: None,
            });
        } else if let TraceEvent::DnsLookup {
            hostname,
            resolved_ips,
            ..
        } = &event
        {
            for ip in resolved_ips {
                self.dns_cache.insert(*ip, hostname.clone());
            }
        }

        let seq = self.next_seq;
        self.next_seq += 1;
        let timestamp_ms = self.start.elapsed().as_millis() as u64;
        self.events.push(RecordedEvent {
            seq,
            timestamp_ms,
            event,
        });
    }

    fn lookup_hostname(&self, ip: &IpAddr) -> Option<String> {
        self.dns_cache.lookup(ip).map(str::to_string)
    }
}

struct SafeHandle(HANDLE);

impl SafeHandle {
    fn new(handle: HANDLE) -> Option<Self> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(handle))
        }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for SafeHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Quote a command line argument list following Windows `CommandLineToArgvW` rules.
pub fn build_command_line(args: &[String]) -> String {
    let mut out = String::new();
    for (idx, arg) in args.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let needs_quote = arg.is_empty() || arg.chars().any(|c| c == ' ' || c == '\t' || c == '"');
        if !needs_quote {
            out.push_str(arg);
            continue;
        }
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            match ch {
                '\\' => backslashes += 1,
                '"' => {
                    for _ in 0..(backslashes * 2 + 1) {
                        out.push('\\');
                    }
                    out.push('"');
                    backslashes = 0;
                }
                other => {
                    for _ in 0..backslashes {
                        out.push('\\');
                    }
                    backslashes = 0;
                    out.push(other);
                }
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
    }
    out
}

fn locate_hook_dll() -> Result<PathBuf, TracerError> {
    if let Some(explicit) = std::env::var_os("TATTLE_WIN_HOOK_DLL") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Ok(path);
        }
    }

    let exe = std::env::current_exe().map_err(|e| {
        TracerError::SpawnFailed(format!("failed to resolve current executable path: {e}"))
    })?;
    if let Some(exe_dir) = exe.parent() {
        let candidate = exe_dir.join("tattle_win_hook.dll");
        if candidate.is_file() {
            return Ok(candidate);
        }
        // Integration tests execute from target/<profile>/deps/.
        if let Some(parent) = exe_dir.parent() {
            let parent_candidate = parent.join("tattle_win_hook.dll");
            if parent_candidate.is_file() {
                return Ok(parent_candidate);
            }
        }
    }

    Err(TracerError::SpawnFailed(
        "could not locate tattle_win_hook.dll; build it with `cargo build -p tattle-win-hook` or set TATTLE_WIN_HOOK_DLL".to_string(),
    ))
}

fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    let pat = pattern.to_ascii_lowercase();
    let txt = text.to_ascii_lowercase();
    let p_bytes = pat.as_bytes();
    let t_bytes = txt.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);

    while ti < t_bytes.len() {
        if pi < p_bytes.len() && (p_bytes[pi] == t_bytes[ti] || p_bytes[pi] == b'?') {
            pi += 1;
            ti += 1;
        } else if pi < p_bytes.len() && p_bytes[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p_bytes.len() && p_bytes[pi] == b'*' {
        pi += 1;
    }
    pi == p_bytes.len()
}

fn is_sensitive_env_key(key: &str, sensitive: &[String], allow_inherit: &[String]) -> bool {
    if key.to_ascii_uppercase().starts_with("TATTLE_") {
        return false;
    }
    if allow_inherit.iter().any(|p| wildcard_match_ci(p, key)) {
        return false;
    }
    sensitive.iter().any(|p| wildcard_match_ci(p, key))
}

fn build_child_env(
    config: &TracerConfig,
    pipe_name: &str,
    hook_dll: &Path,
) -> (Vec<u16>, Vec<String>) {
    let policy = Policy::load_or_default(None, &config.cwd)
        .or_else(|_| Policy::default_policy())
        .ok();
    let (sensitive, allow_inherit) = policy
        .as_ref()
        .map(|p| {
            (
                p.config.env.sensitive_keys.clone(),
                p.config.env.allow_inherit.clone(),
            )
        })
        .unwrap_or_else(|| {
            (
                vec![
                    "*_SECRET*".to_string(),
                    "*_TOKEN*".to_string(),
                    "*_API_KEY*".to_string(),
                    "AWS_*".to_string(),
                    "NPM_TOKEN".to_string(),
                    "GITHUB_TOKEN".to_string(),
                ],
                Vec::new(),
            )
        });

    let mut env_map: BTreeMap<String, String> = BTreeMap::new();
    let mut captured_keys = Vec::new();

    for (k, v) in std::env::vars() {
        let k_upper = k.to_ascii_uppercase();
        if k_upper.starts_with("TATTLE_") {
            continue;
        }
        if config.scrub_env && is_sensitive_env_key(&k, &sensitive, &allow_inherit) {
            continue;
        }
        if config.capture_env {
            captured_keys.push(k.clone());
        }
        env_map.insert(k, v);
    }

    env_map.insert("TATTLE_WIN_PIPE".to_string(), pipe_name.to_string());
    env_map.insert(
        "TATTLE_WIN_HOOK_DLL".to_string(),
        hook_dll.to_string_lossy().into_owned(),
    );
    env_map.insert(
        "TATTLE_CAPTURE_ENV".to_string(),
        if config.capture_env { "1" } else { "0" }.to_string(),
    );
    env_map.insert(
        "TATTLE_INTERACTIVE".to_string(),
        if config.decision_hook.is_some() {
            "1"
        } else {
            "0"
        }
        .to_string(),
    );

    let mut block: Vec<u16> = Vec::new();
    for (k, v) in env_map {
        block.extend(format!("{k}={v}").encode_utf16());
        block.push(0);
    }
    block.push(0);
    (block, captured_keys)
}

fn create_pipe_instance(pipe_wide: &[u16]) -> Result<HANDLE, TracerError> {
    let handle = unsafe {
        CreateNamedPipeW(
            pipe_wide.as_ptr(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_SIZE,
            PIPE_BUFFER_SIZE,
            0,
            std::ptr::null(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() };
        return Err(TracerError::SpawnFailed(format!(
            "CreateNamedPipeW failed with Win32 error {err}"
        )));
    }
    Ok(handle)
}

fn create_kill_on_close_job() -> Option<SafeHandle> {
    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        let handle = SafeHandle::new(job)?;
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            handle.raw(),
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            return None;
        }
        Some(handle)
    }
}

fn inject_hook_dll(h_process: HANDLE, dll_path: &Path) -> Result<(), TracerError> {
    let wide = to_wide_null(&dll_path.to_string_lossy());
    let byte_len = wide.len() * std::mem::size_of::<u16>();

    unsafe {
        let k32_name = to_wide_null("kernel32.dll");
        let k32 = GetModuleHandleW(k32_name.as_ptr());
        if k32.is_null() {
            return Err(TracerError::SpawnFailed(
                "GetModuleHandleW(kernel32.dll) returned null".to_string(),
            ));
        }
        let load_lib = GetProcAddress(k32, b"LoadLibraryW\0".as_ptr()).ok_or_else(|| {
            TracerError::SpawnFailed("GetProcAddress(LoadLibraryW) failed".to_string())
        })?;

        let remote_mem = VirtualAllocEx(
            h_process,
            std::ptr::null(),
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if remote_mem.is_null() {
            let err = GetLastError();
            return Err(TracerError::SpawnFailed(format!(
                "VirtualAllocEx failed with Win32 error {err}"
            )));
        }

        let mut written: usize = 0;
        let wrote = WriteProcessMemory(
            h_process,
            remote_mem,
            wide.as_ptr() as *const c_void,
            byte_len,
            &mut written,
        );
        if wrote == 0 || written != byte_len {
            let err = GetLastError();
            VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
            return Err(TracerError::SpawnFailed(format!(
                "WriteProcessMemory failed with Win32 error {err}"
            )));
        }

        let start_fn: unsafe extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(load_lib);
        let h_thread = CreateRemoteThread(
            h_process,
            std::ptr::null(),
            0,
            Some(start_fn),
            remote_mem,
            0,
            std::ptr::null_mut(),
        );
        if h_thread.is_null() {
            let err = GetLastError();
            VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);
            return Err(TracerError::SpawnFailed(format!(
                "CreateRemoteThread failed with Win32 error {err}"
            )));
        }

        let wait_res = WaitForSingleObject(h_thread, REMOTE_INJECT_TIMEOUT_MS);
        CloseHandle(h_thread);
        VirtualFreeEx(h_process, remote_mem, 0, MEM_RELEASE);

        if wait_res != WAIT_OBJECT_0 {
            return Err(TracerError::SpawnFailed(format!(
                "remote LoadLibraryW thread did not complete cleanly (wait={wait_res})"
            )));
        }
    }

    Ok(())
}

fn convert_hook_event(raw: HookEvent, state: &Mutex<TracerState>) -> Option<(TraceEvent, bool)> {
    match raw {
        HookEvent::FileRead {
            pid,
            path,
            succeeded,
            gate,
        } => Some((
            TraceEvent::FileRead {
                pid,
                path: PathBuf::from(path),
                succeeded,
            },
            gate,
        )),
        HookEvent::FileWrite {
            pid,
            path,
            created,
            succeeded,
            gate,
        } => Some((
            TraceEvent::FileWrite {
                pid,
                path: PathBuf::from(path),
                created,
                succeeded,
            },
            gate,
        )),
        HookEvent::FileDelete {
            pid,
            path,
            succeeded,
            gate,
        } => Some((
            TraceEvent::FileDelete {
                pid,
                path: PathBuf::from(path),
                succeeded,
            },
            gate,
        )),
        HookEvent::NetConnect {
            pid,
            ip,
            port,
            proto,
            hostname,
            gate,
        } => {
            let parsed_ip: IpAddr = ip.parse().ok()?;
            let proto = match proto.as_str() {
                "tcp" => NetProto::Tcp,
                "udp" => NetProto::Udp,
                _ => NetProto::Other(0),
            };
            let resolved_host = hostname.or_else(|| {
                state
                    .lock()
                    .ok()
                    .and_then(|s| s.lookup_hostname(&parsed_ip))
            });
            Some((
                TraceEvent::NetConnect {
                    pid,
                    ip: parsed_ip,
                    port,
                    proto,
                    hostname: resolved_host,
                },
                gate,
            ))
        }
        HookEvent::DnsLookup {
            pid,
            hostname,
            resolved_ips,
        } => {
            let ips: Vec<IpAddr> = resolved_ips
                .into_iter()
                .filter_map(|s| s.parse().ok())
                .collect();
            if ips.is_empty() {
                return None;
            }
            Some((
                TraceEvent::DnsLookup {
                    pid,
                    hostname,
                    resolved_ips: ips,
                },
                false,
            ))
        }
        HookEvent::EnvAccess { pid, key, source } => {
            let source = match source.as_str() {
                "exec_env" => EnvAccessSource::ExecEnv,
                _ => EnvAccessSource::GetenvCall,
            };
            Some((TraceEvent::EnvAccess { pid, key, source }, false))
        }
        HookEvent::ProcessSpawn {
            pid,
            ppid,
            executable,
            argv,
        } => Some((
            TraceEvent::ProcessSpawn {
                pid,
                ppid,
                executable: PathBuf::from(executable),
                argv,
                context_label: None,
            },
            false,
        )),
    }
}

fn process_line(line: &str, pipe: HANDLE, state: &Mutex<TracerState>, hook: Option<&DecisionHook>) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    let Ok(raw) = serde_json::from_str::<HookEvent>(trimmed) else {
        return;
    };
    let Some((mut event, gate)) = convert_hook_event(raw, state) else {
        return;
    };

    if gate {
        let action = hook.map(|cb| cb(&event)).unwrap_or(TraceAction::Allow);
        let allowed = action != TraceAction::Deny;
        match &mut event {
            TraceEvent::FileRead { succeeded, .. }
            | TraceEvent::FileWrite { succeeded, .. }
            | TraceEvent::FileDelete { succeeded, .. } => {
                *succeeded = allowed;
            }
            _ => {}
        }
        if let Ok(mut guard) = state.lock() {
            guard.record(event);
        }
        let reply: [u8; 1] = [if allowed { b'A' } else { b'D' }];
        let mut written: u32 = 0;
        unsafe {
            WriteFile(pipe, reply.as_ptr(), 1, &mut written, std::ptr::null_mut());
        }
    } else if let Ok(mut guard) = state.lock() {
        guard.record(event);
    }
}

fn handle_pipe_client(
    pipe_raw: isize,
    state: Arc<Mutex<TracerState>>,
    hook: Option<DecisionHook>,
    active_clients: Arc<AtomicUsize>,
) {
    let pipe = pipe_raw as HANDLE;
    let mut chunk = vec![0u8; 8192];
    let mut pending = Vec::<u8>::new();

    loop {
        let mut read_bytes: u32 = 0;
        let ok = unsafe {
            ReadFile(
                pipe,
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                &mut read_bytes,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE || read_bytes == 0 {
                break;
            }
            break;
        }
        if read_bytes == 0 {
            break;
        }
        pending.extend_from_slice(&chunk[..read_bytes as usize]);
        while let Some(pos) = pending.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = pending.drain(..=pos).collect();
            let line = String::from_utf8_lossy(&line_bytes);
            process_line(&line, pipe, &state, hook.as_ref());
        }
    }

    if !pending.is_empty() {
        let line = String::from_utf8_lossy(&pending);
        process_line(&line, pipe, &state, hook.as_ref());
    }

    unsafe {
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
    active_clients.fetch_sub(1, Ordering::AcqRel);
}

fn wake_pipe_server(pipe_wide: &[u16]) {
    unsafe {
        let h = CreateFileW(
            pipe_wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        );
        if !h.is_null() && h != INVALID_HANDLE_VALUE {
            CloseHandle(h);
        }
    }
}

impl Tracer for WindowsShimTracer {
    fn name(&self) -> &'static str {
        "win-shim"
    }

    fn run(&mut self, config: &TracerConfig) -> Result<TraceSummary, TracerError> {
        if config.command.is_empty() {
            return Err(TracerError::EmptyCommand);
        }

        let hook_dll = locate_hook_dll()?;
        let nonce = PIPE_NONCE.fetch_add(1, Ordering::Relaxed);
        let pipe_name = format!(r"\\.\pipe\tattle-{}-{nonce}", std::process::id());
        let pipe_wide = to_wide_null(&pipe_name);

        // Create the first pipe instance before starting the accept thread or child.
        let initial_pipe = create_pipe_instance(&pipe_wide)?;

        let state = Arc::new(Mutex::new(TracerState::new()));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let active_clients = Arc::new(AtomicUsize::new(0));
        let client_handles = Arc::new(Mutex::new(Vec::<thread::JoinHandle<()>>::new()));

        let accept_state = Arc::clone(&state);
        let accept_stop = Arc::clone(&stop_flag);
        let accept_pipe_wide = pipe_wide.clone();
        let accept_hook = config.decision_hook.clone();
        let accept_active = Arc::clone(&active_clients);
        let accept_clients = Arc::clone(&client_handles);
        let initial_raw = initial_pipe as isize;

        let accept_thread = thread::spawn(move || {
            let mut current_pipe = initial_raw as HANDLE;
            loop {
                let ok = unsafe { ConnectNamedPipe(current_pipe, std::ptr::null_mut()) };
                let connected = ok != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;

                if accept_stop.load(Ordering::Acquire) {
                    unsafe {
                        if connected {
                            DisconnectNamedPipe(current_pipe);
                        }
                        CloseHandle(current_pipe);
                    }
                    break;
                }

                if connected {
                    accept_active.fetch_add(1, Ordering::AcqRel);
                    let c_state = Arc::clone(&accept_state);
                    let c_hook = accept_hook.clone();
                    let c_active = Arc::clone(&accept_active);
                    let raw = current_pipe as isize;
                    let handle = thread::spawn(move || {
                        handle_pipe_client(raw, c_state, c_hook, c_active);
                    });
                    if let Ok(mut list) = accept_clients.lock() {
                        list.push(handle);
                    }
                } else {
                    unsafe {
                        CloseHandle(current_pipe);
                    }
                }

                if accept_stop.load(Ordering::Acquire) {
                    break;
                }

                match create_pipe_instance(&accept_pipe_wide) {
                    Ok(next) => current_pipe = next,
                    Err(_) => break,
                }
            }
        });

        let (env_block, captured_env_keys) = build_child_env(config, &pipe_name, &hook_dll);
        let cmdline = build_command_line(&config.command);
        let mut cmdline_wide = to_wide_null(&cmdline);
        let cwd_wide = to_wide_null(&config.cwd.to_string_lossy());

        let job = create_kill_on_close_job();

        let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut proc_info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

        let created = unsafe {
            CreateProcessW(
                std::ptr::null(),
                cmdline_wide.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                env_block.as_ptr() as *const c_void,
                cwd_wide.as_ptr(),
                &startup,
                &mut proc_info,
            )
        };
        if created == 0 {
            let err = unsafe { GetLastError() };
            stop_flag.store(true, Ordering::Release);
            wake_pipe_server(&pipe_wide);
            let _ = accept_thread.join();
            return Err(TracerError::SpawnFailed(format!(
                "CreateProcessW failed for `{}` with Win32 error {err}",
                config.command[0]
            )));
        }

        let root_pid = proc_info.dwProcessId;
        let root_process = SafeHandle::new(proc_info.hProcess);
        let root_thread = SafeHandle::new(proc_info.hThread);

        if let Some(ref job_handle) = job {
            unsafe {
                AssignProcessToJobObject(job_handle.raw(), proc_info.hProcess);
            }
        }

        // Register root process and initial ExecEnv keys before resuming.
        {
            let comm = Path::new(&config.command[0])
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| config.command[0].clone());
            if let Ok(mut guard) = state.lock() {
                guard.processes.insert(
                    root_pid,
                    ProcessInfo {
                        pid: root_pid,
                        ppid: None,
                        comm,
                        argv: config.command.clone(),
                        context_label: None,
                    },
                );
                for key in captured_env_keys {
                    guard.record(TraceEvent::EnvAccess {
                        pid: root_pid,
                        key,
                        source: EnvAccessSource::ExecEnv,
                    });
                }
            }
        }

        if let Err(err) = inject_hook_dll(proc_info.hProcess, &hook_dll) {
            // Job object closes on drop and terminates the suspended child cleanly.
            stop_flag.store(true, Ordering::Release);
            wake_pipe_server(&pipe_wide);
            let _ = accept_thread.join();
            return Err(err);
        }

        unsafe {
            ResumeThread(proc_info.hThread);
            WaitForSingleObject(proc_info.hProcess, INFINITE);
        }

        let mut exit_code_u32: u32 = 0;
        unsafe {
            GetExitCodeProcess(proc_info.hProcess, &mut exit_code_u32);
        }
        let exit_code = exit_code_u32 as i32;

        // Briefly drain pipe threads from already-exited child processes before killing orphans.
        let drain_start = Instant::now();
        while active_clients.load(Ordering::Acquire) > 0
            && drain_start.elapsed() < PIPE_DRAIN_MAX_WAIT
        {
            thread::sleep(Duration::from_millis(10));
        }

        // Closing the Job Object kills any lingering descendant processes holding the pipe open.
        drop(job);
        drop(root_thread);
        drop(root_process);

        stop_flag.store(true, Ordering::Release);
        wake_pipe_server(&pipe_wide);
        let _ = accept_thread.join();

        if let Ok(mut list) = client_handles.lock() {
            for handle in list.drain(..) {
                let _ = handle.join();
            }
        }

        let mut guard = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.record(TraceEvent::ProcessExit {
            pid: root_pid,
            exit_code: Some(exit_code),
            signal: None,
        });

        let child_process_count = guard
            .processes
            .keys()
            .filter(|&&pid| pid != root_pid)
            .count();
        Ok(TraceSummary {
            root_pid,
            command: config.command.clone(),
            child_process_count,
            exit_code,
            events: std::mem::take(&mut guard.events),
            processes: std::mem::take(&mut guard.processes),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_windows_command_line_arguments() {
        let args = vec![
            "python".to_string(),
            r"C:\My Scripts\run test.py".to_string(),
            r#"say "hi""#.to_string(),
            r"C:\trailing\".to_string(),
            r"C:\trailing dir\".to_string(),
            "".to_string(),
        ];
        assert_eq!(
            build_command_line(&args),
            r#"python "C:\My Scripts\run test.py" "say \"hi\"" C:\trailing\ "C:\trailing dir\\" """#
        );
    }

    #[test]
    fn wildcard_matching_is_case_insensitive() {
        assert!(wildcard_match_ci("*_SECRET*", "aws_secret_access_key"));
        assert!(wildcard_match_ci("AWS_*", "AWS_REGION"));
        assert!(!wildcard_match_ci("NPM_TOKEN", "PATH"));
    }
}

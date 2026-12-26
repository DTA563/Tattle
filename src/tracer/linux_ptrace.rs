use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::io::IoSliceMut;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::Instant;

use nix::errno::Errno;
use nix::sys::ptrace::{self, AddressType, Event, Options};
use nix::sys::signal::Signal;
use nix::sys::uio::{process_vm_readv, RemoteIoVec};
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::Pid;

use crate::dns::{load_system_resolvers, DnsCache};
use crate::events::{NetProto, ProcessInfo, RecordedEvent, TraceEvent, TraceSummary};
use crate::normalizer::normalize_lexical_path;
use crate::tracer::{Tracer, TracerConfig, TracerError};

const PAGE_SIZE: usize = 4096;
const MAX_PATH_BYTES: usize = 4096;
const MAX_ARGV_COUNT: usize = 64;
const MAX_ARG_BYTES: usize = 1024;
const MAX_ENV_SCAN: usize = 256;
const MAX_ENV_BYTES: usize = 1024;
const MAX_DNS_PACKET_BYTES: usize = 4096;
const DNS_PORT: u16 = 53;

struct DnsTracker {
    cache: DnsCache,
    resolvers: HashSet<IpAddr>,
    dns_fds: HashSet<(u32, i32)>,
    enabled: bool,
}

impl DnsTracker {
    fn new(enabled: bool) -> Self {
        Self {
            cache: if enabled {
                DnsCache::from_system_hosts()
            } else {
                DnsCache::new()
            },
            resolvers: if enabled {
                load_system_resolvers()
            } else {
                HashSet::new()
            },
            dns_fds: HashSet::new(),
            enabled,
        }
    }

    fn is_system_dns_endpoint(&self, ip: &IpAddr, port: u16) -> bool {
        self.enabled && port == DNS_PORT && (ip.is_loopback() || self.resolvers.contains(ip))
    }

    fn ingest<F>(&mut self, tgid: u32, payload: &[u8], record: &mut F)
    where
        F: FnMut(TraceEvent),
    {
        if !self.enabled || payload.len() <= 12 {
            return;
        }
        for (hostname, resolved_ips) in self.cache.ingest_packet(payload) {
            record(TraceEvent::DnsLookup {
                pid: tgid,
                hostname,
                resolved_ips,
            });
        }
    }
}

#[derive(Debug)]
struct ThreadState {
    tgid: u32,
    in_syscall: bool,
    pending: Option<PendingSyscall>,
}

#[derive(Debug)]
enum PendingSyscall {
    Open {
        path: PathBuf,
        is_read: bool,
        is_write: bool,
        created: bool,
    },
    Unlink {
        path: PathBuf,
    },
    Exec {
        executable: PathBuf,
        argv: Vec<String>,
        context_label: Option<String>,
    },
    Connect,
    Close {
        fd: i32,
    },
    RecvBuf {
        fd: i32,
        buf_ptr: usize,
        src_addr_ptr: usize,
        src_addrlen_ptr: usize,
    },
    RecvMsg {
        fd: i32,
        msghdr_ptr: usize,
    },
    RecvMmsg {
        fd: i32,
        mmsghdr_ptr: usize,
    },
}

pub struct LinuxPtraceTracer;

impl LinuxPtraceTracer {
    pub fn new() -> Self {
        Self
    }
}

impl Default for LinuxPtraceTracer {
    fn default() -> Self {
        Self::new()
    }
}

impl Tracer for LinuxPtraceTracer {
    fn name(&self) -> &'static str {
        "ptrace"
    }

    #[cfg(target_arch = "x86_64")]
    fn run(&mut self, config: &TracerConfig) -> Result<TraceSummary, TracerError> {
        run_x86_64(config)
    }

    #[cfg(not(target_arch = "x86_64"))]
    fn run(&mut self, _config: &TracerConfig) -> Result<TraceSummary, TracerError> {
        Err(TracerError::UnsupportedPlatform(
            "Linux ptrace tracer currently supports x86_64 only",
        ))
    }
}

#[cfg(target_arch = "x86_64")]
fn run_x86_64(config: &TracerConfig) -> Result<TraceSummary, TracerError> {
    if config.command.is_empty() {
        return Err(TracerError::EmptyCommand);
    }

    // Pre-allocate all CStrings and pointer arrays before fork() for async-signal safety.
    let prog = CString::new(config.command[0].as_str())
        .map_err(|e| TracerError::SpawnFailed(format!("invalid executable name: {e}")))?;
    let c_args: Vec<CString> = config
        .command
        .iter()
        .map(|arg| {
            CString::new(arg.as_str())
                .map_err(|e| TracerError::SpawnFailed(format!("invalid argument: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut argv_ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(ptr::null());

    let cwd_cstr = CString::new(config.cwd.as_os_str().as_bytes())
        .map_err(|e| TracerError::SpawnFailed(format!("invalid cwd: {e}")))?;

    // SAFETY: fork() is executed before spawning background threads in this process,
    // and the child only calls async-signal-safe libc routines before execvp/_exit.
    let child_pid = unsafe { libc::fork() };
    if child_pid < 0 {
        return Err(TracerError::SpawnFailed(format!(
            "fork failed: {}",
            Errno::last()
        )));
    }

    if child_pid == 0 {
        unsafe {
            let _ = libc::chdir(cwd_cstr.as_ptr());
            if libc::ptrace(
                libc::PTRACE_TRACEME,
                0,
                ptr::null_mut::<libc::c_void>(),
                ptr::null_mut::<libc::c_void>(),
            ) != 0
            {
                libc::_exit(126);
            }
            libc::raise(libc::SIGSTOP);
            libc::execvp(prog.as_ptr(), argv_ptrs.as_ptr());
            libc::_exit(127);
        }
    }

    let root_pid = Pid::from_raw(child_pid);
    let root_pid_u32 = child_pid as u32;
    let start_time = Instant::now();

    let ptrace_opts = Options::PTRACE_O_TRACESYSGOOD
        | Options::PTRACE_O_TRACEFORK
        | Options::PTRACE_O_TRACEVFORK
        | Options::PTRACE_O_TRACECLONE
        | Options::PTRACE_O_TRACEEXEC
        | Options::PTRACE_O_EXITKILL;

    // Wait for the child's initial SIGSTOP before setting options.
    match waitpid(Some(root_pid), None) {
        Ok(WaitStatus::Stopped(_, _)) => {}
        Ok(WaitStatus::Exited(_, code)) => {
            return Err(TracerError::SpawnFailed(format!(
                "child exited prematurely with status {code}"
            )));
        }
        Ok(WaitStatus::Signaled(_, sig, _)) => {
            return Err(TracerError::SpawnFailed(format!(
                "child killed prematurely by signal {sig:?}"
            )));
        }
        Ok(status) => {
            return Err(TracerError::SpawnFailed(format!(
                "unexpected initial wait status: {status:?}"
            )));
        }
        Err(err) => {
            return Err(TracerError::SpawnFailed(format!(
                "initial waitpid failed: {err}"
            )));
        }
    }

    ptrace::setoptions(root_pid, ptrace_opts)
        .map_err(|e| TracerError::TracingFailed(format!("ptrace setoptions failed: {e}")))?;

    let mut threads: HashMap<Pid, ThreadState> = HashMap::new();
    threads.insert(
        root_pid,
        ThreadState {
            tgid: root_pid_u32,
            in_syscall: false,
            pending: None,
        },
    );

    let mut expected_initial_stop: HashSet<Pid> = HashSet::new();
    let mut saw_early_initial_stop: HashSet<Pid> = HashSet::new();
    let mut processes: BTreeMap<u32, ProcessInfo> = BTreeMap::new();
    let root_comm = Path::new(&config.command[0])
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| config.command[0].clone());
    processes.insert(
        root_pid_u32,
        ProcessInfo {
            pid: root_pid_u32,
            ppid: None,
            comm: root_comm,
            argv: config.command.clone(),
            context_label: None,
        },
    );

    let mut events: Vec<RecordedEvent> = Vec::new();
    let mut next_seq: u64 = 0;
    let mut root_exit_code: Option<i32> = None;

    let mut record = |event: TraceEvent| {
        let timestamp_ms = start_time.elapsed().as_millis() as u64;
        events.push(RecordedEvent {
            seq: next_seq,
            timestamp_ms,
            event,
        });
        next_seq += 1;
    };

    if let Err(err) = ptrace::syscall(root_pid, None) {
        return Err(TracerError::TracingFailed(format!(
            "failed to resume root process: {err}"
        )));
    }

    let mut pending_clone_parent_is_thread: HashMap<Pid, bool> = HashMap::new();
    let mut dns_tracker = DnsTracker::new(config.capture_dns);

    while !threads.is_empty() {
        let status = match waitpid(Some(Pid::from_raw(-1)), Some(WaitPidFlag::__WALL)) {
            Ok(s) => s,
            Err(Errno::EINTR) => continue,
            Err(Errno::ECHILD) => break,
            Err(err) => {
                return Err(TracerError::TracingFailed(format!("waitpid failed: {err}")));
            }
        };

        match status {
            WaitStatus::PtraceSyscall(pid) => {
                let state = threads.entry(pid).or_insert(ThreadState {
                    tgid: pid.as_raw() as u32,
                    in_syscall: false,
                    pending: None,
                });

                match ptrace::getregs(pid) {
                    Ok(regs) => {
                        if !state.in_syscall {
                            state.in_syscall = true;
                            let is_thread_clone = handle_syscall_enter(
                                pid,
                                state,
                                &regs,
                                &config.cwd,
                                &mut dns_tracker,
                                &mut record,
                            );
                            if let Some(is_thread) = is_thread_clone {
                                pending_clone_parent_is_thread.insert(pid, is_thread);
                            }
                        } else {
                            state.in_syscall = false;
                            handle_syscall_exit(
                                pid,
                                state,
                                &regs,
                                &mut processes,
                                &mut dns_tracker,
                                &mut record,
                            );
                            pending_clone_parent_is_thread.remove(&pid);
                        }
                    }
                    Err(Errno::ESRCH) => {
                        threads.remove(&pid);
                        continue;
                    }
                    Err(_) => {}
                }

                resume_syscall(pid, None, &mut threads);
            }
            WaitStatus::PtraceEvent(pid, _sig, event) => {
                let is_spawn_event = event == Event::PTRACE_EVENT_FORK as i32
                    || event == Event::PTRACE_EVENT_VFORK as i32
                    || event == Event::PTRACE_EVENT_CLONE as i32;

                if is_spawn_event {
                    let parent_tgid = threads
                        .get(&pid)
                        .map(|t| t.tgid)
                        .unwrap_or(pid.as_raw() as u32);
                    if let Ok(new_tid_raw) = ptrace::getevent(pid) {
                        let new_pid = Pid::from_raw(new_tid_raw as i32);
                        let is_thread = event == Event::PTRACE_EVENT_CLONE as i32
                            && pending_clone_parent_is_thread
                                .get(&pid)
                                .copied()
                                .unwrap_or(false);
                        let child_tgid = if is_thread {
                            parent_tgid
                        } else {
                            new_pid.as_raw() as u32
                        };

                        threads
                            .entry(new_pid)
                            .and_modify(|t| t.tgid = child_tgid)
                            .or_insert(ThreadState {
                                tgid: child_tgid,
                                in_syscall: false,
                                pending: None,
                            });
                        if !saw_early_initial_stop.remove(&new_pid) {
                            expected_initial_stop.insert(new_pid);
                        }

                        if !is_thread {
                            let parent_info = processes.get(&parent_tgid).cloned();
                            processes.entry(child_tgid).or_insert_with(|| ProcessInfo {
                                pid: child_tgid,
                                ppid: Some(parent_tgid),
                                comm: parent_info
                                    .as_ref()
                                    .map(|p| p.comm.clone())
                                    .unwrap_or_else(|| "child".to_string()),
                                argv: parent_info
                                    .as_ref()
                                    .map(|p| p.argv.clone())
                                    .unwrap_or_default(),
                                context_label: parent_info.and_then(|p| p.context_label),
                            });
                        }
                    }
                }
                // Do NOT flip in_syscall on PTRACE_EVENT_EXEC or fork/clone events.
                resume_syscall(pid, None, &mut threads);
            }
            WaitStatus::Stopped(pid, sig) => {
                // Handle out-of-order initial SIGSTOP for newly cloned/forked children.
                let unseen = !threads.contains_key(&pid);
                let is_initial = expected_initial_stop.remove(&pid) || unseen;
                if is_initial && sig == Signal::SIGSTOP {
                    if unseen {
                        saw_early_initial_stop.insert(pid);
                    }
                    threads.entry(pid).or_insert(ThreadState {
                        tgid: pid.as_raw() as u32,
                        in_syscall: false,
                        pending: None,
                    });
                    let _ = ptrace::setoptions(pid, ptrace_opts);
                    resume_syscall(pid, None, &mut threads);
                } else if sig == Signal::SIGTRAP {
                    resume_syscall(pid, None, &mut threads);
                } else {
                    // Forward all other signals (SIGCHLD, SIGPIPE, SIGALRM, SIGINT, etc.)
                    // so multi-process trees and shells never deadlock.
                    resume_syscall(pid, Some(sig), &mut threads);
                }
            }
            WaitStatus::Exited(pid, code) => {
                let tgid = threads.remove(&pid).map(|t| t.tgid);
                expected_initial_stop.remove(&pid);
                if pid == root_pid {
                    root_exit_code = Some(code);
                }
                if tgid == Some(pid.as_raw() as u32) {
                    record(TraceEvent::ProcessExit {
                        pid: pid.as_raw() as u32,
                        exit_code: Some(code),
                        signal: None,
                    });
                }
            }
            WaitStatus::Signaled(pid, sig, _core) => {
                let tgid = threads.remove(&pid).map(|t| t.tgid);
                expected_initial_stop.remove(&pid);
                if pid == root_pid {
                    root_exit_code = Some(128 + sig as i32);
                }
                if tgid == Some(pid.as_raw() as u32) {
                    record(TraceEvent::ProcessExit {
                        pid: pid.as_raw() as u32,
                        exit_code: None,
                        signal: Some(sig as i32),
                    });
                }
            }
            WaitStatus::Continued(pid) => {
                resume_syscall(pid, None, &mut threads);
            }
            WaitStatus::StillAlive => {}
        }
    }

    let child_process_count = processes.keys().filter(|pid| **pid != root_pid_u32).count();

    // Retroactively enrich any NetConnect event whose IP resolved concurrently.
    if dns_tracker.enabled {
        for recorded in &mut events {
            if let TraceEvent::NetConnect { ip, hostname, .. } = &mut recorded.event {
                if hostname.is_none() {
                    if let Some(resolved) = dns_tracker.cache.lookup(ip) {
                        *hostname = Some(resolved.to_string());
                    }
                }
            }
        }
    }

    Ok(TraceSummary {
        root_pid: root_pid_u32,
        command: config.command.clone(),
        child_process_count,
        exit_code: root_exit_code.unwrap_or(0),
        events,
        processes,
    })
}

#[cfg(target_arch = "x86_64")]
fn resume_syscall(pid: Pid, sig: Option<Signal>, threads: &mut HashMap<Pid, ThreadState>) {
    match ptrace::syscall(pid, sig) {
        Ok(()) => {}
        Err(Errno::ESRCH) => {
            threads.remove(&pid);
        }
        Err(_) => {}
    }
}

#[cfg(target_arch = "x86_64")]
fn handle_syscall_enter<F>(
    pid: Pid,
    state: &mut ThreadState,
    regs: &libc::user_regs_struct,
    fallback_cwd: &Path,
    dns: &mut DnsTracker,
    record: &mut F,
) -> Option<bool>
where
    F: FnMut(TraceEvent),
{
    let nr = regs.orig_rax as i64;
    state.pending = None;

    match nr {
        libc::SYS_clone => {
            let flags = regs.rdi as libc::c_int;
            return Some((flags & libc::CLONE_THREAD) != 0);
        }
        libc::SYS_clone3 => {
            let args_ptr = regs.rdi as usize;
            if args_ptr != 0 {
                if let Some(bytes) = read_tracee_bytes(pid, args_ptr, 8) {
                    let flags = u64::from_ne_bytes(bytes.try_into().unwrap_or([0; 8]));
                    return Some((flags & (libc::CLONE_THREAD as u64)) != 0);
                }
            }
            return Some(false);
        }
        libc::SYS_open => {
            if let Some(raw_path) = read_tracee_cstring(pid, regs.rdi as usize, MAX_PATH_BYTES) {
                let flags = regs.rsi as libc::c_int;
                let path = resolve_tracee_path(pid, libc::AT_FDCWD, &raw_path, fallback_cwd);
                state.pending = Some(classify_open(path, flags));
            }
        }
        libc::SYS_openat => {
            if let Some(raw_path) = read_tracee_cstring(pid, regs.rsi as usize, MAX_PATH_BYTES) {
                let dirfd = regs.rdi as i32;
                let flags = regs.rdx as libc::c_int;
                let path = resolve_tracee_path(pid, dirfd, &raw_path, fallback_cwd);
                state.pending = Some(classify_open(path, flags));
            }
        }
        libc::SYS_openat2 => {
            if let Some(raw_path) = read_tracee_cstring(pid, regs.rsi as usize, MAX_PATH_BYTES) {
                let dirfd = regs.rdi as i32;
                let how_ptr = regs.rdx as usize;
                let flags = read_tracee_bytes(pid, how_ptr, 8)
                    .and_then(|b| b.try_into().ok())
                    .map(|arr| u64::from_ne_bytes(arr) as libc::c_int)
                    .unwrap_or(0);
                let path = resolve_tracee_path(pid, dirfd, &raw_path, fallback_cwd);
                state.pending = Some(classify_open(path, flags));
            }
        }
        libc::SYS_creat => {
            if let Some(raw_path) = read_tracee_cstring(pid, regs.rdi as usize, MAX_PATH_BYTES) {
                let path = resolve_tracee_path(pid, libc::AT_FDCWD, &raw_path, fallback_cwd);
                state.pending = Some(PendingSyscall::Open {
                    path,
                    is_read: false,
                    is_write: true,
                    created: true,
                });
            }
        }
        libc::SYS_unlink => {
            if let Some(raw_path) = read_tracee_cstring(pid, regs.rdi as usize, MAX_PATH_BYTES) {
                let path = resolve_tracee_path(pid, libc::AT_FDCWD, &raw_path, fallback_cwd);
                state.pending = Some(PendingSyscall::Unlink { path });
            }
        }
        libc::SYS_unlinkat => {
            if let Some(raw_path) = read_tracee_cstring(pid, regs.rsi as usize, MAX_PATH_BYTES) {
                let dirfd = regs.rdi as i32;
                let path = resolve_tracee_path(pid, dirfd, &raw_path, fallback_cwd);
                state.pending = Some(PendingSyscall::Unlink { path });
            }
        }
        libc::SYS_connect => {
            let fd = regs.rdi as i32;
            let addr_ptr = regs.rsi as usize;
            let addr_len = (regs.rdx as usize).min(128);
            if let Some((ip, port)) = read_sockaddr_ip_port(pid, addr_ptr, addr_len) {
                if port == DNS_PORT && dns.enabled {
                    dns.dns_fds.insert((state.tgid, fd));
                }
                if port != 0 && !dns.is_system_dns_endpoint(&ip, port) {
                    let hostname = dns.cache.lookup(&ip).map(str::to_string);
                    record(TraceEvent::NetConnect {
                        pid: state.tgid,
                        ip,
                        port,
                        proto: NetProto::Tcp,
                        hostname,
                    });
                }
            }
            state.pending = Some(PendingSyscall::Connect);
        }
        libc::SYS_sendto => {
            if dns.enabled {
                let fd = regs.rdi as i32;
                let dest_ptr = regs.r8 as usize;
                let dest_len = (regs.r9 as usize).min(128);
                if let Some((_ip, DNS_PORT)) = read_sockaddr_ip_port(pid, dest_ptr, dest_len) {
                    dns.dns_fds.insert((state.tgid, fd));
                }
            }
        }
        libc::SYS_sendmsg => {
            if dns.enabled {
                let fd = regs.rdi as i32;
                let msghdr_ptr = regs.rsi as usize;
                if msghdr_targets_dns_port(pid, msghdr_ptr) {
                    dns.dns_fds.insert((state.tgid, fd));
                }
            }
        }
        libc::SYS_sendmmsg => {
            if dns.enabled {
                let fd = regs.rdi as i32;
                let mmsghdr_ptr = regs.rsi as usize;
                let vlen = (regs.rdx as usize).min(8);
                let stride = std::mem::size_of::<libc::mmsghdr>();
                for i in 0..vlen {
                    if msghdr_targets_dns_port(pid, mmsghdr_ptr + i * stride) {
                        dns.dns_fds.insert((state.tgid, fd));
                        break;
                    }
                }
            }
        }
        libc::SYS_recvfrom => {
            if dns.enabled {
                state.pending = Some(PendingSyscall::RecvBuf {
                    fd: regs.rdi as i32,
                    buf_ptr: regs.rsi as usize,
                    src_addr_ptr: regs.r8 as usize,
                    src_addrlen_ptr: regs.r9 as usize,
                });
            }
        }
        libc::SYS_read => {
            if dns.enabled {
                let fd = regs.rdi as i32;
                if dns.dns_fds.contains(&(state.tgid, fd)) {
                    state.pending = Some(PendingSyscall::RecvBuf {
                        fd,
                        buf_ptr: regs.rsi as usize,
                        src_addr_ptr: 0,
                        src_addrlen_ptr: 0,
                    });
                }
            }
        }
        libc::SYS_recvmsg => {
            if dns.enabled {
                state.pending = Some(PendingSyscall::RecvMsg {
                    fd: regs.rdi as i32,
                    msghdr_ptr: regs.rsi as usize,
                });
            }
        }
        libc::SYS_recvmmsg => {
            if dns.enabled {
                state.pending = Some(PendingSyscall::RecvMmsg {
                    fd: regs.rdi as i32,
                    mmsghdr_ptr: regs.rsi as usize,
                });
            }
        }
        libc::SYS_close => {
            if dns.enabled {
                let fd = regs.rdi as i32;
                if dns.dns_fds.contains(&(state.tgid, fd)) {
                    state.pending = Some(PendingSyscall::Close { fd });
                }
            }
        }
        libc::SYS_execve => {
            if let Some(raw_path) = read_tracee_cstring(pid, regs.rdi as usize, MAX_PATH_BYTES) {
                let executable = resolve_tracee_path(pid, libc::AT_FDCWD, &raw_path, fallback_cwd);
                let argv = read_string_array(pid, regs.rsi as usize, MAX_ARGV_COUNT, MAX_ARG_BYTES);
                let context_label = extract_npm_context(pid, regs.rdx as usize);
                state.pending = Some(PendingSyscall::Exec {
                    executable,
                    argv,
                    context_label,
                });
            }
        }
        libc::SYS_execveat => {
            if let Some(raw_path) = read_tracee_cstring(pid, regs.rsi as usize, MAX_PATH_BYTES) {
                let dirfd = regs.rdi as i32;
                let executable = resolve_tracee_path(pid, dirfd, &raw_path, fallback_cwd);
                let argv = read_string_array(pid, regs.rdx as usize, MAX_ARGV_COUNT, MAX_ARG_BYTES);
                let context_label = extract_npm_context(pid, regs.r10 as usize);
                state.pending = Some(PendingSyscall::Exec {
                    executable,
                    argv,
                    context_label,
                });
            }
        }
        _ => {}
    }

    None
}

#[cfg(target_arch = "x86_64")]
fn handle_syscall_exit<F>(
    pid: Pid,
    state: &mut ThreadState,
    regs: &libc::user_regs_struct,
    processes: &mut BTreeMap<u32, ProcessInfo>,
    dns: &mut DnsTracker,
    record: &mut F,
) where
    F: FnMut(TraceEvent),
{
    let Some(pending) = state.pending.take() else {
        return;
    };
    let ret = regs.rax as isize;

    match pending {
        PendingSyscall::Open {
            path,
            is_read,
            is_write,
            created,
        } => {
            let succeeded = ret >= 0;
            if is_write {
                record(TraceEvent::FileWrite {
                    pid: state.tgid,
                    path: path.clone(),
                    created,
                    succeeded,
                });
            }
            if is_read {
                record(TraceEvent::FileRead {
                    pid: state.tgid,
                    path,
                    succeeded,
                });
            }
        }
        PendingSyscall::Unlink { path } => {
            record(TraceEvent::FileDelete {
                pid: state.tgid,
                path,
                succeeded: ret >= 0,
            });
        }
        PendingSyscall::Exec {
            executable,
            argv,
            context_label,
        } => {
            if ret == 0 {
                let tgid = state.tgid;
                let prev_ppid = processes.get(&tgid).and_then(|p| p.ppid);
                let comm = executable
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| executable.to_string_lossy().into_owned());
                processes.insert(
                    tgid,
                    ProcessInfo {
                        pid: tgid,
                        ppid: prev_ppid,
                        comm,
                        argv: argv.clone(),
                        context_label: context_label.clone(),
                    },
                );
                record(TraceEvent::ProcessSpawn {
                    pid: tgid,
                    ppid: prev_ppid.unwrap_or(0),
                    executable,
                    argv,
                    context_label,
                });
            }
        }
        PendingSyscall::Connect => {}
        PendingSyscall::Close { fd } => {
            if ret == 0 {
                dns.dns_fds.remove(&(state.tgid, fd));
            }
        }
        PendingSyscall::RecvBuf {
            fd,
            buf_ptr,
            src_addr_ptr,
            src_addrlen_ptr,
        } => {
            if ret > 12 {
                let from_dns_fd = dns.dns_fds.contains(&(state.tgid, fd));
                let from_port_53 = src_addr_ptr != 0
                    && src_addrlen_ptr != 0
                    && read_socklen_addr(pid, src_addr_ptr, src_addrlen_ptr)
                        .map(|(_, port)| port == DNS_PORT)
                        .unwrap_or(false);
                if from_dns_fd || from_port_53 {
                    let read_len = (ret as usize).min(MAX_DNS_PACKET_BYTES);
                    if let Some(payload) = read_tracee_bytes(pid, buf_ptr, read_len) {
                        dns.ingest(state.tgid, &payload, record);
                    }
                }
            }
        }
        PendingSyscall::RecvMsg { fd, msghdr_ptr } => {
            if ret > 12 {
                let is_dns = dns.dns_fds.contains(&(state.tgid, fd))
                    || msghdr_targets_dns_port(pid, msghdr_ptr);
                if is_dns {
                    if let Some(payload) = read_msghdr_first_iov(pid, msghdr_ptr, ret as usize) {
                        dns.ingest(state.tgid, &payload, record);
                    }
                }
            }
        }
        PendingSyscall::RecvMmsg { fd, mmsghdr_ptr } => {
            if ret > 0 {
                let count = (ret as usize).min(8);
                let stride = std::mem::size_of::<libc::mmsghdr>();
                let known_dns = dns.dns_fds.contains(&(state.tgid, fd));
                for i in 0..count {
                    let entry_ptr = mmsghdr_ptr + i * stride;
                    if let Some(msg_len) = read_mmsghdr_len(pid, entry_ptr) {
                        if msg_len > 12 && (known_dns || msghdr_targets_dns_port(pid, entry_ptr)) {
                            if let Some(payload) = read_msghdr_first_iov(pid, entry_ptr, msg_len) {
                                dns.ingest(state.tgid, &payload, record);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn read_socklen_addr(pid: Pid, addr_ptr: usize, addrlen_ptr: usize) -> Option<(IpAddr, u16)> {
    let len_bytes = read_tracee_bytes(pid, addrlen_ptr, std::mem::size_of::<u32>())?;
    let len = u32::from_ne_bytes(len_bytes.try_into().ok()?) as usize;
    read_sockaddr_ip_port(pid, addr_ptr, len.min(128))
}

#[cfg(target_arch = "x86_64")]
fn read_msghdr(pid: Pid, msghdr_ptr: usize) -> Option<libc::msghdr> {
    if msghdr_ptr == 0 {
        return None;
    }
    let size = std::mem::size_of::<libc::msghdr>();
    let bytes = read_tracee_bytes(pid, msghdr_ptr, size)?;
    if bytes.len() != size {
        return None;
    }
    // SAFETY: libc::msghdr is a plain C struct; we copy exact initialized bytes using read_unaligned.
    let hdr = unsafe { ptr::read_unaligned(bytes.as_ptr() as *const libc::msghdr) };
    Some(hdr)
}

#[cfg(target_arch = "x86_64")]
fn msghdr_targets_dns_port(pid: Pid, msghdr_ptr: usize) -> bool {
    let Some(hdr) = read_msghdr(pid, msghdr_ptr) else {
        return false;
    };
    let name_ptr = hdr.msg_name as usize;
    let name_len = (hdr.msg_namelen as usize).min(128);
    matches!(
        read_sockaddr_ip_port(pid, name_ptr, name_len),
        Some((_, DNS_PORT))
    )
}

#[cfg(target_arch = "x86_64")]
fn read_msghdr_first_iov(pid: Pid, msghdr_ptr: usize, max_bytes: usize) -> Option<Vec<u8>> {
    let hdr = read_msghdr(pid, msghdr_ptr)?;
    if hdr.msg_iov.is_null() || hdr.msg_iovlen == 0 {
        return None;
    }
    let iov_size = std::mem::size_of::<libc::iovec>();
    let iov_bytes = read_tracee_bytes(pid, hdr.msg_iov as usize, iov_size)?;
    if iov_bytes.len() != iov_size {
        return None;
    }
    // SAFETY: libc::iovec is a plain C struct; read_unaligned avoids alignment issues.
    let iov = unsafe { ptr::read_unaligned(iov_bytes.as_ptr() as *const libc::iovec) };
    let to_read = max_bytes.min(iov.iov_len).min(MAX_DNS_PACKET_BYTES);
    read_tracee_bytes(pid, iov.iov_base as usize, to_read)
}

#[cfg(target_arch = "x86_64")]
fn read_mmsghdr_len(pid: Pid, mmsghdr_ptr: usize) -> Option<usize> {
    if mmsghdr_ptr == 0 {
        return None;
    }
    let size = std::mem::size_of::<libc::mmsghdr>();
    let bytes = read_tracee_bytes(pid, mmsghdr_ptr, size)?;
    if bytes.len() != size {
        return None;
    }
    // SAFETY: libc::mmsghdr is a plain C struct; read_unaligned avoids alignment issues.
    let mhdr = unsafe { ptr::read_unaligned(bytes.as_ptr() as *const libc::mmsghdr) };
    Some(mhdr.msg_len as usize)
}

#[cfg(target_arch = "x86_64")]
fn classify_open(path: PathBuf, flags: libc::c_int) -> PendingSyscall {
    let accmode = flags & libc::O_ACCMODE;
    let created = (flags & libc::O_CREAT) != 0;
    let trunc = (flags & libc::O_TRUNC) != 0;
    let is_write = accmode == libc::O_WRONLY || accmode == libc::O_RDWR || created || trunc;
    let is_read = accmode == libc::O_RDONLY || accmode == libc::O_RDWR;
    PendingSyscall::Open {
        path,
        is_read,
        is_write,
        created,
    }
}

#[cfg(target_arch = "x86_64")]
fn resolve_tracee_path(pid: Pid, dirfd: i32, raw: &str, fallback_cwd: &Path) -> PathBuf {
    let raw_path = Path::new(raw);
    if raw_path.is_absolute() {
        return normalize_lexical_path(Path::new("/"), raw_path);
    }

    let base = if dirfd == libc::AT_FDCWD {
        std::fs::read_link(format!("/proc/{}/cwd", pid.as_raw()))
            .unwrap_or_else(|_| fallback_cwd.to_path_buf())
    } else {
        std::fs::read_link(format!("/proc/{}/fd/{dirfd}", pid.as_raw()))
            .unwrap_or_else(|_| fallback_cwd.to_path_buf())
    };

    normalize_lexical_path(&base, raw_path)
}

#[cfg(target_arch = "x86_64")]
fn extract_npm_context(pid: Pid, envp_addr: usize) -> Option<String> {
    if envp_addr == 0 {
        return None;
    }
    let env_entries = read_string_array(pid, envp_addr, MAX_ENV_SCAN, MAX_ENV_BYTES);
    let mut lifecycle: Option<String> = None;
    let mut pkg_name: Option<String> = None;

    for entry in env_entries {
        if let Some(val) = entry.strip_prefix("npm_lifecycle_event=") {
            lifecycle = Some(val.to_string());
        } else if let Some(val) = entry.strip_prefix("npm_package_name=") {
            pkg_name = Some(val.to_string());
        }
        if lifecycle.is_some() && pkg_name.is_some() {
            break;
        }
    }

    match (lifecycle, pkg_name) {
        (Some(ev), Some(pkg)) => Some(format!("{ev}: {pkg}")),
        (Some(ev), None) => Some(ev),
        _ => None,
    }
}

#[cfg(target_arch = "x86_64")]
fn read_sockaddr_ip_port(pid: Pid, addr: usize, addr_len: usize) -> Option<(IpAddr, u16)> {
    if addr == 0 || addr_len < 4 {
        return None;
    }
    let buf = read_tracee_bytes(pid, addr, addr_len)?;
    let family = u16::from_ne_bytes([buf[0], buf[1]]) as libc::c_int;

    match family {
        libc::AF_INET if buf.len() >= 8 => {
            let port = u16::from_be_bytes([buf[2], buf[3]]);
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            Some((IpAddr::V4(ip), port))
        }
        libc::AF_INET6 if buf.len() >= 24 => {
            let port = u16::from_be_bytes([buf[2], buf[3]]);
            let octets: [u8; 16] = buf[8..24].try_into().ok()?;
            let v6 = Ipv6Addr::from(octets);
            let ip = v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6));
            Some((ip, port))
        }
        _ => None,
    }
}

#[cfg(target_arch = "x86_64")]
fn read_string_array(pid: Pid, array_addr: usize, max_items: usize, max_len: usize) -> Vec<String> {
    if array_addr == 0 {
        return Vec::new();
    }
    let mut items = Vec::new();
    let ptr_size = std::mem::size_of::<usize>();

    for idx in 0..max_items {
        let Some(bytes) = read_tracee_bytes(pid, array_addr + idx * ptr_size, ptr_size) else {
            break;
        };
        let ptr_val = usize::from_ne_bytes(bytes.try_into().unwrap_or([0; 8]));
        if ptr_val == 0 {
            break;
        }
        if let Some(s) = read_tracee_cstring(pid, ptr_val, max_len) {
            items.push(s);
        }
    }

    items
}

/// Read up to `max_len` bytes of a NUL-terminated string from tracee memory without
/// crossing an unmapped page boundary inside a single `process_vm_readv` call.
#[cfg(target_arch = "x86_64")]
fn read_tracee_cstring(pid: Pid, addr: usize, max_len: usize) -> Option<String> {
    if addr == 0 || max_len == 0 {
        return None;
    }

    let mut out = Vec::new();
    let mut cur = addr;

    while out.len() < max_len {
        let page_rem = PAGE_SIZE - (cur & (PAGE_SIZE - 1));
        let to_read = (max_len - out.len()).min(page_rem);
        let chunk = read_tracee_bytes_single_page(pid, cur, to_read)?;

        if let Some(nul_pos) = chunk.iter().position(|&b| b == 0) {
            out.extend_from_slice(&chunk[..nul_pos]);
            break;
        }
        out.extend_from_slice(&chunk);
        cur = cur.checked_add(chunk.len())?;
    }

    out.push(0);
    CStr::from_bytes_with_nul(&out)
        .ok()
        .map(|s| s.to_string_lossy().into_owned())
}

#[cfg(target_arch = "x86_64")]
fn read_tracee_bytes(pid: Pid, addr: usize, len: usize) -> Option<Vec<u8>> {
    if addr == 0 || len == 0 {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    let mut cur = addr;
    let mut remaining = len;

    while remaining > 0 {
        let page_rem = PAGE_SIZE - (cur & (PAGE_SIZE - 1));
        let to_read = remaining.min(page_rem);
        let chunk = read_tracee_bytes_single_page(pid, cur, to_read)?;
        out.extend_from_slice(&chunk);
        cur = cur.checked_add(to_read)?;
        remaining -= to_read;
    }

    Some(out)
}

#[cfg(target_arch = "x86_64")]
fn read_tracee_bytes_single_page(pid: Pid, addr: usize, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let mut local = [IoSliceMut::new(&mut buf)];
    let remote = [RemoteIoVec { base: addr, len }];

    match process_vm_readv(pid, &mut local, &remote) {
        Ok(0) | Err(Errno::ENOSYS) | Err(Errno::EPERM) => read_tracee_bytes_ptrace(pid, addr, len),
        Ok(n) => {
            buf.truncate(n);
            Some(buf)
        }
        Err(_) => None,
    }
}

#[cfg(target_arch = "x86_64")]
fn read_tracee_bytes_ptrace(pid: Pid, addr: usize, len: usize) -> Option<Vec<u8>> {
    let word_size = std::mem::size_of::<libc::c_long>();
    let mut out = Vec::with_capacity(len);
    let mut offset = 0;

    while offset < len {
        let word = ptrace::read(pid, (addr + offset) as AddressType).ok()?;
        let bytes = word.to_ne_bytes();
        let take = (len - offset).min(word_size);
        out.extend_from_slice(&bytes[..take]);
        offset += take;
    }

    Some(out)
}

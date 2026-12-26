use std::mem::size_of;
use std::sync::atomic::{AtomicU64, Ordering};

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SUCCESS};
use windows_sys::Win32::System::Diagnostics::Etw::{
    ControlTraceW, StartTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, WNODE_FLAG_TRACED_GUID,
};

use crate::events::TraceSummary;
use crate::tracer::{Tracer, TracerConfig, TracerError};

static ETW_NONCE: AtomicU64 = AtomicU64::new(1);

pub struct WindowsEtwTracer;

impl WindowsEtwTracer {
    pub fn new() -> Self {
        Self
    }
}

impl Default for WindowsEtwTracer {
    fn default() -> Self {
        Self::new()
    }
}

impl Tracer for WindowsEtwTracer {
    fn name(&self) -> &'static str {
        "etw"
    }

    fn run(&mut self, config: &TracerConfig) -> Result<TraceSummary, TracerError> {
        if config.command.is_empty() {
            return Err(TracerError::EmptyCommand);
        }

        let nonce = ETW_NONCE.fetch_add(1, Ordering::Relaxed);
        let session_name = format!("TattleEtw-{}-{nonce}", std::process::id());
        let session_wide: Vec<u16> = session_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let props_size = size_of::<EVENT_TRACE_PROPERTIES>();
        let name_bytes = session_wide.len() * size_of::<u16>();
        let total_size = props_size + name_bytes;

        // Allocate aligned backing buffer for EVENT_TRACE_PROPERTIES + trailing session name.
        let mut buf = vec![0u64; total_size.div_ceil(size_of::<u64>())];
        let props_ptr = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;

        let mut trace_handle = CONTROLTRACE_HANDLE { Value: 0 };
        let status = unsafe {
            let props = &mut *props_ptr;
            props.Wnode.BufferSize = total_size as u32;
            props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
            props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
            props.LoggerNameOffset = props_size as u32;
            StartTraceW(&mut trace_handle, session_wide.as_ptr(), props_ptr)
        };

        if status == ERROR_ACCESS_DENIED {
            return Err(TracerError::TracingFailed(
                "Windows ETW backend requires Administrator privileges; omit --backend etw to use the default unprivileged hook tracer".to_string(),
            ));
        }

        if status == ERROR_SUCCESS {
            unsafe {
                ControlTraceW(
                    trace_handle,
                    session_wide.as_ptr(),
                    props_ptr,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            return Err(TracerError::TracingFailed(
                "ETW real-time trace session is available, but full syscall event gating is only provided by the default hook tracer; omit --backend etw to use win-shim".to_string(),
            ));
        }

        Err(TracerError::TracingFailed(format!(
            "StartTraceW failed with Win32 error code {status}; omit --backend etw to use the default unprivileged hook tracer"
        )))
    }
}

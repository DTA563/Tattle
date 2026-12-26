use crate::events::TraceSummary;
use crate::tracer::{Tracer, TracerConfig, TracerError};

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

    fn run(&mut self, _config: &TracerConfig) -> Result<TraceSummary, TracerError> {
        Err(TracerError::UnsupportedPlatform(
            "Windows ETW tracer pending implementation",
        ))
    }
}

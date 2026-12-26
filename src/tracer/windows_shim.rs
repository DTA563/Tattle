use crate::events::TraceSummary;
use crate::tracer::{Tracer, TracerConfig, TracerError};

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

impl Tracer for WindowsShimTracer {
    fn name(&self) -> &'static str {
        "win-shim"
    }

    fn run(&mut self, _config: &TracerConfig) -> Result<TraceSummary, TracerError> {
        Err(TracerError::UnsupportedPlatform(
            "Windows shim tracer pending implementation",
        ))
    }
}

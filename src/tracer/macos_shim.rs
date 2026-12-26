use crate::events::TraceSummary;
use crate::tracer::{Tracer, TracerConfig, TracerError};

pub struct MacOsShimTracer;

impl MacOsShimTracer {
    pub fn new() -> Self {
        Self
    }
}

impl Default for MacOsShimTracer {
    fn default() -> Self {
        Self::new()
    }
}

impl Tracer for MacOsShimTracer {
    fn name(&self) -> &'static str {
        "macos-shim"
    }

    fn run(&mut self, _config: &TracerConfig) -> Result<TraceSummary, TracerError> {
        Err(TracerError::UnsupportedPlatform(
            "macOS shim tracer pending implementation",
        ))
    }
}

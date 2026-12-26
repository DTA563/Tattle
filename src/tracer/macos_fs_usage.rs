use crate::events::TraceSummary;
use crate::tracer::{Tracer, TracerConfig, TracerError};

pub struct MacOsFsUsageTracer;

impl MacOsFsUsageTracer {
    pub fn new() -> Self {
        Self
    }
}

impl Default for MacOsFsUsageTracer {
    fn default() -> Self {
        Self::new()
    }
}

impl Tracer for MacOsFsUsageTracer {
    fn name(&self) -> &'static str {
        "fs-usage"
    }

    fn run(&mut self, _config: &TracerConfig) -> Result<TraceSummary, TracerError> {
        Err(TracerError::UnsupportedPlatform(
            "macOS fs_usage tracer pending implementation",
        ))
    }
}

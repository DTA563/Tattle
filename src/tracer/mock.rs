use std::collections::BTreeMap;

use crate::events::{ProcessInfo, RecordedEvent, TraceEvent, TraceSummary};
use crate::tracer::{Tracer, TracerConfig, TracerError};

/// Deterministic in-memory tracer used for cross-platform pipeline testing.
pub struct MockTracer {
    summary: TraceSummary,
}

impl MockTracer {
    pub fn new(summary: TraceSummary) -> Self {
        Self { summary }
    }

    pub fn from_events(
        command: Vec<String>,
        root_pid: u32,
        exit_code: i32,
        processes: BTreeMap<u32, ProcessInfo>,
        events: Vec<TraceEvent>,
    ) -> Self {
        let recorded = events
            .into_iter()
            .enumerate()
            .map(|(i, event)| RecordedEvent {
                seq: i as u64,
                timestamp_ms: i as u64,
                event,
            })
            .collect();
        let child_process_count = processes
            .keys()
            .filter(|pid| **pid != root_pid)
            .count();

        Self {
            summary: TraceSummary {
                root_pid,
                command,
                child_process_count,
                exit_code,
                events: recorded,
                processes,
            },
        }
    }
}

impl Tracer for MockTracer {
    fn name(&self) -> &'static str {
        "mock"
    }

    fn run(&mut self, config: &TracerConfig) -> Result<TraceSummary, TracerError> {
        if config.command.is_empty() {
            return Err(TracerError::EmptyCommand);
        }
        Ok(self.summary.clone())
    }
}

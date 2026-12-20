#![forbid(unsafe_code)]

//! Lock-free / atomic ring-buffer flight recorder (`std::trace`) exporting
//! Chrome Trace / Perfetto JSON and OTLP JSON.

use serde::{Deserialize, Serialize};
use serde_json::json;
use std::borrow::Cow;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TracePhase {
    Begin,
    End,
    Instant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceEvent {
    pub name: Cow<'static, str>,
    pub category: Cow<'static, str>,
    pub phase: TracePhase,
    pub ts_us: u64,
    pub tid: u64,
    pub alloc_bytes: Option<u64>,
}

/// Fixed-capacity ring-buffer flight recorder for low-overhead structured spans & allocations.
pub struct FlightRecorder {
    capacity: usize,
    origin: Instant,
    write_cursor: AtomicUsize,
    next_span_id: AtomicU64,
    slots: Vec<Mutex<Option<TraceEvent>>>,
}

impl FlightRecorder {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(16);
        let mut slots = Vec::with_capacity(cap);
        for _ in 0..cap {
            slots.push(Mutex::new(None));
        }
        Self {
            capacity: cap,
            origin: Instant::now(),
            write_cursor: AtomicUsize::new(0),
            next_span_id: AtomicU64::new(1),
            slots,
        }
    }

    fn now_us(&self) -> u64 {
        self.origin.elapsed().as_micros() as u64
    }

    fn push(&self, event: TraceEvent) {
        let idx = self.write_cursor.fetch_add(1, Ordering::Relaxed) % self.capacity;
        if let Ok(mut guard) = self.slots[idx].try_lock() {
            *guard = Some(event);
        }
    }

    pub fn begin_span(
        &self,
        name: impl Into<Cow<'static, str>>,
        category: impl Into<Cow<'static, str>>,
    ) -> u64 {
        let id = self.next_span_id.fetch_add(1, Ordering::Relaxed);
        self.push(TraceEvent {
            name: name.into(),
            category: category.into(),
            phase: TracePhase::Begin,
            ts_us: self.now_us(),
            tid: 1,
            alloc_bytes: None,
        });
        id
    }

    pub fn end_span(
        &self,
        name: impl Into<Cow<'static, str>>,
        category: impl Into<Cow<'static, str>>,
    ) {
        self.push(TraceEvent {
            name: name.into(),
            category: category.into(),
            phase: TracePhase::End,
            ts_us: self.now_us(),
            tid: 1,
            alloc_bytes: None,
        });
    }

    pub fn record_alloc(&self, label: impl Into<Cow<'static, str>>, bytes: u64) {
        self.push(TraceEvent {
            name: label.into(),
            category: Cow::Borrowed("alloc"),
            phase: TracePhase::Instant,
            ts_us: self.now_us(),
            tid: 1,
            alloc_bytes: Some(bytes),
        });
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<TraceEvent> {
        let mut out = Vec::new();
        for slot in &self.slots {
            if let Ok(g) = slot.lock()
                && let Some(ev) = g.as_ref()
            {
                out.push(ev.clone());
            }
        }
        out.sort_by_key(|e| e.ts_us);
        out
    }

    /// Export recorded events as Chrome Trace / Perfetto JSON (`traceEvents`).
    #[must_use]
    pub fn export_perfetto_json(&self) -> serde_json::Value {
        let events: Vec<serde_json::Value> = self
            .snapshot()
            .into_iter()
            .map(|e| {
                let ph = match e.phase {
                    TracePhase::Begin => "B",
                    TracePhase::End => "E",
                    TracePhase::Instant => "i",
                };
                let mut obj = json!({
                    "name": e.name,
                    "cat": e.category,
                    "ph": ph,
                    "ts": e.ts_us,
                    "pid": 1,
                    "tid": e.tid,
                });
                if let Some(bytes) = e.alloc_bytes {
                    obj["args"] = json!({ "bytes": bytes });
                }
                obj
            })
            .collect();
        json!({ "traceEvents": events })
    }

    /// Export recorded events as OTLP JSON (`resourceSpans`).
    #[must_use]
    pub fn export_otlp_json(&self) -> serde_json::Value {
        let spans: Vec<serde_json::Value> = self
            .snapshot()
            .into_iter()
            .enumerate()
            .map(|(i, e)| {
                json!({
                    "traceId": "00000000000000000000000000000001",
                    "spanId": format!("{:016x}", i + 1),
                    "name": e.name,
                    "startTimeUnixNano": (e.ts_us * 1000).to_string(),
                    "attributes": [
                        { "key": "tektite.category", "value": { "stringValue": e.category } }
                    ]
                })
            })
            .collect();
        json!({
            "resourceSpans": [{
                "resource": {
                    "attributes": [{ "key": "service.name", "value": { "stringValue": "tektite" } }]
                },
                "scopeSpans": [{ "spans": spans }]
            }]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flight_recorder_exports_perfetto_and_otlp() {
        let fr = FlightRecorder::new(64);
        let _id = fr.begin_span("parquet.scan", "dataframe");
        fr.record_alloc("morsel_buf", 16_384);
        fr.end_span("parquet.scan", "dataframe");

        let perfetto = fr.export_perfetto_json();
        assert_eq!(perfetto["traceEvents"].as_array().map(Vec::len), Some(3));
        let otlp = fr.export_otlp_json();
        assert_eq!(
            otlp["resourceSpans"][0]["scopeSpans"][0]["spans"]
                .as_array()
                .map(Vec::len),
            Some(3)
        );
    }
}

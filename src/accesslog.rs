//! Structured access log with a dedicated writer thread.
//!
//! Formatting an access line through `tracing`'s JSON layer cost about 16 µs of CPU per request
//! in profiles, more than half the cost of proxying the request itself. Lines are instead written
//! by hand into a per-thread reusable buffer and handed to one background thread over a bounded
//! channel. The writer batches lines into large writes. When the channel is full (stdout cannot
//! keep up), lines are dropped and counted in `ferrum_access_log_dropped_total` rather than
//! blocking request handling.
//!
//! Each line is one JSON object:
//! `{"ts":"2026-12-13T03:14:15.926Z","request_id":"..","trace_id":"..","client":"10.0.0.7",
//! "method":"GET","path":"/v1/users","route":"api","upstream":"http://10.0.1.10:8080",
//! "status":200,"attempts":1,"duration_ms":1.234,"upstream_ms":1.101,"bytes":512}`
//! The query string is never logged, since it often carries credentials.

use std::{
    cell::RefCell,
    fmt::Write as _,
    io::Write as _,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const QUEUE_LINES: usize = 64 * 1024;
const BATCH_BYTES: usize = 256 * 1024;

static SINK: OnceLock<SyncSender<Vec<u8>>> = OnceLock::new();
pub(crate) static DROPPED: AtomicU64 = AtomicU64::new(0);
/// Lines queued but not yet written.
static PENDING: AtomicU64 = AtomicU64::new(0);

/// One access-log record; strings are borrowed from the request's state.
pub(crate) struct Entry<'a> {
    pub request_id: &'a [u8],
    pub trace_id: u128,
    pub span_id: u64,
    pub client: std::net::IpAddr,
    pub method: &'a str,
    pub path: &'a str,
    pub route: &'a str,
    pub upstream: &'a str,
    pub status: u16,
    pub attempts: u32,
    pub duration: Duration,
    pub upstream_time: Option<Duration>,
    pub bytes: u64,
    pub error: Option<&'a str>,
}

/// Formats and queues one line. Never blocks.
pub(crate) fn record(entry: &Entry<'_>) {
    let sink = SINK.get_or_init(spawn_writer);
    thread_local! {
        static BUFFER: RefCell<String> = RefCell::new(String::with_capacity(512));
    }
    let line = BUFFER.with(|buffer| {
        let mut out = buffer.borrow_mut();
        out.clear();
        format_line(&mut out, entry, SystemTime::now());
        out.as_bytes().to_vec()
    });
    PENDING.fetch_add(1, Ordering::AcqRel);
    if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) = sink.try_send(line) {
        PENDING.fetch_sub(1, Ordering::AcqRel);
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}

/// Waits (up to `timeout`) for queued lines to be written, so shutdown does not lose the log
/// lines of the last requests.
pub(crate) async fn drain(timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    while PENDING.load(Ordering::Acquire) > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn spawn_writer() -> SyncSender<Vec<u8>> {
    let (sender, receiver) = mpsc::sync_channel(QUEUE_LINES);
    std::thread::Builder::new()
        .name("ferrum-access-log".into())
        .spawn(move || write_lines(receiver))
        .expect("spawn the access-log writer");
    sender
}

fn write_lines(receiver: Receiver<Vec<u8>>) {
    let stdout = std::io::stdout();
    let mut batch = Vec::with_capacity(BATCH_BYTES);
    while let Ok(line) = receiver.recv() {
        batch.extend_from_slice(&line);
        let mut lines = 1;
        while batch.len() < BATCH_BYTES {
            match receiver.try_recv() {
                Ok(line) => {
                    batch.extend_from_slice(&line);
                    lines += 1;
                }
                Err(_) => break,
            }
        }
        let mut out = stdout.lock();
        let _ = out.write_all(&batch);
        let _ = out.flush();
        drop(out);
        PENDING.fetch_sub(lines, Ordering::AcqRel);
        batch.clear();
    }
}

pub(crate) fn format_line(out: &mut String, entry: &Entry<'_>, now: SystemTime) {
    out.push_str("{\"ts\":\"");
    push_rfc3339(out, now);
    out.push_str("\",\"type\":\"access\",\"request_id\":");
    push_json_str(out, &String::from_utf8_lossy(entry.request_id));
    let _ = write!(
        out,
        ",\"trace_id\":\"{:032x}\",\"span_id\":\"{:016x}\",\"client\":\"{}\",\"method\":",
        entry.trace_id, entry.span_id, entry.client
    );
    push_json_str(out, entry.method);
    out.push_str(",\"path\":");
    push_json_str(out, entry.path);
    out.push_str(",\"route\":");
    push_json_str(out, entry.route);
    out.push_str(",\"upstream\":");
    push_json_str(out, entry.upstream);
    let _ = write!(
        out,
        ",\"status\":{},\"attempts\":{},\"duration_ms\":{:.3}",
        entry.status,
        entry.attempts,
        entry.duration.as_secs_f64() * 1e3
    );
    if let Some(upstream) = entry.upstream_time {
        let _ = write!(out, ",\"upstream_ms\":{:.3}", upstream.as_secs_f64() * 1e3);
    }
    let _ = write!(out, ",\"bytes\":{}", entry.bytes);
    if let Some(error) = entry.error {
        out.push_str(",\"error\":");
        push_json_str(out, error);
    }
    out.push_str("}\n");
}

fn push_json_str(out: &mut String, value: &str) {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// UTC timestamp with millisecond precision, e.g. `2026-12-13T03:14:15.926Z`.
fn push_rfc3339(out: &mut String, now: SystemTime) {
    let since = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = since.as_secs();
    let (days, rem) = (seconds / 86_400, seconds % 86_400);
    let (year, month, day) = civil_from_days(days as i64);
    let _ = write!(
        out,
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60,
        since.subsec_millis()
    );
}

/// Days since 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry<'a>(path: &'a str, error: Option<&'a str>) -> Entry<'a> {
        Entry {
            request_id: b"req-1",
            trace_id: 0x4bf92f3577b34da6a3ce929d0e0e4736,
            span_id: 0x00f067aa0ba902b7,
            client: "10.0.0.7".parse().unwrap(),
            method: "GET",
            path,
            route: "api",
            upstream: "http://10.0.1.10:8080",
            status: 200,
            attempts: 2,
            duration: Duration::from_micros(1_234),
            upstream_time: Some(Duration::from_micros(1_101)),
            bytes: 512,
            error,
        }
    }

    #[test]
    fn lines_are_valid_json_with_every_field() {
        let mut out = String::new();
        let now = UNIX_EPOCH + Duration::from_millis(1_765_595_655_926);
        format_line(&mut out, &entry("/v1/\"users\"\n", Some("boom")), now);
        assert!(out.ends_with('\n'));
        let value: serde_json::Value = serde_json::from_str(out.trim_end()).unwrap();
        assert_eq!(value["ts"], "2025-12-13T03:14:15.926Z");
        assert_eq!(value["request_id"], "req-1");
        assert_eq!(value["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(value["span_id"], "00f067aa0ba902b7");
        assert_eq!(value["path"], "/v1/\"users\"\n");
        assert_eq!(value["status"], 200);
        assert_eq!(value["attempts"], 2);
        assert_eq!(value["duration_ms"], 1.234);
        assert_eq!(value["upstream_ms"], 1.101);
        assert_eq!(value["bytes"], 512);
        assert_eq!(value["error"], "boom");
    }

    #[test]
    fn optional_fields_are_omitted() {
        let mut record = entry("/", None);
        record.upstream_time = None;
        let mut out = String::new();
        format_line(&mut out, &record, UNIX_EPOCH);
        let value: serde_json::Value = serde_json::from_str(out.trim_end()).unwrap();
        assert_eq!(value["ts"], "1970-01-01T00:00:00.000Z");
        assert!(value.get("error").is_none());
        assert!(value.get("upstream_ms").is_none());
    }

    #[test]
    fn calendar_conversion_handles_leap_years() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(20_513), (2026, 3, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
    }
}

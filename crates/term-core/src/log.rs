//! Thread-safe in-memory internal message log for fooltty's status tab.
//!
//! Captures internal informational events, warnings, and errors from any thread
//! (UI, PTY readers, scrollback/history writer, session restore) into a bounded
//! ring buffer while continuing to mirror warnings and errors to stderr.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};

const MAX_LOG_ENTRIES: usize = 2000;

/// Severity of an internal status log message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

impl LogLevel {
    #[inline]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERR ",
        }
    }
}

/// One timestamped internal message displayed in the status tab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub seq: u64,
    pub timestamp: String,
    pub level: LogLevel,
    pub message: String,
}

impl LogEntry {
    pub fn format_line(&self) -> String {
        format!("[{}] [{}] {}", self.timestamp, self.level.label().trim_end(), self.message)
    }
}

struct LogHub {
    next_seq: u64,
    entries: VecDeque<LogEntry>,
    waker: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl LogHub {
    fn new() -> Self {
        Self {
            next_seq: 1,
            entries: VecDeque::with_capacity(64),
            waker: None,
        }
    }
}

fn hub() -> &'static Mutex<LogHub> {
    static HUB: OnceLock<Mutex<LogHub>> = OnceLock::new();
    HUB.get_or_init(|| Mutex::new(LogHub::new()))
}

/// Format the current local wall-clock time as `HH:MM:SS` without external dependencies.
pub fn current_local_hms() -> String {
    let mut now: libc::time_t = 0;
    unsafe {
        libc::time(&mut now);
    }
    let mut tm = std::mem::MaybeUninit::<libc::tm>::zeroed();
    let ptr = unsafe { libc::localtime_r(&now, tm.as_mut_ptr()) };
    if ptr.is_null() {
        return "--:--:--".to_string();
    }
    let tm = unsafe { tm.assume_init() };
    format!(
        "{:02}:{:02}:{:02}",
        tm.tm_hour.clamp(0, 23),
        tm.tm_min.clamp(0, 59),
        tm.tm_sec.clamp(0, 60)
    )
}

/// Register a UI wake callback invoked whenever a new internal message is recorded.
pub fn set_log_waker(waker: Arc<dyn Fn() + Send + Sync>) {
    let mut guard = hub().lock().unwrap_or_else(|e| e.into_inner());
    guard.waker = Some(waker);
}

fn push_entry(level: LogLevel, message: String) {
    let timestamp = current_local_hms();
    let wake = {
        let mut guard = hub().lock().unwrap_or_else(|e| e.into_inner());
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);
        if guard.entries.len() >= MAX_LOG_ENTRIES {
            guard.entries.pop_front();
        }
        guard.entries.push_back(LogEntry {
            seq,
            timestamp,
            level,
            message,
        });
        guard.waker.clone()
    };
    if let Some(wake) = wake {
        wake();
    }
}

/// Record an internal informational message for the status tab (does not print to stderr).
pub fn log_info(message: impl Into<String>) {
    push_entry(LogLevel::Info, message.into());
}

/// Record an internal warning message for the status tab and mirror it to stderr.
pub fn log_warn(message: impl Into<String>) {
    let message = message.into();
    eprintln!("fooltty: warning: {message}");
    push_entry(LogLevel::Warn, message);
}

/// Record an internal error message for the status tab and mirror it to stderr.
pub fn log_error(message: impl Into<String>) {
    let message = message.into();
    eprintln!("fooltty: {message}");
    push_entry(LogLevel::Error, message);
}

/// Latest assigned sequence number (`0` if no entries have been logged yet).
pub fn latest_seq() -> u64 {
    let guard = hub().lock().unwrap_or_else(|e| e.into_inner());
    guard.next_seq.saturating_sub(1)
}

/// Return all recorded entries with `seq > after_seq` in chronological order.
pub fn entries_since(after_seq: u64) -> Vec<LogEntry> {
    let guard = hub().lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entries
        .iter()
        .filter(|e| e.seq > after_seq)
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_since_returns_new_messages_in_order_and_formats_timestamp() {
        let before = latest_seq();
        log_info("status-tab-test-info");
        let entries = entries_since(before);
        let found = entries
            .iter()
            .find(|e| e.message == "status-tab-test-info")
            .expect("logged info entry should be returned");
        assert_eq!(found.level, LogLevel::Info);
        assert_eq!(found.timestamp.len(), 8);
        assert_eq!(found.timestamp.as_bytes()[2], b':');
        assert_eq!(found.timestamp.as_bytes()[5], b':');
        assert!(found.format_line().contains("[INFO] status-tab-test-info"));
        assert!(entries_since(found.seq).iter().all(|e| e.seq > found.seq));
    }
}

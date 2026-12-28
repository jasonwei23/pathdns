//! Process-wide stderr threshold. Never format suppressed messages.
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, Default, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum Level {
    Error,
    #[default]
    #[serde(alias = "info")]
    Warn,
    Debug,
}

static LEVEL: AtomicU8 = AtomicU8::new(Level::Warn as u8);

pub fn set_level(level: Level) {
    LEVEL.store(level as u8, Ordering::Relaxed);
}

pub fn enabled(level: Level) -> bool {
    level as u8 <= LEVEL.load(Ordering::Relaxed)
}

pub fn emit_rate_limited(last: &AtomicU64, interval_secs: u64, args: std::fmt::Arguments<'_>) {
    if !enabled(Level::Warn) {
        return;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .max(1);
    let mut previous = last.load(Ordering::Relaxed);
    loop {
        if previous != 0 && now.saturating_sub(previous) < interval_secs {
            return;
        }
        match last.compare_exchange_weak(previous, now, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => {
                eprintln!("warn: {args}");
                return;
            }
            Err(actual) => previous = actual,
        }
    }
}

macro_rules! log_error {
    ($($arg:tt)*) => { eprintln!("error: {}", format_args!($($arg)*)) };
}

macro_rules! log_warn {
    ($($arg:tt)*) => {{
        if $crate::log::enabled($crate::log::Level::Warn) {
            eprintln!("warn: {}", format_args!($($arg)*));
        }
    }};
}

macro_rules! log_debug {
    ($($arg:tt)*) => {{
        if $crate::log::enabled($crate::log::Level::Debug) {
            eprintln!("debug: {}", format_args!($($arg)*));
        }
    }};
}

/// Operational warning limited by a shared last-emission timestamp.
macro_rules! warn_rate_limited {
    ($last:expr, $interval:expr, $($arg:tt)*) => {
        $crate::log::emit_rate_limited($last, $interval, format_args!($($arg)*))
    };
}
pub(crate) use {log_debug, log_error, log_warn as warn, warn_rate_limited};

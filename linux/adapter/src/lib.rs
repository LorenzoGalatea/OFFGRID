//! Linux diagnostics, application catalog and current-user process enforcement.
mod applications;
pub use applications::{
    applications, force_terminate_for_uid, observe, observe_for_uid, terminate, terminate_for_uid,
    Application, ProcessIdentity, RunningApp,
};
use serde::Serialize;
use std::{env, fs};

#[derive(Serialize, Clone, Debug)]
pub struct Diagnostics {
    pub session_type: String,
    pub desktop: String,
    pub distribution: String,
    pub active_window_available: bool,
    pub enforcement_available: bool,
    pub web_filter_available: bool,
    pub safe_search_available: bool,
    pub uninstall_guard_available: bool,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct BootClock {
    pub boot_id: String,
    pub seconds: u64,
}

fn session_type(explicit: Option<&str>, wayland: bool, x11: bool) -> &'static str {
    match explicit
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("wayland") if !x11 || wayland => "wayland",
        Some("x11") if !wayland || x11 => "x11",
        Some("tty") if !wayland && !x11 => "tty",
        Some("") | None => match (wayland, x11) {
            (true, false) => "wayland",
            (false, true) => "x11",
            _ => "unknown",
        },
        _ => "unknown",
    }
}

// Read values, never evaluate os-release as shell code.
fn os_release_value(content: &str, key: &str) -> Option<String> {
    content
        .lines()
        .filter_map(|line| {
            let (name, value) = line.split_once('=')?;
            if name != key {
                return None;
            }
            let value = value.trim();
            if value.starts_with('"') {
                let inner = value.strip_prefix('"')?.strip_suffix('"')?;
                let mut output = String::new();
                let mut chars = inner.chars();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        let next = chars.next()?;
                        if matches!(next, '"' | '\\' | '$' | '`') {
                            output.push(next);
                        } else {
                            output.push('\\');
                            output.push(next);
                        }
                    } else {
                        output.push(c);
                    }
                }
                Some(output)
            } else if value.starts_with('\'') {
                Some(value.strip_prefix('\'')?.strip_suffix('\'')?.to_owned())
            } else {
                Some(value.to_owned())
            }
        })
        .next_back()
        .filter(|s| !s.is_empty())
}

fn uptime_seconds(content: &str) -> Result<u64, String> {
    let value = content.split_whitespace().next().ok_or("empty uptime")?;
    let mut parts = value.split('.');
    let whole = parts.next().ok_or("missing uptime")?;
    if whole.is_empty() || !whole.bytes().all(|c| c.is_ascii_digit()) {
        return Err("invalid uptime".into());
    }
    if let Some(fraction) = parts.next() {
        if fraction.is_empty() || !fraction.bytes().all(|c| c.is_ascii_digit()) {
            return Err("invalid uptime".into());
        }
    }
    if parts.next().is_some() {
        return Err("invalid uptime".into());
    }
    whole.parse().map_err(|_| "uptime out of range".into())
}

fn valid_boot_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// Elapsed time since boot includes suspended time on Linux. A boot ID change
/// makes elapsed values from different boots incomparable.
pub fn boot_clock() -> Result<BootClock, String> {
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|e| format!("cannot read boot ID: {e}"))?;
    let boot_id = boot_id.trim();
    if !valid_boot_id(boot_id) {
        return Err("invalid boot ID".into());
    }
    let uptime =
        fs::read_to_string("/proc/uptime").map_err(|e| format!("cannot read uptime: {e}"))?;
    Ok(BootClock {
        boot_id: boot_id.to_owned(),
        seconds: uptime_seconds(&uptime)?,
    })
}

/// Return conservative capabilities; environment variables are only hints.
pub fn diagnostics() -> Diagnostics {
    let explicit = env::var("XDG_SESSION_TYPE").ok();
    let has = |key| env::var(key).ok().is_some_and(|v| !v.is_empty());
    let session = session_type(explicit.as_deref(), has("WAYLAND_DISPLAY"), has("DISPLAY"));
    let desktop = env::var("XDG_CURRENT_DESKTOP")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into());
    let distribution = fs::read_to_string("/etc/os-release")
        .ok()
        .or_else(|| fs::read_to_string("/usr/lib/os-release").ok())
        .and_then(|s| os_release_value(&s, "PRETTY_NAME").or_else(|| os_release_value(&s, "ID")))
        .unwrap_or_else(|| "unknown".into());
    Diagnostics {
        session_type: session.into(), desktop, distribution,
        active_window_available: false, enforcement_available: applications::process_enforcement_available(),
        web_filter_available: false, safe_search_available: false,
        uninstall_guard_available: false,
        warnings: vec!["Foreground time requires a fresh desktop observer. Missing observation pauses accounting; background time is never substituted.".into(),
            "Blocked processes belonging to this user are asked to close, then forcibly closed after three seconds if still blocked. Save your work; unsaved data can be lost.".into(),
            "The account owner can stop the user service. Web filtering, SafeSearch and uninstall protection are not applied by this adapter.".into()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn session_hints_are_conservative() {
        assert_eq!(session_type(Some("wayland"), true, true), "wayland");
        assert_eq!(session_type(Some("x11"), false, true), "x11");
        assert_eq!(session_type(Some("tty"), false, false), "tty");
        assert_eq!(session_type(None, true, false), "wayland");
        assert_eq!(session_type(None, true, true), "unknown");
        assert_eq!(session_type(Some("x11"), true, false), "unknown");
        assert_eq!(session_type(None, false, false), "unknown");
    }
    #[test]
    fn reads_os_release_without_evaluation() {
        let input = "ID=ubuntu\nPRETTY_NAME=\"Ubuntu \\\"22.04\\\"\"\n";
        assert_eq!(
            os_release_value(input, "PRETTY_NAME").as_deref(),
            Some("Ubuntu \"22.04\"")
        );
        assert_eq!(
            os_release_value("ID=$(unsafe)\n", "ID").as_deref(),
            Some("$(unsafe)")
        );
        assert_eq!(os_release_value("ID=\"unterminated\n", "ID"), None);
        assert_eq!(os_release_value(input, "VERSION"), None);
    }
    #[test]
    fn parses_uptime_without_float_overflow() {
        assert_eq!(uptime_seconds("123.45 678.9"), Ok(123));
        assert_eq!(uptime_seconds("0.00 0.00"), Ok(0));
        for bad in ["", "-1.2", "nan", "1.", "1.2.3", "18446744073709551616"] {
            assert!(uptime_seconds(bad).is_err(), "{bad}");
        }
    }
    #[test]
    fn validates_boot_ids() {
        assert!(valid_boot_id("01234567-89ab-cdef-0123-456789abcdef"));
        assert!(!valid_boot_id("not-a-uuid"));
    }
    #[test]
    fn diagnostics_never_claims_unimplemented_features() {
        let d = diagnostics();
        assert!(
            !d.active_window_available
                && !d.web_filter_available
                && !d.safe_search_available
                && !d.uninstall_guard_available
        );
        assert!(!d.warnings.is_empty());
    }
}

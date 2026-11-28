//! Read-only HTTPS time acquisition. No OS clock/settings are ever changed.
use chrono::{DateTime, Datelike, Timelike, Utc};
use offgrid_core::{trusted_time::TimeAnchor, Clock, State};
use serde::Serialize;
use std::{
    io::Read,
    process::{Command, Stdio},
    sync::mpsc::{self, Receiver, TryRecvError},
};

const SOURCES: [&str; 2] = [
    "https://www.cloudflare.com/",
    "https://connectivitycheck.gstatic.com/generate_204",
];
const MAX_HEADERS: u64 = 16384;

#[derive(Serialize)]
pub struct TimeStatus {
    pub status: &'static str,
    pub timezone: String,
    pub unix_seconds: Option<i64>,
    pub minute: Option<u16>,
    pub last_sync_age_seconds: Option<u64>,
    pub message: String,
}
pub fn calendar_at(unix: i64, timezone: &str) -> Result<(u32, u16), String> {
    let utc = DateTime::<Utc>::from_timestamp(unix, 0).ok_or("Invalid verified UTC timestamp.")?;
    let zone = timezone
        .parse::<chrono_tz::Tz>()
        .map_err(|_| "Invalid reference timezone.")?;
    let local = utc.with_timezone(&zone);
    Ok((
        (local.year() as u32) * 10000 + local.month() * 100 + local.day(),
        (local.hour() * 60 + local.minute()) as u16,
    ))
}
pub fn available_timezones() -> Vec<&'static str> {
    let mut zones = chrono_tz::TZ_VARIANTS
        .iter()
        .map(|zone| zone.name())
        .collect::<Vec<_>>();
    zones.sort_unstable();
    zones.dedup();
    zones
}
fn detect_timezone(
    localtime: &std::path::Path,
    timezone_file: &std::path::Path,
    zone_root: &std::path::Path,
) -> Option<String> {
    let from_link = std::fs::canonicalize(localtime).ok().and_then(|path| {
        path.strip_prefix(zone_root)
            .ok()
            .and_then(|p| p.to_str())
            .map(str::to_owned)
    });
    from_link
        .into_iter()
        .chain(
            std::fs::read_to_string(timezone_file)
                .ok()
                .map(|s| s.trim().to_owned()),
        )
        .find(|name| name.parse::<chrono_tz::Tz>().is_ok())
}
pub fn initial_timezone() -> String {
    use std::path::Path;
    detect_timezone(
        Path::new("/etc/localtime"),
        Path::new("/etc/timezone"),
        Path::new("/usr/share/zoneinfo"),
    )
    .unwrap_or_else(|| "Etc/UTC".into())
}
fn response_date(raw: &[u8]) -> Result<i64, String> {
    if raw.len() as u64 > MAX_HEADERS {
        return Err("Internet time headers are too large.".into());
    }
    let text = std::str::from_utf8(raw).map_err(|_| "Invalid Internet time headers.")?;
    let block = text
        .split("\r\n\r\n")
        .filter(|s| s.starts_with("HTTP/"))
        .last()
        .ok_or("Missing HTTP response.")?;
    let mut lines = block.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .ok_or("Missing HTTP status.")?;
    if !matches!(status, "200" | "204") {
        return Err("Internet time source returned an error.".into());
    }
    let mut date = None;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or("Malformed Internet time header.")?;
        if name.eq_ignore_ascii_case("date") {
            if date.is_some() {
                return Err("Duplicate Internet time Date header.".into());
            }
            date = Some(value.trim());
        }
        if name.eq_ignore_ascii_case("age") && value.trim() != "0" {
            return Err("Cached Internet time is not accepted.".into());
        }
    }
    let date = date.ok_or("Internet time Date header is missing.")?;
    if !date.ends_with(" GMT") {
        return Err("Internet time must be UTC.".into());
    }
    DateTime::parse_from_rfc2822(date)
        .map(|d| d.timestamp())
        .map_err(|_| "Invalid Internet time Date header.".into())
}
fn sample(url: &str) -> Result<TimeAnchor, String> {
    let before = crate::clock().map_err(|_| "Boot clock unavailable.")?;
    let mut nonce = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut nonce))
        .map_err(|_| "Secure request nonce unavailable.")?;
    let nonce = nonce.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut child = Command::new("/usr/bin/curl")
        .args([
            "-q",
            "--silent",
            "--fail",
            "--head",
            "--http1.1",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--connect-timeout",
            "3",
            "--max-time",
            "6",
            "--noproxy",
            "*",
            "--cacert",
            "/etc/ssl/certs/ca-certificates.crt",
            "--capath",
            "/etc/ssl/certs",
            "--header",
            "Cache-Control: no-cache, no-store",
            "--header",
            "Pragma: no-cache",
        ])
        .arg(format!("{url}?offgrid-time={nonce}"))
        .env_remove("CURL_CA_BUNDLE")
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR")
        .env_remove("CURL_SSL_BACKEND")
        .env_remove("SSLKEYLOGFILE")
        .env_remove("LD_PRELOAD")
        .env_remove("LD_LIBRARY_PATH")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "curl is required to verify Internet time.")?;
    let mut raw = vec![];
    let read = child
        .stdout
        .take()
        .ok_or("Internet time channel unavailable.")?
        .take(MAX_HEADERS + 1)
        .read_to_end(&mut raw);
    if read.is_err() || raw.len() as u64 > MAX_HEADERS {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Invalid Internet time response size.".into());
    }
    if !child
        .wait()
        .map_err(|_| "Internet time request interrupted.")?
        .success()
    {
        return Err(
            "Internet time verification failed. Check the connection and TLS certificates.".into(),
        );
    }
    let after = crate::clock().map_err(|_| "Boot clock unavailable.")?;
    if before.boot_id != after.boot_id
        || after.seconds.saturating_sub(before.seconds) > 7
        || after.seconds < before.seconds
    {
        return Err("Internet time response was delayed or the boot clock changed.".into());
    }
    let anchor = TimeAnchor::at(response_date(&raw)?, &after);
    anchor.validate()?;
    Ok(anchor)
}
pub fn fetch_pair() -> Result<[TimeAnchor; 2], String> {
    Ok([sample(SOURCES[0])?, sample(SOURCES[1])?])
}
pub struct VerifiedTime {
    receiver: Option<Receiver<Result<[TimeAnchor; 2], String>>>,
    last_attempt: Option<Clock>,
    retry_after: u64,
    last_error: Option<String>,
    disabled: bool,
}
impl VerifiedTime {
    pub fn new(disabled: bool) -> Self {
        Self {
            receiver: None,
            last_attempt: None,
            retry_after: 0,
            last_error: None,
            disabled,
        }
    }
    pub fn poll(&mut self, state: &mut State, clock: &Clock) -> bool {
        if self.disabled {
            return false;
        }
        let result = self
            .receiver
            .as_ref()
            .and_then(|receiver| match receiver.try_recv() {
                Ok(value) => Some(value),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => {
                    Some(Err("Internet time worker stopped.".into()))
                }
            });
        let mut changed = false;
        if let Some(result) = result {
            self.receiver = None;
            let previous = state.time_anchor.as_ref().filter(|a| a.now(clock).is_ok());
            match result.and_then(|pair| TimeAnchor::consensus(&pair[0], &pair[1], clock, previous))
            {
                Ok(anchor) => {
                    state.time_anchor = Some(anchor);
                    self.last_error = None;
                    self.retry_after = 900;
                    changed = true;
                }
                Err(message) => {
                    self.last_error = Some(message);
                    self.retry_after = 30;
                }
            }
            self.last_attempt = Some(clock.clone());
        }
        let due = self.last_attempt.as_ref().is_none_or(|last| {
            last.boot_id != clock.boot_id
                || clock.seconds < last.seconds
                || clock.seconds - last.seconds >= self.retry_after
        });
        if self.receiver.is_none() && due {
            let (sender, receiver) = mpsc::channel();
            self.receiver = Some(receiver);
            std::thread::spawn(move || {
                let _ = sender.send(fetch_pair());
            });
        }
        changed
    }
    pub fn status(&self, state: &State, clock: &Clock) -> TimeStatus {
        let anchor = state.time_anchor.as_ref();
        let unix = anchor.and_then(|a| a.now(clock).ok());
        let minute = unix.and_then(|u| {
            calendar_at(u, &state.policy.evening.timezone)
                .ok()
                .map(|(_, m)| m)
        });
        let status = if self.disabled {
            "disabled"
        } else if minute.is_none() && self.receiver.is_some() && self.last_error.is_none() {
            "verifying"
        } else if minute.is_none() {
            "unavailable"
        } else if self.last_error.is_some() {
            "holdover"
        } else {
            "verified"
        };
        let message=match status {
            "disabled"=>"Internet time verification is disabled for this test session.".into(),
            "verifying"=>"Verifying Internet time with Google and Cloudflare. The enabled evening rule restricts supported apps while verification is pending.".into(),
            "unavailable"=>format!("Internet connection is required for OFFGRID to work correctly. {}",self.last_error.as_deref().unwrap_or("Verifying time with Google and Cloudflare.")),
            "holdover"=>"Using the last verified UTC reference plus elapsed boot time, including suspend. Internet refresh failed; the OS calendar is not used.".into(),
            _=>"Time verified with Google and Cloudflare, advanced using elapsed boot time. Changes to the OS date, clock or timezone do not change this schedule.".into(),
        };
        TimeStatus {
            status,
            timezone: state.policy.evening.timezone.clone(),
            unix_seconds: if self.disabled { None } else { unix },
            minute: if self.disabled { None } else { minute },
            last_sync_age_seconds: anchor.and_then(|a| a.elapsed(clock).ok()),
            message,
        }
    }
}

pub fn notify_connection_required() {
    std::thread::spawn(|| {
        let Ok(mut child)=Command::new("/usr/bin/notify-send").args(["--app-name=OFFGRID","--urgency=critical","--expire-time=15000","Internet connection required","OFFGRID needs Internet to verify the time. Evening Break restricts supported apps until time is verified. Wi-Fi/network settings and System Monitor remain available."])
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() else{return;};
        for _ in 0..30 {
            if !matches!(child.try_wait(), Ok(None)) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn headers_require_fresh_unique_utc_date_and_success() {
        let good = b"HTTP/1.1 200 OK\r\nDate: Mon, 16 Nov 2026 10:08:00 GMT\r\nAge: 0\r\n\r\n";
        assert!(response_date(good).is_ok());
        for text in ["HTTP/1.1 200 OK\r\nDate: bad\r\n\r\n","HTTP/1.1 404 Not Found\r\nDate: Mon, 16 Nov 2026 10:08:00 GMT\r\n\r\n","HTTP/1.1 200 OK\r\nDate: Mon, 16 Nov 2026 10:08:00 GMT\r\nAge: 10\r\n\r\n","HTTP/1.1 200 OK\r\nDate: Mon, 16 Nov 2026 10:08:00 GMT\r\nDate: Mon, 16 Nov 2026 10:08:00 GMT\r\n\r\n","HTTP/1.1 200 OK\r\n\r\n"] {assert!(response_date(text.as_bytes()).is_err());}
        let interim = [
            b"HTTP/1.1 103 Early Hints\r\nLink: test\r\n\r\n".as_slice(),
            good,
        ]
        .concat();
        assert_eq!(response_date(&interim), response_date(good));
    }
    #[test]
    fn rome_calendar_uses_embedded_timezone_and_dst() {
        for (utc, day, minute) in [
            ("2026-11-16T06:00:00Z", 20261116, 420),
            ("2026-11-16T08:00:00Z", 20261116, 540),
            ("2026-07-16T05:00:00Z", 20260716, 420),
            ("2026-11-15T23:00:00Z", 20261116, 0),
        ] {
            let unix = DateTime::parse_from_rfc3339(utc).unwrap().timestamp();
            assert_eq!(calendar_at(unix, "Europe/Rome").unwrap(), (day, minute));
        }
    }
    #[test]
    fn offline_and_reboot_never_fall_back_to_os_wall_clock() {
        let c = Clock {
            boot_id: "a".into(),
            seconds: 100,
            nanos: 0,
        };
        let mut state = State::default();
        let mut time = VerifiedTime::new(false);
        assert_eq!(time.status(&state, &c).status, "unavailable");
        state.time_anchor = Some(TimeAnchor::at(1_794_823_200, &c));
        time.last_error = Some("offline".into());
        let resumed = Clock {
            seconds: 3700,
            ..c.clone()
        };
        let status = time.status(&state, &resumed);
        assert_eq!(status.status, "holdover");
        assert_eq!(status.unix_seconds, Some(1_794_826_800));
        assert_eq!(
            time.status(
                &state,
                &Clock {
                    boot_id: "b".into(),
                    ..resumed
                }
            )
            .status,
            "unavailable"
        );
        let restored: State =
            serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
        assert_eq!(
            VerifiedTime::new(false).status(&restored, &c).unix_seconds,
            Some(1_794_823_200)
        );
    }
    #[test]
    fn async_results_are_committed_or_rejected_without_wall_clock_or_network_in_tests() {
        let c = Clock {
            boot_id: "a".into(),
            seconds: 100,
            nanos: 0,
        };
        let mut state = State::default();
        let mut time = VerifiedTime::new(false);
        let (sender, receiver) = mpsc::channel();
        time.receiver = Some(receiver);
        let anchor = TimeAnchor::at(1_794_823_200, &c);
        sender.send(Ok([anchor.clone(), anchor.clone()])).unwrap();
        assert!(time.poll(&mut state, &c));
        assert_eq!(state.time_anchor, Some(anchor.clone()));
        let (sender, receiver) = mpsc::channel();
        time.receiver = Some(receiver);
        sender.send(Err("fixture TLS failure".into())).unwrap();
        assert!(!time.poll(&mut state, &c));
        assert_eq!(state.time_anchor, Some(anchor));
        assert_eq!(time.status(&state, &c).status, "holdover");
        assert!(time.receiver.is_none());
    }
    #[test]
    fn same_verified_utc_maps_to_user_region_including_different_days_and_dst() {
        let unix = DateTime::parse_from_rfc3339("2026-11-16T14:00:00Z")
            .unwrap()
            .timestamp();
        for (zone, minute) in [
            ("Europe/Rome", 900),
            ("America/New_York", 540),
            ("America/Los_Angeles", 360),
            ("America/Phoenix", 420),
            ("Pacific/Honolulu", 240),
        ] {
            assert_eq!(calendar_at(unix, zone).unwrap(), (20261116, minute));
        }
        let unix = DateTime::parse_from_rfc3339("2026-11-16T00:30:00Z")
            .unwrap()
            .timestamp();
        assert_eq!(calendar_at(unix, "Europe/Rome").unwrap(), (20261116, 90));
        assert_eq!(
            calendar_at(unix, "America/New_York").unwrap(),
            (20261115, 1170)
        );
        for (utc, ny, rome) in [
            ("2026-03-20T12:00:00Z", 480, 780),
            ("2026-07-16T12:00:00Z", 480, 840),
        ] {
            let unix = DateTime::parse_from_rfc3339(utc).unwrap().timestamp();
            assert_eq!(calendar_at(unix, "America/New_York").unwrap().1, ny);
            assert_eq!(calendar_at(unix, "Europe/Rome").unwrap().1, rome);
            assert_eq!(calendar_at(unix, "America/Phoenix").unwrap().1, 300);
        }
    }
    #[test]
    fn timezone_is_detected_once_from_setup_files_with_utc_fallback() {
        use std::{fs, os::unix::fs::symlink};
        let root = std::env::temp_dir().join(format!("offgrid-zone-{}", std::process::id()));
        fs::create_dir_all(root.join("zones/America")).unwrap();
        fs::write(root.join("zones/America/New_York"), b"fixture").unwrap();
        let local = root.join("localtime");
        let file = root.join("timezone");
        symlink(root.join("zones/America/New_York"), &local).unwrap();
        fs::write(&file, "Europe/Rome\n").unwrap();
        assert_eq!(
            detect_timezone(&local, &file, &root.join("zones")).as_deref(),
            Some("America/New_York")
        );
        fs::remove_file(&local).unwrap();
        fs::write(&local, b"copied tzfile").unwrap();
        fs::write(&file, "America/Los_Angeles\n").unwrap();
        assert_eq!(
            detect_timezone(&local, &file, &root.join("zones")).as_deref(),
            Some("America/Los_Angeles")
        );
        fs::write(&file, "not-a-timezone").unwrap();
        assert!(detect_timezone(&local, &file, &root.join("zones")).is_none());
        fs::remove_dir_all(root).unwrap();
    }
}

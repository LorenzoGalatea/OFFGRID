//! GNOME foreground-only sampling. Missing/stale observations never mean
//! background use and never fall back to process-running-time accounting.
use serde::Deserialize;
use std::{
    env,
    fs::{self, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
const MAX_BYTES: u64 = 4096;
const MAX_AGE_MS: u64 = 3000;
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Observation {
    schema_version: u32,
    pid: u32,
    start_time: String,
    boot_id: String,
    monotonic_ms: u64,
    updated_at_ms: u64,
    locked: bool,
    #[serde(default)]
    desktop_id: Option<String>,
}

pub struct Focus {
    pub process: Option<(u32, u64)>,
    pub desktop_id: Option<String>,
}
fn owned_private(metadata: &fs::Metadata, uid: u32, directory: bool) -> Result<(), String> {
    if metadata.uid() != uid
        || metadata.mode() & 0o077 != 0
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file()
        }
    {
        return Err("Foreground observation must be private and owned by the desktop user.".into());
    }
    Ok(())
}
fn read_sample(
    path: &Path,
    uid: u32,
    boot: &str,
    clock: impl FnOnce() -> Result<(u64, u64), String>,
) -> Result<Observation, String> {
    let directory = path
        .parent()
        .ok_or("Invalid foreground observation path.")?;
    owned_private(
        &fs::symlink_metadata(directory).map_err(|_| {
            "Foreground observer is unavailable. Enable the OFFGRID GNOME extension."
        })?,
        uid,
        true,
    )?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| {
            "Foreground observation is unavailable. Enable the OFFGRID GNOME extension."
        })?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    owned_private(&metadata, uid, false)?;
    if metadata.len() > MAX_BYTES {
        return Err("Foreground observation is too large.".into());
    }
    let modified_ms = metadata
        .modified()
        .map_err(|e| e.to_string())?
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "Invalid observation timestamp.")?
        .as_millis() as u64;
    let mut bytes = vec![];
    (&mut file)
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("Foreground observation is too large.".into());
    }
    let observation: Observation =
        serde_json::from_slice(&bytes).map_err(|_| "Invalid foreground observation.")?;
    // A concurrent atomic publish can occur just before we open the file.
    // Take the freshness reference after reading that immutable snapshot.
    let (now_ms, monotonic_ms) = clock()?;
    validate(&observation, now_ms, monotonic_ms, modified_ms, boot)?;
    Ok(observation)
}
fn validate(
    o: &Observation,
    now_ms: u64,
    monotonic_ms: u64,
    modified_ms: u64,
    boot: &str,
) -> Result<(), String> {
    if o.schema_version != 1 || o.boot_id != boot || boot.is_empty() {
        return Err("Foreground observation belongs to another boot or version.".into());
    }
    for (now, sample) in [
        (now_ms, o.updated_at_ms),
        (now_ms, modified_ms),
        (monotonic_ms, o.monotonic_ms),
    ] {
        if sample > now || now - sample > MAX_AGE_MS {
            return Err(
                "Foreground observation is stale or its clock changed; usage is paused.".into(),
            );
        }
    }
    if o.pid > 0 && o.start_time.parse::<u64>().is_err() {
        return Err("Invalid foreground process identity.".into());
    }
    if o.desktop_id.as_ref().is_some_and(|id| {
        id.len() > 200
            || !id.ends_with(".desktop")
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    }) {
        return Err("Invalid foreground desktop ID.".into());
    }
    Ok(())
}
fn start_time(stat: &str) -> Result<u64, String> {
    let (_, fields) = stat.rsplit_once(')').ok_or("Invalid process stat.")?;
    fields
        .split_whitespace()
        .nth(19)
        .ok_or("Incomplete process stat.")?
        .parse()
        .map_err(|_| "Invalid process start time.".into())
}
fn focused_process(
    o: &Observation,
    proc_root: &Path,
    uid: u32,
) -> Result<Option<(u32, u64)>, String> {
    if o.locked || o.pid == 0 {
        return Ok(None);
    }
    let process = proc_root.join(o.pid.to_string());
    let status = match fs::read_to_string(process.join("status")) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    let uids = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .ok_or("Foreground process UID is unavailable.")?
        .split_whitespace();
    if !uids.eq(std::iter::repeat_n(uid.to_string().as_str(), 4)) {
        return Err("Foreground process does not belong to the desktop user.".into());
    }
    let stat = match fs::read_to_string(process.join("stat")) {
        Ok(v) => v,
        Err(_) => return Ok(None),
    };
    let observed_start = start_time(&stat)?;
    if observed_start
        != o.start_time
            .parse::<u64>()
            .map_err(|_| "Invalid process start time.")?
    {
        return Err("Foreground PID was reused; usage is paused.".into());
    }
    Ok(Some((o.pid, observed_start)))
}
/// Read one fresh focused PID. `Ok(None)` means locked/no focused window;
/// `Err` means observer unavailable or invalid and MUST pause accounting.
pub fn sample() -> Result<Option<u32>, String> {
    sample_for_uid(unsafe { libc::geteuid() })
}

/// Root coordinator uses a fixed runtime path for the configured desktop UID.
pub fn sample_for_uid(uid: u32) -> Result<Option<u32>, String> {
    sample_for_uid_in_namespace(uid, "offgrid")
}

/// Optional migration namespace comes only from the protected coordinator config.
/// It is one component, never a path; all freshness/ownership checks remain.
pub fn sample_for_uid_in_namespace(uid: u32, namespace: &str) -> Result<Option<u32>, String> {
    Ok(focus_for_uid_in_namespace(uid, namespace)?.and_then(|focus| focus.process.map(|p| p.0)))
}

pub fn focus_for_uid(uid: u32) -> Result<Option<Focus>, String> {
    focus_for_uid_in_namespace(uid, "offgrid")
}

pub fn focus_for_uid_in_namespace(uid: u32, namespace: &str) -> Result<Option<Focus>, String> {
    if namespace.is_empty()
        || namespace.len() > 32
        || !namespace
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err("Invalid foreground observer namespace.".into());
    }
    let caller = unsafe { libc::geteuid() };
    if uid == 0 || (caller != 0 && caller != uid) {
        return Err("Foreground sampling is not authorised for this account.".into());
    }
    let runtime = if caller == 0 {
        PathBuf::from(format!("/run/user/{uid}"))
    } else {
        env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(format!("/run/user/{uid}")))
    };
    // Reject an unsafe runtime root, not just the final observation directory.
    owned_private(
        &fs::symlink_metadata(&runtime).map_err(|_| "Desktop runtime directory is unavailable.")?,
        uid,
        true,
    )?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|e| e.to_string())?;
    let o = read_sample(
        &runtime.join(namespace).join("foreground.json"),
        uid,
        boot.trim(),
        observation_clock,
    )?;
    if o.locked {
        return Ok(None);
    }
    let process = focused_process(&o, Path::new("/proc"), uid)?;
    Ok(
        (process.is_some() || o.desktop_id.is_some()).then_some(Focus {
            process,
            desktop_id: o.desktop_id,
        }),
    )
}

fn observation_clock() -> Result<(u64, u64), String> {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "Wall clock is invalid.")?
        .as_millis() as u64;
    let mut time: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) } != 0 {
        return Err("Monotonic clock is unavailable.".into());
    }
    let monotonic_ms = u64::try_from(time.tv_sec).map_err(|_| "Invalid monotonic time.")? * 1000
        + u64::try_from(time.tv_nsec).map_err(|_| "Invalid monotonic time.")? / 1_000_000;
    Ok((now_ms, monotonic_ms))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn migration_namespace_is_one_component_and_never_a_path() {
        for name in ["", "../other", "a/b", "UPPER", ".", "../offgrid"] {
            let error = sample_for_uid_in_namespace(unsafe { libc::geteuid() }, name).unwrap_err();
            assert!(error.contains("Invalid foreground observer namespace"));
        }
    }
    fn observation() -> Observation {
        Observation {
            schema_version: 1,
            pid: 42,
            start_time: "77".into(),
            boot_id: "boot-a".into(),
            monotonic_ms: 2000,
            updated_at_ms: 10000,
            locked: false,
            desktop_id: None,
        }
    }
    #[test]
    fn fresh_stale_future_and_wrong_boot_are_distinct() {
        let o = observation();
        assert!(validate(&o, 10000, 2000, 10000, "boot-a").is_ok());
        assert!(validate(&o, 13001, 5001, 10000, "boot-a").is_err());
        assert!(validate(&o, 9999, 2000, 9999, "boot-a").is_err());
        assert!(validate(&o, 10000, 1999, 10000, "boot-a").is_err());
        assert!(validate(&o, 10000, 2000, 10000, "boot-b").is_err());
    }
    #[test]
    fn locked_and_no_window_do_not_require_process_access() {
        let mut o = observation();
        o.locked = true;
        assert_eq!(
            focused_process(&o, Path::new("/does-not-exist"), 1000).unwrap(),
            None
        );
        o.locked = false;
        o.pid = 0;
        assert_eq!(
            focused_process(&o, Path::new("/does-not-exist"), 1000).unwrap(),
            None
        );
    }
    #[test]
    fn malformed_payloads_and_missing_observer_are_not_background_usage() {
        assert!(serde_json::from_str::<Observation>(r#"{"schema_version":1}"#).is_err());
        assert!(read_sample(
            Path::new("/does-not-exist/foreground.json"),
            1000,
            "boot-a",
            || Ok((10000, 2000))
        )
        .is_err());
    }
    #[test]
    fn process_stat_handles_parentheses_in_names() {
        let fields = format!(
            "42 (a name (with) parens) S {} 77 0",
            vec!["0"; 18].join(" ")
        );
        assert_eq!(start_time(&fields).unwrap(), 77);
    }
    #[test]
    fn process_owner_and_reused_pid_are_rejected() {
        let uid = unsafe { libc::geteuid() };
        let root = env::temp_dir().join(format!(
            "offgrid-foreground-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("42")).unwrap();
        fs::write(
            root.join("42/status"),
            format!("Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
        )
        .unwrap();
        fs::write(
            root.join("42/stat"),
            format!("42 (test) S {} 77 0", vec!["0"; 18].join(" ")),
        )
        .unwrap();
        assert_eq!(
            focused_process(&observation(), &root, uid).unwrap(),
            Some((42, 77))
        );
        assert!(focused_process(&observation(), &root, uid.wrapping_add(1)).is_err());
        let mut o = observation();
        o.start_time = "78".into();
        assert!(focused_process(&o, &root, uid).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn file_reader_rejects_links_public_permissions_and_unknown_fields() {
        use std::os::unix::fs::PermissionsExt;
        let uid = unsafe { libc::geteuid() };
        let root = env::temp_dir().join(format!(
            "offgrid-focus-reader-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let path = root.join("foreground.json");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let mut payload = serde_json::json!({"schema_version":1,"pid":0,"start_time":"","boot_id":"test-boot","monotonic_ms":1000,"updated_at_ms":now,"locked":false});
        fs::write(&path, serde_json::to_vec(&payload).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let sample_now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        assert!(read_sample(&path, uid, "test-boot", || Ok((sample_now, 1000))).is_ok());
        assert!(read_sample(&path, uid.wrapping_add(1), "test-boot", || Ok((
            sample_now, 1000
        )))
        .is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_sample(&path, uid, "test-boot", || Ok((sample_now, 1000))).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let linked = root.join("linked.json");
        std::os::unix::fs::symlink(&path, &linked).unwrap();
        assert!(read_sample(&linked, uid, "test-boot", || Ok((sample_now, 1000))).is_err());
        payload["window_title"] = serde_json::json!("must not be exported");
        fs::write(&path, serde_json::to_vec(&payload).unwrap()).unwrap();
        assert!(read_sample(&path, uid, "test-boot", || Ok((sample_now, 1000))).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}

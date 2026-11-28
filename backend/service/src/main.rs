//! Local policy service; process enforcement runs independently of the UI.
mod access;
mod enforcement;
mod passwords;
mod removal_authority;
mod verified_time;
use fs2::FileExt;
use offgrid_core::{Clock, Request, Scope, State};
use serde::Serialize;
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    time::Duration,
};
const MAX_MESSAGE: u64 = 262_144;

fn io_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}
fn clock() -> io::Result<Clock> {
    let c = offgrid_linux::boot_clock().map_err(io_error)?;
    // Use CLOCK_BOOTTIME at nanosecond resolution, including suspension. Truncating
    // /proc/uptime to seconds could release a one-minute delay almost a second early.
    let mut value: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut value) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Clock {
        boot_id: c.boot_id,
        seconds: u64::try_from(value.tv_sec).map_err(io_error)?,
        nanos: u32::try_from(value.tv_nsec).map_err(io_error)?,
    })
}
fn uid() -> u32 {
    unsafe { libc::geteuid() }
}
fn state_dir() -> io::Result<PathBuf> {
    if let Some(value) = env::var_os("OFFGRID_STATE_DIR") {
        return Ok(value.into());
    }
    if let Some(value) = env::var_os("XDG_STATE_HOME") {
        return Ok(PathBuf::from(value).join("offgrid"));
    }
    env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(".local/state/offgrid"))
        .ok_or_else(|| io_error("HOME o OFFGRID_STATE_DIR necessario"))
}
fn private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.uid() != uid() {
        return Err(io_error(
            "The state directory must belong to the current user and must not be a symbolic link.",
        ));
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}
fn open_private(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    if !f.metadata()?.is_file() || f.metadata()?.uid() != uid() {
        return Err(io_error("Unsafe state file."));
    }
    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(f)
}
fn load(path: &Path) -> io::Result<State> {
    let f = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut state = State::default();
            state.policy.evening.timezone = verified_time::initial_timezone();
            return Ok(state);
        }
        Err(e) => return Err(e),
    };
    let metadata = f.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != uid()
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(io_error(
            "Unsafe state file ownership, permissions or links.",
        ));
    }
    if metadata.len() > MAX_MESSAGE * 2 {
        return Err(io_error("State file is too large."));
    }
    let mut state: State = serde_json::from_reader(f).map_err(io_error)?;
    state.validate().map_err(io_error)?;
    // Remove the old unconfigured browser placeholder, never an active rule.
    state
        .policy
        .app_limits
        .retain(|r| r.id != Scope::Browser || r.enabled);
    if !state
        .policy
        .app_limits
        .iter()
        .any(|r| r.id == Scope::Browser)
    {
        state.usage_seconds.remove(&Scope::Browser);
    }
    Ok(state)
}
fn save(path: &Path, state: &State) -> io::Result<()> {
    // Unique temporary names must also work if the OS date is set before 1970.
    // Randomness avoids collisions with leftovers after a crash or PID reuse.
    let mut nonce = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    let suffix = nonce
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let temp = path.with_extension(format!("{}-{suffix}.tmp", std::process::id()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temp)?;
        serde_json::to_writer(&mut file, state).map_err(io_error)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(
            path.parent()
                .ok_or_else(|| io_error("Invalid state path"))?,
        )?
        .sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}
fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut creds: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut creds as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(creds.uid)
}
#[derive(Serialize)]
struct PendingView {
    id: u64,
    scope: Scope,
    remaining_seconds: u64,
}
#[derive(Serialize)]
struct Snapshot<'a> {
    schema_version: u32,
    administrator_required: bool,
    policy: &'a offgrid_core::Policy,
    pending: Vec<PendingView>,
    usage_seconds: &'a std::collections::BTreeMap<Scope, u64>,
    diagnostics: offgrid_linux::Diagnostics,
    clock_notice: bool,
    web_sync_required: bool,
    workstation_available: bool,
    password_handler_available: bool,
    passwords_stored: bool,
    password_keyring_id: Option<&'a str>,
    service_local_minute: Option<u16>,
    verified_time: verified_time::TimeStatus,
    timezones: Vec<&'static str>,
    web_protection: Option<serde_json::Value>,
    applications: &'a [offgrid_linux::Application],
    enforcement: &'a enforcement::EnforcementStatus,
}
fn diagnostics(
    state: &State,
    runtime: &enforcement::Runtime,
    verified: Option<&serde_json::Value>,
) -> offgrid_linux::Diagnostics {
    let mut d = offgrid_linux::diagnostics();
    d.enforcement_available = runtime.status.status == "active";
    d.warnings
        .retain(|warning| !warning.contains("Web filtering, SafeSearch"));
    d.warnings.push(if uid() == 0 {
        "System service mode. See protected installation removal status for verified service and removal protection. Explicit administrator recovery remains available."
    } else {
        "Development mode: the account owner can stop this service; administrator authentication is not enforced."
    }.into());
    if let Some(status) = verified {
        if status.get("manager").and_then(|v| v.as_str()) == Some("offgrid-web-v1")
            && status.get("web_policy") == serde_json::to_value(&state.policy.web).ok().as_ref()
            && status.get("active").and_then(|v| v.as_bool()) == Some(true)
        {
            d.safe_search_available =
                status.get("safe_search").and_then(|v| v.as_bool()) == Some(true);
            d.web_filter_available = status
                .get("domains_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0)
                > 0;
            if status.get("local_proxy").and_then(|v| v.as_bool()) == Some(true) {
                d.warnings.push("Managed browser proxy configured. Verify Google and Bing SafeSearch and actual system-VPN routing after restarting supported browsers.".into());
                if let Some(warnings) = status.get("warnings").and_then(|v| v.as_array()) {
                    d.warnings.extend(
                        warnings
                            .iter()
                            .filter_map(|s| s.as_str())
                            .filter(|s| s.len() <= 2048)
                            .take(32)
                            .map(str::to_owned),
                    );
                }
            } else {
                d.warnings.push("Web configuration is installed. Verify Google SafeSearch in each supported browser; encrypted DNS, VPNs and other search engines are not universally covered.".into());
            }
        } else if status.get("active").and_then(|v| v.as_bool()) == Some(true) {
            d.warnings.push("The installed web configuration differs from the saved policy. Apply web protection to synchronise it.".into());
        }
    }
    d
}
fn read_web_status() -> Option<serde_json::Value> {
    let path = Path::new("/var/lib/offgrid/web-status.json");
    let verified = fs::symlink_metadata(path)
        .ok()
        .filter(|meta| {
            meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0 && meta.len() < 1_000_000
        })
        .and_then(|_| {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .ok()
        })
        .and_then(|file| {
            serde_json::from_reader::<_, serde_json::Value>(file.take(1_000_000)).ok()
        });
    verified.filter(|s| s.get("manager").and_then(|v| v.as_str()) == Some("offgrid-web-v1"))
}
fn web_sync_required(state: &State, status: Option<&serde_json::Value>) -> bool {
    status.is_some_and(|s| {
        s.get("active").and_then(|v| v.as_bool()) == Some(true)
            && s.get("web_policy") != serde_json::to_value(&state.policy.web).ok().as_ref()
    })
}
fn web_protection_view(
    state: &State,
    status: Option<&serde_json::Value>,
) -> Option<serde_json::Value> {
    let status = status?;
    if status.get("web_policy") != serde_json::to_value(&state.policy.web).ok().as_ref() {
        return None;
    }
    let strings = |value: Option<&serde_json::Value>| -> Vec<String> {
        value
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str())
                    .filter(|s| s.len() <= 2048)
                    .take(32)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    };
    let configured = status.get("local_proxy").and_then(|v| v.as_bool()) == Some(true)
        && state.policy.web.enabled;
    Some(
        serde_json::json!({"proxy_requested":status.get("proxy_mode_requested").or_else(||status.get("local_proxy")).and_then(|v|v.as_bool()).unwrap_or(false),
        "proxy_configured":configured,"browsers":strings(status.get("coverage").and_then(|v|v.get("managed_browsers"))),
        "engines":strings(status.get("safesearch_engines")),"warnings":strings(status.get("warnings"))}),
    )
}
fn snapshot(state: &State, clock: &Clock, runtime: &enforcement::Runtime) -> serde_json::Value {
    let web_status = read_web_status();
    let time_status = runtime.time_status(state, clock);
    serde_json::to_value(Snapshot {
        schema_version: 1,
        administrator_required: uid() == 0,
        policy: &state.policy,
        pending: state
            .pending
            .iter()
            .map(|p| PendingView {
                id: p.id,
                scope: p.scope.clone(),
                remaining_seconds: p.remaining(clock),
            })
            .collect(),
        usage_seconds: &state.usage_seconds,
        diagnostics: diagnostics(state, runtime, web_status.as_ref()),
        clock_notice: state.clock_notice,
        web_sync_required: web_sync_required(state, web_status.as_ref()),
        web_protection: web_protection_view(state, web_status.as_ref()),
        workstation_available: true,
        password_handler_available: true,
        passwords_stored: state.password_vault.is_some(),
        password_keyring_id: state.password_keyring_id.as_deref(),
        service_local_minute: time_status.minute,
        verified_time: time_status,
        timezones: verified_time::available_timezones(),
        applications: &runtime.applications,
        enforcement: &runtime.status,
    })
    .expect("snapshot is serializable")
}
fn serve(
    mut stream: UnixStream,
    state: &mut State,
    path: &Path,
    runtime: &mut enforcement::Runtime,
    desktop_uid: u32,
    protected: bool,
) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let peer = peer_uid(&stream)?;
    if peer != desktop_uid && !(protected && peer == 0) {
        return Err(io_error("Unauthorised peer"));
    }
    let mut raw = Vec::new();
    BufReader::new((&mut stream).take(MAX_MESSAGE + 1)).read_until(b'\n', &mut raw)?;
    let result = if raw.len() as u64 > MAX_MESSAGE || raw.last() != Some(&b'\n') {
        serde_json::json!({"ok":false,"error":"Message is too large or incomplete."})
    } else {
        match serde_json::from_slice::<Request>(&raw) {
            Err(_) => serde_json::json!({"ok":false,"error":"Invalid request."}),
            Ok(request) if !access::permitted(peer, desktop_uid, protected, &request) => {
                serde_json::json!({"ok":false,"error":"Administrator authentication is required to save or activate restrictions."})
            }
            Ok(request) => {
                let c = clock()?;
                let mut next = state.clone();
                let validated = if let Request::SavePolicy { policy } = &request {
                    runtime.validate_policy(state, policy)
                } else {
                    Ok(())
                };
                let mut revealed = None;
                let validated = validated.and_then(|_| {
                    if protected {
                        removal_authority::validate_system_request(state, &request)
                    } else {
                        Ok(())
                    }
                });
                let applied = validated.and_then(|_| {
                    if matches!(
                        request,
                        Request::StorePasswords { .. } | Request::ReadPasswords { .. }
                    ) {
                        next.reconcile_clock(&c);
                        revealed = passwords::operation(&request, &mut next)?;
                        Ok(())
                    } else {
                        next.apply(request, &c)
                    }
                });
                match applied {
                    Err(message) => serde_json::json!({"ok":false,"error":message}),
                    Ok(()) => {
                        if serde_json::to_vec(state).map_err(io_error)?
                            != serde_json::to_vec(&next).map_err(io_error)?
                        {
                            // A durability failure is fatal: don't continue with potentially divergent memory/disk.
                            if let Err(e) = save(path, &next) {
                                eprintln!("Save failed: {e}");
                                std::process::exit(1);
                            }
                        }
                        if state.policy != next.policy {
                            runtime.policy_changed();
                        }
                        *state = next;
                        let mut data = snapshot(state, &c, runtime);
                        if let Some(entries) = revealed {
                            data["revealed_passwords"] =
                                serde_json::to_value(entries).map_err(io_error)?;
                        }
                        serde_json::json!({"ok":true,"data":data})
                    }
                }
            }
        }
    };
    serde_json::to_writer(&mut stream, &result).map_err(io_error)?;
    stream.write_all(b"\n")
}
struct SocketGuard(PathBuf);
impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
fn run() -> io::Result<()> {
    let protected = env::args().nth(1).as_deref() == Some("--system");
    let config = if protected {
        if uid() != 0 {
            return Err(io_error("System mode requires root."));
        }
        Some(access::Config::load().map_err(io_error)?)
    } else {
        if uid() == 0 {
            return Err(io_error("Root requires explicit --system mode."));
        }
        if env::var_os("OFFGRID_STATE_DIR").is_none() {
            return Err(io_error("Use the installed system service; development requires an explicit OFFGRID_STATE_DIR."));
        }
        None
    };
    let desktop_uid = config.as_ref().map_or_else(uid, |c| c.desktop_uid);
    if let Some(config) = &config {
        // Only root-owned fixed configuration supplies catalog paths. Never execute launchers.
        env::set_var("HOME", &config.desktop_home);
        env::set_var("XDG_DATA_HOME", config.desktop_home.join(".local/share"));
        env::remove_var("XDG_DATA_DIRS");
        env::remove_var("OFFGRID_DISABLE_ENFORCEMENT");
        env::remove_var("OFFGRID_TEST_APPLICATIONS_DIR");
    }
    // Avoid writing live secrets to a core dump after a crash.
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let dir = if protected {
        PathBuf::from("/var/lib/offgrid/session")
    } else {
        state_dir()?
    };
    private_dir(&dir)?;
    let lock = open_private(&dir.join("service.lock"))?;
    lock.try_lock_exclusive()
        .map_err(|_| io_error("Another OFFGRID service instance is already running."))?;
    let path = dir.join("state.json");
    if protected && !path.try_exists()? {
        return Err(io_error(
            "Protected state is missing. Explicit state migration or initialization is required.",
        ));
    }
    let mut state = load(&path)?;
    state.reconcile_clock(&clock()?);
    save(&path, &state)?;
    let socket_path = if protected {
        let runtime = Path::new("/run/offgrid");
        let meta = fs::symlink_metadata(runtime)?;
        if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(io_error("Unsafe system runtime directory."));
        }
        PathBuf::from(access::SOCKET)
    } else {
        dir.join("service.sock")
    };
    match fs::symlink_metadata(&socket_path) {
        Ok(meta) => {
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_socket() || meta.uid() != uid() {
                return Err(io_error("Unsafe socket path."));
            }
            fs::remove_file(&socket_path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(&socket_path)?;
    fs::set_permissions(
        &socket_path,
        fs::Permissions::from_mode(if protected { 0o666 } else { 0o600 }),
    )?;
    let _guard = SocketGuard(socket_path);
    listener.set_nonblocking(true)?;
    let mut runtime = enforcement::Runtime::for_user(desktop_uid);
    runtime.foreground_legacy_namespace = config.and_then(|c| c.foreground_legacy_namespace);
    eprintln!("OFFGRID: local service ready. Foreground accounting requires a fresh observer.");
    loop {
        let c = clock()?;
        // Persist a usage increment BEFORE acting on that increment. Policy changes
        // are also saved before acknowledgement, so closing the UI cannot reset them.
        let mut next = state.clone();
        match runtime.tick(&mut next, &c) {
            Ok(true) => {
                save(&path, &next)?;
                state = next;
                runtime.enforce();
            }
            Ok(false) => runtime.enforce(),
            Err(error) => runtime.mark_error(error),
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if let Err(e) = serve(
                    stream,
                    &mut state,
                    &path,
                    &mut runtime,
                    desktop_uid,
                    protected,
                ) {
                    eprintln!("Request interrupted: {e}");
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100))
            }
            Err(e) => return Err(e),
        }
    }
}
fn main() {
    if env::args().nth(1).as_deref() == Some("--check-network-time") {
        let result = (|| -> Result<(), String> {
            let pair = verified_time::fetch_pair()?;
            let c = clock().map_err(|e| e.to_string())?;
            let anchor =
                offgrid_core::trusted_time::TimeAnchor::consensus(&pair[0], &pair[1], &c, None)?;
            let mut state = State {
                time_anchor: Some(anchor),
                ..State::default()
            };
            state.policy.evening.timezone = verified_time::initial_timezone();
            println!(
                "{}",
                serde_json::to_string(&verified_time::VerifiedTime::new(false).status(&state, &c))
                    .map_err(|e| e.to_string())?
            );
            Ok(())
        })();
        if let Err(error) = result {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    if let Err(e) = run() {
        eprintln!("OFFGRID: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod web_status_tests {
    use super::*;

    #[test]
    fn missing_or_stale_status_does_not_claim_coverage() {
        let state = State::default();
        assert!(web_protection_view(&state, None).is_none());
        let status = serde_json::json!({"web_policy":{"enabled":true},"local_proxy":true});
        assert!(web_protection_view(&state, Some(&status)).is_none());
        assert!(web_sync_required(
            &state,
            Some(&serde_json::json!({"active":true,"web_policy":{}}))
        ));
    }

    #[test]
    fn prepared_proxy_does_not_claim_active_protection() {
        let state = State::default();
        let status = serde_json::json!({"web_policy":state.policy.web,"proxy_mode_requested":true,"local_proxy":false,
            "coverage":{"managed_browsers":[]},"safesearch_engines":[]});
        let view = web_protection_view(&state, Some(&status)).unwrap();
        assert_eq!(view["proxy_requested"], true);
        assert_eq!(view["proxy_configured"], false);
        assert_eq!(view["engines"], serde_json::json!([]));
    }

    #[test]
    fn configured_proxy_reports_only_bounded_string_coverage() {
        let mut state = State::default();
        state.policy.web.enabled = true;
        let status = serde_json::json!({"web_policy":state.policy.web,"proxy_mode_requested":true,"local_proxy":true,
            "coverage":{"managed_browsers":["Firefox",42]},"safesearch_engines":["Google","Bing"],
            "warnings":["Brave Snap is not verified", "x".repeat(2049)]});
        let view = web_protection_view(&state, Some(&status)).unwrap();
        assert_eq!(view["proxy_configured"], true);
        assert_eq!(view["browsers"], serde_json::json!(["Firefox"]));
        assert_eq!(view["engines"], serde_json::json!(["Google", "Bing"]));
        assert_eq!(
            view["warnings"],
            serde_json::json!(["Brave Snap is not verified"])
        );
    }
    #[test]
    fn saved_timezone_is_not_redetected_on_service_restart() {
        let directory =
            std::env::temp_dir().join(format!("offgrid-saved-zone-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("state.json");
        let mut state = State::default();
        state.policy.evening.timezone = "America/New_York".into();
        save(&path, &state).unwrap();
        let restored = load(&path).unwrap();
        assert_eq!(restored.policy.evening.timezone, "America/New_York");
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[cfg(test)]
mod protected_ipc_tests {
    use super::*;

    #[test]
    fn desktop_vault_request_reaches_validation_in_system_mode() {
        if uid() == 0 {
            return;
        }
        let (mut client, server) = UnixStream::pair().unwrap();
        let mut state = State::default();
        let before = serde_json::to_value(&state).unwrap();
        let request = Request::StorePasswords {
            keyring_id: None,
            master_password: "short".into(),
            entries: vec![],
            unlock_delay_minutes: 1,
        };
        serde_json::to_writer(&mut client, &request).unwrap();
        client.write_all(b"\n").unwrap();
        let mut runtime = enforcement::Runtime::new();
        serve(
            server,
            &mut state,
            Path::new("/offgrid-test-must-not-write"),
            &mut runtime,
            uid(),
            true,
        )
        .unwrap();
        let response: serde_json::Value = serde_json::from_reader(BufReader::new(client)).unwrap();
        assert_eq!(response["ok"], false);
        assert_eq!(
            response["error"],
            "Use a master passphrase of 12 to 1024 characters."
        );
        assert_eq!(serde_json::to_value(&state).unwrap(), before);
    }

    #[test]
    fn unprivileged_direct_socket_write_does_not_change_policy_or_create_state() {
        if uid() == 0 {
            return;
        }
        let (mut client, server) = UnixStream::pair().unwrap();
        let mut state = State::default();
        let before = serde_json::to_value(&state).unwrap();
        let request = Request::SavePolicy {
            policy: state.policy.clone(),
        };
        serde_json::to_writer(&mut client, &request).unwrap();
        client.write_all(b"\n").unwrap();
        let mut runtime = enforcement::Runtime::new();
        // A successful write would fail on this path. Access denial must precede persistence.
        serve(
            server,
            &mut state,
            Path::new("/offgrid-test-must-not-write"),
            &mut runtime,
            uid(),
            true,
        )
        .unwrap();
        let response: serde_json::Value = serde_json::from_reader(BufReader::new(client)).unwrap();
        assert_eq!(response["ok"], false);
        assert!(response["error"]
            .as_str()
            .unwrap()
            .contains("Administrator authentication"));
        assert_eq!(serde_json::to_value(&state).unwrap(), before);
    }
}

//! Application discovery and current-user process observation.
//! No shell commands are evaluated, and no privileged process is signalled.
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::{self, Read},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

#[derive(Serialize, Clone, Debug)]
pub struct Application {
    pub id: String,
    pub name: String,
    /// Canonical executable, `flatpak:ID`, or `snap:NAME`.
    pub executable: String,
    pub supported: bool,
    pub reason: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub uid: u32,
    pub start_time: u64,
    pub executable: PathBuf,
}
#[derive(Clone, Debug)]
pub struct RunningApp {
    pub id: String,
    pub processes: Vec<ProcessIdentity>,
}

fn desktop_values(content: &str) -> BTreeMap<&str, &str> {
    let mut inside = false;
    let mut values = BTreeMap::new();
    for line in content.lines().map(str::trim) {
        if line.starts_with('[') {
            inside = line == "[Desktop Entry]";
            continue;
        }
        if inside && !line.starts_with('#') {
            if let Some((key, value)) = line.split_once('=') {
                values.insert(key.trim(), value.trim());
            }
        }
    }
    values
}

// Tokenization of Desktop Entry Exec values, not shell syntax.
fn exec_tokens(input: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut token = String::new();
    let mut quoted = false;
    let mut chars = input.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => quoted = !quoted,
            '\\' => token.push(chars.next().ok_or("Escape Exec incompleto")?),
            c if c.is_whitespace() && !quoted => {
                if !token.is_empty() {
                    args.push(std::mem::take(&mut token));
                }
            }
            c => token.push(c),
        }
    }
    if quoted {
        return Err("Unterminated Exec quotes".into());
    }
    if !token.is_empty() {
        args.push(token);
    }
    args.into_iter()
        .filter_map(|arg| {
            if matches!(
                arg.as_str(),
                "%f" | "%F"
                    | "%u"
                    | "%U"
                    | "%i"
                    | "%c"
                    | "%k"
                    | "%d"
                    | "%D"
                    | "%n"
                    | "%N"
                    | "%v"
                    | "%m"
            ) {
                return None;
            }
            let mut output = String::new();
            let mut chars = arg.chars();
            while let Some(c) = chars.next() {
                if c == '%' {
                    match chars.next() {
                        Some('%') => output.push('%'),
                        _ => return Some(Err("Invalid or embedded Exec field code".into())),
                    }
                } else {
                    output.push(c);
                }
            }
            Some(Ok(output))
        })
        .collect()
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}
fn protected(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .trim_end_matches(" (deleted)")
        .to_ascii_lowercase();
    matches!(
        name.as_str(),
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "fish"
            | "sudo"
            | "su"
            | "pkexec"
            | "login"
            | "systemd"
            | "init"
            | "xorg"
            | "xwayland"
            | "nautilus"
            | "nemo"
            | "dolphin"
            | "thunar"
            | "pcmanfm"
            | "gnome-control-center"
            | "unity-control-center"
            | "cinnamon-settings"
            | "systemsettings"
            | "systemsettings5"
            | "xfce4-settings-manager"
            | "mate-control-center"
            | "nm-connection-editor"
            | "nm-applet"
            | "nmtui"
            | "org.gnome.settings"
            | "gnome-system-monitor"
            | "mate-system-monitor"
            | "plasma-systemmonitor"
            | "ksysguard"
            | "xfce4-taskmanager"
            | "org.gnome.systemmonitor"
            | "org.kde.plasma-systemmonitor"
            | "gnome-terminal"
            | "gnome-terminal-server"
            | "kgx"
            | "konsole"
            | "xterm"
            | "alacritty"
            | "kitty"
            | "tilix"
            | "xfce4-terminal"
            | "terminator"
            | "mate-terminal"
            | "cinnamon"
            | "plasmashell"
            | "xfce4-session"
            | "xfwm4"
            | "kwin_wayland"
            | "kwin_x11"
            | "sway"
            | "weston"
    ) || name.starts_with("offgrid-")
        || matches!(
            name.as_str(),
            "offgrid" | "session-perimissions" | "integrity-os"
        )
        || matches!(
            name.as_str(),
            "gnome-shell"
                | "gnome-session"
                | "gnome-session-binary"
                | "gnome-keyring-daemon"
                | "gnome-screensaver"
                | "gnome-settings-daemon"
                | "gnome-shell-calendar-server"
        )
        || name.starts_with("gsd-")
        || name.starts_with("dbus-")
        || name.starts_with("gdm")
        || name.starts_with("polkit-")
}
fn shared_interpreter(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name.starts_with("python")
        || matches!(
            name,
            "node"
                | "nodejs"
                | "electron"
                | "java"
                | "perl"
                | "ruby"
                | "wine"
                | "wine64"
                | "bwrap"
                | "flatpak"
                | "snap"
                | "env"
                | "gtk-launch"
                | "gio"
        )
}
fn resolve_executable(command: &str) -> Option<PathBuf> {
    let candidates = if command.contains('/') {
        vec![PathBuf::from(command)]
    } else {
        env::split_paths(&env::var_os("PATH").unwrap_or_default())
            .map(|root| root.join(command))
            .chain(env::var_os("HOME").into_iter().flat_map(|home| {
                let home = PathBuf::from(home);
                [
                    home.join(".local/bin").join(command),
                    home.join("bin").join(command),
                ]
            }))
            .collect()
    };
    candidates.into_iter().find_map(|candidate| {
        if !candidate.is_absolute() {
            return None;
        }
        let canonical = fs::canonicalize(candidate).ok()?;
        let meta = fs::metadata(&canonical).ok()?;
        (meta.is_file() && meta.permissions().mode() & 0o111 != 0).then_some(canonical)
    })
}
fn is_elf(path: &Path) -> bool {
    let mut magic = [0; 4];
    fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok()
        && magic == *b"\x7fELF"
        && fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}
// Resolve established bundle layouts without running or evaluating a script.
fn native_wrapper(command: &str, script: &Path) -> Option<PathBuf> {
    let parent = script.parent()?;
    let name = basename(command);
    let mut candidates = vec![
        parent.join(format!("{name}.bin")),
        parent.parent()?.join(name),
    ];
    match name.to_ascii_lowercase().as_str() {
        "virtualbox" => candidates.extend([
            parent.join("VirtualBox"),
            PathBuf::from("/usr/lib/virtualbox/VirtualBox"),
            PathBuf::from("/usr/lib64/virtualbox/VirtualBox"),
        ]),
        "google-chrome" | "google-chrome-stable" => candidates.push(parent.join("chrome")),
        "brave-browser" | "brave-browser-stable" => candidates.push(parent.join("brave")),
        "firefox" => candidates.push(PathBuf::from("/usr/lib/firefox/firefox")),
        "libreoffice" | "soffice" => {
            candidates.push(PathBuf::from("/usr/lib/libreoffice/program/soffice.bin"))
        }
        _ => (),
    }
    candidates
        .into_iter()
        .filter_map(|p| fs::canonicalize(p).ok())
        .find(|p| is_elf(p) && !protected(p) && !shared_interpreter(p))
}
fn script_interpreter(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name.starts_with("python") || matches!(name, "node" | "nodejs" | "perl" | "ruby")
}
fn interpreted_script(path: &Path) -> bool {
    let Ok(file) = fs::File::open(path) else {
        return false;
    };
    let mut header = String::new();
    if file.take(256).read_to_string(&mut header).is_err() {
        return false;
    }
    let Some(line) = header.lines().next().and_then(|s| s.strip_prefix("#!")) else {
        return false;
    };
    line.split_whitespace()
        .any(|part| script_interpreter(Path::new(part)))
}
fn script_argument(argument: &str) -> Option<PathBuf> {
    let path = Path::new(argument);
    if !path.is_absolute() {
        return None;
    }
    let path = fs::canonicalize(path).ok()?;
    fs::metadata(&path)
        .is_ok_and(|m| m.is_file())
        .then_some(path)
}
fn executable_hint(exec: &str, snap_name: Option<&str>) -> Result<String, String> {
    let mut args = exec_tokens(exec)?;
    if args.is_empty() {
        return Err("Missing Exec command".into());
    }
    if basename(&args[0]) == "env" {
        args.remove(0);
        loop {
            if args.first().is_some_and(|a| a == "--") {
                args.remove(0);
                break;
            }
            if args.first().is_some_and(|a| a == "-u" || a == "--unset") {
                if args.len() < 3 {
                    return Err("Incomplete env wrapper".into());
                }
                args.drain(0..2);
                continue;
            }
            if args
                .first()
                .is_some_and(|a| a.contains('=') && !a.starts_with('-'))
            {
                args.remove(0);
                continue;
            }
            break;
        }
    }
    let command = args.first().ok_or("Missing Exec command")?;
    if args
        .iter()
        .any(|arg| arg.starts_with("--app-id=") || arg.starts_with("--app="))
    {
        return Err("Web app/PWA shares a browser process and cannot be isolated safely".into());
    }
    if let Some(name) = snap_name.filter(|v| valid_package_id(v)) {
        if protected(Path::new(name)) {
            return Err("Recovery component: excluded to preserve task termination".into());
        }
        return Ok(format!("snap:{name}"));
    }
    if command.starts_with("/snap/bin/") {
        let name = basename(command).split('.').next().unwrap_or("");
        if valid_package_id(name) {
            if protected(Path::new(name)) {
                return Err("Recovery component: excluded to preserve task termination".into());
            }
            return Ok(format!("snap:{name}"));
        }
    }
    if basename(command) == "flatpak" {
        let run = args
            .iter()
            .position(|a| a == "run")
            .ok_or("Wrapper Flatpak non supportato")?;
        // Flatpak launcher options use --key=value in exported desktop entries.
        let app = args
            .iter()
            .skip(run + 1)
            .find(|a| !a.starts_with('-'))
            .ok_or("ID Flatpak mancante")?;
        if valid_package_id(app) {
            if protected(Path::new(app)) {
                return Err("Recovery component: excluded to preserve task termination".into());
            }
            return Ok(format!("flatpak:{app}"));
        }
        return Err("Invalid Flatpak ID".into());
    }
    let mut path = resolve_executable(command).ok_or("Executable not found in the session PATH")?;
    if protected(&path) {
        return Err(
            "Session, recovery or OFFGRID component: excluded to prevent a session lockout".into(),
        );
    }
    if script_interpreter(&path) {
        // A concrete script argument distinguishes apps sharing Python/Node;
        // inline code and module launches remain deliberately unsupported.
        let script = args
            .iter()
            .skip(1)
            .find(|arg| !matches!(arg.as_str(), "-O" | "-OO" | "-B" | "--"));
        if let Some(script) = script
            .filter(|s| !s.starts_with('-'))
            .and_then(|s| script_argument(s))
        {
            if !protected(&script) {
                return Ok(format!("script:{}", script.display()));
            }
        }
    }
    if shared_interpreter(&path) {
        return Err("Shared launcher: application identity cannot be safely distinguished".into());
    }
    let mut header = [0u8; 2];
    if fs::File::open(&path)
        .and_then(|mut f| f.read_exact(&mut header))
        .is_ok()
        && header == *b"#!"
    {
        if let Some(native) = native_wrapper(command, &path) {
            path = native;
        } else if interpreted_script(&path) {
            return Ok(format!("script:{}", path.display()));
        } else {
            return Err("Script launcher: the actual executable cannot be identified yet".into());
        }
    }
    Ok(path.to_string_lossy().into_owned())
}
fn valid_package_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 200
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}
fn parse_application(id: String, content: &str) -> Option<Application> {
    let values = desktop_values(content);
    if values.get("Type") != Some(&"Application") || values.get("Hidden") == Some(&"true") {
        return None;
    }
    let name = values.get("Name").copied().unwrap_or(&id).to_owned();
    let exec = values.get("Exec").copied().unwrap_or("");
    let result = if values.get("Terminal") == Some(&"true") {
        Err("Terminal application excluded to preserve session recovery".into())
    } else if matches!(
        id.as_str(),
        "offgrid.desktop" | "it.offgrid.desktop.desktop" | "it.offgrid.desktop"
    ) || id.to_ascii_lowercase().contains("gnome-terminal")
    {
        Err("OFFGRID or recovery terminal component excluded".into())
    } else {
        executable_hint(exec, values.get("X-SnapInstanceName").copied())
    };
    Some(match result {
        Ok(executable) => Application {
            id: format!("app:{id}"),
            name,
            executable,
            supported: true,
            reason: None,
        },
        Err(reason) => Application {
            id: format!("app:{id}"),
            name,
            executable: exec.to_owned(),
            supported: false,
            reason: Some(reason),
        },
    })
}
fn desktop_roots() -> Vec<PathBuf> {
    // Explicit unprivileged integration fixture: never let a Workstation test
    // discover or signal the operator's real Snap/Flatpak/desktop applications.
    if unsafe { libc::geteuid() } != 0 && env::var_os("OFFGRID_STATE_DIR").is_some() {
        if let Some(root) = env::var_os("OFFGRID_TEST_APPLICATIONS_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
        {
            return vec![root];
        }
    }
    let home = env::var_os("HOME").map(PathBuf::from);
    let mut roots = Vec::new();
    if let Some(root) = env::var_os("XDG_DATA_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|h| h.join(".local/share")))
    {
        roots.push(root.join("applications"));
    }
    if let Some(home) = &home {
        roots.push(home.join(".local/share/flatpak/exports/share/applications"));
    }
    let data_dirs = env::var_os("XDG_DATA_DIRS")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".into());
    roots.extend(
        env::split_paths(&data_dirs)
            .filter(|p| p.is_absolute())
            .map(|p| p.join("applications")),
    );
    roots.push("/var/lib/flatpak/exports/share/applications".into());
    roots.push("/var/lib/snapd/desktop/applications".into());
    roots
}
fn desktop_files(root: &Path, directory: &Path, depth: usize, output: &mut Vec<(String, PathBuf)>) {
    if depth > 8 || output.len() > 10_000 {
        return;
    }
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && !entry.file_type().is_ok_and(|t| t.is_symlink()) {
            desktop_files(root, &path, depth + 1, output);
        } else if path.extension().is_some_and(|e| e == "desktop") {
            if let Ok(relative) = path.strip_prefix(root) {
                let id = relative.to_string_lossy().replace('/', "-");
                if valid_package_id(&id) {
                    output.push((id, path));
                }
            }
        }
    }
}
/// Enumerate desktop applications without executing launcher commands.
/// Hidden entries mask lower-priority copies; unsupported apps carry a reason.
pub fn applications() -> Vec<Application> {
    let mut seen = BTreeSet::new();
    let mut result = Vec::new();
    for root in desktop_roots() {
        let mut files = Vec::new();
        desktop_files(&root, &root, 0, &mut files);
        files.sort_by(|a, b| a.0.cmp(&b.0));
        for (id, path) in files {
            if !seen.insert(id.clone()) {
                continue;
            }
            let Ok(metadata) = fs::metadata(&path) else {
                continue;
            };
            if metadata.len() > 512 * 1024 {
                continue;
            }
            let Ok(content) = fs::read_to_string(path) else {
                continue;
            };
            if let Some(app) = parse_application(id, &content) {
                result.push(app);
            }
        }
    }
    result.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.id.cmp(&b.id))
    });
    result
}
fn parse_start_time(content: &str) -> Result<u64, String> {
    let after = content
        .rsplit_once(')')
        .ok_or("Stat processo non valido")?
        .1;
    after
        .split_whitespace()
        .nth(19)
        .ok_or("Stat processo incompleto")?
        .parse()
        .map_err(|_| "Invalid process start time".into())
}
fn read_identity(proc_root: &Path, pid: u32, uid: u32) -> io::Result<ProcessIdentity> {
    let dir = proc_root.join(pid.to_string());
    // Linux may expose a non-dumpable desktop process's /proc directory
    // as root-owned. Verify its actual credentials in status below.
    let owner = fs::metadata(&dir)?.uid();
    if owner != uid && owner != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "UID diverso",
        ));
    }
    let status = fs::read_to_string(dir.join("status"))?;
    let ids = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .ok_or_else(|| io::Error::other("UID mancante"))?
        .split_whitespace()
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(io::Error::other)?;
    if ids.len() != 4 || ids.iter().any(|id| *id != uid) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "UID privilegiato o diverso",
        ));
    }
    let start_time =
        parse_start_time(&fs::read_to_string(dir.join("stat"))?).map_err(io::Error::other)?;
    let executable = fs::read_link(dir.join("exe"))?;
    if protected(&executable) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Processo critico escluso",
        ));
    }
    Ok(ProcessIdentity {
        pid,
        uid,
        start_time,
        executable,
    })
}
fn matches_application(app: &Application, identity: &ProcessIdentity, proc_root: &Path) -> bool {
    if let Some(script) = app.executable.strip_prefix("script:") {
        if !script_interpreter(&identity.executable) {
            return false;
        }
        let Ok(file) = fs::File::open(proc_root.join(identity.pid.to_string()).join("cmdline"))
        else {
            return false;
        };
        let mut raw = Vec::new();
        if file.take(65537).read_to_end(&mut raw).is_err() || raw.len() > 65536 {
            return false;
        }
        let mut args = raw.split(|b| *b == 0).skip(1).filter(|s| !s.is_empty());
        let candidate = args.find(|arg| !matches!(*arg, b"-O" | b"-OO" | b"-B" | b"--"));
        return candidate
            .and_then(|arg| std::str::from_utf8(arg).ok())
            .filter(|arg| !arg.starts_with('-'))
            .and_then(|arg| {
                let path = Path::new(arg);
                fs::canonicalize(if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    proc_root
                        .join(identity.pid.to_string())
                        .join("cwd")
                        .join(path)
                })
                .ok()
            })
            .is_some_and(|p| p == Path::new(script));
    }
    if let Some(id) = app.executable.strip_prefix("flatpak:") {
        let content = fs::read_to_string(
            proc_root
                .join(identity.pid.to_string())
                .join("root/.flatpak-info"),
        )
        .unwrap_or_default();
        return desktop_values_flatpak(&content).as_deref() == Some(id);
    }
    let exe = identity.executable.to_string_lossy();
    if let Some(name) = app.executable.strip_prefix("snap:") {
        // Match the mounted bundle path; never confuse /usr/bin/snap with an app.
        return exe.starts_with(&format!("/snap/{name}/"));
    }
    let exe = exe.trim_end_matches(" (deleted)");
    if exe == app.executable {
        return true;
    }
    // A VM window is a separate ELF, not a child exemption for an allowed shell.
    let primary = Path::new(&app.executable);
    primary.file_name().is_some_and(|n| n == "VirtualBox")
        && primary.parent() == Path::new(exe).parent()
        && Path::new(exe).file_name().is_some_and(|n| {
            matches!(
                n.to_str(),
                Some("VirtualBoxVM" | "VBoxHeadless" | "VBoxSDL")
            )
        })
}
fn desktop_values_flatpak(content: &str) -> Option<String> {
    let mut in_app = false;
    for line in content.lines().map(str::trim) {
        if line.starts_with('[') {
            in_app = line == "[Application]";
        } else if in_app {
            if let Some(id) = line.strip_prefix("name=") {
                return Some(id.to_owned());
            }
        }
    }
    None
}
/// Observe only current-user executable identities. One entry per logical app;
/// multiple processes do not multiply the elapsed time counted by the caller.
pub fn observe(apps: &[Application]) -> Result<Vec<RunningApp>, String> {
    observe_for_uid(apps, unsafe { libc::geteuid() })
}

/// System coordinator: restrict observation to one configured non-root account.
pub fn observe_for_uid(apps: &[Application], uid: u32) -> Result<Vec<RunningApp>, String> {
    if uid == 0 || (unsafe { libc::geteuid() } != 0 && unsafe { libc::geteuid() } != uid) {
        return Err("Observation is not authorised for this account".into());
    }
    let entries =
        fs::read_dir("/proc").map_err(|e| format!("Lettura /proc non disponibile: {e}"))?;
    let mut running: BTreeMap<String, Vec<ProcessIdentity>> = BTreeMap::new();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse().ok())
        else {
            continue;
        };
        let Ok(identity) = read_identity(Path::new("/proc"), pid, uid) else {
            continue;
        };
        for app in apps.iter().filter(|app| app.supported) {
            if matches_application(app, &identity, Path::new("/proc")) {
                running
                    .entry(app.id.clone())
                    .or_default()
                    .push(identity.clone());
            }
        }
    }
    Ok(running
        .into_iter()
        .map(|(id, processes)| RunningApp { id, processes })
        .collect())
}
pub(crate) fn process_enforcement_available() -> bool {
    let descriptor = unsafe { libc::syscall(libc::SYS_pidfd_open, std::process::id(), 0) };
    if descriptor < 0 {
        return false;
    }
    unsafe {
        libc::close(descriptor as i32);
    }
    fs::read_dir("/proc").is_ok()
}

/// Send SIGTERM to the observed process, pinned by pidfd, after rechecking its
/// UID, executable and start time. Never fall back to a racy PID-only kill.
pub fn terminate(identity: &ProcessIdentity) -> Result<(), String> {
    terminate_for_uid(identity, unsafe { libc::geteuid() })
}

/// Signal only identities owned by the configured non-root desktop UID.
pub fn terminate_for_uid(identity: &ProcessIdentity, uid: u32) -> Result<(), String> {
    signal_for_uid(identity, uid, libc::SIGTERM)
}
/// Escalate only after the authority has observed the same still-blocked identity
/// through its grace period. Uses the same uid/start-time/executable checks.
pub fn force_terminate_for_uid(identity: &ProcessIdentity, uid: u32) -> Result<(), String> {
    signal_for_uid(identity, uid, libc::SIGKILL)
}
fn signal_for_uid(identity: &ProcessIdentity, uid: u32, signal: libc::c_int) -> Result<(), String> {
    if uid == 0
        || (unsafe { libc::geteuid() } != 0 && unsafe { libc::geteuid() } != uid)
        || identity.uid != uid
        || identity.pid <= 1
        || identity.pid == std::process::id()
        || protected(&identity.executable)
    {
        return Err("Termination is not authorised or targets an excluded critical process".into());
    }
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, identity.pid, 0) };
    if raw < 0 {
        return Err(format!(
            "pidfd non disponibile per il processo: {}",
            io::Error::last_os_error()
        ));
    }
    use std::os::fd::{AsRawFd, FromRawFd};
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw as i32) };
    let current = read_identity(Path::new("/proc"), identity.pid, uid)
        .map_err(|e| format!("Cannot verify process identity: {e}"))?;
    if current != *identity {
        return Err("The process identity changed; no signal was sent".into());
    }
    let result = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if result != 0 {
        return Err(format!(
            "SIGTERM non riuscito: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nondisplay_applications_are_listed_and_hidden_entries_still_mask() {
        let app = parse_application(
            "handler.desktop".into(),
            "[Desktop Entry]\nType=Application\nName=Handler\nNoDisplay=true\nExec=/bin/sleep 10\n",
        )
        .unwrap();
        assert!(app.supported);
        assert!(parse_application(
            "removed.desktop".into(),
            "[Desktop Entry]\nType=Application\nHidden=true\nExec=/bin/sleep\n"
        )
        .is_none());
    }
    #[test]
    fn resolves_virtualbox_wrapper_without_executing_it_and_matches_vm_companions() {
        use std::os::unix::fs::symlink;
        let root = env::temp_dir().join(format!("ws-wrapper-{}", std::process::id()));
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("bundle")).unwrap();
        let script = root.join("bundle/VBox.sh");
        fs::write(&script, b"#!/bin/sh\nexit 99\n").unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let real = root.join("bundle/VirtualBox");
        fs::copy("/bin/sleep", &real).unwrap();
        symlink(&script, root.join("bin/VirtualBox")).unwrap();
        let hint = executable_hint(root.join("bin/VirtualBox").to_str().unwrap(), None).unwrap();
        assert_eq!(Path::new(&hint), real);
        let app = Application {
            id: "app:virtualbox.desktop".into(),
            name: "VirtualBox".into(),
            executable: hint,
            supported: true,
            reason: None,
        };
        let identity = ProcessIdentity {
            pid: 42,
            uid: 1000,
            start_time: 1,
            executable: root.join("bundle/VirtualBoxVM"),
        };
        assert!(matches_application(&app, &identity, Path::new("/proc")));
        assert!(!matches_application(
            &app,
            &ProcessIdentity {
                executable: root.join("bundle/VBoxSVC"),
                ..identity
            },
            Path::new("/proc")
        ));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn interpreter_identity_requires_the_exact_script_not_another_python_process() {
        let root = env::temp_dir().join(format!("ws-script-{}", std::process::id()));
        fs::create_dir_all(root.join("42")).unwrap();
        let script = root.join("app.py");
        fs::write(&script, b"import time\n").unwrap();
        let hint =
            executable_hint(&format!("/usr/bin/python3 {}", script.display()), None).unwrap();
        assert!(hint.starts_with("script:"));
        let app = Application {
            id: "app:script.desktop".into(),
            name: "Script".into(),
            executable: hint,
            supported: true,
            reason: None,
        };
        let identity = ProcessIdentity {
            pid: 42,
            uid: 1000,
            start_time: 1,
            executable: fs::canonicalize("/usr/bin/python3").unwrap(),
        };
        fs::write(
            root.join("42/cmdline"),
            format!("python3\0{}\0", script.display()),
        )
        .unwrap();
        assert!(matches_application(&app, &identity, &root));
        fs::write(root.join("42/cmdline"), b"python3\0-c\0unrelated code\0").unwrap();
        assert!(!matches_application(&app, &identity, &root));
        assert!(executable_hint("/usr/bin/python3 -c anything", None).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn exec_fields_and_quotes_are_data_not_shell() {
        assert_eq!(
            exec_tokens("\"/opt/My App/bin\" --literal=%% %U").unwrap(),
            vec!["/opt/My App/bin", "--literal=%"]
        );
        assert!(exec_tokens("/bin/a %unexpected").is_err());
        assert!(exec_tokens("\"unterminated").is_err());
        assert_eq!(exec_tokens("app $(touch /tmp/nope)").unwrap()[1], "$(touch");
    }
    #[test]
    fn unwraps_env_and_sandbox_desktop_entries() {
        let result = executable_hint("env A=1 /bin/sleep %u", None).unwrap();
        assert_eq!(
            result,
            fs::canonicalize("/bin/sleep").unwrap().to_string_lossy()
        );
        assert_eq!(
            executable_hint(
                "/usr/bin/flatpak run --branch=stable --arch=x86_64 com.example.App %U",
                None
            )
            .unwrap(),
            "flatpak:com.example.App"
        );
        assert_eq!(
            executable_hint("env BAMF=x /snap/bin/example %U", None).unwrap(),
            "snap:example"
        );
        assert!(executable_hint("env A=x /bin/sh -c nope", None).is_err());
        assert!(executable_hint("/usr/bin/chrome --app-id=something", None).is_err());
    }
    #[test]
    fn desktop_actions_do_not_override_main_entry() {
        let app = parse_application("example.desktop".into(), "[Desktop Entry]\nType=Application\nName=Example\nExec=/bin/sleep 10\n[Desktop Action Other]\nName=Other\nExec=/bin/sh -c bad\n").unwrap();
        assert_eq!(app.name, "Example");
        assert!(app.supported);
        assert!(parse_application(
            "hidden.desktop".into(),
            "[Desktop Entry]\nType=Application\nHidden=true\nExec=/bin/sleep\n"
        )
        .is_none());
    }
    #[test]
    fn recovery_monitors_are_excluded_for_sandbox_catalogues_too() {
        for (exec, snap) in [
            ("/snap/bin/gnome-system-monitor", None),
            ("/usr/bin/flatpak run org.gnome.Settings", None),
            ("/snap/bin/gnome-control-center", None),
            ("/usr/bin/flatpak run org.gnome.SystemMonitor", None),
            ("/usr/bin/flatpak run org.kde.plasma-systemmonitor", None),
            ("/snap/launcher", Some("gnome-system-monitor")),
        ] {
            assert!(executable_hint(exec, snap).is_err(), "{exec}");
        }
    }
    #[test]
    fn protected_components_are_not_selectable() {
        for exe in [
            "/bin/bash",
            "/usr/bin/gnome-shell",
            "/bin/session-perimissions",
            "/usr/bin/nautilus",
            "/usr/bin/gnome-control-center",
            "/usr/bin/nm-connection-editor",
            "/usr/bin/nm-applet",
            "/usr/bin/systemsettings5",
            "/bin/gnome-terminal-server",
            "/usr/bin/gnome-system-monitor",
            "/usr/bin/mate-system-monitor",
            "/usr/bin/plasma-systemmonitor",
            "/usr/bin/xfce4-taskmanager",
        ] {
            assert!(protected(Path::new(exe)));
        }
        assert!(!protected(Path::new("/opt/Telegram/Telegram")));
        assert!(!protected(Path::new("/usr/bin/gnome-calculator")));
        let app = parse_application(
            "shell.desktop".into(),
            "[Desktop Entry]\nType=Application\nName=Shell\nExec=/bin/bash\n",
        )
        .unwrap();
        assert!(!app.supported);
        assert!(app.reason.is_some());
    }
    #[test]
    fn proc_stat_parses_embedded_parentheses_and_starttime() {
        let rest = (1..=25)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            parse_start_time(&format!("99 (name with ) and spaces) S {rest}")),
            Ok(19)
        );
        assert!(parse_start_time("bad").is_err());
    }
    #[test]
    fn native_matching_uses_executable_path_instead_of_basename() {
        let app = Application {
            id: "app:editor.desktop".into(),
            name: "Editor".into(),
            executable: "/opt/editor/editor".into(),
            supported: true,
            reason: None,
        };
        let identity = ProcessIdentity {
            pid: 12,
            uid: 1000,
            start_time: 50,
            executable: "/tmp/editor".into(),
        };
        assert!(!matches_application(&app, &identity, Path::new("/proc")));
        let actual = ProcessIdentity {
            executable: "/opt/editor/editor".into(),
            ..identity
        };
        assert!(matches_application(&app, &actual, Path::new("/proc")));
    }
    #[test]
    fn sandbox_matching_requires_exact_package_identity() {
        let app = Application {
            id: "app:one.desktop".into(),
            name: "One".into(),
            executable: "snap:one".into(),
            supported: true,
            reason: None,
        };
        let identity = ProcessIdentity {
            pid: 10,
            uid: 1000,
            start_time: 1,
            executable: "/snap/one/3/bin/main".into(),
        };
        assert!(matches_application(&app, &identity, Path::new("/proc")));
        let other = ProcessIdentity {
            executable: "/snap/one-more/3/bin/main".into(),
            ..identity
        };
        assert!(!matches_application(&app, &other, Path::new("/proc")));
        assert_eq!(
            desktop_values_flatpak(
                "[Application]\nname=com.example.App\n[Instance]\ninstance-id=x"
            ),
            Some("com.example.App".into())
        );
    }
}

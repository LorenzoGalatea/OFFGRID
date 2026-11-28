//! Controller for OFFGRID's dedicated read-only installation mount.
use fs2::FileExt;
use offgrid_lifecycle::file_guard::{self as guard, Record, STATE_DIR, TARGET};
use serde_json::{json, Value};
use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::UnixStream,
        },
    },
    path::Path,
    time::Duration,
};
fn error(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}
fn authority() -> io::Result<(String, bool)> {
    for path in ["/run", "/run/offgrid"] {
        let m = fs::symlink_metadata(path)?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(error("Untrusted authority directory"));
        }
    }
    let m = fs::symlink_metadata("/run/offgrid/package.sock")?;
    use std::os::unix::fs::FileTypeExt;
    if !m.file_type().is_socket() || m.uid() != 0 || m.mode() & 0o077 != 0 {
        return Err(error("Untrusted authority socket"));
    }
    let mut socket = UnixStream::connect("/run/offgrid/package.sock")?;
    socket.set_read_timeout(Some(Duration::from_millis(750)))?;
    socket.set_write_timeout(Some(Duration::from_millis(750)))?;
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut peer as *mut _ as *mut libc::c_void,
            &mut length,
        )
    } != 0
        || peer.uid != 0
    {
        return Err(error("Authority peer is not root"));
    }
    socket.write_all(b"{\"action\":\"guard_state\"}\n")?;
    let mut bytes = vec![];
    BufReader::new(socket.take(65537)).read_until(b'\n', &mut bytes)?;
    if bytes.len() > 65536 || bytes.last() != Some(&b'\n') {
        return Err(error("Invalid guard policy response"));
    }
    let value: Value = serde_json::from_slice(&bytes).map_err(error)?;
    if value.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(error("Authority refused guard policy"));
    }
    let data = value
        .get("data")
        .ok_or_else(|| error("Missing guard policy"))?;
    let id = data
        .get("installation_id")
        .and_then(Value::as_str)
        .filter(|s| offgrid_core::lifecycle::valid_id(s))
        .ok_or_else(|| error("Invalid installation identity"))?;
    let locked = data
        .get("guard_locked")
        .and_then(Value::as_bool)
        .ok_or_else(|| error("Missing guard decision"))?;
    Ok((id.into(), locked))
}
fn fixture(path: &Path, worker: bool) -> io::Result<()> {
    // No host-root fixture mode: require a one-UID mapping from a non-root host
    // account and a distinct mount namespace. Then make propagation private.
    let mapping = fs::read_to_string("/proc/self/uid_map")?;
    let fields: Vec<_> = mapping.split_whitespace().collect();
    if fields.len() != 3
        || fields[0] != "0"
        || fields[1] == "0"
        || fields[2] != "1"
        || !guard::mount_namespace_owned_by_current_user_namespace()?
    {
        return Err(error(
            "Fixture requires unshare --user --map-root-user --mount from a normal host account",
        ));
    }
    if !path.is_absolute()
        || path.parent() != Some(Path::new("/tmp"))
        || !path
            .file_name()
            .is_some_and(|p| p.to_string_lossy().starts_with("offgrid-guard-test-"))
        || path.canonicalize()? != path
    {
        return Err(error("Private temporary fixture directory required"));
    }
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & 0o077 != 0 {
        return Err(error("Fixture must be privately owned by mapped root"));
    }
    if unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if worker {
        let target = path.join("offgrid-install");
        let m = fs::symlink_metadata(&target)?;
        if !m.is_dir() || m.uid() != 0 || target.canonicalize()? != target {
            return Err(error("Unsafe fixture mount target"));
        }
        let mounted = guard::protect(&target)?;
        println!("{}", json!({"mount_id":mounted.id}));
        return Ok(());
    }
    let install = path.join("offgrid-install");
    fs::create_dir(&install)?;
    let app = install.join("offgrid-app");
    fs::write(&app, b"disposable application")?;
    let other = path.join("other-app");
    fs::write(&other, b"unrelated")?;
    let mounted = std::process::Command::new(env::current_exe()?)
        .arg("--fixture-mount-worker")
        .arg(path)
        .output()?;
    if !mounted.status.success() {
        return Err(error(String::from_utf8_lossy(&mounted.stderr)));
    }
    let value: Value = serde_json::from_slice(&mounted.stdout).map_err(error)?;
    let mount = guard::exact_mount(&install)?
        .ok_or_else(|| error("Mount disappeared when controller exited"))?;
    if value.get("mount_id").and_then(Value::as_u64) != Some(mount.id) || !mount.readonly {
        return Err(error("Exited controller mount identity differs"));
    }
    let rm = std::process::Command::new("/bin/rm")
        .arg("--")
        .arg(&app)
        .output()?;
    if rm.status.success() || !app.exists() {
        return Err(error("UID 0 rm unexpectedly succeeded"));
    }
    if fs::remove_file(&app).err().and_then(|e| e.raw_os_error()) != Some(libc::EROFS) {
        return Err(error("Direct unlink did not fail with EROFS"));
    }
    if fs::rename(&app, install.join("renamed")).is_ok() || fs::write(&app, b"replace").is_ok() {
        return Err(error("Rename/write unexpectedly succeeded"));
    }
    if !std::process::Command::new("/bin/rm")
        .arg("--")
        .arg(&other)
        .status()?
        .success()
    {
        return Err(error("Unrelated file was affected"));
    }
    guard::release(&install, mount.id)?;
    if !std::process::Command::new("/bin/rm")
        .arg("--")
        .arg(&app)
        .status()?
        .success()
    {
        return Err(error("Authorized removal after release failed"));
    }
    println!(
        "{}",
        json!({"uid":unsafe{libc::geteuid()},"rm_blocked":true,"controller_exit_kept_locked":true,"unlink_blocked":true,"rename_blocked":true,"unrelated_removed":true,"released_removed":true,"scope":"private mount namespace; disposable files only"})
    );
    Ok(())
}
fn run() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--fixture-test") && args.len() == 2 {
        return fixture(Path::new(&args[1]), false);
    }
    if args.first().map(String::as_str) == Some("--fixture-mount-worker") && args.len() == 2 {
        return fixture(Path::new(&args[1]), true);
    }
    if args.as_slice() == ["--check"] {
        println!(
            "{}",
            json!({"target":TARGET,"installed":Path::new(TARGET).is_dir(),"system_mount_namespace":guard::system_namespace().ok(),"root":unsafe{libc::geteuid()}==0,"mount":guard::exact_mount(Path::new(TARGET))?.map(|m|json!({"id":m.id,"read_only":m.readonly})),"changes_made":false})
        );
        return Ok(());
    }
    let recover = args.as_slice() == ["--recover", "I_UNDERSTAND_ADMIN_OVERRIDE"];
    if args.as_slice() != ["--run"] && !recover {
        return Err(error(
            "Usage: offgrid-file-guard --check | --run | --recover I_UNDERSTAND_ADMIN_OVERRIDE",
        ));
    }
    if unsafe { libc::geteuid() } != 0 || !guard::system_namespace()? {
        return Err(error(
            "System guard requires root in the system mount namespace",
        ));
    }
    if !recover {
        guard::validate_tree(Path::new(TARGET))?;
    }
    guard::prepare_state_dir()?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(Path::new(STATE_DIR).join("guard.lock"))?;
    let meta = lock.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
        return Err(error("Unsafe guard lock"));
    }
    lock.try_lock_exclusive().map_err(|_| {
        error("Guard is running; stop its administrative service before explicit recovery")
    })?;
    if recover {
        let mut record = guard::load()?;
        let mount = record.verify()?;
        guard::release(Path::new(TARGET), mount.id)?;
        record.mount_id = None;
        guard::save(&record)?;
        eprintln!("Administrative override: OFFGRID mount protection released. This bypasses the timer deliberately.");
        return Ok(());
    }
    let (installation_id, locked) = authority()?;
    if !locked {
        return Err(error("Authority does not request an installation lock"));
    }
    let fresh = || -> io::Result<Record> {
        Ok(Record {
            version: 1,
            target: TARGET.into(),
            boot_id: guard::boot()?,
            namespace: guard::namespace()?,
            mount_id: None,
            installation_id: installation_id.clone(),
        })
    };
    let mut record = match guard::load() {
        Ok(record) => {
            if record.version != 1
                || record.target != TARGET
                || record.installation_id != installation_id
                || !offgrid_core::lifecycle::valid_id(&record.installation_id)
            {
                return Err(error(
                    "Invalid guard record; administrative inspection required",
                ));
            }
            if record.boot_id == guard::boot()? {
                if record.namespace != guard::namespace()? {
                    return Err(error("Guard namespace changed"));
                }
                if record.mount_id.is_some() {
                    record.verify()?;
                }
                record
            } else if guard::exact_mount(Path::new(TARGET))?.is_none() {
                fresh()?
            } else {
                return Err(error("Unknown mount after reboot"));
            }
        }
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                && guard::exact_mount(Path::new(TARGET))?.is_none() =>
        {
            fresh()?
        }
        Err(e) => return Err(e),
    };
    if record.mount_id.is_none() {
        guard::save(&record)?;
        let mount = guard::protect(Path::new(TARGET))?;
        record.mount_id = Some(mount.id);
        guard::save(&record)?;
    }
    eprintln!("OFFGRID file guard active on {TARGET}; read-only mount verified. Stopping this process does not unmount it.");
    loop {
        record.verify()?;
        match authority() {
            Ok((id, false)) if id == record.installation_id => {
                guard::release(
                    Path::new(TARGET),
                    record.mount_id.ok_or_else(|| error("Missing mount ID"))?,
                )?;
                record.mount_id = None;
                guard::save(&record)?;
                eprintln!("OFFGRID guard released by the lifecycle authority for removal.");
                return Ok(());
            }
            Ok((id, _)) if id != record.installation_id => {
                return Err(error("Authority identity changed; mount retained"))
            }
            Err(e) => eprintln!("Guard policy unavailable; retaining read-only protection: {e}"),
            _ => (),
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}
fn main() {
    if let Err(e) = run() {
        eprintln!("OFFGRID file guard: {e}");
        std::process::exit(1);
    }
}

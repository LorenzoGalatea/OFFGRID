use offgrid_core::{lifecycle::Phase, removal::ClockSample};
use offgrid_lifecycle::{
    deployment,
    protocol::{self, Channel, Mode, Request},
    storage::{random_id, Storage},
    Config, Database,
};
use serde_json::{json, Value};
use std::{
    env, fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
fn err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}
fn uid() -> u32 {
    unsafe { libc::geteuid() }
}
fn clock() -> io::Result<ClockSample> {
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned();
    let mut value: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut value) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ClockSample {
        boot_id,
        boot_seconds: value.tv_sec.try_into().map_err(err)?,
        nanos: value.tv_nsec.try_into().map_err(err)?,
    })
}
fn peer(stream: &UnixStream) -> io::Result<u32> {
    let mut c: libc::ucred = unsafe { std::mem::zeroed() };
    let mut n = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut c as *mut _ as *mut libc::c_void,
            &mut n,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(c.uid)
}
fn private_directory(path: &Path, mode: u32) -> io::Result<()> {
    match fs::create_dir(path) {
        Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(mode))?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e),
    };
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir() || m.uid() != uid() || m.mode() & 0o777 != mode {
        return Err(err("Unsafe lifecycle directory"));
    }
    Ok(())
}
struct SocketGuard(PathBuf);
impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
fn listener(path: &Path, permissions: u32) -> io::Result<(UnixListener, SocketGuard)> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() && m.uid() == uid() => fs::remove_file(path)?,
        Ok(_) => return Err(err("Unsafe socket path")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let socket = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(permissions))?;
    socket.set_nonblocking(true)?;
    Ok((socket, SocketGuard(path.to_owned())))
}
fn serve(
    mut stream: UnixStream,
    channel: Channel,
    mode: Mode,
    db: &mut Database,
    storage: &Storage,
) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_millis(500)))?;
    stream.set_write_timeout(Some(Duration::from_millis(500)))?;
    let caller = peer(&stream)?;
    let allowed = match channel {
        Channel::User => caller == db.config.protected_uid,
        Channel::Coordinator => {
            caller
                == if mode == Mode::Sandbox {
                    db.config.protected_uid
                } else {
                    0
                }
        }
    };
    if !allowed {
        serde_json::to_writer(
            &mut stream,
            &json!({"ok":false,"error":"Unauthorized peer"}),
        )
        .map_err(err)?;
        return stream.write_all(b"\n");
    }
    let mut input = Vec::new();
    BufReader::new((&mut stream).take(4097)).read_until(b'\n', &mut input)?;
    let result: Value = if input.len() > 4096 || input.last() != Some(&b'\n') {
        json!({"ok":false,"error":"Oversized or incomplete request"})
    } else {
        match serde_json::from_slice::<Request>(&input) {
            Err(_) => json!({"ok":false,"error":"Invalid lifecycle request"}),
            Ok(request) => {
                let mut next = db.clone();
                let verified = if mode == Mode::System {
                    if next.lifecycle.transaction.is_some() {
                        deployment::verify_transaction(&next).is_ok()
                    } else if channel == Channel::Coordinator
                        && !next.protection_enabled
                        && matches!(request, Request::BeginUnprotectedPreparation {})
                    {
                        deployment::verify_for_unprotected_removal(&next).is_ok()
                    } else {
                        deployment::verify(&next).is_ok()
                    }
                } else {
                    false
                };
                let effective_mode = if verified {
                    Mode::ProtectedSystem
                } else {
                    mode
                };
                match protocol::apply(
                    &mut next,
                    request,
                    channel,
                    caller,
                    effective_mode,
                    &clock()?,
                ) {
                    Err(message) => json!({"ok":false,"error":message}),
                    Ok(data) => {
                        if next != *db {
                            // Fatal on ANY commit error: rename may have succeeded
                            // but directory fsync may not. Never acknowledge guesses.
                            if let Err(e) = storage.commit(&next) {
                                eprintln!("Lifecycle persistence failure: {e}");
                                std::process::exit(1);
                            }
                            *db = next;
                        }
                        json!({"ok":true,"data":data})
                    }
                }
            }
        }
    };
    serde_json::to_writer(&mut stream, &result).map_err(err)?;
    stream.write_all(b"\n")
}
fn run() -> io::Result<()> {
    // System mode uses fixed paths and ignores all client-supplied environment.
    let args: Vec<_> = env::args().skip(1).collect();
    let (mode, base, rest) = if args.first().map(String::as_str) == Some("--sandbox") {
        if uid() == 0 {
            return Err(err("Sandbox mode must never run as root"));
        }
        let base = PathBuf::from(args.get(1).ok_or_else(|| err("Sandbox path required"))?);
        if !base.is_absolute() {
            return Err(err("Absolute sandbox path required"));
        }
        (Mode::Sandbox, base, &args[2..])
    } else {
        if uid() != 0 {
            return Err(err(
                "System lifecycle authority requires root; use --sandbox for isolated tests",
            ));
        }
        (
            Mode::System,
            PathBuf::from("/var/lib/offgrid/lifecycle"),
            &args[..],
        )
    };
    match rest.first().map(String::as_str) {
        Some("init") | Some("init-unprotected") if (rest[0] == "init" && rest.len() == 3) || (rest[0] == "init-unprotected" && rest.len() == 2) => {
            let protected_uid = rest[1].parse::<u32>().map_err(err)?;
            if mode == Mode::Sandbox && protected_uid != uid() {
                return Err(err("Sandbox UID must match its owner"));
            }
            let delay_minutes = if rest[0] == "init-unprotected" { 1 } else { rest[2].parse::<u16>().map_err(err)? };
            if mode == Mode::System {
                private_directory(Path::new("/var/lib/offgrid"), 0o755)?;
            }
            private_directory(&base, 0o700)?;
            let storage = Storage::open(&base, mode == Mode::Sandbox)?;
            let config = Config {
                schema_version: 1,
                installation_id: random_id()?,
                protected_uid,
                delay_minutes,
                block_installations: mode == Mode::Sandbox,
            };
            let db = if rest[0] == "init-unprotected" { storage.initialize_unprotected(config)? } else { storage.initialize(config)? };
            println!("{}", serde_json::to_string(&db.config).map_err(err)?);
            return Ok(());
        }
        Some("run") if rest.len() == 1 => (),
        _ => return Err(err(
            "Usage: offgrid-lifecycle [--sandbox ABSOLUTE_DIRECTORY] init UID DELAY_MINUTES | init-unprotected UID | run",
        )),
    }
    let storage = Storage::open(&base, mode == Mode::Sandbox)?;
    let mut db = storage.load()?;
    if mode == Mode::Sandbox && db.config.protected_uid != uid() {
        return Err(err("Sandbox UID differs"));
    }
    // An interrupted destructive phase must be inspected, never automatically
    // repeated or declared removed on daemon restart.
    if matches!(db.lifecycle.phase, Phase::Preparing | Phase::Removing) {
        db.lifecycle.phase = Phase::RecoveryRequired;
    }
    db.lifecycle.advance(&clock()?).map_err(err)?;
    storage.commit(&db)?;
    let runtime = if mode == Mode::Sandbox {
        let p = base.join("run");
        private_directory(&p, 0o700)?;
        p
    } else {
        let p = PathBuf::from("/run/offgrid");
        private_directory(&p, 0o755)?;
        p
    };
    let (users, _users_guard) = listener(
        &runtime.join("removal.sock"),
        if mode == Mode::Sandbox { 0o600 } else { 0o666 },
    )?;
    let (packages, _packages_guard) = listener(&runtime.join("package.sock"), 0o600)?;
    eprintln!("OFFGRID lifecycle ready ({mode:?}); system capabilities are checked before authorizing removal.");
    let mut last_checkpoint = Instant::now();
    loop {
        if last_checkpoint.elapsed() >= Duration::from_secs(5) {
            let mut next = db.clone();
            next.lifecycle.advance(&clock()?).map_err(err)?;
            if next != db {
                storage.commit(&next)?;
                db = next;
            }
            last_checkpoint = Instant::now();
        }
        for (listener, channel) in [(&users, Channel::User), (&packages, Channel::Coordinator)] {
            match listener.accept() {
                Ok((stream, _)) => {
                    if let Err(e) = serve(stream, channel, mode, &mut db, &storage) {
                        eprintln!("Lifecycle request interrupted: {e}");
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) => return Err(e),
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}
fn main() {
    if let Err(e) = run() {
        eprintln!("OFFGRID lifecycle: {e}");
        std::process::exit(1);
    }
}

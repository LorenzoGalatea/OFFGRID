//! End-to-end fixture coordinator. Never operates as root or on system sockets.
use offgrid_lifecycle::{coordinator::FixtureCoordinator, Database};
use serde_json::{json, Value};
use std::{
    env,
    fs::OpenOptions,
    io::{self, BufRead, BufReader, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    time::Duration,
};
fn error(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}
fn call(base: &Path, request: Value) -> io::Result<Value> {
    let mut socket = UnixStream::connect(base.join("run/package.sock"))?;
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut n = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut peer as *mut _ as *mut libc::c_void,
            &mut n,
        )
    } != 0
        || peer.uid != unsafe { libc::geteuid() }
    {
        return Err(error("Untrusted fixture authority"));
    }
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.set_write_timeout(Some(Duration::from_secs(2)))?;
    serde_json::to_writer(&mut socket, &request).map_err(error)?;
    socket.write_all(b"\n")?;
    let mut bytes = vec![];
    BufReader::new(socket.take(65537)).read_until(b'\n', &mut bytes)?;
    if bytes.len() > 65536 || bytes.last() != Some(&b'\n') {
        return Err(error("Invalid fixture response"));
    }
    let response: Value = serde_json::from_slice(&bytes).map_err(error)?;
    if response.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(error(
            response
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Fixture request failed"),
        ));
    }
    response
        .get("data")
        .cloned()
        .ok_or_else(|| error("Missing fixture state"))
}
fn field(value: &Value, key: &str) -> io::Result<String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| error("Missing transaction identity"))
}
fn run() -> io::Result<()> {
    if unsafe { libc::geteuid() } == 0 {
        return Err(error("Fixture coordinator must never run as root"));
    }
    let args: Vec<_> = env::args().skip(1).collect();
    if args.len() != 3 || args[0] != "--sandbox" {
        return Err(error(
            "Usage: fixture --sandbox ABSOLUTE_DIRECTORY prepare|remove|rollback",
        ));
    }
    let base = PathBuf::from(&args[1]);
    if !base.is_absolute() {
        return Err(error("Absolute fixture directory required"));
    }
    let metadata = std::fs::symlink_metadata(&base)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        return Err(error("Unsafe fixture root"));
    }
    let mut bytes = vec![];
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(base.join("state.json"))?
        .take(262145)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 262144 {
        return Err(error("Oversized fixture state"));
    }
    let db: Database = serde_json::from_slice(&bytes).map_err(error)?;
    db.validate().map_err(error)?;
    let installation = &db.config.installation_id;
    match args[2].as_str() {
        "prepare" => {
            let grant = call(&base, json!({"action":"coordinator_grant"}))?;
            let started = call(
                &base,
                json!({"action":"begin_preparation","authorization_token":field(&grant,"authorization_token")?}),
            )?;
            let transaction = field(&started, "transaction_id")?;
            let coordinator = FixtureCoordinator::prepare(&base, &transaction, installation)?;
            call(
                &base,
                json!({"action":"prepared","transaction_id":transaction,"manifest_digest":coordinator.manifest_digest()?}),
            )?;
            println!("Fixture cleanup prepared: {transaction}");
        }
        "remove" | "rollback" => {
            let transaction = &db
                .lifecycle
                .transaction
                .as_ref()
                .ok_or_else(|| error("No transaction"))?
                .id;
            let mut coordinator = FixtureCoordinator::load(&base, transaction, installation)?;
            if args[2] == "remove" {
                call(
                    &base,
                    json!({"action":"authorize_package_removal","schema_version":1,"installation_id":installation,"package":"offgrid"}),
                )?;
                coordinator.remove()?;
                call(
                    &base,
                    json!({"action":"complete","transaction_id":transaction}),
                )?;
                println!("Disposable fixture files removed; system untouched.");
            } else {
                coordinator.rollback()?;
                call(
                    &base,
                    json!({"action":"recovery_rollback","transaction_id":transaction,"manifest_digest":coordinator.manifest_digest()?}),
                )?;
                println!("Fixture files restored; removal timer returned to protected state.");
            }
        }
        _ => return Err(error("Unknown fixture operation")),
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!(
            "OFFGRID fixture recovery: {e}. Inspect the retained transaction journal before retrying."
        );
        std::process::exit(1);
    }
}

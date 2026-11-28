//! Bounded client for the local Unix socket. No subprocesses or privileged operations.
use offgrid_core::Request;
use std::{
    env,
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    path::PathBuf,
    time::Duration,
};

pub fn default_socket() -> Result<PathBuf, String> {
    if env::var_os("OFFGRID_STATE_DIR").is_none() {
        return Ok(PathBuf::from("/run/offgrid/session.sock"));
    }
    let base = if let Some(dir) = env::var_os("OFFGRID_STATE_DIR") {
        PathBuf::from(dir)
    } else if let Some(dir) = env::var_os("XDG_STATE_HOME") {
        PathBuf::from(dir).join("offgrid")
    } else {
        PathBuf::from(env::var_os("HOME").ok_or("HOME is unavailable.")?)
            .join(".local/state/offgrid")
    };
    Ok(base.join("service.sock"))
}
pub fn send(request: &Request) -> Result<serde_json::Value, String> {
    send_to(request, &default_socket()?)
}

/// Explicit socket for the fixed administrator helper and disposable QA fixtures.
pub fn send_to(request: &Request, path: &std::path::Path) -> Result<serde_json::Value, String> {
    let mut socket = UnixStream::connect(path).map_err(|_| {
        "OFFGRID service is unavailable. Start the installed session-perimissions system service."
            .to_string()
    })?;
    // Production endpoint must be a root peer. A writable path/forged daemon
    // cannot trick the desktop into sending vault credentials to another user.
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    use std::os::fd::AsRawFd;
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut _ as *mut libc::c_void,
            &mut length,
        )
    };
    let expected = if path == std::path::Path::new("/run/offgrid/session.sock") {
        0
    } else {
        unsafe { libc::geteuid() }
    };
    if result != 0 || credentials.uid != expected {
        return Err("Unauthorised OFFGRID service identity.".into());
    }
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    socket
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    let data = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    if data.len() >= 262_144 {
        return Err("Request is too large.".into());
    }
    socket
        .write_all(&data)
        .and_then(|_| socket.write_all(b"\n"))
        .map_err(|e| e.to_string())?;
    let mut response = Vec::new();
    BufReader::new(socket.take(524_289))
        .read_until(b'\n', &mut response)
        .map_err(|e| e.to_string())?;
    if response.len() > 524_288 || response.last() != Some(&b'\n') {
        return Err("Service response is incomplete or too large.".into());
    }
    serde_json::from_slice(&response).map_err(|_| "Invalid service response.".into())
}

pub mod removal;

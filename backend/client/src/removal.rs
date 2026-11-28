//! Client for the separate root-owned lifecycle authority. No removal is executed here.
use serde::{Deserialize, Serialize};
use std::{
    io::{BufRead, BufReader, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
    time::Duration,
};
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum RemovalRequest {
    Status {},
    ActivateProtection { delay_minutes: u16, consent: bool },
    RequestRemoval {},
    Cancel { request_id: String },
    Confirm { request_id: String },
    RestartCountdown { request_id: String },
}
pub fn send(request: &RemovalRequest) -> Result<serde_json::Value, String> {
    send_fixed(request, "/run/offgrid/removal.sock")
}
pub fn send_admin(request: &RemovalRequest) -> Result<serde_json::Value, String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("Administrator channel requires root".into());
    }
    send_fixed(request, "/run/offgrid/package.sock")
}
fn send_fixed(request: &RemovalRequest, path: &str) -> Result<serde_json::Value, String> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            match std::fs::symlink_metadata("/var/lib/offgrid/lifecycle") {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                _ => {
                    return Err(
                        "Lifecycle authority is unavailable. Protection status cannot be verified."
                            .into(),
                    )
                }
            }
            let system_installed =
                std::fs::symlink_metadata("/usr/libexec/offgrid/session-perimissions")
                    .is_ok_and(|m| m.is_file() && m.uid() == 0);
            if system_installed {
                return Ok(
                    serde_json::json!({"ok":true,"data":{"installed":true,"installed_protection_complete":false,"timer_available":false,"phase":"component_missing","remaining_seconds":0,"message":"OFFGRID is installed, but its removal authority is missing. Install the updated package to activate delayed removal from Settings."}}),
                );
            }
            return Ok(
                serde_json::json!({"ok":true,"data":{"installed":false,"installed_protection_complete":false,"phase":"not_installed","remaining_seconds":0,"message":"Protected removal is not installed. This checkout cannot prevent deletion."}}),
            );
        }
        Err(error) => return Err(error.to_string()),
    };
    for parent in ["/run", "/run/offgrid"] {
        let directory = std::fs::symlink_metadata(parent).map_err(|e| e.to_string())?;
        if !directory.is_dir() || directory.uid() != 0 || directory.mode() & 0o022 != 0 {
            return Err("Untrusted removal authority directory.".into());
        }
    }
    if !metadata.file_type().is_socket() || metadata.uid() != 0 {
        return Err("Untrusted removal authority socket.".into());
    }
    let mut socket = UnixStream::connect(path).map_err(|e| e.to_string())?;
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut _ as *mut libc::c_void,
            &mut length,
        )
    } != 0
        || credentials.uid != 0
    {
        return Err("Removal authority must run as root.".into());
    }
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    socket
        .set_write_timeout(Some(Duration::from_secs(3)))
        .map_err(|e| e.to_string())?;
    let bytes = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    if bytes.len() > 4096 {
        return Err("Removal request is too large.".into());
    }
    socket
        .write_all(&bytes)
        .and_then(|_| socket.write_all(b"\n"))
        .map_err(|e| e.to_string())?;
    let mut response = Vec::new();
    BufReader::new(socket.take(65537))
        .read_until(b'\n', &mut response)
        .map_err(|e| e.to_string())?;
    if response.len() > 65536 || response.last() != Some(&b'\n') {
        return Err("Invalid removal response.".into());
    }
    let mut value: serde_json::Value =
        serde_json::from_slice(&response).map_err(|e| e.to_string())?;
    if let Some(data) = value.get_mut("data").and_then(|v| v.as_object_mut()) {
        data.insert("installed".into(), true.into());
        data.remove("authorization_token");
    }
    Ok(value)
}

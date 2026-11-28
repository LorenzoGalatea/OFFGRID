//! Fixed-purpose pkexec endpoint: one bounded request, no caller-selected paths.
#[path = "../access.rs"]
mod access;
use std::{
    io::{self, Read},
    os::unix::fs::MetadataExt,
    path::Path,
};

fn run() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 || std::env::args_os().len() != 1 {
        return Err("Use the OFFGRID administrator authentication dialog.".into());
    }
    let config = access::Config::load()?;
    let caller = std::env::var("PKEXEC_UID")
        .ok()
        .and_then(|v| v.parse::<u32>().ok());
    if caller != Some(config.desktop_uid) {
        return Err("The authenticated caller is not the configured desktop account.".into());
    }
    let mut input = Vec::new();
    io::stdin()
        .take(262_145)
        .read_to_end(&mut input)
        .map_err(|e| e.to_string())?;
    if input.len() > 262_144 {
        return Err("Request is too large.".into());
    }
    let request: offgrid_core::Request =
        serde_json::from_slice(&input).map_err(|_| "Invalid request.")?;
    if !access::requires_admin(&request)
        || !access::permitted(0, config.desktop_uid, true, &request)
    {
        return Err("This action is not supported by the administrator helper.".into());
    }
    let directory = std::fs::symlink_metadata("/run/offgrid").map_err(|e| e.to_string())?;
    let socket = std::fs::symlink_metadata(access::SOCKET).map_err(|e| e.to_string())?;
    use std::os::unix::fs::FileTypeExt;
    if !directory.is_dir()
        || directory.uid() != 0
        || directory.mode() & 0o022 != 0
        || !socket.file_type().is_socket()
        || socket.uid() != 0
    {
        return Err("The protected OFFGRID service is unavailable.".into());
    }
    let response = offgrid_client::send_to(&request, Path::new(access::SOCKET))?;
    serde_json::to_writer(io::stdout(), &response).map_err(|e| e.to_string())?;
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("OFFGRID: {error}");
        std::process::exit(1);
    }
}

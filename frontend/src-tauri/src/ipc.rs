#[tauri::command]
pub async fn offgrid_request(request: offgrid_core::Request) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if matches!(request, offgrid_core::Request::ApplyWebProtection {}) {
            apply_web_protection()?;
            offgrid_client::send(&offgrid_core::Request::Snapshot {})
        } else if matches!(request, offgrid_core::Request::SavePolicy { .. }) {
            // Only explicit development fixtures may use a same-user daemon.
            // The production daemon independently authorizes system policy saves.
            if std::env::var_os("OFFGRID_STATE_DIR").is_some() {
                offgrid_client::send(&request)
            } else {
                authorize_restriction(&request)
            }
        } else {
            offgrid_client::send(&request)
        }
    })
    .await
    .map_err(|e| format!("Local client error: {e}"))?
}
fn apply_web_protection() -> Result<(), String> {
    use std::{
        io::Write,
        os::unix::fs::MetadataExt,
        process::{Command, Stdio},
    };
    const HELPER: &str = "/usr/local/libexec/offgrid-web-protection";
    let metadata = std::fs::symlink_metadata(HELPER).map_err(|_| {
        "Web component is not installed. Follow the administrator setup in the README.".to_owned()
    })?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err("The web component must be a protected, root-owned file.".into());
    }
    let snapshot = offgrid_client::send(&offgrid_core::Request::Snapshot {})?;
    let policy = snapshot
        .get("data")
        .and_then(|data| data.get("policy"))
        .and_then(|policy| policy.get("web"))
        .ok_or("Web policy is unavailable from the service.")?;
    let mut command = Command::new("/usr/bin/pkexec");
    command.args([HELPER, "--apply"]);
    if policy.get("enabled").and_then(serde_json::Value::as_bool) == Some(true) {
        command.arg("--with-local-proxy");
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Unable to request administrator authorisation: {e}"))?;
    let input = serde_json::to_vec(policy).map_err(|e| e.to_string())?;
    child
        .stdin
        .take()
        .ok_or("Administrator channel is unavailable.")?
        .write_all(&input)
        .map_err(|e| e.to_string())?;
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        let detail = serde_json::from_slice::<serde_json::Value>(&output.stdout)
            .ok()
            .and_then(|value| {
                value
                    .get("error")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| String::from_utf8_lossy(&output.stderr).trim().to_owned());
        return Err(format!("Web protection was not applied: {detail}"));
    }
    Ok(())
}

#[tauri::command]
pub async fn offgrid_removal_request(
    request: offgrid_client::removal::RemovalRequest,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if matches!(request, offgrid_client::removal::RemovalRequest::ActivateProtection {..}) {
            authorize_removal_protection(&request)
        } else { offgrid_client::removal::send(&request) }
    })
        .await
        .map_err(|e| e.to_string())?
}

fn authorize_removal_protection(request: &offgrid_client::removal::RemovalRequest) -> Result<serde_json::Value,String> {
    use std::{io::Write, os::unix::fs::MetadataExt, process::{Command,Stdio}};
    const HELPER:&str="/usr/libexec/offgrid/offgrid-removal-authorize";
    let meta=std::fs::symlink_metadata(HELPER).map_err(|_|"Install the updated removal component before enabling protection")?;
    if !meta.is_file() || meta.uid()!=0 || meta.mode() & 0o022 !=0 {return Err("Untrusted removal activation helper".into());}
    let mut child=Command::new("/usr/bin/pkexec").arg(HELPER).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e|e.to_string())?;
    child.stdin.take().ok_or("Administrator channel unavailable")?.write_all(&serde_json::to_vec(request).map_err(|e|e.to_string())?).map_err(|e|e.to_string())?;
    let result=child.wait_with_output().map_err(|e|e.to_string())?;
    if !result.status.success(){return Err("Administrator authentication was cancelled or protection could not be activated".into());}
    serde_json::from_slice(&result.stdout).map_err(|_|"Invalid administrator response".into())
}

fn authorize_restriction(request: &offgrid_core::Request) -> Result<serde_json::Value, String> {
    use std::{
        io::Write,
        os::unix::fs::MetadataExt,
        process::{Command, Stdio},
    };
    const HELPER: &str = "/usr/libexec/offgrid/offgrid-authorize";
    let meta = std::fs::symlink_metadata(HELPER).map_err(|_| {
        "The OFFGRID administrator component is not installed. Administrator setup is required."
    })?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err("The administrator component must be protected and root-owned.".into());
    }
    let mut child = Command::new("/usr/bin/pkexec")
        .arg(HELPER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Unable to request administrator authentication: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("Administrator channel is unavailable.")?
        .write_all(&serde_json::to_vec(request).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let result = child.wait_with_output().map_err(|e| e.to_string())?;
    if !result.status.success() {
        return Err(
            "Administrator authentication was cancelled or the restriction could not be saved."
                .into(),
        );
    }
    serde_json::from_slice(&result.stdout).map_err(|_| "Invalid administrator response.".into())
}

/// This command returns only daemon responses, never the keyring secret.
#[tauri::command]
pub async fn offgrid_password_request(
    request: serde_json::Value,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || password_keyring_operation(request))
        .await
        .map_err(|_| "Password bridge interrupted.".to_string())?
}
fn keyring(input: serde_json::Value) -> Result<String, String> {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let mut child = Command::new("/usr/bin/python3")
        .args(["-I", "-c", include_str!("keyring.py")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "GNOME keyring support requires Python GI and libsecret.".to_string())?;
    let written = serde_json::to_writer(
        child.stdin.as_mut().ok_or("Keyring channel unavailable.")?,
        &input,
    );
    if written.is_ok() {
        let _ = child.stdin.as_mut().unwrap().flush();
    }
    drop(child.stdin.take());
    let output = child
        .wait_with_output()
        .map_err(|_| "Keyring operation failed.")?;
    written.map_err(|_| "Keyring channel failed.")?;
    if !output.status.success() {
        return Err("An encrypted GNOME Login keyring is required. Unlock it or set its password in Passwords and Keys. No plaintext fallback is used.".into());
    }
    serde_json::from_slice::<serde_json::Value>(&output.stdout)
        .ok()
        .and_then(|v| {
            v["master"]
                .as_str()
                .filter(|s| (12..=1024).contains(&s.chars().count()))
                .map(str::to_owned)
        })
        .ok_or("Invalid keyring response.".into())
}
fn password_keyring_operation(request: serde_json::Value) -> Result<serde_json::Value, String> {
    use std::io::Read;
    let action = request["action"]
        .as_str()
        .ok_or("Invalid password action.")?;
    if !matches!(action, "store" | "read" | "adopt") {
        return Err("Invalid password action.".into());
    }
    let snapshot = offgrid_client::send(&offgrid_core::Request::Snapshot {})?;
    if snapshot["ok"] != true {
        return Err("Password service unavailable.".into());
    }
    let data = &snapshot["data"];
    if data["policy"]["password_handler"]["enabled"] == true {
        return Err("Unlock the password list first.".into());
    }
    let existing = data["password_keyring_id"].as_str();
    let stored = data["passwords_stored"] == true;
    if stored && existing.is_none() && action != "adopt" {
        return Err("Connect the existing list to the Linux keyring using its current master passphrase first.".into());
    }
    if action == "read" && !stored {
        return Err("No passwords have been stored.".into());
    }
    if action == "adopt" && (!stored || existing.is_some()) {
        return Err("This list cannot be migrated.".into());
    }
    let mut random = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .map_err(|_| "Secure randomness unavailable.")?;
    let id = existing
        .map(str::to_owned)
        .unwrap_or_else(|| random.iter().map(|b| format!("{b:02x}")).collect());
    let mut entries = None;
    // Verify the legacy master before storing it; never cache an incorrect master.
    let master = if action == "adopt" {
        let master = request["master_password"]
            .as_str()
            .ok_or("Enter the current master passphrase.")?
            .to_owned();
        let read = offgrid_client::send(&offgrid_core::Request::ReadPasswords {
            master_password: master.clone(),
        })?;
        if read["ok"] != true {
            return Err("Unable to verify the current master passphrase.".into());
        }
        entries = Some(
            serde_json::from_value(read["data"]["revealed_passwords"].clone())
                .map_err(|_| "Invalid password list.")?,
        );
        keyring(serde_json::json!({"action":"create","id":id,"master":master}))?
    } else {
        keyring(serde_json::json!({"action":if existing.is_some(){"get"}else{"create"},"id":id}))?
    };
    if action == "read" {
        return offgrid_client::send(&offgrid_core::Request::ReadPasswords {
            master_password: master,
        });
    }
    let entries = entries
        .map(Ok)
        .unwrap_or_else(|| serde_json::from_value(request["entries"].clone()))
        .map_err(|_| "Invalid password list.")?;
    let delay = if action == "adopt" {
        data["policy"]["password_handler"]["unlock_delay_minutes"].as_u64()
    } else {
        request["unlock_delay_minutes"].as_u64()
    }
    .filter(|v| (1..=1440).contains(v))
    .ok_or("Invalid unlock delay.")? as u16;
    let store = offgrid_core::Request::StorePasswords {
        master_password: master,
        entries,
        unlock_delay_minutes: delay,
        keyring_id: Some(id),
    };
    offgrid_client::send(&store)
}

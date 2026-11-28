use offgrid_core::{PasswordEntry, Request, State};
use serde_json::{json, Value};
use std::{
    io::Write,
    process::{Command, Stdio},
};

pub fn operation(
    request: &Request,
    state: &mut State,
) -> Result<Option<Vec<PasswordEntry>>, String> {
    if state.policy.password_handler.enabled {
        return Err(
            "Request and confirm the password unlock before reading or replacing passwords.".into(),
        );
    }
    if let Request::StorePasswords {
        keyring_id: Some(id),
        ..
    } = request
    {
        if !offgrid_core::valid_password_keyring_id(id) {
            return Err("Invalid keyring binding.".into());
        }
    }
    let (master, entries, delay) = match request {
        Request::StorePasswords {
            master_password,
            entries,
            unlock_delay_minutes,
            ..
        } => (master_password, Some(entries), Some(*unlock_delay_minutes)),
        Request::ReadPasswords { master_password } => (master_password, None, None),
        _ => return Err("Invalid password operation.".into()),
    };
    if delay.is_some_and(|v| !(1..=1440).contains(&v)) {
        return Err("Unlock delay must be between 1 minute and 24 hours.".into());
    }
    if !(12..=1024).contains(&master.chars().count()) {
        return Err("Use a master passphrase of 12 to 1024 characters.".into());
    }
    if entries.is_none() && state.password_vault.is_none() {
        return Err("No passwords have been stored.".into());
    }
    let input = json!({"operation": if entries.is_some() {"store"} else {"read"},
        "master_password":master,"entries":entries,"vault":state.password_vault});
    // Source is embedded in the service binary. No editable helper lookup, shell,
    // temporary plaintext files, environment secrets, or command-line secrets.
    let mut child = Command::new("/usr/bin/python3")
        .args(["-I", "-c", include_str!("vault_crypto.py")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| {
            "Password encryption requires Python 3 and python3-cryptography.".to_string()
        })?;
    let write_result = child
        .stdin
        .take()
        .ok_or("Password channel unavailable.")
        .and_then(|mut pipe| {
            serde_json::to_writer(&mut pipe, &input)
                .map_err(|_| "Password channel failed.")
                .and_then(|_| pipe.flush().map_err(|_| "Password channel failed."))
        });
    let output = child
        .wait_with_output()
        .map_err(|_| "Password encryption failed.".to_string())?;
    write_result.map_err(str::to_owned)?;
    if !output.status.success() {
        return Err("Password operation failed. Check the master password, entries, vault integrity and python3-cryptography dependency.".into());
    }
    let result: Value = serde_json::from_slice(&output.stdout)
        .map_err(|_| "Invalid password encryption response.".to_string())?;
    if let Some(delay) = delay {
        let vault = result["vault"]
            .as_str()
            .filter(|s| s.len() <= 180_000)
            .ok_or("Invalid encrypted vault.")?;
        state.password_vault = Some(vault.to_owned());
        if let Request::StorePasswords {
            keyring_id: Some(id),
            ..
        } = request
        {
            state.password_keyring_id = Some(id.clone());
        }
        state.policy.password_handler.enabled = true;
        state.policy.password_handler.unlock_delay_minutes = delay;
        Ok(None)
    } else {
        serde_json::from_value(result["entries"].clone())
            .map(Some)
            .map_err(|_| "Invalid decrypted entries.".into())
    }
}

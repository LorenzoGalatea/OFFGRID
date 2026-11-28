//! Production authority configuration. No request may select an account or path.
use offgrid_core::Request;
use serde::Deserialize;
use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
};

pub const CONFIG: &str = "/etc/offgrid/session.json";
pub const SOCKET: &str = "/run/offgrid/session.sock";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub desktop_uid: u32,
    pub desktop_home: PathBuf,
    #[serde(default)]
    pub foreground_legacy_namespace: Option<String>,
}
impl Config {
    pub fn load() -> Result<Self, String> {
        let directory = std::fs::symlink_metadata("/etc/offgrid").map_err(|e| e.to_string())?;
        if !directory.is_dir() || directory.uid() != 0 || directory.mode() & 0o022 != 0 {
            return Err("Unsafe OFFGRID configuration directory.".into());
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(CONFIG)
            .map_err(|e| e.to_string())?;
        let meta = file.metadata().map_err(|e| e.to_string())?;
        if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o077 != 0 || meta.len() > 4096 {
            return Err("OFFGRID configuration must be private and root-owned.".into());
        }
        let config: Self = serde_json::from_reader(file.take(4097)).map_err(|e| e.to_string())?;
        if config.desktop_uid == 0 || !config.desktop_home.is_absolute() {
            return Err("Configure a non-root desktop account and absolute home.".into());
        }
        if config
            .foreground_legacy_namespace
            .as_ref()
            .is_some_and(|name| {
                name.is_empty()
                    || name.len() > 32
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
        {
            return Err("Invalid migration observer namespace.".into());
        }
        Ok(config)
    }
}

pub fn requires_admin(request: &Request) -> bool {
    // Vault operations belong to the configured desktop UID. The vault handler
    // checks the unlock state and encryption secret before changing any data.
    matches!(request, Request::SavePolicy { .. })
}

pub fn permitted(peer: u32, desktop: u32, protected: bool, request: &Request) -> bool {
    if protected {
        peer == 0 || (peer == desktop && !requires_admin(request))
    } else {
        peer == desktop
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn direct_desktop_writes_cannot_bypass_admin_authentication() {
        let save = Request::SavePolicy {
            policy: Default::default(),
        };
        assert!(requires_admin(&save));
        assert!(!permitted(1000, 1000, true, &save));
        assert!(permitted(0, 1000, true, &save));
        assert!(!permitted(1001, 1000, true, &save));
        let read = Request::Snapshot {};
        assert!(permitted(1000, 1000, true, &read));
        assert!(!permitted(1001, 1000, true, &read));
        assert!(!permitted(0, 1000, false, &read));
    }

    #[test]
    fn configured_desktop_uid_can_save_its_vault_without_admin() {
        for keyring_id in [None, Some("a".repeat(32))] {
            let store = Request::StorePasswords {
                keyring_id,
                master_password: "fixture master passphrase".into(),
                entries: vec![],
                unlock_delay_minutes: 1,
            };
            assert!(!requires_admin(&store));
            assert!(permitted(1000, 1000, true, &store));
            assert!(!permitted(1001, 1000, true, &store));
        }
    }
}

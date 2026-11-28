//! Production capability check. A receipt alone never enables removal.
use crate::Database;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::Command,
};

pub const RECEIPT: &str = "/etc/offgrid/removal-deployment.json";
pub const UNITS: [&str; 5] = [
    "session-perimissions.service",
    "offgrid-lifecycle.service",
    "offgrid-web-proxy.service",
    "offgrid-web-proxy.socket",
    "offgrid-locks.target",
];
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub schema_version: u8,
    pub installation_id: String,
    pub protected_uid: u32,
    pub delay_minutes: u16,
    pub files: BTreeMap<String, String>,
}
pub fn read_private(path: &str, limit: u64) -> Result<Vec<u8>, String> {
    for p in Path::new(path).ancestors().skip(1) {
        let m = fs::symlink_metadata(p).map_err(|e| e.to_string())?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err("Untrusted deployment directory".into());
        }
    }
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| e.to_string())?;
    let m = f.metadata().map_err(|e| e.to_string())?;
    if !m.is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 || m.nlink() != 1 || m.len() > limit {
        return Err("Untrusted deployment file".into());
    }
    let mut bytes = vec![];
    f.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("Oversized deployment file".into());
    }
    Ok(bytes)
}
pub fn verify(db: &Database) -> Result<(), String> {
    verify_deployment(db, false)
}

pub fn verify_for_unprotected_removal(db: &Database) -> Result<(), String> {
    verify_deployment(db, true)
}

fn verify_deployment(db: &Database, allow_removal_prerm: bool) -> Result<(), String> {
    verify_with(db, allow_removal_prerm, read_private, |program, args| {
        let output = Command::new("/usr/bin/timeout")
            .arg("2")
            .arg(program)
            .args(args)
            .output()
            .map_err(|e| e.to_string())?;
        if !output.status.success() {
            return Err("Deployment capability command failed".into());
        }
        String::from_utf8(output.stdout).map_err(|e| e.to_string())
    })
}
fn verify_with(
    db: &Database,
    allow_removal_prerm: bool,
    read: impl Fn(&str, u64) -> Result<Vec<u8>, String>,
    command: impl Fn(&str, &[&str]) -> Result<String, String>,
) -> Result<(), String> {
    let receipt: Receipt =
        serde_json::from_slice(&read(RECEIPT, 65536)?).map_err(|e| e.to_string())?;
    if receipt.schema_version != 1
        || receipt.installation_id != db.config.installation_id
        || receipt.protected_uid != db.config.protected_uid
        || receipt.delay_minutes != db.config.delay_minutes
    {
        return Err("Deployment and lifecycle identity differ".into());
    }
    let config: crate::Config = serde_json::from_slice(&read("/etc/offgrid/lifecycle.json", 4096)?)
        .map_err(|e| e.to_string())?;
    if config != db.config {
        return Err("Package gate configuration differs from authority".into());
    }
    let required = [
        "/usr/libexec/offgrid/offgrid-removal-authorize",
        "/usr/share/polkit-1/actions/it.offgrid.removal.policy",
        "/usr/libexec/offgrid/removal-coordinator",
        "/usr/libexec/offgrid/package-removal-gate",
        "/usr/libexec/offgrid/web-cleanup-library.py",
        "/usr/libexec/offgrid/offgrid-lifecycle",
        "/usr/libexec/offgrid/session-perimissions",
        "/usr/lib/systemd/system/offgrid-locks.target",
    ];
    if receipt.files.len() < required.len()
        || receipt.files.len() > 64
        || required.iter().any(|p| !receipt.files.contains_key(*p))
    {
        return Err("Incomplete deployment manifest".into());
    }
    for (path, expected) in &receipt.files {
        if !offgrid_core::lifecycle::valid_id(expected)
            || !(path.starts_with("/usr/libexec/offgrid/")
                || path.starts_with("/usr/lib/systemd/system/")
                || path.starts_with("/usr/share/polkit-1/")
                || path == "/etc/dpkg/dpkg.cfg.d/90offgrid-upgrade-guard"
                || path == "/usr/share/applications/offgrid.desktop"
                || path == "/usr/share/icons/hicolor/256x256/apps/offgrid.png"
                || [
                    "/usr/local/libexec/offgrid-web-protection",
                    "/usr/local/libexec/offgrid-web-proxy",
                    "/usr/local/lib/offgrid/web_filter.py",
                ]
                .contains(&path.as_str()))
            || path.contains("..")
        {
            return Err("Invalid deployment manifest".into());
        }
        if format!("{:x}", Sha256::digest(read(path, 134217728)?)) != *expected {
            return Err(format!("Installed component changed: {path}"));
        }
    }
    let package = command("/usr/bin/dpkg-query", &["-W", "-f=${Status}", "offgrid"])?;
    if !package_payload_installed(&package, allow_removal_prerm) {
        return Err("OFFGRID is not registered as an installed package".into());
    }
    for unit in UNITS {
        let value = command(
            "/usr/bin/systemctl",
            &[
                "show",
                unit,
                "--property=ActiveState,RefuseManualStop,UnitFileState",
            ],
        )?;
        if !value.lines().any(|s| s == "ActiveState=active")
            || !value.lines().any(|s| s == "RefuseManualStop=yes")
            || !value.lines().any(|s| s == "UnitFileState=enabled")
        {
            return Err(format!("Service protection unavailable: {unit}"));
        }
    }
    Ok(())
}

fn package_payload_installed(value: &str, allow_removal_prerm: bool) -> bool {
    let mut parts = value.split_whitespace();
    let registration = (parts.next(), parts.next(), parts.next(), parts.next());
    match registration {
        (Some("install" | "hold" | "deinstall" | "purge"), Some("ok"), Some(state), None) => {
            // dpkg marks the intact package half-configured before running prerm.
            state == "installed" || (allow_removal_prerm && state == "half-configured")
        }
        _ => false,
    }
}

/// A durable, identity-bound journal permits only completion/recovery of an
/// existing transaction after dpkg or the coordinator has stopped components.
pub fn verify_transaction(db: &Database) -> Result<(), String> {
    let t = db.lifecycle.transaction.as_ref().ok_or("No transaction")?;
    let raw = read_private("/var/lib/offgrid/removal/journal.json", 100663296)?;
    let journal: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let manifest = journal.get("manifest").ok_or("Missing removal manifest")?;
    if manifest.get("installation_id").and_then(|v| v.as_str()) != Some(&db.config.installation_id)
        || manifest.get("transaction_id").and_then(|v| v.as_str()) != Some(&t.id)
    {
        return Err("Removal journal identity differs".into());
    }
    let digest = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(manifest).map_err(|e| e.to_string())?)
    );
    if t.manifest_digest.as_ref().is_some_and(|d| *d != digest) {
        return Err("Removal journal digest differs".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Database};
    use serde_json::json;
    fn db() -> Database {
        Database::new(Config {
            schema_version: 1,
            installation_id: "a".repeat(64),
            protected_uid: 1000,
            delay_minutes: 30,
            block_installations: false,
        })
        .unwrap()
    }
    fn files() -> BTreeMap<String, String> {
        [
            "/usr/libexec/offgrid/offgrid-removal-authorize",
            "/usr/share/polkit-1/actions/it.offgrid.removal.policy",
            "/usr/libexec/offgrid/removal-coordinator",
            "/usr/libexec/offgrid/package-removal-gate",
            "/usr/libexec/offgrid/web-cleanup-library.py",
            "/usr/libexec/offgrid/offgrid-lifecycle",
            "/usr/libexec/offgrid/session-perimissions",
            "/usr/lib/systemd/system/offgrid-locks.target",
        ]
        .into_iter()
        .map(|p| (p.into(), format!("{:x}", Sha256::digest(b"artifact"))))
        .collect()
    }
    #[test]
    fn receipt_cannot_fake_package_registration_hashes_identity_or_live_services() {
        let db = db();
        let receipt = json!({"schema_version":1,"installation_id":db.config.installation_id,"protected_uid":1000,"delay_minutes":30,"files":files()});
        for scenario in 0..8 {
            let mut r = receipt.clone();
            if scenario == 1 {
                r["protected_uid"] = 1001.into();
            }
            if scenario == 2 {
                r["files"]
                    .as_object_mut()
                    .unwrap()
                    .remove("/usr/libexec/offgrid/removal-coordinator");
            }
            let result = verify_with(
                &db,
                false,
                |path, _| {
                    Ok(if path == RECEIPT {
                        serde_json::to_vec(&r).unwrap()
                    } else if path == "/etc/offgrid/lifecycle.json" {
                        let mut config = db.config.clone();
                        if scenario == 7 {
                            config.delay_minutes = 1;
                        }
                        serde_json::to_vec(&config).unwrap()
                    } else if scenario == 3 {
                        b"modified".to_vec()
                    } else {
                        b"artifact".to_vec()
                    })
                },
                |program, _| {
                    Ok(if program.ends_with("dpkg-query") {
                        if scenario == 4 {
                            "install ok half-installed"
                        } else {
                            "install ok installed"
                        }
                    } else if scenario == 5 {
                        "ActiveState=inactive\nRefuseManualStop=yes\nUnitFileState=enabled"
                    } else if scenario == 6 {
                        "ActiveState=active\nRefuseManualStop=no\nUnitFileState=enabled"
                    } else {
                        "ActiveState=active\nRefuseManualStop=yes\nUnitFileState=enabled"
                    }
                    .into())
                },
            );
            assert_eq!(
                result.is_ok(),
                scenario == 0,
                "scenario {scenario}: {result:?}"
            );
        }
    }
    #[test]
    fn refused_package_removal_keeps_the_timer_available_for_a_fully_installed_payload() {
        for wanted in ["install", "hold", "deinstall", "purge"] {
            assert!(package_payload_installed(
                &format!("{wanted} ok installed"),
                false
            ));
        }
        for status in [
            "deinstall reinstreq installed",
            "deinstall ok half-installed",
            "purge ok config-files",
            "install ok unpacked",
            "",
        ] {
            assert!(!package_payload_installed(status, false));
        }
    }
    #[test]
    fn immediate_removal_accepts_dpkg_prerm_status_with_intact_payload() {
        for status in [
            "deinstall ok half-configured",
            "purge ok half-configured",
            "install ok half-configured",
        ] {
            assert!(package_payload_installed(status, true));
            assert!(!package_payload_installed(status, false));
        }
        for status in [
            "deinstall reinstreq half-configured",
            "deinstall ok half-installed",
            "deinstall ok config-files",
        ] {
            assert!(!package_payload_installed(status, true));
        }
    }
    #[test]
    fn read_errors_are_fail_closed() {
        let result = verify_with(
            &db(),
            false,
            |_, _| Err("unsafe path".into()),
            |_, _| panic!("must not run commands"),
        );
        assert!(result.is_err());
    }
}

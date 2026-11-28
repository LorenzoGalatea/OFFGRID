//! Disposable-fixture removal adapter. Deliberately refuses root: it cannot be
//! used against the real installation. Its journal exercises crash/rollback
//! behavior before a separately reviewed system adapter is enabled.
use crate::storage::random_id;
use offgrid_core::lifecycle::valid_id;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
fn error(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}
fn hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    slot: Slot,
    mode: u32,
    bytes: Vec<u8>,
    hash: String,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Slot {
    Executable,
    Policy,
    Web,
}
impl Slot {
    fn path(self) -> &'static str {
        match self {
            Self::Executable => "bin/offgrid",
            Self::Policy => "config/policy.json",
            Self::Web => "web/managed.json",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Prepared,
    Removing,
    Removed,
    RolledBack,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    version: u8,
    installation_id: String,
    transaction_id: String,
    phase: Phase,
    entries: Vec<Entry>,
}
pub struct FixtureCoordinator {
    root: PathBuf,
    directory: PathBuf,
    journal: Journal,
}
fn checked_dir(path: &Path) -> io::Result<()> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
        return Err(error("Unsafe fixture directory"));
    }
    Ok(())
}
fn read(path: &Path) -> io::Result<(Vec<u8>, u32)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != unsafe { libc::geteuid() } || m.len() > 16777216
    {
        return Err(error("Unsafe fixture file"));
    }
    let mut bytes = vec![];
    file.take(16777217).read_to_end(&mut bytes)?;
    if bytes.len() > 16777216 {
        return Err(error("Fixture file too large"));
    }
    Ok((bytes, m.mode() & 0o777))
}
fn atomic(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| error("Missing parent"))?;
    checked_dir(parent)?;
    let temp = parent.join(format!(".transaction-{}", random_id()?));
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        f.write_all(bytes)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}
impl FixtureCoordinator {
    fn base(root: &Path, id: &str) -> io::Result<PathBuf> {
        if unsafe { libc::geteuid() } == 0 {
            return Err(error("Fixture coordinator must never run as root"));
        }
        if !root.is_absolute() || !valid_id(id) {
            return Err(error("Invalid fixture identity"));
        }
        checked_dir(root)?;
        let installation = root.join("installation");
        checked_dir(&installation)?;
        for part in ["bin", "config", "web"] {
            checked_dir(&installation.join(part))?;
        }
        Ok(root.join("transactions").join(id))
    }
    pub fn prepare(root: &Path, transaction_id: &str, installation_id: &str) -> io::Result<Self> {
        if !valid_id(installation_id) {
            return Err(error("Invalid installation ID"));
        }
        let directory = Self::base(root, transaction_id)?;
        let parent = directory.parent().ok_or_else(|| error("Missing parent"))?;
        match fs::create_dir(parent) {
            Ok(()) => fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e),
        }
        checked_dir(parent)?;
        // Never overwrite a transaction or its existing backups.
        fs::create_dir(&directory)?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        File::open(parent)?.sync_all()?;
        let mut entries = vec![];
        for slot in [Slot::Executable, Slot::Policy, Slot::Web] {
            match read(&root.join("installation").join(slot.path())) {
                Ok((bytes, mode)) => entries.push(Entry {
                    slot,
                    mode,
                    hash: hash(&bytes),
                    bytes,
                }),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
        }
        if entries.is_empty() {
            return Err(error("No fixture installation files"));
        }
        let coordinator = Self {
            root: root.to_owned(),
            directory,
            journal: Journal {
                version: 1,
                installation_id: installation_id.into(),
                transaction_id: transaction_id.into(),
                phase: Phase::Prepared,
                entries,
            },
        };
        coordinator.save()?;
        Ok(coordinator)
    }
    pub fn load(root: &Path, id: &str, installation_id: &str) -> io::Result<Self> {
        let directory = Self::base(root, id)?;
        checked_dir(&directory)?;
        let (bytes, _) = read(&directory.join("journal.json"))?;
        let journal: Journal = serde_json::from_slice(&bytes).map_err(error)?;
        if journal.version != 1
            || journal.transaction_id != id
            || journal.installation_id != installation_id
            || journal.entries.is_empty()
            || journal.entries.len() > 3
            || journal.entries.iter().any(|e| hash(&e.bytes) != e.hash)
        {
            return Err(error("Invalid removal journal; recovery required"));
        }
        let mut slots = std::collections::BTreeSet::new();
        if journal
            .entries
            .iter()
            .any(|e| !slots.insert(e.slot.path()) || e.mode & !0o777 != 0)
        {
            return Err(error("Invalid removal manifest"));
        }
        Ok(Self {
            root: root.to_owned(),
            directory,
            journal,
        })
    }
    fn save(&self) -> io::Result<()> {
        let bytes = serde_json::to_vec(&self.journal).map_err(error)?;
        if bytes.len() > 16777216 {
            return Err(error("Removal journal exceeds fixture limit"));
        }
        atomic(&self.directory.join("journal.json"), &bytes, 0o600)
    }
    pub fn manifest_digest(&self) -> io::Result<String> {
        // Phase changes do not change the immutable manifest's identity.
        Ok(hash(
            &serde_json::to_vec(&(
                &self.journal.installation_id,
                &self.journal.transaction_id,
                &self.journal.entries,
            ))
            .map_err(error)?,
        ))
    }
    pub fn remove(&mut self) -> io::Result<()> {
        self.remove_inner(|_| Ok(()))
    }
    fn remove_inner(&mut self, mut hook: impl FnMut(usize) -> io::Result<()>) -> io::Result<()> {
        if self.journal.phase == Phase::Removed {
            if self.journal.entries.iter().all(|e| matches!(fs::symlink_metadata(self.root.join("installation").join(e.slot.path())), Err(err) if err.kind()==io::ErrorKind::NotFound)) { return Ok(()); }
            return Err(error("Files reappeared after removal; recovery required"));
        }
        if !matches!(self.journal.phase, Phase::Prepared | Phase::Removing) {
            return Err(error("Transaction cannot remove files"));
        }
        for entry in &self.journal.entries {
            match read(&self.root.join("installation").join(entry.slot.path())) {
                Ok((bytes, _)) if hash(&bytes) == entry.hash => (),
                Err(e)
                    if e.kind() == io::ErrorKind::NotFound
                        && self.journal.phase == Phase::Removing => {}
                _ => return Err(error("Fixture changed; refusing removal")),
            }
        }
        self.journal.phase = Phase::Removing;
        self.save()?;
        for (index, entry) in self.journal.entries.iter().enumerate() {
            let path = self.root.join("installation").join(entry.slot.path());
            // Recheck immediately before unlink. This fixture is user-writable and
            // is explicitly not an adversarial filesystem security boundary.
            match read(&path) {
                Ok((bytes, _)) if hash(&bytes) == entry.hash => fs::remove_file(&path)?,
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                _ => return Err(error("Fixture changed during removal")),
            }
            File::open(path.parent().ok_or_else(|| error("No parent"))?)?.sync_all()?;
            hook(index)?;
        }
        self.journal.phase = Phase::Removed;
        self.save()
    }
    pub fn rollback(&mut self) -> io::Result<()> {
        // Refuse to overwrite files changed by someone else, even during recovery.
        for entry in &self.journal.entries {
            match read(&self.root.join("installation").join(entry.slot.path())) {
                Ok((bytes, _)) if hash(&bytes) == entry.hash => (),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                _ => return Err(error("Rollback conflict; preserve journal for inspection")),
            }
        }
        for entry in &self.journal.entries {
            atomic(
                &self.root.join("installation").join(entry.slot.path()),
                &entry.bytes,
                entry.mode,
            )?;
        }
        self.journal.phase = Phase::RolledBack;
        self.save()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn fixture() -> Temp {
        let p = std::env::temp_dir().join(format!("offgrid-fixture-{}", random_id().unwrap()));
        fs::create_dir(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        for d in [
            "installation",
            "installation/bin",
            "installation/config",
            "installation/web",
        ] {
            fs::create_dir(p.join(d)).unwrap();
            fs::set_permissions(p.join(d), fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(p.join("installation/bin/offgrid"), b"binary").unwrap();
        fs::write(p.join("installation/config/policy.json"), b"policy").unwrap();
        Temp(p)
    }
    #[test]
    fn interrupted_removal_can_be_rolled_back_without_deleting_unrelated_files() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let temp = fixture();
        let id = random_id().unwrap();
        let installation = random_id().unwrap();
        fs::write(temp.0.join("installation/config/unrelated"), b"keep").unwrap();
        let mut c = FixtureCoordinator::prepare(&temp.0, &id, &installation).unwrap();
        let digest = c.manifest_digest().unwrap();
        assert!(c.remove_inner(|_| Err(error("power loss"))).is_err());
        drop(c);
        let mut c = FixtureCoordinator::load(&temp.0, &id, &installation).unwrap();
        assert_eq!(c.manifest_digest().unwrap(), digest);
        c.rollback().unwrap();
        assert_eq!(
            fs::read(temp.0.join("installation/bin/offgrid")).unwrap(),
            b"binary"
        );
        assert_eq!(
            fs::read(temp.0.join("installation/config/unrelated")).unwrap(),
            b"keep"
        );
    }
    #[test]
    fn changed_file_and_symlink_are_not_removed() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let temp = fixture();
        let id = random_id().unwrap();
        let installation = random_id().unwrap();
        let mut c = FixtureCoordinator::prepare(&temp.0, &id, &installation).unwrap();
        fs::write(temp.0.join("installation/config/policy.json"), b"other").unwrap();
        assert!(c.remove().is_err());
        assert!(temp.0.join("installation/bin/offgrid").exists());
        assert!(c.rollback().is_err());
        assert!(FixtureCoordinator::prepare(&temp.0, "../../escape", &installation).is_err());
        std::os::unix::fs::symlink("/etc/passwd", temp.0.join("installation/web/managed.json"))
            .unwrap();
        assert!(
            FixtureCoordinator::prepare(&temp.0, &random_id().unwrap(), &installation).is_err()
        );
    }
}

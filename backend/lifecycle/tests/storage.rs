use offgrid_lifecycle::{
    storage::{random_id, Storage},
    Config, Database,
};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    path::PathBuf,
};
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("offgrid-lifecycle-{}", random_id().unwrap()));
        fs::create_dir(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn config() -> Config {
    Config {
        schema_version: 1,
        installation_id: random_id().unwrap(),
        protected_uid: 1000,
        delay_minutes: 1,
        block_installations: true,
    }
}
#[test]
fn durable_reload_lock_and_initialization_are_explicit() {
    let dir = Temp::new();
    let store = Storage::open(&dir.0, true).unwrap();
    assert!(store.load().is_err());
    let db = store.initialize(config()).unwrap();
    assert_eq!(store.load().unwrap(), db);
    assert!(store.initialize(config()).is_err());
    assert!(Storage::open(&dir.0, true).is_err());
    drop(store);
    assert_eq!(Storage::open(&dir.0, true).unwrap().load().unwrap(), db);
}
#[test]
fn unsafe_state_files_and_directories_are_rejected() {
    let dir = Temp::new();
    let store = Storage::open(&dir.0, true).unwrap();
    let db = store.initialize(config()).unwrap();
    let path = dir.0.join("state.json");
    let backup = dir.0.join("original.json");
    fs::rename(&path, &backup).unwrap();
    symlink(&backup, &path).unwrap();
    assert!(store.load().is_err());
    fs::remove_file(&path).unwrap();
    fs::hard_link(&backup, &path).unwrap();
    assert!(store.load().is_err());
    fs::remove_file(&path).unwrap();
    store.commit(&db).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(store.load().is_err());
    drop(store);
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Storage::open(&dir.0, true).is_err());
}
#[test]
fn corrupt_state_never_becomes_a_default_installation() {
    let dir = Temp::new();
    let store = Storage::open(&dir.0, true).unwrap();
    store.initialize(config()).unwrap();
    fs::write(dir.0.join("state.json"), b"{corrupt").unwrap();
    assert!(store.load().is_err());
    assert!(store.initialize(config()).is_err());
}
#[test]
fn failed_rename_does_not_report_a_committed_state() {
    let dir = Temp::new();
    let store = Storage::open(&dir.0, true).unwrap();
    let db = Database::new(config()).unwrap();
    fs::create_dir(dir.0.join("state.json")).unwrap();
    assert!(store.commit(&db).is_err());
    assert!(fs::read_dir(&dir.0).unwrap().all(|f| !f
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".state-")));
}

#[test]
fn write_permission_failure_preserves_last_committed_state() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let dir = Temp::new();
    let store = Storage::open(&dir.0, true).unwrap();
    let original = store.initialize(config()).unwrap();
    let mut changed = original.clone();
    changed.audit(1000, "request_removal", 100);
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o500)).unwrap();
    assert!(store.commit(&changed).is_err());
    assert_eq!(store.load().unwrap(), original);
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).unwrap();
}

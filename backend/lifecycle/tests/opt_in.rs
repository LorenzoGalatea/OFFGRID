use offgrid_core::removal::ClockSample;
use offgrid_lifecycle::{
    protocol::{self, Channel, Mode, Request},
    storage::{random_id, Storage},
    Config, Database,
};
fn config() -> Config {
    Config {
        schema_version: 1,
        installation_id: random_id().unwrap(),
        protected_uid: 1000,
        delay_minutes: 1,
        block_installations: false,
    }
}
fn now(seconds: u64) -> ClockSample {
    ClockSample {
        boot_id: "boot".into(),
        boot_seconds: seconds,
        nanos: 0,
    }
}
fn admin(db: &mut Database, r: Request, seconds: u64) -> Result<serde_json::Value, String> {
    protocol::apply(
        db,
        r,
        Channel::Coordinator,
        0,
        Mode::ProtectedSystem,
        &now(seconds),
    )
}
#[test]
fn opt_in_requires_admin_consent_verified_installation_and_valid_duration() {
    let db = Database::unprotected(config()).unwrap();
    for (channel, uid, mode, delay, consent) in [
        (Channel::User, 1000, Mode::ProtectedSystem, 125, true),
        (Channel::Coordinator, 1000, Mode::ProtectedSystem, 125, true),
        (Channel::Coordinator, 0, Mode::System, 125, true),
        (Channel::Coordinator, 0, Mode::ProtectedSystem, 0, true),
        (Channel::Coordinator, 0, Mode::ProtectedSystem, 1441, true),
        (Channel::Coordinator, 0, Mode::ProtectedSystem, 125, false),
    ] {
        let mut copy = db.clone();
        assert!(protocol::apply(
            &mut copy,
            Request::ActivateProtection {
                delay_minutes: delay,
                consent
            },
            channel,
            uid,
            mode,
            &now(0)
        )
        .is_err());
        assert_eq!(copy, db);
    }
    let state = protocol::status(&db);
    assert_eq!(state["phase"], "unprotected");
    assert_eq!(state["protection_enabled"], false);
    assert!(state["delay_minutes"].is_null());
}
#[test]
fn chosen_delay_survives_restart_cannot_be_shortened_and_restart_restores_full_duration() {
    let dir = std::env::temp_dir().join(format!("offgrid-optin-{}", random_id().unwrap()));
    std::fs::create_dir(&dir).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = Storage::open(&dir, true).unwrap();
    let mut db = store.initialize_unprotected(config()).unwrap();
    admin(
        &mut db,
        Request::ActivateProtection {
            delay_minutes: 125,
            consent: true,
        },
        0,
    )
    .unwrap();
    store.commit(&db).unwrap();
    drop(store);
    let store = Storage::open(&dir, true).unwrap();
    let mut db = store.load().unwrap();
    assert_eq!(db.delay_minutes(), 125);
    assert!(db.protection_enabled);
    assert!(admin(
        &mut db,
        Request::ActivateProtection {
            delay_minutes: 1,
            consent: true
        },
        0
    )
    .is_err());
    assert!(admin(&mut db, Request::BeginUnprotectedPreparation {}, 0).is_err());
    protocol::apply(
        &mut db,
        Request::RequestRemoval {},
        Channel::User,
        1000,
        Mode::ProtectedSystem,
        &now(0),
    )
    .unwrap();
    let first = db.lifecycle.workflow.request_id().unwrap().to_owned();
    let state = protocol::apply(
        &mut db,
        Request::RestartCountdown {
            request_id: first.clone(),
        },
        Channel::User,
        1000,
        Mode::ProtectedSystem,
        &now(7000),
    )
    .unwrap();
    assert_eq!(state["remaining_seconds"], 7500);
    assert_ne!(state["request_id"], first);
    let id = db.lifecycle.workflow.request_id().unwrap().to_owned();
    protocol::apply(
        &mut db,
        Request::Cancel { request_id: id },
        Channel::User,
        1000,
        Mode::ProtectedSystem,
        &now(7001),
    )
    .unwrap();
    assert!(db.protection_enabled);
    assert_eq!(db.delay_minutes(), 125);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}
#[test]
fn legacy_state_remains_protected_without_new_fields() {
    let db = Database::new(config()).unwrap();
    let mut raw = serde_json::to_value(&db).unwrap();
    raw.as_object_mut().unwrap().remove("protection_enabled");
    raw.as_object_mut().unwrap().remove("chosen_delay_minutes");
    raw["lifecycle"]
        .as_object_mut()
        .unwrap()
        .remove("unprotected_transaction");
    let loaded: Database = serde_json::from_value(raw).unwrap();
    loaded.validate().unwrap();
    assert_eq!(db, loaded);
}
#[test]
fn immediate_removal_still_requires_root_preparation_and_durable_cleanup() {
    let mut db = Database::unprotected(config()).unwrap();
    assert!(protocol::apply(
        &mut db,
        Request::BeginUnprotectedPreparation {},
        Channel::User,
        1000,
        Mode::ProtectedSystem,
        &now(0)
    )
    .is_err());
    let package = || Request::AuthorizePackageRemoval {
        schema_version: 1,
        installation_id: db.config.installation_id.clone(),
        package: "offgrid".into(),
    };
    let request = package();
    assert!(admin(&mut db, request, 0).is_err());
    let tx = admin(&mut db, Request::BeginUnprotectedPreparation {}, 0).unwrap()["transaction_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(db.lifecycle.workflow.request_id().is_none());
    assert!(db.lifecycle.remaining_seconds.is_none());
    assert!(admin(
        &mut db,
        Request::ActivateProtection {
            delay_minutes: 1,
            consent: true
        },
        0
    )
    .is_err());
    assert!(admin(
        &mut db,
        Request::Prepared {
            transaction_id: "f".repeat(64),
            manifest_digest: "d".repeat(64)
        },
        0
    )
    .is_err());
    admin(
        &mut db,
        Request::Prepared {
            transaction_id: tx.clone(),
            manifest_digest: "d".repeat(64),
        },
        0,
    )
    .unwrap();
    let request = Request::AuthorizePackageRemoval {
        schema_version: 1,
        installation_id: db.config.installation_id.clone(),
        package: "offgrid".into(),
    };
    admin(&mut db, request, 0).unwrap();
    admin(&mut db, Request::Complete { transaction_id: tx }, 0).unwrap();
    db.validate().unwrap();
    assert_eq!(protocol::status(&db)["phase"], "removed");
}
#[test]
fn unprotected_interruption_retains_identity_and_needs_recovery() {
    let mut db = Database::unprotected(config()).unwrap();
    let tx = admin(&mut db, Request::BeginUnprotectedPreparation {}, 0).unwrap()["transaction_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let state = admin(&mut db, Request::CoordinatorState {}, 301).unwrap();
    assert_eq!(state["phase"], "recovery_required");
    db.validate().unwrap();
    assert!(admin(&mut db, Request::BeginUnprotectedPreparation {}, 301).is_err());
    // Rollback is tied to a manifest, so an interrupted preparation without one
    // requires inspection rather than creating a new transaction automatically.
    assert!(admin(
        &mut db,
        Request::RecoveryRollback {
            transaction_id: tx,
            manifest_digest: "d".repeat(64)
        },
        301
    )
    .is_err());
}

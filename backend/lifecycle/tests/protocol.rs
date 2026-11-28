use offgrid_core::removal::ClockSample;
use offgrid_lifecycle::{
    protocol::{self, Channel, Mode, Request},
    storage::random_id,
    Config, Database,
};
fn db() -> Database {
    Database::new(Config {
        schema_version: 1,
        installation_id: random_id().unwrap(),
        protected_uid: 1000,
        delay_minutes: 1,
        block_installations: true,
    })
    .unwrap()
}
fn clock(s: u64) -> ClockSample {
    ClockSample {
        boot_id: "boot".into(),
        boot_seconds: s,
        nanos: 0,
    }
}
#[test]
fn user_cannot_cross_coordinator_boundary_or_choose_delay() {
    let mut db = db();
    assert!(protocol::apply(
        &mut db,
        Request::Status {},
        Channel::User,
        1001,
        Mode::System,
        &clock(0)
    )
    .is_err());
    let request = Request::AuthorizePackageRemoval {
        schema_version: 1,
        installation_id: db.config.installation_id.clone(),
        package: "offgrid".into(),
    };
    assert!(protocol::apply(
        &mut db,
        request,
        Channel::User,
        1000,
        Mode::System,
        &clock(0)
    )
    .is_err());
    assert!(
        serde_json::from_str::<Request>(r#"{"action":"request_removal","delay_minutes":0}"#)
            .is_err()
    );
    assert!(
        serde_json::from_str::<Request>(r#"{"action":"status","command":"anything"}"#).is_err()
    );
}
#[test]
fn user_confirmation_does_not_leak_grant_or_authorize_package_removal() {
    let mut db = db();
    protocol::apply(
        &mut db,
        Request::RequestRemoval {},
        Channel::User,
        1000,
        Mode::System,
        &clock(0),
    )
    .unwrap();
    let id = db.lifecycle.workflow.request_id().unwrap().to_owned();
    let data = protocol::apply(
        &mut db,
        Request::Confirm { request_id: id },
        Channel::User,
        1000,
        Mode::System,
        &clock(60),
    )
    .unwrap();
    assert!(data.get("authorization_token").is_none());
    assert_eq!(data["installed_protection_complete"], false);
    let request = Request::AuthorizePackageRemoval {
        schema_version: 1,
        installation_id: db.config.installation_id.clone(),
        package: "offgrid".into(),
    };
    assert!(protocol::apply(
        &mut db,
        request,
        Channel::Coordinator,
        0,
        Mode::System,
        &clock(60)
    )
    .is_err());
}
#[test]
fn package_install_identity_and_policy_are_checked() {
    let mut db = db();
    let id = db.config.installation_id.clone();
    let data = protocol::apply(
        &mut db,
        Request::AuthorizePackageInstall {
            schema_version: 1,
            installation_id: id.clone(),
            package: "offgrid".into(),
        },
        Channel::Coordinator,
        0,
        Mode::System,
        &clock(0),
    )
    .unwrap();
    assert_eq!(data["installation_allowed"], false);
    assert!(protocol::apply(
        &mut db,
        Request::AuthorizePackageInstall {
            schema_version: 1,
            installation_id: id,
            package: "other".into()
        },
        Channel::Coordinator,
        0,
        Mode::System,
        &clock(0)
    )
    .is_err());
}

#[test]
fn file_guard_policy_is_coordinator_only_and_keeps_waiting_and_eligible_locked() {
    let mut db = db();
    assert!(protocol::apply(
        &mut db,
        Request::GuardState {},
        Channel::User,
        1000,
        Mode::System,
        &clock(0)
    )
    .is_err());
    let locked = protocol::apply(
        &mut db,
        Request::GuardState {},
        Channel::Coordinator,
        0,
        Mode::System,
        &clock(0),
    )
    .unwrap();
    assert_eq!(locked["guard_locked"], true);
    let id = random_id().unwrap();
    db.lifecycle.request(id.clone(), &clock(0)).unwrap();
    let eligible = protocol::apply(
        &mut db,
        Request::GuardState {},
        Channel::Coordinator,
        0,
        Mode::System,
        &clock(60),
    )
    .unwrap();
    assert_eq!(eligible["guard_locked"], true);
    let token = random_id().unwrap();
    db.lifecycle
        .confirm(&id, token.clone(), &clock(60))
        .unwrap();
    let transaction = random_id().unwrap();
    db.lifecycle
        .begin_preparation(&token, transaction.clone(), &clock(61))
        .unwrap();
    db.lifecycle
        .prepared(&transaction, random_id().unwrap(), &clock(62))
        .unwrap();
    assert_eq!(
        protocol::apply(
            &mut db,
            Request::GuardState {},
            Channel::Coordinator,
            0,
            Mode::System,
            &clock(62)
        )
        .unwrap()["guard_locked"],
        true
    );
    db.lifecycle.authorize_removal(&clock(63)).unwrap();
    assert_eq!(
        protocol::apply(
            &mut db,
            Request::GuardState {},
            Channel::Coordinator,
            0,
            Mode::System,
            &clock(63)
        )
        .unwrap()["guard_locked"],
        false
    );
}

#[test]
fn protected_system_requires_confirmation_preparation_and_matching_transaction() {
    let mut db = db();
    let now = clock(0);
    assert_eq!(
        protocol::apply(
            &mut db,
            Request::Status {},
            Channel::User,
            1000,
            Mode::ProtectedSystem,
            &now
        )
        .unwrap()["installed_protection_complete"],
        true
    );
    assert!(protocol::apply(
        &mut db,
        Request::CoordinatorState {},
        Channel::User,
        1000,
        Mode::ProtectedSystem,
        &now
    )
    .is_err());
    protocol::apply(
        &mut db,
        Request::RequestRemoval {},
        Channel::User,
        1000,
        Mode::ProtectedSystem,
        &now,
    )
    .unwrap();
    let id = db.lifecycle.workflow.request_id().unwrap().to_owned();
    assert!(protocol::apply(
        &mut db,
        Request::Confirm {
            request_id: id.clone()
        },
        Channel::User,
        1000,
        Mode::ProtectedSystem,
        &clock(59)
    )
    .is_err());
    let request = || Request::AuthorizePackageRemoval {
        schema_version: 1,
        installation_id: "ignored".into(),
        package: "offgrid".into(),
    };
    assert!(protocol::apply(
        &mut db,
        request(),
        Channel::Coordinator,
        0,
        Mode::ProtectedSystem,
        &clock(60)
    )
    .is_err());
    protocol::apply(
        &mut db,
        Request::Confirm { request_id: id },
        Channel::User,
        1000,
        Mode::ProtectedSystem,
        &clock(60),
    )
    .unwrap();
    let grant = protocol::apply(
        &mut db,
        Request::CoordinatorGrant {},
        Channel::Coordinator,
        0,
        Mode::ProtectedSystem,
        &clock(60),
    )
    .unwrap();
    let token = grant["authorization_token"].as_str().unwrap().to_owned();
    let transaction = protocol::apply(
        &mut db,
        Request::BeginPreparation {
            authorization_token: token.clone(),
        },
        Channel::Coordinator,
        0,
        Mode::ProtectedSystem,
        &clock(61),
    )
    .unwrap();
    assert!(protocol::apply(
        &mut db,
        Request::BeginPreparation {
            authorization_token: token
        },
        Channel::Coordinator,
        0,
        Mode::ProtectedSystem,
        &clock(61)
    )
    .is_err());
    let transaction_id = transaction["transaction_id"].as_str().unwrap().to_owned();
    protocol::apply(
        &mut db,
        Request::Prepared {
            transaction_id: transaction_id.clone(),
            manifest_digest: "d".repeat(64),
        },
        Channel::Coordinator,
        0,
        Mode::ProtectedSystem,
        &clock(62),
    )
    .unwrap();
    let target = db.config.installation_id.clone();
    let authorize = || Request::AuthorizePackageRemoval {
        schema_version: 1,
        installation_id: target.clone(),
        package: "offgrid".into(),
    };
    for _ in 0..2 {
        let result = protocol::apply(
            &mut db,
            authorize(),
            Channel::Coordinator,
            0,
            Mode::ProtectedSystem,
            &clock(63),
        )
        .unwrap();
        assert_eq!(result["transaction_id"], transaction_id);
    }
    for _ in 0..2 {
        protocol::apply(
            &mut db,
            Request::Complete {
                transaction_id: transaction_id.clone(),
            },
            Channel::Coordinator,
            0,
            Mode::ProtectedSystem,
            &clock(64),
        )
        .unwrap();
    }
    assert!(protocol::apply(
        &mut db,
        Request::Complete {
            transaction_id: "f".repeat(64)
        },
        Channel::Coordinator,
        0,
        Mode::ProtectedSystem,
        &clock(64)
    )
    .is_err());
}

#[test]
fn restarting_countdown_restores_chosen_duration_revokes_grant_and_invalidates_old_id() {
    let mut db = db();
    protocol::apply(
        &mut db,
        Request::RequestRemoval {},
        Channel::User,
        1000,
        Mode::ProtectedSystem,
        &clock(0),
    )
    .unwrap();
    let old = db.lifecycle.workflow.request_id().unwrap().to_owned();
    protocol::apply(
        &mut db,
        Request::Confirm {
            request_id: old.clone(),
        },
        Channel::User,
        1000,
        Mode::ProtectedSystem,
        &clock(60),
    )
    .unwrap();
    assert!(db.lifecycle.grant.is_some());
    let result = protocol::apply(
        &mut db,
        Request::RestartCountdown {
            request_id: old.clone(),
        },
        Channel::User,
        1000,
        Mode::ProtectedSystem,
        &clock(61),
    )
    .unwrap();
    assert_eq!(result["remaining_seconds"], 60);
    assert_eq!(result["delay_minutes"], 1);
    assert_eq!(result["phase"], "waiting");
    assert_ne!(db.lifecycle.workflow.request_id(), Some(old.as_str()));
    assert!(db.lifecycle.grant.is_none());
    assert!(protocol::apply(
        &mut db,
        Request::Confirm {
            request_id: old.clone()
        },
        Channel::User,
        1000,
        Mode::ProtectedSystem,
        &clock(121)
    )
    .is_err());
    assert!(protocol::apply(
        &mut db,
        Request::RestartCountdown { request_id: old },
        Channel::User,
        1000,
        Mode::ProtectedSystem,
        &clock(121)
    )
    .is_err());
}

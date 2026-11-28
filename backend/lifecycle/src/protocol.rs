use crate::{storage::random_id, Database};
use offgrid_core::{lifecycle::Phase, removal::ClockSample};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    User,
    Coordinator,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    System,
    Sandbox,
    /// Selected only by the server after verifying the installed deployment.
    ProtectedSystem,
}
#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Status {},
    ActivateProtection {
        delay_minutes: u16,
        consent: bool,
    },
    BeginUnprotectedPreparation {},
    RequestRemoval {},
    Cancel {
        request_id: String,
    },
    Confirm {
        request_id: String,
    },
    RestartCountdown {
        request_id: String,
    },
    AuthorizePackageInstall {
        schema_version: u8,
        installation_id: String,
        package: String,
    },
    AuthorizePackageRemoval {
        schema_version: u8,
        installation_id: String,
        package: String,
    },
    GuardState {},
    CoordinatorState {},
    CoordinatorGrant {},
    BeginPreparation {
        authorization_token: String,
    },
    Prepared {
        transaction_id: String,
        manifest_digest: String,
    },
    RecoveryRollback {
        transaction_id: String,
        manifest_digest: String,
    },
    Complete {
        transaction_id: String,
    },
}
impl Request {
    pub fn operation(&self) -> &'static str {
        match self {
            Self::Status {} => "status",
            Self::ActivateProtection { .. } => "activate_protection",
            Self::BeginUnprotectedPreparation {} => "begin_unprotected_preparation",
            Self::RequestRemoval {} => "request_removal",
            Self::Cancel { .. } => "cancel",
            Self::Confirm { .. } => "confirm",
            Self::RestartCountdown { .. } => "restart_countdown",
            Self::AuthorizePackageInstall { .. } => "authorize_package_install",
            Self::AuthorizePackageRemoval { .. } => "authorize_package_removal",
            Self::BeginPreparation { .. } => "begin_preparation",
            Self::Prepared { .. } => "prepared",
            Self::Complete { .. } => "complete",
            Self::RecoveryRollback { .. } => "recovery_rollback",
            Self::CoordinatorGrant {} => "coordinator_grant",
            Self::GuardState {} => "guard_state",
            Self::CoordinatorState {} => "coordinator_state",
        }
    }
}
pub fn status(db: &Database) -> Value {
    status_in(db, Mode::System)
}
fn status_in(db: &Database, mode: Mode) -> Value {
    let complete = mode == Mode::ProtectedSystem;
    json!({"installed":true,"installed_protection_complete":complete,"timer_available":true,
        "phase":if !db.protection_enabled && db.lifecycle.phase == Phase::Protected { json!("unprotected") } else { json!(db.lifecycle.phase) },"remaining_seconds":db.lifecycle.remaining_seconds.unwrap_or(0),
        "request_id":db.lifecycle.workflow.request_id(),"protection_enabled":db.protection_enabled,"delay_minutes":if db.protection_enabled {Some(db.delay_minutes())} else {None},
        "message":if complete && !db.protection_enabled { "Delayed removal is off. You can uninstall immediately, or enable a user-chosen delay here." } else if complete { "System removal protection is available. After the saved delay, confirm and run the administrator removal coordinator. Locks remain active until removal starts. Powered-off time does not count." } else { "Protected deployment is incomplete or unavailable; system removal remains disabled. Powered-off time does not count toward the delay." }})
}
/// Mutates a provisional copy. The server commits it before writing any reply.
pub fn apply(
    db: &mut Database,
    request: Request,
    channel: Channel,
    peer_uid: u32,
    mode: Mode,
    now: &ClockSample,
) -> Result<Value, String> {
    db.validate()?;
    let user_action = matches!(
        request,
        Request::Status {}
            | Request::RequestRemoval {}
            | Request::Cancel { .. }
            | Request::Confirm { .. }
            | Request::RestartCountdown { .. }
    );
    if (channel == Channel::User && (!user_action || peer_uid != db.config.protected_uid))
        || (channel == Channel::Coordinator && peer_uid != 0 && mode != Mode::Sandbox)
    {
        return Err("Unauthorized lifecycle operation".into());
    }
    if channel == Channel::Coordinator
        && mode == Mode::Sandbox
        && peer_uid != db.config.protected_uid
    {
        return Err("Unauthorized sandbox coordinator".into());
    }
    db.lifecycle.advance(now)?;
    let operation = request.operation();
    let data = match request {
        Request::Status {} => status_in(db, mode),
        Request::ActivateProtection {
            delay_minutes,
            consent,
        } => {
            if mode == Mode::System {
                return Err("A verified installed deployment is required".into());
            }
            db.activate(delay_minutes, consent)?;
            status_in(db, mode)
        }
        Request::BeginUnprotectedPreparation {} => {
            if mode == Mode::System || db.protection_enabled {
                return Err("Delayed protection is active or deployment is unavailable".into());
            }
            db.lifecycle
                .begin_unprotected_preparation(random_id().map_err(|e| e.to_string())?, now)?;
            json!({"transaction_id":db.lifecycle.transaction.as_ref().ok_or("No transaction")?.id})
        }
        Request::RequestRemoval {} => {
            if !db.protection_enabled {
                return Err("Delayed removal is off; uninstall is immediate".into());
            }
            db.lifecycle
                .request(random_id().map_err(|e| e.to_string())?, now)?;
            status_in(db, mode)
        }
        Request::Cancel { request_id } => {
            db.lifecycle.cancel(&request_id)?;
            status_in(db, mode)
        }
        Request::RestartCountdown { request_id } => {
            db.lifecycle.cancel(&request_id)?;
            db.lifecycle
                .request(random_id().map_err(|e| e.to_string())?, now)?;
            status_in(db, mode)
        }
        Request::Confirm { request_id } => {
            db.lifecycle
                .confirm(&request_id, random_id().map_err(|e| e.to_string())?, now)?;
            // The token never goes to the UI. The coordinator obtains it directly
            // over its root-only channel after an explicit confirmation.
            status_in(db, mode)
        }
        Request::AuthorizePackageInstall {
            schema_version,
            installation_id,
            package,
        } => {
            check_target(db, schema_version, &installation_id, &package)?;
            json!({"installation_id":installation_id,"installation_allowed":!db.config.block_installations || db.lifecycle.phase==Phase::Removed})
        }
        Request::AuthorizePackageRemoval {
            schema_version,
            installation_id,
            package,
        } => {
            check_target(db, schema_version, &installation_id, &package)?;
            if mode == Mode::System {
                return Err("Protected system coordinator not deployed; removal denied".into());
            }
            let transaction = db.lifecycle.authorize_removal(now)?;
            json!({"authorized":true,"phase":"removing","installation_id":installation_id,"cleanup_prepared":true,"transaction_id":transaction})
        }
        Request::GuardState {} => {
            json!({"installation_id":db.config.installation_id,"guard_locked":db.protection_enabled && !matches!(db.lifecycle.phase,Phase::Removing|Phase::Removed),"phase":db.lifecycle.phase})
        }
        Request::CoordinatorState {} => {
            json!({"installation_id":db.config.installation_id,"phase":db.lifecycle.phase,"protection_enabled":db.protection_enabled,"transaction":db.lifecycle.transaction})
        }
        Request::CoordinatorGrant {} => {
            let grant = db
                .lifecycle
                .grant
                .as_ref()
                .ok_or("No eligible authorization grant")?;
            json!({"authorization_token":grant.token,"expires_seconds":grant.expires_seconds})
        }
        Request::BeginPreparation {
            authorization_token,
        } => {
            if mode == Mode::System {
                return Err(
                    "Real system preparation requires a verified deployment and rollback adapter"
                        .into(),
                );
            }
            db.lifecycle.begin_preparation(
                &authorization_token,
                random_id().map_err(|e| e.to_string())?,
                now,
            )?;
            json!({"transaction_id":db.lifecycle.transaction.as_ref().ok_or("No transaction")?.id})
        }
        Request::Prepared {
            transaction_id,
            manifest_digest,
        } => {
            if mode == Mode::System {
                return Err("System cleanup preparation is unavailable".into());
            }
            db.lifecycle
                .prepared(&transaction_id, manifest_digest, now)?;
            status_in(db, mode)
        }
        Request::RecoveryRollback {
            transaction_id,
            manifest_digest,
        } => {
            if mode == Mode::System
                || db.lifecycle.transaction.as_ref().is_none_or(|t| {
                    t.id != transaction_id || t.manifest_digest.as_ref() != Some(&manifest_digest)
                })
            {
                return Err("Rollback requires a matching transaction and journal".into());
            }
            db.lifecycle = offgrid_core::lifecycle::Lifecycle::new(
                db.config.installation_id.clone(),
                1,
                db.delay_minutes(),
            )?;
            status_in(db, mode)
        }
        Request::Complete { transaction_id } => {
            if mode == Mode::System {
                return Err("System cleanup completion is unavailable".into());
            }
            if db.lifecycle.phase != Phase::Removed
                || db
                    .lifecycle
                    .transaction
                    .as_ref()
                    .is_none_or(|t| t.id != transaction_id)
            {
                db.lifecycle.complete(&transaction_id, now)?;
            }
            status_in(db, mode)
        }
    };
    if operation != "status" {
        db.audit(peer_uid, operation, now.boot_seconds);
    }
    Ok(data)
}
fn check_target(db: &Database, version: u8, id: &str, package: &str) -> Result<(), String> {
    if version != 1 || id != db.config.installation_id || package != "offgrid" {
        return Err("Package protocol or installation identity differs".into());
    }
    Ok(())
}

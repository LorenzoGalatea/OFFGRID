//! Pure lifecycle orchestration. Every transition must be committed before reply.
use crate::removal::{ClockSample, RemovalStore, RemovalWorkflow};
use serde::{Deserialize, Serialize};

pub fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Protected,
    Waiting,
    Eligible,
    Authorized,
    Preparing,
    RemovalPrepared,
    Removing,
    Removed,
    RecoveryRequired,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub token: String,
    pub boot_id: String,
    pub issued_seconds: u64,
    pub expires_seconds: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transaction {
    pub id: String,
    pub boot_id: String,
    pub issued_seconds: u64,
    pub expires_seconds: u64,
    pub manifest_digest: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lifecycle {
    pub version: u8,
    pub installation_id: String,
    pub phase: Phase,
    pub workflow: RemovalWorkflow,
    pub remaining_seconds: Option<u64>,
    pub grant: Option<Grant>,
    pub transaction: Option<Transaction>,
    #[serde(default)]
    pub unprotected_transaction: bool,
}
// A nested transition is provisional. The outer authority commits the entire
// Lifecycle (including workflow) atomically; this store never acknowledges IPC.
struct Provisional;
impl RemovalStore for Provisional {
    type Error = &'static str;
    fn commit(&mut self, _: &RemovalWorkflow) -> Result<(), Self::Error> {
        Ok(())
    }
}
fn failure<E: std::fmt::Debug>(e: E) -> String {
    format!("Lifecycle transition refused: {e:?}")
}
impl Lifecycle {
    pub fn new(id: String, revision: u64, delay: u16) -> Result<Self, String> {
        if !valid_id(&id) {
            return Err("Invalid installation identity".into());
        }
        Ok(Self {
            version: 1,
            workflow: RemovalWorkflow::new(id.clone(), revision, delay).map_err(str::to_owned)?,
            installation_id: id,
            phase: Phase::Protected,
            remaining_seconds: None,
            grant: None,
            transaction: None,
            unprotected_transaction: false,
        })
    }
    pub fn validate(&self) -> Result<(), String> {
        self.workflow.validate().map_err(str::to_owned)?;
        if self.version != 1
            || !valid_id(&self.installation_id)
            || !self.workflow.installation_matches(&self.installation_id)
            || self.workflow.request_id().is_some_and(|id| !valid_id(id))
        {
            return Err("Invalid lifecycle state; administrative recovery required".into());
        }
        let has_request = self.workflow.request_id().is_some();
        let valid = match self.phase {
            Phase::Preparing | Phase::RemovalPrepared | Phase::Removing | Phase::Removed
                if self.unprotected_transaction =>
            {
                !has_request
                    && self.remaining_seconds.is_none()
                    && self.grant.is_none()
                    && self.transaction.is_some()
                    && !self.workflow.is_prepared()
            }
            Phase::Protected => {
                !has_request
                    && self.remaining_seconds.is_none()
                    && self.grant.is_none()
                    && self.transaction.is_none()
            }
            Phase::Waiting => {
                has_request
                    && self.remaining_seconds.is_some_and(|r| r > 0)
                    && self.grant.is_none()
                    && self.transaction.is_none()
            }
            Phase::Eligible => {
                has_request
                    && self.remaining_seconds == Some(0)
                    && self.grant.is_none()
                    && self.transaction.is_none()
            }
            Phase::Authorized => {
                has_request
                    && self.remaining_seconds == Some(0)
                    && self.grant.is_some()
                    && self.transaction.is_none()
            }
            Phase::Preparing | Phase::RemovalPrepared | Phase::Removing | Phase::Removed => {
                has_request
                    && self.remaining_seconds == Some(0)
                    && self.grant.is_none()
                    && self.transaction.is_some()
            }
            Phase::RecoveryRequired => true,
        };
        if !valid
            || (self.unprotected_transaction
                && !matches!(
                    self.phase,
                    Phase::Preparing
                        | Phase::RemovalPrepared
                        | Phase::Removing
                        | Phase::Removed
                        | Phase::RecoveryRequired
                ))
            || self.remaining_seconds != self.workflow.saved_remaining()
            || (matches!(
                self.phase,
                Phase::Preparing | Phase::RemovalPrepared | Phase::Removing | Phase::Removed
            ) && !self.workflow.is_prepared()
                && !self.unprotected_transaction)
            || (matches!(
                self.phase,
                Phase::Protected | Phase::Waiting | Phase::Eligible | Phase::Authorized
            ) && self.workflow.is_prepared())
            || self.grant.as_ref().is_some_and(|g| {
                !valid_id(&g.token) || g.boot_id.is_empty() || g.expires_seconds <= g.issued_seconds
            })
            || self.transaction.as_ref().is_some_and(|t| {
                !valid_id(&t.id)
                    || t.boot_id.is_empty()
                    || t.expires_seconds <= t.issued_seconds
                    || t.manifest_digest.as_ref().is_some_and(|h| !valid_id(h))
            })
            || matches!(
                self.phase,
                Phase::RemovalPrepared | Phase::Removing | Phase::Removed
            ) && self
                .transaction
                .as_ref()
                .is_none_or(|t| t.manifest_digest.is_none())
        {
            return Err("Inconsistent lifecycle state; administrative recovery required".into());
        }
        Ok(())
    }
    pub fn advance(&mut self, now: &ClockSample) -> Result<(), String> {
        self.validate()?;
        if matches!(self.phase, Phase::Waiting | Phase::Eligible) {
            self.remaining_seconds = self
                .workflow
                .checkpoint(&mut Provisional, now)
                .map_err(failure)?;
            self.phase = if self.remaining_seconds == Some(0) {
                Phase::Eligible
            } else {
                Phase::Waiting
            };
        }
        if self.grant.as_ref().is_some_and(|g| {
            g.boot_id != now.boot_id
                || now.boot_seconds < g.issued_seconds
                || now.boot_seconds >= g.expires_seconds
        }) {
            self.grant = None;
            self.phase = Phase::Eligible;
        }
        if matches!(
            self.phase,
            Phase::Preparing | Phase::RemovalPrepared | Phase::Removing
        ) && self.transaction.as_ref().is_some_and(|t| {
            t.boot_id != now.boot_id
                || now.boot_seconds < t.issued_seconds
                || now.boot_seconds >= t.expires_seconds
        }) {
            self.phase = Phase::RecoveryRequired;
        }
        Ok(())
    }
    pub fn request(&mut self, id: String, now: &ClockSample) -> Result<(), String> {
        self.advance(now)?;
        if matches!(self.phase, Phase::Waiting | Phase::Eligible) {
            return Ok(());
        }
        if self.phase != Phase::Protected || !valid_id(&id) {
            return Err("Removal request cannot be started".into());
        }
        self.workflow
            .request(&mut Provisional, id, now)
            .map_err(failure)?;
        self.remaining_seconds = self
            .workflow
            .checkpoint(&mut Provisional, now)
            .map_err(failure)?;
        self.phase = Phase::Waiting;
        Ok(())
    }
    pub fn cancel(&mut self, id: &str) -> Result<(), String> {
        self.validate()?;
        if !matches!(
            self.phase,
            Phase::Waiting | Phase::Eligible | Phase::Authorized
        ) {
            return Err("Cancellation is unavailable after preparation".into());
        }
        self.workflow
            .cancel(&mut Provisional, id)
            .map_err(failure)?;
        self.phase = Phase::Protected;
        self.grant = None;
        self.remaining_seconds = None;
        Ok(())
    }
    pub fn confirm(&mut self, id: &str, token: String, now: &ClockSample) -> Result<(), String> {
        self.advance(now)?;
        if self.phase != Phase::Eligible
            || self.workflow.request_id() != Some(id)
            || !valid_id(&token)
        {
            return Err("Removal is not eligible or request identity differs".into());
        }
        self.grant = Some(Grant {
            token,
            issued_seconds: now.boot_seconds,
            boot_id: now.boot_id.clone(),
            expires_seconds: now.boot_seconds.checked_add(300).ok_or("Clock overflow")?,
        });
        self.phase = Phase::Authorized;
        Ok(())
    }
    pub fn begin_preparation(
        &mut self,
        token: &str,
        transaction_id: String,
        now: &ClockSample,
    ) -> Result<(), String> {
        self.advance(now)?;
        if self.phase != Phase::Authorized
            || self.grant.as_ref().is_none_or(|g| g.token != token)
            || !valid_id(&transaction_id)
        {
            return Err("Removal grant expired, consumed or invalid".into());
        }
        let id = self.workflow.request_id().ok_or("No request")?.to_owned();
        self.workflow
            .prepare(&mut Provisional, &id, now)
            .map_err(failure)?;
        self.grant = None;
        self.transaction = Some(Transaction {
            id: transaction_id,
            issued_seconds: now.boot_seconds,
            boot_id: now.boot_id.clone(),
            expires_seconds: now.boot_seconds.checked_add(300).ok_or("Clock overflow")?,
            manifest_digest: None,
        });
        self.phase = Phase::Preparing;
        Ok(())
    }
    /// Only the outer authority may select this path, when persisted policy
    /// explicitly has no delayed-removal protection. No fake elapsed credit.
    pub fn begin_unprotected_preparation(
        &mut self,
        transaction_id: String,
        now: &ClockSample,
    ) -> Result<(), String> {
        self.advance(now)?;
        if self.phase != Phase::Protected || !valid_id(&transaction_id) {
            return Err("Immediate preparation is unavailable".into());
        }
        self.unprotected_transaction = true;
        self.transaction = Some(Transaction {
            id: transaction_id,
            boot_id: now.boot_id.clone(),
            issued_seconds: now.boot_seconds,
            expires_seconds: now.boot_seconds.checked_add(300).ok_or("Clock overflow")?,
            manifest_digest: None,
        });
        self.phase = Phase::Preparing;
        self.validate()
    }
    pub fn prepared(&mut self, id: &str, digest: String, now: &ClockSample) -> Result<(), String> {
        self.advance(now)?;
        if self.phase != Phase::Preparing
            || self.transaction.as_ref().is_none_or(|t| t.id != id)
            || !valid_id(&digest)
        {
            return Err("Prepared transaction identity differs".into());
        }
        self.transaction
            .as_mut()
            .ok_or("No transaction")?
            .manifest_digest = Some(digest);
        self.phase = Phase::RemovalPrepared;
        Ok(())
    }
    pub fn authorize_removal(&mut self, now: &ClockSample) -> Result<String, String> {
        self.advance(now)?;
        if !matches!(self.phase, Phase::RemovalPrepared | Phase::Removing) {
            return Err("Cleanup is not durably prepared".into());
        }
        self.phase = Phase::Removing;
        Ok(self
            .transaction
            .as_ref()
            .ok_or("No transaction")?
            .id
            .clone())
    }
    pub fn complete(&mut self, id: &str, now: &ClockSample) -> Result<(), String> {
        self.advance(now)?;
        if self.phase != Phase::Removing || self.transaction.as_ref().is_none_or(|t| t.id != id) {
            return Err("Removal transaction differs".into());
        }
        self.phase = Phase::Removed;
        Ok(())
    }
}

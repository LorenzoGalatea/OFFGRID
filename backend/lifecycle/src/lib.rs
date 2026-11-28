//! Linux lifecycle adapter; no arbitrary commands or implicit system changes.
pub mod coordinator;
pub mod deployment;
pub mod file_guard;
pub mod protocol;
pub mod storage;
use offgrid_core::lifecycle::Lifecycle;
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub schema_version: u8,
    pub installation_id: String,
    pub protected_uid: u32,
    pub delay_minutes: u16,
    pub block_installations: bool,
}
impl Config {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != 1
            || !offgrid_core::lifecycle::valid_id(&self.installation_id)
            || self.protected_uid == 0
            || !(1..=1440).contains(&self.delay_minutes)
        {
            return Err("Invalid lifecycle configuration".into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    pub version: u8,
    pub config: Config,
    pub lifecycle: Lifecycle,
    pub audit: Vec<Audit>,
    #[serde(default = "legacy_protected")]
    pub protection_enabled: bool,
    #[serde(default)]
    pub chosen_delay_minutes: Option<u16>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Audit {
    pub boot_seconds: u64,
    pub actor_uid: u32,
    pub operation: String,
}
fn legacy_protected() -> bool {
    true
}
impl Database {
    pub fn new(config: Config) -> Result<Self, String> {
        config.validate()?;
        Ok(Self {
            version: 1,
            lifecycle: Lifecycle::new(config.installation_id.clone(), 1, config.delay_minutes)?,
            config,
            audit: vec![],
            protection_enabled: true,
            chosen_delay_minutes: None,
        })
    }
    pub fn unprotected(config: Config) -> Result<Self, String> {
        let mut db = Self::new(config)?;
        db.protection_enabled = false;
        Ok(db)
    }
    pub fn delay_minutes(&self) -> u16 {
        self.chosen_delay_minutes
            .unwrap_or(self.config.delay_minutes)
    }
    pub fn activate(&mut self, delay: u16, consent: bool) -> Result<(), String> {
        self.validate()?;
        if self.protection_enabled
            || !consent
            || !(1..=1440).contains(&delay)
            || self.lifecycle.phase != offgrid_core::lifecycle::Phase::Protected
        {
            return Err("Choose a valid delay and explicit consent; active protection cannot be changed directly".into());
        }
        self.lifecycle = Lifecycle::new(self.config.installation_id.clone(), 1, delay)?;
        self.chosen_delay_minutes = Some(delay);
        self.protection_enabled = true;
        self.validate()
    }
    pub fn validate(&self) -> Result<(), String> {
        self.config.validate()?;
        self.lifecycle.validate()?;
        if (!self.protection_enabled && self.chosen_delay_minutes.is_some())
            || (self.protection_enabled && self.lifecycle.unprotected_transaction)
            || self
                .chosen_delay_minutes
                .is_some_and(|d| !(1..=1440).contains(&d))
            || (!self.protection_enabled
                && matches!(
                    self.lifecycle.phase,
                    offgrid_core::lifecycle::Phase::Waiting
                        | offgrid_core::lifecycle::Phase::Eligible
                        | offgrid_core::lifecycle::Phase::Authorized
                ))
            || self.version != 1
            || self.lifecycle.installation_id != self.config.installation_id
            || !self
                .lifecycle
                .workflow
                .policy_matches(1, self.delay_minutes())
            || self.audit.len() > 128
            || self.audit.iter().any(|e| e.operation.len() > 64)
        {
            return Err("Lifecycle state/configuration mismatch".into());
        }
        Ok(())
    }
    pub fn audit(&mut self, uid: u32, operation: &str, seconds: u64) {
        if self.audit.len() == 128 {
            self.audit.remove(0);
        }
        self.audit.push(Audit {
            boot_seconds: seconds,
            actor_uid: uid,
            operation: operation.into(),
        });
    }
}

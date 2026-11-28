//! Pure removal-timer state. This module does not install or enforce protection.
//!
//! The authority must generate unpredictable IDs, validate its inputs, and persist
//! every successful transition durably before acknowledging it. In particular, a
//! reboot can retain only elapsed time contained in the last durable checkpoint.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockSample {
    pub boot_id: String,
    /// Seconds from a suspend-inclusive monotonic clock such as CLOCK_BOOTTIME.
    pub boot_seconds: u64,
    pub nanos: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemovalTimer {
    version: u8,
    request_id: String,
    installation_id: String,
    policy_revision: u64,
    delay_seconds: u64,
    credited_seconds: u64,
    boot_id: String,
    checkpoint_seconds: u64,
    #[serde(default)]
    checkpoint_nanos: u32,
    #[serde(default)]
    fraction_nanos: u32,
    prepared: bool,
}

impl RemovalTimer {
    pub fn new(
        request_id: String,
        installation_id: String,
        policy_revision: u64,
        delay_minutes: u16,
        now: &ClockSample,
    ) -> Result<Self, &'static str> {
        if request_id.is_empty()
            || installation_id.is_empty()
            || now.boot_id.is_empty()
            || now.nanos >= 1_000_000_000
            || !(1..=1440).contains(&delay_minutes)
        {
            return Err("invalid removal request");
        }
        Ok(Self {
            version: 1,
            request_id,
            installation_id,
            policy_revision,
            delay_seconds: u64::from(delay_minutes) * 60,
            credited_seconds: 0,
            boot_id: now.boot_id.clone(),
            checkpoint_seconds: now.boot_seconds,
            checkpoint_nanos: now.nanos,
            fraction_nanos: 0,
            prepared: false,
        })
    }

    /// Validate deserialized data before using it. Invalid state requires recovery.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.version != 1
            || self.request_id.is_empty()
            || self.installation_id.is_empty()
            || self.boot_id.is_empty()
            || !(60..=86400).contains(&self.delay_seconds)
            || self.delay_seconds % 60 != 0
            || self.checkpoint_nanos >= 1_000_000_000
            || self.fraction_nanos >= 1_000_000_000
            || (self.credited_seconds == self.delay_seconds && self.fraction_nanos != 0)
            || self.credited_seconds > self.delay_seconds
            || (self.prepared && self.credited_seconds != self.delay_seconds)
        {
            return Err("invalid removal state; recovery required");
        }
        Ok(())
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    fn belongs_to(&self, installation_id: &str, revision: u64, delay_minutes: u16) -> bool {
        self.installation_id == installation_id
            && self.policy_revision == revision
            && self.delay_seconds == u64::from(delay_minutes) * 60
    }

    /// Credit only same-boot elapsed time. A new boot resumes from the durable
    /// credit and deliberately does not count time spent powered off.
    pub fn checkpoint(&mut self, now: &ClockSample) -> Result<u64, &'static str> {
        self.validate()?;
        if now.boot_id.is_empty() || now.nanos >= 1_000_000_000 {
            return Err("invalid clock sample");
        }
        if self.boot_id == now.boot_id {
            let current = u128::from(now.boot_seconds) * 1_000_000_000 + u128::from(now.nanos);
            let previous = u128::from(self.checkpoint_seconds) * 1_000_000_000
                + u128::from(self.checkpoint_nanos);
            let delta = current
                .checked_sub(previous)
                .ok_or("monotonic clock moved backwards; recovery required")?;
            let credited = (u128::from(self.credited_seconds) * 1_000_000_000
                + u128::from(self.fraction_nanos)
                + delta)
                .min(u128::from(self.delay_seconds) * 1_000_000_000);
            self.credited_seconds = (credited / 1_000_000_000) as u64;
            self.fraction_nanos = (credited % 1_000_000_000) as u32;
        }
        self.boot_id = now.boot_id.clone();
        self.checkpoint_seconds = now.boot_seconds;
        self.checkpoint_nanos = now.nanos;
        let remaining = u128::from(self.delay_seconds - self.credited_seconds) * 1_000_000_000
            - u128::from(self.fraction_nanos);
        Ok(remaining.div_ceil(1_000_000_000) as u64)
    }

    /// Marks eligibility for a later removal transaction, not authorization to
    /// stop enforcement. The coordinator must independently revalidate it.
    pub fn prepare(
        &mut self,
        request_id: &str,
        installation_id: &str,
        policy_revision: u64,
        now: &ClockSample,
    ) -> Result<(), &'static str> {
        self.validate()?;
        if self.prepared {
            return Err("request already prepared");
        }
        if self.request_id != request_id
            || self.installation_id != installation_id
            || self.policy_revision != policy_revision
        {
            return Err("removal request mismatch");
        }
        let mut next = self.clone();
        if next.checkpoint(now)? != 0 {
            return Err("removal delay not elapsed");
        }
        next.prepared = true;
        *self = next;
        Ok(())
    }
}

/// A single installation's removal workflow. Storage is provided by the caller;
/// this type neither authorizes removal nor supplies an IPC security boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemovalWorkflow {
    version: u8,
    installation_id: String,
    policy_revision: u64,
    delay_minutes: u16,
    request: Option<RemovalTimer>,
}

/// Implementations must durably commit the entire value atomically before success.
/// A failed write must not replace the last committed value. Calls must be serialized
/// by the authority, including across processes; this trait does not provide locking.
pub trait RemovalStore {
    type Error;
    fn commit(&mut self, state: &RemovalWorkflow) -> Result<(), Self::Error>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum WorkflowError<E> {
    Invalid(&'static str),
    Storage(E),
}

impl RemovalWorkflow {
    pub fn new(
        installation_id: String,
        policy_revision: u64,
        delay_minutes: u16,
    ) -> Result<Self, &'static str> {
        if installation_id.is_empty() || !(1..=1440).contains(&delay_minutes) {
            return Err("invalid removal policy");
        }
        Ok(Self {
            version: 1,
            installation_id,
            policy_revision,
            delay_minutes,
            request: None,
        })
    }

    /// Validate every loaded value before accepting IPC requests.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.version != 1
            || self.installation_id.is_empty()
            || !(1..=1440).contains(&self.delay_minutes)
        {
            return Err("invalid removal workflow; recovery required");
        }
        if let Some(timer) = &self.request {
            timer.validate()?;
            if !timer.belongs_to(
                &self.installation_id,
                self.policy_revision,
                self.delay_minutes,
            ) {
                return Err("removal policy mismatch; recovery required");
            }
        }
        Ok(())
    }

    pub fn policy_matches(&self, revision: u64, delay: u16) -> bool {
        self.policy_revision == revision && self.delay_minutes == delay
    }

    pub fn saved_remaining(&self) -> Option<u64> {
        self.request.as_ref().map(|t| {
            let ns = u128::from(t.delay_seconds - t.credited_seconds) * 1_000_000_000
                - u128::from(t.fraction_nanos);
            ns.div_ceil(1_000_000_000) as u64
        })
    }
    pub fn is_prepared(&self) -> bool {
        self.request.as_ref().is_some_and(|t| t.prepared)
    }

    pub fn installation_matches(&self, id: &str) -> bool {
        self.installation_id == id
    }

    pub fn request_id(&self) -> Option<&str> {
        self.request.as_ref().map(RemovalTimer::request_id)
    }

    /// IDs must be generated unpredictably by the authority, never by a client.
    /// Duplicate requests return the existing ID without changing its start time.
    pub fn request<S: RemovalStore>(
        &mut self,
        store: &mut S,
        new_id: String,
        now: &ClockSample,
    ) -> Result<String, WorkflowError<S::Error>> {
        self.validate().map_err(WorkflowError::Invalid)?;
        if let Some(existing) = &self.request {
            return Ok(existing.request_id().to_owned());
        }
        let timer = RemovalTimer::new(
            new_id,
            self.installation_id.clone(),
            self.policy_revision,
            self.delay_minutes,
            now,
        )
        .map_err(WorkflowError::Invalid)?;
        let id = timer.request_id().to_owned();
        let mut next = self.clone();
        next.request = Some(timer);
        store.commit(&next).map_err(WorkflowError::Storage)?;
        *self = next;
        Ok(id)
    }

    /// Persist checkpoints before reporting elapsed time, including across boots.
    pub fn checkpoint<S: RemovalStore>(
        &mut self,
        store: &mut S,
        now: &ClockSample,
    ) -> Result<Option<u64>, WorkflowError<S::Error>> {
        self.validate().map_err(WorkflowError::Invalid)?;
        if self.request.is_none() {
            return Ok(None);
        }
        let mut next = self.clone();
        let remaining = next
            .request
            .as_mut()
            .expect("checked above")
            .checkpoint(now)
            .map_err(WorkflowError::Invalid)?;
        store.commit(&next).map_err(WorkflowError::Storage)?;
        *self = next;
        Ok(Some(remaining))
    }

    pub fn cancel<S: RemovalStore>(
        &mut self,
        store: &mut S,
        id: &str,
    ) -> Result<(), WorkflowError<S::Error>> {
        self.validate().map_err(WorkflowError::Invalid)?;
        let timer = self
            .request
            .as_ref()
            .ok_or(WorkflowError::Invalid("no removal request"))?;
        if timer.request_id() != id || timer.prepared {
            return Err(WorkflowError::Invalid("request cannot be cancelled"));
        }
        let mut next = self.clone();
        next.request = None;
        store.commit(&next).map_err(WorkflowError::Storage)?;
        *self = next;
        Ok(())
    }

    /// Preparation is single-use and durable. It is not a removal authorization.
    pub fn prepare<S: RemovalStore>(
        &mut self,
        store: &mut S,
        id: &str,
        now: &ClockSample,
    ) -> Result<(), WorkflowError<S::Error>> {
        self.validate().map_err(WorkflowError::Invalid)?;
        let mut next = self.clone();
        let timer = next
            .request
            .as_mut()
            .ok_or(WorkflowError::Invalid("no removal request"))?;
        timer
            .prepare(id, &self.installation_id, self.policy_revision, now)
            .map_err(WorkflowError::Invalid)?;
        store.commit(&next).map_err(WorkflowError::Storage)?;
        *self = next;
        Ok(())
    }
}

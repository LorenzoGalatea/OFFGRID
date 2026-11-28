//! Pure policy engine. No Tauri, operating-system calls, or enforcement.
pub mod lifecycle;
pub mod removal;
pub mod trusted_time;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    Telegram,
    Discord,
    Browser,
    Evening,
    Web,
    Uninstall,
    Workstation,
    Passwords,
    App(String),
}
impl Scope {
    pub fn is_app(&self) -> bool {
        matches!(
            self,
            Self::Telegram | Self::Discord | Self::Browser | Self::App(_)
        )
    }
}
impl Serialize for Scope {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        let value = match self {
            Self::Telegram => "telegram",
            Self::Discord => "discord",
            Self::Browser => "browser",
            Self::Evening => "evening",
            Self::Web => "web",
            Self::Uninstall => "uninstall",
            Self::Workstation => "workstation",
            Self::Passwords => "passwords",
            Self::App(id) => return serializer.serialize_str(&format!("app:{id}")),
        };
        serializer.serialize_str(value)
    }
}
impl<'de> Deserialize<'de> for Scope {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Ok(match value.as_str() {
            "telegram" => Self::Telegram,
            "discord" => Self::Discord,
            "browser" => Self::Browser,
            "evening" => Self::Evening,
            "web" => Self::Web,
            "uninstall" => Self::Uninstall,
            "workstation" => Self::Workstation,
            "passwords" => Self::Passwords,
            _ => {
                let id = value
                    .strip_prefix("app:")
                    .ok_or_else(|| serde::de::Error::custom("Invalid scope"))?;
                if id.is_empty()
                    || id.len() > 200
                    || !id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
                {
                    return Err(serde::de::Error::custom("Invalid application identifier"));
                }
                Self::App(id.to_owned())
            }
        })
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppLimit {
    pub id: Scope,
    pub enabled: bool,
    pub daily_limit_minutes: u16,
    pub unlock_delay_minutes: u16,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evening {
    #[serde(default = "legacy_timezone")]
    pub timezone: String,
    pub enabled: bool,
    pub start_minute: u16,
    pub end_minute: u16,
    pub unlock_delay_minutes: u16,
}
fn legacy_timezone() -> String {
    "Europe/Rome".into()
}
impl Evening {
    pub fn contains(&self, minute: u16) -> bool {
        self.enabled
            && minute < 1440
            && if self.start_minute < self.end_minute {
                minute >= self.start_minute && minute < self.end_minute
            } else {
                minute >= self.start_minute || minute < self.end_minute
            }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebPolicy {
    pub enabled: bool,
    pub adult_content: bool,
    pub safe_search: bool,
    pub domains: Vec<String>,
    pub unlock_delay_minutes: u16,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Uninstall {
    pub protected: bool,
    pub unlock_delay_minutes: u16,
}
/// Catalogue-based prototype; the Linux adapter must disclose its coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workstation {
    pub enabled: bool,
    pub allowed_apps: Vec<Scope>,
    pub unlock_delay_minutes: u16,
}
impl Default for Workstation {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_apps: vec![],
            unlock_delay_minutes: 30,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordHandler {
    pub enabled: bool,
    pub unlock_delay_minutes: u16,
}
impl Default for PasswordHandler {
    fn default() -> Self {
        Self {
            enabled: false,
            unlock_delay_minutes: 30,
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordEntry {
    pub title: String,
    pub password: String,
}

/// Opaque identifier of an encrypted password keyring entry; never a secret.
pub fn valid_password_keyring_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn default_app_delay() -> u16 {
    30
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default = "default_app_delay")]
    pub app_unlock_delay_minutes: u16,
    pub app_limits: Vec<AppLimit>,
    pub evening: Evening,
    pub web: WebPolicy,
    pub uninstall: Uninstall,
    #[serde(default)]
    pub workstation: Workstation,
    #[serde(default)]
    pub password_handler: PasswordHandler,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            app_unlock_delay_minutes: 30,
            app_limits: vec![],
            evening: Evening {
                timezone: "Etc/UTC".into(),
                enabled: false,
                start_minute: 22 * 60,
                end_minute: 7 * 60,
                unlock_delay_minutes: 30,
            },
            web: WebPolicy {
                enabled: false,
                adult_content: true,
                safe_search: true,
                domains: vec![],
                unlock_delay_minutes: 30,
            },
            workstation: Workstation::default(),
            password_handler: PasswordHandler::default(),
            uninstall: Uninstall {
                protected: false,
                unlock_delay_minutes: 30,
            },
        }
    }
}
fn delay_valid(minutes: u16) -> Result<()> {
    if (1..=1440).contains(&minutes) {
        Ok(())
    } else {
        Err("Unlock delay must be between 1 minute and 24 hours.".into())
    }
}
/// ASCII DNS names only. Unicode must be explicitly supplied as punycode.
pub fn normalize_domain(domain: &str) -> Result<String> {
    let value = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if value.len() > 253 || value.parse::<std::net::IpAddr>().is_ok() || !value.contains('.') {
        return Err("Enter a domain such as example.org, without a URL or IP address.".into());
    }
    for label in value.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return Err(
                "Invalid domain: use ASCII or punycode DNS names without paths or wildcards."
                    .into(),
            );
        }
    }
    Ok(value)
}
impl Policy {
    pub fn validate(&mut self) -> Result<()> {
        delay_valid(self.app_unlock_delay_minutes)?;
        delay_valid(self.workstation.unlock_delay_minutes)?;
        if self.workstation.allowed_apps.len() > 512
            || self
                .workstation
                .allowed_apps
                .iter()
                .any(|s| !matches!(s, Scope::App(_)))
        {
            return Err("Choose up to 512 catalogue application IDs for Working station.".into());
        }
        self.workstation.allowed_apps.sort();
        self.workstation.allowed_apps.dedup();
        if self.workstation.enabled && self.workstation.allowed_apps.is_empty() {
            return Err("Allow at least one application before enabling Working station.".into());
        }
        if self.app_limits.len() > 512 {
            return Err("Up to 512 applications can be configured.".into());
        }
        let mut seen = vec![];
        for rule in &self.app_limits {
            if !rule.id.is_app() || seen.contains(&rule.id) {
                return Err("Duplicate or invalid application identifier.".into());
            }
            seen.push(rule.id.clone());
            if !(1..=1440).contains(&rule.daily_limit_minutes) {
                return Err("Daily limit must be between 1 and 1440 minutes.".into());
            }
            delay_valid(rule.unlock_delay_minutes)?;
        }
        self.app_limits.sort_by_key(|rule| rule.id.clone());
        if self.evening.start_minute >= 1440
            || self.evening.end_minute >= 1440
            || self.evening.start_minute == self.evening.end_minute
        {
            return Err("Choose two different valid times for the evening break.".into());
        }
        if self.evening.timezone.parse::<chrono_tz::Tz>().is_err() {
            return Err("Choose a valid IANA timezone.".into());
        }
        delay_valid(self.evening.unlock_delay_minutes)?;
        delay_valid(self.password_handler.unlock_delay_minutes)?;
        delay_valid(self.web.unlock_delay_minutes)?;
        delay_valid(self.uninstall.unlock_delay_minutes)?;
        if self.web.enabled && !self.web.safe_search {
            return Err("Web protection requires SafeSearch in the policy.".into());
        }
        if self.web.domains.len() > 1000 {
            return Err("Up to 1000 custom domains are supported.".into());
        }
        self.web.domains = self
            .web
            .domains
            .iter()
            .map(|d| normalize_domain(d))
            .collect::<Result<Vec<_>>>()?;
        self.web.domains.sort();
        self.web.domains.dedup();
        Ok(())
    }
    pub fn active(&self, scope: Scope) -> bool {
        match scope {
            Scope::Evening => self.evening.enabled,
            Scope::Web => self.web.enabled,
            Scope::Uninstall => self.uninstall.protected,
            Scope::Workstation => self.workstation.enabled,
            Scope::Passwords => self.password_handler.enabled,
            _ => self.app_limits.iter().any(|r| r.id == scope && r.enabled),
        }
    }
    fn delay(&self, scope: Scope) -> u16 {
        match scope {
            Scope::Evening => self.evening.unlock_delay_minutes,
            Scope::Web => self.web.unlock_delay_minutes,
            Scope::Uninstall => self.uninstall.unlock_delay_minutes,
            Scope::Workstation => self.workstation.unlock_delay_minutes,
            Scope::Passwords => self.password_handler.unlock_delay_minutes,
            _ => self
                .app_limits
                .iter()
                .find(|r| r.id == scope)
                .map_or(1440, |r| r.unlock_delay_minutes),
        }
    }
    fn deactivate(&mut self, scope: Scope) {
        match scope {
            Scope::Evening => self.evening.enabled = false,
            Scope::Web => self.web.enabled = false,
            Scope::Uninstall => self.uninstall.protected = false,
            Scope::Workstation => self.workstation.enabled = false,
            Scope::Passwords => self.password_handler.enabled = false,
            _ => {
                if let Some(rule) = self.app_limits.iter_mut().find(|r| r.id == scope) {
                    rule.enabled = false;
                }
            }
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clock {
    pub boot_id: String,
    pub seconds: u64,
    pub nanos: u32,
}
impl Clock {
    fn timestamp(&self) -> u128 {
        u128::from(self.seconds) * 1_000_000_000 + u128::from(self.nanos)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pending {
    pub id: u64,
    pub scope: Scope,
    pub boot_id: String,
    pub requested_seconds: u64,
    pub requested_nanos: u32,
    pub delay_seconds: u64,
}
impl Pending {
    pub fn remaining(&self, clock: &Clock) -> u64 {
        let requested =
            u128::from(self.requested_seconds) * 1_000_000_000 + u128::from(self.requested_nanos);
        if self.boot_id != clock.boot_id || clock.timestamp() < requested {
            return self.delay_seconds;
        }
        let remaining_ns = (u128::from(self.delay_seconds) * 1_000_000_000)
            .saturating_sub(clock.timestamp() - requested);
        remaining_ns.div_ceil(1_000_000_000) as u64
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub schema_version: u32,
    pub policy: Policy,
    pub pending: Vec<Pending>,
    pub next_request_id: u64,
    pub usage_day: Option<u32>,
    pub usage_seconds: BTreeMap<Scope, u64>,
    pub clock_notice: bool,
    #[serde(default)]
    pub password_vault: Option<String>,
    #[serde(default)]
    pub password_keyring_id: Option<String>,
    #[serde(default)]
    pub time_anchor: Option<trusted_time::TimeAnchor>,
}
impl Default for State {
    fn default() -> Self {
        Self {
            schema_version: 1,
            policy: Policy::default(),
            pending: vec![],
            next_request_id: 1,
            usage_day: None,
            usage_seconds: BTreeMap::new(),
            password_vault: None,
            password_keyring_id: None,
            time_anchor: None,
            clock_notice: false,
        }
    }
}
impl State {
    pub fn validate(&mut self) -> Result<()> {
        if self.schema_version != 1 {
            return Err("Unsupported state version; the file was not modified.".into());
        }
        self.policy.validate()?;
        if self
            .password_keyring_id
            .as_ref()
            .is_some_and(|id| !valid_password_keyring_id(id) || self.password_vault.is_none())
        {
            return Err("Invalid keyring binding.".into());
        }
        if let Some(anchor) = &self.time_anchor {
            anchor.validate()?;
        }
        if self
            .password_vault
            .as_ref()
            .is_some_and(|v| v.len() > 180_000)
            || (self.policy.password_handler.enabled && self.password_vault.is_none())
        {
            return Err("Invalid password vault state.".into());
        }
        let mut ids = vec![];
        let mut scopes = vec![];
        for p in &self.pending {
            if p.id == 0
                || p.id >= self.next_request_id
                || ids.contains(&p.id)
                || scopes.contains(&p.scope)
                || !self.policy.active(p.scope.clone())
                || p.delay_seconds != u64::from(self.policy.delay(p.scope.clone())) * 60
                || p.boot_id.is_empty()
                || p.requested_nanos >= 1_000_000_000
            {
                return Err("Invalid request state.".into());
            }
            ids.push(p.id);
            scopes.push(p.scope.clone());
        }
        if self.next_request_id == 0
            || self.usage_seconds.len() > 512
            || self.usage_seconds.keys().any(|s| !s.is_app())
            || self
                .policy
                .app_limits
                .iter()
                .any(|r| !self.usage_seconds.contains_key(&r.id))
        {
            return Err("Invalid usage counters.".into());
        }
        Ok(())
    }
    /// Reboot or monotonic rollback restarts pending delays conservatively.
    pub fn reconcile_clock(&mut self, clock: &Clock) {
        for p in &mut self.pending {
            if p.boot_id != clock.boot_id
                || clock.timestamp()
                    < u128::from(p.requested_seconds) * 1_000_000_000
                        + u128::from(p.requested_nanos)
            {
                p.boot_id = clock.boot_id.clone();
                p.requested_seconds = clock.seconds;
                p.requested_nanos = clock.nanos;
                self.clock_notice = true;
            }
        }
    }
    pub fn save_policy(&mut self, mut policy: Policy) -> Result<()> {
        if policy.evening.timezone != self.policy.evening.timezone
            && self.policy.app_limits.iter().any(|rule| rule.enabled)
        {
            return Err("Unlock active app limits before changing the reference timezone.".into());
        }
        if policy.app_unlock_delay_minutes != self.policy.app_unlock_delay_minutes
            && (self.policy.app_limits.iter().any(|rule| rule.enabled)
                || self.policy.evening.enabled)
        {
            return Err(
                "Unlock active app limits and the evening break before changing the shared delay."
                    .into(),
            );
        }
        for rule in &mut policy.app_limits {
            if !self.policy.active(rule.id.clone()) {
                rule.unlock_delay_minutes = policy.app_unlock_delay_minutes;
            }
        }
        if !self.policy.evening.enabled {
            policy.evening.unlock_delay_minutes = policy.app_unlock_delay_minutes;
        }
        policy.validate()?;
        if policy.password_handler.enabled && self.password_vault.is_none() {
            return Err("Store passwords before locking the handler.".into());
        }
        for current in &self.policy.app_limits {
            if current.enabled
                && policy.app_limits.iter().find(|r| r.id == current.id) != Some(current)
            {
                return Err(
                    "Request and complete an unlock before changing an active limit.".into(),
                );
            }
        }
        if (self.policy.evening.enabled && self.policy.evening != policy.evening)
            || (self.policy.web.enabled && self.policy.web != policy.web)
            || (self.policy.uninstall.protected && self.policy.uninstall != policy.uninstall)
            || (self.policy.workstation.enabled && self.policy.workstation != policy.workstation)
            || (self.policy.password_handler.enabled
                && self.policy.password_handler != policy.password_handler)
        {
            return Err("Request and complete an unlock before changing active protection.".into());
        }
        self.usage_seconds
            .retain(|id, _| policy.app_limits.iter().any(|r| r.id == *id));
        for rule in &policy.app_limits {
            self.usage_seconds.entry(rule.id.clone()).or_insert(0);
        }
        self.policy = policy;
        Ok(())
    }
    pub fn request_unlock(&mut self, scope: Scope, clock: &Clock) -> Result<u64> {
        if !self.policy.active(scope.clone()) {
            return Err("This rule is not active.".into());
        }
        if let Some(p) = self.pending.iter().find(|p| p.scope == scope) {
            return Ok(p.id);
        }
        let id = self.next_request_id;
        self.next_request_id = id.checked_add(1).ok_or("Request identifiers exhausted.")?;
        self.pending.push(Pending {
            id,
            scope: scope.clone(),
            boot_id: clock.boot_id.clone(),
            requested_seconds: clock.seconds,
            requested_nanos: clock.nanos,
            delay_seconds: u64::from(self.policy.delay(scope)) * 60,
        });
        Ok(id)
    }
    pub fn cancel_unlock(&mut self, request_id: u64) -> Result<()> {
        let index = self
            .pending
            .iter()
            .position(|p| p.id == request_id)
            .ok_or("Request not found or already consumed.")?;
        self.pending.remove(index);
        Ok(())
    }
    pub fn confirm_unlock(&mut self, request_id: u64, clock: &Clock) -> Result<()> {
        let index = self
            .pending
            .iter()
            .position(|p| p.id == request_id)
            .ok_or("Request not found or already consumed.")?;
        if self.pending[index].remaining(clock) != 0 {
            return Err("The unlock timer has not expired yet.".into());
        }
        let scope = self.pending.remove(index).scope;
        self.policy.deactivate(scope);
        Ok(())
    }
    /// Reserved for a future verified observer; not exposed through public IPC.
    /// day is an ordered civil-date key. Earlier dates cannot replenish a quota.
    pub fn record_usage(&mut self, day: u32, scope: Scope, seconds: u64) -> Result<()> {
        if !scope.is_app() {
            return Err("Usage counters are available for applications only.".into());
        }
        if self.usage_day.is_some_and(|previous| day < previous) {
            return Err("Date moved backwards: usage was not reset.".into());
        }
        if self.usage_day != Some(day) {
            self.usage_day = Some(day);
            self.usage_seconds.values_mut().for_each(|v| *v = 0);
        }
        let counter = self
            .usage_seconds
            .get_mut(&scope)
            .ok_or("Missing usage counter.")?;
        *counter = counter.saturating_add(seconds);
        Ok(())
    }
    /// Returns policy intent, never proof of successful operating-system enforcement.
    pub fn should_block_app(&self, scope: Scope, minute: u16) -> bool {
        if !scope.is_app() {
            return false;
        }
        (self.policy.workstation.enabled && !self.policy.workstation.allowed_apps.contains(&scope))
            || self.policy.evening.contains(minute)
            || self.policy.app_limits.iter().any(|r| {
                r.id == scope
                    && r.enabled
                    && self.usage_seconds.get(&scope).copied().unwrap_or(0)
                        >= u64::from(r.daily_limit_minutes) * 60
            })
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Snapshot {},
    StorePasswords {
        master_password: String,
        #[serde(default)]
        keyring_id: Option<String>,
        entries: Vec<PasswordEntry>,
        unlock_delay_minutes: u16,
    },
    ReadPasswords {
        master_password: String,
    },
    CancelUnlock {
        request_id: u64,
    },
    ApplyWebProtection {},
    SavePolicy {
        policy: Policy,
    },
    RequestUnlock {
        scope: Scope,
    },
    ConfirmUnlock {
        request_id: u64,
    },
}
impl State {
    pub fn apply(&mut self, request: Request, clock: &Clock) -> Result<()> {
        self.reconcile_clock(clock);
        match request {
            Request::Snapshot {} => Ok(()),
            Request::ApplyWebProtection {}
            | Request::StorePasswords { .. }
            | Request::ReadPasswords { .. } => {
                Err("This operation is reserved for the service.".into())
            }
            Request::SavePolicy { policy } => self.save_policy(policy),
            Request::RequestUnlock { scope } => self.request_unlock(scope, clock).map(|_| ()),
            Request::CancelUnlock { request_id } => self.cancel_unlock(request_id),
            Request::ConfirmUnlock { request_id } => self.confirm_unlock(request_id, clock),
        }
    }
}

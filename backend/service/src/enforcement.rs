use offgrid_core::{Clock, Scope, State};
use offgrid_linux::{Application, ProcessIdentity};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Serialize)]
pub struct EnforcementStatus {
    pub mode: &'static str,
    pub status: &'static str,
    pub message: String,
}
pub struct Runtime {
    pub applications: Vec<Application>,
    pub status: EnforcementStatus,
    previous: BTreeMap<Scope, (u32, u64)>,
    last_clock: Option<Clock>,
    fractions: BTreeMap<Scope, u128>,
    pub disabled: bool,
    desktop_uid: u32,
    pub foreground_legacy_namespace: Option<String>,
    pending_signals: Vec<ProcessIdentity>,
    tick_ready: bool,
    focus_notice: Option<String>,
    verified_time: crate::verified_time::VerifiedTime,
    time_notice: Option<String>,
    connection_required: bool,
    connection_notified: bool,
    notify_required: bool,
    catalogue_clock: Option<Clock>,
    termination_started: BTreeMap<(u32, u64), Clock>,
}
fn time_ns(clock: &Clock) -> u128 {
    u128::from(clock.seconds) * 1_000_000_000 + u128::from(clock.nanos)
}
fn aliases(app: &Application) -> Vec<Scope> {
    let executable = app.executable.to_lowercase();
    let identity = executable
        .strip_prefix("snap:")
        .or_else(|| executable.strip_prefix("flatpak:"))
        .unwrap_or_else(|| executable.rsplit('/').next().unwrap_or_default());
    let mut result = vec![];
    if matches!(
        identity,
        "telegram" | "telegram-desktop" | "org.telegram.desktop"
    ) {
        result.push(Scope::Telegram);
    }
    if matches!(identity, "discord" | "com.discordapp.discord") {
        result.push(Scope::Discord);
    }
    if matches!(
        identity,
        "chrome"
            | "chromium"
            | "chromium-browser"
            | "firefox"
            | "firefox-bin"
            | "brave"
            | "brave-browser"
            | "microsoft-edge"
            | "msedge"
            | "vivaldi"
            | "vivaldi-bin"
            | "opera"
            | "org.mozilla.firefox"
            | "com.google.chrome"
            | "org.chromium.chromium"
            | "com.brave.browser"
    ) {
        result.push(Scope::Browser);
    }
    result
}

fn controlled_scopes(state: &State, app: &Application) -> Vec<Scope> {
    if !app.supported {
        return vec![];
    }
    let mut scopes = aliases(app);
    if let Some(id) = app.id.strip_prefix("app:") {
        scopes.push(Scope::App(id.to_owned()));
    }
    scopes
        .into_iter()
        .filter(|scope| {
            state.policy.app_limits.iter().any(|r| r.id == *scope)
                || ((state.policy.workstation.enabled || state.policy.evening.enabled)
                    && matches!(scope, Scope::App(_)))
        })
        .collect()
}

fn foreground_identity(
    focus: Option<offgrid_foreground::Focus>,
    observed: &[offgrid_linux::RunningApp],
) -> Option<(u32, u64)> {
    let focus = focus?;
    if let Some(identity) = focus.process.filter(|identity| {
        observed
            .iter()
            .flat_map(|app| &app.processes)
            .any(|process| (process.pid, process.start_time) == *identity)
    }) {
        return Some(identity);
    }
    // Some windows have no usable host PID. GNOME's desktop association
    // can identify them when the adapter independently observes that app.
    let desktop_id = focus.desktop_id?;
    observed
        .iter()
        .find(|app| app.id.strip_prefix("app:") == Some(desktop_id.as_str()))?
        .processes
        .iter()
        .min_by_key(|process| (process.start_time, process.pid))
        .map(|process| (process.pid, process.start_time))
}
fn quota_targets(
    state: &State,
    running: BTreeMap<Scope, Vec<ProcessIdentity>>,
    minute: u16,
) -> Vec<ProcessIdentity> {
    let mut quota = state.clone();
    quota.policy.workstation.enabled = false;
    running
        .into_iter()
        .filter(|(scope, _)| quota.should_block_app(scope.clone(), minute))
        .flat_map(|(_, p)| p)
        .collect()
}

fn workstation_targets(
    state: &State,
    observed: &[offgrid_linux::RunningApp],
    catalog: &[Application],
) -> Vec<ProcessIdentity> {
    if !state.policy.workstation.enabled {
        return vec![];
    }
    let allowed: BTreeSet<_> = state
        .policy
        .workstation
        .allowed_apps
        .iter()
        .filter_map(|s| serde_json::to_value(s).ok()?.as_str().map(str::to_owned))
        .collect();
    // Multiple desktop entries can name the same executable. An explicitly
    // allowed identity wins over another entry for the same running process.
    let exempt: BTreeSet<_> = observed
        .iter()
        .filter(|a| allowed.contains(&a.id))
        .flat_map(|a| a.processes.iter().map(|p| (p.pid, p.start_time)))
        .collect();
    observed
        .iter()
        .filter(|a| !allowed.contains(&a.id) && catalog.iter().any(|c| c.id == a.id && c.supported))
        .flat_map(|a| a.processes.iter())
        .filter(|p| !exempt.contains(&(p.pid, p.start_time)))
        .cloned()
        .collect()
}

impl Runtime {
    #[cfg(test)]
    pub fn new() -> Self {
        Self::for_user(unsafe { libc::geteuid() })
    }
    pub fn for_user(desktop_uid: u32) -> Self {
        let disabled = std::env::var_os("OFFGRID_DISABLE_ENFORCEMENT").as_deref()
            == Some(std::ffi::OsStr::new("1"));
        Self {
            applications: offgrid_linux::applications(),
            status: EnforcementStatus {
                mode: "foreground",
                status: if disabled { "disabled" } else { "degraded" },
                message: if disabled {
                    "Process enforcement is disabled for this test session."
                } else {
                    "Starting process observation."
                }
                .into(),
            },
            focus_notice: None,
            verified_time: crate::verified_time::VerifiedTime::new(disabled),
            time_notice: None,
            connection_required: false,
            connection_notified: false,
            notify_required: false,
            tick_ready: false,
            pending_signals: vec![],
            previous: BTreeMap::new(),
            last_clock: None,
            fractions: BTreeMap::new(),
            disabled,
            desktop_uid,
            foreground_legacy_namespace: None,
            catalogue_clock: None,
            termination_started: BTreeMap::new(),
        }
    }
    fn refresh_applications(&mut self, clock: &Clock) {
        if self.catalogue_clock.as_ref().is_some_and(|last| {
            last.boot_id == clock.boot_id
                && clock.seconds >= last.seconds
                && clock.seconds - last.seconds < 5
        }) {
            return;
        }
        self.applications = offgrid_linux::applications();
        self.catalogue_clock = Some(clock.clone());
    }
    pub fn policy_changed(&mut self) {
        // Never carry a signal planned under a previous policy past a confirmed
        // unlock. Force the next observation to use the just-committed policy.
        self.pending_signals.clear();
        self.tick_ready = false;
        self.last_clock = None;
        self.termination_started.clear();
    }
    pub fn validate_policy(
        &self,
        old: &State,
        policy: &offgrid_core::Policy,
    ) -> Result<(), String> {
        for allowed in &policy.workstation.allowed_apps {
            let key = serde_json::to_value(allowed).map_err(|e| e.to_string())?;
            if !old.policy.workstation.allowed_apps.contains(allowed)
                && !self
                    .applications
                    .iter()
                    .any(|app| Some(app.id.as_str()) == key.as_str())
            {
                return Err("Working station contains an unknown catalogue application.".into());
            }
        }
        for rule in &policy.app_limits {
            if let Scope::App(_) = &rule.id {
                let key = serde_json::to_value(&rule.id)
                    .map_err(|e| e.to_string())?
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let supported = self
                    .applications
                    .iter()
                    .any(|app| app.id == key && app.supported);
                if rule.enabled
                    && !supported
                    && !old
                        .policy
                        .app_limits
                        .iter()
                        .any(|r| r.id == rule.id && r.enabled)
                {
                    return Err("This application cannot be safely identified. Refresh the catalogue or choose another app.".into());
                }
            }
        }
        Ok(())
    }
    fn evening_minute(state: &State, calendar: Option<(u32, u16)>) -> u16 {
        calendar
            .map(|(_, minute)| minute)
            .unwrap_or(state.policy.evening.start_minute)
    }
    pub fn time_status(&self, state: &State, clock: &Clock) -> crate::verified_time::TimeStatus {
        self.verified_time.status(state, clock)
    }
    pub fn tick(&mut self, state: &mut State, clock: &Clock) -> Result<bool, String> {
        self.tick_ready = false;
        self.refresh_applications(clock);
        if self.disabled {
            return Ok(false);
        }
        let elapsed = self.last_clock.as_ref().and_then(|last| {
            (last.boot_id == clock.boot_id)
                .then(|| time_ns(clock).checked_sub(time_ns(last)))
                .flatten()
        });
        if elapsed.is_some_and(|elapsed| elapsed < 1_000_000_000) {
            return Ok(false);
        }
        if elapsed.is_none() {
            self.previous.clear();
            self.fractions.clear();
        }
        let elapsed = elapsed.unwrap_or(0);
        self.last_clock = Some(clock.clone());
        let sample =
            offgrid_foreground::focus_for_uid(self.desktop_uid).or_else(|error| {
                match &self.foreground_legacy_namespace {
                    Some(namespace) => {
                        offgrid_foreground::focus_for_uid_in_namespace(self.desktop_uid, namespace)
                    }
                    None => Err(error),
                }
            });
        let focus = match sample {
            Ok(focus) => {
                self.focus_notice = None;
                focus
            }
            Err(error) => {
                self.focus_notice = Some(format!(
                    "Foreground tracking unavailable; time accounting is paused: {error}"
                ));
                None
            }
        };
        let mut changed = self.verified_time.poll(state, clock);
        let time = self.time_status(state, clock);
        let calendar = time.unix_seconds.and_then(|unix| {
            crate::verified_time::calendar_at(unix, &state.policy.evening.timezone).ok()
        });
        self.connection_required = state.policy.evening.enabled && calendar.is_none();
        self.notify_required = self.connection_required && time.status == "unavailable";
        self.time_notice = self.connection_required.then(||"Internet time is unavailable. Evening Break restricts supported apps; Wi-Fi/network settings remain available.".into());
        if !self.connection_required {
            self.connection_notified = false;
        }
        // No wall-clock fallback: without an anchor the enabled evening rule
        // applies until verification/unlock. Keep the previous accounting day.
        let minute = Self::evening_minute(state, calendar);
        let civil_day = calendar
            .map(|(day, _)| day)
            .unwrap_or(state.usage_day.unwrap_or(0));
        if state.usage_day == Some(0) && civil_day != 0 {
            state.usage_day = Some(civil_day);
            changed = true;
        }
        let day = state
            .usage_day
            .map_or(civil_day, |previous| previous.max(civil_day));
        if day != civil_day {
            state.clock_notice = true;
        }
        let observed = match offgrid_linux::observe_for_uid(&self.applications, self.desktop_uid) {
            Ok(observed) => observed,
            Err(error) => {
                self.previous.clear();
                self.fractions.clear();
                self.mark_error(error);
                return Ok(changed);
            }
        };
        let focused = foreground_identity(focus, &observed);
        let mut running: BTreeMap<Scope, Vec<ProcessIdentity>> = BTreeMap::new();
        let mut active = BTreeMap::new();
        for app in &observed {
            let Some(catalog) = self
                .applications
                .iter()
                .find(|entry| entry.id == app.id && entry.supported)
            else {
                continue;
            };
            for scope in controlled_scopes(state, catalog) {
                if let Some(identity) = focused.filter(|identity| {
                    app.processes
                        .iter()
                        .any(|process| (process.pid, process.start_time) == *identity)
                }) {
                    if state.usage_seconds.contains_key(&scope) {
                        active.insert(scope.clone(), identity);
                    }
                }
                running
                    .entry(scope)
                    .or_default()
                    .extend(app.processes.iter().cloned());
            }
        }
        changed |= self.credit_usage(state, active, elapsed, day)?;
        let mut signalled = BTreeSet::new();
        self.pending_signals.clear();
        for identity in quota_targets(state, running, minute) {
            if signalled.insert((identity.pid, identity.start_time)) {
                self.pending_signals.push(identity);
            }
        }
        for identity in workstation_targets(state, &observed, &self.applications) {
            if signalled.insert((identity.pid, identity.start_time)) {
                self.pending_signals.push(identity);
            }
        }
        self.termination_started
            .retain(|identity, _| signalled.contains(identity));
        self.tick_ready = true;
        Ok(changed)
    }
    fn credit_usage(
        &mut self,
        state: &mut State,
        active: BTreeMap<Scope, (u32, u64)>,
        elapsed: u128,
        day: u32,
    ) -> Result<bool, String> {
        let mut changed = false;
        // Gaps (suspend, observer stall) are not charged as app use. A process
        // observed at both ends is counted once, irrespective of subprocess count.
        if elapsed <= 3_000_000_000 {
            for (scope, _) in active
                .iter()
                .filter(|(scope, identity)| self.previous.get(*scope) == Some(*identity))
            {
                let fraction = self.fractions.entry(scope.clone()).or_default();
                *fraction += elapsed;
                let whole = (*fraction / 1_000_000_000) as u64;
                *fraction %= 1_000_000_000;
                if whole > 0 {
                    state.record_usage(day, scope.clone(), whole)?;
                    changed = true;
                }
            }
        }
        // Reset the day even when no target is running; never reset on a backwards date.
        if state.usage_day.is_none_or(|previous| day > previous) {
            if let Some(scope) = state.policy.app_limits.first().map(|r| r.id.clone()) {
                state.record_usage(day, scope, 0)?;
                changed = true;
            }
        }
        self.fractions.retain(|scope, _| {
            elapsed <= 3_000_000_000
                && active.contains_key(scope)
                && active.get(scope) == self.previous.get(scope)
        });
        self.previous = active;
        Ok(changed)
    }
    /// Called only after the caller persisted the current policy/usage state.
    pub fn enforce(&mut self) {
        if self.disabled || !self.tick_ready {
            return;
        }
        self.tick_ready = false;
        if self.notify_required && !self.connection_notified {
            self.connection_notified = true;
            crate::verified_time::notify_connection_required();
        }
        let mut failures = vec![];
        for identity in self.pending_signals.drain(..) {
            let key = (identity.pid, identity.start_time);
            let force = self
                .termination_started
                .get(&key)
                .zip(self.last_clock.as_ref())
                .is_some_and(|(started, now)| {
                    started.boot_id == now.boot_id
                        && now.seconds.saturating_sub(started.seconds) >= 3
                });
            let result = if force {
                offgrid_linux::force_terminate_for_uid(&identity, self.desktop_uid)
            } else {
                offgrid_linux::terminate_for_uid(&identity, self.desktop_uid)
            };
            if let Err(error) = result {
                failures.push(error);
            } else if let Some(clock) = &self.last_clock {
                self.termination_started
                    .entry(key)
                    .or_insert_with(|| clock.clone());
            }
        }
        if let Some(notice) = &self.focus_notice {
            failures.push(notice.clone());
        }
        if let Some(notice) = &self.time_notice {
            failures.push(notice.clone());
        }
        if failures.is_empty() {
            self.status = EnforcementStatus {
                mode: "foreground",
                status: "active",
                message: "Application control active.".into(),
            };
        } else {
            self.status = EnforcementStatus {
                mode: "foreground",
                status: "degraded",
                message: format!("Application control is degraded: {}", failures.join("; ")),
            };
        }
    }
    pub fn mark_error(&mut self, error: String) {
        self.status.status = "degraded";
        self.status.message = error;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn usage_fixture() -> State {
        State {
            usage_seconds: [Scope::Telegram, Scope::Discord, Scope::Browser]
                .into_iter()
                .map(|s| (s, 0))
                .collect(),
            ..State::default()
        }
    }
    #[test]
    fn workstation_targets_children_without_parent_exemptions_and_handles_aliases() {
        let mut state = State::default();
        state.policy.workstation.enabled = true;
        state.policy.workstation.allowed_apps = vec![
            Scope::App("terminal.desktop".into()),
            Scope::App("editor.desktop".into()),
        ];
        let identity = |pid| ProcessIdentity {
            pid,
            uid: 1000,
            start_time: 100,
            executable: "/test/app".into(),
        };
        let app = |id: &str, supported| Application {
            id: format!("app:{id}.desktop"),
            name: id.into(),
            executable: format!("/test/{id}"),
            supported,
            reason: None,
        };
        let catalog = vec![
            app("terminal", false),
            app("editor", true),
            app("editor-alias", true),
            app("game", true),
            app("recovery", false),
        ];
        let observed = vec![
            offgrid_linux::RunningApp {
                id: "app:terminal.desktop".into(),
                processes: vec![identity(10)],
            },
            offgrid_linux::RunningApp {
                id: "app:editor.desktop".into(),
                processes: vec![identity(11)],
            },
            offgrid_linux::RunningApp {
                id: "app:editor-alias.desktop".into(),
                processes: vec![identity(11)],
            },
            offgrid_linux::RunningApp {
                id: "app:game.desktop".into(),
                processes: vec![identity(12)],
            },
            offgrid_linux::RunningApp {
                id: "app:recovery.desktop".into(),
                processes: vec![identity(13)],
            },
        ];
        let targets = workstation_targets(&state, &observed, &catalog);
        assert_eq!(targets.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![12]);
        state.policy.workstation.enabled = false;
        assert!(workstation_targets(&state, &observed, &catalog).is_empty());
    }
    #[test]
    fn legacy_groups_use_executable_identity_never_display_name() {
        let mut app = Application {
            id: "app:example.desktop".into(),
            name: "Opera Telegram Discord".into(),
            executable: "/usr/bin/editor".into(),
            supported: true,
            reason: None,
        };
        assert!(aliases(&app).is_empty());
        app.executable = "snap:telegram-desktop".into();
        assert_eq!(aliases(&app), vec![Scope::Telegram]);
        app.executable = "/opt/google/chrome/chrome".into();
        assert_eq!(aliases(&app), vec![Scope::Browser]);
    }
    #[test]
    fn focused_desktop_association_counts_vscode_until_its_quota_is_reached() {
        let mut runtime = Runtime::new();
        let mut state = State::default();
        let desktop_id = "com.microsoft.VSCode.desktop";
        let scope = Scope::App(desktop_id.into());
        let mut policy = state.policy.clone();
        policy.app_limits.push(offgrid_core::AppLimit {
            id: scope.clone(),
            enabled: true,
            daily_limit_minutes: 1,
            unlock_delay_minutes: 1,
        });
        state.save_policy(policy).unwrap();
        let code = ProcessIdentity {
            pid: 42,
            uid: 1000,
            start_time: 100,
            executable: "/usr/share/code/code".into(),
        };
        let observed = [offgrid_linux::RunningApp {
            id: format!("app:{desktop_id}"),
            processes: vec![code.clone()],
        }];
        let focus = || {
            Some(offgrid_foreground::Focus {
                process: None,
                desktop_id: Some(desktop_id.into()),
            })
        };
        assert_eq!(foreground_identity(focus(), &[]), None);
        assert_eq!(foreground_identity(None, &observed), None);
        let identity = foreground_identity(focus(), &observed).unwrap();
        let active = BTreeMap::from([(scope.clone(), identity)]);
        runtime
            .credit_usage(&mut state, active.clone(), 0, 20261121)
            .unwrap();
        for _ in 0..60 {
            runtime
                .credit_usage(&mut state, active.clone(), 1_000_000_000, 20261121)
                .unwrap();
        }
        assert_eq!(state.usage_seconds[&scope], 60);
        assert_eq!(
            quota_targets(&state, BTreeMap::from([(scope, vec![code.clone()])]), 540),
            vec![code]
        );
    }
    #[test]
    fn foreground_trace_never_charges_background_lock_or_focus_transitions() {
        let mut runtime = Runtime::new();
        let mut state = usage_fixture();
        let a = BTreeMap::from([(Scope::Telegram, (10, 100))]);
        let b = BTreeMap::from([(Scope::Discord, (20, 200))]);
        runtime
            .credit_usage(&mut state, a.clone(), 1_000_000_000, 20261114)
            .unwrap();
        runtime
            .credit_usage(&mut state, a, 2_000_000_000, 20261114)
            .unwrap();
        assert_eq!(state.usage_seconds[&Scope::Telegram], 2);
        assert_eq!(state.usage_seconds[&Scope::Discord], 0);
        runtime
            .credit_usage(&mut state, b.clone(), 1_000_000_000, 20261114)
            .unwrap();
        assert_eq!(state.usage_seconds[&Scope::Discord], 0);
        runtime
            .credit_usage(&mut state, b.clone(), 1_000_000_000, 20261114)
            .unwrap();
        assert_eq!(state.usage_seconds[&Scope::Discord], 1);
        runtime
            .credit_usage(&mut state, BTreeMap::new(), 2_000_000_000, 20261114)
            .unwrap();
        runtime
            .credit_usage(&mut state, b, 8_000_000_000, 20261114)
            .unwrap();
        assert_eq!(state.usage_seconds[&Scope::Discord], 1);
    }
    #[test]
    fn focus_identity_changes_and_gaps_discard_fractional_time() {
        let mut runtime = Runtime::new();
        let mut state = usage_fixture();
        let first = BTreeMap::from([(Scope::Browser, (10, 100))]);
        let other = BTreeMap::from([(Scope::Browser, (11, 110))]);
        runtime
            .credit_usage(&mut state, first.clone(), 0, 20261114)
            .unwrap();
        runtime
            .credit_usage(&mut state, first, 600_000_000, 20261114)
            .unwrap();
        runtime
            .credit_usage(&mut state, other.clone(), 600_000_000, 20261114)
            .unwrap();
        runtime
            .credit_usage(&mut state, other.clone(), 600_000_000, 20261114)
            .unwrap();
        assert_eq!(state.usage_seconds[&Scope::Browser], 0);
        runtime
            .credit_usage(&mut state, other.clone(), 4_000_000_000, 20261114)
            .unwrap();
        runtime
            .credit_usage(&mut state, other, 600_000_000, 20261114)
            .unwrap();
        assert_eq!(state.usage_seconds[&Scope::Browser], 0);
    }
    #[test]
    fn evening_covers_catalogue_without_quotas_and_releases_at_seven_and_nine() {
        let mut state = State::default();
        state.policy.evening.enabled = true;
        let app = Application {
            id: "app:offline-editor.desktop".into(),
            name: "Offline editor".into(),
            executable: "/test/editor".into(),
            supported: true,
            reason: None,
        };
        let process = ProcessIdentity {
            pid: 42,
            uid: 1000,
            start_time: 100,
            executable: "/test/editor".into(),
        };
        let running = controlled_scopes(&state, &app)
            .into_iter()
            .map(|s| (s, vec![process.clone()]))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(running.len(), 1);
        for minute in [1320, 1439, 0, 419] {
            assert_eq!(quota_targets(&state, running.clone(), minute).len(), 1);
        }
        state
            .request_unlock(
                Scope::Evening,
                &Clock {
                    boot_id: "a".into(),
                    seconds: 0,
                    nanos: 0,
                },
            )
            .unwrap();
        let mut restored: State =
            serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
        restored.validate().unwrap();
        // Resuming/restarting at 07:00 or 09:00 cannot retain yesterday's block.
        for minute in [420, 540, 1319] {
            assert!(quota_targets(&restored, running.clone(), minute).is_empty());
        }
        let excluded = Application {
            supported: false,
            ..app
        };
        assert!(controlled_scopes(&state, &excluded).is_empty());
    }
    #[test]
    fn absent_verified_time_keeps_evening_rule_restrictive_until_real_schedule_is_known() {
        let mut state = State::default();
        state.policy.evening.enabled = true;
        let scope = Scope::App("offline-editor.desktop".into());
        assert!(state.should_block_app(scope.clone(), Runtime::evening_minute(&state, None)));
        assert!(!state.should_block_app(
            scope.clone(),
            Runtime::evening_minute(&state, Some((20261116, 540)))
        ));
        state.policy.evening.enabled = false;
        assert!(!state.should_block_app(scope, Runtime::evening_minute(&state, None)));
    }
}

use offgrid_core::*;
// Legacy policy fixture is explicit: first installations now start empty.
fn configured_policy() -> Policy {
    Policy {
        app_limits: [Scope::Telegram, Scope::Discord, Scope::Browser]
            .into_iter()
            .map(|id| AppLimit {
                id,
                enabled: false,
                daily_limit_minutes: 60,
                unlock_delay_minutes: 30,
            })
            .collect(),
        ..Policy::default()
    }
}
fn configured_state() -> State {
    State {
        policy: configured_policy(),
        usage_seconds: [Scope::Telegram, Scope::Discord, Scope::Browser]
            .into_iter()
            .map(|s| (s, 0))
            .collect(),
        ..State::default()
    }
}
fn clock(seconds: u64) -> Clock {
    Clock {
        boot_id: "boot-a".into(),
        seconds,
        nanos: 0,
    }
}
fn active() -> State {
    let mut state = configured_state();
    state.policy.app_limits[0].enabled = true;
    state.policy.app_limits[0].unlock_delay_minutes = 1;
    state
}
#[test]
fn accepts_24_hours_but_rejects_invalid_delays() {
    let mut p = configured_policy();
    p.web.unlock_delay_minutes = 1440;
    assert!(p.validate().is_ok());
    for delay in [0, 1441, u16::MAX] {
        p.web.unlock_delay_minutes = delay;
        assert!(p.validate().is_err());
    }
}
#[test]
fn validates_all_delay_fields() {
    let mut p = configured_policy();
    p.app_limits[1].unlock_delay_minutes = 0;
    assert!(p.validate().is_err());
    let mut p = configured_policy();
    p.evening.unlock_delay_minutes = 0;
    assert!(p.validate().is_err());
    let mut p = configured_policy();
    p.uninstall.unlock_delay_minutes = 1441;
    assert!(p.validate().is_err());
}
#[test]
fn request_is_idempotent_and_cannot_complete_early() {
    let mut s = active();
    let id = s.request_unlock(Scope::Telegram, &clock(100)).unwrap();
    assert_eq!(s.request_unlock(Scope::Telegram, &clock(120)).unwrap(), id);
    assert_eq!(s.pending[0].requested_seconds, 100);
    assert!(s.confirm_unlock(id, &clock(159)).is_err());
    assert!(s.policy.active(Scope::Telegram));
    s.confirm_unlock(id, &clock(160)).unwrap();
    assert!(!s.policy.active(Scope::Telegram));
    assert!(s.confirm_unlock(id, &clock(161)).is_err());
}
#[test]
fn active_rules_cannot_be_disabled_or_edited_directly() {
    let mut s = active();
    let mut p = s.policy.clone();
    p.app_limits[0].enabled = false;
    assert!(s.save_policy(p).is_err());
    let mut p = s.policy.clone();
    p.app_limits[0].unlock_delay_minutes = 1;
    p.app_limits[0].daily_limit_minutes = 1000;
    assert!(s.save_policy(p).is_err());
}
#[test]
fn disabled_rules_can_be_configured_and_activated() {
    let mut s = configured_state();
    let mut p = s.policy.clone();
    p.app_limits[0].daily_limit_minutes = 15;
    p.app_limits[0].enabled = true;
    s.save_policy(p.clone()).unwrap();
    s.save_policy(p).unwrap();
    assert!(s.policy.active(Scope::Telegram));
}
#[test]
fn evening_handles_midnight_and_half_open_boundaries() {
    let mut e = Evening {
        timezone: "Europe/Rome".into(),
        enabled: true,
        start_minute: 1320,
        end_minute: 420,
        unlock_delay_minutes: 10,
    };
    assert!(e.contains(1320));
    assert!(e.contains(0));
    assert!(e.contains(419));
    assert!(!e.contains(420));
    assert!(!e.contains(1319));
    e.start_minute = 900;
    e.end_minute = 1000;
    assert!(e.contains(900));
    assert!(!e.contains(1000));
    e.enabled = false;
    assert!(!e.contains(930));
}
#[test]
fn rejects_invalid_or_empty_evening_interval() {
    let mut p = configured_policy();
    p.evening.end_minute = p.evening.start_minute;
    assert!(p.validate().is_err());
    p.evening.end_minute = 1440;
    assert!(p.validate().is_err());
}
#[test]
fn reboot_restarts_full_delay_and_survives_serialization() {
    let mut s = active();
    s.request_unlock(Scope::Telegram, &clock(100)).unwrap();
    let mut restored: State = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
    restored.validate().unwrap();
    let reboot = Clock {
        boot_id: "boot-b".into(),
        seconds: 5,
        nanos: 0,
    };
    restored.reconcile_clock(&reboot);
    assert_eq!(restored.pending[0].remaining(&reboot), 60);
    assert!(restored.clock_notice);
    assert!(restored.confirm_unlock(1, &reboot).is_err());
    restored
        .confirm_unlock(
            1,
            &Clock {
                boot_id: "boot-b".into(),
                seconds: 65,
                nanos: 0,
            },
        )
        .unwrap();
}
#[test]
fn suspended_or_stopped_service_cannot_shorten_same_boot_delay() {
    let mut s = active();
    s.request_unlock(Scope::Telegram, &clock(100)).unwrap();
    assert_eq!(s.pending[0].remaining(&clock(159)), 1);
    assert_eq!(s.pending[0].remaining(&clock(200)), 0);
}
#[test]
fn monotonic_rollback_restarts_delay() {
    let mut s = active();
    s.request_unlock(Scope::Telegram, &clock(100)).unwrap();
    s.reconcile_clock(&clock(50));
    assert_eq!(s.pending[0].remaining(&clock(60)), 50);
}
#[test]
fn uninstall_has_independent_persistent_request() {
    let mut s = active();
    s.policy.uninstall.protected = true;
    s.policy.uninstall.unlock_delay_minutes = 1440;
    let app = s.request_unlock(Scope::Telegram, &clock(0)).unwrap();
    let uninstall = s.request_unlock(Scope::Uninstall, &clock(0)).unwrap();
    s.confirm_unlock(app, &clock(60)).unwrap();
    assert!(s.policy.uninstall.protected);
    assert!(s.confirm_unlock(uninstall, &clock(86399)).is_err());
    s.confirm_unlock(uninstall, &clock(86400)).unwrap();
    assert!(!s.policy.uninstall.protected);
}
#[test]
fn web_policy_cannot_be_weakened_before_unlock() {
    let mut s = configured_state();
    s.policy.web.enabled = true;
    let mut p = s.policy.clone();
    p.web.safe_search = false;
    assert!(s.save_policy(p).is_err());
    let mut p = s.policy.clone();
    p.web.adult_content = false;
    assert!(s.save_policy(p).is_err());
    let mut p = s.policy.clone();
    p.web.domains.push("example.org".into());
    assert!(s.save_policy(p).is_err());
}
#[test]
fn dns_names_are_normalized_without_accepting_urls_or_injection() {
    assert_eq!(normalize_domain(" Example.ORG. ").unwrap(), "example.org");
    for invalid in [
        "https://example.org",
        "example.org/path",
        "*.example.org",
        "127.0.0.1",
        "::1",
        "-a.org",
        "a..org",
        "example.org\n0.0.0.0 a.org",
        "è.org",
        "localhost",
    ] {
        assert!(normalize_domain(invalid).is_err(), "{invalid}");
    }
    let mut p = configured_policy();
    p.web.domains = vec!["Example.org".into(), "example.org.".into()];
    p.validate().unwrap();
    assert_eq!(p.web.domains, vec!["example.org"]);
}
#[test]
fn day_reset_is_ordered_and_quota_is_in_seconds() {
    let mut s = active();
    s.policy.app_limits[0].daily_limit_minutes = 1;
    s.record_usage(20261114, Scope::Telegram, 59).unwrap();
    assert!(!s.should_block_app(Scope::Telegram, 600));
    s.record_usage(20261114, Scope::Telegram, 1).unwrap();
    assert!(s.should_block_app(Scope::Telegram, 600));
    assert!(s.record_usage(20261113, Scope::Telegram, 0).is_err());
    assert!(s.should_block_app(Scope::Telegram, 600));
    s.record_usage(20261115, Scope::Telegram, 0).unwrap();
    assert!(!s.should_block_app(Scope::Telegram, 600));
}
#[test]
fn duplicate_ids_and_non_app_targets_are_rejected() {
    let mut p = configured_policy();
    p.app_limits[1].id = Scope::Telegram;
    assert!(p.validate().is_err());
    p.app_limits[1].id = Scope::Uninstall;
    assert!(p.validate().is_err());
}
#[test]
fn corrupt_and_unknown_schemas_fail_closed_without_default_reset() {
    let mut s = active();
    s.schema_version = 2;
    assert!(s.validate().is_err());
    let mut s = active();
    s.request_unlock(Scope::Telegram, &clock(100)).unwrap();
    s.pending[0].delay_seconds = 0;
    assert!(s.validate().is_err());
    assert!(serde_json::from_str::<Request>(r#"{"action":"snapshot","execute":"rm"}"#).is_err());
}
#[test]
fn inactive_scope_cannot_request_unlock() {
    assert!(configured_state()
        .request_unlock(Scope::Web, &clock(1))
        .is_err());
}

#[test]
fn fractional_start_never_unlocks_early() {
    let mut state = active();
    let start = Clock {
        boot_id: "boot-a".into(),
        seconds: 100,
        nanos: 990_000_000,
    };
    let id = state.request_unlock(Scope::Telegram, &start).unwrap();
    assert!(state.confirm_unlock(id, &clock(160)).is_err());
    assert_eq!(state.pending[0].remaining(&clock(160)), 1);
    state
        .confirm_unlock(
            id,
            &Clock {
                boot_id: "boot-a".into(),
                seconds: 160,
                nanos: 990_000_000,
            },
        )
        .unwrap();
}

#[test]
fn arbitrary_desktop_apps_keep_counters_and_unlock_protection() {
    let mut state = configured_state();
    let scope = Scope::App("org.example.Editor.desktop".into());
    let mut policy = state.policy.clone();
    policy.app_unlock_delay_minutes = 1;
    policy.app_limits.push(AppLimit {
        id: scope.clone(),
        enabled: true,
        daily_limit_minutes: 2,
        unlock_delay_minutes: 1,
    });
    state.save_policy(policy).unwrap();
    state.record_usage(20261114, scope.clone(), 120).unwrap();
    assert!(state.should_block_app(scope.clone(), 600));
    let encoded = serde_json::to_string(&state).unwrap();
    assert!(encoded.contains("app:org.example.Editor.desktop"));
    let mut restored: State = serde_json::from_str(&encoded).unwrap();
    restored.validate().unwrap();
    let mut remove = restored.policy.clone();
    remove.app_limits.retain(|r| r.id != scope);
    assert!(restored.save_policy(remove).is_err());
    let id = restored.request_unlock(scope.clone(), &clock(100)).unwrap();
    assert!(restored.confirm_unlock(id, &clock(159)).is_err());
    restored.confirm_unlock(id, &clock(160)).unwrap();
    assert!(!restored.policy.active(scope));
}
#[test]
fn invalid_dynamic_scopes_are_not_paths_or_commands() {
    for id in ["app:../../etc/passwd", "app:foo;sh", "app:", "root"] {
        let request = serde_json::json!({"action":"request_unlock","scope":id});
        assert!(serde_json::from_value::<Request>(request).is_err());
    }
}

#[test]
fn shared_delay_is_authoritative_and_cannot_shorten_active_limits() {
    let mut state = configured_state();
    let mut policy = state.policy.clone();
    policy.app_unlock_delay_minutes = 90;
    policy.app_limits[0].enabled = true;
    policy.app_limits[0].unlock_delay_minutes = 1;
    state.save_policy(policy).unwrap();
    assert_eq!(state.policy.app_limits[0].unlock_delay_minutes, 90);
    let mut shortened = state.policy.clone();
    shortened.app_unlock_delay_minutes = 1;
    assert!(state.save_policy(shortened).is_err());
    let id = state.request_unlock(Scope::Telegram, &clock(10)).unwrap();
    assert!(state.confirm_unlock(id, &clock(70)).is_err());
    state.confirm_unlock(id, &clock(5410)).unwrap();
}
#[test]
fn legacy_state_without_shared_delay_remains_readable() {
    let mut value = serde_json::to_value(configured_state()).unwrap();
    value["policy"]
        .as_object_mut()
        .unwrap()
        .remove("app_unlock_delay_minutes");
    let mut state: State = serde_json::from_value(value).unwrap();
    state.validate().unwrap();
    assert_eq!(state.policy.app_unlock_delay_minutes, 30);
}

#[test]
fn workstation_allowlist_is_protected_and_parent_independent() {
    let mut s = configured_state();
    let editor = Scope::App("editor.desktop".into());
    let other = Scope::App("other.desktop".into());
    let mut policy = s.policy.clone();
    policy.workstation.enabled = true;
    assert!(s.save_policy(policy.clone()).is_err());
    policy.workstation.allowed_apps = vec![editor.clone()];
    policy.workstation.unlock_delay_minutes = 1;
    s.save_policy(policy).unwrap();
    assert!(!s.should_block_app(editor, 600));
    // No launcher/parent exemption: terminal-launched applications use the same ID.
    assert!(s.should_block_app(other.clone(), 600));
    let mut weakened = s.policy.clone();
    weakened.workstation.allowed_apps.push(other);
    assert!(s.save_policy(weakened).is_err());
    let c = Clock {
        boot_id: "test".into(),
        seconds: 100,
        nanos: 0,
    };
    let id = s.request_unlock(Scope::Workstation, &c).unwrap();
    assert!(s.confirm_unlock(id, &c).is_err());
    s.confirm_unlock(id, &Clock { seconds: 160, ..c }).unwrap();
    assert!(!s.policy.workstation.enabled);
}

#[test]
fn older_policy_has_disabled_workstation_by_default() {
    let mut value = serde_json::to_value(configured_policy()).unwrap();
    value.as_object_mut().unwrap().remove("workstation");
    let policy: Policy = serde_json::from_value(value).unwrap();
    assert!(!policy.workstation.enabled);
}

#[test]
fn new_install_has_no_preselected_applications_or_usage() {
    let mut state = State::default();
    assert!(state.policy.app_limits.is_empty());
    assert!(state.usage_seconds.is_empty());
    state.validate().unwrap();
    let old = configured_state();
    let mut restored: State = serde_json::from_str(&serde_json::to_string(&old).unwrap()).unwrap();
    restored.validate().unwrap();
    assert_eq!(restored.policy.app_limits.len(), 3);
}
#[test]
fn password_lock_is_authoritative_persistent_and_independent() {
    let mut state = State::default();
    let mut policy = state.policy.clone();
    policy.password_handler.enabled = true;
    assert!(state.save_policy(policy.clone()).is_err());
    state.password_vault = Some("opaque encrypted fixture".into());
    policy.password_handler.unlock_delay_minutes = 1;
    state.save_policy(policy).unwrap();
    let id = state.request_unlock(Scope::Passwords, &clock(100)).unwrap();
    let mut restored: State =
        serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
    restored.validate().unwrap();
    let mut weaken = restored.policy.clone();
    weaken.password_handler.enabled = false;
    assert!(restored.save_policy(weaken).is_err());
    assert!(restored.confirm_unlock(id, &clock(159)).is_err());
    restored.confirm_unlock(id, &clock(160)).unwrap();
    assert!(!restored.policy.password_handler.enabled);
    assert_eq!(restored.password_vault, state.password_vault);
}
#[test]
fn scheduled_end_does_not_wait_for_pending_evening_unlock() {
    let mut state = configured_state();
    state.policy.evening.enabled = true;
    state.request_unlock(Scope::Evening, &clock(100)).unwrap();
    assert!(state.should_block_app(Scope::Browser, 419));
    for minute in [420, 540, 1319] {
        assert!(!state.should_block_app(Scope::Browser, minute));
    }
    state.policy.app_limits[2].enabled = true;
    state.usage_seconds.insert(Scope::Browser, 3600);
    assert!(state.should_block_app(Scope::Browser, 540));
}

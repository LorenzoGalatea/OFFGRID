use offgrid_core::{AppLimit, Clock, Policy, Scope, State};
fn clock(seconds: u64) -> Clock {
    Clock {
        boot_id: "test".into(),
        seconds,
        nanos: 0,
    }
}
#[test]
fn legacy_state_keeps_rome_and_pending_requests_while_fresh_domain_default_is_utc() {
    assert_eq!(Policy::default().evening.timezone, "Etc/UTC");
    let mut state = State::default();
    state.policy.evening.enabled = true;
    state.policy.evening.timezone = "Europe/Rome".into();
    let id = state.request_unlock(Scope::Evening, &clock(100)).unwrap();
    let mut encoded = serde_json::to_value(&state).unwrap();
    encoded["policy"]["evening"]
        .as_object_mut()
        .unwrap()
        .remove("timezone");
    let mut restored: State = serde_json::from_value(encoded).unwrap();
    restored.validate().unwrap();
    assert_eq!(restored.policy.evening.timezone, "Europe/Rome");
    assert_eq!(restored.pending[0].id, id);
    assert!(restored.confirm_unlock(id, &clock(101)).is_err());
}
#[test]
fn timezone_change_requires_evening_unlock_and_does_not_alter_anchor() {
    let mut state = State {
        time_anchor: Some(offgrid_core::trusted_time::TimeAnchor::at(
            1_794_823_200,
            &clock(100),
        )),
        ..State::default()
    };
    let anchor = state.time_anchor.clone();
    state.policy.evening.enabled = true;
    let mut changed = state.policy.clone();
    changed.evening.timezone = "America/New_York".into();
    assert!(state.save_policy(changed).is_err());
    let id = state.request_unlock(Scope::Evening, &clock(100)).unwrap();
    state.confirm_unlock(id, &clock(1900)).unwrap();
    let mut changed = state.policy.clone();
    changed.evening.timezone = "America/New_York".into();
    state.save_policy(changed).unwrap();
    assert_eq!(state.policy.evening.timezone, "America/New_York");
    assert_eq!(state.time_anchor, anchor);
}
#[test]
fn active_daily_quota_also_locks_reference_timezone() {
    let mut state = State::default();
    let mut policy = state.policy.clone();
    policy.app_limits.push(AppLimit {
        id: Scope::Telegram,
        enabled: true,
        daily_limit_minutes: 60,
        unlock_delay_minutes: 30,
    });
    state.save_policy(policy).unwrap();
    let mut changed = state.policy.clone();
    changed.evening.timezone = "America/Los_Angeles".into();
    assert!(state.save_policy(changed).is_err());
    let id = state.request_unlock(Scope::Telegram, &clock(100)).unwrap();
    state.confirm_unlock(id, &clock(1900)).unwrap();
    let mut changed = state.policy.clone();
    changed.evening.timezone = "America/Los_Angeles".into();
    state.save_policy(changed).unwrap();
}
#[test]
fn only_real_iana_zones_are_accepted() {
    for zone in [
        "Europe/Rome",
        "America/New_York",
        "America/Los_Angeles",
        "America/Phoenix",
        "Pacific/Honolulu",
    ] {
        let mut policy = Policy::default();
        policy.evening.timezone = zone.into();
        assert!(policy.validate().is_ok());
    }
    for zone in [
        "America/NotAPlace",
        "../../etc/localtime",
        "",
        "Italy please",
    ] {
        let mut policy = Policy::default();
        policy.evening.timezone = zone.into();
        assert!(policy.validate().is_err());
    }
}

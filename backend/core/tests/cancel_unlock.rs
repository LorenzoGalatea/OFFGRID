use offgrid_core::{AppLimit, Clock, Request, Scope, State};
fn clock(seconds: u64) -> Clock {
    Clock {
        boot_id: "fixture".into(),
        seconds,
        nanos: 0,
    }
}
fn configured() -> State {
    let mut state = State {
        password_vault: Some("fixture encrypted blob".into()),
        ..State::default()
    };
    let mut policy = state.policy.clone();
    policy.evening.enabled = true;
    policy.web.enabled = true;
    policy.uninstall.protected = true;
    policy.password_handler.enabled = true;
    policy.workstation.enabled = true;
    policy.workstation.allowed_apps = vec![Scope::App("fixture.desktop".into())];
    policy.app_limits = vec![
        Scope::Telegram,
        Scope::Discord,
        Scope::Browser,
        Scope::App("fixture.desktop".into()),
    ]
    .into_iter()
    .map(|id| AppLimit {
        id,
        enabled: true,
        daily_limit_minutes: 1,
        unlock_delay_minutes: 30,
    })
    .collect();
    state.save_policy(policy).unwrap();
    state.usage_seconds.insert(Scope::Telegram, 42);
    state
}
#[test]
fn cancellation_preserves_every_lock_delay_and_counter_and_invalidates_old_ids() {
    let mut state = configured();
    let scopes = vec![
        Scope::Telegram,
        Scope::Discord,
        Scope::Browser,
        Scope::App("fixture.desktop".into()),
        Scope::Evening,
        Scope::Web,
        Scope::Uninstall,
        Scope::Workstation,
        Scope::Passwords,
    ];
    let original = state.policy.clone();
    for scope in scopes {
        let id = state.request_unlock(scope.clone(), &clock(10)).unwrap();
        state
            .apply(Request::CancelUnlock { request_id: id }, &clock(200))
            .unwrap();
        assert!(state.pending.is_empty());
        assert_eq!(state.policy, original);
        assert_eq!(state.usage_seconds[&Scope::Telegram], 42);
        assert!(state.confirm_unlock(id, &clock(10000)).is_err());
        assert!(state.cancel_unlock(id).is_err());
        let new = state.request_unlock(scope, &clock(300)).unwrap();
        assert_ne!(new, id);
        assert_eq!(state.pending[0].remaining(&clock(300)), 1800);
        state = serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        state.validate().unwrap();
        state.cancel_unlock(new).unwrap();
    }
}
#[test]
fn ready_but_unconfirmed_unlock_can_be_cancelled() {
    let mut state = configured();
    let id = state.request_unlock(Scope::Web, &clock(0)).unwrap();
    state
        .apply(Request::CancelUnlock { request_id: id }, &clock(9999))
        .unwrap();
    assert!(state.policy.active(Scope::Web));
    let new = state.request_unlock(Scope::Web, &clock(10000)).unwrap();
    assert_ne!(new, id);
    assert_eq!(state.pending[0].remaining(&clock(10000)), 1800);
}
#[test]
fn removed_website_timer_contract_is_not_accepted_or_serialized() {
    assert!(serde_json::from_str::<Request>(r#"{"action":"observe_site","domain":"example.org","observer_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#).is_err());
    assert!(serde_json::from_str::<Scope>(r#""site:example.org""#).is_err());
    let state = serde_json::to_value(configured()).unwrap();
    assert!(state.get("site_usage").is_none());
    assert!(state["policy"].get("site_limits").is_none());
}
#[test]
fn password_keyring_binding_validation_remains_independent() {
    assert!(offgrid_core::valid_password_keyring_id(&"a".repeat(32)));
    for id in ["short".to_owned(), "A".repeat(32), "g".repeat(32)] {
        assert!(!offgrid_core::valid_password_keyring_id(&id));
        let mut state = configured();
        state.password_keyring_id = Some(id);
        assert!(state.validate().is_err());
    }
    let mut state = configured();
    state.password_keyring_id = Some("b".repeat(32));
    state.validate().unwrap();
}

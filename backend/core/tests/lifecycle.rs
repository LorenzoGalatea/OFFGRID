use offgrid_core::{
    lifecycle::{Lifecycle, Phase},
    removal::ClockSample,
};
fn id(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}
fn clock(seconds: u64) -> ClockSample {
    ClockSample {
        boot_id: "boot-a".into(),
        boot_seconds: seconds,
        nanos: 0,
    }
}
fn eligible() -> Lifecycle {
    let mut state = Lifecycle::new(id('a'), 1, 1).unwrap();
    state.request(id('b'), &clock(10)).unwrap();
    state.advance(&clock(70)).unwrap();
    state
}
#[test]
fn timer_authorization_and_transaction_have_distinct_boundaries() {
    let mut state = Lifecycle::new(id('a'), 1, 1).unwrap();
    assert!(state.authorize_removal(&clock(0)).is_err());
    state.request(id('b'), &clock(10)).unwrap();
    state.request(id('c'), &clock(11)).unwrap();
    assert_eq!(state.workflow.request_id(), Some(id('b').as_str()));
    assert!(state.confirm(&id('b'), id('c'), &clock(69)).is_err());
    state.confirm(&id('b'), id('c'), &clock(70)).unwrap();
    assert_eq!(state.phase, Phase::Authorized);
    assert!(state.authorize_removal(&clock(71)).is_err());
    assert!(state
        .begin_preparation(&id('d'), id('e'), &clock(71))
        .is_err());
    state
        .begin_preparation(&id('c'), id('e'), &clock(71))
        .unwrap();
    assert!(state
        .begin_preparation(&id('c'), id('f'), &clock(71))
        .is_err());
    assert!(state.authorize_removal(&clock(71)).is_err());
    state.prepared(&id('e'), id('f'), &clock(72)).unwrap();
    assert_eq!(state.authorize_removal(&clock(72)).unwrap(), id('e'));
    // A dpkg retry returns the same live transaction, not a fresh grant.
    assert_eq!(state.authorize_removal(&clock(73)).unwrap(), id('e'));
    state.complete(&id('e'), &clock(74)).unwrap();
    assert!(state.authorize_removal(&clock(74)).is_err());
    state.validate().unwrap();
}
#[test]
fn grants_expire_and_transaction_reboot_requires_recovery() {
    let mut state = eligible();
    state.confirm(&id('b'), id('c'), &clock(70)).unwrap();
    assert!(state
        .begin_preparation(&id('c'), id('e'), &clock(370))
        .is_err());
    assert_eq!(state.phase, Phase::Eligible);
    state.confirm(&id('b'), id('d'), &clock(371)).unwrap();
    state
        .begin_preparation(&id('d'), id('e'), &clock(372))
        .unwrap();
    let reboot = ClockSample {
        boot_id: "boot-b".into(),
        boot_seconds: 1,
        nanos: 0,
    };
    state.advance(&reboot).unwrap();
    assert_eq!(state.phase, Phase::RecoveryRequired);
    assert!(state.authorize_removal(&reboot).is_err());
}
#[test]
fn cancelling_does_not_release_a_removal_grant() {
    let mut state = eligible();
    state.confirm(&id('b'), id('c'), &clock(70)).unwrap();
    state.cancel(&id('b')).unwrap();
    assert_eq!(state.phase, Phase::Protected);
    assert!(state
        .begin_preparation(&id('c'), id('d'), &clock(71))
        .is_err());
}
#[test]
fn corrupt_combinations_and_schema_fail_validation() {
    let mut state = eligible();
    state.remaining_seconds = Some(30);
    assert!(state.validate().is_err());
    state = eligible();
    state.version = 2;
    assert!(state.validate().is_err());
    let mut encoded = serde_json::to_value(eligible()).unwrap();
    encoded["arbitrary_command"] = "rm".into();
    assert!(serde_json::from_value::<Lifecycle>(encoded).is_err());
}

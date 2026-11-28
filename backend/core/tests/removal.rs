use offgrid_core::removal::{ClockSample, RemovalTimer};
use offgrid_core::removal::{RemovalStore, RemovalWorkflow, WorkflowError};

fn clock(boot: &str, seconds: u64) -> ClockSample {
    ClockSample {
        boot_id: boot.into(),
        boot_seconds: seconds,
        nanos: 0,
    }
}

#[test]
fn limits_and_same_boot_crash() {
    assert!(RemovalTimer::new("r".into(), "i".into(), 1, 0, &clock("a", 0)).is_err());
    assert!(RemovalTimer::new("r".into(), "i".into(), 1, 1441, &clock("a", 0)).is_err());
    let mut timer = RemovalTimer::new("r".into(), "i".into(), 1, 1, &clock("a", 10)).unwrap();
    assert!(timer.prepare("r", "i", 1, &clock("a", 69)).is_err());
    let persisted = serde_json::to_string(&timer).unwrap();
    let mut restored: RemovalTimer = serde_json::from_str(&persisted).unwrap();
    assert!(restored.prepare("r", "i", 1, &clock("a", 70)).is_ok());
    assert!(restored.prepare("r", "i", 1, &clock("a", 71)).is_err());
}

#[test]
fn reboot_retains_only_checkpointed_credit() {
    let mut timer = RemovalTimer::new("r".into(), "i".into(), 1, 1, &clock("a", 0)).unwrap();
    assert_eq!(timer.checkpoint(&clock("a", 20)).unwrap(), 40);
    assert_eq!(timer.checkpoint(&clock("b", 9999)).unwrap(), 40);
    assert_eq!(timer.checkpoint(&clock("b", 10038)).unwrap(), 1);
    assert!(timer.prepare("r", "i", 1, &clock("b", 10039)).is_ok());
}

#[test]
fn mismatch_backward_clock_and_invalid_state_fail_closed() {
    let mut timer = RemovalTimer::new("r".into(), "i".into(), 7, 1, &clock("a", 10)).unwrap();
    assert!(timer.prepare("wrong", "i", 7, &clock("a", 100)).is_err());
    assert!(timer.prepare("r", "other", 7, &clock("a", 100)).is_err());
    assert!(timer.prepare("r", "i", 8, &clock("a", 100)).is_err());
    assert!(timer.checkpoint(&clock("a", 9)).is_err());
    assert_eq!(timer.checkpoint(&clock("a", 10)).unwrap(), 60);
    let mut value = serde_json::to_value(&timer).unwrap();
    value["version"] = 2.into();
    let mut unsupported: RemovalTimer = serde_json::from_value(value).unwrap();
    assert!(unsupported.checkpoint(&clock("a", 1000)).is_err());
}

#[derive(Default)]
struct Store {
    committed: Option<RemovalWorkflow>,
    fail: bool,
    writes: usize,
}
impl RemovalStore for Store {
    type Error = &'static str;
    fn commit(&mut self, state: &RemovalWorkflow) -> Result<(), Self::Error> {
        if self.fail {
            return Err("disk full");
        }
        self.committed = Some(state.clone());
        self.writes += 1;
        Ok(())
    }
}

#[test]
fn workflow_persists_before_ack_and_duplicate_does_not_restart() {
    let mut store = Store::default();
    let mut workflow = RemovalWorkflow::new("installation".into(), 4, 1).unwrap();
    assert_eq!(
        workflow
            .request(&mut store, "id".into(), &clock("a", 10))
            .unwrap(),
        "id"
    );
    assert_eq!(
        workflow
            .request(&mut store, "unused".into(), &clock("a", 50))
            .unwrap(),
        "id"
    );
    assert_eq!(store.writes, 1);
    assert!(workflow.prepare(&mut store, "id", &clock("a", 69)).is_err());
    let mut restarted = store.committed.clone().unwrap();
    assert_eq!(
        restarted.checkpoint(&mut store, &clock("a", 70)).unwrap(),
        Some(0)
    );
    restarted
        .prepare(&mut store, "id", &clock("a", 70))
        .unwrap();
    assert!(restarted
        .prepare(&mut store, "id", &clock("a", 70))
        .is_err());
    assert!(restarted.cancel(&mut store, "id").is_err());
}

#[test]
fn workflow_failed_storage_and_cancel_never_change_committed_state() {
    let mut workflow = RemovalWorkflow::new("installation".into(), 4, 1).unwrap();
    let mut store = Store {
        fail: true,
        ..Store::default()
    };
    assert_eq!(
        workflow.request(&mut store, "id".into(), &clock("a", 0)),
        Err(WorkflowError::Storage("disk full"))
    );
    assert_eq!(workflow.request_id(), None);
    store.fail = false;
    workflow
        .request(&mut store, "id".into(), &clock("a", 0))
        .unwrap();
    assert!(workflow.cancel(&mut store, "wrong").is_err());
    store.fail = true;
    assert!(workflow.prepare(&mut store, "id", &clock("a", 60)).is_err());
    assert!(workflow.cancel(&mut store, "id").is_err());
    assert_eq!(workflow, store.committed.clone().unwrap());
    store.fail = false;
    workflow.cancel(&mut store, "id").unwrap();
    assert_eq!(store.committed.unwrap().request_id(), None);
}

#[test]
fn workflow_reboot_and_corruption_are_conservative() {
    let mut store = Store::default();
    let mut workflow = RemovalWorkflow::new("installation".into(), 4, 1).unwrap();
    workflow
        .request(&mut store, "id".into(), &clock("a", 10))
        .unwrap();
    assert_eq!(
        workflow.checkpoint(&mut store, &clock("a", 30)).unwrap(),
        Some(40)
    );
    let mut restarted: RemovalWorkflow =
        serde_json::from_str(&serde_json::to_string(&store.committed).unwrap()).unwrap();
    assert_eq!(
        restarted.checkpoint(&mut store, &clock("b", 500)).unwrap(),
        Some(40)
    );
    assert!(restarted
        .prepare(&mut store, "id", &clock("b", 539))
        .is_err());
    restarted
        .prepare(&mut store, "id", &clock("b", 540))
        .unwrap();
    let mut state = serde_json::to_value(&restarted).unwrap();
    state["policy_revision"] = 5.into();
    let corrupt: RemovalWorkflow = serde_json::from_value(state).unwrap();
    assert!(corrupt.validate().is_err());
}

#[test]
fn fractional_clock_never_shortens_the_minute() {
    let mut start = clock("a", 10);
    start.nanos = 900_000_000;
    let mut timer = RemovalTimer::new("r".into(), "i".into(), 1, 1, &start).unwrap();
    let mut end = clock("a", 70);
    end.nanos = 899_999_999;
    assert!(timer.prepare("r", "i", 1, &end).is_err());
    end.nanos += 1;
    timer.prepare("r", "i", 1, &end).unwrap();
}

#[test]
fn cancelled_removal_restarts_the_full_original_duration_after_reload() {
    let mut workflow = RemovalWorkflow::new("installation".into(), 4, 30).unwrap();
    let mut store = Store::default();
    workflow
        .request(&mut store, "first".into(), &clock("a", 0))
        .unwrap();
    assert_eq!(
        workflow.checkpoint(&mut store, &clock("a", 900)).unwrap(),
        Some(900)
    );
    workflow.cancel(&mut store, "first").unwrap();
    let mut restored = store.committed.clone().unwrap();
    restored
        .request(&mut store, "second".into(), &clock("a", 1000))
        .unwrap();
    assert_eq!(
        restored.checkpoint(&mut store, &clock("a", 1000)).unwrap(),
        Some(1800)
    );
    assert!(restored
        .prepare(&mut store, "first", &clock("a", 10000))
        .is_err());
}

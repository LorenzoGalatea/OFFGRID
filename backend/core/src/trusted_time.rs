//! External UTC anchor advanced only by an injected suspend-aware boot clock.
//! No wall clock, network, timezone, Tauri or operating-system calls here.
use crate::{Clock, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TimeAnchor {
    pub boot_id: String,
    pub boot_seconds: u64,
    pub boot_nanos: u32,
    pub unix_seconds: i64,
}
impl TimeAnchor {
    pub fn validate(&self) -> Result<()> {
        if self.boot_id.is_empty()
            || self.boot_id.len() > 128
            || self.boot_nanos >= 1_000_000_000
            || !(946_684_800..4_102_444_800).contains(&self.unix_seconds)
        {
            return Err("Invalid verified time anchor.".into());
        }
        Ok(())
    }
    pub fn elapsed(&self, clock: &Clock) -> Result<u64> {
        self.validate()?;
        if clock.boot_id != self.boot_id || clock.nanos >= 1_000_000_000 {
            return Err("A new boot requires a new Internet time verification.".into());
        }
        let now = u128::from(clock.seconds) * 1_000_000_000 + u128::from(clock.nanos);
        let start = u128::from(self.boot_seconds) * 1_000_000_000 + u128::from(self.boot_nanos);
        let elapsed = now
            .checked_sub(start)
            .ok_or("Boot clock moved backwards; verify Internet time again.")?;
        u64::try_from(elapsed / 1_000_000_000).map_err(|_| "Boot clock overflow.".into())
    }
    pub fn now(&self, clock: &Clock) -> Result<i64> {
        self.unix_seconds
            .checked_add(i64::try_from(self.elapsed(clock)?).map_err(|_| "Time overflow.")?)
            .ok_or_else(|| "Time overflow.".into())
    }
    pub fn at(unix_seconds: i64, clock: &Clock) -> Self {
        Self {
            boot_id: clock.boot_id.clone(),
            boot_seconds: clock.seconds,
            boot_nanos: clock.nanos,
            unix_seconds,
        }
    }
    pub fn consensus(
        first: &Self,
        second: &Self,
        clock: &Clock,
        previous: Option<&Self>,
    ) -> Result<Self> {
        if first.elapsed(clock)? > 30 || second.elapsed(clock)? > 30 {
            return Err("Internet time samples arrived too late.".into());
        }
        let a = first.now(clock)?;
        let b = second.now(clock)?;
        if a.abs_diff(b) > 10 {
            return Err("Independent Internet time sources disagree.".into());
        }
        let candidate = Self::at(a.min(b), clock);
        if let Some(old) = previous {
            if let Ok(expected) = old.now(clock) {
                if expected.abs_diff(candidate.unix_seconds) > 60 {
                    return Err("Internet time jumped unexpectedly; retaining the previous verified reference.".into());
                }
            }
        }
        Ok(candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn clock(seconds: u64) -> Clock {
        Clock {
            boot_id: "boot-a".into(),
            seconds,
            nanos: 0,
        }
    }
    #[test]
    fn wall_clock_is_not_an_input_and_suspend_and_same_boot_restart_keep_elapsed() {
        let anchor = TimeAnchor::at(1_794_814_200, &clock(100));
        assert_eq!(anchor.now(&clock(3700)).unwrap(), 1_794_817_800);
        let restored: TimeAnchor =
            serde_json::from_str(&serde_json::to_string(&anchor).unwrap()).unwrap();
        assert_eq!(
            restored.now(&clock(3700)).unwrap(),
            anchor.now(&clock(3700)).unwrap()
        );
        // Arbitrarily changed OS date/time is absent from this calculation.
        for _os_wall in [0_i64, 1_000_000, 9_000_000_000] {
            assert_eq!(anchor.now(&clock(110)).unwrap(), 1_794_814_210);
        }
    }
    #[test]
    fn reboot_and_monotonic_rollback_cannot_reuse_reference() {
        let anchor = TimeAnchor::at(1_794_814_200, &clock(100));
        assert!(anchor
            .now(&Clock {
                boot_id: "boot-b".into(),
                ..clock(110)
            })
            .is_err());
        assert!(anchor.now(&clock(99)).is_err());
    }
    #[test]
    fn independent_samples_must_agree_at_the_same_boot_time() {
        let a = TimeAnchor::at(1_794_814_200, &clock(100));
        let b = TimeAnchor::at(1_794_814_202, &clock(102));
        let next = TimeAnchor::consensus(&a, &b, &clock(104), None).unwrap();
        assert_eq!(next.now(&clock(104)).unwrap(), 1_794_814_204);
        assert!(TimeAnchor::consensus(
            &a,
            &TimeAnchor::at(1_794_814_260, &clock(102)),
            &clock(104),
            None
        )
        .is_err());
        assert!(TimeAnchor::consensus(&a, &b, &clock(140), None).is_err());
    }
    #[test]
    fn large_refresh_jump_cannot_replace_valid_anchor() {
        let old = TimeAnchor::at(1_794_814_200, &clock(100));
        let changed = TimeAnchor::at(1_794_900_000, &clock(200));
        assert!(TimeAnchor::consensus(&changed, &changed, &clock(200), Some(&old)).is_err());
    }
    #[test]
    fn invalid_anchor_does_not_become_trusted() {
        let mut a = TimeAnchor::at(10, &clock(100));
        assert!(a.validate().is_err());
        a.unix_seconds = 1_794_814_200;
        a.boot_nanos = 1_000_000_000;
        assert!(a.validate().is_err());
    }
}

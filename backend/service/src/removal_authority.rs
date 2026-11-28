use offgrid_core::{Request, Scope, State};

/// Lifecycle is the sole uninstall authority in system mode. This check applies
/// to root-authenticated saves too: admin authentication never skips a timer.
pub fn validate_system_request(state: &State, request: &Request) -> Result<(), String> {
    let legacy = match request {
        Request::SavePolicy { policy } => policy.uninstall != state.policy.uninstall,
        Request::RequestUnlock { scope } => *scope == Scope::Uninstall,
        Request::ConfirmUnlock { request_id } => state
            .pending
            .iter()
            .any(|p| p.id == *request_id && p.scope == Scope::Uninstall),
        _ => false,
    };
    if legacy {
        Err("Use the separate protected installation removal workflow; the session service cannot disable removal protection.".into())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn even_admin_saves_and_old_unlocks_cannot_disable_lifecycle_protection() {
        let mut state = State::default();
        state.policy.uninstall.protected = true;
        let mut policy = state.policy.clone();
        policy.uninstall.protected = false;
        assert!(validate_system_request(&state, &Request::SavePolicy { policy }).is_err());
        assert!(validate_system_request(
            &state,
            &Request::RequestUnlock {
                scope: Scope::Uninstall
            }
        )
        .is_err());
        let clock = offgrid_core::Clock {
            boot_id: "test".into(),
            seconds: 0,
            nanos: 0,
        };
        let id = state.request_unlock(Scope::Uninstall, &clock).unwrap();
        assert!(
            validate_system_request(&state, &Request::ConfirmUnlock { request_id: id }).is_err()
        );
        assert!(validate_system_request(&state, &Request::CancelUnlock { request_id: id }).is_ok());
        assert!(validate_system_request(&state, &Request::Snapshot {}).is_ok());
        assert!(validate_system_request(
            &state,
            &Request::SavePolicy {
                policy: state.policy.clone()
            }
        )
        .is_ok());
        // The check must not deny the legitimate delayed unlock of another scope.
        assert!(
            validate_system_request(&state, &Request::RequestUnlock { scope: Scope::Web }).is_ok()
        );
    }
}

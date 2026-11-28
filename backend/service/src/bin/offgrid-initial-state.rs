//! Serialize a fresh, inactive domain state for explicit first installation.
//! Never reads installed state, starts enforcement, opens IPC or writes files.
use offgrid_core::State;
use std::io;
fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut state = State::default();
    match args.as_slice() {
        [] => (),
        [flag, zone] if flag == "--timezone" => state.policy.evening.timezone = zone.clone(),
        _ => return Err("Usage: offgrid-initial-state [--timezone IANA_ZONE]".into()),
    }
    state.validate()?;
    serde_json::to_writer(io::stdout(), &state).map_err(|e| e.to_string())?;
    println!();
    Ok(())
}
fn main() {
    if let Err(error) = run() {
        eprintln!("OFFGRID initial state: {error}");
        std::process::exit(1);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fresh_state_contains_no_personal_data_or_active_enforcement() {
        let mut state = State::default();
        state.validate().unwrap();
        assert!(state.policy.app_limits.is_empty());
        assert!(!state.policy.evening.enabled);
        assert!(!state.policy.web.enabled);
        assert!(!state.policy.workstation.enabled);
        assert!(!state.policy.password_handler.enabled);
        assert!(state.password_vault.is_none());
        assert!(state.pending.is_empty());
        assert!(state.usage_seconds.is_empty());
        assert!(state.time_anchor.is_none());
    }
}

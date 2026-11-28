//! One authenticated activation request; no paths, shell, removal or timer override.
#[path = "../access.rs"]
#[allow(dead_code)]
mod access;
use offgrid_client::removal::{self, RemovalRequest};
use std::io::{self, Read};
fn activation_request(raw: &[u8]) -> Result<RemovalRequest, String> {
    if raw.len() > 4096 {
        return Err("Activation request is too large".into());
    }
    let request: RemovalRequest =
        serde_json::from_slice(raw).map_err(|_| "Invalid activation request")?;
    match request {
        RemovalRequest::ActivateProtection {
            delay_minutes,
            consent: true,
        } if (1..=1440).contains(&delay_minutes) => Ok(request),
        _ => Err("Only explicit protection activation with a valid delay is accepted".into()),
    }
}
fn run() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 || std::env::args_os().len() != 1 {
        return Err("Use the removal protection administrator dialog".into());
    }
    let config = access::Config::load()?;
    if std::env::var("PKEXEC_UID")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        != Some(config.desktop_uid)
    {
        return Err("The authenticated caller is not the configured desktop user".into());
    }
    let mut raw = vec![];
    io::stdin()
        .take(4097)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    let request = activation_request(&raw)?;
    let response = removal::send_admin(&request)?;
    serde_json::to_writer(io::stdout(), &response).map_err(|e| e.to_string())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("OFFGRID: {e}");
        std::process::exit(1);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn admin_helper_accepts_only_bounded_consented_activation() {
        for delay in [1, 125, 1440] {
            assert!(activation_request(
                format!(
                    r#"{{"action":"activate_protection","delay_minutes":{delay},"consent":true}}"#
                )
                .as_bytes()
            )
            .is_ok());
        }
        for raw in [
            r#"{"action":"request_removal"}"#,
            r#"{"action":"status"}"#,
            r#"{"action":"activate_protection","delay_minutes":0,"consent":true}"#,
            r#"{"action":"activate_protection","delay_minutes":1441,"consent":true}"#,
            r#"{"action":"activate_protection","delay_minutes":125,"consent":false}"#,
            r#"{"action":"activate_protection","delay_minutes":125,"consent":true,"command":"id"}"#,
        ] {
            assert!(activation_request(raw.as_bytes()).is_err());
        }
        assert!(activation_request(&vec![b' '; 4097]).is_err());
    }
}

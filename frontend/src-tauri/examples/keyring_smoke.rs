//! Native password bridge fixture. No user vault, GUI, or administrator helper.
#[allow(dead_code)]
#[path = "../src/ipc.rs"]
mod ipc;
fn main() {
    if std::env::var("OFFGRID_KEYRING_SMOKE").as_deref() != Ok("1")
        || std::env::var("OFFGRID_DISABLE_ENFORCEMENT").as_deref() != Ok("1")
        || !std::env::var("OFFGRID_STATE_DIR").is_ok_and(|v| v.starts_with("/tmp/"))
        || unsafe { libc::geteuid() } == 0
    {
        std::process::exit(2);
    }
    let action = std::env::args().nth(1).unwrap_or_default();
    let request = match action.as_str() {
        "store" => {
            serde_json::json!({"action":"store","entries":[{"title":"Native fixture","password":"private fixture credential 2026"}],"unlock_delay_minutes":1})
        }
        "adopt" => {
            serde_json::json!({"action":"adopt","master_password":"private fixture legacy master 2026"})
        }
        "read" => serde_json::json!({"action":"read"}),
        _ => std::process::exit(2),
    };
    let result = tauri::async_runtime::block_on(ipc::offgrid_password_request(request));
    match result {
        Ok(value) if value["ok"] == true => {
            if action == "read" {
                assert_eq!(
                    value["data"]["revealed_passwords"][0]["password"],
                    "private fixture credential 2026"
                );
            } else {
                assert_eq!(value["data"]["policy"]["password_handler"]["enabled"], true);
                assert!(value["data"]["password_keyring_id"].as_str().is_some());
                assert!(value["data"].get("revealed_passwords").is_none());
            }
            println!("native password bridge passed");
        }
        _ => {
            eprintln!("native password bridge refused operation");
            std::process::exit(1);
        }
    }
}

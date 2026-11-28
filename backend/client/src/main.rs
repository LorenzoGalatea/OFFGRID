fn run() -> Result<(), String> {
    let input = std::env::args()
        .nth(1)
        .unwrap_or_else(|| r#"{"action":"snapshot"}"#.into());
    let request = serde_json::from_str::<offgrid_core::Request>(&input)
        .map_err(|_| "Invalid JSON request.".to_string())?;
    let result = offgrid_client::send(&request)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
    );
    if result.get("ok").and_then(serde_json::Value::as_bool) == Some(true) {
        Ok(())
    } else {
        Err("The service rejected the request.".into())
    }
}
fn main() {
    if let Err(e) = run() {
        eprintln!("OFFGRID: {e}");
        std::process::exit(1);
    }
}

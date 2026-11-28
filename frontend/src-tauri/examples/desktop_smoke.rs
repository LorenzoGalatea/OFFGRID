//! Real WebKitGTK smoke test, isolated from the production executable.
//! Run via qa/run-desktop-smoke.sh, with its disposable service state.
#[path = "../src/ipc.rs"]
mod ipc;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tauri::{webview::PageLoadEvent, Manager};

// This optional fixture argument exists only in the QA executable. Production
// IPC has no way to inject time, and the temporary service keeps enforcement off.
static TIME_OUTAGE: AtomicBool = AtomicBool::new(false);
#[tauri::command(rename = "offgrid_request")]
async fn qa_offgrid_request(
    request: offgrid_core::Request,
    simulate_time_outage: Option<bool>,
) -> Result<serde_json::Value, String> {
    if let Some(value) = simulate_time_outage {
        if !matches!(request, offgrid_core::Request::Snapshot {}) {
            return Err("QA fixture requires snapshot".into());
        }
        TIME_OUTAGE.store(value, Ordering::SeqCst);
    }
    let snapshot_request = matches!(request, offgrid_core::Request::Snapshot {});
    let mut response = ipc::offgrid_request(request).await?;
    if snapshot_request && TIME_OUTAGE.load(Ordering::SeqCst) && response["ok"] == true {
        response["data"]["policy"]["evening"]["enabled"] = serde_json::json!(true);
        let zone = response["data"]["policy"]["evening"]["timezone"]
            .as_str()
            .unwrap_or("Etc/UTC")
            .to_owned();
        response["data"]["verified_time"] = serde_json::json!({"status":"unavailable","timezone":zone,"unix_seconds":null,"minute":null,"last_sync_age_seconds":null,"message":"Offline QA fixture"});
    }
    Ok(response)
}

fn main() {
    if std::env::var_os("OFFGRID_DESKTOP_SMOKE").as_deref() != Some(std::ffi::OsStr::new("1")) {
        eprintln!("Avviare con qa/run-desktop-smoke.sh e dati temporanei.");
        std::process::exit(2);
    }
    let mut context = tauri::generate_context!();
    let config = context
        .config_mut()
        .app
        .windows
        .first_mut()
        .expect("Main window configuration");
    config.create = false;
    let config = config.clone();
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            qa_offgrid_request,
            ipc::offgrid_password_request,
            ipc::offgrid_removal_request
        ])
        .setup(move |app| {
            let completed = Arc::new(AtomicBool::new(false));
            let timeout_done = completed.clone();
            let timeout_app = app.handle().clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(30));
                if !timeout_done.load(Ordering::SeqCst) {
                    eprintln!("DESKTOP_SMOKE FAIL: timeout della finestra o del bridge");
                    timeout_app.exit(1);
                }
            });
            let report_app = app.handle().clone();
            let first_load = AtomicBool::new(true);
            let window = tauri::WebviewWindowBuilder::from_config(app, &config)?
                .on_navigation(move |url| {
                    if url.scheme() != "offgrid-smoke" {
                        return true;
                    }
                    let pass = url.host_str() == Some("pass");
                    let detail = url
                        .query_pairs()
                        .find(|(key, _)| key == "detail")
                        .map(|(_, value)| value.into_owned())
                        .unwrap_or_default();
                    eprintln!(
                        "DESKTOP_SMOKE {}: {}",
                        if pass { "PASS" } else { "FAIL" },
                        detail
                    );
                    completed.store(true, Ordering::SeqCst);
                    report_app.exit(if pass { 0 } else { 1 });
                    false
                })
                .on_page_load(move |window, payload| {
                    if payload.event() == PageLoadEvent::Finished
                        && first_load.swap(false, Ordering::SeqCst)
                    {
                        if let Err(error) =
                            window.eval(include_str!("../../../qa/desktop-smoke.js"))
                        {
                            eprintln!("DESKTOP_SMOKE FAIL: {error}");
                            window.app_handle().exit(1);
                        }
                    }
                })
                .build()?;
            if !window.is_visible()? {
                return Err("Finestra non visibile".into());
            }
            Ok(())
        })
        .run(context)
        .expect("Avvio dello smoke test desktop fallito");
}

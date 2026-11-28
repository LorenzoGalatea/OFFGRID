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

// Only this QA executable can simulate removal; production never uses this fixture.
static ENABLED: AtomicBool = AtomicBool::new(false);
#[tauri::command(rename = "offgrid_removal_request")]
async fn qa_removal_request(request: offgrid_client::removal::RemovalRequest) -> Result<serde_json::Value,String> {
    use offgrid_client::removal::RemovalRequest;
    tauri::async_runtime::spawn_blocking(move || {
        let mut delay=None;
        match request {
            RemovalRequest::Status{}=>std::thread::sleep(Duration::from_millis(900)),
            RemovalRequest::ActivateProtection{delay_minutes,consent:true} if delay_minutes==65=>{ENABLED.store(true,Ordering::SeqCst);delay=Some(delay_minutes);},
            _=>return Err("Unexpected QA action".into()),
        }
        let enabled=ENABLED.load(Ordering::SeqCst);
        Ok(serde_json::json!({"ok":true,"data":{"installed":true,"installed_protection_complete":true,"protection_enabled":enabled,"phase":if enabled{"protected"}else{"unprotected"},"remaining_seconds":0,"delay_minutes":if enabled{delay.or(Some(65))}else{None}}}))
    }).await.map_err(|e|e.to_string())?
}

fn main() {
    if unsafe {libc::geteuid()}==0 || std::env::var("OFFGRID_DISABLE_ENFORCEMENT").as_deref()!=Ok("1") || !std::env::var("OFFGRID_STATE_DIR").is_ok_and(|s|s.starts_with("/tmp/")){std::process::exit(2);}
    if std::env::var_os("OFFGRID_REMOVAL_UI_SMOKE").as_deref() != Some(std::ffi::OsStr::new("1")) {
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
            ipc::offgrid_request,
            ipc::offgrid_password_request,
            qa_removal_request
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
                            window.eval(include_str!("../../../qa/removal-ui-smoke.js"))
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

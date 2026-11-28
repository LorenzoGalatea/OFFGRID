mod ipc;

const INSTALLED_DESKTOP: &str = "/usr/libexec/offgrid/integrity-os";

fn watch_package_removal(app: tauri::AppHandle) {
    use std::{fs, io::ErrorKind, path::Path, process::Command, thread, time::Duration};

    if !std::env::current_exe().is_ok_and(|path| path == Path::new(INSTALLED_DESKTOP)) {
        return;
    }
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(2));
        if !fs::symlink_metadata(INSTALLED_DESKTOP)
            .is_err_and(|error| error.kind() == ErrorKind::NotFound)
        {
            continue;
        }
        // Dpkg removes the executable before postrm finishes. Wait until it
        // records a completed removal, including a removal followed by purge.
        let package = Command::new("/usr/bin/dpkg-query")
            .args(["--show", "--showformat=${db:Status-Status}", "offgrid"])
            .output();
        if package.is_ok_and(|result| {
            (result.status.success()
                && matches!(result.stdout.as_slice(), b"config-files" | b"not-installed"))
                || (result.status.code() == Some(1) && result.stdout.is_empty())
        }) {
            app.exit(0);
            break;
        }
    });
}

fn main() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("Open OFFGRID as the desktop user; only its service runs as root.");
        std::process::exit(1);
    }
    unsafe {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &limit);
    }
    tauri::Builder::default()
        .setup(|app| {
            watch_package_removal(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            ipc::offgrid_request,
            ipc::offgrid_password_request,
            ipc::offgrid_removal_request
        ])
        .run(tauri::generate_context!())
        .expect("Unable to start OFFGRID");
}

fn main() {
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "offgrid_request",
            "offgrid_removal_request",
            "offgrid_password_request",
        ]),
    ))
    .expect("Tauri build configuration failed");
}

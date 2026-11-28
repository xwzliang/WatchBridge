fn main() {
    #[cfg(target_os = "macos")]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rerun-if-changed=src/renewal/startup/macos.m");
        cc::Build::new()
            .file("src/renewal/startup/macos.m")
            .flag("-fobjc-arc")
            .compile("watchbridge_macos_login");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=ServiceManagement");
    }
    tauri_build::build()
}

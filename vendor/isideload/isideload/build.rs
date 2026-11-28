fn main() {
    println!("cargo:rerun-if-changed=src/anisette/macos.m");
    #[cfg(target_os = "macos")]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        cc::Build::new()
            .file("src/anisette/macos.m")
            .flag("-fobjc-arc")
            .compile("watchbridge_macos_anisette");
        println!("cargo:rustc-link-lib=framework=Foundation");
    }
}

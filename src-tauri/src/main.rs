// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    #[cfg(target_os = "linux")]
    {
        use std::env;
        if env::var_os("__NV_DISABLE_EXPLICIT_SYNC").is_none() {
            unsafe {
                env::set_var("__NV_DISABLE_EXPLICIT_SYNC", "1");
            }
        }
    }

    // To be quite honest, I have no idea how ring has made its way into the dependency tree in some cases.
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("Failed to install rustls crypto provider");
    isideload::init().expect("Failed to initialize error reporting");
    #[cfg(target_os = "macos")]
    if let Some(status) = iloader_lib::run_ipa_cli(std::env::args_os().skip(1)) {
        std::process::exit(if status { 0 } else { 1 });
    }
    #[cfg(target_os = "macos")]
    if let Some(status) = iloader_lib::check_saved_watch_cli(std::env::args_os().skip(1)) {
        std::process::exit(if status { 0 } else { 1 });
    }
    iloader_lib::run()
}

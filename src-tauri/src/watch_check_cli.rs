//! A terminal entry point for the same saved-trust check the desktop app uses.
use std::{
    ffi::{OsStr, OsString},
    path::Path,
};

use security_framework::os::macos::keychain::SecKeychain;
use serde::Serialize;

use crate::{
    error::AppError,
    install_lock::InstallLease,
    manual_wifi::Problem,
    watch_setup::{SavedWatchConnectionError, connect_saved_watch},
};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
enum Blocker {
    InvalidArguments,
    AppDataUnavailable,
    WatchBridgeBusy,
    KeychainUnavailable,
    PhoneConnectionFailed,
    CompanionServiceUnavailable,
    CompanionRegistryUnavailable,
    NoWatchInRegistry,
    MultipleWatchesInRegistry,
    DeviceLocked,
    PairedWatchUnavailable,
    SavedWatchTrustMissing,
    WatchSessionUnavailable,
    WatchDeveloperModeDisabled,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ResultReport {
    schema: u8,
    watch_connection_verified: bool,
    watch_developer_mode: Option<bool>,
    blocker: Option<Blocker>,
    phone_problem: Option<Problem>,
}

impl ResultReport {
    fn blocked(blocker: Blocker) -> Self {
        Self {
            schema: 1,
            watch_connection_verified: false,
            watch_developer_mode: None,
            blocker: Some(blocker),
            phone_problem: None,
        }
    }

    fn connected(developer_mode: bool) -> Self {
        Self {
            schema: 1,
            watch_connection_verified: true,
            watch_developer_mode: Some(developer_mode),
            blocker: (!developer_mode).then_some(Blocker::WatchDeveloperModeDisabled),
            phone_problem: None,
        }
    }

    fn failed(error: SavedWatchConnectionError) -> Self {
        match error {
            SavedWatchConnectionError::Phone(reason) => Self {
                phone_problem: Some(reason),
                ..Self::blocked(Blocker::PhoneConnectionFailed)
            },
            SavedWatchConnectionError::Registry(error) => Self::blocked(registry_blocker(error)),
            SavedWatchConnectionError::Keychain(_) => Self::blocked(Blocker::KeychainUnavailable),
            SavedWatchConnectionError::MissingTrust => Self::blocked(Blocker::SavedWatchTrustMissing),
            SavedWatchConnectionError::Receiver(_) => Self::blocked(Blocker::WatchSessionUnavailable),
        }
    }
}

fn registry_blocker(error: AppError) -> Blocker {
    let AppError::Misc(code) = error else {
        return Blocker::PairedWatchUnavailable;
    };
    match code.as_str() {
        "err.watch_pair_connect" => Blocker::CompanionServiceUnavailable,
        "err.watch_registry_read" => Blocker::CompanionRegistryUnavailable,
        "err.watch_none_paired" => Blocker::NoWatchInRegistry,
        "err.watch_multiple" => Blocker::MultipleWatchesInRegistry,
        "err.watch_locked" => Blocker::DeviceLocked,
        _ => Blocker::PairedWatchUnavailable,
    }
}

fn check(arguments: Vec<OsString>) -> ResultReport {
    let [identifier, app_data] = arguments.as_slice() else {
        return ResultReport::blocked(Blocker::InvalidArguments);
    };
    let Some(identifier) = identifier.to_str().filter(|id| {
        (20..=64).contains(&id.len())
            && id.bytes().all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
    }) else {
        return ResultReport::blocked(Blocker::InvalidArguments);
    };
    let app_data = Path::new(app_data);
    if !app_data.is_dir() {
        return ResultReport::blocked(Blocker::AppDataUnavailable);
    }
    let Ok(_lease) = InstallLease::acquire(app_data) else {
        return ResultReport::blocked(Blocker::WatchBridgeBusy);
    };
    let Ok(_keychain) = SecKeychain::disable_user_interaction() else {
        return ResultReport::blocked(Blocker::KeychainUnavailable);
    };
    match tauri::async_runtime::block_on(connect_saved_watch(identifier, None)) {
        Ok(watch) => ResultReport::connected(watch.status.developer_mode),
        Err(error) => ResultReport::failed(error),
    }
}

/// Returns None for ordinary desktop launches and true for a Watch ready to install.
pub fn run(mut arguments: impl Iterator<Item = OsString>) -> Option<bool> {
    if arguments.next().as_deref() != Some(OsStr::new("--check-saved-watch")) {
        return None;
    }
    let report = check(arguments.collect());
    println!("{}", serde_json::to_string(&report).expect("could not encode Watch status"));
    Some(report.blocker.is_none())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_phone_and_watch_obstacles_without_native_error_details() {
        let phone = ResultReport::failed(SavedWatchConnectionError::Phone(Problem::DeviceLocked));
        let watch = ResultReport::failed(SavedWatchConnectionError::Keychain(
            AppError::Misc("private native detail".into()),
        ));
        let phone = serde_json::to_value(phone).unwrap();
        let watch = serde_json::to_value(watch).unwrap();
        assert_eq!(phone["phoneProblem"], "deviceLocked");
        assert_eq!(watch["blocker"], "keychainUnavailable");
        assert!(!watch.to_string().contains("private"));
    }

    #[test]
    fn distinguishes_authenticated_watch_with_developer_mode_disabled() {
        let report = ResultReport::connected(false);
        assert!(report.watch_connection_verified);
        assert_eq!(report.watch_developer_mode, Some(false));
        assert!(matches!(report.blocker, Some(Blocker::WatchDeveloperModeDisabled)));
        assert!(ResultReport::connected(true).blocker.is_none());
    }

    #[test]
    fn reports_known_registry_failures_without_echoing_unknown_strings() {
        for (native, expected) in [
            ("err.watch_pair_connect", "companionServiceUnavailable"),
            ("err.watch_registry_read", "companionRegistryUnavailable"),
            ("err.watch_none_paired", "noWatchInRegistry"),
            ("untrusted detail", "pairedWatchUnavailable"),
        ] {
            let report = ResultReport::failed(SavedWatchConnectionError::Registry(
                AppError::Misc(native.into()),
            ));
            assert_eq!(serde_json::to_value(report).unwrap()["blocker"], expected);
        }
    }

    #[test]
    fn rejects_bad_identifiers_before_opening_a_connection() {
        let report = check(vec!["invalid-device".into(), "/tmp".into()]);
        assert!(matches!(report.blocker, Some(Blocker::InvalidArguments)));
    }
}

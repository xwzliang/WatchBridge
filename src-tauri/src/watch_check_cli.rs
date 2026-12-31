//! A terminal entry point for the same saved-trust check the desktop app uses.
use std::{
    ffi::{OsStr, OsString},
    path::Path,
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use idevice::{
    lockdown::LockdownClient,
    provider::{IdeviceProvider, UsbmuxdProvider},
    usbmuxd::{Connection, UsbmuxdAddr, UsbmuxdDevice},
};
use isideload::sideload::{
    bundle::{Bundle, verify_required_watch_entitlement},
    lockdown_tls::start_pinned_lockdown_session,
    watch_install::{SavedWatchStage, install_saved_watch_apps},
};
use security_framework::os::macos::keychain::SecKeychain;
use serde::Serialize;

use crate::{
    error::AppError,
    install_lock::InstallLease,
    manual_wifi::{self, Problem},
    renewal::live::validate_profile,
    watch_setup::{
        Action, SavedWatchConnectionError, WatchSessions, authenticate_saved_watch,
        connect_saved_watch, connect_watch_for_renewal, connect_wifi_watch_for_renewal, prepare_usb_watch,
    },
};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
enum Blocker {
    InvalidArguments,
    AppDataUnavailable,
    WatchBridgeBusy,
    KeychainUnavailable,
    PhoneConnectionFailed,
    UsbPhoneUnavailable,
    UsbPhoneUnverified,
    WatchTrustPending,
    WatchTrustDenied,
    WatchPairingTimedOut,
    WatchPairingFailed,
    CompanionServiceUnavailable,
    CompanionRegistryUnavailable,
    NoWatchInRegistry,
    MultipleWatchesInRegistry,
    DeviceLocked,
    PairedWatchUnavailable,
    SavedWatchTrustMissing,
    SavedWatchTrustUnverified,
    WatchSessionUnavailable,
    WatchDeveloperModeDisabled,
    SignedWatchAppInvalid,
    WatchInstallFailed,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ResultReport {
    schema: u8,
    watch_connection_verified: bool,
    watch_developer_mode: Option<bool>,
    blocker: Option<Blocker>,
    phone_problem: Option<Problem>,
    watch_stage: Option<&'static str>,
    transport: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    watch_app_installed: Option<bool>,
}

impl ResultReport {
    fn blocked(blocker: Blocker) -> Self {
        Self {
            schema: 1,
            watch_connection_verified: false,
            watch_developer_mode: None,
            blocker: Some(blocker),
            phone_problem: None,
            watch_stage: None,
            transport: None,
            watch_app_installed: None,
        }
    }

    fn connected(developer_mode: bool) -> Self {
        Self {
            schema: 1,
            watch_connection_verified: true,
            watch_developer_mode: Some(developer_mode),
            blocker: (!developer_mode).then_some(Blocker::WatchDeveloperModeDisabled),
            phone_problem: None,
            watch_stage: None,
            transport: None,
            watch_app_installed: None,
        }
    }

    fn failed(error: SavedWatchConnectionError) -> Self {
        match error {
            SavedWatchConnectionError::Phone(reason) => Self {
                phone_problem: Some(reason),
                ..Self::blocked(Blocker::PhoneConnectionFailed)
            },
            SavedWatchConnectionError::Registry(error) => Self {
                watch_stage: Some(SavedWatchStage::Registry.code()),
                ..Self::blocked(watch_blocker(error))
            },
            SavedWatchConnectionError::Keychain(_) => Self::blocked(Blocker::KeychainUnavailable),
            SavedWatchConnectionError::MissingTrust => Self::blocked(Blocker::SavedWatchTrustMissing),
            SavedWatchConnectionError::Receiver(error) => {
                let watch_stage = error.iter_reports().find_map(|cause| {
                    cause.downcast_current_context::<SavedWatchStage>().map(|stage| stage.code())
                });
                let blocker = watch_blocker(SavedWatchConnectionError::Receiver(error).into());
                Self { watch_stage, ..Self::blocked(blocker) }
            }
        }
    }
}

fn watch_blocker(error: AppError) -> Blocker {
    let AppError::Misc(code) = error else {
        return Blocker::PairedWatchUnavailable;
    };
    match code.as_str() {
        "err.watch_pair_connect" => Blocker::CompanionServiceUnavailable,
        "err.watch_registry_read" => Blocker::CompanionRegistryUnavailable,
        "err.watch_none_paired" => Blocker::NoWatchInRegistry,
        "err.watch_multiple" => Blocker::MultipleWatchesInRegistry,
        "err.watch_locked" => Blocker::DeviceLocked,
        "err.watch_pair_incomplete" => Blocker::WatchTrustPending,
        "err.watch_pair_timeout" => Blocker::WatchPairingTimedOut,
        "err.watch_pair_failed" => Blocker::WatchPairingFailed,
        "err.watch_pair_denied" | "err.watch_denied_retry" => Blocker::WatchTrustDenied,
        "err.watch_local_pairing_storage" => Blocker::KeychainUnavailable,
        "err.watch_trust_lost" | "err.watch_verify_saved_key" => Blocker::SavedWatchTrustUnverified,
        "err.watch_session_unavailable" | "err.watch_service_timeout" | "err.watch_forward_unsupported"
        | "err.watch_dev_mode_read" => Blocker::WatchSessionUnavailable,
        _ => Blocker::PairedWatchUnavailable,
    }
}

#[derive(Clone, Copy)]
enum Operation {
    CheckWifi,
    CheckUsb,
    CheckRenewal { wifi_only: bool },
    PairUsb,
    RepairUsb,
}

fn exact_usb_phone<'a>(devices: &'a [UsbmuxdDevice], identifier: &str) -> Option<&'a UsbmuxdDevice> {
    let mut matches = devices.iter().filter(|device| {
        device.udid == identifier && device.connection_type == Connection::Usb
    });
    let phone = matches.next()?;
    matches.next().is_none().then_some(phone)
}

async fn verified_usb_phone(identifier: &str) -> Result<(UsbmuxdProvider, LockdownClient), Blocker> {
    let address = UsbmuxdAddr::default();
    let mut daemon = address.connect(0).await.map_err(|_| Blocker::UsbPhoneUnavailable)?;
    let devices = daemon.get_devices().await.map_err(|_| Blocker::UsbPhoneUnavailable)?;
    let phone = exact_usb_phone(&devices, identifier).ok_or(Blocker::UsbPhoneUnavailable)?;
    let provider = phone.to_provider(address, "WatchBridge");
    let pairing = provider.get_pairing_file().await.map_err(|_| Blocker::UsbPhoneUnverified)?;
    let connection = provider.connect(62078).await.map_err(|_| Blocker::UsbPhoneUnavailable)?;
    let mut lockdown = start_pinned_lockdown_session(connection, &pairing)
        .await
        .map_err(|_| Blocker::UsbPhoneUnverified)?;
    let identity = lockdown.get_value(Some("UniqueDeviceID"), None)
        .await
        .map_err(|_| Blocker::UsbPhoneUnverified)?;
    if identity.as_string() != Some(identifier) {
        return Err(Blocker::UsbPhoneUnverified);
    }
    Ok((provider, lockdown))
}

async fn run_operation(
    operation: Operation,
    identifier: &str,
    expected_watch: Option<&str>,
) -> ResultReport {
    if let Operation::CheckRenewal { wifi_only } = operation {
        let checked = if wifi_only {
            connect_wifi_watch_for_renewal(identifier, expected_watch).await
        } else {
            connect_watch_for_renewal(identifier, expected_watch).await
        };
        return match checked {
            Ok(watch) => ResultReport {
                transport: Some(watch.phone.transport.label()),
                ..ResultReport::connected(watch.status.developer_mode)
            },
            Err(error) => ResultReport::failed(error),
        };
    }
    if let Operation::CheckWifi = operation {
        return match connect_saved_watch(identifier, None).await {
            Ok(watch) => ResultReport {
                transport: Some(watch.phone.transport.label()),
                ..ResultReport::connected(watch.status.developer_mode)
            },
            Err(error) => ResultReport::failed(error),
        };
    }
    let (provider, _lockdown) = match tokio::time::timeout(Duration::from_secs(15), verified_usb_phone(identifier)).await {
        Ok(Ok(phone)) => phone,
        Ok(Err(blocker)) => return ResultReport::blocked(blocker),
        Err(_) => return ResultReport::blocked(Blocker::UsbPhoneUnavailable),
    };
    if matches!(operation, Operation::PairUsb | Operation::RepairUsb) {
        let action = if matches!(operation, Operation::RepairUsb) {
            Action::RepairSavedTrust
        } else {
            Action::Pair
        };
        return match prepare_usb_watch(&provider, identifier, &WatchSessions::default(), action, true).await {
            Ok(watch) if watch.trust_saved => match watch.developer_mode {
                Some(mode) => ResultReport::connected(mode),
                None => ResultReport::blocked(Blocker::WatchSessionUnavailable),
            },
            Ok(_) => ResultReport::blocked(Blocker::SavedWatchTrustMissing),
            Err(error) => ResultReport::blocked(watch_blocker(error)),
        };
    }
    match authenticate_saved_watch(&provider, identifier, None).await {
        Ok((_, _, watch)) => ResultReport::connected(watch.developer_mode),
        Err(error) => ResultReport::failed(error),
    }
}

fn device_identifier(value: &OsStr) -> Option<&str> {
    value.to_str().filter(|id| {
        (20..=64).contains(&id.len())
            && id.bytes().all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
    })
}

fn check_arguments(operation: Operation, arguments: &[OsString]) -> Option<(&str, &Path, Option<&str>)> {
    match arguments {
        [phone, app_data] => Some((device_identifier(phone)?, Path::new(app_data), None)),
        [phone, app_data, watch] if matches!(operation, Operation::CheckRenewal { .. }) => Some((
            device_identifier(phone)?,
            Path::new(app_data),
            Some(device_identifier(watch)?),
        )),
        _ => None,
    }
}

fn check(operation: Operation, arguments: Vec<OsString>) -> ResultReport {
    let Some((identifier, app_data, expected_watch)) = check_arguments(operation, &arguments) else {
        return ResultReport::blocked(Blocker::InvalidArguments);
    };
    if !app_data.is_dir() {
        return ResultReport::blocked(Blocker::AppDataUnavailable);
    }
    let Ok(_lease) = InstallLease::acquire(app_data) else {
        return ResultReport::blocked(Blocker::WatchBridgeBusy);
    };
    let _keychain = if matches!(operation, Operation::CheckRenewal { .. }) {
        // Renewal disables prompts within the shared item lock.
        None
    } else {
        let Ok(keychain) = SecKeychain::disable_user_interaction() else {
            return ResultReport::blocked(Blocker::KeychainUnavailable);
        };
        Some(keychain)
    };
    crate::secure_storage::configure_vault(app_data, false);
    tauri::async_runtime::block_on(run_operation(operation, identifier, expected_watch))
}

fn embedded_companion(host: &Bundle) -> Option<&Bundle> {
    let [watch] = host.watch_apps() else {
        return None;
    };
    let host_id = host.bundle_identifier()?;
    let watch_id = watch.bundle_identifier()?;
    let companion_id = watch.app_info.get("WKCompanionAppBundleIdentifier")?.as_string()?;
    let is_watch = watch.app_info.get("WKApplication").and_then(plist::Value::as_boolean) == Some(true);
    (companion_id == host_id && is_watch && watch_id.strip_prefix(host_id).is_some_and(|suffix| suffix.starts_with('.')))
        .then_some(watch)
}

fn read_profile(app: &Bundle) -> Option<apple_codesign::ProvisioningProfile> {
    let bytes = std::fs::read(app.bundle_dir.join("embedded.mobileprovision")).ok()?;
    apple_codesign::ProvisioningProfile::parse(&bytes).ok()
}

fn prepare_signed_companion(
    source: &Path,
    phone: &str,
    watch: &str,
) -> Option<(tempfile::TempDir, Bundle)> {
    let source = source.canonicalize().ok()?;
    if !source.is_dir() || source.extension()? != "app" {
        return None;
    }
    let scratch = tempfile::tempdir().ok()?;
    let copy = scratch.path().join(source.file_name()?);
    let copied = Command::new("/usr/bin/ditto").arg(&source).arg(&copy).output().ok()?;
    if !copied.status.success() {
        return None;
    }
    let signature = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", "--all-architectures"])
        .arg(&copy)
        .output()
        .ok()?;
    if !signature.status.success() {
        return None;
    }

    let bundle = Bundle::new(copy).ok()?;
    let companion = embedded_companion(&bundle)?;
    let host_profile = read_profile(&bundle)?;
    let watch_profile = read_profile(companion)?;
    verify_required_watch_entitlement(&companion.app_info, watch_profile.entitlements()).ok()?;
    let team = host_profile.plist().get("Entitlements")?.as_dictionary()?
        .get("com.apple.developer.team-identifier")?.as_string()?;
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
    validate_profile(host_profile.plist(), bundle.bundle_identifier()?, team, phone, now).ok()?;
    validate_profile(watch_profile.plist(), companion.bundle_identifier()?, team, watch, now).ok()?;
    Some((scratch, bundle))
}

async fn transfer_signed_companion(phone_id: &str, watch_id: &str, bundle: &Bundle) -> ResultReport {
    let phone = match manual_wifi::connect_saved_phone_usb(phone_id).await {
        Ok(phone) => phone,
        Err(Problem::NetworkDeviceUnavailable) => return ResultReport::blocked(Blocker::UsbPhoneUnavailable),
        Err(problem) => return ResultReport::failed(SavedWatchConnectionError::Phone(problem)),
    };
    let (watch_id, pairing, status) = match authenticate_saved_watch(&phone.provider, phone_id, Some(watch_id)).await {
        Ok(verified) => verified,
        Err(error) => return ResultReport::failed(error),
    };
    let mut report = ResultReport {
        transport: Some(phone.transport.label()),
        ..ResultReport::connected(status.developer_mode)
    };
    if report.blocker.is_none() {
        let installed = install_saved_watch_apps(&phone.provider, &watch_id, &pairing, bundle.watch_apps(), &|_| {}).await;
        report.watch_app_installed = Some(installed.is_ok());
        if let Err(error) = installed {
            report.watch_stage = error.iter_reports().find_map(|cause| {
                cause.downcast_current_context::<SavedWatchStage>().map(|stage| stage.code())
            });
            report.blocker = Some(Blocker::WatchInstallFailed);
        }
    }
    report
}

fn install_signed_companion(arguments: &[OsString]) -> ResultReport {
    let [phone, app_data, watch, app] = arguments else {
        return ResultReport::blocked(Blocker::InvalidArguments);
    };
    let (Some(phone), Some(watch)) = (device_identifier(phone), device_identifier(watch)) else {
        return ResultReport::blocked(Blocker::InvalidArguments);
    };
    let app_data = Path::new(app_data);
    if !app_data.is_dir() {
        return ResultReport::blocked(Blocker::AppDataUnavailable);
    }
    let Some((_scratch, bundle)) = prepare_signed_companion(Path::new(app), phone, watch) else {
        return ResultReport::blocked(Blocker::SignedWatchAppInvalid);
    };
    let Ok(_lease) = InstallLease::acquire(app_data) else {
        return ResultReport::blocked(Blocker::WatchBridgeBusy);
    };
    let Ok(_keychain) = SecKeychain::disable_user_interaction() else {
        return ResultReport::blocked(Blocker::KeychainUnavailable);
    };
    crate::secure_storage::configure_vault(app_data, false);
    tauri::async_runtime::block_on(transfer_signed_companion(phone, watch, &bundle))
}

fn saved_signing_key_available(app_data: &Path) -> bool {
    #[derive(serde::Deserialize)]
    struct SavedAccounts {
        ids: Vec<String>,
    }
    let Ok(file) = std::fs::File::open(app_data.join("data.json")) else {
        return false;
    };
    let Ok(accounts) = serde_json::from_reader::<_, SavedAccounts>(file) else {
        return false;
    };
    let [account] = accounts.ids.as_slice() else {
        return false;
    };
    crate::secure_storage::configure_vault(app_data, false);
    crate::secure_storage::grouped_signing_key_available(&account.to_lowercase()).unwrap_or(false)
}

mod xcode;

/// Returns None for ordinary desktop launches and true for a Watch ready to install.
pub fn run(mut arguments: impl Iterator<Item = OsString>) -> Option<bool> {
    let command = arguments.next()?;
    let command = command.to_str()?;
    if matches!(command, "--xcode-wifi-status" | "--xcode-wifi-install") {
        return Some(xcode::run(command, arguments.collect()));
    }
    if command == "--check-saved-signing-key" {
        let args: Vec<_> = arguments.collect();
        let available = matches!(args.as_slice(), [dir] if saved_signing_key_available(Path::new(dir)));
        println!("{}", serde_json::json!({"savedSigningKeyAvailable": available}));
        return Some(available);
    }
    if command == "--install-signed-watch-usb" {
        let report = install_signed_companion(&arguments.collect::<Vec<_>>());
        println!("{}", serde_json::to_string(&report).expect("could not encode Watch install status"));
        return Some(report.watch_app_installed == Some(true));
    }
    let mut arguments = arguments.peekable();
    let operation = match command {
        "--check-saved-watch" => Operation::CheckWifi,
        "--check-saved-watch-usb" => Operation::CheckUsb,
        "--check-paired-renewal" => Operation::CheckRenewal {
            wifi_only: arguments.next_if(|arg| arg == "--wifi-only").is_some(),
        },
        "--pair-watch-usb" => Operation::PairUsb,
        "--repair-watch-usb" => Operation::RepairUsb,
        _ => return None,
    };
    let report = check(operation, arguments.collect());
    println!("{}", serde_json::to_string(&report).expect("could not encode Watch status"));
    Some(report.blocker.is_none())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_read_only_renewal_check_accepts_an_explicit_watch_identity() {
        let phone = "00008101-0000111122223333";
        let watch = "00008201-0000444455556666";
        let mut args = [phone, "/tmp/app data", watch].map(OsString::from);
        let (selected_phone, directory, selected_watch) =
            check_arguments(Operation::CheckRenewal { wifi_only: false }, &args).unwrap();
        assert_eq!((selected_phone, directory, selected_watch), (phone, Path::new("/tmp/app data"), Some(watch)));
        assert_eq!(check_arguments(Operation::CheckRenewal { wifi_only: false }, &args[..2]).unwrap().2, None);
        assert_eq!(check_arguments(Operation::CheckRenewal { wifi_only: true }, &args).unwrap().2, Some(watch));
        for operation in [Operation::CheckUsb, Operation::CheckWifi, Operation::PairUsb, Operation::RepairUsb] {
            assert!(check_arguments(operation, &args).is_none());
        }
        args[2] = OsString::from("unverified Watch name");
        assert!(check_arguments(Operation::CheckRenewal { wifi_only: false }, &args).is_none());
    }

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
    fn saved_watch_failure_reports_the_stage_without_native_details() {
        use rootcause::prelude::*;
        let error = rootcause::report!("private device payload").context(SavedWatchStage::ForwardSocket);
        let report = ResultReport::failed(SavedWatchConnectionError::Receiver(error.into()));
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(json["watchStage"], "forwardedSocket");
        assert_eq!(json["blocker"], "watchSessionUnavailable");
        assert!(!json.to_string().contains("private device payload"));
    }

    #[test]
    fn reports_distinct_wired_watch_pairing_obstacles() {
        for (native, expected) in [
            ("err.watch_locked", "deviceLocked"),
            ("err.watch_pair_incomplete", "watchTrustPending"),
            ("err.watch_pair_denied", "watchTrustDenied"),
            ("err.watch_pair_timeout", "watchPairingTimedOut"),
            ("err.watch_pair_failed", "watchPairingFailed"),
            ("err.watch_session_unavailable", "watchSessionUnavailable"),
        ] {
            let report = ResultReport::blocked(watch_blocker(AppError::Misc(native.into())));
            let json = serde_json::to_value(report).unwrap();
            assert_eq!(json["blocker"], expected);
            assert_eq!(json["watchConnectionVerified"], false);
        }
    }

    #[test]
    fn usb_selection_requires_one_exact_wired_device() {
        let make = |identifier: &str, connection_type, device_id| UsbmuxdDevice {
            udid: identifier.into(),
            connection_type,
            device_id,
        };
        let wifi = make("phone-a", Connection::Network("192.0.2.1".parse().unwrap()), 1);
        let other = make("phone-b", Connection::Usb, 2);
        assert!(exact_usb_phone(&[wifi.clone(), other], "phone-a").is_none());
        let usb = make("phone-a", Connection::Usb, 3);
        assert_eq!(exact_usb_phone(&[wifi, usb.clone()], "phone-a").unwrap().device_id, 3);
        assert!(exact_usb_phone(&[usb.clone(), usb], "phone-a").is_none());
    }

    #[test]
    fn signed_install_rejects_invalid_arguments_and_unsigned_bundles_before_connecting() {
        let phone = "00008101-0000111122223333";
        let watch = "00008201-0000444455556666";
        let scratch = tempfile::tempdir().unwrap();
        let app = scratch.path().join("Unsigned.app");
        std::fs::create_dir(&app).unwrap();
        let args = [OsString::from(phone), scratch.path().as_os_str().into(), OsString::from(watch), app.into_os_string()];
        assert!(matches!(install_signed_companion(&args[..3]).blocker, Some(Blocker::InvalidArguments)));
        assert!(matches!(install_signed_companion(&args).blocker, Some(Blocker::SignedWatchAppInvalid)));
    }

    #[test]
    fn rejects_bad_identifiers_before_opening_a_connection() {
        for operation in [Operation::PairUsb, Operation::RepairUsb] {
            let report = check(operation, vec!["invalid-device".into(), "/tmp".into()]);
            assert!(matches!(report.blocker, Some(Blocker::InvalidArguments)));
        }
    }
}

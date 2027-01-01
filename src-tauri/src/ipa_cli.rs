//! Terminal entry point for listing connected iOS/iPadOS devices and
//! signing/installing an IPA using WatchBridge's saved credentials.
use std::{
    collections::BTreeMap,
    ffi::OsString,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use idevice::{
    lockdown::LockdownClient,
    provider::{IdeviceProvider, UsbmuxdProvider},
    usbmuxd::{Connection, UsbmuxdAddr, UsbmuxdDevice},
};
use isideload::{
    auth::apple_account::NoninteractiveLoginError,
    dev::{
        device_type::DeveloperDeviceType,
        developer_session::DeveloperSession,
        devices::DevicesApi,
        teams::TeamsApi,
    },
    sideload::{
        SideloaderBuilder,
        builder::{CertificatePolicy, MaxCertsBehavior},
        bundle::Bundle,
        cert_identity::CertificateReuseError,
        lockdown_tls::start_pinned_lockdown_session,
    },
};
use security_framework::os::macos::keychain::SecKeychain;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::{
    account::{account_builder, desktop_anisette},
    error::AppError,
    install_lock::{INSTALL_BUSY, InstallLease},
    manual_install, manual_signing,
    manual_wifi::{self, CheckReport, PhoneConnection, Problem},
    renewal::{archive, live::validate_signed_bundle, target_process},
    renewal_report::RenewalReport,
    secure_storage::{KEYRING_SERVICE, configure_vault, existing_signing_storage},
    watch_setup::{self, SavedWatchConnection, SavedWatchConnectionError},
};

#[path = "ipa_cli_xcode.rs"]
mod xcode;

const APP_IDENTIFIER: &str = "io.github.xwzliang.watchbridge-local";
const DEVICE_INSPECT_TIMEOUT: Duration = Duration::from_secs(5);
const SIGNING_TIMEOUT: Duration = Duration::from_secs(180);
const SESSION_TIMEOUT: Duration = Duration::from_secs(120);

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransportPreference {
    Auto,
    Usb,
    Wifi,
}

#[derive(Debug, PartialEq, Eq)]
struct ListArgs {
    device_class: Option<String>,
    transport: TransportPreference,
}

#[derive(Debug, PartialEq, Eq)]
struct InstallArgs {
    ipa_path: PathBuf,
    app_data: PathBuf,
    device_udid: Option<String>,
    device_name: Option<String>,
    device_class: Option<String>,
    watch_udid: Option<String>,
    include_watch: bool,
    transport: TransportPreference,
    account: Option<String>,
    team_id: Option<String>,
    close_running: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct DiscoveredDevice {
    udid: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    product_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    connection_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    network_address: Option<String>,
    #[serde(skip)]
    core_device: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ListReport {
    schema: u8,
    ok: bool,
    devices: Vec<DiscoveredDevice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    blocker: Option<Blocker>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
enum Blocker {
    InvalidArguments,
    AppDataUnavailable,
    IpaUnavailable,
    IpaInvalid,
    WatchBridgeBusy,
    KeychainUnavailable,
    SavedAccountMissing,
    MultipleSavedAccounts,
    CredentialMissing,
    MfaRequired,
    AccountSessionFailed,
    TeamSelectionRequired,
    CertificateActionRequired,
    UsbmuxdUnavailable,
    DeviceUnavailable,
    MultipleDevicesMatched,
    DeviceConnectionFailed,
    DeviceRegistrationFailed,
    WatchConnectionFailed,
    WatchDeveloperModeDisabled,
    WatchRegistrationFailed,
    SigningFailed,
    InstallFailed,
    WatchInstallFailed,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct InstallReport {
    schema: u8,
    installed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    blocker: Option<Blocker>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_udid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    transport: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bundle_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_bundle_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile_expiry: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    watch_udid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    watch_installed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    watch_bundle_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    watch_profile_expiry: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connection_problem: Option<Problem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    candidates: Option<Vec<DiscoveredDevice>>,
}

impl InstallReport {
    fn blocked(blocker: Blocker, detail: impl Into<String>) -> Self {
        Self {
            schema: 1,
            installed: false,
            blocker: Some(blocker),
            detail: Some(detail.into()),
            device_udid: None,
            device_name: None,
            device_class: None,
            transport: None,
            bundle_id: None,
            signed_bundle_id: None,
            profile_expiry: None,
            watch_udid: None,
            watch_installed: None,
            watch_bundle_id: None,
            watch_profile_expiry: None,
            connection_problem: None,
            candidates: None,
        }
    }
}

fn default_app_data_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(
        PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join(APP_IDENTIFIER),
    )
}

fn normalize_name(value: &str) -> String {
    value
        .trim()
        .replace(['\u{2018}', '\u{2019}', '\u{02BC}'], "'")
        .replace(['\u{201C}', '\u{201D}'], "\"")
        .to_lowercase()
}

fn parse_transport(value: &str) -> Result<TransportPreference, String> {
    match value.to_ascii_lowercase().as_str() {
        "auto" | "all" => Ok(TransportPreference::Auto),
        "usb" => Ok(TransportPreference::Usb),
        "wifi" | "network" => Ok(TransportPreference::Wifi),
        _ => Err(format!("Unsupported transport '{value}'. Expected auto, usb, or wifi.")),
    }
}

fn next_flag_value(args: &[OsString], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    let value = args
        .get(*index)
        .ok_or_else(|| format!("Missing value for {flag}"))?;
    value
        .to_str()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("Invalid UTF-8 or empty value for {flag}"))
}

fn next_flag_path(args: &[OsString], index: &mut usize, flag: &str) -> Result<PathBuf, String> {
    *index += 1;
    let value = args
        .get(*index)
        .ok_or_else(|| format!("Missing value for {flag}"))?;
    if value.is_empty() {
        return Err(format!("Empty path for {flag}"));
    }
    Ok(PathBuf::from(value))
}

fn parse_list_args(args: &[OsString]) -> Result<ListArgs, String> {
    let mut device_class = None;
    let mut transport = TransportPreference::Auto;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i]
            .to_str()
            .ok_or_else(|| "Invalid UTF-8 argument".to_string())?;
        match flag {
            "--device-class" => device_class = Some(next_flag_value(args, &mut i, flag)?),
            "--transport" => {
                let raw = next_flag_value(args, &mut i, flag)?;
                transport = parse_transport(&raw)?;
            }
            other => return Err(format!("Unknown option for --list-devices: {other}")),
        }
        i += 1;
    }
    Ok(ListArgs {
        device_class,
        transport,
    })
}

fn parse_install_args(args: &[OsString]) -> Result<InstallArgs, String> {
    let mut ipa_path: Option<PathBuf> = None;
    let mut app_data: Option<PathBuf> = None;
    let mut device_udid = None;
    let mut device_name = None;
    let mut device_class = None;
    let mut watch_udid = None;
    let mut include_watch = false;
    let mut transport = TransportPreference::Auto;
    let mut account = None;
    let mut team_id = None;
    let mut close_running = true;

    let mut i = 0;
    while i < args.len() {
        let Some(flag) = args[i].to_str() else {
            if ipa_path.is_none() {
                ipa_path = Some(PathBuf::from(&args[i]));
                i += 1;
                continue;
            }
            return Err("Unexpected non-UTF-8 argument".into());
        };
        match flag {
            "--ipa" => ipa_path = Some(next_flag_path(args, &mut i, flag)?),
            "--app-data" => app_data = Some(next_flag_path(args, &mut i, flag)?),
            "--device" | "--udid" => device_udid = Some(next_flag_value(args, &mut i, flag)?),
            "--device-name" => device_name = Some(next_flag_value(args, &mut i, flag)?),
            "--device-class" => device_class = Some(next_flag_value(args, &mut i, flag)?),
            "--watch" | "--watch-udid" => {
                watch_udid = Some(next_flag_value(args, &mut i, flag)?);
                include_watch = true;
            }
            "--include-watch" | "--include_watch" => include_watch = true,
            "--transport" => {
                let raw = next_flag_value(args, &mut i, flag)?;
                transport = parse_transport(&raw)?;
            }
            "--account" => account = Some(next_flag_value(args, &mut i, flag)?),
            "--team" => team_id = Some(next_flag_value(args, &mut i, flag)?),
            "--close-running" => close_running = true,
            "--no-close-running" => close_running = false,
            other if other.starts_with('-') => {
                return Err(format!("Unknown option for --install-ipa: {other}"));
            }
            _ => {
                if ipa_path.is_some() {
                    return Err("Only one IPA path may be provided".into());
                }
                ipa_path = Some(PathBuf::from(&args[i]));
            }
        }
        i += 1;
    }

    let ipa_path = ipa_path.ok_or_else(|| "Missing IPA path for --install-ipa".to_string())?;
    let app_data = app_data
        .or_else(default_app_data_dir)
        .ok_or_else(|| "Unable to determine WatchBridge app data directory; pass --app-data".to_string())?;

    Ok(InstallArgs {
        ipa_path,
        app_data,
        device_udid,
        device_name,
        device_class,
        watch_udid,
        include_watch,
        transport,
        account,
        team_id,
        close_running,
    })
}

fn device_matches_transport(device: &UsbmuxdDevice, transport: TransportPreference) -> bool {
    match transport {
        TransportPreference::Auto => true,
        TransportPreference::Usb => matches!(device.connection_type, Connection::Usb),
        TransportPreference::Wifi => matches!(device.connection_type, Connection::Network(_)),
    }
}

async fn inspect_usbmuxd_device(
    address: &UsbmuxdAddr,
    device: &UsbmuxdDevice,
) -> Option<DiscoveredDevice> {
    let mut mux = address.connect(0).await.ok()?;
    let mut pairing = mux.get_pair_record(&device.udid).await.ok()?;
    pairing.udid = Some(device.udid.clone());

    let (connection_type, network_address, connection) = match &device.connection_type {
        Connection::Usb => {
            let provider = UsbmuxdProvider {
                addr: address.clone(),
                tag: 0,
                udid: device.udid.clone(),
                device_id: device.device_id,
                label: "WatchBridge-cli".into(),
            };
            let conn = provider.connect(LockdownClient::LOCKDOWND_PORT).await.ok()?;
            ("USB".to_string(), None, conn)
        }
        Connection::Network(ip) => {
            let conn = if !matches!(ip, std::net::IpAddr::V6(v6) if v6.is_unicast_link_local()) {
                match tokio::net::TcpStream::connect((*ip, LockdownClient::LOCKDOWND_PORT)).await {
                    Ok(stream) => idevice::Idevice::new(Box::new(stream), "WatchBridge-cli"),
                    Err(_) => mux
                        .connect_to_device(device.device_id, LockdownClient::LOCKDOWND_PORT, "WatchBridge-cli")
                        .await
                        .ok()?,
                }
            } else {
                mux.connect_to_device(device.device_id, LockdownClient::LOCKDOWND_PORT, "WatchBridge-cli")
                    .await
                    .ok()?
            };
            ("Network".to_string(), Some(ip.to_string()), conn)
        }
        Connection::Unknown(_) => return None,
    };

    let mut lockdown = start_pinned_lockdown_session(connection, &pairing).await.ok()?;
    let udid = lockdown
        .get_value(Some("UniqueDeviceID"), None)
        .await
        .ok()?
        .as_string()?
        .to_owned();
    if udid != device.udid {
        return None;
    }
    let name = lockdown
        .get_value(Some("DeviceName"), None)
        .await
        .ok()?
        .as_string()?
        .to_owned();
    let device_class = lockdown
        .get_value(Some("DeviceClass"), None)
        .await
        .ok()
        .and_then(|v| v.as_string().map(str::to_owned));
    let product_type = lockdown
        .get_value(Some("ProductType"), None)
        .await
        .ok()
        .and_then(|v| v.as_string().map(str::to_owned));
    let version = lockdown
        .get_value(Some("ProductVersion"), None)
        .await
        .ok()
        .and_then(|v| v.as_string().map(str::to_owned));

    Some(DiscoveredDevice {
        udid,
        name,
        device_class,
        product_type,
        version,
        connection_type,
        network_address,
        core_device: None,
    })
}

async fn discover_devices(
    transport: TransportPreference,
    device_class: Option<&str>,
) -> Result<Vec<DiscoveredDevice>, Blocker> {
    let address = UsbmuxdAddr::default();
    let mut mux = address
        .connect(0)
        .await
        .map_err(|_| Blocker::UsbmuxdUnavailable)?;
    let raw_devices = mux
        .get_devices()
        .await
        .map_err(|_| Blocker::UsbmuxdUnavailable)?;

    let mut results = Vec::new();
    for raw in raw_devices {
        if !device_matches_transport(&raw, transport) {
            continue;
        }
        let inspected = tokio::time::timeout(
            DEVICE_INSPECT_TIMEOUT,
            inspect_usbmuxd_device(&address, &raw),
        )
        .await
        .ok()
        .flatten();
        let Some(info) = inspected else {
            continue;
        };
        if let Some(expected_class) = device_class {
            let matches = info
                .device_class
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case(expected_class));
            if !matches {
                continue;
            }
        }
        results.push(info);
    }

    if transport != TransportPreference::Usb
        && device_class.is_none_or(|class| class.eq_ignore_ascii_case("iPad"))
    {
        let known = results.iter().filter(|d| d.connection_type == "Network")
            .map(|d| d.udid.clone()).collect();
        for tablet in crate::device::coredevice::missing(known).await {
            results.push(DiscoveredDevice {
                udid: tablet.info.udid,
                name: tablet.info.name,
                device_class: Some("iPad".into()),
                product_type: tablet.product,
                version: Some(tablet.info.version),
                connection_type: tablet.info.connection_type,
                network_address: None,
                core_device: Some(tablet.identifier),
            });
        }
    }

    results.sort_by(|a, b| {
        let a_usb = a.connection_type != "USB";
        let b_usb = b.connection_type != "USB";
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.udid.cmp(&b.udid))
            .then_with(|| a_usb.cmp(&b_usb))
    });
    Ok(results)
}

fn select_target_device(
    devices: &[DiscoveredDevice],
    udid: Option<&str>,
    name: Option<&str>,
    device_class: Option<&str>,
    transport: TransportPreference,
) -> Result<DiscoveredDevice, (Blocker, String, Option<Vec<DiscoveredDevice>>)> {
    let mut filtered: Vec<DiscoveredDevice> = devices
        .iter()
        .filter(|d| {
            if let Some(expected_udid) = udid
                && d.udid != expected_udid
            {
                return false;
            }
            if let Some(expected_name) = name
                && normalize_name(&d.name) != normalize_name(expected_name)
            {
                return false;
            }
            if let Some(expected_class) = device_class
                && !d
                    .device_class
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case(expected_class))
            {
                return false;
            }
            match transport {
                TransportPreference::Auto => true,
                TransportPreference::Usb => d.connection_type == "USB",
                TransportPreference::Wifi => d.connection_type == "Network",
            }
        })
        .cloned()
        .collect();

    if filtered.is_empty() {
        return Err((
            Blocker::DeviceUnavailable,
            "No matching connected device was found.".into(),
            None,
        ));
    }

    // Group by UDID so a device connected over both USB and Wi-Fi counts as one device.
    let mut by_udid: BTreeMap<String, Vec<DiscoveredDevice>> = BTreeMap::new();
    for item in filtered.drain(..) {
        by_udid.entry(item.udid.clone()).or_default().push(item);
    }

    if by_udid.len() > 1 {
        let candidates: Vec<DiscoveredDevice> = by_udid
            .into_values()
            .map(|mut entries| {
                if let Some(pos) = entries.iter().position(|d| d.connection_type == "USB") {
                    entries.remove(pos)
                } else {
                    entries.remove(0)
                }
            })
            .collect();
        return Err((
            Blocker::MultipleDevicesMatched,
            "Multiple devices matched; specify --device <udid> or --device-name <name>.".into(),
            Some(candidates),
        ));
    }

    let mut entries = by_udid.into_values().next().unwrap();
    if let Some(pos) = entries.iter().position(|d| d.connection_type == "USB") {
        Ok(entries.remove(pos))
    } else {
        Ok(entries.remove(0))
    }
}

fn resolve_saved_account(app_data: &Path, explicit: Option<&str>) -> Result<String, (Blocker, String)> {
    if let Some(account) = explicit {
        return Ok(account.to_owned());
    }
    #[derive(serde::Deserialize)]
    struct SavedAccounts {
        #[serde(default)]
        ids: Vec<String>,
    }
    let path = app_data.join("data.json");
    let file = std::fs::File::open(&path).map_err(|_| {
        (
            Blocker::SavedAccountMissing,
            "No saved WatchBridge Apple ID found; sign in once in WatchBridge first.".into(),
        )
    })?;
    let saved: SavedAccounts = serde_json::from_reader(file).map_err(|_| {
        (
            Blocker::SavedAccountMissing,
            "Unable to parse WatchBridge saved account metadata.".into(),
        )
    })?;
    match saved.ids.as_slice() {
        [] => Err((
            Blocker::SavedAccountMissing,
            "No saved WatchBridge Apple ID found; sign in once in WatchBridge first.".into(),
        )),
        [only] => Ok(only.clone()),
        _ => Err((
            Blocker::MultipleSavedAccounts,
            "Multiple saved Apple IDs exist in WatchBridge; specify --account <email>.".into(),
        )),
    }
}

async fn acquire_install_lease(app_data: &Path) -> Result<InstallLease, Blocker> {
    for _ in 0..12 {
        match InstallLease::acquire(app_data) {
            Ok(lease) => return Ok(lease),
            Err(AppError::Misc(msg)) if msg == INSTALL_BUSY => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(_) => return Err(Blocker::WatchBridgeBusy),
        }
    }
    InstallLease::acquire(app_data).map_err(|_| Blocker::WatchBridgeBusy)
}

struct TempIpa {
    directory: PathBuf,
    ipa: PathBuf,
    extracted: PathBuf,
}

impl TempIpa {
    fn copy_from(source: &Path, strip_watch: bool) -> Result<Self, String> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_nanos();
        let name = format!(
            "watchbridge-cli-{}-{nonce}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        let directory = std::env::temp_dir().join(&name);
        let extracted = std::env::temp_dir().join(format!("{name}.ipa_extracted"));
        std::fs::create_dir(&directory).map_err(|e| e.to_string())?;
        let ipa = directory.join(format!("{name}.ipa"));
        let res = if strip_watch {
            Self::copy_without_watch(source, &ipa)
        } else {
            std::fs::copy(source, &ipa).map(|_| ()).map_err(|e| e.to_string())
        };
        if let Err(err) = res {
            let _ = std::fs::remove_dir_all(&directory);
            return Err(err);
        }
        Ok(Self {
            directory,
            ipa,
            extracted,
        })
    }

    fn copy_without_watch(source: &Path, destination: &Path) -> Result<(), String> {
        let input = std::fs::File::open(source).map_err(|e| e.to_string())?;
        let mut reader = zip::ZipArchive::new(input).map_err(|e| e.to_string())?;
        let output = std::fs::File::create(destination).map_err(|e| e.to_string())?;
        let mut writer = zip::ZipWriter::new(output);
        for index in 0..reader.len() {
            let entry = reader.by_index_raw(index).map_err(|e| e.to_string())?;
            let name = entry.name().map_err(|e| e.to_string())?;
            if name.split('/').any(|part| part == "Watch") {
                continue;
            }
            writer.raw_copy_file(entry).map_err(|e| e.to_string())?;
        }
        writer.finish().map_err(|e| e.to_string())?;
        Ok(())
    }
}

impl Drop for TempIpa {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.extracted);
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

async fn connect_selected_device(
    device: &DiscoveredDevice,
) -> Result<(PhoneConnection, &'static str), Problem> {
    if device.connection_type == "USB" {
        let conn = manual_wifi::connect_saved_phone_usb(&device.udid).await?;
        let label = conn.transport.label();
        Ok((conn, label))
    } else {
        let mut check = CheckReport::default();
        let conn = manual_wifi::connect_saved_phone_pinned(&device.udid, &mut check).await?;
        let label = conn.transport.label();
        Ok((conn, label))
    }
}

async fn connect_paired_watch(
    target: &DiscoveredDevice,
    transport: TransportPreference,
    expected_watch: Option<&str>,
) -> Result<SavedWatchConnection, SavedWatchConnectionError> {
    match transport {
        TransportPreference::Usb => {
            let phone = manual_wifi::connect_saved_phone_usb(&target.udid)
                .await
                .map_err(SavedWatchConnectionError::Phone)?;
            let (watch_id, pairing, status) =
                watch_setup::authenticate_saved_watch(&phone.provider, &target.udid, expected_watch).await?;
            Ok(SavedWatchConnection {
                phone,
                watch_id,
                pairing,
                status,
            })
        }
        TransportPreference::Wifi => {
            watch_setup::connect_wifi_watch_for_renewal(&target.udid, expected_watch).await
        }
        TransportPreference::Auto => {
            watch_setup::connect_watch_for_renewal(&target.udid, expected_watch).await
        }
    }
}

fn describe_watch_connection_error(err: &SavedWatchConnectionError) -> (Blocker, Option<Problem>, String) {
    match err {
        SavedWatchConnectionError::Phone(problem) => (
            Blocker::DeviceConnectionFailed,
            Some(*problem),
            format!("Failed to connect to paired iPhone for Watch install: {problem:?}"),
        ),
        SavedWatchConnectionError::MissingTrust => (
            Blocker::WatchConnectionFailed,
            None,
            "Saved Watch trust is missing. Pair the Watch once in WatchBridge over USB with Keychain saving enabled.".into(),
        ),
        SavedWatchConnectionError::Keychain(_) => (
            Blocker::KeychainUnavailable,
            None,
            "Unable to read saved Watch trust from macOS Keychain.".into(),
        ),
        SavedWatchConnectionError::Registry(app_err) => (
            Blocker::WatchConnectionFailed,
            None,
            format!("Unable to resolve paired Apple Watch from iPhone companion registry: {app_err}"),
        ),
        SavedWatchConnectionError::Receiver(report) => (
            Blocker::WatchConnectionFailed,
            None,
            format!("Unable to authenticate paired Apple Watch: {report}"),
        ),
    }
}

// Only retry transient failures before registration or signing. Never replay an
// installation or an Apple rejection, and never print raw authentication errors.
async fn session_step<T>(
    stage: &str,
    mut request: impl AsyncFnMut() -> Result<T, rootcause::Report>,
) -> Result<T, (Blocker, String)> {
    use manual_signing::{Cause, Stage};

    let mut retried = false;
    loop {
        let error = match request().await {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        if error.iter_reports().any(|node| {
            node.downcast_current_context::<NoninteractiveLoginError>().is_some()
        }) {
            return Err((
                Blocker::MfaRequired,
                "Apple ID requires interactive two-factor authentication; sign in again in WatchBridge.".into(),
            ));
        }
        let detail = manual_signing::classify(Stage::AccountSession, &error);
        if !retried && detail.service_code.is_none()
            && matches!(detail.cause, Cause::NetworkTimeout | Cause::NetworkConnection | Cause::RemoteUnavailable)
        {
            retried = true;
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        }
        let mut message = format!("{stage} failed ({:?}", detail.cause);
        if let Some(status) = detail.http_status {
            message.push_str(&format!(", HTTP {status}"));
        }
        if let Some(code) = detail.service_code {
            message.push_str(&format!(", Apple code {code}"));
        }
        message.push_str(").");
        return Err((Blocker::AccountSessionFailed, message));
    }
}

async fn run_install(args: InstallArgs) -> InstallReport {
    if !args.app_data.is_dir() {
        return InstallReport::blocked(
            Blocker::AppDataUnavailable,
            format!("WatchBridge app data directory not found: {}", args.app_data.display()),
        );
    }
    if !args.ipa_path.is_file() {
        return InstallReport::blocked(
            Blocker::IpaUnavailable,
            format!("IPA file not found: {}", args.ipa_path.display()),
        );
    }

    let raw_archive_id = match archive::inspect(&args.ipa_path) {
        Ok(id) => id,
        Err(_) => {
            return InstallReport::blocked(
                Blocker::IpaInvalid,
                "IPA archive is invalid or missing Payload/*.app/Info.plist.",
            );
        }
    };
    let install_watch = args.include_watch && raw_archive_id.has_watch;
    let strip_watch = !args.include_watch && raw_archive_id.has_watch;
    let original_bundle_id = raw_archive_id
        .bundles
        .iter()
        .find(|(path, _)| path.split('/').count() == 3)
        .map(|(_, id)| id.clone());

    if !strip_watch
        && let Some(original) = original_bundle_id.as_deref()
        && let Some(report) = xcode::update(&args, original, &raw_archive_id.sha256, install_watch).await
    {
        return report;
    }

    let account = match resolve_saved_account(&args.app_data, args.account.as_deref()) {
        Ok(account) => account,
        Err((blocker, detail)) => return InstallReport::blocked(blocker, detail),
    };

    let _lease = match acquire_install_lease(&args.app_data).await {
        Ok(lease) => lease,
        Err(blocker) => {
            return InstallReport::blocked(
                blocker,
                "WatchBridge is busy with another installation or renewal.",
            );
        }
    };

    let _keychain = match SecKeychain::disable_user_interaction() {
        Ok(guard) => guard,
        Err(_) => {
            return InstallReport::blocked(
                Blocker::KeychainUnavailable,
                "Unable to access the macOS Keychain non-interactively.",
            );
        }
    };
    configure_vault(&args.app_data, false);

    let effective_device_class = args
        .device_class
        .as_deref()
        .or(install_watch.then_some("iPhone"));

    let devices = match discover_devices(args.transport, effective_device_class).await {
        Ok(devices) => devices,
        Err(blocker) => {
            return InstallReport::blocked(
                blocker,
                "Failed to query usbmuxd for connected devices.",
            );
        }
    };

    let target = match select_target_device(
        &devices,
        args.device_udid.as_deref(),
        args.device_name.as_deref(),
        effective_device_class,
        args.transport,
    ) {
        Ok(target) => target,
        Err((blocker, detail, candidates)) => {
            let mut report = InstallReport::blocked(blocker, detail);
            report.candidates = candidates;
            return report;
        }
    };

    let mut report = InstallReport {
        schema: 1,
        installed: false,
        blocker: None,
        detail: None,
        device_udid: Some(target.udid.clone()),
        device_name: Some(target.name.clone()),
        device_class: target.device_class.clone(),
        transport: None,
        bundle_id: original_bundle_id,
        signed_bundle_id: None,
        profile_expiry: None,
        watch_udid: None,
        watch_installed: install_watch.then_some(false),
        watch_bundle_id: None,
        watch_profile_expiry: None,
        connection_problem: None,
        candidates: None,
    };

    let (phone, paired_watch) = if install_watch {
        let paired = match connect_paired_watch(&target, args.transport, args.watch_udid.as_deref()).await {
            Ok(paired) => paired,
            Err(err) => {
                let (blocker, problem, detail) = describe_watch_connection_error(&err);
                report.blocker = Some(blocker);
                report.connection_problem = problem;
                report.detail = Some(detail);
                return report;
            }
        };
        report.transport = Some(paired.phone.transport.label().to_owned());
        report.watch_udid = Some(paired.watch_id.clone());
        if !paired.status.developer_mode {
            report.blocker = Some(Blocker::WatchDeveloperModeDisabled);
            report.detail = Some(
                "Apple Watch Developer Mode is disabled. Enable Developer Mode on the Watch and try again.".into(),
            );
            return report;
        }
        (None, Some(paired))
    } else if target.core_device.is_some() {
        report.transport = Some("coreDeviceNetwork".into());
        (None, None)
    } else {
        let (phone, transport_label) = match connect_selected_device(&target).await {
            Ok(connected) => connected,
            Err(problem) => {
                report.blocker = Some(Blocker::DeviceConnectionFailed);
                report.connection_problem = Some(problem);
                report.detail = Some(format!("Failed to connect to target device: {problem:?}"));
                return report;
            }
        };
        report.transport = Some(transport_label.to_owned());
        (Some(phone), None)
    };
    let password = match keyring::Entry::new(KEYRING_SERVICE, &account)
        .and_then(|entry| entry.get_password())
    {
        Ok(pw) if !pw.is_empty() => Zeroizing::new(pw),
        Ok(_) | Err(keyring::Error::NoEntry) => {
            report.blocker = Some(Blocker::CredentialMissing);
            report.detail = Some("Saved Apple ID password is missing from WatchBridge vault.".into());
            return report;
        }
        Err(_) => {
            report.blocker = Some(Blocker::KeychainUnavailable);
            report.detail = Some("Unable to read saved Apple ID password from Keychain.".into());
            return report;
        }
    };

    let session_result = tokio::time::timeout(SESSION_TIMEOUT, async {
        let mut apple_account = session_step("Apple ID session setup", async || {
            let anisette = desktop_anisette("native:macos")?;
            account_builder(&account.to_lowercase(), anisette)
                // Surface throttling instead of immediately replaying ten requests.
                .err_429_retries(None)
                .build()
                .await
        }).await?;
        session_step("Saved Apple ID authentication", async || {
            apple_account.login_noninteractive(&password).await
        }).await?;
        drop(password);
        let mut dev_session = session_step("Apple Developer session", async || {
            DeveloperSession::from_account(&mut apple_account).await
        }).await?;
        let teams = session_step("Apple Developer team lookup", async || {
            dev_session.list_teams().await
        }).await?;
        let team = if let Some(requested_team) = args.team_id.as_deref() {
            teams
                .into_iter()
                .find(|t| t.team_id == requested_team)
                .ok_or_else(|| {
                    (
                        Blocker::TeamSelectionRequired,
                        format!("Requested team '{requested_team}' was not found on this Apple ID."),
                    )
                })?
        } else {
            match teams.len() {
                0 => {
                    return Err((
                        Blocker::TeamSelectionRequired,
                        "No Apple Developer teams found on this Apple ID.".to_string(),
                    ));
                }
                1 => teams.into_iter().next().unwrap(),
                _ => {
                    return Err((
                        Blocker::TeamSelectionRequired,
                        "Multiple Apple Developer teams found; specify --team <team-id>.".to_string(),
                    ));
                }
            }
        };
        let signer = SideloaderBuilder::new(dev_session, apple_account.email)
            .machine_name("iloader".into())
            .storage(existing_signing_storage())
            .max_certs_behavior(MaxCertsBehavior::Error)
            .certificate_policy(CertificatePolicy::ReuseExistingOnly)
            .build();
        Ok((signer, team))
    })
    .await;

    let (mut signer, team) = match session_result {
        Ok(Ok(ready)) => ready,
        Ok(Err((blocker, detail))) => {
            report.blocker = Some(blocker);
            report.detail = Some(detail);
            return report;
        }
        Err(_) => {
            report.blocker = Some(Blocker::AccountSessionFailed);
            report.detail = Some("Timed out authenticating saved Apple ID session.".into());
            return report;
        }
    };

    if let Err(err) = signer
        .get_dev_session()
        .ensure_device_registered(&team, &target.name, &target.udid, None::<DeveloperDeviceType>)
        .await
    {
        report.blocker = Some(Blocker::DeviceRegistrationFailed);
        report.detail = Some(format!("Failed to register target device on Apple Developer team: {err}"));
        return report;
    }

    if let Some(watch) = paired_watch.as_ref() {
        if let Err(err) = signer
            .get_dev_session()
            .ensure_device_registered(
                &team,
                &watch.status.name,
                &watch.watch_id,
                Some(DeveloperDeviceType::Watchos),
            )
            .await
        {
            report.blocker = Some(Blocker::WatchRegistrationFailed);
            report.detail = Some(format!("Failed to register paired Apple Watch on Apple Developer team: {err}"));
            return report;
        }
    }

    let prepared = match TempIpa::copy_from(&args.ipa_path, strip_watch) {
        Ok(prepared) => prepared,
        Err(err) => {
            report.blocker = Some(Blocker::IpaUnavailable);
            report.detail = Some(format!("Failed to stage temporary IPA copy: {err}"));
            return report;
        }
    };
    let archive_id = if strip_watch {
        match archive::inspect(&prepared.ipa) {
            Ok(id) => id,
            Err(_) => {
                report.blocker = Some(Blocker::IpaInvalid);
                report.detail = Some("Staged iOS-only IPA is invalid.".into());
                return report;
            }
        }
    } else {
        raw_archive_id
    };

    let sign_res = tokio::time::timeout(
        SIGNING_TIMEOUT,
        signer.sign_app(
            prepared.ipa.clone(),
            Some(team.clone()),
            false,
            None::<fn(f32) -> std::future::Ready<()>>,
        ),
    )
    .await;

    let signed_path = match sign_res {
        Ok(Ok((path, _))) => path,
        Ok(Err(err)) => {
            let needs_cert = err
                .iter_reports()
                .any(|node| node.downcast_current_context::<CertificateReuseError>().is_some());
            report.blocker = Some(if needs_cert {
                Blocker::CertificateActionRequired
            } else {
                Blocker::SigningFailed
            });
            report.detail = Some(if needs_cert {
                "Existing signing certificate could not be reused; open WatchBridge to refresh certificates.".into()
            } else {
                format!("Failed to sign IPA: {err}")
            });
            return report;
        }
        Err(_) => {
            report.blocker = Some(Blocker::SigningFailed);
            report.detail = Some("Timed out while signing IPA.".into());
            return report;
        }
    };

    struct InstallSummary {
        signed_id: Option<String>,
        iphone_expiry: Option<i64>,
        watch_bundle_id: Option<String>,
        watch_expiry: Option<i64>,
        watch_installed: Option<bool>,
    }

    let install_outcome: Result<InstallSummary, (Blocker, String)> = async {
        let bundle = Bundle::new(signed_path.clone())
            .map_err(|e| (Blocker::SigningFailed, format!("Signed bundle could not be loaded: {e}")))?;
        let watch_id = paired_watch.as_ref().map(|w| w.watch_id.as_str());
        validate_signed_bundle(
            &bundle,
            &archive_id,
            &team.team_id,
            &target.udid,
            watch_id,
            chrono::Utc::now().timestamp(),
        )
        .map_err(|e| {
            (
                Blocker::SigningFailed,
                format!("Signed provisioning profile validation failed: {e:?}"),
            )
        })?;
        if bundle.watch_apps().is_empty() == archive_id.has_watch {
            return Err((
                Blocker::SigningFailed,
                "Signed bundle Watch companion presence does not match the input IPA.".into(),
            ));
        }
        let signed_id = bundle.bundle_identifier().map(str::to_owned);
        let watch_bundle_id = bundle
            .watch_apps()
            .first()
            .and_then(|app| app.bundle_identifier())
            .map(str::to_owned);
        let mut renewal_report = RenewalReport::default();
        renewal_report.record_profiles(&bundle);

        if let Some(watch) = paired_watch.as_ref() {
            let checked = isideload::sideload::watch_install::check_saved_watch(
                &watch.phone.provider,
                &watch.watch_id,
                &watch.pairing,
            )
            .await
            .map_err(|e| (Blocker::WatchConnectionFailed, format!("Paired Apple Watch check failed before install: {e}")))?;
            if !checked.developer_mode {
                return Err((
                    Blocker::WatchDeveloperModeDisabled,
                    "Apple Watch Developer Mode is disabled.".into(),
                ));
            }
        }

        if args.close_running {
            target_process::close_running(&target.udid, &bundle);
        }
        if let Some(phone) = phone.as_ref().or_else(|| paired_watch.as_ref().map(|w| &w.phone)) {
            manual_install::install(&phone.provider, &signed_path)
                .await
                .map_err(|e| (Blocker::InstallFailed, e.to_string()))?;
        } else if let Some(identifier) = target.core_device.as_deref() {
            crate::device::coredevice::install(identifier, &target.udid, &signed_path)
                .map_err(|e| (Blocker::InstallFailed, e.to_owned()))?;
        } else {
            return Err((Blocker::DeviceConnectionFailed, "Missing device connection.".into()));
        }

        let watch_installed = if let Some(watch) = paired_watch.as_ref() {
            if args.close_running {
                for app in bundle.watch_apps() {
                    target_process::close_running(&watch.watch_id, app);
                }
            }
            isideload::sideload::watch_install::install_saved_watch_apps(
                &watch.phone.provider,
                &watch.watch_id,
                &watch.pairing,
                bundle.watch_apps(),
                &|_| {},
            )
            .await
            .map_err(|e| (Blocker::WatchInstallFailed, format!("Failed to install Watch companion app: {e}")))?;
            Some(true)
        } else {
            None
        };

        Ok(InstallSummary {
            signed_id,
            iphone_expiry: renewal_report.iphone_profile_expiry,
            watch_bundle_id,
            watch_expiry: renewal_report.watch_profile_expiry,
            watch_installed,
        })
    }
    .await;

    let _ = tokio::fs::remove_dir_all(&signed_path).await;

    match install_outcome {
        Ok(summary) => {
            report.installed = true;
            report.signed_bundle_id = summary.signed_id;
            report.profile_expiry = summary.iphone_expiry;
            report.watch_bundle_id = summary.watch_bundle_id;
            report.watch_profile_expiry = summary.watch_expiry;
            report.watch_installed = summary.watch_installed;
            report
        }
        Err((blocker, detail)) => {
            report.blocker = Some(blocker);
            report.detail = Some(detail);
            report
        }
    }
}

/// Returns None for non-IPA-CLI invocations (allowing other CLI handlers or GUI launch).
pub fn run(mut arguments: impl Iterator<Item = OsString>) -> Option<bool> {
    let command = arguments.next()?;
    let command = command.to_str()?;
    match command {
        "--list-devices" => {
            let args: Vec<_> = arguments.collect();
            let report = match parse_list_args(&args) {
                Ok(parsed) => match tauri::async_runtime::block_on(discover_devices(
                    parsed.transport,
                    parsed.device_class.as_deref(),
                )) {
                    Ok(devices) => ListReport {
                        schema: 1,
                        ok: true,
                        devices,
                        blocker: None,
                        detail: None,
                    },
                    Err(blocker) => ListReport {
                        schema: 1,
                        ok: false,
                        devices: vec![],
                        blocker: Some(blocker),
                        detail: Some("Failed to query usbmuxd for connected devices.".into()),
                    },
                },
                Err(detail) => ListReport {
                    schema: 1,
                    ok: false,
                    devices: vec![],
                    blocker: Some(Blocker::InvalidArguments),
                    detail: Some(detail),
                },
            };
            println!(
                "{}",
                serde_json::to_string(&report).expect("could not encode device list report")
            );
            Some(report.ok)
        }
        "--install-ipa" => {
            let args: Vec<_> = arguments.collect();
            let report = match parse_install_args(&args) {
                Ok(parsed) => tauri::async_runtime::block_on(run_install(parsed)),
                Err(detail) => InstallReport::blocked(Blocker::InvalidArguments, detail),
            };
            println!(
                "{}",
                serde_json::to_string(&report).expect("could not encode IPA install report")
            );
            Some(report.installed)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http_error(status: u16) -> rootcause::Report {
        let response = tauri::http::Response::builder().status(status).body("").unwrap();
        rootcause::report!(reqwest::Response::from(response).error_for_status().unwrap_err()).into()
    }

    #[tokio::test]
    async fn session_retries_only_the_transient_step_once() {
        let mut attempts = 0;
        let result = session_step("Developer session", async || {
            attempts += 1;
            if attempts == 1 { Err(http_error(503)) } else { Ok(42) }
        }).await;
        assert_eq!(result, Ok(42));
        assert_eq!(attempts, 2);

        let mut attempts = 0;
        let error = session_step::<()>("Developer session", async || {
            attempts += 1;
            Err(http_error(502))
        }).await.unwrap_err();
        assert_eq!(attempts, 2);
        assert!(error.1.contains("HTTP 502"));
    }

    #[tokio::test]
    async fn session_never_replays_rejections_or_exposes_apple_messages() {
        for (error, blocker, expected) in [
            (http_error(429), Blocker::AccountSessionFailed, "HTTP 429"),
            (http_error(403), Blocker::AccountSessionFailed, "HTTP 403"),
            (rootcause::report!(isideload::SideloadError::AuthWithMessage(-20209, "SECRET".into())).into(),
                Blocker::AccountSessionFailed, "Apple code -20209"),
            (rootcause::report!(NoninteractiveLoginError).into(), Blocker::MfaRequired, "two-factor"),
        ] {
            let mut once = Some(error);
            let (kind, message) = session_step::<()>("Sign-in", async || {
                Err(once.take().expect("unexpected second request"))
            }).await.unwrap_err();
            assert_eq!(kind, blocker);
            assert!(message.contains(expected));
            assert!(!message.contains("SECRET"));
        }
    }

    fn make_device(udid: &str, name: &str, class: &str, conn: &str) -> DiscoveredDevice {
        DiscoveredDevice {
            udid: udid.into(),
            name: name.into(),
            device_class: Some(class.into()),
            product_type: None,
            version: Some("18.0".into()),
            connection_type: conn.into(),
            network_address: (conn == "Network").then(|| "192.168.1.50".into()),
            core_device: None,
        }
    }

    #[test]
    fn selects_ipad_by_class_and_prefers_usb_over_wifi() {
        let devices = vec![
            make_device("iphone-1", "My iPhone", "iPhone", "USB"),
            make_device("ipad-1", "Broliang\u{2019}s iPad Mini", "iPad", "Network"),
            make_device("ipad-1", "Broliang\u{2019}s iPad Mini", "iPad", "USB"),
        ];
        let picked = select_target_device(&devices, None, None, Some("iPad"), TransportPreference::Auto)
            .expect("should pick the single iPad");
        assert_eq!(picked.udid, "ipad-1");
        assert_eq!(picked.connection_type, "USB");
    }

    #[test]
    fn matches_device_name_with_curly_apostrophe_normalization() {
        let devices = vec![
            make_device("ipad-1", "Broliang\u{2019}s iPad Mini", "iPad", "Network"),
            make_device("ipad-2", "BROLIANG PRO", "iPad", "Network"),
        ];
        let picked = select_target_device(
            &devices,
            None,
            Some("Broliang's iPad Mini"),
            Some("iPad"),
            TransportPreference::Auto,
        )
        .expect("should normalize curly apostrophes");
        assert_eq!(picked.udid, "ipad-1");
    }

    #[test]
    fn rejects_ambiguous_multiple_ipads_with_candidates() {
        let devices = vec![
            make_device("ipad-1", "Broliang's iPad Mini", "iPad", "Network"),
            make_device("ipad-2", "BROLIANG PRO", "iPad", "USB"),
        ];
        let (blocker, _, candidates) =
            select_target_device(&devices, None, None, Some("iPad"), TransportPreference::Auto)
                .unwrap_err();
        assert_eq!(blocker, Blocker::MultipleDevicesMatched);
        assert_eq!(candidates.unwrap().len(), 2);
    }

    #[test]
    fn parses_install_args_with_options() {
        let raw = [
            "/tmp/plezy-ios.ipa",
            "--device-class",
            "iPad",
            "--device-name",
            "Broliang's iPad Mini",
            "--transport",
            "wifi",
            "--app-data",
            "/tmp/wb-data",
            "--no-close-running",
        ]
        .map(OsString::from);
        let parsed = parse_install_args(&raw).unwrap();
        assert_eq!(parsed.ipa_path, PathBuf::from("/tmp/plezy-ios.ipa"));
        assert_eq!(parsed.app_data, PathBuf::from("/tmp/wb-data"));
        assert_eq!(parsed.device_class.as_deref(), Some("iPad"));
        assert_eq!(parsed.device_name.as_deref(), Some("Broliang's iPad Mini"));
        assert_eq!(parsed.watch_udid, None);
        assert!(!parsed.include_watch);
        assert_eq!(parsed.transport, TransportPreference::Wifi);
        assert!(!parsed.close_running);
    }

    #[test]
    fn parses_watch_udid_and_include_watch_options() {
        let raw = [
            "/tmp/sleepwatch.ipa",
            "--device-class",
            "iPhone",
            "--watch",
            "00008301-0000111122223333",
            "--transport",
            "usb",
        ]
        .map(OsString::from);
        let parsed = parse_install_args(&raw).unwrap();
        assert_eq!(parsed.device_class.as_deref(), Some("iPhone"));
        assert_eq!(parsed.watch_udid.as_deref(), Some("00008301-0000111122223333"));
        assert!(parsed.include_watch);
        assert_eq!(parsed.transport, TransportPreference::Usb);
        assert!(parsed.close_running);

        let with_flag = ["/tmp/sleepwatch.ipa", "--include-watch"].map(OsString::from);
        let parsed_flag = parse_install_args(&with_flag).unwrap();
        assert!(parsed_flag.include_watch);
        assert_eq!(parsed_flag.watch_udid, None);
    }

    #[test]
    fn resolves_single_saved_account_and_rejects_ambiguous_accounts() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("data.json"), r#"{"ids":["user@example.com"]}"#).unwrap();
        assert_eq!(
            resolve_saved_account(dir.path(), None).unwrap(),
            "user@example.com"
        );

        std::fs::write(
            dir.path().join("data.json"),
            r#"{"ids":["a@example.com","b@example.com"]}"#,
        )
        .unwrap();
        assert_eq!(
            resolve_saved_account(dir.path(), None).unwrap_err().0,
            Blocker::MultipleSavedAccounts
        );
        assert_eq!(
            resolve_saved_account(dir.path(), Some("b@example.com")).unwrap(),
            "b@example.com"
        );
    }
}

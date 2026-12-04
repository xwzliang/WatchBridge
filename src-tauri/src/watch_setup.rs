//! Watch preparation follows oacevedo/xtool's experimental-watchos helper.
//! Native Rust transport keeps Python and pymobiledevice3 out of the application.
//! See THIRD_PARTY_NOTICES.md for source revisions and licenses.
use crate::{
    device::{DeviceInfoMutex, get_provider},
    error::AppError,
    install_lock::InstallLease,
};
use idevice::{
    Idevice, IdeviceError, IdeviceService, lockdown::LockdownClient, pairing_file::PairingFile,
    provider::IdeviceProvider, services::companion_proxy::CompanionProxy,
};
use isideload::sideload::lockdown_tls::start_pinned_lockdown_session;
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, future::Future, sync::Mutex, time::Duration};
use tauri::{AppHandle, Manager, State};

#[cfg(target_os = "macos")]
mod renewal_pairing;

const LOCKDOWN: u16 = 62078;
const AMFI: &str = "com.apple.amfi.lockdown";
const SERVICE_TIMEOUT: Duration = Duration::from_secs(10);

// Pairing keys never leave the backend. macOS can retain an authenticated
// record in the login Keychain at explicit setup.
#[derive(Default)]
pub struct WatchSessions(Mutex<HashMap<(String, String), PairingFile>>);

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Action {
    Check,
    Pair,
    RepairSavedTrust,
    Reveal,
    ForgetSavedTrust,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WatchStatus {
    name: String,
    paired: bool,
    pub(crate) developer_mode: Option<bool>,
    switch_revealed: bool,
    pub(crate) trust_saved: bool,
}

fn fail(message: &str) -> AppError {
    AppError::Misc(message.into())
}

// Report stage and useful recovery guidance, never raw responses or pairing data.
async fn step<T>(
    message: &str,
    work: impl Future<Output = Result<T, IdeviceError>>,
) -> Result<T, AppError> {
    match tokio::time::timeout(SERVICE_TIMEOUT, work).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(IdeviceError::UserDeniedPairing)) => {
            Err(fail("err.watch_denied_retry"))
        }
        Ok(Err(IdeviceError::PasswordProtected | IdeviceError::DeviceLocked)) => {
            Err(fail("err.watch_locked"))
        }
        Ok(Err(error)) => {
            tracing::warn!(target: "watch_setup", kind = %error_kind(&error), "watch step failed");
            Err(fail(message))
        }
        Err(_) => {
            tracing::warn!(target: "watch_setup", step = message, "watch step timed out");
            Err(fail(message))
        }
    }
}

// Error payloads can carry device data, so only the variant name is logged.
fn error_kind(error: &IdeviceError) -> String {
    let rendered = format!("{error:?}");
    rendered
        .split('(')
        .next()
        .unwrap_or("Unknown")
        .chars()
        .take(48)
        .collect()
}

fn single_watch(registry: &[String]) -> Result<&str, AppError> {
    match registry {
        [id] => Ok(id),
        [] => Err(fail(
            "err.watch_none_paired",
        )),
        _ => Err(fail(
            "err.watch_multiple",
        )),
    }
}

fn developer_mode(value: &Value) -> Result<bool, AppError> {
    value
        .as_boolean()
        .ok_or_else(|| fail("err.watch_state_unknown"))
}

fn reveal_request() -> Dictionary {
    let mut request = Dictionary::new();
    // Action 0 reveals the setting. Never send enable/reboot/accept actions 1 or 2.
    request.insert("action".into(), Value::Integer(0.into()));
    request
}

fn reveal_accepted(response: &Dictionary) -> bool {
    response.get("success").and_then(Value::as_boolean) == Some(true)
}

async fn reveal(connection: &mut Idevice) -> Result<(), IdeviceError> {
    let mut body = Vec::new();
    Value::Dictionary(reveal_request()).to_writer_xml(&mut body)?;
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(&body);
    connection.send_raw(&frame).await?;
    let prefix = connection.read_raw(4).await?;
    let length = u32::from_be_bytes(
        prefix
            .try_into()
            .map_err(|_| IdeviceError::UnexpectedResponse("Invalid AMFI frame".into()))?,
    ) as usize;
    if length > 65536 {
        return Err(IdeviceError::UnexpectedResponse(
            "AMFI response is too large".into(),
        ));
    }
    let response: Dictionary = plist::from_bytes(&connection.read_raw(length).await?)?;
    if reveal_accepted(&response) {
        Ok(())
    } else {
        Err(IdeviceError::UnexpectedResponse(
            "Watch did not reveal the setting".into(),
        ))
    }
}

async fn forward(
    provider: &impl IdeviceProvider,
    port: u16,
    service: &str,
) -> Result<u16, AppError> {
    let mut proxy = step(
        "err.watch_proxy_connect",
        CompanionProxy::connect(provider),
    )
    .await?;
    step(
        "err.watch_forward_unsupported",
        proxy.start_forwarding_service_port(port, Some(service), None),
    )
    .await
}

async fn close_forward(provider: &impl IdeviceProvider, port: u16) -> Result<(), AppError> {
    let mut proxy = step(
        "err.watch_forward_close",
        CompanionProxy::connect(provider),
    )
    .await?;
    step(
        "err.watch_forward_close",
        proxy.stop_forwarding_service_port(port),
    )
    .await
}

async fn connect_forwarded(
    provider: &impl IdeviceProvider,
    port: u16,
) -> Result<Idevice, AppError> {
    // Forwarded ports can appear shortly after CompanionProxy acknowledges them.
    for _ in 0..20 {
        if let Ok(Ok(connection)) =
            tokio::time::timeout(Duration::from_secs(1), provider.connect(port)).await
        {
            return Ok(connection);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(fail(
        "err.watch_service_timeout",
    ))
}

// Value queries can miss while the Watch is asleep or busy; retry briefly.
async fn watch_value(lockdown: &mut LockdownClient, key: &str) -> Option<Value> {
    for _ in 0..3 {
        if let Ok(Ok(value)) =
            tokio::time::timeout(SERVICE_TIMEOUT, lockdown.get_value(Some(key), None)).await
        {
            return Some(value);
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    None
}

// The name is cosmetic, so a miss falls back instead of aborting preparation.
async fn watch_name(lockdown: &mut LockdownClient) -> String {
    match watch_value(lockdown, "DeviceName").await {
        Some(value) => value.as_string().unwrap_or("Apple Watch").to_owned(),
        None => {
            tracing::warn!(target: "watch_setup", "watch name unavailable; continuing");
            "Apple Watch".to_owned()
        }
    }
}

// UniqueDeviceID already proved the target; DeviceClass is a redundant guard.
async fn watch_class(lockdown: &mut LockdownClient) -> Option<String> {
    match watch_value(lockdown, "DeviceClass").await {
        Some(value) => value.as_string().map(str::to_owned),
        None => {
            tracing::warn!(target: "watch_setup", "watch class unavailable; continuing");
            None
        }
    }
}

// Await cleanup after success, errors and local timeouts. A cleanup failure must
// not be reported as a fully successful preparation operation.
async fn finish<T>(
    result: Result<T, AppError>,
    cleanup: impl Future<Output = Result<(), AppError>>,
) -> Result<T, AppError> {
    let cleaned = cleanup.await;
    match result {
        Err(error) => Err(error),
        Ok(value) => cleaned.map(|_| value),
    }
}

async fn paired_watch_id(provider: &impl IdeviceProvider) -> Result<String, AppError> {
    let mut proxy = step("err.watch_pair_connect", CompanionProxy::connect(provider)).await?;
    let registry = step("err.watch_registry_read", proxy.get_device_registry()).await?;
    Ok(single_watch(&registry)?.to_owned())
}

async fn verify_watch_target(lockdown: &mut LockdownClient, watch_id: &str) -> Result<(), AppError> {
    let actual_id = step(
        "err.watch_target_invalid",
        lockdown.get_value(Some("UniqueDeviceID"), None),
    )
    .await?;
    if actual_id.as_string() != Some(watch_id) {
        return Err(fail("err.watch_forward_mismatch"));
    }
    if let Some(device_class) = watch_class(lockdown).await {
        if device_class != "Watch" {
            return Err(fail("err.watch_forward_not_watch"));
        }
    }
    Ok(())
}

async fn read_developer_mode(lockdown: &mut LockdownClient) -> Result<bool, AppError> {
    developer_mode(
        &step(
            "err.watch_dev_mode_read",
            lockdown.get_value(
                Some("DeveloperModeStatus"),
                Some("com.apple.security.mac.amfi"),
            ),
        )
        .await?,
    )
}

#[cfg(target_os = "macos")]
pub(crate) struct SavedWatchConnection {
    pub phone: crate::manual_wifi::PhoneConnection,
    pub watch_id: String,
    pub pairing: PairingFile,
    pub status: isideload::sideload::watch_install::SavedWatchStatus,
}

#[cfg(target_os = "macos")]
pub(crate) enum SavedWatchConnectionError {
    Phone(crate::manual_wifi::Problem),
    Registry(AppError),
    Keychain(AppError),
    MissingTrust,
    Receiver(rootcause::Report),
}

#[cfg(target_os = "macos")]
impl From<SavedWatchConnectionError> for AppError {
    fn from(error: SavedWatchConnectionError) -> Self {
        use crate::manual_wifi::Problem;
        use isideload::sideload::watch_install::SavedWatchError;
        match error {
            SavedWatchConnectionError::Phone(Problem::DeviceLocked) => fail("err.watch_locked"),
            SavedWatchConnectionError::Phone(Problem::NetworkDeviceUnavailable | Problem::TimedOut) => {
                fail("err.watch_network_phone_unavailable")
            }
            SavedWatchConnectionError::Phone(_) => fail("err.watch_network_phone"),
            SavedWatchConnectionError::Registry(error) | SavedWatchConnectionError::Keychain(error) => error,
            SavedWatchConnectionError::MissingTrust => fail("err.watch_local_pairing_missing"),
            SavedWatchConnectionError::Receiver(error) => match error.iter_reports().find_map(|cause| {
                cause.downcast_current_context::<SavedWatchError>()
            }) {
                Some(SavedWatchError::WrongWatch) => fail("err.watch_forward_mismatch"),
                Some(SavedWatchError::TrustRequired) => WatchTrustFailure::from_pinned(&error).app_error(),
                Some(SavedWatchError::DeveloperMode) => fail("err.watch_dev_mode_read"),
                None => fail("err.watch_forward_unsupported"),
            },
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) async fn connect_saved_watch(
    phone_id: &str,
    expected_watch: Option<&str>,
) -> Result<SavedWatchConnection, SavedWatchConnectionError> {
    let phone = crate::manual_wifi::connect_saved_phone_pinned(phone_id, &mut Default::default())
        .await
        .map_err(SavedWatchConnectionError::Phone)?;
    let (watch_id, pairing, status) = authenticate_saved_watch(&phone.provider, phone_id, expected_watch).await?;
    Ok(SavedWatchConnection { phone, watch_id, pairing, status })
}

#[cfg(target_os = "macos")]
pub(crate) async fn connect_watch_for_renewal(
    phone_id: &str,
    expected_watch: Option<&str>,
) -> Result<SavedWatchConnection, SavedWatchConnectionError> {
    use crate::manual_wifi::{self, Problem};
    match manual_wifi::connect_saved_phone_usb(phone_id).await {
        Ok(phone) => check_renewal_watch(phone, phone_id, expected_watch).await,
        // Only absence of the exact wired phone permits Network discovery.
        Err(Problem::NetworkDeviceUnavailable) => {
            tracing::info!("Enrolled USB iPhone unavailable during discovery, checking the network route");
            connect_wifi_watch_for_renewal(phone_id, expected_watch).await
        }
        Err(error) => Err(SavedWatchConnectionError::Phone(error)),
    }
}

#[cfg(target_os = "macos")]
pub(crate) async fn connect_wifi_watch_for_renewal(
    phone_id: &str,
    expected_watch: Option<&str>,
) -> Result<SavedWatchConnection, SavedWatchConnectionError> {
    let phone = crate::manual_wifi::connect_saved_phone_pinned(phone_id, &mut Default::default())
        .await
        .map_err(SavedWatchConnectionError::Phone)?;
    check_renewal_watch(phone, phone_id, expected_watch).await
}

#[cfg(target_os = "macos")]
async fn check_renewal_watch(
    phone: crate::manual_wifi::PhoneConnection,
    phone_id: &str,
    expected_watch: Option<&str>,
) -> Result<SavedWatchConnection, SavedWatchConnectionError> {
    use SavedWatchConnectionError as Error;

    tracing::info!(transport = phone.transport.label(), "Authenticated iPhone for paired renewal discovery");
    let watch_id = match expected_watch {
        Some(id) => id.to_owned(),
        None => paired_watch_id(&phone.provider).await.map_err(Error::Registry)?,
    };
    let pairing = renewal_pairing::load_for_renewal(phone_id, &watch_id)
        .map_err(Error::Keychain)?
        .ok_or(Error::MissingTrust)?;
    let status = isideload::sideload::watch_install::check_saved_watch(&phone.provider, &watch_id, &pairing)
        .await
        .map_err(|error| {
            use isideload::sideload::watch_install::SavedWatchStage;
            let stage = error.iter_reports().find_map(|cause| {
                cause.downcast_current_context::<SavedWatchStage>().map(|stage| stage.code())
            });
            tracing::warn!(transport = phone.transport.label(), stage, "Saved Watch discovery failed");
            Error::Receiver(error)
        })?;
    Ok(SavedWatchConnection { phone, watch_id, pairing, status })
}

#[cfg(target_os = "macos")]
pub(crate) async fn grouped_usb_watch(
    provider: &impl IdeviceProvider,
    phone_id: &str,
) -> Result<Option<(String, PairingFile)>, AppError> {
    let watch_id = paired_watch_id(provider).await?;
    let pairing = renewal_pairing::load_for_usb_pair(phone_id, &watch_id)?;
    Ok(pairing.map(|pairing| (watch_id, pairing)))
}

#[cfg(target_os = "macos")]
pub(crate) async fn authenticate_saved_watch(
    provider: &impl IdeviceProvider,
    phone_id: &str,
    expected_watch: Option<&str>,
) -> Result<(String, PairingFile, isideload::sideload::watch_install::SavedWatchStatus), SavedWatchConnectionError> {
    use isideload::sideload::watch_install::check_saved_watch;
    use SavedWatchConnectionError as Error;

    let watch_id = match expected_watch {
        Some(id) => id.to_owned(),
        None => paired_watch_id(provider).await.map_err(Error::Registry)?,
    };
    let pairing = renewal_pairing::load(phone_id, &watch_id)
        .map_err(Error::Keychain)?
        .ok_or(Error::MissingTrust)?;
    let status = check_saved_watch(provider, &watch_id, &pairing)
        .await
        .map_err(Error::Receiver)?;
    Ok((watch_id, pairing, status))
}

#[cfg(target_os = "macos")]
async fn check_saved_watch_over_wifi(phone_id: &str) -> Result<WatchStatus, AppError> {
    let checked = connect_saved_watch(phone_id, None).await?;
    Ok(WatchStatus {
        name: checked.status.name,
        paired: true,
        developer_mode: Some(checked.status.developer_mode),
        switch_revealed: false,
        trust_saved: true,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WatchTrustFailure {
    Unavailable,
    Locked,
    Rejected,
    Verification,
}

impl WatchTrustFailure {
    pub(crate) fn from_device(error: &IdeviceError) -> Self {
        match error {
            IdeviceError::PasswordProtected | IdeviceError::DeviceLocked => Self::Locked,
            IdeviceError::InvalidHostID | IdeviceError::UserDeniedPairing => Self::Rejected,
            IdeviceError::Timeout | IdeviceError::NoEstablishedConnection | IdeviceError::DeviceNotFound => {
                Self::Unavailable
            }
            IdeviceError::Socket(error) => Self::from_io(error),
            _ => Self::Verification,
        }
    }

    pub(crate) fn from_io(error: &std::io::Error) -> Self {
        if error.kind() == std::io::ErrorKind::TimedOut || crate::phone_transport::is_disconnect(error) {
            Self::Unavailable
        } else {
            Self::Verification
        }
    }

    pub(crate) fn from_pinned(error: &rootcause::Report) -> Self {
        for cause in error.iter_reports() {
            if let Some(isideload::SideloadError::IdeviceError(native)) = cause.downcast_current_context() {
                return Self::from_device(native);
            }
            if let Some(io) = cause.downcast_current_context::<std::io::Error>() {
                return Self::from_io(io);
            }
        }
        Self::Verification
    }

    fn app_error(self) -> AppError {
        fail(match self {
            Self::Unavailable => "err.watch_session_unavailable",
            Self::Locked => "err.watch_locked",
            Self::Rejected => "err.watch_trust_lost",
            Self::Verification => "err.watch_verify_saved_key",
        })
    }
}

fn watch_pairing_error(error: IdeviceError) -> AppError {
    fail(match error {
        IdeviceError::UserDeniedPairing => "err.watch_pair_denied",
        IdeviceError::PairingDialogResponsePending => "err.watch_pair_incomplete",
        IdeviceError::PasswordProtected | IdeviceError::DeviceLocked => "err.watch_locked",
        IdeviceError::Socket(_)
        | IdeviceError::NoEstablishedConnection
        | IdeviceError::DeviceNotFound => "err.watch_session_unavailable",
        IdeviceError::Timeout => "err.watch_pair_timeout",
        _ => {
            tracing::warn!(target: "watch_setup", code = error.code(), "watch pairing failed");
            "err.watch_pair_failed"
        }
    })
}

async fn establish_foreground_session(
    connection: Idevice,
    provider: &impl IdeviceProvider,
    sessions: &WatchSessions,
    cache_key: &(String, String),
    cached: Option<PairingFile>,
    action: Action,
    pinned: bool,
) -> Result<(LockdownClient, PairingFile, bool), AppError> {
    let mut lockdown = LockdownClient::new(connection);
    if let Some(pairing) = cached {
        if pinned {
            let lockdown = start_pinned_lockdown_session(lockdown.idevice, &pairing)
                .await
                .map_err(|error| WatchTrustFailure::from_pinned(&error).app_error())?;
            return Ok((lockdown, pairing, false));
        }
        match tokio::time::timeout(SERVICE_TIMEOUT, lockdown.start_session(&pairing)).await {
            Ok(Ok(legacy)) => return Ok((lockdown, pairing, legacy)),
            Ok(Err(IdeviceError::InvalidHostID)) if action == Action::Pair => {
                // The Watch declined StartSession before TLS. An explicit Pair may renew the trust.
            }
            Ok(Err(error)) => return Err(WatchTrustFailure::from_device(&error).app_error()),
            Err(_) => return Err(WatchTrustFailure::Unavailable.app_error()),
        }
    }
    if !matches!(action, Action::Pair | Action::RepairSavedTrust) {
        return Err(fail("err.watch_pair_first"));
    }
    let phone_pairing =
        step("err.watch_phone_pairing", provider.get_pairing_file()).await?;
    let result = tokio::time::timeout(
        Duration::from_secs(45),
        lockdown.pair(phone_pairing.host_id, phone_pairing.system_buid, Some("WatchBridge")),
    )
    .await;
    let pairing = match result {
        Ok(Ok(record)) => record,
        Ok(Err(error)) => return Err(watch_pairing_error(error)),
        Err(_) => return Err(fail("err.watch_pair_timeout")),
    };
    if pinned {
        let lockdown = start_pinned_lockdown_session(lockdown.idevice, &pairing)
            .await
            .map_err(|error| WatchTrustFailure::from_pinned(&error).app_error())?;
        return Ok((lockdown, pairing, false));
    }
    match step("err.watch_trust_invalid", lockdown.start_session(&pairing)).await {
        Ok(legacy) => Ok((lockdown, pairing, legacy)),
        Err(error) => {
            sessions.0.lock().unwrap().remove(cache_key);
            Err(error)
        }
    }
}

#[tauri::command]
pub async fn prepare_watch(
    app: AppHandle,
    device_state: State<'_, DeviceInfoMutex>,
    sessions: State<'_, WatchSessions>,
    operation: State<'_, crate::wifi_pairing::PairingOperation>,
    action: Action,
    save_trust: Option<bool>,
) -> Result<WatchStatus, AppError> {
    let _selection = operation
        .try_lock()
        .map_err(|_| fail("err.device_busy"))?;
    let directory = app
        .path()
        .app_data_dir()
        .map_err(|_| fail("err.app_data_dir"))?;
    let _lease = InstallLease::acquire(&directory)?;
    let selected = device_state
        .lock()
        .unwrap()
        .as_ref()
        .map(|d| d.info.clone())
        .ok_or(AppError::NoDeviceSelected)?;
    #[cfg(target_os = "macos")]
    if action == Action::Check && selected.connection_type == "Network" {
        return check_saved_watch_over_wifi(&selected.udid).await;
    }
    if selected.connection_type != "USB" || selected.network_address.is_some() {
        return Err(fail(
            "err.watch_usb_required",
        ));
    }
    let provider = get_provider(&selected).await?;
    prepare_usb_watch(&provider, &selected.udid, &sessions, action, save_trust.unwrap_or(false)).await
}

pub(crate) async fn prepare_usb_watch(
    provider: &impl IdeviceProvider,
    phone_id: &str,
    sessions: &WatchSessions,
    action: Action,
    save_trust: bool,
) -> Result<WatchStatus, AppError> {
    let repair = action == Action::RepairSavedTrust;
    if repair && !cfg!(target_os = "macos") {
        return Err(fail("err.watch_local_pairing_storage"));
    }
    let watch_id = paired_watch_id(provider).await?;
    let cache_key = (phone_id.to_owned(), watch_id.clone());
    let save_trust = repair || (action == Action::Pair && save_trust);
    if action == Action::ForgetSavedTrust {
        #[cfg(target_os = "macos")]
        renewal_pairing::forget(&cache_key.0, &watch_id)?;
        sessions.0.lock().unwrap().remove(&cache_key);
        return Ok(WatchStatus {
            name: "Apple Watch".into(),
            paired: false,
            developer_mode: None,
            switch_revealed: false,
            trust_saved: false,
        });
    }
    let local = sessions.0.lock().unwrap().get(&cache_key).cloned();
    #[cfg(target_os = "macos")]
    let saved = if save_trust {
        // Explicit USB pairing can recover even when macOS denies an old item's ACL.
        renewal_pairing::load_for_usb_pair(&cache_key.0, &watch_id)?
    } else {
        // Manual preparation can continue even when the Keychain is locked.
        renewal_pairing::load(&cache_key.0, &watch_id).unwrap_or(None)
    };
    #[cfg(not(target_os = "macos"))]
    let saved: Option<PairingFile> = None;
    let trust_saved = saved.is_some() || save_trust;
    // An explicit repair needs a fresh transcript even if an older key exists.
    let cached = if repair { None } else { saved.or(local) };
    if action == Action::Check && cached.is_none() {
        return Ok(WatchStatus {
            name: "Apple Watch".into(),
            paired: false,
            developer_mode: None,
            switch_revealed: false,
            trust_saved,
        });
    }
    if action == Action::Reveal && cached.is_none() {
        return Err(fail("err.watch_pair_first"));
    }
    let port = forward(provider, LOCKDOWN, "com.apple.mobile.lockdownd").await?;
    let result = async {
        let pinned = cfg!(target_os = "macos") && trust_saved;
        let connection = connect_forwarded(provider, port).await?;
        let (mut lockdown, pairing, legacy) =
            establish_foreground_session(connection, provider, sessions, &cache_key, cached, action, pinned)
                .await?;
        verify_watch_target(&mut lockdown, &watch_id).await?;
        let name = watch_name(&mut lockdown).await;
        let enabled = read_developer_mode(&mut lockdown).await?;
        let mut revealed = false;
        if action == Action::Reveal && !enabled {
            let (remote_port, ssl) =
                step("err.watch_dev_service_start", lockdown.start_service(AMFI)).await?;
            let local_port = forward(provider, remote_port, AMFI).await?;
            let result = async {
                let mut connection = connect_forwarded(provider, local_port).await?;
                if ssl {
                    step(
                        "err.watch_secure_session",
                        connection.start_session(&pairing, legacy),
                    )
                    .await?;
                }
                step(
                    "err.watch_switch_not_revealed",
                    reveal(&mut connection),
                )
                .await
            }
            .await;
            finish(result, close_forward(provider, remote_port)).await?;
            revealed = true;
        }
        Ok((WatchStatus {
            name,
            paired: true,
            developer_mode: Some(enabled),
            switch_revealed: revealed,
            trust_saved: cfg!(target_os = "macos") && trust_saved,
        }, pairing))
    }
    .await;
    let (status, pairing) = finish(result, close_forward(provider, LOCKDOWN)).await?;
    #[cfg(target_os = "macos")]
    if save_trust {
        renewal_pairing::save(&cache_key.0, &watch_id, &pairing)?;
    }
    sessions.0.lock().unwrap().insert(cache_key, pairing);
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn watch_session_reports_temporary_failure_without_claiming_trust_was_rejected() {
        use WatchTrustFailure as Failure;
        assert_eq!(Failure::from_device(&IdeviceError::Timeout), Failure::Unavailable);
        assert_eq!(Failure::from_device(&IdeviceError::NoEstablishedConnection), Failure::Unavailable);
        assert_eq!(Failure::from_device(&IdeviceError::Socket(std::io::ErrorKind::ConnectionReset.into())), Failure::Unavailable);
        assert_eq!(Failure::from_device(&IdeviceError::PasswordProtected), Failure::Locked);
        assert_eq!(Failure::from_device(&IdeviceError::InvalidHostID), Failure::Rejected);
        assert_eq!(Failure::from_device(&IdeviceError::UnexpectedResponse("test".into())), Failure::Verification);
    }

    #[test]
    fn watch_pairing_distinguishes_lock_prompt_and_transport_failure() {
        for (device_error, code) in [
            (IdeviceError::PasswordProtected, "err.watch_locked"),
            (IdeviceError::DeviceLocked, "err.watch_locked"),
            (IdeviceError::PairingDialogResponsePending, "err.watch_pair_incomplete"),
            (IdeviceError::UserDeniedPairing, "err.watch_pair_denied"),
            (IdeviceError::Timeout, "err.watch_pair_timeout"),
            (
                IdeviceError::Socket(std::io::ErrorKind::UnexpectedEof.into()),
                "err.watch_session_unavailable",
            ),
            (
                IdeviceError::UnexpectedResponse("private native payload".into()),
                "err.watch_pair_failed",
            ),
        ] {
            assert_eq!(watch_pairing_error(device_error).to_string(), code);
        }
    }

    #[test]
    fn ambiguous_watch_targets_are_rejected() {
        assert!(single_watch(&[]).is_err());
        assert!(single_watch(&["first".into(), "second".into()]).is_err());
        assert_eq!(single_watch(&["only".into()]).unwrap(), "only");
    }
    #[test]
    fn mode_is_never_inferred_from_missing_or_malformed_values() {
        assert_eq!(developer_mode(&Value::Boolean(false)).unwrap(), false);
        assert_eq!(developer_mode(&Value::Boolean(true)).unwrap(), true);
        assert!(developer_mode(&Value::String("true".into())).is_err());
        assert!(developer_mode(&Value::Dictionary(Dictionary::new())).is_err());
    }
    #[test]
    fn amfi_only_reveals_and_requires_positive_acknowledgement() {
        assert_eq!(reveal_request().len(), 1);
        assert_eq!(reveal_request()["action"].as_signed_integer(), Some(0));
        assert!(!reveal_accepted(&Dictionary::new()));
        let mut response = Dictionary::new();
        response.insert("success".into(), Value::Boolean(false));
        assert!(!reveal_accepted(&response));
        response.insert("success".into(), Value::Boolean(true));
        assert!(reveal_accepted(&response));
    }
    #[tokio::test]
    async fn cleanup_runs_on_error_and_preserves_the_original_failure() {
        let cleaned = std::sync::atomic::AtomicBool::new(false);
        let result: Result<(), _> = finish(Err(fail("original")), async {
            cleaned.store(true, std::sync::atomic::Ordering::SeqCst);
            Err(fail("cleanup"))
        })
        .await;
        assert!(cleaned.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(result.unwrap_err().to_string(), "original");
    }
    #[tokio::test]
    async fn cleanup_failure_cannot_be_reported_as_success() {
        assert!(
            finish(Ok(()), async { Err(fail("cleanup")) })
                .await
                .is_err()
        );
    }
}

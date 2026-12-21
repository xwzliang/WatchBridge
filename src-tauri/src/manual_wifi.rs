use crate::{
    device::{DeviceInfo, DeviceInfoMutex},
    phone_transport::{PhoneIdentity, SavedPhone, WrongPhone, is_disconnect},
};
use idevice::{
    Idevice, IdeviceError, IdeviceService,
    afc::AfcClient,
    installation_proxy::InstallationProxyClient,
    lockdown::LockdownClient,
    pairing_file::PairingFile,
    provider::IdeviceProvider,
    usbmuxd::{Connection, UsbmuxdAddr, UsbmuxdConnection, UsbmuxdDevice},
};
use isideload::sideload::lockdown_tls::start_pinned_lockdown_session;
use serde::Serialize;
use std::{future::Future, pin::Pin, time::Duration};
use tauri::State;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Stage {
    Selection,
    NetworkInventory,
    PairingRecord,
    Identity,
    AfcStart,
    AfcRead,
    InstallationProxyStart,
    InstallationProxyRead,
    WatchTransport,
    Complete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Problem {
    WifiRequired,
    NetworkDeviceUnavailable,
    SavedPairingUnavailable,
    TrustRejected,
    DeviceLocked,
    WrongDevice,
    TimedOut,
    ServiceFailed,
    WatchTransportUnavailable,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CheckReport {
    pub transport: Option<&'static str>,
    pub connected: bool,
    pub stage: Stage,
    pub problem: Option<Problem>,
    pub afc_read: bool,
    pub installation_proxy_read: bool,
    pub watch_verified: bool,
}
impl Default for CheckReport {
    fn default() -> Self {
        Self {
            transport: None,
            connected: false,
            stage: Stage::Selection,
            problem: None,
            afc_read: false,
            installation_proxy_read: false,
            watch_verified: false,
        }
    }
}

fn problem(error: IdeviceError) -> Problem {
    match error {
        IdeviceError::InvalidHostID
        | IdeviceError::UserDeniedPairing
        | IdeviceError::PairingDialogResponsePending => Problem::TrustRejected,
        IdeviceError::PasswordProtected | IdeviceError::DeviceLocked => Problem::DeviceLocked,
        IdeviceError::Timeout => Problem::TimedOut,
        IdeviceError::Socket(ref error)
            if error.get_ref().is_some_and(|e| e.is::<WrongPhone>()) =>
        {
            Problem::WrongDevice
        }
        IdeviceError::NotFound | IdeviceError::DeviceNotFound | IdeviceError::NoEstablishedConnection => {
            Problem::NetworkDeviceUnavailable
        }
        IdeviceError::Socket(ref error) if error.kind() == std::io::ErrorKind::TimedOut => {
            Problem::TimedOut
        }
        IdeviceError::Socket(ref error) if is_disconnect(error) => {
            Problem::NetworkDeviceUnavailable
        }
        _ => Problem::ServiceFailed,
    }
}

fn pinned_phone_error(error: rootcause::Report) -> IdeviceError {
    use isideload::SideloadError;
    use std::io::{Error, ErrorKind};

    for cause in error.iter_reports() {
        let io = match cause.downcast_current_context::<SideloadError>() {
            Some(SideloadError::IdeviceError(native)) => match native {
                IdeviceError::PasswordProtected => return IdeviceError::PasswordProtected,
                IdeviceError::DeviceLocked => return IdeviceError::DeviceLocked,
                IdeviceError::Timeout => return IdeviceError::Timeout,
                IdeviceError::NoEstablishedConnection | IdeviceError::DeviceNotFound | IdeviceError::NotFound => {
                    return IdeviceError::NoEstablishedConnection;
                }
                IdeviceError::Socket(io) => Some(io),
                _ => None,
            },
            _ => cause.downcast_current_context::<Error>(),
        };
        if let Some(io) = io {
            if io.kind() == ErrorKind::TimedOut {
                return IdeviceError::Timeout;
            }
            if is_disconnect(io) {
                return IdeviceError::NoEstablishedConnection;
            }
        }
    }
    // Unknown TLS and verification failures still stop the renewal.
    IdeviceError::InvalidHostID
}

async fn step<T>(
    report: &mut CheckReport,
    stage: Stage,
    work: impl Future<Output = Result<T, IdeviceError>>,
) -> Result<T, Problem> {
    report.stage = stage;
    match tokio::time::timeout(Duration::from_secs(12), work).await {
        Ok(Ok(value)) => Ok(value),
        value => {
            let failure = match value {
                Ok(Err(error)) => problem(error),
                _ => Problem::TimedOut,
            };
            report.problem = Some(failure);
            Err(failure)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DaemonTransport {
    Network,
    #[cfg(target_os = "macos")]
    Usb,
    #[cfg(target_os = "macos")]
    DirectWifi(std::net::IpAddr),
}

impl DaemonTransport {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Network => "appleDaemonNetwork",
            #[cfg(target_os = "macos")]
            Self::Usb => "appleDaemonUsb",
            #[cfg(target_os = "macos")]
            Self::DirectWifi(_) => "directWifiLockdown",
        }
    }

    fn matches(self, connection: &Connection) -> bool {
        match self {
            Self::Network => matches!(connection, Connection::Network(_)),
            #[cfg(target_os = "macos")]
            Self::Usb => matches!(connection, Connection::Usb),
            #[cfg(target_os = "macos")]
            Self::DirectWifi(_) => matches!(connection, Connection::Network(_)),
        }
    }

    async fn open_port(
        self,
        mux: UsbmuxdConnection,
        id: u32,
        port: u16,
        label: &str,
    ) -> Result<Idevice, IdeviceError> {
        #[cfg(target_os = "macos")]
        if let Self::DirectWifi(ip) = self {
            let stream = tokio::time::timeout(
                Duration::from_secs(10),
                tokio::net::TcpStream::connect((ip, port)),
            )
            .await
            .map_err(|_| IdeviceError::Timeout)??;
            return Ok(Idevice::new(Box::new(stream), label));
        }
        mux.connect_to_device(id, port, label).await
    }
}

// Short-lived companion services can lose the reply body in the macOS mux
// relay. Use the selected daemon record's address for pinned Wi-Fi sessions.
// idevice does not retain IPv6 interface indices, so scoped links keep the relay.
#[cfg(target_os = "macos")]
fn saved_transport(transport: DaemonTransport, connection: &Connection) -> DaemonTransport {
    match (transport, connection) {
        (DaemonTransport::Network, Connection::Network(ip))
            if !matches!(ip, std::net::IpAddr::V6(addr) if addr.is_unicast_link_local()) =>
        {
            DaemonTransport::DirectWifi(*ip)
        }
        _ => transport,
    }
}

fn exact_phone<'a>(
    devices: &'a [UsbmuxdDevice],
    udid: &str,
    id: Option<u32>,
    transport: DaemonTransport,
) -> Result<&'a UsbmuxdDevice, IdeviceError> {
    let mut candidates = devices
        .iter()
        .filter(|d| d.udid == udid && transport.matches(&d.connection_type));
    let candidate = candidates.next().ok_or(IdeviceError::NotFound)?;
    if candidates.next().is_some() || id.is_some_and(|id| id != candidate.device_id) {
        return Err(IdeviceError::NotFound);
    }
    #[cfg(target_os = "macos")]
    if let DaemonTransport::DirectWifi(ip) = transport
        && candidate.connection_type != Connection::Network(ip)
    {
        return Err(IdeviceError::NotFound);
    }
    Ok(candidate)
}

/// Every service socket rechecks the enrolled iPhone's exact daemon handle
/// and the transport chosen at discovery.
#[derive(Clone)]
pub(crate) struct DaemonPhone {
    address: UsbmuxdAddr,
    id: u32,
    udid: String,
    pairing: PairingFile,
    pin_device_key: bool,
    transport: DaemonTransport,
}

impl std::fmt::Debug for DaemonPhone {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Saved iPhone provider ({})", self.transport.label())
    }
}

impl DaemonPhone {
    async fn authenticated_lockdown(&self) -> Result<LockdownClient, IdeviceError> {
        if self.pin_device_key {
            // Lockdown has a fixed port. The mux verifies the chosen transport
            // and device handle before each connection, independent of TLS.
            let connection = self.connect(62078).await?;
            return start_pinned_lockdown_session(connection, &self.pairing)
                .await
                .map_err(pinned_phone_error);
        }
        let mut lockdown = LockdownClient::connect(self).await?;
        lockdown.start_session(&self.pairing).await?;
        Ok(lockdown)
    }
}

impl IdeviceProvider for DaemonPhone {
    fn connect(
        &self,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Idevice, IdeviceError>> + Send>> {
        let provider = self.clone();
        Box::pin(async move {
            let mut mux = provider.address.connect(0).await?;
            let devices = mux.get_devices().await?;
            exact_phone(&devices, &provider.udid, Some(provider.id), provider.transport)?;
            provider.transport.open_port(mux, provider.id, port, provider.label()).await
        })
    }
    fn label(&self) -> &str {
        match self.transport {
            DaemonTransport::Network => "iloader-manual-wifi",
            #[cfg(target_os = "macos")]
            DaemonTransport::Usb => "iloader-managed-usb",
            #[cfg(target_os = "macos")]
            DaemonTransport::DirectWifi(_) => "iloader-saved-watch-wifi",
        }
    }
    fn get_pairing_file(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<PairingFile, IdeviceError>> + Send>> {
        let pairing = self.pairing.clone();
        Box::pin(async move { Ok(pairing) })
    }
}

impl PhoneIdentity for DaemonPhone {
    fn authenticated_identity(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<String, IdeviceError>> + Send>> {
        let provider = self.clone();
        Box::pin(async move {
            let mut lockdown = provider.authenticated_lockdown().await?;
            let value = lockdown.get_value(Some("UniqueDeviceID"), None).await?;
            value
                .as_string()
                .filter(|id| !id.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| IdeviceError::Socket(std::io::Error::other(WrongPhone)))
        })
    }
}

pub(crate) struct PhoneConnection {
    pub provider: SavedPhone<DaemonPhone>,
    #[cfg(target_os = "macos")]
    pub transport: DaemonTransport,
    // The successful diagnostic retained its parent lockdown session. Keep the
    // same lifetime for service checks and the subsequent low-level installer.
    _lockdown: LockdownClient,
}

pub(crate) async fn connect_phone(
    device: &DeviceInfo,
    report: &mut CheckReport,
) -> Result<PhoneConnection, Problem> {
    if device.connection_type != "Network" || device.udid.is_empty() {
        report.problem = Some(Problem::WifiRequired);
        return Err(Problem::WifiRequired);
    }
    connect_saved_phone(&device.udid, report).await
}

/// Shared saved-enrollment route: exact authenticated daemon Network identity,
/// with the same retained lockdown lifetime and service guards as manual renewal.
pub(crate) async fn connect_saved_phone(
    phone_id: &str,
    report: &mut CheckReport,
) -> Result<PhoneConnection, Problem> {
    connect_saved_phone_inner(phone_id, report, DaemonTransport::Network, false).await
}

#[cfg(target_os = "macos")]
pub(crate) async fn connect_saved_phone_pinned(
    phone_id: &str,
    report: &mut CheckReport,
) -> Result<PhoneConnection, Problem> {
    connect_saved_phone_inner(phone_id, report, DaemonTransport::Network, true).await
}

#[cfg(target_os = "macos")]
pub(crate) async fn connect_saved_phone_usb(phone_id: &str) -> Result<PhoneConnection, Problem> {
    connect_saved_phone_inner(phone_id, &mut CheckReport::default(), DaemonTransport::Usb, true).await
}

async fn connect_saved_phone_inner(
    phone_id: &str,
    report: &mut CheckReport,
    transport: DaemonTransport,
    pin_device_key: bool,
) -> Result<PhoneConnection, Problem> {
    if phone_id.is_empty() {
        return Err(Problem::WrongDevice);
    }
    report.transport = Some(transport.label());
    let address = if pin_device_key {
        // The key must come from this Mac's device daemon.
        UsbmuxdAddr::default()
    } else {
        UsbmuxdAddr::from_env_var().map_err(|_| {
            report.problem = Some(Problem::NetworkDeviceUnavailable);
            Problem::NetworkDeviceUnavailable
        })?
    };
    let mut mux = step(report, Stage::NetworkInventory, address.connect(0)).await?;
    let devices = step(report, Stage::NetworkInventory, mux.get_devices()).await?;
    let device = exact_phone(&devices, phone_id, None, transport).map_err(|error| {
        let error = problem(error);
        report.problem = Some(error);
        error
    })?;
    let id = device.device_id;
    #[cfg(target_os = "macos")]
    let transport = if pin_device_key {
        saved_transport(transport, &device.connection_type)
    } else {
        transport
    };
    report.transport = Some(transport.label());
    let mut pairing = step(report, Stage::PairingRecord, mux.get_pair_record(phone_id))
        .await
        .map_err(|error| {
            let error = if error == Problem::TimedOut {
                error
            } else {
                Problem::SavedPairingUnavailable
            };
            report.problem = Some(error);
            error
        })?;
    if pairing.udid.as_deref().is_some_and(|id| id != phone_id) {
        report.problem = Some(Problem::WrongDevice);
        return Err(Problem::WrongDevice);
    }
    pairing.udid = Some(phone_id.to_owned());
    let phone = DaemonPhone {
        address,
        id,
        udid: phone_id.to_owned(),
        pairing,
        pin_device_key,
        transport,
    };
    let mut lockdown = step(report, Stage::Identity, phone.authenticated_lockdown()).await?;
    let identity = step(
        report,
        Stage::Identity,
        lockdown.get_value(Some("UniqueDeviceID"), None),
    )
    .await?;
    if identity.as_string() != Some(phone_id) {
        report.problem = Some(Problem::WrongDevice);
        return Err(Problem::WrongDevice);
    }
    let provider = SavedPhone::new(phone, phone_id.to_owned()).map_err(|_| Problem::WrongDevice)?;
    Ok(PhoneConnection {
        provider,
        #[cfg(target_os = "macos")]
        transport,
        _lockdown: lockdown,
    })
}

pub(crate) async fn phone_services(
    device: &DeviceInfo,
    report: &mut CheckReport,
) -> Result<PhoneConnection, Problem> {
    let phone = connect_phone(device, report).await?;
    let mut afc = step(report, Stage::AfcStart, AfcClient::connect(&phone.provider)).await?;
    step(report, Stage::AfcRead, afc.get_device_info()).await?;
    report.afc_read = true;
    let mut proxy = step(
        report,
        Stage::InstallationProxyStart,
        InstallationProxyClient::connect(&phone.provider),
    )
    .await?;
    step(
        report,
        Stage::InstallationProxyRead,
        proxy.get_apps(
            Some("User"),
            Some(vec!["com.iloader.connection-check.nonexistent".into()]),
        ),
    )
    .await?;
    report.installation_proxy_read = true;
    report.stage = Stage::Complete;
    report.connected = true;
    Ok(phone)
}

#[tauri::command]
pub(crate) async fn check_wifi_connection(
    state: State<'_, DeviceInfoMutex>,
) -> Result<CheckReport, crate::error::AppError> {
    let device = state
        .lock()
        .ok()
        .and_then(|d| d.as_ref().map(|d| d.info.clone()));
    let mut report = CheckReport::default();
    let Some(device) = device else {
        report.problem = Some(Problem::WifiRequired);
        return Ok(report);
    };
    #[cfg(target_os = "macos")]
    if device.connection_type == "Network" && device.id == 0 && device.network_address.is_none() {
        report.transport = Some("coreDeviceNetwork");
        report.stage = Stage::InstallationProxyRead;
        report.connected = crate::device::coredevice::check_connection(device.udid).await;
        report.installation_proxy_read = report.connected;
        if !report.connected {
            report.problem = Some(Problem::NetworkDeviceUnavailable);
        }
        return Ok(report);
    }
    let _ = Box::pin(route(
        false,
        || phone_services(&device, &mut report),
        || async { Err::<(), _>(Problem::WatchTransportUnavailable) },
    ))
    .await;
    Ok(report)
}

/// Own only a freshly created per-attempt directory. Drop never touches the
/// user's original IPA, another setup's archive, or a previous interrupted job.
pub(crate) struct Original {
    directory: std::path::PathBuf,
    path: std::path::PathBuf,
    watch: bool,
    sha256: String,
}
impl Original {
    pub(crate) fn retain(
        source: &std::path::Path,
        app_directory: &std::path::Path,
    ) -> Result<Self, crate::error::AppError> {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| {
                crate::error::AppError::Misc("Unable to snapshot the original IPA".into())
            })?
            .as_nanos();
        let directory = app_directory.join(format!("manual-wifi-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&directory).map_err(|_| {
            crate::error::AppError::Misc("Unable to snapshot the original IPA".into())
        })?;
        let mut original = Self {
            directory,
            path: std::path::PathBuf::new(),
            watch: false,
            sha256: String::new(),
        };
        let identity =
            crate::renewal::archive::retain(source, &original.directory).map_err(|_| {
                crate::error::AppError::Misc(
                    "Original IPA is unreadable or its app structure is invalid".into(),
                )
            })?;
        original.path = identity.path(&original.directory).map_err(|_| {
            crate::error::AppError::Misc("Unable to verify the original IPA".into())
        })?;
        original.watch = identity.has_watch;
        original.sha256 = identity.sha256;
        Ok(original)
    }
    pub(crate) fn has_watch(&self) -> bool {
        self.watch
    }

    pub(crate) fn sha256(&self) -> &str {
        &self.sha256
    }
    pub(crate) fn path(&self) -> std::path::PathBuf {
        self.path.clone()
    }
}
impl Drop for Original {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

pub(crate) fn require_watch_content(
    original: bool,
    signed: bool,
) -> Result<(), crate::error::AppError> {
    if original != signed {
        return Err(crate::error::AppError::Misc(
            "Signed app Watch content differs from the original IPA; installation stopped.".into(),
        ));
    }
    Ok(())
}

pub(crate) async fn install_checked<T, F>(
    original: bool,
    signed: bool,
    install: impl FnOnce() -> F,
) -> Result<T, crate::error::AppError>
where
    F: Future<Output = Result<T, crate::error::AppError>>,
{
    require_watch_content(original, signed)?;
    install().await
}

pub(crate) enum Route<P, W> {
    Phone(P),
    Watch(W),
}

// Shared manual check/install dispatch. I/O is supplied lazily so the regression
// can represent a working phone transport with absent RemotePairing discovery.
pub(crate) async fn route<P, W, E, PF, WF>(
    has_watch: bool,
    phone: impl FnOnce() -> PF,
    watch: impl FnOnce() -> WF,
) -> Result<Route<P, W>, E>
where
    PF: Future<Output = Result<P, E>>,
    WF: Future<Output = Result<W, E>>,
{
    if has_watch {
        watch().await.map(Route::Watch)
    } else {
        phone().await.map(Route::Phone)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn pinned_phone_session_distinguishes_transient_disconnects_from_rejected_trust() {
        use isideload::SideloadError;
        use rootcause::report;
        use std::io::{Error, ErrorKind};

        for (error, expected) in [
            (IdeviceError::DeviceLocked, Problem::DeviceLocked),
            (IdeviceError::PasswordProtected, Problem::DeviceLocked),
            (IdeviceError::Timeout, Problem::TimedOut),
            (IdeviceError::NoEstablishedConnection, Problem::NetworkDeviceUnavailable),
            (
                IdeviceError::Socket(ErrorKind::ConnectionReset.into()),
                Problem::NetworkDeviceUnavailable,
            ),
            (IdeviceError::InvalidHostID, Problem::TrustRejected),
            (IdeviceError::UserDeniedPairing, Problem::TrustRejected),
        ] {
            let cause = report!(SideloadError::IdeviceError(error)).into();
            assert_eq!(problem(pinned_phone_error(cause)), expected);
        }

        for (kind, expected) in [
            (ErrorKind::UnexpectedEof, Problem::NetworkDeviceUnavailable),
            (ErrorKind::HostUnreachable, Problem::NetworkDeviceUnavailable),
            (ErrorKind::TimedOut, Problem::TimedOut),
            (ErrorKind::InvalidData, Problem::TrustRejected),
        ] {
            // rustls surfaces a failed key verification as InvalidData.
            let cause = report!(Error::from(kind)).into();
            assert_eq!(problem(pinned_phone_error(cause)), expected);
        }
        assert_eq!(
            problem(IdeviceError::Socket(ErrorKind::ConnectionAborted.into())),
            Problem::NetworkDeviceUnavailable,
        );
    }

    #[tokio::test]
    async fn manual_phone_check_accepts_working_afc_without_remote_pairing_advertisement() {
        let phone_checked = Cell::new(false);
        let remote_discovery = Cell::new(false);
        let result = route(
            false,
            || async {
                phone_checked.set(true);
                Ok::<_, &'static str>("authenticated AFC and install proxy")
            },
            || async {
                remote_discovery.set(true);
                Err::<(), _>("RemotePairing advertisement absent")
            },
        )
        .await;
        assert!(
            matches!(result, Ok(Route::Phone(_))),
            "manual check rejected working phone services because RemotePairing was absent"
        );
        assert!(phone_checked.get());
        assert!(!remote_discovery.get());
    }

    #[tokio::test]
    async fn watch_archive_never_downgrades_and_phone_error_never_falls_back() {
        let result = route(
            true,
            || async {
                panic!("Watch archive reached phone-only installer");
                #[allow(unreachable_code)]
                Ok::<(), _>(())
            },
            || async { Err::<(), _>(Problem::WatchTransportUnavailable) },
        )
        .await;
        assert!(matches!(result, Err(Problem::WatchTransportUnavailable)));
        let result = route(
            false,
            || async { Err::<(), _>(Problem::TrustRejected) },
            || async {
                panic!("Phone failure started Watch/RemotePairing transport");
                #[allow(unreachable_code)]
                Ok::<(), _>(())
            },
        )
        .await;
        assert!(matches!(result, Err(Problem::TrustRejected)));
    }

    #[tokio::test]
    async fn original_signed_watch_mismatch_prevents_upload_callback() {
        for (original, signed) in [(true, false), (false, true)] {
            let uploaded = Cell::new(false);
            let result = install_checked(original, signed, || async {
                uploaded.set(true);
                Ok(())
            })
            .await;
            assert!(result.is_err());
            assert!(!uploaded.get());
        }
        let uploaded = Cell::new(false);
        install_checked(false, false, || async {
            uploaded.set(true);
            Ok(())
        })
        .await
        .unwrap();
        assert!(uploaded.get());
    }

    #[test]
    fn every_daemon_connection_requires_one_exact_network_handle() {
        let usb = UsbmuxdDevice {
            device_id: 7,
            udid: "selected".into(),
            connection_type: Connection::Usb,
        };
        let network = UsbmuxdDevice {
            device_id: 8,
            udid: "selected".into(),
            connection_type: Connection::Network("127.0.0.1".parse().unwrap()),
        };
        let wrong = UsbmuxdDevice {
            udid: "other".into(),
            ..network.clone()
        };
        assert_eq!(
            exact_phone(&[usb.clone(), network.clone()], "selected", Some(8), DaemonTransport::Network).unwrap().device_id,
            8
        );
        assert!(exact_phone(&[usb.clone()], "selected", None, DaemonTransport::Network).is_err());
        assert!(exact_phone(&[wrong], "selected", Some(8), DaemonTransport::Network).is_err());
        assert!(exact_phone(&[network.clone()], "selected", Some(7), DaemonTransport::Network).is_err());
        assert!(exact_phone(&[network.clone(), network.clone()], "selected", None, DaemonTransport::Network).is_err());
        #[cfg(target_os = "macos")]
        {
            let usb_id = usb.device_id;
            assert_eq!(exact_phone(&[usb.clone(), network.clone()], "selected", Some(usb_id), DaemonTransport::Usb).unwrap().device_id, usb_id);
            assert!(exact_phone(&[network], "selected", None, DaemonTransport::Usb).is_err());
            assert!(exact_phone(&[usb.clone(), usb], "selected", None, DaemonTransport::Usb).is_err());
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn saved_wifi_sockets_require_the_original_network_address_and_handle() {
        let ip = "192.0.2.8".parse().unwrap();
        let connection = Connection::Network(ip);
        let route = saved_transport(DaemonTransport::Network, &connection);
        assert_eq!(route, DaemonTransport::DirectWifi(ip));
        let mut phone = UsbmuxdDevice {
            udid: "selected".into(),
            device_id: 8,
            connection_type: connection,
        };
        let available = |phone: &UsbmuxdDevice| {
            exact_phone(std::slice::from_ref(phone), "selected", Some(8), route).is_ok()
        };
        assert!(available(&phone));
        phone.device_id = 9;
        assert!(!available(&phone));
        phone.device_id = 8;
        let original = phone.clone();
        phone.connection_type = Connection::Network("192.0.2.9".parse().unwrap());
        assert!(exact_phone(&[original, phone.clone()], "selected", Some(8), route).is_err());
        assert!(!available(&phone));
        phone.connection_type = Connection::Usb;
        assert!(!available(&phone));
        assert_eq!(saved_transport(DaemonTransport::Usb, &Connection::Usb), DaemonTransport::Usb);
        let scoped = Connection::Network("fe80::1".parse().unwrap());
        assert_eq!(saved_transport(DaemonTransport::Network, &scoped), DaemonTransport::Network);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn direct_wifi_reads_the_complete_service_reply_without_a_mux_relay() {
        use tokio::io::AsyncWriteExt;
        let service = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = service.local_addr().unwrap();
        let sender = tokio::spawn(async move {
            let (mut stream, _) = service.accept().await.unwrap();
            stream.write_u32(5).await.unwrap();
            stream.write_all(b"reply").await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let (socket, relay) = tokio::io::duplex(64);
        drop(relay);
        let mux = UsbmuxdConnection::new(Box::new(socket), 0);
        let mut client = DaemonTransport::DirectWifi(address.ip())
            .open_port(mux, 8, address.port(), "test")
            .await.unwrap();
        assert_eq!(client.read_raw(4).await.unwrap(), 5u32.to_be_bytes());
        assert_eq!(client.read_raw(5).await.unwrap(), b"reply");
        sender.await.unwrap();
    }

    #[tokio::test]
    async fn failed_service_keeps_exact_stage_and_sanitized_problem() {
        let mut report = CheckReport::default();
        report.afc_read = true;
        let result = step(&mut report, Stage::InstallationProxyStart, async {
            Err::<(), _>(IdeviceError::UnexpectedResponse(
                "secret sentinel 192.0.2.1".into(),
            ))
        })
        .await;
        assert_eq!(result, Err(Problem::ServiceFailed));
        let value = serde_json::to_value(&report).unwrap();
        assert_eq!(value["stage"], "installationProxyStart");
        assert_eq!(value["problem"], "serviceFailed");
        assert_eq!(value["afcRead"], true);
        assert_eq!(value["watchVerified"], false);
        assert!(!value.to_string().contains("sentinel"));
        assert!(!value.to_string().contains("192.0.2.1"));
        assert!(!report.connected);
    }

    #[test]
    fn immutable_original_preserves_watch_and_cleans_only_its_own_copy() {
        use std::{fs, io::Write};
        use zip::{ZipWriter, write::SimpleFileOptions};
        let root = std::env::temp_dir().join(format!(
            "iloader-manual-original-test-{}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let source = root.join("original.ipa");
        let mut zip = ZipWriter::new(fs::File::create(&source).unwrap());
        for (path, id) in [
            ("Payload/Main.app/Info.plist", "test.main"),
            ("Payload/Main.app/Watch/Watch.app/Info.plist", "test.watch"),
        ] {
            zip.start_file(path, SimpleFileOptions::default()).unwrap();
            write!(zip,"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>{id}</string></dict></plist>").unwrap();
        }
        zip.finish().unwrap();
        let original = Original::retain(&source, &root).unwrap();
        assert!(original.has_watch());
        fs::write(&source, b"user replaced the original file").unwrap();
        assert!(
            crate::renewal::archive::inspect(&original.path())
                .unwrap()
                .has_watch
        );
        assert!(require_watch_content(original.has_watch(), false).is_err());
        assert!(require_watch_content(false, true).is_err());
        assert!(require_watch_content(true, true).is_ok());
        let copy = original.path();
        drop(original);
        assert!(!copy.exists());
        assert_eq!(
            fs::read(&source).unwrap(),
            b"user replaced the original file"
        );
        fs::remove_file(&source).unwrap();
        fs::remove_dir(root).unwrap();
    }
}

//! Connect to the explicitly enrolled Watch without creating any new trust.
use super::{
    Bundle, CompanionProxy, IdeviceProvider, InstallProgress, InstallStage, ProgressObserver,
    Report, WATCH_LOCKDOWN_PORT, WATCH_LOCKDOWN_SERVICE,
    connect_forwarded_watch_port, install_watch_app_with_retry, watch_step,
};
use crate::sideload::lockdown_tls::start_pinned_lockdown_session;
use idevice::{IdeviceService, pairing_file::PairingFile};
use rootcause::prelude::*;

#[derive(Debug, thiserror::Error)]
pub enum SavedWatchError {
    #[error("The iPhone does not have exactly the enrolled Watch paired")]
    WrongWatch,
    #[error("Saved Watch trust did not authenticate")]
    TrustRequired,
    #[error("Developer Mode is disabled or unconfirmed on the Watch")]
    DeveloperMode,
}

#[derive(Clone, Copy, Debug, thiserror::Error)]
pub enum SavedWatchStage {
    #[error("Opening the iPhone companion registry service")]
    RegistryService,
    #[error("Checking the iPhone Watch registry")]
    Registry,
    #[error("Opening Watch forwarding on the iPhone")]
    ForwardRequest,
    #[error("Opening the forwarded Watch socket")]
    ForwardSocket,
    #[error("Authenticating the saved Watch key")]
    Authenticate,
    #[error("Checking Watch identity and Developer Mode")]
    WatchStatus,
    #[error("Closing Watch forwarding")]
    CloseForward,
}

impl SavedWatchStage {
    pub fn code(self) -> &'static str {
        match self {
            Self::RegistryService => "companionRegistryService",
            Self::Registry => "companionRegistry",
            Self::ForwardRequest => "forwardRequest",
            Self::ForwardSocket => "forwardedSocket",
            Self::Authenticate => "watchAuthentication",
            Self::WatchStatus => "watchStatus",
            Self::CloseForward => "closeForwarding",
        }
    }
}

pub struct SavedWatchStatus {
    pub name: String,
    pub developer_mode: bool,
}

enum Operation<'a> {
    Check,
    Lookup { id: &'a str, result: &'a mut Option<plist::Value>, profiles: &'a mut Vec<Vec<u8>> },
    Install {
        apps: &'a [Bundle],
        observer: &'a ProgressObserver<'a>,
    },
}

fn require_bound_watch(
    registry: &[String],
    pairing_id: Option<&str>,
    expected: &str,
) -> Result<(), SavedWatchError> {
    match registry {
        [id] if !expected.is_empty() && id == expected && pairing_id == Some(expected) => Ok(()),
        _ => Err(SavedWatchError::WrongWatch),
    }
}

async fn forward_watch_lockdown<F, Fut>(
    mut connect: F,
    expected_watch: &str,
    pairing_id: Option<&str>,
) -> Result<u16, Report>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<CompanionProxy, Report>>,
{
    use std::time::Duration;

    if expected_watch.is_empty() || pairing_id != Some(expected_watch) {
        bail!(SavedWatchError::WrongWatch);
    }
    // An empty or closed registry can be transient after a reconnect. Wait
    // briefly for a device event, then re-read on a new proxy. The event is
    // only a wake-up signal and never establishes the identity of the target.
    for attempt in 0..2 {
        let mut proxy = connect().await.context(SavedWatchStage::RegistryService)?;
        match watch_step(proxy.get_device_registry()).await {
            Ok(registry) if !registry.is_empty() => {
                require_bound_watch(&registry, pairing_id, expected_watch)
                    .context(SavedWatchStage::Registry)?;
                break;
            }
            Ok(_) if attempt == 1 => bail!(SavedWatchStage::Registry),
            Err(error) if attempt == 1 => return Err(error.context(SavedWatchStage::Registry).into()),
            _ => {}
        }
        drop(proxy);
        let wait = async {
            let mut events = connect().await?.listen_for_devices().await?;
            events.next().await?;
            Ok::<_, Report>(())
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        if let Ok(Err(_)) = tokio::time::timeout_at(deadline, wait).await {
            // A closed event stream is not a device event. Give the registry
            // the rest of its reconnect interval before the final lookup.
            tokio::time::sleep_until(deadline).await;
        }
    }
    // The phone can close the registry socket after its reply. Open a fresh
    // CompanionProxy client for forwarding, as foreground Watch setup does.
    let mut proxy = connect().await.context(SavedWatchStage::ForwardRequest)?;
    watch_step(proxy.start_forwarding_service_port(
        WATCH_LOCKDOWN_PORT,
        Some(WATCH_LOCKDOWN_SERVICE),
        None,
    ))
    .await
    .context(SavedWatchStage::ForwardRequest)
    .map_err(Into::into)
}

async fn run(
    phone: &impl IdeviceProvider,
    expected_watch: &str,
    pairing: &PairingFile,
    operation: Operation<'_>,
) -> Result<SavedWatchStatus, Report> {
    let forwarded_port = forward_watch_lockdown(
        || watch_step(CompanionProxy::connect(phone)),
        expected_watch,
        pairing.udid.as_deref(),
    )
    .await?;
    let result: Result<SavedWatchStatus, Report> = async {
        let connection = connect_forwarded_watch_port(phone, forwarded_port, "lockdown")
            .await
            .context(SavedWatchStage::ForwardSocket)?;
        let mut lockdown = start_pinned_lockdown_session(connection, pairing)
            .await
            .context(SavedWatchError::TrustRequired)
            .context(SavedWatchStage::Authenticate)?;
        let identity = watch_step(lockdown.get_value(Some("UniqueDeviceID"), None))
            .await
            .context(SavedWatchStage::WatchStatus)?;
        if identity.as_string() != Some(expected_watch) {
            bail!(SavedWatchError::WrongWatch);
        }
        let developer_mode = watch_step(lockdown.get_value(
            Some("DeveloperModeStatus"),
            Some("com.apple.security.mac.amfi"),
        ))
        .await
        .context(SavedWatchStage::WatchStatus)?
        .as_boolean()
        .ok_or_else(|| report!(SavedWatchError::DeveloperMode))?;
        let name = watch_step(lockdown.get_value(Some("DeviceName"), None))
            .await
            .ok()
            .and_then(|value| value.as_string().map(str::to_owned))
            .unwrap_or_else(|| "Apple Watch".into());
        if let Operation::Lookup { id, result, profiles } = operation {
            *result = lookup_service(phone, &mut lockdown, pairing, id, None).await?;
            // Some watchOS versions may not expose the profile inventory.
            let _ = lookup_service(phone, &mut lockdown, pairing, id, Some(profiles)).await;
        } else if let Operation::Install { apps, observer } = operation {
            if !developer_mode {
                bail!(SavedWatchError::DeveloperMode);
            }
            for (index, app) in apps.iter().enumerate() {
                let positioned = |mut update: InstallProgress| {
                    update.app_index = Some(index + 1);
                    update.app_count = Some(apps.len());
                    observer(update);
                };
                positioned(InstallProgress::stage(InstallStage::WatchConnect));
                install_watch_app_with_retry(
                    phone, &mut lockdown, pairing, false, true, app, &|_| {}, &positioned,
                )
                .await?;
            }
        }
        Ok(SavedWatchStatus { name, developer_mode })
    }
    .await;
    let cleanup = async {
        let mut proxy = watch_step(CompanionProxy::connect(phone)).await?;
        watch_step(proxy.stop_forwarding_service_port(WATCH_LOCKDOWN_PORT)).await
    }
    .await;
    let status = result?;
    cleanup.context(SavedWatchStage::CloseForward)?;
    Ok(status)
}

/// Query the actual companion via the pinned Watch session, independently of
/// the version embedded in the iPhone application.
pub async fn lookup_saved_watch_app(
    phone: &impl IdeviceProvider,
    watch: &str,
    pairing: &PairingFile,
    id: &str,
) -> Result<(Option<plist::Value>, Vec<Vec<u8>>), Report> {
    let mut result = None;
    let mut profiles = Vec::new();
    run(phone, watch, pairing, Operation::Lookup { id, result: &mut result, profiles: &mut profiles }).await?;
    Ok((result, profiles))
}

async fn lookup_service(
    phone: &impl IdeviceProvider,
    lockdown: &mut super::LockdownClient,
    pairing: &PairingFile,
    id: &str,
    profiles: Option<&mut Vec<Vec<u8>>>,
) -> Result<Option<plist::Value>, Report> {
    use idevice::{installation_proxy::InstallationProxyClient, misagent::MisagentClient};
    let service = if profiles.is_some() { MisagentClient::service_name() } else { InstallationProxyClient::service_name() };
    let (port, tls) = watch_step(lockdown.start_service(service.as_ref())).await?;
    let mut proxy = watch_step(CompanionProxy::connect(phone)).await?;
    let forwarded = watch_step(proxy.start_forwarding_service_port(port, Some(service.as_ref()), None)).await?;
    let result = async {
        let mut socket = connect_forwarded_watch_port(phone, forwarded, service.as_ref()).await?;
        if tls {
            socket = super::bounded_operation(
                crate::sideload::lockdown_tls::secure_paired_socket(socket, pairing)
            ).await?;
        }
        if let Some(target) = profiles {
            *target = watch_step(MisagentClient::new(socket).copy_all()).await?;
            return Ok(None);
        }
        let mut proxy = InstallationProxyClient::new(socket);
        Ok::<_, Report>(watch_step(proxy.get_apps(Some("User"), Some(vec![id.into()]))).await?.remove(id))
    }.await;
    let mut proxy = watch_step(CompanionProxy::connect(phone)).await?;
    watch_step(proxy.stop_forwarding_service_port(port)).await?;
    result
}

pub async fn check_saved_watch(
    phone: &impl IdeviceProvider,
    expected_watch: &str,
    pairing: &PairingFile,
) -> Result<SavedWatchStatus, Report> {
    run(phone, expected_watch, pairing, Operation::Check).await
}

pub async fn install_saved_watch_apps(
    phone: &impl IdeviceProvider,
    expected_watch: &str,
    pairing: &PairingFile,
    apps: &[Bundle],
    observer: &ProgressObserver<'_>,
) -> Result<(), Report> {
    if apps.is_empty() {
        bail!("A saved Watch installation requires an embedded Watch app");
    }
    run(phone, expected_watch, pairing, Operation::Install { apps, observer })
        .await
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::{CompanionProxy, forward_watch_lockdown, require_bound_watch};
    use idevice::Idevice;
    use plist::{Dictionary, Value};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn single_command_proxy(command: &'static str, response: Dictionary) -> CompanionProxy {
        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let length = server.read_u32().await.unwrap() as usize;
            let mut payload = vec![0; length];
            server.read_exact(&mut payload).await.unwrap();
            let request: Dictionary = plist::from_bytes(&payload).unwrap();
            assert_eq!(request.get("Command").and_then(Value::as_string), Some(command));
            let mut response_xml = Vec::new();
            plist::to_writer_xml(&mut response_xml, &response).unwrap();
            server.write_u32(response_xml.len().try_into().unwrap()).await.unwrap();
            server.write_all(&response_xml).await.unwrap();
        });
        CompanionProxy::new(Idevice::new(Box::new(client), "mock phone"))
    }

    #[tokio::test]
    async fn forwarding_uses_a_fresh_proxy_when_registry_socket_closes_after_reply() {
        let registry = single_command_proxy(
            "GetDeviceRegistry",
            Dictionary::from_iter([("PairedDevicesArray", Value::Array(vec!["watch-a".into()]))]),
        );
        let forwarding = single_command_proxy(
            "StartForwardingServicePort",
            Dictionary::from_iter([("CompanionProxyServicePort", Value::Integer(34567.into()))]),
        );
        let mut sockets = [registry, forwarding].into_iter();
        let opened = forward_watch_lockdown(
            || std::future::ready(Ok(sockets.next().expect("unexpected proxy connection"))),
            "watch-a",
            Some("watch-a"),
        )
        .await
        .unwrap();
        assert_eq!(opened, 34567);
        assert!(sockets.next().is_none());
    }

    #[tokio::test]
    async fn temporary_empty_registry_recovers_only_after_exact_watch_is_listed() {
        for recovered in [Some("watch-a"), Some("another-watch"), None] {
            let mut sockets = vec![
                single_command_proxy("GetDeviceRegistry", Dictionary::from_iter([
                    ("PairedDevicesArray", Value::Array(vec![])),
                ])),
                single_command_proxy("StartListeningForDevices", Dictionary::new()),
                single_command_proxy("GetDeviceRegistry", Dictionary::from_iter([
                    ("PairedDevicesArray", Value::Array(recovered.into_iter().map(Value::from).collect())),
                ])),
            ];
            if recovered == Some("watch-a") {
                sockets.push(single_command_proxy("StartForwardingServicePort", Dictionary::from_iter([
                    ("CompanionProxyServicePort", Value::Integer(34567.into())),
                ])));
            }
            let mut sockets = sockets.into_iter();
            let result = forward_watch_lockdown(
                || std::future::ready(Ok(sockets.next().expect("unexpected proxy connection"))),
                "watch-a", Some("watch-a"),
            ).await;
            match recovered {
                Some("watch-a") => assert_eq!(result.unwrap(), 34567),
                Some(_) => assert!(result.unwrap_err().iter_reports().any(|r|
                    r.downcast_current_context::<super::SavedWatchError>().is_some())),
                None => assert!(!result.unwrap_err().iter_reports().any(|r|
                    r.downcast_current_context::<super::SavedWatchError>().is_some())),
            }
            assert!(sockets.next().is_none());
        }
    }

    #[tokio::test]
    async fn closed_event_stream_allows_time_for_the_registry_to_recover() {
        let start = tokio::time::Instant::now();
        let mut commands = 0;
        let result = forward_watch_lockdown(|| {
            commands += 1;
            let proxy = match commands {
                1 | 3 => {
                    let visible = start.elapsed() >= std::time::Duration::from_secs(2);
                    let devices = if visible { vec![Value::from("watch-a")] } else { vec![] };
                    single_command_proxy("GetDeviceRegistry", Dictionary::from_iter([
                        ("PairedDevicesArray", Value::Array(devices)),
                    ]))
                }
                2 => {
                    let (client, closed) = tokio::io::duplex(128);
                    drop(closed);
                    CompanionProxy::new(Idevice::new(Box::new(client), "closed event stream"))
                }
                4 => single_command_proxy("StartForwardingServicePort", Dictionary::from_iter([
                    ("CompanionProxyServicePort", Value::Integer(34567.into())),
                ])),
                _ => panic!("unexpected proxy connection"),
            };
            std::future::ready(Ok(proxy))
        }, "watch-a", Some("watch-a")).await;
        assert_eq!(result.unwrap(), 34567);
    }

    #[test]
    fn requires_the_enrolled_watch_in_both_the_registry_and_pairing_record() {
        assert!(require_bound_watch(&["watch-a".into()], Some("watch-a"), "watch-a").is_ok());
        for (registry, pairing, expected) in [
            (vec!["watch-b".into()], Some("watch-a"), "watch-a"),
            (vec!["watch-a".into()], Some("watch-b"), "watch-a"),
            (vec!["watch-a".into()], None, "watch-a"),
            (vec!["watch-a".into(), "watch-b".into()], Some("watch-a"), "watch-a"),
            (vec!["".into()], Some(""), ""),
        ] {
            assert!(require_bound_watch(&registry, pairing, expected).is_err());
        }
    }
}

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

pub struct SavedWatchStatus {
    pub name: String,
    pub developer_mode: bool,
}

enum Operation<'a> {
    Check,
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

async fn run(
    phone: &impl IdeviceProvider,
    expected_watch: &str,
    pairing: &PairingFile,
    operation: Operation<'_>,
) -> Result<SavedWatchStatus, Report> {
    let forwarded_port = {
        let mut proxy = watch_step(CompanionProxy::connect(phone)).await?;
        let registry = watch_step(proxy.get_device_registry()).await?;
        require_bound_watch(&registry, pairing.udid.as_deref(), expected_watch)?;
        watch_step(proxy.start_forwarding_service_port(
            WATCH_LOCKDOWN_PORT,
            Some(WATCH_LOCKDOWN_SERVICE),
            None,
        ))
        .await?
    };
    let result = async {
        let connection = connect_forwarded_watch_port(phone, forwarded_port, "lockdown").await?;
        let mut lockdown = start_pinned_lockdown_session(connection, pairing)
            .await
            .context(SavedWatchError::TrustRequired)?;
        let identity = watch_step(lockdown.get_value(Some("UniqueDeviceID"), None)).await?;
        if identity.as_string() != Some(expected_watch) {
            bail!(SavedWatchError::WrongWatch);
        }
        let developer_mode = watch_step(lockdown.get_value(
            Some("DeveloperModeStatus"),
            Some("com.apple.security.mac.amfi"),
        ))
        .await?
        .as_boolean()
        .ok_or_else(|| report!(SavedWatchError::DeveloperMode))?;
        let name = watch_step(lockdown.get_value(Some("DeviceName"), None))
            .await
            .ok()
            .and_then(|value| value.as_string().map(str::to_owned))
            .unwrap_or_else(|| "Apple Watch".into());
        if let Operation::Install { apps, observer } = operation {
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
    result.and_then(|status| cleanup.map(|()| status))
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
    use super::require_bound_watch;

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

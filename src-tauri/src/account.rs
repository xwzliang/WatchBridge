use futures::FutureExt;
use isideload::{
    auth::apple_account::{AppleAccount, TwoFactorCallbackParams},
    dev::{
        app_ids::{AppIdsApi, ListAppIdsResponse},
        certificates::{CertificatesApi, DevelopmentCertificate},
        developer_session::DeveloperSession,
    },
    sideload::{SideloaderBuilder, builder::MaxCertsBehavior, sideloader::Sideloader},
};
use keyring::Entry;
use rootcause::prelude::Report;
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
pub(crate) use isideload::anisette::macos::MacOsAnisette as DesktopAnisette;
#[cfg(not(target_os = "macos"))]
pub(crate) use isideload::anisette::remote_v3::RemoteV3AnisetteProvider as DesktopAnisette;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Listener, Manager, State, Window};

mod two_factor;

static LOGIN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
use tauri_plugin_store::StoreExt;
use tracing::debug;

use crate::{
    error::AppError,
    secure_storage::{KEYRING_SERVICE, create_sideloading_storage},
    sideload::{SideloaderGuard, SideloaderMutex},
};

#[tauri::command]
pub async fn login_new(
    handle: AppHandle,
    window: Window,
    sideloader_state: State<'_, SideloaderMutex>,
    email: String,
    password: String,
    anisette_server: String,
    save_credentials: bool,
) -> Result<(), AppError> {
    let password = Zeroizing::new(password);
    let account = login(&handle, &window, &email, &password, anisette_server).await?;
    let mut sideloader_guard = sideloader_state.lock().unwrap();
    *sideloader_guard = Some(account);

    if save_credentials {
        let pass_entry = Entry::new(KEYRING_SERVICE, &email).map_err(|e| {
            AppError::KeyringWithMessage(
                "Failed to create entry for credentials".into(),
                e.to_string(),
            )
        })?;
        pass_entry.set_password(&password).map_err(|e| {
            AppError::KeyringWithMessage("Failed to save credentials".into(), e.to_string())
        })?;
        let store = handle
            .store("data.json")
            .map_err(|e| AppError::Misc(format!("Failed to get store: {:?}", e)))?;
        let mut existing_ids = store
            .get("ids")
            .unwrap_or_else(|| Value::Array(vec![]))
            .as_array()
            .cloned()
            .unwrap_or_else(std::vec::Vec::new);
        let value = Value::String(email.clone());
        if !existing_ids.contains(&value) {
            existing_ids.push(value);
        }
        store.set("ids", Value::Array(existing_ids));
    }
    Ok(())
}

#[tauri::command]
pub async fn login_stored(
    handle: AppHandle,
    window: Window,
    email: String,
    anisette_server: String,
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<(), AppError> {
    let pass_entry = Entry::new(KEYRING_SERVICE, &email).map_err(|e| {
        AppError::KeyringWithMessage(
            "Failed to create keyring entry for credentials".to_string(),
            e.to_string(),
        )
    })?;
    let Some(password) = saved_password(pass_entry.get_password())? else {
        forget_saved_login(&handle, &email)?;
        return Err(AppError::KeyringWithMessage(
            "Saved credentials are missing".into(),
            "Sign in again and choose Save credentials to enable saved login.".into(),
        ));
    };
    let password = Zeroizing::new(password);
    let account = login(&handle, &window, &email, &password, anisette_server).await?;
    let mut sideloader_guard = sideloader_state.lock().unwrap();
    *sideloader_guard = Some(account);

    Ok(())
}

#[tauri::command]
pub fn delete_account(handle: AppHandle, email: String) -> Result<(), AppError> {
    let directory = handle
        .path()
        .app_data_dir()
        .map_err(|e| AppError::Filesystem("Failed to locate app data".into(), e.to_string()))?;
    crate::renewal::management::Catalog::acquire(&directory)
        .and_then(|catalog| catalog.forget_account(&email))
        .map_err(AppError::Misc)?;
    let pass_entry = Entry::new(KEYRING_SERVICE, &email).map_err(|e| {
        AppError::KeyringWithMessage(
            "Failed to create keyring entry for credentials".into(),
            e.to_string(),
        )
    })?;
    credential_deleted_or_absent(pass_entry.delete_credential())?;
    // The signing private key is stored per Apple ID (lowercase, as in login()).
    create_sideloading_storage(&handle)?
        .delete(&isideload::sideload::cert_identity::private_key_storage_key(&email.to_lowercase()))
        .map_err(|e| AppError::Storage("Failed to delete signing key".into(), e.to_string()))?;
    // Remove metadata only after deletion succeeded or the credential was already
    // absent. A keyring failure must not hide a credential that still exists.
    forget_saved_login(&handle, &email)
}

fn saved_password(result: Result<String, keyring::Error>) -> Result<Option<String>, AppError> {
    match result {
        Ok(password) => Ok(Some(password)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(error) => Err(AppError::KeyringWithMessage(
            "Failed to get credentials".into(),
            error.to_string(),
        )),
    }
}

fn credential_deleted_or_absent(result: Result<(), keyring::Error>) -> Result<(), AppError> {
    match result {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(error) => Err(AppError::KeyringWithMessage(
            "Failed to delete credentials".into(),
            error.to_string(),
        )),
    }
}

fn forget_saved_login(handle: &AppHandle, email: &str) -> Result<(), AppError> {
    let store = handle
        .store("data.json")
        .map_err(|e| AppError::Misc(format!("Failed to get store: {:?}", e)))?;
    let mut existing_ids = store
        .get("ids")
        .unwrap_or_else(|| Value::Array(vec![]))
        .as_array()
        .cloned()
        .unwrap_or_else(std::vec::Vec::new);
    existing_ids.retain(|v| v.as_str().is_none_or(|s| s != email));
    store.set("ids", Value::Array(existing_ids));
    store
        .save()
        .map_err(|e| AppError::Storage("Unable to save account list".into(), e.to_string()))?;
    Ok(())
}

#[cfg(test)]
mod credential_tests {
    use super::*;

    #[test]
    fn stale_metadata_requires_sign_in_without_attempting_authentication() {
        assert!(
            saved_password(Err(keyring::Error::NoEntry))
                .unwrap()
                .is_none()
        );
        assert!(credential_deleted_or_absent(Err(keyring::Error::NoEntry)).is_ok());
        assert!(credential_deleted_or_absent(Ok(())).is_ok());
    }

    #[test]
    fn real_keyring_failures_are_not_treated_as_missing_credentials() {
        assert!(
            saved_password(Err(keyring::Error::Invalid(
                "test".into(),
                "unavailable".into()
            )))
            .is_err()
        );
        assert!(
            credential_deleted_or_absent(Err(keyring::Error::Invalid(
                "test".into(),
                "unavailable".into()
            )))
            .is_err()
        );
    }
}

#[tauri::command]
pub fn logged_in_as(sideloader_state: State<'_, SideloaderMutex>) -> Option<String> {
    let sideloader_guard = sideloader_state.lock().unwrap();
    if let Some(account) = &*sideloader_guard {
        return Some(account.get_email().to_string());
    }
    None
}

#[tauri::command]
pub fn invalidate_account(sideloader_state: State<'_, SideloaderMutex>) {
    let mut sideloader_guard = sideloader_state.lock().unwrap();
    *sideloader_guard = None;
}

#[tauri::command]
pub fn reset_anisette_state() -> Result<bool, AppError> {
    let state_entry = Entry::new(KEYRING_SERVICE, "anisette_state").map_err(|e| {
        AppError::KeyringWithMessage(
            "Failed to create keyring entry for anisette".into(),
            e.to_string(),
        )
    })?;

    match state_entry.delete_credential() {
        Ok(_) => {
            debug!("Anisette state deleted from keyring.");
            Ok(true)
        }
        Err(keyring::Error::NoEntry) => {
            debug!("No existing anisette state found in keyring, nothing to delete.");
            Ok(false)
        }
        Err(e) => Err(AppError::KeyringWithMessage(
            "Failed to delete anisette state".into(),
            e.to_string(),
        )),
    }
}

/// -23782 fallback identity: used only when Apple rejects the server-reported
/// one for the account (macOS 27.0 shipping build, same version claim as
/// upstream iLoader). Drop it once servers report an accepted identity.
#[cfg(not(target_os = "macos"))]
fn apple_client_identity() -> isideload::anisette::AnisetteClientInfo {
    isideload::anisette::AnisetteClientInfo {
        client_info: "<Mac15,7> <macOS;27.0;26A428> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
            .into(),
        user_agent: "akd/1.0 CFNetwork/811.5.4".into(),
    }
}

const LOCAL_MACOS_ANISETTE: &str = "native:macos";

pub(crate) fn renewal_anisette_setting(value: &str) -> Result<String, String> {
    if cfg!(target_os = "macos") && value == LOCAL_MACOS_ANISETTE {
        return Ok(LOCAL_MACOS_ANISETTE.into());
    }
    let url = reqwest::Url::parse(value).map_err(|_| "Invalid anisette URL")?;
    if url.scheme() != "https" || url.host_str().is_none() || !url.username().is_empty()
        || url.password().is_some() || url.query().is_some() || url.fragment().is_some()
    {
        return Err("Background anisette requires HTTPS without embedded credentials".into());
    }
    if cfg!(target_os = "macos") {
        // A saved HTTPS setting from an older version selects the same local provider.
        Ok(LOCAL_MACOS_ANISETTE.into())
    } else {
        Ok(url.to_string())
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn desktop_anisette(_configured: &str) -> Result<DesktopAnisette, Report> {
    Ok(DesktopAnisette)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn desktop_anisette(configured: &str) -> Result<DesktopAnisette, Report> {
    let url = if configured.starts_with("http") {
        configured.to_owned()
    } else {
        format!("https://{configured}")
    };
    let keyring = isideload::util::keyring_storage::KeyringStorage::new(KEYRING_SERVICE.into());
    Ok(DesktopAnisette::default()?
        .set_serial_number("0".into())
        .set_storage(Box::new(keyring))
        .set_url(&url))
}

pub(crate) fn account_builder(
    email: &str,
    provider: DesktopAnisette,
) -> isideload::auth::builder::AppleAccountBuilder {
    let builder = AppleAccount::builder(email).anisette_provider(provider);
    #[cfg(not(target_os = "macos"))]
    let builder = builder.fallback_client_identity(Some(apple_client_identity()));
    builder
}

async fn login(
    app: &AppHandle,
    window: &Window,
    email: &str,
    password: &str,
    anisette_server: String,
) -> Result<Sideloader, AppError> {
    let _login_guard = LOGIN_LOCK.try_lock().map_err(|_| {
        AppError::Misc("Another sign-in is in progress. Finish or cancel it first.".into())
    })?;
    let tfa_closure = {
        let window = window.clone();
        move |params: TwoFactorCallbackParams| {
            let window = window.clone();
            async move { two_factor::request(&window, params).await }.boxed()
        }
    };

    let storage = create_sideloading_storage(app)?;
    let provider = desktop_anisette(&anisette_server)?;
    let mut account = account_builder(&email.to_lowercase(), provider)
        .login(password, Box::new(tfa_closure))
        .await?;

    debug!("Logged in");

    let dev_session = DeveloperSession::from_account(&mut account).await?;

    debug!("Created developer session");

    let max_certs_callback = {
        let window_clone = window.clone();
        move |certs: &Vec<DevelopmentCertificate>| -> Option<Vec<String>> {
            let cert_infos: Vec<CertificateInfo> = certs
                .iter()
                .map(|cert| CertificateInfo {
                    name: cert.name.clone(),
                    certificate_id: cert.certificate_id.clone(),
                    serial_number: cert.serial_number.clone(),
                    machine_name: cert.machine_name.clone(),
                    machine_id: cert.machine_id.clone(),
                })
                .collect();
            window_clone
                .emit("max-certs-reached", cert_infos)
                .expect("Failed to emit max-certs-reached event");

            let (tx, rx) = std::sync::mpsc::channel::<Option<Vec<String>>>();
            let handler_id = window_clone.listen("max-certs-response", move |event| {
                let certs = event.payload();
                let certs = serde_json::from_str::<Option<Vec<String>>>(certs).unwrap_or(None);
                let _ = tx.send(certs);
            });

            let result = rx.recv_timeout(Duration::from_secs(300));
            window_clone.unlisten(handler_id);
            result.unwrap_or(None)
        }
    };

    // TODO: Team Selection

    let sideloader = SideloaderBuilder::new(dev_session, email.to_lowercase())
        .machine_name("iloader".into())
        .storage(storage)
        .max_certs_behavior(MaxCertsBehavior::Prompt(Box::new(max_certs_callback)))
        .build();

    debug!("Built sideloader");

    Ok(sideloader)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateInfo {
    pub name: Option<String>,
    pub certificate_id: Option<String>,
    pub serial_number: Option<String>,
    pub machine_name: Option<String>,
    pub machine_id: Option<String>,
}

#[tauri::command]
pub async fn get_certificates(
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<Vec<CertificateInfo>, AppError> {
    let mut sideloader = SideloaderGuard::take(&sideloader_state)?;

    let team = sideloader.get_mut().get_team().await?;
    let dev_session = sideloader.get_mut().get_dev_session();

    let certificates = dev_session.list_all_development_certs(&team, None).await?;

    Ok(certificates
        .into_iter()
        .map(|cert| CertificateInfo {
            name: cert.name,
            certificate_id: cert.certificate_id,
            serial_number: cert.serial_number,
            machine_name: cert.machine_name,
            machine_id: cert.machine_id,
        })
        .collect())
}

#[tauri::command]
pub async fn revoke_certificate(
    serial_number: String,
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<(), AppError> {
    let mut sideloader = SideloaderGuard::take(&sideloader_state)?;

    let team = sideloader.get_mut().get_team().await?;
    let dev_session = sideloader.get_mut().get_dev_session();

    dev_session
        .revoke_development_cert(&team, &serial_number, None)
        .await?;

    Ok(())
}

#[tauri::command]
pub async fn list_app_ids(
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<ListAppIdsResponse, AppError> {
    let mut sideloader = SideloaderGuard::take(&sideloader_state)?;

    let team = sideloader.get_mut().get_team().await?;
    let dev_session = sideloader.get_mut().get_dev_session();

    let response = dev_session.list_app_ids(&team, None).await?;

    Ok(response.clone())
}

#[tauri::command]
pub async fn delete_app_id(
    app_id_id: String,
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<(), AppError> {
    let mut sideloader = SideloaderGuard::take(&sideloader_state)?;

    let team = sideloader.get_mut().get_team().await?;
    let dev_session = sideloader.get_mut().get_dev_session();

    dev_session.delete_app_id(&team, &app_id_id, None).await?;

    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
mod macos_account_tests {
    use super::*;

    #[test]
    #[ignore = "checks the current user's system Keychain with a temporary synthetic value"]
    fn local_keychain_roundtrip_cleans_up_the_test_item() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap();
        let key = format!(
            "watchbridge-verification-{}-{}",
            std::process::id(),
            now.as_nanos()
        );
        let entry = Entry::new(KEYRING_SERVICE, &key).unwrap();
        entry.set_password("synthetic verification value").unwrap();
        let saved = entry.get_password();
        entry.delete_credential().unwrap();
        assert!(saved.is_ok_and(|value| value == "synthetic verification value"));
    }
}

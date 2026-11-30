use std::sync::atomic::{AtomicBool, Ordering};

use isideload::util::{
    keyring_storage::KeyringStorage, storage::SideloadingStorage,
};
use tauri::AppHandle;
use tracing::warn;

use crate::error::AppError;

#[cfg(target_os = "macos")]
mod macos_vault;
#[cfg(target_os = "macos")]
pub(crate) use macos_vault::{configure as configure_vault, read_grouped_secret, read_grouped_secret_without_prompt};

/// Credential Manager service name. Deliberately different from the original
/// iloader's "iloader", so this fork never reads or overwrites its saved data.
pub(crate) const KEYRING_SERVICE: &str = "io.github.xwzliang.watchbridge-local";

static FORCE_DISABLE_KEYRING: AtomicBool = AtomicBool::new(false);

pub(crate) fn background_keyring_enabled() -> bool {
    !FORCE_DISABLE_KEYRING.load(Ordering::Relaxed)
}

#[tauri::command]
pub fn force_disable_keyring(force: bool) {
    FORCE_DISABLE_KEYRING.store(force, Ordering::Relaxed);

    if force {
        warn!("Keyring has been forcefully disabled by the user.");
    } else {
        let available = check_keyring_available();
        if !available {
            warn!("Keyring is not available and cannot be enabled.");
        }
    }
}

#[tauri::command]
pub fn keyring_available() -> bool {
    !FORCE_DISABLE_KEYRING.load(Ordering::Relaxed) && check_keyring_available()
}

#[cfg(target_os = "macos")]
fn check_keyring_available() -> bool {
    use security_framework::os::macos::keychain::{SecKeychain, SecPreferencesDomain};
    SecKeychain::default_for_domain(SecPreferencesDomain::User).is_ok()
}

#[cfg(not(target_os = "macos"))]
fn check_keyring_available() -> bool {
    let entry = keyring::Entry::new(KEYRING_SERVICE, "test");
    if let Ok(entry) = entry {
        return entry.set_password("test").is_ok() && entry.get_password().is_ok();
    }
    false
}

pub fn create_sideloading_storage(
    _app: &AppHandle,
) -> Result<Box<dyn SideloadingStorage>, AppError> {
    if keyring_available() {
        Ok(Box::new(KeyringStorage::new(KEYRING_SERVICE.to_string())))
    } else {
        Err(AppError::Misc(
            "Unlock or enable the system keyring to use this local WatchBridge build.".into(),
        ))
    }
}

/// The existing-certificate policy only reads signing data. On macOS it
/// uses the grouped Keychain item without opening a system approval dialog.
pub(crate) fn existing_signing_storage() -> Box<dyn SideloadingStorage> {
    #[cfg(target_os = "macos")]
    return Box::new(GroupedSigningStorage);
    #[cfg(not(target_os = "macos"))]
    Box::new(KeyringStorage::new(KEYRING_SERVICE.into()))
}

#[cfg(target_os = "macos")]
struct GroupedSigningStorage;

#[cfg(target_os = "macos")]
impl SideloadingStorage for GroupedSigningStorage {
    fn retrieve(&self, key: &str) -> Result<Option<String>, rootcause::Report> {
        let bytes = match read_grouped_secret_without_prompt(key) {
            Ok(bytes) => bytes,
            Err(keyring::Error::NoEntry) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let value = String::from_utf8(bytes).map_err(|_| rootcause::report!("Invalid saved signing data"))?;
        Ok(Some(value))
    }

    fn store(&self, _key: &str, _value: &str) -> Result<(), rootcause::Report> {
        Err(rootcause::report!("Existing signing storage is read-only"))
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn grouped_signing_key_available(account: &str) -> Result<bool, rootcause::Report> {
    use isideload::sideload::cert_identity::private_key_storage_key;
    let key = private_key_storage_key(account);
    let secret = GroupedSigningStorage.retrieve(&key)?.map(zeroize::Zeroizing::new);
    Ok(secret.is_some_and(|value| !value.is_empty()))
}

/// Read only the saved storage preference; never probe credentials at startup or scheduling.
pub(crate) fn saved_credentials_policy(
    app: &AppHandle,
) -> crate::renewal::session_diagnostic::StoragePolicy {
    use crate::renewal::session_diagnostic::StoragePolicy;
    use tauri_plugin_store::StoreExt;
    if FORCE_DISABLE_KEYRING.load(Ordering::Relaxed) {
        return StoragePolicy::Disabled;
    }
    let Ok(store) = app.store("preferences.json") else {
        return StoragePolicy::Unavailable;
    };
    match store.get("overrideKeyring") {
        None => StoragePolicy::Allowed,
        Some(value) => match value.as_bool() {
            Some(false) => StoragePolicy::Allowed,
            Some(true) => StoragePolicy::Disabled,
            None => StoragePolicy::Unavailable,
        },
    }
}

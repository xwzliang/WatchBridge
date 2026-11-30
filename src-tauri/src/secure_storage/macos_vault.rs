//! Only WatchBridge's own service uses the shared login Keychain item.
use std::{
    any::Any,
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    sync::Arc,
};

use keyring::{
    Credential, Entry, Error, Result,
    credential::{CredentialApi, CredentialBuilderApi},
    macos::{MacCredential, MacCredentialBuilder},
};
use security_framework::os::macos::keychain::SecKeychain;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::KEYRING_SERVICE;

const VAULT_SERVICE: &str = "io.github.xwzliang.watchbridge-local.vault";
const VAULT_ACCOUNT: &str = "v1";
const VAULT_ONLY_TARGET: &str = "watchbridge-vault-only";

fn grouped_entry(key: &str) -> Result<Entry> {
    Entry::new_with_target(VAULT_ONLY_TARGET, KEYRING_SERVICE, key)
}

pub(crate) fn read_grouped_secret(key: &str) -> Result<Vec<u8>> {
    grouped_entry(key)?.get_secret()
}

pub(crate) fn read_grouped_secret_without_prompt(key: &str) -> Result<Vec<u8>> {
    let entry = grouped_entry(key)?;
    let vault = entry.get_credential().downcast_ref::<VaultEntry>().ok_or_else(invalid_vault)?;
    // Lock first so prompt suppression cannot affect another vault operation.
    // If it is busy, fail promptly rather than waiting on a user's approval.
    let _lock = vault.lock_with_wait(false)?;
    let _no_prompts = SecKeychain::disable_user_interaction()
        .map_err(|error| Error::NoStorageAccess(Box::new(error)))?;
    vault.load()?.remove(key).map(|secret| secret.0.clone()).ok_or(Error::NoEntry)
}

#[derive(Serialize, Deserialize)]
struct Secret(Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

type Contents = BTreeMap<String, Secret>;

struct Builder {
    directory: PathBuf,
    migrate: bool,
    vault: Arc<Credential>,
}

pub(crate) fn configure(app_data: &Path, migrate: bool) {
    let vault = MacCredential::new_with_target(None, VAULT_SERVICE, VAULT_ACCOUNT)
        .expect("fixed WatchBridge Keychain item identifiers are valid");
    keyring::set_default_credential_builder(Box::new(Builder {
        directory: app_data.join("credential-vault"),
        migrate,
        vault: Arc::new(vault),
    }));
}

impl CredentialBuilderApi for Builder {
    fn build(&self, target: Option<&str>, service: &str, user: &str) -> Result<Box<Credential>> {
        if service != KEYRING_SERVICE || !matches!(target, None | Some(VAULT_ONLY_TARGET)) {
            return MacCredentialBuilder {}.build(target, service, user);
        }
        let legacy = match target {
            Some(VAULT_ONLY_TARGET) => None,
            _ => Some(MacCredentialBuilder {}.build(None, service, user)?),
        };
        Ok(Box::new(VaultEntry {
            directory: self.directory.clone(),
            migrate: self.migrate,
            vault: self.vault.clone(),
            key: user.to_owned(),
            legacy,
        }))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct VaultEntry {
    directory: PathBuf,
    migrate: bool,
    vault: Arc<Credential>,
    key: String,
    legacy: Option<Box<Credential>>,
}

impl VaultEntry {
    fn lock(&self) -> Result<File> {
        self.lock_with_wait(self.migrate)
    }

    fn lock_with_wait(&self, wait: bool) -> Result<File> {
        let lock = || -> std::io::Result<File> {
            fs::create_dir_all(&self.directory)?;
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(self.directory.join("install.lock"))?;
            // The desktop can look up USB and Wi-Fi records concurrently.
            // A terminal check should never wait for an interactive approval.
            if wait {
                file.lock()?;
            } else {
                file.try_lock()?;
            }
            Ok(file)
        };
        lock().map_err(|_| {
            Error::NoStorageAccess(Box::new(std::io::Error::other(
                "WatchBridge credential storage is busy or unavailable",
            )))
        })
    }

    fn load(&self) -> Result<Contents> {
        let bytes = match self.vault.get_secret() {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(Error::NoEntry) => return Ok(Contents::new()),
            Err(error) => return Err(error),
        };
        serde_json::from_slice(&bytes).map_err(|_| invalid_vault())
    }

    fn save(&self, contents: &Contents) -> Result<()> {
        let mut bytes = Zeroizing::new(Vec::new());
        serde_json::to_writer(&mut *bytes, contents).map_err(|_| invalid_vault())?;
        self.vault.set_secret(&bytes)
    }
}

fn invalid_vault() -> Error {
    Error::PlatformFailure(Box::new(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "WatchBridge credential item could not be decoded or encoded",
    )))
}

impl CredentialApi for VaultEntry {
    fn set_secret(&self, secret: &[u8]) -> Result<()> {
        let _lock = self.lock()?;
        let mut contents = self.load()?;
        contents.insert(self.key.clone(), Secret(secret.to_vec()));
        self.save(&contents)
    }

    fn get_secret(&self) -> Result<Vec<u8>> {
        let _lock = self.lock()?;
        let mut contents = self.load()?;
        if let Some(secret) = contents.remove(&self.key) {
            return Ok(secret.0.clone());
        }
        let legacy = self.legacy.as_ref().ok_or(Error::NoEntry)?;
        let secret = Zeroizing::new(legacy.get_secret()?);
        if self.migrate {
            contents.insert(self.key.clone(), Secret(secret.to_vec()));
            self.save(&contents)?;
        }
        Ok(secret.to_vec())
    }

    fn delete_credential(&self) -> Result<()> {
        let _lock = self.lock()?;
        let mut contents = self.load()?;
        // Remove the prior copy first to prevent a later fallback from restoring it.
        let mut deleted = false;
        if let Some(legacy) = &self.legacy {
            match legacy.delete_credential() {
                Ok(()) => deleted = true,
                Err(Error::NoEntry) => (),
                Err(error) => return Err(error),
            }
        }
        if contents.remove(&self.key).is_some() {
            // Keep the shared item's ACL even after the last credential is removed.
            self.save(&contents)?;
            deleted = true;
        }
        if deleted { Ok(()) } else { Err(Error::NoEntry) }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn debug_fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WatchBridge Keychain credential")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keyring::mock::MockCredential;

    fn directory() -> PathBuf {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("watchbridge-vault-{}-{now}", std::process::id()))
    }

    fn entry(directory: &Path, vault: Arc<Credential>, key: &str) -> VaultEntry {
        VaultEntry {
            directory: directory.into(),
            migrate: true,
            vault,
            key: key.into(),
            legacy: Some(Box::new(MockCredential::default())),
        }
    }

    #[test]
    fn migration_and_removal_preserve_other_records() {
        let directory = directory();
        let vault = Arc::new(MockCredential::default());
        let password = entry(&directory, vault.clone(), "sign-in");
        let pairing = entry(&directory, vault.clone(), "watch-trust");
        password.legacy.as_ref().unwrap()
            .set_password("synthetic old password")
            .unwrap();
        assert_eq!(password.get_password().unwrap(), "synthetic old password");
        pairing.set_secret(&[0, 255]).unwrap();
        password.set_password("synthetic new password").unwrap();
        assert_eq!(password.get_password().unwrap(), "synthetic new password");
        password.delete_credential().unwrap();
        assert!(matches!(password.get_secret(), Err(Error::NoEntry)));
        assert!(matches!(
            password.legacy.as_ref().unwrap().get_secret(),
            Err(Error::NoEntry)
        ));
        assert_eq!(pairing.get_secret().unwrap(), [0, 255]);
        pairing.delete_credential().unwrap();
        assert_eq!(vault.get_secret().unwrap(), b"{}");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn explicit_pairing_can_create_trust_without_reading_legacy() {
        let directory = directory();
        let vault = Arc::new(MockCredential::default());
        let builder = Builder {
            directory: directory.clone(),
            migrate: true,
            vault,
        };
        let grouped = builder
            .build(Some(VAULT_ONLY_TARGET), KEYRING_SERVICE, "watch-trust")
            .unwrap();
        let credential = grouped.as_any().downcast_ref::<VaultEntry>().unwrap();
        assert!(credential.legacy.is_none());
        assert!(matches!(grouped.get_secret(), Err(Error::NoEntry)));
        grouped.set_secret(b"new paired trust").unwrap();
        let ordinary = builder.build(None, KEYRING_SERVICE, "watch-trust").unwrap();
        assert_eq!(ordinary.get_secret().unwrap(), b"new paired trust");
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_read_only_check_can_use_a_legacy_record_without_migrating_it() {
        let directory = directory();
        let vault = Arc::new(MockCredential::default());
        let mut pairing = entry(&directory, vault.clone(), "watch-trust");
        pairing.migrate = false;
        pairing.legacy.as_ref().unwrap().set_secret(&[0, 255]).unwrap();
        assert_eq!(pairing.get_secret().unwrap(), [0, 255]);
        assert!(matches!(vault.get_secret(), Err(Error::NoEntry)));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn concurrent_desktop_requests_wait_and_terminal_checks_fail_fast() {
        let directory = directory();
        let vault = Arc::new(MockCredential::default());
        let mut password = entry(&directory, vault.clone(), "sign-in");
        let lock = password.lock().unwrap();
        password.migrate = false;
        assert!(matches!(password.get_secret(), Err(Error::NoStorageAccess(_))));
        let pairing = entry(&directory, vault.clone(), "watch-trust");
        let (complete, completion) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            complete.send(pairing.set_secret(b"synthetic")).unwrap();
        });
        assert!(matches!(
            completion.recv_timeout(std::time::Duration::from_millis(50)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        drop(lock);
        completion.recv().unwrap().unwrap();
        worker.join().unwrap();
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_corrupted_vault_is_not_replaced_or_bypassed() {
        let directory = directory();
        let vault = Arc::new(MockCredential::default());
        let password = entry(&directory, vault.clone(), "sign-in");
        password.legacy.as_ref().unwrap()
            .set_password("synthetic old password")
            .unwrap();
        vault.set_secret(b"invalid vault bytes").unwrap();
        assert!(matches!(password.get_secret(), Err(Error::PlatformFailure(_))));
        assert!(matches!(password.set_secret(b"replacement"), Err(Error::PlatformFailure(_))));
        assert_eq!(vault.get_secret().unwrap(), b"invalid vault bytes");
        std::fs::remove_dir_all(directory).unwrap();
    }
}

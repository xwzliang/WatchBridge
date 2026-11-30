//! A trusted Watch record stays local to the macOS login Keychain.
use idevice::pairing_file::PairingFile;
use keyring::{Entry, Error};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{error::AppError, secure_storage::KEYRING_SERVICE};

fn storage_error() -> AppError {
    AppError::Misc("err.watch_local_pairing_storage".into())
}

fn key(phone: &str, watch: &str) -> String {
    let mut hash = Sha256::new();
    hash.update((phone.len() as u64).to_be_bytes());
    hash.update(phone.as_bytes());
    hash.update(watch.as_bytes());
    let digest: String = hash.finalize().iter().map(|byte| format!("{byte:02x}")).collect();
    format!("saved-watch-pairing-v1-{digest}")
}

fn entry(phone: &str, watch: &str) -> Result<Entry, AppError> {
    Entry::new(KEYRING_SERVICE, &key(phone, watch)).map_err(|_| storage_error())
}

pub(super) fn save(phone: &str, watch: &str, pairing: &PairingFile) -> Result<(), AppError> {
    // USB Lockdown already authenticated the session and read this UDID.
    let mut bound = pairing.clone();
    bound.udid = Some(watch.into());
    let bytes = Zeroizing::new(bound.serialize().map_err(|_| storage_error())?);
    entry(phone, watch)?.set_secret(&bytes).map_err(|_| storage_error())
}

pub(super) fn load(phone: &str, watch: &str) -> Result<Option<PairingFile>, AppError> {
    decode(entry(phone, watch)?.get_secret(), watch)
}

pub(super) fn load_for_usb_pair(phone: &str, watch: &str) -> Result<Option<PairingFile>, AppError> {
    decode(crate::secure_storage::read_grouped_secret(&key(phone, watch)), watch)
}

pub(super) fn load_for_renewal(phone: &str, watch: &str) -> Result<Option<PairingFile>, AppError> {
    decode(crate::secure_storage::read_grouped_secret_without_prompt(&key(phone, watch)), watch)
}

fn decode(secret: keyring::Result<Vec<u8>>, watch: &str) -> Result<Option<PairingFile>, AppError> {
    let bytes = match secret {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(Error::NoEntry) => return Ok(None),
        Err(_) => return Err(storage_error()),
    };
    let pairing = PairingFile::from_bytes(&bytes).map_err(|_| storage_error())?;
    if pairing.udid.as_deref() != Some(watch) {
        return Err(storage_error());
    }
    Ok(Some(pairing))
}

pub(super) fn forget(phone: &str, watch: &str) -> Result<(), AppError> {
    match entry(phone, watch)?.delete_credential() {
        Ok(()) | Err(Error::NoEntry) => Ok(()),
        Err(_) => Err(storage_error()),
    }
}

#[cfg(test)]
mod tests {
    use super::key;

    #[test]
    fn key_binds_both_devices_without_exposing_their_identifiers() {
        let original = key("local-phone-a", "local-watch-a");
        assert!(!original.contains("local-phone-a"));
        assert!(!original.contains("local-watch-a"));
        assert_ne!(original, key("local-phone-b", "local-watch-a"));
        assert_ne!(original, key("local-phone-a", "local-watch-b"));
        assert_ne!(key("ab", "cd"), key("a", "bcd"));
    }
}

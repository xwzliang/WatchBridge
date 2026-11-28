//! Read device headers from Apple's local macOS framework.
use std::sync::Arc;

use base64::{Engine, engine::general_purpose::STANDARD};
use rootcause::prelude::*;
use serde::Deserialize;
use web_time::SystemTime;

use super::{AnisetteClientInfo, AnisetteData, AnisetteProvider, NativeHeaders};
use crate::auth::grandslam::GrandSlam;

unsafe extern "C" {
    fn wb_apple_client_identity(bytes: *mut *mut u8, length: *mut usize) -> i32;
    fn wb_apple_local_headers(bytes: *mut *mut u8, length: *mut usize) -> i32;
    fn wb_release_apple_bytes(bytes: *mut u8, length: usize);
}

struct NativeBytes(*mut u8, usize);

impl Drop for NativeBytes {
    fn drop(&mut self) {
        // The bridge owns the allocation and clears it before releasing it.
        unsafe { wb_release_apple_bytes(self.0, self.1) };
    }
}

fn read<T: serde::de::DeserializeOwned>(
    call: unsafe extern "C" fn(*mut *mut u8, *mut usize) -> i32,
) -> Result<T, Report> {
    let mut bytes = NativeBytes(std::ptr::null_mut(), 0);
    // The callable consumes neither out parameter and initializes both on success.
    let status = unsafe { call(&mut bytes.0, &mut bytes.1) };
    if status != 0 || bytes.0.is_null() || !(1..=16384).contains(&bytes.1) {
        bail!("Apple's local signing metadata is unavailable on this Mac");
    }
    let payload = unsafe { std::slice::from_raw_parts(bytes.0, bytes.1) };
    serde_json::from_slice(payload).map_err(|_| report!("Invalid local signing metadata"))
}

#[derive(Deserialize)]
struct Headers {
    machine: String,
    otp: String,
    device: String,
    serial: Option<String>,
    routing: Option<String>,
}

pub struct MacOsAnisette;

#[async_trait::async_trait]
impl AnisetteProvider for MacOsAnisette {
    async fn get_anisette_data(&self) -> Result<AnisetteData, Report> {
        let headers: Headers = read(wb_apple_local_headers)?;
        let local_user_id = STANDARD.encode(headers.device.as_bytes());
        Ok(AnisetteData {
            machine_id: headers.machine,
            one_time_password: headers.otp,
            routing_info: headers.routing.unwrap_or_else(|| "84215040".into()),
            _device_description: String::new(),
            device_unique_identifier: headers.device,
            _local_user_id: local_user_id,
            generated_at: SystemTime::now(),
            native: Some(NativeHeaders { serial: headers.serial }),
        })
    }

    async fn get_client_info(&self) -> Result<AnisetteClientInfo, Report> {
        read(wb_apple_client_identity)
    }

    async fn provision(&mut self, _client: Arc<GrandSlam>) -> Result<(), Report> {
        Ok(())
    }

    fn needs_provisioning(&self) -> Result<bool, Report> {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    #[ignore = "calls the local Apple framework; run on the intended macOS host"]
    fn native_framework_supplies_headers_without_account_input() {
        let native: super::Headers = super::read(super::wb_apple_local_headers).unwrap();
        assert!(!native.machine.is_empty());
        assert!(!native.otp.is_empty());
        assert!(!native.device.is_empty());
    }
}

#[cfg(test)]
#[tokio::test]
#[ignore = "makes a direct Apple lookup without account input"]
async fn native_identity_reaches_apple_lookup_without_account_input() {
    let info = MacOsAnisette.get_client_info().await.unwrap();
    let client = GrandSlam::new(info, None, false, None).await.unwrap();
    let endpoint = reqwest::Url::parse(&client.get_url("gsService").unwrap()).unwrap();
    assert_eq!(endpoint.host_str(), Some("gsa.apple.com"));
}

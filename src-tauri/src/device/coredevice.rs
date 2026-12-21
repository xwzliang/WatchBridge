//! Paired Wi-Fi iPads can be available to CoreDevice even when usbmuxd
//! omits them. Prefer existing routes and never use a display name as an ID.
use super::DeviceInfo;
use serde_json::Value;
use std::{
    collections::HashSet,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

#[derive(Clone)]
pub(crate) struct Tablet {
    pub info: DeviceInfo,
    pub product: Option<String>,
    pub identifier: String,
}

fn tablet(device: &Value) -> Option<Tablet> {
    let connection = &device["connectionProperties"];
    let hardware = &device["hardwareProperties"];
    let properties = &device["deviceProperties"];
    let udid = hardware["udid"].as_str()?;
    let identifier = device["identifier"].as_str()?;
    if hardware["deviceType"] != "iPad"
        || connection["pairingState"] != "paired"
        || connection["transportType"] != "localNetwork"
        || udid.is_empty()
        || identifier.is_empty()
    {
        return None;
    }
    Some(Tablet {
        info: DeviceInfo {
            // No usbmuxd handle. The UI keys routes by UDID and id.
            id: 0,
            udid: udid.to_owned(),
            name: properties["name"].as_str()?.to_owned(),
            version: properties["osVersionNumber"].as_str()?.to_owned(),
            connection_type: "Network".into(),
            network_address: None,
        },
        product: hardware["productType"].as_str().map(str::to_owned),
        identifier: identifier.to_owned(),
    })
}

fn devicectl(args: &[&str]) -> Option<Value> {
    let output = Command::new("/usr/bin/xcrun")
        .arg("devicectl")
        .args(args)
        .args(["--timeout", "5", "--json-output", "-"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let mut json: Value = serde_json::from_slice(&output.stdout).ok()?;
    (json["info"]["outcome"] == "success").then(|| json["result"].take())
}

fn matches_live_device(details: &Value, identifier: &str, udid: &str) -> bool {
    details["connectionProperties"]["tunnelState"] == "connected"
        && tablet(details).is_some_and(|t| t.identifier == identifier && t.info.udid == udid)
}

pub(crate) fn verify(identifier: &str, udid: &str) -> bool {
    devicectl(&["device", "info", "details", "--device", identifier])
        .is_some_and(|details| matches_live_device(&details, identifier, udid))
}

pub(crate) async fn check_connection(udid: String) -> bool {
    tokio::task::spawn_blocking(move || {
        let details = devicectl(&["device", "info", "details", "--device", &udid])?;
        let identifier = details["identifier"].as_str()?;
        if !matches_live_device(&details, identifier, &udid) {
            return None;
        }
        // Query a nonexistent bundle so the check reads no app inventory.
        let apps = devicectl(&[
            "device",
            "info",
            "apps",
            "--device",
            identifier,
            "--bundle-id",
            "com.iloader.connection-check.nonexistent",
        ])?;
        Some(apps["deviceIdentifier"] == identifier && apps["apps"].is_array())
    })
    .await
    .ok()
    .flatten()
    .unwrap_or(false)
}

fn query(known: &HashSet<String>) -> Option<Vec<Tablet>> {
    let list = devicectl(&["list", "devices"])?;
    let mut seen = known.clone();
    let mut devices = Vec::new();
    for row in list["devices"].as_array()? {
        if let Some(t) = tablet(row)
            && !seen.contains(&t.info.udid)
            && verify(&t.identifier, &t.info.udid)
        {
            seen.insert(t.info.udid.clone());
            devices.push(t);
        }
    }
    Some(devices)
}

pub(crate) async fn missing(known: HashSet<String>) -> Vec<Tablet> {
    // Avoid launching Xcode tools on every five-second background refresh.
    type Cache = (Instant, HashSet<String>, Vec<Tablet>);
    static CACHE: Mutex<Option<Cache>> = Mutex::const_new(None);
    let mut cache = CACHE.lock().await;
    if let Some((updated, previous, devices)) = cache.as_ref()
        && *previous == known
        && updated.elapsed() < Duration::from_secs(15)
    {
        return devices.clone();
    }
    let existing = known.clone();
    let devices = tokio::task::spawn_blocking(move || query(&existing))
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    *cache = Some((Instant::now(), known, devices.clone()));
    devices
}

// This is the only submission for a CoreDevice route. An uncertain result
// must never trigger a second installation over another transport.
pub(crate) fn install(identifier: &str, udid: &str, path: &Path) -> Result<(), &'static str> {
    if !verify(identifier, udid) {
        return Err("The selected iPad is no longer available over Wi-Fi.");
    }
    let status = Command::new("/usr/bin/xcrun")
        .args([
            "devicectl",
            "device",
            "install",
            "app",
            "--device",
            identifier,
            "--timeout",
            "300",
        ])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| "Could not start CoreDevice installation.")?;
    if !status.success() {
        return Err("CoreDevice did not confirm installation. Check the iPad before retrying.");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn requires_an_exact_live_paired_wifi_ipad() {
        let row = json!({
            "identifier":"core-id",
            "hardwareProperties":{"deviceType":"iPad","udid":"mini","productType":"iPad14,1"},
            "connectionProperties":{"pairingState":"paired","transportType":"localNetwork","tunnelState":"connected"},
            "deviceProperties":{"name":"Mini","osVersionNumber":"26.5"}
        });
        assert!(matches_live_device(&row, "core-id", "mini"));
        assert!(!matches_live_device(&row, "other", "mini"));
        assert!(!matches_live_device(&row, "core-id", "other"));
        assert!(tablet(&Value::Null).is_none());
        for (group, key, value) in [
            ("connectionProperties", "transportType", "wired"),
            ("connectionProperties", "pairingState", "unpaired"),
            ("connectionProperties", "tunnelState", "disconnected"),
            ("hardwareProperties", "deviceType", "iPhone"),
        ] {
            let mut invalid = row.clone();
            invalid[group][key] = json!(value);
            assert!(!matches_live_device(&invalid, "core-id", "mini"));
        }
    }
}

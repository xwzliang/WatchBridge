//! Wi-Fi-only inventory and in-place deployment of Xcode-signed apps.
//! No Apple account, remote signing provider, USB fallback, or trust creation.
use super::{Command, InstallLease, OsString, Path, device_identifier, embedded_companion};
use crate::{
    manual_wifi,
    renewal::{archive, live::validate_signed_bundle},
    watch_setup::connect_wifi_watch_for_renewal,
};
use idevice::{
    IdeviceService, installation_proxy::InstallationProxyClient, misagent::MisagentClient,
};
use isideload::sideload::{
    bundle::{Bundle, verify_required_watch_entitlement},
    install::install_app,
    watch_install::{install_saved_watch_apps, lookup_saved_watch_app},
};
use serde_json::{Value, json};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, &'static str>;

fn summary(value: &plist::Value) -> Result<Value> {
    let app = value.as_dictionary().ok_or("invalidInventory")?;
    let field = |key: &str| {
        app.get(key)
            .and_then(plist::Value::as_string)
            .filter(|s| !s.is_empty())
            .ok_or("invalidInventory")
    };
    Ok(json!({
        "bundleIdentifier": field("CFBundleIdentifier")?,
        "bundleVersion": field("CFBundleVersion")?,
        "version": field("CFBundleShortVersionString")?,
        "url": format!("file://{}/",field("Path")?.trim_end_matches('/')),
    }))
}

fn profile_info(raw: &[u8], id: &str) -> Option<Value> {
    let profile = apple_codesign::ProvisioningProfile::parse(raw).ok()?;
    let dict = profile.plist();
    let ent = dict.get("Entitlements")?.as_dictionary()?;
    let team = ent
        .get("com.apple.developer.team-identifier")?
        .as_string()?;
    if ent.get("application-identifier")?.as_string()? != format!("{team}.{id}") {
        return None;
    }
    let date = |k: &str| -> Option<u64> {
        let d: SystemTime = dict.get(k)?.as_date()?.into();
        Some(d.duration_since(UNIX_EPOCH).ok()?.as_secs())
    };
    Some(json!({"created": date("CreationDate")?, "expires": date("ExpirationDate")?}))
}

fn latest(profiles: &[Vec<u8>], id: &str) -> Value {
    profiles
        .iter()
        .filter_map(|raw| profile_info(raw, id))
        .max_by_key(|v| v["expires"].as_u64())
        .unwrap_or(Value::Null)
}

async fn inventory(phone: &manual_wifi::PhoneConnection, id: &str) -> Result<Value> {
    let mut proxy = InstallationProxyClient::connect(&phone.provider)
        .await
        .map_err(|_| "phoneLockedOrUnavailable")?;
    let apps = proxy
        .get_apps(Some("User"), Some(vec![id.into()]))
        .await
        .map_err(|_| "inventoryUnavailable")?;
    summary(apps.get(id).ok_or("appMissing")?)
}

fn prepare(
    app: &Path,
    ipa: &Path,
    team: &str,
    phone: &str,
    watch: Option<&str>,
    id: &str,
) -> Result<(tempfile::TempDir, Bundle)> {
    let scratch = tempfile::tempdir().map_err(|_| "stagingFailed")?;
    let copy = scratch.path().join(app.file_name().ok_or("invalidBundle")?);
    if !app.is_dir()
        || !Command::new("/usr/bin/ditto")
            .arg(app)
            .arg(&copy)
            .output()
            .is_ok_and(|r| r.status.success())
        || !Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict", "--all-architectures"])
            .arg(&copy)
            .output()
            .is_ok_and(|r| r.status.success())
    {
        return Err("invalidSignature");
    }
    let bundle = Bundle::new(copy).map_err(|_| "invalidBundle")?;
    let original = archive::inspect(ipa).map_err(|_| "invalidArchive")?;
    if bundle.bundle_identifier() != Some(id) || original.has_watch != watch.is_some() {
        return Err("identityMismatch");
    }
    let now = chrono::Utc::now().timestamp();
    // Native Xcode apps keep their original identifier. WatchBridge-sideloaded
    // IPAs instead use the existing team-suffixed identifier mapping.
    if !original.has_watch && original.bundles.len() == 1 && original.bundles[0].1 == id {
        if bundle.collect_app_id_bundles().len() != 1 {
            return Err("identityMismatch");
        }
        let profile = super::read_profile(&bundle).ok_or("invalidProfiles")?;
        super::validate_profile(profile.plist(), id, team, phone, now)
    } else {
        validate_signed_bundle(&bundle, &original, team, phone, watch, now)
    }
    .map_err(|_| "invalidProfiles")?;
    if watch.is_some() {
        let child = embedded_companion(&bundle).ok_or("invalidCompanion")?;
        let profile = super::read_profile(child).ok_or("invalidProfiles")?;
        verify_required_watch_entitlement(&child.app_info, profile.entitlements())
            .map_err(|_| "missingEntitlement")?;
    }
    Ok((scratch, bundle))
}

async fn execute(install: bool, args: &[OsString]) -> Result<Value> {
    let [device, data, identifier, paired, rest @ ..] = args else {
        return Err("invalidArguments");
    };
    let phone_id = device_identifier(device).ok_or("invalidDevice")?;
    let watch_id = if paired == "-" {
        None
    } else {
        Some(device_identifier(paired).ok_or("invalidWatch")?)
    };
    let id = identifier
        .to_str()
        .filter(|s| !s.is_empty())
        .ok_or("invalidIdentifier")?;
    let data = Path::new(data);
    if !data.is_dir() {
        return Err("invalidDataDirectory");
    }
    let _lease = InstallLease::acquire(data).map_err(|_| "busy")?;
    crate::secure_storage::configure_vault(data, false);
    let prepared = match (install, rest) {
        (false, []) => None,
        (true, [team, ipa, app, url, extra @ ..]) if extra.is_empty() || extra.len() == 2 => {
            Some((
                prepare(
                    Path::new(app),
                    Path::new(ipa),
                    team.to_str().ok_or("invalidTeam")?,
                    phone_id,
                    watch_id,
                    id,
                )?,
                url.to_str().ok_or("invalidURL")?,
                extra,
            ))
        }
        _ => return Err("invalidArguments"),
    };
    let (phone, pairing) = if let Some(watch) = watch_id {
        let checked = connect_wifi_watch_for_renewal(phone_id, Some(watch))
            .await
            .map_err(|_| "watchUnavailable")?;
        if !checked.status.developer_mode {
            return Err("developerModeDisabled");
        }
        (checked.phone, Some((checked.watch_id, checked.pairing)))
    } else {
        (
            manual_wifi::connect_saved_phone_pinned(phone_id, &mut Default::default())
                .await
                .map_err(|_| "phoneUnavailable")?,
            None,
        )
    };
    let app = inventory(&phone, id).await?;
    let mut result = json!({"app":app,"profiles":{},"transport":phone.transport.label()});
    if let Some((watch, key)) = &pairing {
        let child = format!("{id}.watchkitapp");
        let (companion, profiles) = lookup_saved_watch_app(&phone.provider, watch, key, &child)
            .await
            .map_err(|_| "watchInventoryUnavailable")?;
        result["watch"] = summary(&companion.ok_or("watchAppMissing")?)?;
        result["profiles"][&child] = latest(&profiles, &child);
    }
    if let Some(((_scratch, bundle), url, extra)) = prepared {
        let build = bundle
            .app_info
            .get("CFBundleVersion")
            .and_then(plist::Value::as_string)
            .ok_or("invalidBuild")?;
        // Explicit updates pin the previous build and both containers.
        // Unattended installs still require an unchanged build.
        let previous = extra
            .first()
            .map(|v| v.to_str().ok_or("invalidBuild"))
            .transpose()?
            .unwrap_or(build);
        if app["url"] != url
            || app["bundleVersion"] != previous
            || (pairing.is_some()
                && (result["watch"]["bundleVersion"] != previous
                    || extra
                        .get(1)
                        .is_some_and(|url| url.to_str() != result["watch"]["url"].as_str())
                    || embedded_companion(&bundle)
                        .and_then(|b| b.app_info.get("CFBundleVersion"))
                        .and_then(plist::Value::as_string)
                        != Some(build)))
        {
            return Err("installedBuildChanged");
        }
        install_app(&phone.provider, &bundle.bundle_dir, |_| {})
            .await
            .map_err(|_| "phoneInstallUnconfirmed")?;
        if let Some((watch, key)) = &pairing {
            install_saved_watch_apps(&phone.provider, watch, key, bundle.watch_apps(), &|_| {})
                .await
                .map_err(|_| "watchInstallUnconfirmed")?;
        }
        result["installed"] = json!(true);
    } else if let Ok(mut client) = MisagentClient::connect(&phone.provider).await {
        if let Ok(raw) = client.copy_all().await {
            result["profiles"][id] = latest(&raw, id);
            if watch_id.is_some() {
                let extension = format!("{id}.bedside");
                result["profiles"][&extension] = latest(&raw, &extension);
            }
        }
    }
    Ok(result)
}

pub(super) fn run(command: &str, args: Vec<OsString>) -> bool {
    let install = command == "--xcode-wifi-install";
    let result = tauri::async_runtime::block_on(async {
        tokio::time::timeout(
            Duration::from_secs(if install { 900 } else { 100 }),
            execute(install, &args),
        )
        .await
        .unwrap_or(Err("timeout"))
    });
    match result {
        Ok(v) => {
            println!("{v}");
            true
        }
        Err(blocker) => {
            println!("{}", json!({"blocker":blocker}));
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_keeps_container_identity_but_omits_other_metadata() {
        let mut app = plist::Dictionary::new();
        for (key, value) in [
            ("CFBundleIdentifier", "net.example.app"),
            ("CFBundleVersion", "32"),
            ("CFBundleShortVersionString", "1.0"),
            ("Path", "/private/containers/unique/App.app/"),
            ("Unrelated", "private"),
        ] {
            app.insert(key.into(), value.into());
        }
        let observed = summary(&app.clone().into()).unwrap();
        assert_eq!(
            observed["url"],
            "file:///private/containers/unique/App.app/"
        );
        assert!(!observed.to_string().contains("Unrelated"));
        app.remove("Path");
        assert!(summary(&app.into()).is_err());
    }

    #[tokio::test]
    async fn incomplete_install_never_contacts_a_device() {
        let scratch = tempfile::tempdir().unwrap();
        let args = vec![
            "00008101-0000111122223333".into(),
            scratch.path().into(),
            "net.example.app".into(),
            "-".into(),
        ];
        assert_eq!(execute(true, &args).await, Err("invalidArguments"));
        assert!(latest(&[vec![0]], "net.example.app").is_null());
    }
}

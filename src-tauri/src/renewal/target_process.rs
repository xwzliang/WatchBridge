use serde_json::Value;
use std::{path::{Path, PathBuf}, process::{Command, Stdio}};

fn device_path(value: &str) -> Option<PathBuf> {
    let path = tauri::Url::parse(value).ok()?.to_file_path().ok()?;
    let relative = path.strip_prefix("/private/var").or_else(|_| path.strip_prefix("/var")).ok()?;
    Some(Path::new("/var").join(relative))
}

fn target_pid(apps: &Value, processes: &Value, identifier: &str, executable: &str) -> Option<u32> {
    if Path::new(executable).file_name()?.to_str()? != executable { return None; }
    if apps["deviceIdentifier"].as_str()? != processes["deviceIdentifier"].as_str()? { return None; }
    let mut matches = apps["apps"].as_array()?.iter()
        .filter(|app| app["bundleIdentifier"].as_str() == Some(identifier));
    let root = device_path(matches.next()?["url"].as_str()?)?;
    if matches.next().is_some() || !root.starts_with("/var/containers/Bundle/Application")
        || root.extension()? != "app" { return None; }
    let expected = root.join(executable);
    let mut pids = processes["runningProcesses"].as_array()?.iter().filter_map(|process| {
        let path = device_path(process["executable"].as_str()?)?;
        let pid = u32::try_from(process["processIdentifier"].as_u64()?).ok()?;
        (path == expected && pid > 1).then_some(pid)
    });
    let pid = pids.next()?;
    pids.next().is_none().then_some(pid)
}

fn info(device: &str, query: &str, extra: &[&str], path: &Path) -> Option<Value> {
    let status = Command::new("/usr/bin/xcrun")
        .args(["devicectl", "device", "info", query, "--device", device, "--timeout", "5"])
        .args(extra).arg("--json-output").arg(path)
        .stdout(Stdio::null()).stderr(Stdio::null()).status().ok()?;
    if !status.success() { return None; }
    let json: Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    (json["info"]["outcome"] == "success").then(|| json["result"].clone())
}

/// Best effort for a user-initiated replacement. Older devices without
/// CoreDevice support still receive the normal installation request.
pub(super) fn close_running(device: &str, app: &isideload::sideload::bundle::Bundle) {
    let (Some(identifier), Some(executable)) = (app.bundle_identifier(),
        app.app_info.get("CFBundleExecutable").and_then(plist::Value::as_string)) else { return };
    let Ok(directory) = tempfile::tempdir() else { return };
    let Some(apps) = info(device, "apps", &["--bundle-id", identifier], &directory.path().join("app.json")) else { return };
    let Some(processes) = info(device, "processes", &[], &directory.path().join("processes.json")) else { return };
    let Some(pid) = target_pid(&apps, &processes, identifier, executable) else { return };
    let status = Command::new("/usr/bin/xcrun").args(["devicectl", "device", "process", "terminate",
        "--device", device, "--pid", &pid.to_string(), "--timeout", "5"])
        .stdout(Stdio::null()).stderr(Stdio::null()).status();
    if status.is_ok_and(|status| status.success()) {
        tracing::info!("Closed the running target app before manual replacement");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn targets_only_the_signed_main_executable_in_the_exact_device_container() {
        let app = json!({"deviceIdentifier":"phone", "apps":[{"bundleIdentifier":"test.sleep",
            "url":"file:///private/var/containers/Bundle/Application/A/Sleep%20Watch.app/"}]});
        let mut processes = json!({"deviceIdentifier":"phone","runningProcesses":[
            {"executable":"file:///var/containers/Bundle/Application/B/Sleep%20Watch.app/Sleep", "processIdentifier":8},
            {"executable":"file:///var/containers/Bundle/Application/A/Sleep%20Watch.app/PlugIns/Sleep", "processIdentifier":9},
            {"executable":"file:///var/containers/Bundle/Application/A/Sleep%20Watch.app/Sleep", "processIdentifier":10}
        ]});
        assert_eq!(target_pid(&app,&processes,"test.sleep","Sleep"),Some(10));
        assert_eq!(target_pid(&app,&processes,"test.other","Sleep"),None);
        assert_eq!(target_pid(&app,&processes,"test.sleep","PlugIns/Sleep"),None);
        processes["deviceIdentifier"] = json!("another");
        assert_eq!(target_pid(&app,&processes,"test.sleep","Sleep"),None);
    }
}

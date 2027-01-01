//! Route an explicit IPA update through the enrolled Xcode job. Keep account,
//! USB-only and custom data directory operations on their original path.
use super::*;
use serde_json::Value;

fn matches_job(job: &Value, args: &InstallArgs, original: &str, paired: bool) -> bool {
    let Some(team) = job["team"].as_str() else {
        return false;
    };
    args.device_udid
        .as_deref()
        .is_some_and(|device| job["phone"] == device)
        && job["app"]["bundleIdentifier"] == format!("{original}.{team}")
        && paired == job["watch"].is_string()
        && args
            .watch_udid
            .as_deref()
            .is_none_or(|id| job["watch"] == id)
        && (paired || job["plezy"] == true)
}

pub(super) async fn update(
    args: &InstallArgs,
    original: &str,
    hash: &str,
    paired: bool,
) -> Option<InstallReport> {
    if args.device_udid.is_none()
        || args.transport == TransportPreference::Usb
        || args.account.is_some()
        || args.team_id.is_some()
        || Some(&args.app_data) != default_app_data_dir().as_ref()
    {
        return None;
    }
    let root = args.app_data.join("xcode-renewal");
    let agent = root.join("agent/renew.py");
    if !agent.is_file() {
        return None;
    }
    let mut matches = vec![];
    for entry in std::fs::read_dir(&root).ok()?.flatten() {
        let path = entry.path();
        if !path.extension().is_some_and(|ext| ext == "json") {
            continue;
        }
        let Some(job) = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        else {
            continue;
        };
        if matches_job(&job, args, original, paired) {
            matches.push(job);
        }
    }
    let job = match matches.as_slice() {
        [] => return None,
        [only] => only,
        _ => {
            return Some(InstallReport::blocked(
                Blocker::InvalidArguments,
                "Ambiguous Xcode enrollment",
            ));
        }
    };
    let class = args.device_class.as_deref().or(paired.then_some("iPhone"));
    let devices = match discover_devices(args.transport, class).await {
        Ok(list) => list,
        Err(e) => return Some(InstallReport::blocked(e, "Could not list devices")),
    };
    let target = match select_target_device(
        &devices,
        args.device_udid.as_deref(),
        args.device_name.as_deref(),
        class,
        args.transport,
    ) {
        Ok(t) => t,
        Err((e, message, _)) => return Some(InstallReport::blocked(e, message)),
    };
    let result = std::process::Command::new("/usr/bin/python3")
        .args(["-B", "-E", "-s"])
        .arg(agent)
        .args(["update", job["name"].as_str().unwrap_or(""), "--ipa"])
        .arg(&args.ipa_path)
        .args([
            "--expected-sha",
            hash,
            "--device",
            &target.udid,
            "--identifier",
            original,
        ])
        .args(["--paired", job["watch"].as_str().unwrap_or("-")])
        .output();
    let failure = |detail: &str| Some(InstallReport::blocked(Blocker::InstallFailed, detail));
    let Ok(result) = result else {
        return failure("Could not start Xcode update");
    };
    let Some(receipt) = serde_json::from_slice::<Value>(&result.stdout).ok() else {
        return failure(
            "Xcode update unavailable. Check the installed renewal agent and job status.",
        );
    };
    if !result.status.success() || receipt["installed"] != true {
        return failure(
            receipt["error"]
                .as_str()
                .unwrap_or("Xcode did not confirm the update"),
        );
    }
    Some(InstallReport {
        schema: 1,
        installed: true,
        blocker: None,
        detail: None,
        device_udid: Some(target.udid),
        device_name: Some(target.name),
        device_class: target.device_class,
        transport: receipt["transport"].as_str().map(str::to_owned),
        bundle_id: Some(original.to_owned()),
        signed_bundle_id: job["app"]["bundleIdentifier"].as_str().map(str::to_owned),
        profile_expiry: receipt["profileExpiry"].as_i64(),
        watch_udid: job["watch"].as_str().map(str::to_owned),
        watch_installed: paired.then_some(true),
        watch_bundle_id: job["watchApp"]["bundleIdentifier"]
            .as_str()
            .map(str::to_owned),
        watch_profile_expiry: receipt["watchExpiry"].as_i64(),
        connection_problem: None,
        candidates: None,
    })
}

#[test]
fn updates_match_the_enrolled_app_and_device() {
    let args = parse_install_args(&["test.ipa".into(), "--device".into(), "phone".into()]).unwrap();
    let job = serde_json::json!({"team":"TEAM", "phone":"phone", "plezy":true, "app":{"bundleIdentifier":"test.app.TEAM"}});
    assert!(matches_job(&job, &args, "test.app", false));
    assert!(!matches_job(&job, &args, "other.app", false));
    assert!(!matches_job(&job, &args, "test.app", true));
    let mut wrong = job;
    wrong["phone"] = serde_json::json!("other");
    assert!(!matches_job(&wrong, &args, "test.app", false));
}

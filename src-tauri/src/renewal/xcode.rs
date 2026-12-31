//! Show only the scheduling fields from the local Xcode agent. The webview
//! never receives account, pairing, archive path or container information.
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, path::Path, time::UNIX_EPOCH};
use tauri::Manager;

#[derive(Deserialize)]
struct Profile {
    expires: i64,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    name: String,
    status: String,
    next_check: i64,
    #[serde(default)]
    profiles: BTreeMap<String, Profile>,
    error: Option<String>,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Row {
    name: String,
    status: String,
    expires: Option<i64>,
    next_check: i64,
    error: Option<String>,
    paused: bool,
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Snapshot {
    jobs: Vec<Row>,
    checked: Option<u64>,
}

fn valid(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

fn snapshot(root: &Path) -> Result<Snapshot, String> {
    let mut jobs = Vec::new();
    let checked = fs::metadata(root.join("heartbeat"))
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|d| d.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    if root.is_dir() {
        for file in fs::read_dir(root).map_err(|_| "Cannot read Xcode renewals")? {
            let path = file.map_err(|_| "Unreadable enrollment")?.path();
            if !path.extension().is_some_and(|ext| ext == "json") {
                continue;
            }
            let record: Record =
                serde_json::from_slice(&fs::read(&path).map_err(|_| "Unreadable enrollment")?)
                    .map_err(|_| "Damaged Xcode enrollment")?;
            if !valid(&record.name)
                || path.file_stem().and_then(|s| s.to_str()) != Some(&record.name)
            {
                return Err("Invalid enrollment name".into());
            }
            jobs.push(Row {
                name: record.name,
                status: record.status,
                expires: record.profiles.values().map(|p| p.expires).min(),
                next_check: record.next_check,
                error: record.error,
                paused: path.with_extension("paused").exists(),
            });
        }
    }
    jobs.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Snapshot { jobs, checked })
}

#[tauri::command]
pub(crate) fn xcode_renewals(
    app: tauri::AppHandle,
    change: Option<(String, bool)>,
) -> Result<Snapshot, String> {
    let root = app
        .path()
        .app_data_dir()
        .map_err(|_| "App data unavailable")?
        .join("xcode-renewal");
    if let Some((name, paused)) = change {
        if !valid(&name) || !root.join(format!("{name}.json")).is_file() {
            return Err("Unknown enrollment".into());
        }
        let marker = root.join(format!("{name}.paused"));
        if paused && !marker.exists() {
            fs::File::create_new(marker).map_err(|_| "Cannot pause Xcode renewal")?;
        } else if !paused && marker.exists() {
            fs::remove_file(marker).map_err(|_| "Cannot resume Xcode renewal")?;
        }
    }
    snapshot(&root)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    #[test]
    fn snapshots_expose_only_status_and_use_earliest_expiry() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.json"),r#"{"name":"a","phone":"private","status":"scheduled","nextCheck":10,"profiles":{"a":{"expires":21},"b":{"expires":20}}}"#).unwrap();
        fs::write(dir.path().join("a.paused"), "").unwrap();
        let view = snapshot(dir.path()).unwrap();
        assert_eq!(view.jobs[0].expires, Some(20));
        assert!(view.jobs[0].paused);
        assert!(!serde_json::to_string(&view).unwrap().contains("private"));
        for name in ["../foo", "", "a.b", "/tmp/a"] {
            assert!(!valid(name));
        }
    }
}

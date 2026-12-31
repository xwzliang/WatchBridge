import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useTranslation } from "react-i18next";
import "./RenewalSetups.css";

type Job = {
  name: string;
  status: string;
  paused: boolean;
  expires: number | null;
  nextCheck: number;
  error: string | null;
};
type Snapshot = { jobs: Job[]; checked: number | null };

export function XcodeRenewals() {
  const { t } = useTranslation();
  const [view, setView] = useState<Snapshot>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const load = async (change: [string, boolean] | null = null) => {
    setBusy(true);
    try {
      setView(await invoke<Snapshot>("xcode_renewals", { change }));
      setError("");
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };
  useEffect(() => {
    const refresh = () => void load();
    refresh();
    window.addEventListener("focus", refresh);
    return () => window.removeEventListener("focus", refresh);
  }, []);
  if (!view?.jobs.length && !error) return null;
  const date = (value: number) => new Date(value * 1000).toLocaleDateString();
  return <section className="wb-card wb-step renewal-setups">
    <div className="managed-header">
      <h2>{t("xcode.title", "Xcode Wi-Fi renewals")}</h2>
      <button className="link-button" disabled={busy} onClick={() => void load()}>
        {t("xcode.refresh", "Refresh")}
      </button>
    </div>
    <p className="settings-hint">{t("xcode.note", "These apps use Xcode on this Mac. Scheduling runs separately from WatchBridge sign-in and the controls below.")}</p>
    {error && <p className="managed-error" role="alert">{error}</p>}
    {view && (!view.checked || Date.now() / 1000 - view.checked > 86400) &&
      <p className="managed-error">{t("xcode.stale", "No scheduler check in the last day. Check the WatchBridge login agent.")}</p>}
    <ul className="managed-list">
      {view?.jobs.map(job => <li key={job.name} className="managed-row">
        <div className="managed-app-name">
          <h3>{job.name}</h3>
          <div className="managed-expiry">
            {job.expires && <>{t("wifi.profile_expiry")} {date(job.expires)} · </>}
            {job.nextCheck > 0 && <>{t("xcode.check", "Next check")} {date(job.nextCheck)}</>}
          </div>
          {job.error && <div className="managed-error">{job.error}</div>}
        </div>
        <span className={`managed-status ${job.paused ? "paused" : job.error || !job.expires ? "attention" : "enabled"}`}>
          {job.paused ? t("xcode.paused", "Paused") : t(`xcode.${job.status}`, job.status)}
        </span>
        <button className="link-button" disabled={busy} onClick={() => void load([job.name, !job.paused])}>
          {t(job.paused ? "apps.resume" : "apps.pause")}
        </button>
      </li>)}
    </ul>
  </section>;
}

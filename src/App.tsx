import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { getCurrentWindow, type Theme } from "@tauri-apps/api/window";
import { getVersion } from "@tauri-apps/api/app";
import { open as openFileDialog } from "@tauri-apps/plugin-dialog";
import { openUrl } from "@tauri-apps/plugin-opener";
import { listen, UnlistenFn } from "@tauri-apps/api/event";
import { Toaster, toast } from "sonner";
import { localizeError } from "./errorText";
import { Trans, useTranslation } from "react-i18next";
import { AppleID } from "./AppleID";
import { Device, DeviceInfo } from "./Device";
import { Modal } from "./components/Modal";
import { Certificates } from "./pages/Certificates";
import { Settings } from "./pages/Settings";
import { InstallProgress, validProgress, type InstallProgressUpdate } from "./components/InstallProgress";
import { usePlatform } from "./PlatformContext";
import { RenewalSetups } from "./components/RenewalSetups";
import { XcodeRenewals } from "./components/XcodeRenewals";
import "./App.css";
import "./WatchBridge.css";

type WatchStatus = { name: string; paired: boolean; developerMode: boolean | null; switchRevealed: boolean; trustSaved: boolean };
type InstallState = "idle" | "validating" | "installing" | "done" | "failed";
type InstallReceipt = {
  archiveSha256: string;
  iphone: string;
  watch: string;
  iphoneProfileExpiry: number | null;
  watchProfileExpiry: number | null;
  completedAt: number;
};
type InstallOutcome = { receipt: InstallReceipt; error: unknown };
const repo = "https://github.com/AdminZachary/WatchBridge";
const message = (error: unknown): string => localizeError(error);

export default function App() {
  const [account, setAccount] = useState<string | null>(null);
  const [device, setDevice] = useState<DeviceInfo | null>(null);
  const [saveWatchTrust, setSaveWatchTrust] = useState(false);
  const [watch, setWatch] = useState<WatchStatus | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [watchError, setWatchError] = useState("");
  const [installError, setInstallError] = useState("");
  const [installReceipt, setInstallReceipt] = useState<InstallReceipt | null>(null);
  const [installState, setInstallState] = useState<InstallState>("idle");
  const [progress, setProgress] = useState<InstallProgressUpdate | null>(null);
  const [installStartedAt, setInstallStartedAt] = useState(0);
  const activeInstall = useRef<string | null>(null);
  const [ipa, setIpa] = useState<string | null>(null);
  const [version, setVersion] = useState("");
  const [noKeyring, setNoKeyring] = useState(false);
  const [certificates, setCertificates] = useState(false);
  const [advanced, setAdvanced] = useState(false);
  const [appearance, setAppearance] = useState<Theme>(() =>
    localStorage.getItem("watchbridge.appearance") === "light" ? "light" : "dark",
  );
  const [renewalRequests, setRenewalRequests] = useState(0);
  const onRenewalBusy = useCallback((started: boolean) => {
    setRenewalRequests(count => count + (started ? 1 : -1));
  }, []);
  const inFlight = useRef(false);
  const { platform } = usePlatform();
  const { t } = useTranslation();

  useLayoutEffect(() => {
    document.documentElement.dataset.theme = appearance;
    localStorage.setItem("watchbridge.appearance", appearance);
    if (isTauri()) {
      void getCurrentWindow().setTheme(appearance).catch((error) => {
        console.warn("Could not change the native window theme", error);
      });
    }
  }, [appearance]);

  const checkKeyring = useCallback(async () => {
    setNoKeyring(!(await invoke<boolean>("keyring_available").catch(() => false)));
  }, []);
  useEffect(() => { void checkKeyring(); void getVersion().then(setVersion).catch(() => {}); }, [checkKeyring]);
  useEffect(() => { setWatch(null); setSaveWatchTrust(false); setWatchError(""); if (!inFlight.current) { setInstallState("idle"); setInstallError(""); setProgress(null); setInstallReceipt(null); } }, [device?.udid, device?.id, device?.connectionType]);
  useEffect(() => () => { activeInstall.current = null; }, []);

  const prepare = async (action: "check" | "pair" | "repairSavedTrust" | "reveal" | "forgetSavedTrust") => {
    if (!device || inFlight.current) return;
    inFlight.current = true;
    setBusy(action);
    setWatchError("");
    // Discard a stale positive reading before a new device request.
    setWatch(null);
    try {
      const result = await invoke<WatchStatus>("prepare_watch", { action, saveTrust: saveWatchTrust });
      setWatch(result);
      setSaveWatchTrust(result.trustSaved);
    } catch (error) { setWatchError(message(error)); }
    finally { inFlight.current = false; setBusy(null); }
  };

  const install = async () => {
    if (!account || !device || !ipa || inFlight.current) return;
    const requestId = `install-${Date.now()}-${crypto.getRandomValues(new Uint32Array(2)).join("-")}`;
    inFlight.current = true;
    setBusy("install"); setInstallError(""); setInstallState("validating");
    setInstallReceipt(null);
    activeInstall.current = requestId;
    setInstallStartedAt(Date.now());
    setProgress({ requestId, stage: "preparing", percent: null, bytesSent: null, totalBytes: null });
    let unlisten: UnlistenFn | undefined;
    try {
      unlisten = await listen<InstallProgressUpdate>("watch-install-progress", ({ payload }) => {
        if (activeInstall.current !== requestId || !validProgress(payload) || payload.requestId !== requestId) return;
        setProgress(payload);
        if (payload.stage !== "preparing") setInstallState("installing");
      });
      if (activeInstall.current !== requestId) return;
      const outcome = await invoke<InstallOutcome>("watch_sideload_operation", { appPath: ipa, requestId });
      if (activeInstall.current !== requestId) return;
      setInstallReceipt(outcome.receipt);
      if (outcome.error) throw outcome.error;
      setInstallState("done");
    } catch (error) { if (activeInstall.current === requestId) { setInstallError(message(error)); setInstallState("failed"); } }
    finally { activeInstall.current = null; unlisten?.(); inFlight.current = false; setBusy(null); }
  };

  const expiry = (value: number | null) => value === null
    ? t("wifi.unknown")
    : new Date(value * 1000).toLocaleString();
  const usb = device?.connectionType === "USB" && !device.networkAddress;
  const canCheckWatch = usb || (platform === "mac" && device?.connectionType === "Network");
  const openLink = (url: string) => { void openUrl(url).catch(() => toast.error(t("wb.open_link_failed"))); };
  return (
    <main className="wb-app">
      <header className="wb-header">
        <div className="wb-brand"><span className="wb-mark" aria-hidden="true"><i /></span><div><strong>WatchBridge</strong><span>{t("wb.header_sub")}</span></div></div>
        <div className="wb-header-right"><span className="wb-preview">v{version}</span><button onClick={() => openLink(repo)}>{t("wb.repo_link")}</button></div>
      </header>
      <div className="wb-layout">
        <aside className="wb-sidebar">
          <div className="wb-intro"><span className="wb-eyebrow">{t("wb.eyebrow")}</span><h1><Trans i18nKey="wb.headline" /></h1><p>{t("wb.intro")}</p></div>
          <fieldset disabled={busy !== null || renewalRequests > 0} className="wb-card wb-device"><Device selectedDevice={device} setSelectedDevice={setDevice} paused={busy !== null || renewalRequests > 0} /></fieldset>
          <fieldset disabled={busy !== null} className="wb-card"><AppleID loggedInAs={account} setLoggedInAs={setAccount} noKeyringAvailable={noKeyring} /></fieldset>
          <p className="wb-sidebar-note">{t("wb.sidebar_note")}</p>
        </aside>
        <div className="wb-main">
          <section className="wb-card wb-step">
            <div className="wb-step-heading"><span className="wb-step-number">01</span><div><h2>{t("wb.s1_title")}</h2><p>{t("wb.s1_sub")}</p></div><span className={`wb-status ${watch?.developerMode === true ? "is-ready" : ""}`}>{watch?.developerMode === true ? t("wb.status_on") : t("wb.status_wait")}</span></div>
            <ol className="wb-instructions"><li>{t("wb.s1_step1")}</li><li>{t("wb.s1_step2")}</li><li>{t("wb.s1_step3")}</li></ol>
            <div className="wb-actions">
              <button className="wb-primary" disabled={!usb || busy !== null} onClick={() => void prepare("pair")}>{busy === "pair" ? t("wb.btn_pair_busy") : t("wb.btn_pair")}</button>
              <button disabled={!usb || !watch?.paired || busy !== null || watch.developerMode === true} onClick={() => void prepare("reveal")}>{busy === "reveal" ? t("wb.btn_reveal_busy") : t("wb.btn_reveal")}</button>
              <button disabled={!canCheckWatch || busy !== null} onClick={() => void prepare("check")}>{busy === "check" ? t("wb.btn_check_busy") : t("wb.btn_check")}</button>
            </div>
            {platform === "mac" && usb && <div className="wb-actions">
              <label><input type="checkbox" checked={saveWatchTrust} disabled={busy !== null || noKeyring} onChange={event => setSaveWatchTrust(event.target.checked)} /> {t("wb.save_watch_trust")}</label>
              <button disabled={busy !== null || noKeyring} onClick={() => void prepare("repairSavedTrust")}>
                {busy === "repairSavedTrust" ? t("wb.btn_pair_busy") : t("wb.repair_watch_trust")}
              </button>
              <button disabled={busy !== null} onClick={() => void prepare("forgetSavedTrust")}>{t("wb.forget_watch_trust")}</button>
            </div>}
            {!usb && <p className="wb-note">{t("wb.note_usb")}</p>}
            {watch && <div className="wb-result" role="status"><strong>{watch.name}</strong><p>{watch.developerMode === true ? t("wb.res_on") : watch.switchRevealed ? t("wb.res_revealed") : watch.paired ? t("wb.res_paired") : t("wb.res_found")}</p></div>}
            {watchError && <p className="wb-error" role="alert">{watchError}</p>}
            <p className="wb-note">{t("wb.note_program")}</p>
          </section>
          <section className="wb-card wb-step">
            <div className="wb-step-heading"><span className="wb-step-number">02</span><div><h2>{t("wb.s2_title")}</h2><p>{t("wb.s2_sub")}</p></div></div>
            <div className="wb-file"><span className="wb-file-icon" aria-hidden="true">↥</span><div><strong>{ipa ? ipa.split(/[\\/]/).pop() : t("wb.file_pick")}</strong><p>{ipa ? t("wb.file_chosen") : t("wb.file_hint")}</p></div><button disabled={busy !== null} onClick={async () => { try { const path = await openFileDialog({ multiple: false, filters: [{ name: t("wb.file_filter"), extensions: ["ipa"] }] }); if (typeof path === "string") { setIpa(path); setInstallState("idle"); setInstallError(""); setInstallReceipt(null); } } catch (error) { setInstallError(message(error)); } }}>{ipa ? t("wb.btn_change") : t("wb.btn_pick")}</button></div>
            {usb && <p className="wb-note">{t("wb.wifi_speed_hint")}</p>}
            <div className="wb-install-footer"><div><strong>{installState === "validating" ? t("wb.inst_validating") : installState === "installing" ? t("wb.inst_installing") : t("wb.inst_ready")}</strong><p>{t("wb.inst_note")}</p></div><button className="wb-primary" disabled={!ipa || !account || !device || busy !== null} onClick={() => void install()}>{busy === "install" ? t("wb.btn_install_busy") : t("wb.btn_install")}</button></div>
            {!account && <p className="wb-note">{t("wb.note_login")}</p>}
            {progress && installState !== "idle" && <InstallProgress update={progress} state={installState === "done" ? "done" : installState === "failed" ? "failed" : "running"} startedAt={installStartedAt} />}
            {installState === "done" && <div className="wb-result" role="status"><strong>{t("wb.done_title")}</strong><p>{t("wb.done_body")}</p></div>}
            {installError && <p className="wb-error" role="alert">{installError}</p>}
            {installReceipt && <details className="wb-details">
              <summary>{t("wb.install_receipt")}</summary>
              <p>iPhone · {t(`wifi.status.${installReceipt.iphone}`)} · {t("wifi.profile_expiry")} {expiry(installReceipt.iphoneProfileExpiry)}</p>
              <p>Apple Watch · {t(`wifi.status.${installReceipt.watch}`)} · {t("wifi.profile_expiry")} {expiry(installReceipt.watchProfileExpiry)}</p>
              <p>{t("wb.install_receipt_evidence")}</p>
              <button onClick={async () => {
                try {
                  await navigator.clipboard.writeText(JSON.stringify(installReceipt, null, 2));
                  toast.success(t("common.copied_success"));
                } catch (error) { toast.error(message(error)); }
              }}>{t("wifi.copy_report")}</button>
            </details>}
            <details className="wb-details"><summary>{t("wb.usb_fail_summary")}</summary><p>{t("wb.usb_fail_body")}</p></details>
          </section>
          <div className="wb-tools"><button disabled={!account || busy !== null} onClick={() => setCertificates(true)}>{t("wb.btn_certs")}</button><button disabled={busy !== null} onClick={() => setAdvanced(!advanced)}>{advanced ? t("wb.btn_settings_hide") : t("wb.btn_settings")}</button></div>
          {advanced && <>
            <Settings
              ensureSelectedDevice={() => Boolean(device)}
              setSelectedDevice={setDevice}
              platform={platform}
              shortcutLabel={(mac, windows) => platform === "mac" ? mac : windows}
              checkKeyring={checkKeyring}
              appearance={appearance}
              setAppearance={setAppearance}
            />
            {platform === "mac" && <XcodeRenewals />}
            {platform === "mac" && <section className="wb-card wb-step">
              <RenewalSetups device={device} account={account} onBusy={onRenewalBusy} />
            </section>}
          </>}
          <footer className="wb-attribution"><Trans i18nKey="wb.footer" components={{ l1: <button onClick={() => openLink("https://github.com/nab138/iloader")} />, l2: <button onClick={() => openLink("https://github.com/AndreySemjonov/iloader")} />, l3: <button onClick={() => openLink("https://github.com/oacevedo/xtool/tree/feat/experimental-watchos")} /> }} /></footer>
        </div>
      </div>
      <Modal isOpen={certificates} close={() => setCertificates(false)}><Certificates /></Modal>
      <Toaster theme={appearance} richColors expand />
    </main>
  );
}

import { useCallback, useEffect, useEffectEvent, useLayoutEffect, useRef, useState } from "react";
import "./Device.css";
import { invoke } from "@tauri-apps/api/core";
import { toast } from "sonner";
import { useTranslation } from "react-i18next";
import { Modal } from "./components/Modal";
import { useError } from "./ErrorContext";
import { AppError } from "./errors";
import { WifiPairingRepair } from "./components/WifiPairingRepair";
import { usePlatform } from "./PlatformContext";

export type DeviceInfo = {
  name: string;
  id: number;
  udid: string;
  connectionType: "USB" | "Network" | "Unknown";
  version: string;
  networkAddress?: string | null;
};

export const Device = ({
  selectedDevice,
  setSelectedDevice,
  paused,
}: {
  selectedDevice: DeviceInfo | null;
  setSelectedDevice: (device: DeviceInfo | null) => void;
  paused: boolean;
}) => {
  const { t } = useTranslation();
  const { platform } = usePlatform();
  const [directWifi, setDirectWifi] = useState(() => localStorage.getItem("watchbridge.directWifiDiscovery") === "on");
  const [loadingDevices, setLoadingDevices] = useState(false);
  const [devices, setDevices] = useState<DeviceInfo[]>([]);
  const [settingUpWifi, setSettingUpWifi] = useState(false);
  const [waitingToPair, setWaitingToPair] = useState<DeviceInfo | null>(null);
  const [showPairingModal, setShowPairingModal] = useState(false);
  const [repairBusy, setRepairBusy] = useState(false);
  const suppressAutoSelection = useRef(false);
  const repairActive = useRef(false);
  const manualNetwork = useRef<{ udid: string; usbId: number } | null>(null);
  const checkedForPairing = useRef<DeviceInfo[]>([]);
  const deviceRefreshGeneration = useRef(0);
  const changeRepairBusy = useCallback((busy: boolean) => {
    repairActive.current = busy;
    deviceRefreshGeneration.current += 1;
    setRepairBusy(busy);
  }, []);

  const listingDevices = useRef<Promise<number> | null>(null);
  const activeSelection = useRef<number | null>(null);
  const pairingRequestId = useRef<number>(0);
  const pairingModalTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const { err } = useError();

  const clearPairingModalTimer = useCallback(() => {
    if (pairingModalTimer.current) {
      clearTimeout(pairingModalTimer.current);
      pairingModalTimer.current = null;
    }
  }, []);

  useEffect(() => {
    return () => {
      clearPairingModalTimer();
    };
  }, [clearPairingModalTimer]);

  const selectDevice = useCallback(
    (device: DeviceInfo | null, showPairingProgress = true, quiet = false) => {
      if (activeSelection.current !== null) return;
      deviceRefreshGeneration.current += 1;
      const requestId = ++pairingRequestId.current;
      activeSelection.current = requestId;
      clearPairingModalTimer();
      setShowPairingModal(false);
      setWaitingToPair(device);

      if (device && showPairingProgress) {
        pairingModalTimer.current = setTimeout(() => {
          if (pairingRequestId.current === requestId) {
            setShowPairingModal(true);
          }
        }, 100);
      }

      return invoke("set_selected_device", { device })
        .then(() => {
          if (pairingRequestId.current !== requestId) {
            return;
          }
          clearPairingModalTimer();
          setShowPairingModal(false);
          setWaitingToPair(null);
          setSelectedDevice(device);
        })
        .catch((e) => {
          if (pairingRequestId.current !== requestId) {
            return;
          }

          const message = String((e.message ?? e) ?? "Unknown error");
          if (!quiet && message !== "Pairing cancelled") {
            toast.error(err(t("device.failed_select"), e));
          }
          clearPairingModalTimer();
          setShowPairingModal(false);
          setWaitingToPair(null);
        })
        .finally(() => {
          activeSelection.current = null;
        });
    },
    [clearPairingModalTimer, setSelectedDevice, t, err],
  );

  // Ignore a scan that straddles an install, a change of discovery settings,
  // or a selection made elsewhere in the UI.
  useLayoutEffect(() => {
    deviceRefreshGeneration.current += 1;
  }, [paused, settingUpWifi, directWifi, selectedDevice]);

  const loadDevices = (manual: boolean) => {
    if (activeSelection.current !== null || paused || settingUpWifi || repairActive.current) return;
    if (!manual && (listingDevices.current || document.visibilityState !== "visible")) return;
    const generation = deviceRefreshGeneration.current;
    const current = () => generation === deviceRefreshGeneration.current
      && (manual || document.visibilityState === "visible");

    const scan = async () => {
      const results = await invoke<Array<{ Ok: DeviceInfo } | { Err: AppError }>>(
        "list_devices", { discoverDirectWifi: directWifi || undefined },
      );
      const found = results.flatMap(result => "Ok" in result ? [result.Ok] : []);
      if (!current()) return found.length;
      const partial = results.some(result => "Err" in result);
      if (manual) {
        for (const result of results) {
          if ("Err" in result) toast.error(err(t("device.unable_load_devices_prefix"), result.Err));
        }
      }
      setDevices(found);
      if (selectedDevice) {
        const routes = found.filter(device => device.udid === selectedDevice.udid);
        const usb = routes.find(device => device.connectionType === "USB");
        checkedForPairing.current = [];
        if (manualNetwork.current?.udid !== selectedDevice.udid || manualNetwork.current?.usbId !== usb?.id) {
          manualNetwork.current = null;
        }
        const exact = routes.find(device => device.id === selectedDevice.id && device.connectionType === selectedDevice.connectionType);
        // Prefer a newly attached cable, while honoring a manual Network
        // selection if both transports were already present.
        const next = (manualNetwork.current ? exact : usb) ?? exact ?? routes[0];
        if (next && (next.id !== selectedDevice.id || next.connectionType !== selectedDevice.connectionType
          || next.networkAddress !== selectedDevice.networkAddress || next.name !== selectedDevice.name
          || next.version !== selectedDevice.version)) {
          await selectDevice(next, false, !manual);
        } else if (!next && !partial) {
          await selectDevice(null, false, !manual);
        }
      } else if (!suppressAutoSelection.current) {
        // Only check newly available routes during polling. An unpaired
        // phone should not cause periodic Keychain reads or pairing prompts.
        const candidates = found.filter(candidate => manual || !checkedForPairing.current.some(previous =>
          previous.udid === candidate.udid && previous.id === candidate.id && previous.connectionType === candidate.connectionType));
        const paired = await Promise.all(candidates.map(async device =>
          await invoke<boolean>("has_stored_rppairing", { device }).catch(() => false) ? device : null));
        if (!current()) return found.length;
        checkedForPairing.current = found;
        const first = paired.find(device => device !== null);
        if (first) {
          const preferred = paired.find(device => device?.udid === first.udid && device.connectionType === "USB") ?? first;
          await selectDevice(preferred, manual && preferred.connectionType !== "Network", !manual);
        }
      }
      return found.length;
    };

    // A click during polling joins the active scan. Only an explicit refresh
    // changes the controls' appearance or shows a loading toast.
    const request = listingDevices.current ?? scan().finally(() => {
      listingDevices.current = null;
    });
    listingDevices.current = request;
    if (manual) {
      setLoadingDevices(true);
      toast.promise(request.finally(() => setLoadingDevices(false)), {
        loading: t("device.loading_devices"),
        success: count => count === 0 ? t("device.no_devices_found")
          : t(count > 1 ? "device.found_devices" : "device.found_device"),
        error: e => err(t("device.unable_load_devices_prefix"), e),
      });
    } else {
      // Retain the last inventory and selection on a transient IPC failure.
      void request.catch(() => {});
    }
  };

  const refreshVisible = useEffectEvent(() => loadDevices(false));
  useEffect(() => {
    const refresh = () => refreshVisible();
    // Changing discovery settings invalidates the old results. Wait for
    // that request to settle and scan again with the latest setting.
    let disposed = false;
    const pending = listingDevices.current;
    if (pending) {
      const rescan = () => { if (!disposed) refresh(); };
      void pending.then(rescan, rescan);
    } else {
      refresh();
    }
    window.addEventListener("focus", refresh);
    document.addEventListener("visibilitychange", refresh);
    const timer = window.setInterval(refresh, 5000);
    return () => {
      disposed = true;
      window.removeEventListener("focus", refresh);
      document.removeEventListener("visibilitychange", refresh);
      window.clearInterval(timer);
    };
  }, [directWifi]);

  return (
    <>
      <Modal
        isOpen={showPairingModal && waitingToPair !== null}
        close={() => {
          pairingRequestId.current += 1;
          clearPairingModalTimer();
          setShowPairingModal(false);
          invoke("cancel_pairing").catch(() => { });
          setWaitingToPair(null);
        }}
      >
        <div className="pairing-modal-content">
          <div className="spinner" />
          <h2>
            {t("device.pairing_in_progress_header", {
              device: waitingToPair?.name ?? "Unknown Device",
            })}
          </h2>
          <p>{t("device.pairing_in_progress_hint")}</p>
          <button
            onClick={async () => {
              pairingRequestId.current += 1;
              clearPairingModalTimer();
              setShowPairingModal(false);
              await invoke("cancel_pairing");
              setWaitingToPair(null);
            }}
          >
            {t("device.pairing_cancel")}
          </button>
        </div>
      </Modal>
      <h2 style={{ marginTop: 0 }}>{t("device.title")}</h2>
      <div className="credentials-container">
        {devices.length === 0 && (
          <div>{t("device.no_devices_found_period")}</div>
        )}
        {devices.map((device) => {
          const isActive =
            selectedDevice?.udid === device.udid && selectedDevice?.id === device.id;
          return (
            <button
              key={`${device.udid}:${device.id}`}
              className={"device-card card" + (isActive ? " active" : "")}
              onClick={() => {
                const usb = devices.find(route => route.udid === device.udid && route.connectionType === "USB");
                manualNetwork.current = device.connectionType === "Network" && usb ? { udid: device.udid, usbId: usb.id } : null;
                void selectDevice(device);
              }}
              disabled={waitingToPair !== null || repairBusy}
            >
              <div className="device-meta">
                <span className="device-name">{device.name}</span>
                <span className="device-connection">
                  {device.networkAddress ? t("wifi.direct") : device.connectionType}
                </span>
              </div>
              {isActive && (
                <span className="device-selected-pill">
                  {t("device.selected")}
                </span>
              )}
            </button>
          );
        })}
        {selectedDevice?.connectionType === "USB" && !selectedDevice.networkAddress && (
          <button
            title={t("wifiSetup.hint")}
            disabled={waitingToPair !== null || repairBusy || settingUpWifi}
            onClick={async () => {
              setSettingUpWifi(true);
              const setup = invoke("setup_wifi");
              toast.promise(setup, {
                loading: t("wifiSetup.working"),
                success: t("wifiSetup.done"),
                error: (e) => err(t("wifiSetup.failed"), e),
              });
              try {
                await setup;
              } catch {
                // The toast already reports the failure.
              } finally {
                setSettingUpWifi(false);
              }
            }}
          >
            {t("wifiSetup.button")}
          </button>
        )}
        <WifiPairingRepair device={selectedDevice} devices={devices} disabled={waitingToPair !== null}
          onBusy={changeRepairBusy} onUncertain={() => {
            suppressAutoSelection.current = true;
            setSelectedDevice(null);
          }} />
        {platform === "mac" && <label>
          <input type="checkbox" checked={directWifi} disabled={loadingDevices || waitingToPair !== null || repairBusy}
            onChange={(event) => {
              const enabled = event.currentTarget.checked;
              localStorage.setItem("watchbridge.directWifiDiscovery", enabled ? "on" : "off");
              setDirectWifi(enabled);
            }} /> {t("device.direct_wifi_discovery")}
        </label>}
        <button disabled={paused || settingUpWifi || waitingToPair !== null || repairBusy || loadingDevices} onClick={() => loadDevices(true)}>
          {t("common.refresh")}
        </button>
      </div>
    </>
  );
};

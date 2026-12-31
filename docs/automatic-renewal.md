# Automatic renewal

For local IPA renewal through the Apple account configured in Xcode, see [Xcode Wi-Fi renewal](xcode-renewal.md). It runs independently of the saved Apple ID workflow below.

WatchBridge renews saved iPhone apps and their Apple Watch companions over
Wi-Fi. Paired automatic renewal uses the macOS local device daemon, saved iPhone
and Watch trust, and a maintenance window chosen during enrollment. Each setup
retains its own original IPA, signing account, and result and expiry for each
device. Paired renewal needs validation on physical devices.

## Check a saved Watch over Wi-Fi on macOS

With the iPhone connected by USB, select **Keep this Watch’s trust in the Mac Keychain when pairing** before pairing. Set up Wi-Fi for the iPhone, select its **Network** entry and choose **Check again** in the Watch preparation section. The check verifies the saved iPhone and Watch keys, confirms a single paired Watch and reads its device identity and Developer Mode state. It does not start a new pairing or install an app.

A check can fail because the Watch is locked, briefly unavailable, or unable to authenticate the saved key. WatchBridge keeps the trust record after a connection failure and uses it on the next check. Retry while the Watch is awake and near the iPhone. If the Watch explicitly rejects saved trust, use **Forget saved Watch trust**, connect by USB and approve a fresh pairing. Builds without the Keychain option keep Watch trust in memory for the life of the app.

For a foreground paired renewal, select the iPhone's Network entry and open **Settings and logs**. Under **Your apps**, open troubleshooting and enable **Renew a paired app using saved Watch trust**. Choose the original paired IPA. This path checks both device keys before signing, reuses the existing certificate, and reports the phone and Watch installation results separately. Run the first check and renewal while the devices are unlocked and the Watch alarm is idle. Hardware validation is still pending.

### Check the saved connection from the terminal

The local macOS executable accepts the iPhone's hardware identifier and the
same application data directory as the desktop build.

```sh
./src-tauri/target/release/iloader --check-saved-watch "$iphone_udid" \
  "$HOME/Library/Application Support/io.github.xwzliang.watchbridge-local"
```

The command finds the iPhone through the macOS device daemon's Network entry.
It opens a direct Wi-Fi Lockdown connection to the advertised address and
authenticates both devices with their saved keys. This avoids truncated
CompanionProxy replies observed through the daemon's Network relay. The
`directWifiLockdown` transport in the JSON identifies this path. Link-local
IPv6 entries use the daemon relay because their interface scope is unavailable.
The command shares the desktop install lock.
It keeps Keychain lookups noninteractive within the command's process. The
JSON reports verified connectivity, Developer Mode and fixed blocker codes.
A blocked key lookup returns `keychainUnavailable`. The probe ends after
checking Developer Mode.

Exit status 0 confirms that the Watch session connected and Developer Mode
was enabled. Use `watchConnectionVerified` to identify a verified live
Watch session. A different exit status includes a typed blocker in the JSON.
`phoneConnectionFailed` can include a more specific `phoneProblem`.
`savedWatchTrustMissing` calls for the USB trust setup above. The companion service and registry blockers mean the check could not obtain a
watch identifier over Wi-Fi. They occur before the saved Watch key is loaded.
Use the install and post-expiry checks below to confirm renewal.

### Verify or save Watch trust over USB

Run the local, source-built WatchBridge executable with the wired iPhone
hardware identifier. Keep the iPhone on USB and unlock the Watch. The two
commands use the same install lock and Watch checks as the desktop app.

```sh
watchbridge="/path/to/WatchBridge.app/Contents/MacOS/iloader"
app_data="$HOME/Library/Application Support/io.github.xwzliang.watchbridge-local"
"$watchbridge" --check-saved-watch-usb "$iphone_udid" "$app_data"
```

If saved trust is missing or macOS repeatedly asks to approve the old Watch
trust item, request trust over USB. Use **Pair Watch** with **Keep this Watch’s
trust in the Mac Keychain when pairing** selected, or run the command below.
This action reads any trust already in WatchBridge's shared Keychain item. If
that item has no record for this pair, it can pair again without reading the
old individual item. Tap **Trust** on the Watch if prompted. The app verifies
the selected Watch and its key before saving the new record. The command keeps
Keychain access noninteractive, so use the window if the shared item itself
needs approval.

```sh
"$watchbridge" --pair-watch-usb "$iphone_udid" "$app_data"
```

If a saved session repeatedly fails at `watchAuthentication`, use **Repair
saved Watch trust** on the wired entry or run `--repair-watch-usb` with the
same arguments. This explicitly requests a fresh pairing for the identified
Watch. The old local item remains until the new session authenticates, the
Watch identity and Developer Mode can be read, and its USB forward closes.
Tap **Trust** on the Watch if prompted.

Verify again with `--check-saved-watch-usb` in a fresh process. A
`watchConnectionVerified` value of true confirms a live developer session
using saved trust. Check `watchDeveloperMode` before starting a paired install.

If pairing reports `deviceLocked`, unlock the Watch and keep its screen on.
`watchTrustPending` means the device reported an unanswered prompt.
`watchPairingTimedOut` means the pairing attempt exceeded its time limit.
`watchSessionUnavailable` means the Watch connection dropped during pairing.
`watchPairingFailed` is used for other errors. The command can also report the `watchStage` where a saved session stopped.
It omits device error payloads, pairing records and Keychain data.

Saved-trust checks use separate CompanionProxy connections for reading the
registry and starting the forwarded Watch session. Some iPhones close the
registry connection after its reply. Forwarding still requires the selected
Watch to match the registry and the saved key.

After USB works, check the saved Wi-Fi connection separately. The paired
scheduler prefers the verified USB entry while it is attached. When the exact
wired iPhone is unavailable, it tries the saved Network entry. A trust or
identity error stops the attempt. The scheduler checks Watch trust from the
shared Keychain item without opening a dialog.

Use `--check-paired-renewal <phone-id> <app-data-dir>` to check the scheduler's
paired route. To exercise its Wi-Fi path with the cable attached, use
`--check-paired-renewal --wifi-only <phone-id> <app-data-dir>`.
Append the Watch identifier from the saved enrollment to check
the exact pair used for an existing installation. A saved identity skips the
initial Watch selection lookup. Before forwarding, the connection still checks
the companion registry, then authenticates the Watch with its saved trust. A
successful check identifies the transport and confirms Developer Mode. This
command performs no signing or installation.

## Record the first paired install

The main **Sign and install** flow on macOS uses any saved shared-item Watch
trust for the exact wired iPhone and Watch. It checks Developer Mode before
signing and rechecks the Watch before uploading to the iPhone. A failed saved
session stops this route and keeps the saved record available for recovery.

The flow shows an **Installation receipt** after the attempt. The safe result report includes the SHA-256 of the retained original
IPA, the signed-profile expiry for each app, the result on each device and the
completion time. A Watch failure preserves an already confirmed iPhone
install. A missing expiry stays unknown. WatchBridge also writes the receipt
to its local app log under `paired_install_receipt`.

Record the original results before scheduling renewal, then open both apps
to check launch. The receipt uses the artifacts sent for install and installer
results. Later automatic renewals have separate records in the app's details.

## Set up an app

On macOS, the device list uses Apple's device service by default. This is enough
for a wired installation. Enable **Discover devices directly over Wi-Fi** when
you need a direct Wi-Fi entry. macOS may request Local Network access when you
use direct discovery or set up Wi-Fi. macOS remembers the decision for the app's
signing identity. For local builds, install updates at the same path with the
same Apple-issued identity. Close older staged copies before launching the
installed build. [Apple Local Network privacy](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy)

1. Connect the phone by USB, select it and accept any Trust prompt on the phone.
   For Wi-Fi installation, choose **Set up Wi-Fi** once. This turns on the
   phone's Wi-Fi connections setting and creates a pairing used for Wi-Fi installs (to undo it later,
   reset Location & Privacy on the phone). If an existing pairing needs repair,
   use **Repair Wi-Fi pairing** with USB connected. For a paired Watch app,
   select the wired iPhone if it will be attached during renewal. To check the
   Network route on its own, unplug the cable and select the Wi-Fi entry.
2. Sign in with saved credentials enabled.
3. Complete the first USB installation to establish the signing identity for
   both devices. Open each app to confirm it works.
4. Open **Settings and logs** and find **Your apps**. For an IPA with a
   companion, check **This IPA includes an Apple Watch app** and choose a daily
   maintenance window in Mac local time when both devices are available and
   the alarm is idle. Select **Install & auto-renew** and choose the original
   IPA. WatchBridge first tests signing and installation on both devices using
   saved credentials. It enables the setup after both installs return success.

The original archive is retained locally for future signing. Selecting an IPA
does not turn this computer into a network server. Renewal still contacts the
configured signing/authentication services and the selected device.

Use an app's **...** menu to renew now, pause, resume, replace its saved IPA,
review details or remove its setup. Removing a setup does not uninstall the app
or delete your original IPA. Global pause stops new renewals for all saved apps;
work already in progress may finish.

If foreground discovery stops because an enrolled device is offline or locked,
reconnect or unlock it. **Resume** retries the retained IPA. **Replace IPA**
lets you select the archive for the same app again. Automatic renewal stays
paused until the foreground install succeeds on every enrolled device.
Installations that reached signing or an upload still require review in the
app details.

## When it runs

Keep iLoader running and the PC awake. Enabled apps are normally checked daily
and renewed when their signed profile has 72 hours or less remaining, well before
the 7-day expiry of a free Apple account. A paired attempt starts only when
the window has at least 21 minutes remaining. The host checks again before
upload in case the clock changed during signing. Choose a window outside
overnight alarms and naps. Edit the window in the app's saved setup details.
WatchBridge uses the chosen hours and has no live alarm-state check. A sleeping
Mac cannot perform a renewal. The next eligible check is considered when the host
runs again; there is no guarantee that a locked or unreachable phone can install.

If discovery finds the phone or Watch offline or locked before Apple Account
authentication begins, iLoader schedules another check after 15 minutes, then
30 minutes, 1 hour, 2 hours, 4 hours and at most 6 hours between subsequent
checks. Pause remains effective, and the waiting state survives a normal
restart. Keep the phone on the local network and unlock it when practical.
This also covers a temporary disconnect during saved iPhone authentication.
An unverified device key still requires attention.

Failures after discovery need attention rather than unlimited retries. Account
verification, rate limiting, certificate or trust problems stop unattended work.
An interrupted or submitted installation is not automatically replayed. Review
the app's details and the actual installed app before using recovery controls.

## Tray and login startup

Under **Renewal settings and troubleshooting**, choose whether closing the
window keeps iLoader in the tray. Without that preference, closing exits after
active work settles. Minimizing uses the taskbar. The tray offers Open, Pause /
Resume and Quit; Quit waits for active work.

On macOS 13 and later, choose **Open WatchBridge when I log in to this Mac**
in the renewal settings. Use a writable copy of the app, since a disk image may
be ejected. macOS opens the regular WatchBridge window on login. If approval
is required, use **System Settings → General → Login Items & Extensions**.
The startup setting preserves the saved per-app pause and maintenance limits.

**Start iLoader in the tray when I sign in to Windows** is a separate opt-in.
It registers this copy of iLoader, so use a stable location for the executable.
Startup does not override paused apps or global pause.

## Diagnostics and limitations

Wi-Fi troubleshooting checks phone services without installing an app. Successful
service checks alone do not prove signing, installation or Watch readiness.
Installer success and profile expiry are recorded from the installation result
and signed artifact, not from a later readback of the installed profile. Open
the app to verify launch and retained data.

Saved renewal reuses existing account credentials, certificates and device trust.
Complete interactive account or trust setup in the foreground when required.
Only one iLoader process can own the renewal host. A second copy may display the
saved state but cannot run that host concurrently.

Result reports keep known error categories only, not raw error text. Logs are
kept in iLoader's app data folder; check them before sharing. Removing an Apple
ID also deletes its saved password and signing key; remove the account's renewal
apps first. This fork has no automatic updater: download new versions from its
GitHub releases.

The Windows startup entry is removed when you turn the option off. Turn it off
before deleting iLoader, or remove the `iLoaderRenewal` value under
`HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run` manually.


An enrolled Watch can answer its iPhone app while the Mac's installation
relay is unavailable. After an empty or interrupted registry response the
installer briefly listens for a device change and reads the registry again
on a fresh connection. An empty registry remains a connectivity failure.
An unexpected Watch identity stops the attempt. The terminal check reports
`companionRegistryService` if the iPhone could not open the relay and
`companionRegistry` if its list was unavailable. If macOS lists only a
Network transport, USB charging alone does not establish a wired data path.
[CompanionProxy service operations](https://github.com/doronz88/pymobiledevice3/blob/master/pymobiledevice3/services/companion.py)


On macOS, **Replace IPA** asks Xcode to close the enrolled app if it is
running on a device that CoreDevice can reach. It matches the signed bundle
identifier, installed container and main executable. It uses normal process
termination and continues with the system installer when Xcode cannot see a
device. Scheduled renewals do not request app termination.

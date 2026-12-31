# Xcode Wi-Fi renewal on macOS

This optional WatchBridge mode renews a retained local IPA using the developer account already configured in Xcode. It never calls the WatchBridge Apple ID login or an Anisette provider. Xcode contacts Apple for development profiles. The app binaries stay on this Mac and the paired devices.

Use a signed build of this fork at `~/Applications/WatchBridge.app`, a full Xcode installation selected with `xcode-select`, a logged-in macOS user, and trusted devices accessible on the local network. For a Watch, save trust in WatchBridge first and enable Developer Mode. The device must already be registered with the Xcode team. Keep Xcode signed in and review any Apple agreements or verification prompts in Xcode.

## Enroll an existing installation

Run from this checkout. Supply the original local IPA and the exact UDIDs. Use `--list-devices` on the installed WatchBridge executable for phone and tablet IDs. Check the bundle IDs and build numbers before enrolling. An enrollment name identifies one app on one device or one phone and Watch pair.

```sh
/usr/bin/python3 -B scripts/xcode/renew.py enroll sleep-watch \
  --team "$TEAM" --device "$PHONE" --watch "$WATCH" --ipa "$SLEEP_IPA"
/usr/bin/python3 -B scripts/xcode/renew.py enroll plezy-tablet \
  --team "$TEAM" --device "$TABLET" --ipa "$PLEZY_IPA" --plezy
/usr/bin/python3 -B scripts/xcode/renew.py enroll margin-phone \
  --team "$TEAM" --device "$PHONE" --ipa "$MARGIN_IPA" --native
/usr/bin/python3 -B scripts/xcode/renew.py enable
/usr/bin/python3 -B scripts/xcode/renew.py status
```

- The default mapping appends the team ID to the original host identifier and keeps child suffixes. Sleep Watch includes the HealthKit-enabled host, HealthKit-enabled `.watchkitapp` and `.bedside` extension.
- `--native` preserves the exact original ID of a single-target Xcode app such as MarginGraph. Package the local iOS device build as `Payload/MarginGraph.app` in a ZIP with an IPA extension. Use a known source revision. Repeated build numbers alone cannot prove binary identity.
- `--plezy` checks the default device-specific receipt produced by the setup repository's install-ios recipe. It matches the SHA-256, app identity and installed container. `--defer` permits an offline device with such a receipt. Enrollment waits for a live match before deciding when to sign. No release downloads run during renewal.
- The signer supports these target layouts and their requested capabilities. Other entitlements or extensions need explicit support. Use only trusted archives. The IPA is retained by hash. After an external upgrade or reinstall, repeat enrollment with the matching new archive and `--replace`. A changed installation is never silently overwritten.

## Operation

Open **Settings and logs → Xcode Wi-Fi renewals** to view expiry, refresh status or pause one entry. Pausing prevents new automatic transfers. A submitted install can finish. The older saved-login scheduler is independent. Leave duplicate jobs disabled there.

The user LaunchAgent runs at login, hourly and at 16:00 and 16:06 Mac local time. The Mac needs to be awake with the user logged in. Sleep Watch starts within the first nine minutes of the 16:00–16:30 window and rechecks the window before upload. It cannot detect live alarms. Other devices can renew outside the window. Annual profiles become due 30 days early and seven-day profiles three days early. The earliest component controls scheduling. Future issuance, certificate availability and unattended account access depend on Apple.

`enable` installs a private copy of the Python scripts and minimal Xcode target under the WatchBridge app data directory in `xcode-renewal/agent`. Run it again after updating these files. `disable` unloads the LaunchAgent and keeps enrollment records and local IPAs. Use `test-sign NAME` to request profiles and validate signatures without transferring an app. `renew-now NAME` explicitly bypasses the schedule and pause for a live in-place renewal. Check that no alarm or recording is active first.

Run `test-sign NAME` after enrollment to check Xcode's current signing identity. The check can bring the schedule forward to 30 days before that certificate expires. The device inventory cannot prove which certificate signed an older installation. After a successful renewal, the agent tracks the exact signing certificate expiry too. If Xcode still selects a certificate with less than 30 days left, check **Xcode → Settings → Accounts → Manage Certificates**. The agent will alert you and retry without installing.

To request an updated profile, the agent temporarily sets aside only obsolete matching Xcode-managed profiles, restoring them after the build. A disposable target requests each explicit app ID and its capabilities. That target is never deployed. The agent verifies device coverage, team, identifiers, expiration advancement and nested signatures. It transfers the re-signed original via WatchBridge's authenticated network route. No USB fallback or uninstall is used.

After transfer WatchBridge checks the new containers, builds and device profile inventory. The device can retain multiple profiles, so the inventory reports the latest matching expiration. When watchOS omits that inventory, the Watch date comes from the verified signed companion. Successful installation does not prove launch, alarm delivery or user data retention. An interrupted transfer blocks automatic replay. Check the devices and re-enroll the intended archive if needed. The scheduler requests macOS notifications for failures and records the last error in Settings. Notifications depend on system permissions.

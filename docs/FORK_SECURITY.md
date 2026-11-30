# Fork security changes

The fork uses its own application identifier and system Keychain service. When you enable Save Credentials, it stores your Apple Account password in the Mac's Keychain so the renewal helper can sign in again. The app clears the password field after each attempt, keeps saved signing state in Keychain, and restricts bundled webview assets and Tauri IPC with a Content Security Policy.

On macOS, both interactive sign-in and renewal obtain device authentication headers from the Mac's Apple system framework (AOSKit). The framework call receives no account name or password. The app uses SRP to send password-derived proofs directly to Apple. Its macOS account client accepts only explicitly allowed Apple hosts over verified HTTPS and disables redirects and proxy routing. It uses the local framework even if an earlier settings file named a hosted service. AOSKit is a private framework, so changes to macOS or Apple's servers can prevent sign-in. The Windows and Linux builds still use hosted anisette.

On macOS, the optional Watch trust setting stores the authenticated Watch pairing record in the local login Keychain. Saving it requires foreground USB setup and an identity read from the authenticated Watch. Before saving or reusing the record, WatchBridge requires encrypted Lockdown and verifies that the Watch holds the recorded public key. A record is indexed by both device identities and can be cleared with **Forget saved Watch trust** while that iPhone is selected over USB. Watch preparation can reuse it after restarting WatchBridge. Automatic companion renewal still requires the unattended install route.

WatchBridge's macOS builds store its saved passwords, signing state and Watch trust in one login Keychain item named `io.github.xwzliang.watchbridge-local.vault`. An **Always Allow** approval for this item covers the saved data used by that build. The desktop app copies older records into the shared item as it reads them. Keychain may ask separately for access to an old item during this transition. Existing copies remain available for rollback, and removing a saved record clears its old copy as well. Terminal read-only Watch checks can read older records without migrating them.

After an initial paired signing uses and migrates the existing key, repeat paired signing reads it from the shared item without showing a Keychain dialog. Automatic renewal uses that existing key and certificate. If secure storage denies access, renewal stops with a signing error. Run the initial foreground signing flow once to migrate an older signing key. The source-built macOS app also accepts `--check-saved-signing-key` followed by its app-data directory when it has a single saved account. This reports whether that account has an accessible grouped signing key without printing the key or the account.

Set `WATCHBRIDGE_MAC_SIGNING_IDENTITY` to a specific usable signing identity when building WatchBridge for continued local use. Keep the same signing identity and application identifier across rebuilds so macOS can recognize the app that received the approval. The default ad hoc signature identifies a specific build.

The Bun lock and Cargo lock update dependencies involved in the desktop TLS path, SRP, IPA packaging and the frontend build. Public registry advisory scans cover known findings in those registries. They do not cover the separately sourced signing dependency or verify a live sign-in.

For a local macOS build, verify the revision, use the locked dependencies and run:

```sh
CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 bash scripts/Build-macOS.sh --build-executable
cd artifacts/macos
shasum -a 256 -c SHA256SUMS.txt
```

A built artifact is not an authorization to attempt an account sign-in. Keep user credentials, private signing keys and pairing records out of source and build output. See [BUILDING.md](../BUILDING.md) and [the license review](LICENSE_REVIEW.md) before distributing executables.

## November 28, 2026 advisory snapshot

OSV returned findings for 14 of 731 registry package versions in the updated lock. The Bun scan returned no findings for the updated frontend lock. The resolved Apple Silicon dependency graph still includes `rsa 0.9.10`, which carries [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html). Its dependents include the device pairing and application-signing libraries. The replacement is a breaking API change across dependencies, so this fork leaves it tracked as an open issue. Review any future replacement under the actual signing workflow before reporting it resolved. The OSV scan also covers other platforms and includes advisories for maintenance status.

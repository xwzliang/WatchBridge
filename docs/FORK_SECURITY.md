# Fork security changes

The fork uses its own application identifier and system Keychain service. It requires Keychain for signing-state storage, clears the password field after each attempt, and enables a Content Security Policy for bundled webview assets and Tauri IPC. The authentication logs leave out trusted phone numbers and raw response bodies from the trusted-device verification parser. The macOS build's remote anisette endpoints require HTTPS and do not follow redirects. Explicit IP loopback HTTP remains available for a local service.

The Apple authentication path uses SRP with Apple and the desktop release leaves TLS verification enabled. Anisette runs separately and receives a generated identifier and provisioning material from this app. The Apple password is passed into the local desktop backend and can be stored by user choice in Keychain. This remains a third-party client with dependencies and external services.

The Bun lock and Cargo lock update dependencies involved in the desktop TLS path, SRP, IPA packaging and the frontend build. Review future advisory scans against the actual target dependency graph. Public registry advisory scans cover known findings in those registries and do not validate the separately sourced signing dependency, the remote anisette server or a live account sign-in.

For a local macOS build, verify the revision, use the locked dependencies and run:

```sh
CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 bash scripts/Build-macOS.sh --build-executable
cd artifacts/macos
shasum -a 256 -c SHA256SUMS.txt
```

A built artifact is not an authorization to attempt an account sign-in. Keep user credentials, private signing keys and pairing records out of source and build output. See [BUILDING.md](../BUILDING.md) and [the license review](LICENSE_REVIEW.md) before distributing executables.

## November 28, 2026 advisory snapshot

OSV returned findings for 14 of 731 registry package versions in the updated lock. The Bun scan returned no findings for the updated frontend lock. The resolved Apple Silicon dependency graph still includes `rsa 0.9.10`, which carries [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html). Its dependents include the device pairing and application-signing libraries. The replacement is a breaking API change across dependencies, so this fork leaves it tracked as an open issue. Review any future replacement under the actual signing workflow before reporting it resolved. The OSV scan also covers other platforms and includes advisories for maintenance status.

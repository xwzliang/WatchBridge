#!/usr/bin/python3
"""WatchBridge Xcode renewal. All inputs are local and each device is enrolled separately."""
import argparse
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import tempfile
import time
import zipfile

import updates
from signing import Refused, info, require, sign

HOME = Path.home()
DATA = HOME / "Library/Application Support/io.github.xwzliang.watchbridge-local"
ROOT = DATA / "xcode-renewal"
BRIDGE = HOME / "Applications/WatchBridge.app/Contents/MacOS/iloader"
LABEL = "io.github.xwzliang.watchbridge-local.xcode-renewal"
AGENT = HOME / "Library/LaunchAgents" / (LABEL + ".plist")
DAY = 86400


def save(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        output.write(json.dumps(value, indent=2, sort_keys=True).encode())
        output.flush()
        os.fsync(output.fileno())
    os.replace(output.name, path)


def read(path):
    return json.loads(path.read_bytes())


def device(job, *installation):
    args = [
        BRIDGE,
        "--xcode-wifi-install" if installation else "--xcode-wifi-status",
        job["phone"],
        DATA,
        job["app"]["bundleIdentifier"],
        job.get("watch") or "-",
        *installation,
    ]
    result = subprocess.run(
        args, capture_output=True, timeout=930 if installation else 115, stdin=subprocess.DEVNULL
    )
    report = json.loads(result.stdout)
    require(
        not result.returncode and "blocker" not in report, report.get("blocker", "WatchBridge failed")
    )
    require(report["transport"] in ("directWifiLockdown", "appleDaemonNetwork"), "Wi-Fi unavailable")
    return report


def due(dates, certificate=None):
    def threshold(p):
        lifetime = p["expires"] - p["created"]
        margin = 30 * DAY if lifetime >= 90 * DAY else min(3 * DAY, lifetime // 2)
        return p["expires"] - margin

    deadline = min(threshold(p) for p in dates.values())
    return min(deadline, certificate - 30 * DAY) if certificate else deadline


def check_app(job, observed, after=False):
    expected = job["app"]
    for key in ("bundleIdentifier", "bundleVersion", "version"):
        require(
            observed["app"][key] == expected[key],
            "Installed version changed. Re-enroll the current archive",
        )
    if not after and expected.get("url"):
        require(
            observed["app"]["url"] == expected["url"],
            "Installation changed. Re-enroll the current archive",
        )
    if job.get("watch"):
        watch = observed["watch"]
        require(
            watch["bundleIdentifier"] == expected["bundleIdentifier"] + ".watchkitapp"
            and watch["bundleVersion"] == expected["bundleVersion"],
            "Watch build mismatch",
        )
        if not after and job.get("watchApp"):
            require(
                watch == job["watchApp"], "Watch installation changed. Re-enroll the current archive"
            )


def observe(job, report):
    check_app(job, report)
    dates = {k: v for k, v in report["profiles"].items() if v}
    require(job["app"]["bundleIdentifier"] in dates, "Device did not return provisioning dates")
    job.pop("error", None)
    job.update(
        app=report["app"],
        watchApp=report.get("watch"),
        profiles=dates,
        transport=report["transport"],
        status="scheduled",
        nextCheck=due(dates),
    )


def receipt_path(phone):
    # Same device key and receipt shape as setup_lnx_unx install-ios.
    key = json.dumps([phone, None, None, None]).encode()
    return HOME / ".cache/plezy-ipa/installs" / (hashlib.sha256(key).hexdigest() + ".json")


def enroll(args, path):
    require(
        not path.exists() or args.replace, "Enrollment exists. Use --replace to explicitly rebind it"
    )
    sha = updates.digest(args.ipa)
    app = updates.ipa_app(args.ipa, "" if args.native else "." + args.team)
    job = dict(
        name=args.name,
        phone=args.device,
        watch=args.watch,
        team=args.team,
        sha256=sha,
        app=app,
        plezy=args.plezy,
        status="waitingForDevice",
        nextCheck=0,
    )
    if args.plezy:
        receipt = read(receipt_path(args.device))
        require(
            receipt["sha256"] == sha and all(receipt["app"][k] == v for k, v in app.items()),
            "Plezy archive does not match this device's install receipt",
        )
        job["app"] = receipt["app"]
    require(args.plezy or not args.defer, "Deferred enrollment needs a device-specific Plezy receipt")
    if not args.defer:
        observe(job, device(job))
    updates.retain(ROOT, args.ipa, sha)
    save(path, job)
    return job


def available(job, uploading=False):
    if not job.get("watch"):
        return True
    # Respect Sleep Watch's 16:00–16:30 local maintenance window.
    clock = time.localtime()
    return clock.tm_hour == 16 and clock.tm_min < (19 if uploading else 9)


def verify(job, path):
    # Reconciliation is read-only even after a crash or timeout. Never
    # automatically replay a possibly submitted install.
    report = device(job)
    pending = job["pending"]
    candidate = pending.get("update", {})
    check_app(dict(job, **candidate), report, after=True)
    require(
        pending["confirmed"], "Installation was interrupted. Review both devices before re-enrolling"
    )
    require(report["app"]["url"] != job["app"]["url"], "Awaiting updated app container")
    if job.get("watch"):
        require(report["watch"]["url"] != job["watchApp"]["url"], "Awaiting updated Watch container")
    for bid, dates in pending["profiles"].items():
        seen = report["profiles"].get(bid)
        if seen or not bid.endswith(".watchkitapp"):
            require(seen == dates, "Awaiting new device profile")
    if job["plezy"]:
        receipt = receipt_path(job["phone"])
        old = read(receipt)
        require(
            (old["sha256"] == job["sha256"] and old["app"] == job["app"])
            or (old["sha256"] == candidate.get("sha256", job["sha256"]) and old["app"] == report["app"]),
            "Plezy receipt changed during renewal",
        )
        save(
            receipt,
            dict(
                sha256=candidate.get("sha256", job["sha256"]),
                app=report["app"],
                profileExpiry=pending["profiles"][job["app"]["bundleIdentifier"]]["expires"],
            ),
        )
    if candidate:
        job["lastUpdate"] = int(time.time())
    job.update(candidate)
    job.update(
        app=report["app"],
        watchApp=report.get("watch"),
        profiles=pending["profiles"],
        readBack=report["profiles"],
        lastRenewed=int(time.time()),
        transport=report["transport"],
        status="renewed",
        certificateExpiry=pending["certificateExpiry"],
        nextCheck=due(pending["profiles"], pending["certificateExpiry"]),
    )
    del job["pending"]
    job.pop("error", None)
    job.pop("notified", None)
    save(path, job)


def follow(job, path, report):
    """Only rebind a changed installation after checking the device and the local source."""
    if report["app"] == job["app"] or not job["app"].get("url"):
        return False
    if report["app"].get("url") == job["app"]["url"]:
        return False
    receipt = read(receipt_path(job["phone"])) if job["plezy"] else None
    sha = updates.match_archive(HOME, ROOT, job, report, receipt)
    next_job = dict(job, app=report["app"], watchApp=None, sha256=sha)
    observe(next_job, report)
    # Keep an earlier certificate check if still in the future. A newly
    # installed weekly profile can also move an annual deadline forward.
    if job["nextCheck"] > time.time():
        next_job["nextCheck"] = min(next_job["nextCheck"], job["nextCheck"])
    for field in ("certificateExpiry", "lastRenewed", "readBack", "notified"):
        next_job.pop(field, None)
    next_job["lastUpdate"] = int(time.time())
    save(path, next_job)
    job.clear()
    job.update(next_job)
    return True


def plezy_receipt(job):
    path = receipt_path(job["phone"])
    if path.exists():
        return read(path)
    # setup may remove its receipt if devicectl lost contact just after
    # WatchBridge confirmed an install. Only recover that exact installation.
    require(job.get("lastRenewed") and job.get("readBack"), "Plezy install receipt missing")
    report = device(job)
    check_app(job, report)
    require(not path.exists(), "Plezy receipt changed during verification")
    receipt = dict(
        sha256=job["sha256"],
        app=job["app"],
        profileExpiry=job["profiles"][job["app"]["bundleIdentifier"]]["expires"],
    )
    save(path, receipt)
    return receipt


def check_updates(job, path, now):
    # Read only on the devices. A downloaded IPA alone is never an install.
    if job["plezy"]:
        receipt = plezy_receipt(job)
        if receipt["app"] == job["app"]:
            require(
                receipt["sha256"] == job["sha256"], "Plezy receipt changed without a new installation"
            )
            return
    elif job.get("watch"):
        if now < job.get("inventoryAfter", 0):
            return
    else:
        return
    try:
        report = device(job)
    except Refused as error:
        if str(error) in {
            "phoneUnavailable",
            "watchUnavailable",
            "watchInventoryUnavailable",
            "phoneLockedOrUnavailable",
            "inventoryUnavailable",
            "busy",
            "timeout",
        }:
            return
        raise
    if not follow(job, path, report):
        check_app(job, report)
        if job["plezy"]:
            require(receipt["app"] == report["app"], "Waiting for the matching Plezy device receipt")
        if job.get("watch"):
            job["inventoryAfter"] = now + 6 * 3600
            save(path, job)


def process(job, path, action, update=None):
    now = int(time.time())
    if action == "status":
        return
    scheduled = action == "scheduled"
    if scheduled and path.with_suffix(".paused").exists():
        return
    if scheduled and now < job["nextCheck"]:
        if "pending" not in job:
            check_updates(job, path, now)
        return
    if "pending" in job:
        require(action != "update", "Resolve the previous transfer before updating")
        require(
            job["pending"]["confirmed"],
            "Installation interrupted. Review both devices before re-enrolling",
        )
        verify(job, path)
        return
    if scheduled and not available(job):
        return
    try:
        report = device(job)
    except Refused as error:
        # An offline device explicitly enrolled from a receipt has no deadline
        # until its first live inventory. Poll quietly without daily alerts.
        if scheduled and job["status"] == "waitingForDevice" and str(error) == "phoneUnavailable":
            return
        raise
    if follow(job, path, report) and scheduled:
        return
    check_app(job, report)
    if not job.get("profiles"):
        observe(job, report)
        save(path, job)
        if scheduled and now < job["nextCheck"]:
            return
    if job["plezy"]:
        receipt = plezy_receipt(job)
        require(
            receipt["sha256"] == job["sha256"] and receipt["app"] == report["app"],
            "Plezy install receipt changed. Re-enroll the new release",
        )
    candidate = {}
    if update:
        require(
            update.device == job["phone"] and update.paired == (job.get("watch") or "-"),
            "Enrollment changed",
        )
        require(
            job["app"]["bundleIdentifier"] == update.identifier + "." + job["team"],
            "Wrong update target",
        )
        ipa = updates.retain(ROOT, update.ipa, update.expected_sha)
        expected = updates.ipa_app(ipa, "." + job["team"])
        require(
            expected["bundleIdentifier"] == job["app"]["bundleIdentifier"], "Update bundle ID changed"
        )
        candidate = dict(sha256=update.expected_sha, app=expected)
    else:
        ipa = ROOT / (job["sha256"] + ".ipa")
    through = max(
        d["expires"] for d in list(job["profiles"].values()) + list(report["profiles"].values()) if d
    )
    with tempfile.TemporaryDirectory(dir=ROOT) as folder:
        app, dates, certificate = sign(ipa, dict(job, **candidate), Path(folder), through)
        require(
            certificate > now + 30 * DAY,
            "Xcode selected an expiring certificate. Check Manage Certificates in Xcode",
        )
        if action == "test-sign":
            # A test cannot establish which certificate signed an existing install.
            # It can only move the next check earlier, never postpone it.
            check = certificate - 30 * DAY
            if check < job["nextCheck"]:
                job["nextCheck"] = check
                save(path, job)
            print(
                json.dumps(
                    {"verified": job["name"], "newExpiry": min(v["expires"] for v in dates.values())}
                )
            )
            return
        if scheduled and path.with_suffix(".paused").exists():
            return
        require(not scheduled or available(job, uploading=True), "Outside the upload window")
        require(min(d["expires"] for d in dates.values()) > through, "Profile expiry did not advance")
        job.update(
            status="installing",
            pending={
                "update": candidate,
                "profiles": dates,
                "certificateExpiry": certificate,
                "confirmed": False,
                "started": int(time.time()),
            },
        )
        save(path, job)
        try:
            previous = (
                [job["app"]["bundleVersion"], (job.get("watchApp") or {}).get("url", "-")]
                if update or job.get("watchApp")
                else []
            )
            result = device(job, job["team"], ipa, app, job["app"]["url"], *previous)
        except Refused as error:
            # Only these explicit CLI failures precede the first install_app call.
            # Timeouts and unconfirmed transfers must keep the durable checkpoint.
            if str(error) in {
                "busy",
                "phoneUnavailable",
                "watchUnavailable",
                "watchInventoryUnavailable",
                "phoneLockedOrUnavailable",
                "inventoryUnavailable",
            }:
                del job["pending"]
                job["status"] = "scheduled"
                save(path, job)
            raise
        require(result.get("installed"), "Device did not confirm installation")
        job["pending"]["confirmed"] = True
        job["status"] = "verifying"
        save(path, job)
    verify(job, path)


def notify(message):
    subprocess.run(
        [
            "/usr/bin/osascript",
            "-e",
            'on run argv\ndisplay notification (item 1 of argv) with title "WatchBridge"\nend run',
            message,
        ],
        capture_output=True,
        timeout=15,
    )


def schedule(enable):
    domain = "gui/" + str(os.getuid())
    if AGENT.exists():
        require(plistlib.loads(AGENT.read_bytes()).get("Label") == LABEL, "Unexpected LaunchAgent")
        subprocess.run(["/bin/launchctl", "bootout", domain, AGENT], capture_output=True)
        AGENT.unlink()
        (ROOT / "heartbeat").unlink(missing_ok=True)
    if not enable:
        return
    AGENT.parent.mkdir(exist_ok=True)
    # The login agent must not execute the live Git checkout.
    installed = ROOT / "agent"
    installed.mkdir(exist_ok=True)
    for name in ("signing.py", "updates.py", "renew.py", "Signing.pbxproj"):
        source = Path(__file__).resolve().with_name(name)
        if source != installed / name:
            with tempfile.NamedTemporaryFile(dir=installed, delete=False) as out:
                out.write(source.read_bytes())
            os.replace(out.name, installed / name)
    script = installed / "renew.py"
    AGENT.write_bytes(
        plistlib.dumps(
            {
                "Label": LABEL,
                "ProgramArguments": ["/usr/bin/python3", "-B", "-E", "-s", str(script), "scheduled"],
                "StartCalendarInterval": [{"Hour": 16, "Minute": m} for m in (0, 6)],
                "StartInterval": 3600,
                "RunAtLoad": True,
                "ProcessType": "Background",
                "StandardErrorPath": str(ROOT / "scheduler.log"),
            }
        )
    )
    subprocess.run(["/bin/launchctl", "bootstrap", domain, AGENT], check=True)


def show(job):
    expires = min((d["expires"] for d in job.get("profiles", {}).values()), default=None)

    def local(t):
        return datetime.datetime.fromtimestamp(t).isoformat() if t else None

    print(
        json.dumps(
            dict(
                name=job["name"],
                build=job["app"]["bundleVersion"],
                status=job["status"],
                expires=local(expires),
                nextCheck=local(job["nextCheck"]),
                lastRenewed=local(job.get("lastRenewed")),
                error=job.get("error"),
            )
        )
    )


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ("enable", "disable", "scheduled", "status"):
        sub.add_parser(name)
    native = sub.add_parser("install-native")
    native.add_argument("--app", type=Path, required=True)
    native.add_argument("--device", required=True)
    for action in ("enroll", "renew-now", "test-sign", "update"):
        item = sub.add_parser(action)
        item.add_argument(
            "name",
            type=lambda s: s if re.fullmatch(r"[a-zA-Z0-9_-]+", s) else parser.error("Invalid name"),
        )
        if action == "update":
            item.add_argument("--ipa", type=Path, required=True)
            for flag in ("expected-sha", "device", "identifier", "paired"):
                item.add_argument("--" + flag, required=True)
        if action == "enroll":
            item.add_argument("--ipa", type=Path, required=True)
            item.add_argument("--team", required=True)
            item.add_argument("--device", required=True)
            item.add_argument("--watch")
            for flag in ("native", "defer", "plezy", "replace"):
                item.add_argument("--" + flag, action="store_true")
    args = parser.parse_args()
    ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (ROOT / "lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if args.action == "scheduled":
                return 0
            raise Refused("An Xcode renewal check is already running")
        if args.action in ("enable", "disable"):
            schedule(args.action == "enable")
            return 0
        paths = [ROOT / (args.name + ".json")] if hasattr(args, "name") else sorted(ROOT.glob("*.json"))
        if args.action == "install-native":
            bid = info(args.app)["CFBundleIdentifier"]
            targets = [(path, read(path)) for path in paths]
            selected = [
                (path, job)
                for path, job in targets
                if job["phone"] == args.device and job["app"]["bundleIdentifier"] == bid
            ]
            if not selected:
                subprocess.run(
                    [
                        "/usr/bin/xcrun",
                        "devicectl",
                        "device",
                        "install",
                        "app",
                        "--device",
                        args.device,
                        args.app,
                    ],
                    check=True,
                )
                return 0
            require(len(selected) == 1, "Ambiguous native enrollment")
            path, job = selected[0]
            require("pending" not in job, "Resolve pending installation first")
            try:
                installation = updates.native_install(ROOT, job, args.app)
            except (OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
                raise Refused("Native install unconfirmed. Check the device before retrying") from error
            job.update(installation)
            for key in ("error", "readBack", "notified", "lastRenewed"):
                job.pop(key, None)
            job.update(
                status="scheduled",
                lastUpdate=int(time.time()),
                nextCheck=due(job["profiles"], job["certificateExpiry"]),
            )
            save(path, job)
            show(job)
            return 0
        # Give the paired job priority inside its short upload window.
        if args.action == "scheduled":

            def priority(path):
                try:
                    return not bool(read(path).get("watch"))
                except (OSError, ValueError, AttributeError):
                    return True

            paths.sort(key=priority)
        if args.action == "enroll":
            show(enroll(args, paths[0]))
            return 0
        failed = False
        for path in paths:
            try:
                job = read(path)
                require(isinstance(job, dict) and job.get("name") == path.stem, "Invalid enrollment")
            except (OSError, ValueError, Refused):
                print(path.stem, "Unreadable enrollment")
                failed = True
                continue
            try:
                process(job, path, args.action, args if args.action == "update" else None)
                if args.action == "update":
                    bid = job["app"]["bundleIdentifier"]
                    print(
                        json.dumps(
                            dict(
                                installed=True,
                                transport=job["transport"],
                                profileExpiry=job["profiles"][bid]["expires"],
                                watchExpiry=job["profiles"].get(bid + ".watchkitapp", {}).get("expires"),
                            )
                        )
                    )
                elif args.action != "scheduled":
                    show(job)
            except (
                Refused,
                OSError,
                ValueError,
                TypeError,
                AttributeError,
                KeyError,
                subprocess.SubprocessError,
                zipfile.BadZipFile,
                plistlib.InvalidFileException,
            ) as e:
                failed = True
                message = str(e) if isinstance(e, Refused) else type(e).__name__
                if args.action == "update":
                    print(json.dumps(dict(installed=False, error=message)))
                else:
                    print(path.stem, message, flush=True)
                if args.action in ("scheduled", "renew-now") or "pending" in job:
                    now = int(time.time())
                    job["error"] = message
                    if "pending" in job or now >= job["nextCheck"]:
                        job["nextCheck"] = now + (300 if job.get("watch") else 3600)
                    if now - job.get("notified", 0) >= DAY:
                        job["notified"] = now
                        save(path, job)
                        try:
                            notify(job["name"] + " — " + message)
                        except (OSError, subprocess.SubprocessError):
                            pass
                    save(path, job)
        if args.action == "scheduled":
            (ROOT / "heartbeat").touch()
        return int(failed)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Refused as error:
        raise SystemExit(str(error))

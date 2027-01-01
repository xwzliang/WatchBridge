"""Match local artifacts to an existing installation, without selecting by mtime."""

import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import tempfile
import zipfile

import signing
from signing import require


def digest(path):
    with path.open("rb") as stream:
        h = hashlib.sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
        return h.hexdigest()


def retain(root, source, sha):
    require(re.fullmatch("[a-f0-9]{64}", sha), "Invalid archive checksum")
    archive = root / (sha + ".ipa")
    if not archive.exists():
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            copy = Path(tmp) / "retained.ipa"
            shutil.copyfile(source, copy)
            require(digest(copy) == sha, "Update archive changed")
            os.replace(copy, archive)
    else:
        require(digest(archive) == sha, "Retained archive differs")
    return archive


def identity(info, suffix=""):
    return dict(
        bundleIdentifier=info["CFBundleIdentifier"] + suffix,
        bundleVersion=info["CFBundleVersion"],
        version=info["CFBundleShortVersionString"],
    )


def ipa_app(path, suffix=""):
    with zipfile.ZipFile(path) as archive:
        roots = [p for p in archive.namelist() if re.fullmatch(r"Payload/[^/]+\.app/Info.plist", p)]
        require(len(roots) == 1, "Expected one app in the IPA")
        return identity(plistlib.loads(archive.read(roots[0])), suffix)


def match_archive(home, root, job, report, receipt):
    app = report["app"]
    require(app["bundleIdentifier"] == job["app"]["bundleIdentifier"], "Different installed app")
    if job["plezy"]:
        require(receipt["app"] == app, "Waiting for the matching Plezy device receipt")
        sha = receipt["sha256"]
        require(re.fullmatch("[a-f0-9]{64}", sha), "Invalid Plezy receipt")
        source = root / (sha + ".ipa")
        if not source.exists():
            source = next(
                (p for p in (home / ".cache/plezy-ipa").rglob("*.ipa") if digest(p) == sha), None
            )
            require(source is not None, "Matching Plezy IPA missing from the local cache")
    else:
        require(
            job.get("watch") and app["bundleVersion"] != job["app"]["bundleVersion"],
            "Installation changed. A matching install receipt is required",
        )
        watch = report["watch"]
        require(
            watch["bundleVersion"] == app["bundleVersion"]
            and watch["bundleIdentifier"] == app["bundleIdentifier"] + ".watchkitapp",
            "Waiting for the matching Watch installation",
        )
        directory = Path(job.get("packages", home / "git/sleep_watch/artifacts/local"))
        matches = {}
        for manifest in directory.rglob("*.ipa.*.manifest.json"):
            try:
                data = json.loads(manifest.read_bytes())
                verified = data["verified"]
                sha = verified["archive_sha256"]
                if (
                    data["schema"] != 1
                    or not re.fullmatch("[a-f0-9]{64}", sha)
                    or not manifest.name.endswith("." + sha + ".manifest.json")
                ):
                    continue
                base = verified["iphone"]["identifier"]
                if (
                    base + "." + job["team"] != app["bundleIdentifier"]
                    or verified["watch"]["identifier"] != base + ".watchkitapp"
                ):
                    continue
                if any(
                    verified[key]["build"] != item["bundleVersion"]
                    or verified[key]["version"] != item["version"]
                    for key, item in [("iphone", app), ("watch", watch)]
                ):
                    continue
                ipa = manifest.with_name(manifest.name.removesuffix("." + sha + ".manifest.json"))
                matches[sha] = ipa
            except (OSError, ValueError, AttributeError, KeyError, TypeError):
                continue
        require(
            len(matches) == 1, "Need one unambiguous local manifest for the installed Sleep Watch build"
        )
        sha, source = next(iter(matches.items()))
        require(
            source.is_file() and digest(source) == sha, "Sleep Watch archive does not match the manifest"
        )
    archive = retain(root, source, sha)
    require(
        ipa_app(archive, "." + job["team"])
        == {k: app[k] for k in ("bundleIdentifier", "bundleVersion", "version")},
        "Archive does not match the installed app",
    )
    return sha


def native_inventory(job):
    bid = job["app"]["bundleIdentifier"]
    data = json.loads(
        signing.command(
            "/usr/bin/xcrun",
            "devicectl",
            "device",
            "info",
            "apps",
            "--device",
            job["phone"],
            "--bundle-id",
            bid,
            "--json-output",
            "-",
            "--timeout",
            "15",
            timeout=25,
        )
    )
    apps = [app for app in data["result"]["apps"] if app["bundleIdentifier"] == bid]
    require(data["info"]["outcome"] == "success" and len(apps) == 1, "Missing device app inventory")
    return {k: apps[0][k] for k in ("bundleIdentifier", "bundleVersion", "version", "url")}


def native_install(root, job, app):
    """Install and retain the very same signed device bundle before DerivedData cleanup."""
    bid = job["app"]["bundleIdentifier"]
    require(
        not job.get("watch") and not job["plezy"] and app.suffix == ".app", "Expected native iOS app"
    )
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        folder = Path(tmp)
        copy = folder / "Payload" / app.name
        copy.parent.mkdir()
        signing.command("/usr/bin/ditto", app, copy)
        signing.command("/usr/bin/codesign", "--verify", "--strict", "--deep", copy)
        info = identity(signing.info(copy))
        require(info["bundleIdentifier"] == bid, "Native bundle ID mismatch")
        profile = signing.profile(copy / "embedded.mobileprovision")
        dates = signing.validate(profile, job["team"], bid, job["phone"], False)
        signing.command(
            "/usr/bin/codesign", "-d", "--extract-certificates=" + str(folder / "cert"), copy
        )
        cert = folder / "cert0"
        require(
            cert.read_bytes() in profile["DeveloperCertificates"], "Native signing certificate mismatch"
        )
        expiry = signing.certificate_expiry(cert)
        archive = folder / "native.ipa"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as z:
            for member in sorted(copy.rglob("*")):
                require(not member.is_symlink(), "Unexpected symlink in device build")
                z.write(member, member.relative_to(folder))
        sha = digest(archive)
        retain(root, archive, sha)
        before = native_inventory(job)
        receipt = json.loads(
            signing.command(
                "/usr/bin/xcrun",
                "devicectl",
                "device",
                "install",
                "app",
                "--device",
                job["phone"],
                copy,
                "--json-output",
                "-",
                "--timeout",
                "180",
                timeout=210,
            )
        )
        require(receipt["info"]["outcome"] == "success", "Native installation unconfirmed")
        installed = native_inventory(job)
        require(
            all(installed[k] == v for k, v in info.items()) and installed["url"] != before["url"],
            "Could not confirm the updated native installation",
        )
        return dict(app=installed, sha256=sha, profiles={bid: dates}, certificateExpiry=expiry)

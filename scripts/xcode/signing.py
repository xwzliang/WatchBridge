"""Use Xcode for development provisioning and codesign for a pinned local IPA."""

import contextlib
import datetime
import email.utils
import hashlib
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import time
import zipfile

HEALTH = "com.apple.developer.healthkit"
CACHE = Path.home() / "Library/Developer/Xcode/UserData/Provisioning Profiles"


class Refused(Exception):
    """A safe, actionable message for the user, without command output or secrets."""


def require(ok, reason):
    if not ok:
        raise Refused(reason)


def command(*args, timeout=90):
    result = subprocess.run(args, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
    if result.returncode:
        if args[0] == "/usr/bin/xcodebuild":
            errors = result.stdout + result.stderr
            if any(k in errors.lower() for k in (b"account", b"session has expired", b"sign in")):
                raise Refused("Check Xcode Settings > Accounts and sign in again if requested")
        raise Refused(f"{Path(args[0]).name} failed ({result.returncode})")
    return result.stdout


def timestamp(date):
    return int(date.replace(tzinfo=datetime.timezone.utc).timestamp())


def certificate_expiry(path):
    output = command("/usr/bin/openssl", "x509", "-inform", "DER", "-in", path, "-enddate", "-noout")
    return int(email.utils.parsedate_to_datetime(output.decode().split("=", 1)[1].strip()).timestamp())


def profile(path):
    return plistlib.loads(command("/usr/bin/security", "cms", "-D", "-i", path))


def provision(folder, team, identifier, health):
    """Build a disposable target. Only its Apple profile and signing identity are used."""
    require(
        re.fullmatch(r"[A-Z0-9]{10}", team)
        and re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", identifier),
        "Invalid team or bundle ID",
    )
    project = folder / "Signing.xcodeproj"
    project.mkdir()
    shutil.copyfile(Path(__file__).with_name("Signing.pbxproj"), project / "project.pbxproj")
    (folder / "main.c").write_text("int main(void) { return 0; }\n")
    (folder / "Signing.entitlements").write_bytes(plistlib.dumps({HEALTH: True} if health else {}))
    command(
        "/usr/bin/xcodebuild",
        "-quiet",
        "-project",
        project,
        "-scheme",
        "Signing",
        "-destination",
        "generic/platform=iOS",
        "-configuration",
        "Release",
        "-derivedDataPath",
        folder / "Build",
        "-allowProvisioningUpdates",
        "DEVELOPMENT_TEAM=" + team,
        "PRODUCT_BUNDLE_IDENTIFIER=" + identifier,
        "COMPILER_INDEX_STORE_ENABLE=NO",
        "build",
        timeout=240,
    )
    signed = folder / "Build/Build/Products/Release-iphoneos/Signing.app"
    path = signed / "embedded.mobileprovision"
    command("/usr/bin/codesign", "-d", "--extract-certificates=" + str(folder / "cert"), signed)
    cert = (folder / "cert0").read_bytes()
    data = profile(path)
    require(cert in data["DeveloperCertificates"], "Xcode selected an unrelated certificate")
    return path, data, hashlib.sha1(cert).hexdigest().upper()


@contextlib.contextmanager
def fresh_profiles(team, identifier, through):
    """Set aside only matching cached development profiles that cannot advance expiry.

    Apple recommends taking ineligible profiles out of Xcode's cache for a
    fresh request. Restore each one even when Xcode times out or declines.
    A separate directory keeps backups outside Xcode's cache cleanup.
    """
    backup = CACHE.parent / "WatchBridge held profiles"
    backup.mkdir(exist_ok=True, mode=0o700)
    held = []
    try:
        for saved in backup.glob("*.mobileprovision"):
            original = CACHE / saved.name
            if not original.exists():
                saved.rename(original)
        for path in CACHE.glob("*.mobileprovision"):
            try:
                data = profile(path)
            except (Refused, plistlib.InvalidFileException):
                continue
            if (
                data.get("IsXcodeManaged")
                and data["Entitlements"].get("application-identifier") == team + "." + identifier
                and timestamp(data["ExpirationDate"]) <= through
            ):
                saved = backup / path.name
                require(not saved.exists(), "Review interrupted Xcode profile backup")
                path.rename(saved)
                held.append((path, saved))
        yield
    finally:
        for path, saved in held:
            if not path.exists():
                saved.rename(path)
            elif path.read_bytes() == saved.read_bytes():
                saved.unlink()


def validate(data, team, identifier, device, health):
    ent = data["Entitlements"]
    require(
        team in data["TeamIdentifier"]
        and ent.get("application-identifier") == team + "." + identifier
        and ent.get("com.apple.developer.team-identifier") == team
        and device in data.get("ProvisionedDevices", []),
        "Profile does not cover this app, team and device",
    )
    require(not health or ent.get(HEALTH) is True, "HealthKit missing from development profile")
    created, expires = timestamp(data["CreationDate"]), timestamp(data["ExpirationDate"])
    require(created <= time.time() + 300 and expires > time.time(), "Invalid profile dates")
    return {"created": created, "expires": expires}


def unpack(ipa, digest, folder):
    require(hashlib.sha256(ipa.read_bytes()).hexdigest() == digest, "Retained IPA checksum changed")
    with zipfile.ZipFile(ipa) as archive:
        for item in archive.infolist():
            path = Path(item.filename)
            require(
                not path.is_absolute() and ".." not in path.parts and item.external_attr >> 28 != 10,
                "Unsafe archive member",
            )
            target = Path(archive.extract(item, folder))
            if not item.is_dir() and item.external_attr >> 16 & 0o111:
                target.chmod(0o755)
    apps = list((folder / "Payload").glob("*.app"))
    require(len(apps) == 1, "Expected one app")
    return apps[0]


def info(bundle):
    return plistlib.loads((bundle / "Info.plist").read_bytes())


def sign(ipa, job, folder, through):
    app = unpack(ipa, job["sha256"], folder)
    original = info(app)["CFBundleIdentifier"]
    team, identifier = job["team"], job["app"]["bundleIdentifier"]
    require(identifier in (original, original + "." + team), "Bundle identity changed")
    targets = [app] + list(app.rglob("*.app")) + list(app.rglob("*.appex"))
    expected = {""}
    if job.get("watch"):
        expected.update({".watchkitapp", ".bedside"})
    identities, dates, certs = {}, {}, set()
    for index, target in enumerate(targets):
        values = info(target)
        bid = values["CFBundleIdentifier"]
        suffix = bid[len(original) :]
        require(bid.startswith(original) and suffix in expected, "Unexpected embedded target")
        expected.remove(suffix)
        require(values["CFBundleVersion"] == job["app"]["bundleVersion"], "Build changed")
        if not suffix:
            require(values["CFBundleShortVersionString"] == job["app"]["version"], "Version changed")
        if suffix == ".watchkitapp":
            require(
                values.get("WKCompanionAppBundleIdentifier") == original
                and values.get("WKApplication") is True,
                "Wrong Watch companion",
            )
            values["WKCompanionAppBundleIdentifier"] = identifier
        name = identifier + suffix
        health = bool(job.get("watch")) and suffix != ".bedside"
        values["CFBundleIdentifier"] = name
        (target / "Info.plist").write_bytes(plistlib.dumps(values, fmt=plistlib.FMT_BINARY))
        build = folder / str(index)
        build.mkdir()
        with fresh_profiles(team, name, through):
            path, data, cert = provision(build, team, name, health)
        device = job["watch"] if suffix == ".watchkitapp" else job["phone"]
        dates[name] = validate(data, team, name, device, health)
        require(dates[name]["expires"] > through, "Xcode did not advance every profile")
        certs.add(cert)
        shutil.copyfile(path, target / "embedded.mobileprovision")
        entitlements = build / "requested.plist"
        entitlements.write_bytes(command("/usr/bin/codesign", "-d", "--entitlements", ":-", path.parent))
        signed_ent = plistlib.loads(entitlements.read_bytes())
        require(
            signed_ent.get("application-identifier") == team + "." + name
            and (not health or signed_ent.get(HEALTH) is True),
            "Xcode entitlements mismatch",
        )
        identities[target] = entitlements
    require(not expected and len(certs) == 1, "Missing target or inconsistent signing identity")
    cert = certs.pop()
    nested = list(app.rglob("*.framework")) + list(app.rglob("*.dylib"))
    for target in sorted(nested + targets, key=lambda p: len(p.parts), reverse=True):
        extra = (
            ["--entitlements", identities[target], "--generate-entitlement-der"]
            if target in identities
            else []
        )
        command("/usr/bin/codesign", "--force", "--sign", cert, "--timestamp=none", *extra, target)
    command("/usr/bin/codesign", "--verify", "--strict", "--deep", "--all-architectures", app)
    return app, dates, certificate_expiry(folder / "0/cert0")

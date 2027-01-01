import json
from pathlib import Path
import plistlib
import shutil
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import zipfile

import renew
import signing
import updates


class UpdateTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.root = self.home / "agent"
        self.root.mkdir()
        self.path = self.root / "test.json"
        self.app = dict(bundleIdentifier="net.test.TEAM", version="1.0", bundleVersion="1", url="old")
        self.job = dict(
            name="test",
            app=self.app,
            team="TEAM",
            phone="phone",
            plezy=True,
            sha256="0" * 64,
            profiles={"net.test.TEAM": dict(created=0, expires=100)},
            status="scheduled",
            nextCheck=2**35,
        )
        self.report = dict(
            app=dict(self.app, url="new"),
            transport="directWifiLockdown",
            profiles={"net.test.TEAM": dict(created=100, expires=200)},
        )
        self.patch("renew.HOME", self.home)
        self.patch("renew.ROOT", self.root)
        self.device = self.patch("renew.device")
        self.device.return_value = self.report
        self.sign = self.patch("renew.sign")
        self.sign.return_value = ("signed", self.report["profiles"], 2**36)
        self.receipt = renew.receipt_path("phone")
        self.receipt.parent.mkdir(parents=True)
        self.ipa = self.receipt.parent.parent / "latest.ipa"
        self.sha = self.archive(self.ipa)
        self.record(self.sha, self.report["app"])
        renew.save(self.path, self.job)

    def patch(self, *args):
        p = patch(*args)
        self.addCleanup(p.stop)
        return p.start()

    def archive(self, path, build="1", extra=b""):
        info = dict(
            CFBundleIdentifier="net.test", CFBundleVersion=build, CFBundleShortVersionString="1.0"
        )
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("Payload/App.app/Info.plist", plistlib.dumps(info))
            z.writestr("Payload/App.app/binary", extra)
        return updates.digest(path)

    def record(self, sha, app):
        renew.save(self.receipt, dict(sha256=sha, app=app))

    def run_scheduled(self):
        renew.process(self.job, self.path, "scheduled")

    def test_same_build_plezy_before_deadline_follows_only_receipted_bytes(self):
        self.archive(self.ipa.with_name("later.ipa"), extra=b"later")
        self.run_scheduled()
        self.assertEqual(self.job["sha256"], self.sha)
        self.assertEqual(self.job["app"], self.report["app"])
        self.assertEqual(self.job["nextCheck"], 150)
        self.assertTrue((self.root / (self.sha + ".ipa")).is_file())
        self.sign.assert_not_called()
        advanced = {"net.test.TEAM": dict(created=200, expires=300)}
        self.sign.return_value = ("signed", advanced, 2**36)
        self.device.side_effect = [
            self.report,
            {"installed": True},
            dict(self.report, app=dict(self.report["app"], url="renewed"), profiles=advanced),
        ]
        self.run_scheduled()
        self.assertEqual(self.sign.call_args.args[0], self.root / (self.sha + ".ipa"))

    def test_offline_receipt_retries_and_pause_is_respected(self):
        marker = self.path.with_suffix(".paused")
        marker.touch()
        self.run_scheduled()
        self.device.assert_not_called()
        marker.unlink()
        self.device.side_effect = signing.Refused("phoneUnavailable")
        self.run_scheduled()
        self.assertEqual(self.job["app"], self.app)
        self.device.side_effect = None
        self.run_scheduled()
        self.assertEqual(self.job["sha256"], self.sha)

    def test_wrong_device_receipt_is_not_an_update(self):
        self.record(self.sha, dict(self.app, url="other"))
        with self.assertRaisesRegex(signing.Refused, "receipt"):
            self.run_scheduled()
        self.assertEqual(renew.read(self.path), self.job)
        self.sign.assert_not_called()

    def test_changed_ipa_does_not_bind(self):
        self.ipa.write_bytes(b"other bytes")
        with self.assertRaisesRegex(signing.Refused, "missing"):
            self.run_scheduled()
        self.assertEqual(renew.read(self.path), self.job)

    def watch_manifest(self, extra=b""):
        directory = self.home / "git/sleep_watch/artifacts/local/new"
        directory.mkdir(parents=True, exist_ok=True)
        ipa = directory / "App.ipa"
        sha = self.archive(ipa, "2", extra)
        data = dict(
            schema=1,
            verified=dict(
                archive_sha256=sha,
                iphone=dict(identifier="net.test", build="2", version="1.0"),
                watch=dict(identifier="net.test.watchkitapp", build="2", version="1.0"),
            ),
        )
        renew.save(ipa.with_name(ipa.name + "." + sha + ".manifest.json"), data)
        self.job.update(
            plezy=False,
            watch="watch",
            watchApp=dict(self.app, bundleIdentifier="net.test.TEAM.watchkitapp"),
        )
        self.report["app"]["bundleVersion"] = "2"
        self.report["watch"] = dict(self.job["watchApp"], url="newWatch", bundleVersion="2")
        return sha

    def test_watch_requires_both_devices_then_follows_manifest(self):
        sha = self.watch_manifest()
        self.report["watch"]["bundleVersion"] = "1"
        with self.assertRaisesRegex(signing.Refused, "Watch installation"):
            self.run_scheduled()
        self.report["watch"]["bundleVersion"] = "2"
        self.run_scheduled()
        self.assertEqual(self.job["sha256"], sha)
        self.assertEqual(self.job["watchApp"], self.report["watch"])
        self.sign.assert_not_called()

    def test_conflicting_watch_manifests_are_rejected(self):
        self.watch_manifest()
        self.watch_manifest(b"other")
        with self.assertRaisesRegex(signing.Refused, "unambiguous"):
            self.run_scheduled()
        self.sign.assert_not_called()

    def request(self):
        self.record(self.job["sha256"], self.app)
        self.report["app"]["bundleVersion"] = "2"
        self.device.side_effect = [
            dict(self.report, app=self.app, profiles=self.job["profiles"]),
            {"installed": True},
            self.report,
        ]
        return SimpleNamespace(
            ipa=self.ipa,
            device="phone",
            identifier="net.test",
            expected_sha=self.archive(self.ipa, "2"),
            paired="-",
        )

    def test_cli_commits_only_after_transfer_and_readback(self):
        request = self.request()
        renew.process(self.job, self.path, "update", request)
        self.assertEqual(self.sign.call_args.args[1]["app"]["bundleVersion"], "2")
        self.assertEqual(self.device.call_args_list[1].args[-3:], ("old", "1", "-"))
        self.assertEqual(renew.read(self.receipt)["sha256"], request.expected_sha)
        self.assertEqual(renew.read(self.path)["app"], self.report["app"])

    def test_failed_update_preserves_old_pin_and_never_replays(self):
        request = self.request()
        self.device.side_effect = [
            dict(self.report, app=self.app, profiles=self.job["profiles"]),
            signing.Refused("phoneInstallUnconfirmed"),
        ]
        with self.assertRaisesRegex(signing.Refused, "Unconfirmed"):
            renew.process(self.job, self.path, "update", request)
        self.assertEqual(renew.read(self.path)["app"], self.app)
        self.assertEqual(renew.read(self.receipt)["sha256"], self.job["sha256"])
        self.assertIn("pending", renew.read(self.path))
        with self.assertRaisesRegex(signing.Refused, "previous transfer"):
            renew.process(self.job, self.path, "update", request)
        self.assertEqual(self.device.call_count, 2)

    def test_missing_setup_receipt_requires_verified_install(self):
        self.receipt.unlink()
        self.job.update(lastRenewed=10, readBack=self.job["profiles"])
        with self.assertRaisesRegex(signing.Refused, "Installation changed"):
            self.run_scheduled()
        self.assertFalse(self.receipt.exists())
        self.device.return_value = dict(self.report, app=self.app)
        self.run_scheduled()
        self.assertEqual(renew.read(self.receipt)["sha256"], self.job["sha256"])

    def test_paired_cli_uses_previous_build_and_both_containers(self):
        sha = self.watch_manifest()
        update = SimpleNamespace(
            ipa=self.home / "git/sleep_watch/artifacts/local/new/App.ipa",
            device="phone",
            paired="watch",
            identifier="net.test",
            expected_sha=sha,
        )
        self.device.side_effect = [
            dict(self.report, app=self.app, watch=self.job["watchApp"], profiles=self.job["profiles"]),
            {"installed": True},
            self.report,
        ]
        renew.process(self.job, self.path, "update", update)
        self.assertEqual(self.device.call_args_list[1].args[-3:], ("old", "1", "old"))
        self.assertEqual(renew.read(self.path)["watchApp"], self.report["watch"])
        self.assertEqual(renew.read(self.path)["sha256"], sha)

    def test_native_install_archives_exact_signed_copy(self):
        self.job.update(plezy=False)
        app = self.home / "Example.app"
        app.mkdir()
        (app / "Info.plist").write_bytes(
            plistlib.dumps(
                dict(
                    CFBundleIdentifier=self.app["bundleIdentifier"],
                    CFBundleVersion="1",
                    CFBundleShortVersionString="1.0",
                )
            )
        )
        (app / "binary").write_bytes(b"native")
        self.patch("signing.profile").return_value = {"DeveloperCertificates": [b"cert"]}
        self.patch("signing.validate").return_value = self.job["profiles"]["net.test.TEAM"]
        self.patch("signing.certificate_expiry").return_value = 2**35

        def command(*args, **kwargs):
            if args[0] == "/usr/bin/ditto":
                shutil.copytree(args[1], args[2])
            elif args[1] == "-d":
                Path(args[2].split("=")[1] + "0").write_bytes(b"cert")
            elif args[0] == "/usr/bin/xcrun":
                if "install" in args:
                    self.assertEqual((args[7] / "binary").read_bytes(), b"native")
                    (app / "binary").write_bytes(b"rebuilt")
                return json.dumps(
                    dict(
                        info=dict(outcome="success"),
                        result=dict(
                            apps=[
                                (
                                    self.app
                                    if (app / "binary").read_bytes() == b"native"
                                    else self.report["app"]
                                )
                            ]
                        ),
                    )
                )

        self.patch("signing.command").side_effect = command
        result = updates.native_install(self.root, self.job, app)
        self.assertEqual(result["app"], self.report["app"])
        with zipfile.ZipFile(self.root / (result["sha256"] + ".ipa")) as archive:
            self.assertEqual(archive.read("Payload/Example.app/binary"), b"native")

import datetime
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import renew
import signing


class PolicyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "phone.json"
        self.job = {
            "name": "phone",
            "phone": "device",
            "team": "TEAM",
            "sha256": "abc",
            "plezy": False,
            "app": {
                "bundleIdentifier": "net.example",
                "url": "old",
                "bundleVersion": "1",
                "version": "1.0",
            },
            "profiles": {"net.example": {"created": 0, "expires": 100}},
            "nextCheck": 0,
            "status": "scheduled",
        }
        self.before = {
            "app": self.job["app"],
            "profiles": self.job["profiles"],
            "transport": "directWifiLockdown",
        }
        self.dates = {"net.example": {"created": 90, "expires": 200}}
        self.after = dict(self.before, app=dict(self.job["app"], url="new"), profiles=self.dates)
        self.sign = self.mock("renew.sign")
        self.sign.return_value = ("signed", self.dates, 2**35)
        self.device = self.mock("renew.device")
        self.mock("renew.ROOT", self.root)

    def mock(self, *args):
        item = patch(*args)
        self.addCleanup(item.stop)
        return item.start()

    def run_job(self, job=None):
        renew.process(job or self.job, self.path, "scheduled")

    def test_margins_and_first_expiring_component(self):
        day = renew.DAY
        profiles = {"host": {"created": 0, "expires": 365 * day}}
        self.assertEqual(renew.due(profiles), 335 * day)
        self.assertEqual(renew.due(profiles, 250 * day), 220 * day)
        profiles["watch"] = {"created": 0, "expires": 7 * day}
        self.assertEqual(renew.due(profiles), 4 * day)

    def test_unchanged_profile_never_installs(self):
        self.device.return_value = self.before
        self.sign.return_value = ("signed", self.job["profiles"], 2**35)
        with self.assertRaisesRegex(signing.Refused, "advance"):
            self.run_job()
        self.device.assert_called_once_with(self.job)
        self.assertNotIn("pending", self.job)

    def test_pause_and_not_due_are_local(self):
        self.path.with_suffix(".paused").touch()
        self.run_job()
        self.path.with_suffix(".paused").unlink()
        self.job["nextCheck"] = 2**35
        self.run_job()
        self.device.assert_not_called()

    def test_different_installation_same_build_is_not_replaced(self):
        self.device.return_value = self.after
        with self.assertRaisesRegex(signing.Refused, "Installation changed"):
            self.run_job()
        self.sign.assert_not_called()

    def test_offline_receipt_waits_for_first_inventory(self):
        self.job.update(status="waitingForDevice", profiles={})
        self.device.side_effect = signing.Refused("phoneUnavailable")
        self.run_job()
        self.sign.assert_not_called()

    def test_check_window_again_after_signing(self):
        self.job["watch"] = "paired"
        self.before["watch"] = {"bundleIdentifier": "net.example.watchkitapp", "bundleVersion": "1"}
        self.device.return_value = self.before
        self.mock("renew.available").side_effect = [True, False]
        with self.assertRaisesRegex(signing.Refused, "upload window"):
            self.run_job()
        self.device.assert_called_once()

    def test_success_checks_new_receipt_then_reschedules(self):
        self.device.side_effect = [self.before, {"installed": True}, self.after]
        self.run_job()
        saved = renew.read(self.path)
        self.assertNotIn("pending", saved)
        self.assertEqual(saved["app"]["url"], "new")
        self.assertEqual(saved["profiles"], self.dates)
        self.assertEqual(saved["status"], "renewed")

    def test_expiring_identity_blocks_install(self):
        self.device.return_value = self.before
        self.sign.return_value = ("signed", self.dates, 1000)
        with self.assertRaisesRegex(signing.Refused, "expiring certificate"):
            self.run_job()
        self.device.assert_called_once()

    def test_preflight_disconnect_allows_retry(self):
        self.device.side_effect = [self.before, signing.Refused("phoneUnavailable")]
        with self.assertRaisesRegex(signing.Refused, "phoneUnavailable"):
            self.run_job()
        self.assertNotIn("pending", renew.read(self.path))

    def test_test_sign_only_advances_check(self):
        self.device.return_value = self.before
        self.job["nextCheck"] = 2**36
        renew.process(self.job, self.path, "test-sign")
        self.assertEqual(renew.read(self.path)["nextCheck"], 2**35 - 30 * renew.DAY)
        self.device.assert_called_once()

    def test_interruption_blocks_automatic_replay(self):
        self.device.side_effect = [self.before, TimeoutError()]
        with self.assertRaises(TimeoutError):
            self.run_job()
        with self.assertRaisesRegex(signing.Refused, "interrupted"):
            self.run_job(renew.read(self.path))
        self.assertEqual(self.device.call_count, 2)

    def test_failed_readback_only_rechecks_inventory(self):
        self.device.side_effect = [
            self.before,
            {"installed": True},
            dict(self.after, profiles={}),
            self.after,
        ]
        with self.assertRaisesRegex(signing.Refused, "profile"):
            self.run_job()
        self.run_job(renew.read(self.path))
        self.assertEqual(self.device.call_count, 4)
        self.sign.assert_called_once()

    def test_validate_health_and_identity(self):
        now = datetime.datetime.utcnow()
        data = dict(
            TeamIdentifier=["TEAM"],
            ProvisionedDevices=["d"],
            CreationDate=now,
            ExpirationDate=now + datetime.timedelta(days=7),
            Entitlements={
                "application-identifier": "TEAM.a",
                "com.apple.developer.team-identifier": "TEAM",
            },
        )
        for device, health in [("wrong", False), ("d", True)]:
            with self.assertRaises(signing.Refused):
                signing.validate(data, "TEAM", "a", device, health)
        data["Entitlements"][signing.HEALTH] = True
        self.assertGreater(signing.validate(data, "TEAM", "a", "d", True)["expires"], 0)

    def test_preserves_unrelated_cache_and_restores_on_failure(self):
        cache = self.root / "cache"
        cache.mkdir()
        self.mock("signing.CACHE", cache)
        for name in ("old", "other", "later"):
            (cache / (name + ".mobileprovision")).write_text(name)
        self.mock("signing.profile").side_effect = lambda p: {
            "IsXcodeManaged": True,
            "Entitlements": {"application-identifier": "TEAM." + ("b" if p.stem == "other" else "a")},
            "ExpirationDate": datetime.datetime.utcfromtimestamp(201 if p.stem == "later" else 99),
        }
        with self.assertRaises(TimeoutError):
            with signing.fresh_profiles("TEAM", "a", 100):
                self.assertEqual({f.stem for f in cache.iterdir()}, {"other", "later"})
                raise TimeoutError()
        self.assertEqual((cache / "old.mobileprovision").read_text(), "old")

    def test_archive_hash_and_traversal(self):
        file = self.root / "a.ipa"
        with zipfile.ZipFile(file, "w") as archive:
            archive.writestr("../escape", "no")
        for expected in ["incorrect", hashlib.sha256(file.read_bytes()).hexdigest()]:
            with self.assertRaises(signing.Refused):
                signing.unpack(file, expected, self.root / "unpack")
        self.assertFalse((self.root / "escape").exists())


if __name__ == "__main__":
    unittest.main()

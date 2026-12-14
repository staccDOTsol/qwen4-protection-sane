"""Versioning contract: semver classification, changelog-gated bump,
offline-by-default release-vs-spec sync verification, and the CLI surface.
Fail-closed: unknown/malformed never reads as 'synced'."""
import importlib
import io
import json
import os
import subprocess
import sys
import unittest
from unittest import mock

import version

HERE = os.path.dirname(os.path.abspath(__file__))


class SemverTest(unittest.TestCase):
    def test_classification(self):
        self.assertEqual(version.spec_semver("1.0.0"), "major")
        self.assertEqual(version.spec_semver("2.0.0"), "major")
        self.assertEqual(version.spec_semver("0.5.0"), "minor")
        self.assertEqual(version.spec_semver("2.1.3"), "minor")
        self.assertEqual(version.spec_semver("0.0.1"), "patch")
        self.assertEqual(version.spec_semver("banana"), "unknown")
        self.assertEqual(version.spec_semver("2.1"), "unknown")
        self.assertEqual(version.spec_semver(""), "unknown")


class BumpTest(unittest.TestCase):
    def setUp(self):
        importlib.reload(version)  # reset VERSIONS/SPEC_VERSION globals

    def test_bump_semver_rules(self):
        self.assertEqual(version.SPEC_VERSION, "1.0.0")
        self.assertEqual(version.bump("major", date="2026-12-14", changes=["x"]),
                         "2.0.0")
        self.assertEqual(version.SPEC_VERSION, "2.0.0")  # bump advances the spec
        self.assertEqual(version.bump("minor", date="2026-12-14", changes=["x"]),
                         "2.1.0")
        self.assertEqual(version.bump("patch", date="2026-12-14", changes=["x"]),
                         "2.1.1")

    def test_bump_is_gated(self):
        with self.assertRaises(ValueError):
            version.bump("huge", date="2026-12-14", changes=["x"])
        with self.assertRaises(ValueError):  # no date
            version.bump("minor", changes=["x"])
        with self.assertRaises(ValueError):  # no changes
            version.bump("minor", date="2026-12-14")

    def test_bump_records_changelog_newest_first(self):
        version.bump("minor", date="2026-12-14", changes=["new capability"])
        self.assertEqual(version.VERSIONS[0]["version"], "1.1.0")
        self.assertEqual(version.VERSIONS[0]["changes"], ["new capability"])


class VerifyTest(unittest.TestCase):
    def setUp(self):
        importlib.reload(version)  # keep module state deterministic

    def test_synced(self):
        r = version.verify(f"v{version.SPEC_VERSION}")
        self.assertEqual(r["status"], "synced")

    def test_detects_drift_both_ways(self):
        ahead = version.verify("v0.1.0")
        self.assertEqual(ahead["status"], "spec_ahead")
        behind = version.verify("v99.0.0")
        self.assertEqual(behind["status"], "release_ahead")

    def test_prerelease_tags_compare_on_base_version(self):
        # prerelease tags carry a base version -> synced against the same SPEC
        r = version.verify(f"v{version.SPEC_VERSION}-preview1")
        self.assertEqual(r["status"], "synced")

    def test_malformed_tag_is_unknown_not_synced(self):
        r = version.verify("not-a-tag")
        self.assertEqual(r["status"], "unknown")

    def test_offline_by_default_no_ambient_subprocess_or_network(self):
        self.assertFalse(hasattr(version, "subprocess"))
        self.assertEqual(
            version.REPO_RELEASES_URL,
            "https://api.github.com/repos/staccDOTsol/qwen4-protection-sane/releases/latest",
        )
        with mock.patch.object(version, "_release_tags",
                               side_effect=AssertionError("network must not run by default")):
            r = version.verify()
        self.assertEqual(r["status"], "unknown")
        self.assertIsNone(r["release_version"])
        self.assertIn("offline", r["detail"].lower())

    def test_online_opt_in_fetches_sane_repo_https(self):
        seen_urls = []

        class _Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        def fake_urlopen(req, timeout=15):
            seen_urls.append(req.full_url)
            return _Resp(json.dumps({"tag_name": f"v{version.SPEC_VERSION}"}).encode())

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            r = version.verify(allow_network=True)
        self.assertEqual(r["status"], "synced")
        self.assertEqual(seen_urls, [version.REPO_RELEASES_URL])

    def test_check_payload(self):
        c = version.check()
        self.assertEqual(c["spec_version"], version.SPEC_VERSION)
        self.assertEqual(c["latest"], version.SPEC_VERSION)
        self.assertGreaterEqual(c["versions"], 1)


class CliTest(unittest.TestCase):
    def setUp(self):
        importlib.reload(version)  # in-process value must match the file

    def _run(self, *argv):
        return subprocess.run([sys.executable, *argv], cwd=HERE,
                              capture_output=True, text=True, timeout=60)

    def test_version_status_cli(self):
        r = self._run("version.py", "status")
        self.assertEqual(r.returncode, 0, r.stderr)
        payload = json.loads(r.stdout)
        self.assertEqual(payload["spec_version"], version.SPEC_VERSION)

    def test_version_verify_offline_default_exit_code(self):
        r = self._run("version.py", "verify")
        self.assertEqual(r.returncode, 1, r.stderr)
        payload = json.loads(r.stdout)
        self.assertEqual(payload["status"], "unknown")
        self.assertIn("offline", payload["detail"].lower())

    def test_version_verify_synced_exit_code(self):
        r = self._run("version.py", "verify", f"v{version.SPEC_VERSION}")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["status"], "synced")

    def test_version_verify_drift_exit_code(self):
        r = self._run("version.py", "verify", "v0.1.0")
        self.assertEqual(r.returncode, 2)  # drift is a gate failure
        self.assertEqual(json.loads(r.stdout)["status"], "spec_ahead")

    def test_version_verify_rejects_unknown_flag(self):
        r = self._run("version.py", "verify", "--bogus")
        self.assertEqual(r.returncode, 2)
        self.assertEqual(json.loads(r.stderr)["status"], "error")

    def test_protection_version_subcommand(self):
        r = self._run("protection.py", "version")
        self.assertEqual(r.returncode, 0, r.stderr)
        payload = json.loads(r.stdout)
        self.assertEqual(payload["spec_version"], version.SPEC_VERSION)


if __name__ == "__main__":
    unittest.main()

"""Verify the offline installer contract without installing packages in unit tests."""

import io
import json
import tempfile
import unittest
from unittest.mock import patch

from llm_security_audit import scanner_setup
from llm_security_audit.cli import main
from llm_security_audit.localfs import path_of
from llm_security_audit.policy import UserError, load


class ScannerSetupTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="scanner-setup-tests-")
        self.addCleanup(scratch.cleanup)
        self.root = path_of(scratch.name)
        self.wheels = self.root / "wheels"
        self.wheels.mkdir()
        self.source = self.root / "verified source"
        self.source.mkdir()
        self.dest = self.root / "new scanners"
        platform = patch.object(scanner_setup, "_require_platform")
        platform.start()
        self.addCleanup(platform.stop)

    def cli(self, engine, *extras):
        out, err = io.StringIO(), io.StringIO()
        code = main(["setup-scanners", "--engine", engine, "--wheelhouse", str(self.wheels),
                     "--dest", str(self.dest), *extras], stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def test_modelaudit_only_uses_hash_locked_offline_wheels_and_separate_config(self):
        verified = {"modelaudit": {"version": "0.2.58", "isolation_verified": True}}
        with patch.object(scanner_setup, "_limited_process", return_value=(0, b"")) as process, patch.object(
                scanner_setup, "_smoke_check", return_value=verified) as smoke:
            self.assertEqual(self.cli("modelaudit", "--engine", "modelaudit")[0], 2)
            self.assertFalse(self.dest.exists())
            code, payload, err = self.cli("modelaudit")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(payload)["engines"], verified)
        self.assertTrue(json.loads(payload)["wheel_hashes_verified"])
        self.assertEqual(set(smoke.call_args.args[0]), {"modelaudit"})
        pip_install, = [call.args[0] for call in process.call_args_list if "install" in call.args[0]]
        self.assertIn("--no-index", pip_install)
        self.assertIn("--no-deps", pip_install)
        self.assertIn("--require-hashes", pip_install)
        self.assertIn("--only-binary=:all:", pip_install)
        self.assertIn(self.wheels.as_uri(), pip_install)
        self.assertIn("(deny network*)", pip_install[2])
        config = self.dest / "scanners.toml"
        policy = load(str(config))
        self.assertFalse(policy.auto)
        self.assertEqual(policy.scanner_python, self.dest / "modelaudit/bin/python")
        self.assertIsNone(policy.radar_python)
        self.assertEqual(config.stat().st_mode & 0o777, 0o600)

    def test_existing_destination_is_unchanged_and_failures_are_cleaned(self):
        self.dest.mkdir()
        existing = self.dest / "scanners.toml"
        existing.write_text("existing synthetic settings\n")
        with patch.object(scanner_setup, "_builder") as builder:
            self.assertEqual(self.cli("modelaudit")[0], 2)
            builder.assert_not_called()
        self.assertEqual(existing.read_text(), "existing synthetic settings\n")
        existing.unlink()
        self.dest.rmdir()
        with patch.object(scanner_setup, "_limited_process", return_value=(0, b"")), patch.object(
                scanner_setup, "_smoke_check", side_effect=UserError("synthetic isolation failure")):
            self.assertEqual(self.cli("modelaudit")[0], 2)
        self.assertFalse(self.dest.exists())

    def test_unpinned_radar_commit_is_rejected_before_venv_creation(self):
        with patch.object(scanner_setup, "_limited_process", side_effect=[(0, b""), (0, b"1" * 40)]) as process:
            code, _, err = self.cli("gguf-radar", "--radar-source", str(self.source))
        self.assertEqual(code, 2)
        self.assertIn("固定コミット", err)
        self.assertEqual(process.call_count, 2)
        self.assertFalse(self.dest.exists())

    def test_modified_lock_is_rejected_before_build(self):
        with patch.object(scanner_setup, "read_small", return_value=b"modified lock"), patch.object(
                scanner_setup, "_builder") as builder:
            code, _, err = self.cli("modelaudit")
        self.assertEqual(code, 2)
        self.assertIn("SHA-256", err)
        builder.assert_not_called()
        self.assertFalse(self.dest.exists())

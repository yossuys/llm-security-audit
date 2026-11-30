"""Offline continuous audit verification with disposable synthetic targets."""

import hashlib
import io
import json
import plistlib
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing
from types import SimpleNamespace
from unittest.mock import patch

from llm_security_audit import continuous
from llm_security_audit.cli import main
from llm_security_audit.localfs import ChangedError, path_of

from test_phase1 import gguf


class ContinuousTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="audit-continuous-tests-")
        self.addCleanup(tmp.cleanup)
        self.root = path_of(tmp.name)
        self.models = self.root / "models"
        self.models.mkdir()
        self.config = self.root / "synthetic-config"
        self.config.mkdir()
        self.state = self.root / "audit"
        self.plan = self.root / "schedule.toml"
        self.weight = self.models / "sample-a.gguf"
        self.write_weight(self.weight, "test-alpha")
        self.settings = self.config / "config.yaml"
        self.settings.write_text("test_mode: fixture-only-alpha\n")
        self.dotenv = self.config / ".env"
        self.dotenv.write_text("SYNTHETIC=metadata-only-alpha\n")
        self.write_schedule()

    @staticmethod
    def write_weight(path, name):
        path.write_bytes(gguf({"general.name": name}, tensors=True))

    def write_schedule(self, *, notification="local", extra_settings=(), model_roots=None):
        if model_roots is None:
            model_roots = [self.models]
        p = lambda paths: json.dumps([str(x) for x in paths])
        self.plan.write_text(
            f"interval_seconds = 60\nfull_hash_interval_seconds = 180\n"
            f'notification = "{notification}"\n'
            f"settings = {p((self.settings, self.dotenv, *extra_settings))}\n"
            f"[model_roots]\ncustom = {p(model_roots)}\n"
        )

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        code = main(["--state-dir", str(self.state), "continuous", *args], stdout=out, stderr=err)
        output = out.getvalue()
        if output and not output.startswith("<?xml"):
            output = json.loads(output)
        return code, output, err.getvalue()

    def sample(self, stamp, *args):
        with patch("llm_security_audit.continuous.time", return_value=stamp):
            return self.cli("run", "--schedule", str(self.plan), *args)

    def test_periodic_hashes_and_due_schedule_use_same_scope(self):
        with patch("llm_security_audit.continuous.file_hash", wraps=continuous.file_hash) as digest:
            code, first, _ = self.sample(1000)
            self.assertEqual(code, 0)
            self.assertEqual(first["counts"]["hashed_files"], 1)
            self.assertEqual(digest.call_count, 2)  # model plus YAML, no .env content
            code, skipped, _ = self.sample(1030)
            self.assertEqual(code, 0)
            self.assertEqual(skipped["status"], "NOT_DUE")
            self.assertEqual(digest.call_count, 2)
            _, middle, _ = self.sample(1060)
            self.assertEqual(middle["counts"]["reused_hashes"], 1)
            self.assertEqual(digest.call_count, 3)
            _, periodic, _ = self.sample(1180)
            self.assertEqual(periodic["counts"]["hashed_files"], 1)
            self.assertEqual(digest.call_count, 5)
            self.assertEqual(periodic["changes"], [])
            _, forced, _ = self.sample(1181, "--full-hash")
            self.assertEqual(forced["counts"]["hashed_files"], 1)
            self.assertTrue(forced["full_hash_requested"])
        self.assertEqual(skipped["last_run_id"], first["run_id"])
        self.assertEqual(first["scope"], periodic["scope"])
        self.assertEqual(self.cli("notifications")[1], [])

    def test_detects_new_model_hash_and_config_deltas_without_sending_data(self):
        original = self.weight.read_bytes()
        read = continuous.read_file

        def no_dotenv_open(path):
            self.assertNotEqual(path.name, ".env")
            return read(path)

        with patch("llm_security_audit.continuous.read_file", side_effect=no_dotenv_open), patch(
                "subprocess.run", side_effect=AssertionError("local notification mode")
        ), patch("socket.create_connection", side_effect=AssertionError("offline audit")):
            _, before, _ = self.sample(1000)
            self.assertEqual(before["changes"], [])
            self.assertEqual(self.weight.read_bytes(), original)
            self.write_weight(self.models / "sample-b.gguf", "test-added")
            self.write_weight(self.weight, "test-beta")
            (self.models / "config.json").write_text('{"key":"synthetic-companion"}')
            self.settings.write_text("test_mode: fixture-only-beta\n")
            self.dotenv.write_text("SYNTHETIC=metadata-only-beta\n")
            code, second, err = self.sample(1060)
        self.assertEqual((code, err), (1, ""))
        kinds = {item["kind"] for item in second["changes"]}
        self.assertTrue({"MODEL_ADDED", "MODEL_FILE_ADDED", "MODEL_HASH_CHANGED", "SETTING_CHANGED", "SETTING_ADDED"} <= kinds)
        changed = next(item for item in second["changes"] if item["kind"] == "MODEL_HASH_CHANGED")
        self.assertEqual(changed["previous_sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(changed["sha256"], hashlib.sha256(self.weight.read_bytes()).hexdigest())
        self.assertTrue(any(event.get("coverage") == "metadata" for event in second["changes"]))
        self.assertEqual(second["notification"]["status"], "LOCAL_ONLY")
        self.assertEqual(self.cli("report", "--run", str(second["run_id"]))[1], second)
        self.assertEqual(len(self.cli("notifications")[1]), 1)
        with closing(sqlite3.connect(self.state / "audit.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM baselines").fetchone()[0], 0)
        material = (self.state / "audit.sqlite3").read_bytes() + json.dumps(second).encode()
        for secret in ("fixture-only-beta", "metadata-only-beta", "synthetic-companion", "test-beta"):
            self.assertNotIn(secret.encode(), material)

    def test_unobserved_root_retains_fingerprints_and_does_not_repeat_notice(self):
        self.sample(1000)
        moved = self.root / "disconnected"
        self.models.rename(moved)
        code, offline, _ = self.sample(1060)
        self.assertEqual(code, 3)
        self.assertEqual(offline["model_count"], 1)
        self.assertFalse(offline["changes"])
        self.assertIsNotNone(offline["notification"])
        self.assertGreater(offline["coverage_changes"]["new"], 0)
        code, again, _ = self.sample(1120)
        self.assertEqual(code, 3)
        self.assertIsNone(again["notification"])
        moved.rename(self.models)
        _, restored, _ = self.sample(1180)
        self.assertEqual(restored["status"], "COMPLETE")
        self.assertFalse(restored["changes"])
        self.assertGreater(restored["coverage_changes"]["resolved"], 0)
        self.weight.unlink()
        _, removed, _ = self.sample(1240)
        self.assertEqual({item["kind"] for item in removed["changes"]},
                         {"MODEL_NO_LONGER_OBSERVED", "MODEL_FILE_NO_LONGER_OBSERVED"})

    def test_invalidated_hash_keeps_previous_evidence_for_retry(self):
        self.write_schedule(model_roots=[self.models])
        old = self.weight.read_bytes()
        self.sample(1000)
        self.write_weight(self.weight, "test-altered")
        with patch("llm_security_audit.continuous._weight", side_effect=ChangedError("fixture race")):
            code, partial, _ = self.sample(1060)
        self.assertEqual(code, 3)
        self.assertEqual(partial["issues"][0]["reason"], "changed_during_observation")
        self.assertFalse(partial["changes"])
        _, after, _ = self.sample(1120)
        changed, = [item for item in after["changes"] if item["kind"] == "MODEL_HASH_CHANGED"]
        self.assertEqual(changed["previous_sha256"], hashlib.sha256(old).hexdigest())

    def test_setting_appearance_and_unavailable_parent_are_distinguished(self):
        pending = self.config / "optional.toml"
        self.write_schedule(extra_settings=(pending,), model_roots=[])
        self.sample(1000)
        pending.write_text("enabled = true")
        _, found, _ = self.sample(1060)
        self.assertEqual([item["kind"] for item in found["changes"]], ["SETTING_ADDED"])
        temp = self.root / "moved-config"
        self.config.rename(temp)
        code, missing, _ = self.sample(1120)
        self.assertEqual(code, 3)
        self.assertFalse(missing["changes"])
        temp.rename(self.config)
        pending.unlink()
        _, removed, _ = self.sample(1180)
        self.assertEqual([item["kind"] for item in removed["changes"]], ["SETTING_NO_LONGER_OBSERVED"])

    def test_notification_is_local_count_only_and_requested_at_most_once(self):
        self.write_schedule(notification="macos")
        self.sample(1000)
        self.settings.write_text("name: only-in-fixture-payload\n")
        with patch("llm_security_audit.continuous.sys.platform", "darwin"), patch(
                "llm_security_audit.continuous.subprocess.run", return_value=SimpleNamespace(returncode=0)
        ) as command:
            _, changed, _ = self.sample(1060)
            _, skipped, _ = self.sample(1061)
        self.assertEqual(command.call_count, 1)
        cmd, = command.call_args.args
        self.assertEqual(cmd[0], "/usr/bin/osascript")
        self.assertIn("設定差分 1 件", cmd[-1])
        self.assertNotIn(str(self.settings), " ".join(cmd))
        self.assertNotIn("only-in-fixture-payload", " ".join(cmd))
        self.assertEqual(changed["notification"]["status"], "REQUESTED")
        self.assertEqual(skipped["notification"]["status"], "REQUESTED")

    def test_notification_failure_retains_diff_and_status(self):
        self.write_schedule(notification="macos")
        self.sample(1000)
        self.settings.write_text("test: synthetic-variant\n")
        with patch("llm_security_audit.continuous.sys.platform", "darwin"), patch(
                "llm_security_audit.continuous.subprocess.run", side_effect=subprocess.TimeoutExpired("osascript", 5)
        ):
            code, result, _ = self.sample(1060)
        self.assertEqual(code, 1)
        self.assertEqual(result["changes"][0]["kind"], "SETTING_CHANGED")
        self.assertEqual(result["notification"]["status"], "FAILED")

    def test_launch_agent_is_a_reviewable_artifact_and_never_registered(self):
        with patch("subprocess.run", side_effect=AssertionError("no launchctl call")):
            code, result, err = self.cli("launch-agent", "--schedule", str(self.plan))
        self.assertEqual((code, err), (0, ""))
        artifact = plistlib.loads(result.encode())
        self.assertEqual(artifact["StartInterval"], 60)
        self.assertEqual(artifact["ProgramArguments"][-4:], ["run", "--schedule", str(self.plan), "--force"])
        self.assertNotIn("KeepAlive", artifact)
        self.assertFalse(self.state.exists())

    def test_scope_rejects_linked_schedule_credential_and_state_overlap(self):
        link = self.root / "link.toml"
        link.symlink_to(self.plan)
        self.assertEqual(self.cli("run", "--schedule", str(link))[0], 2)
        self.write_schedule(extra_settings=(self.config / "auth.json",))
        self.assertEqual(self.sample(1000)[0], 2)
        self.write_schedule(model_roots=[self.state.parent])
        self.assertEqual(self.sample(1000)[0], 2)
        self.assertFalse(self.state.exists())

    def test_single_model_file_scope_ignores_siblings_and_replacement_directory(self):
        self.plan.write_text(f"interval_seconds = 60\nmodel_files = [{json.dumps(str(self.weight))}]\n")
        self.write_weight(self.models / "sibling.gguf", "not selected")
        code, first, _ = self.sample(1000)
        self.assertEqual(code, 0)
        self.assertEqual(first["model_count"], 1)
        self.assertEqual(first["counts"]["hashed_files"], 1)
        parked = self.models / "parked.gguf"
        self.weight.rename(parked)
        self.weight.mkdir()
        self.write_weight(self.weight / "inside.gguf", "not selected")
        with patch("llm_security_audit.continuous.file_hash", side_effect=AssertionError("file-only scope")):
            code, second, _ = self.sample(1060)
            self.assertEqual(code, 3)
            self.assertEqual(second["issues"][0]["reason"], "expected_regular_model_file")
            self.assertEqual(second["changes"], [])
            (self.weight / "inside.gguf").unlink()
            self.weight.rmdir()
            self.weight.symlink_to(parked)
            code, third, _ = self.sample(1120)
            self.assertEqual(code, 3)
            self.assertEqual(third["issues"][0]["reason"], "expected_regular_model_file")

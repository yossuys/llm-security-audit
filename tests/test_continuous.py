"""Offline continuous audit verification with disposable synthetic targets."""

import hashlib
import io
import json
import plistlib
import shlex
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

from test_phase1 import FAKE_TOKEN, gguf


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

    def write_schedule(self, *, notification="local", extra_settings=(), model_roots=None, auto_scan=None):
        if model_roots is None:
            model_roots = [self.models]
        p = lambda paths: json.dumps([str(x) for x in paths])
        auto_scan_line = f"auto_scan = {json.dumps(auto_scan)}\n" if auto_scan is not None else ""
        self.plan.write_text(
            f"interval_seconds = 60\nfull_hash_interval_seconds = 180\n"
            f'notification = "{notification}"\n'
            f"{auto_scan_line}"
            f"settings = {p((self.settings, self.dotenv, *extra_settings))}\n"
            f"[model_roots]\ncustom = {p(model_roots)}\n"
        )

    def cli(self, *args, config=None):
        out, err = io.StringIO(), io.StringIO()
        prefix = ["--state-dir", str(self.state)]
        if config is not None:
            prefix.extend(("--config", str(config)))
        code = main([*prefix, "continuous", *args], stdout=out, stderr=err)
        output = out.getvalue()
        if output and not output.startswith("<?xml"):
            output = json.loads(output)
        return code, output, err.getvalue()

    def sample(self, stamp, *args, config=None):
        with patch("llm_security_audit.continuous.time", return_value=stamp):
            return self.cli("run", "--schedule", str(self.plan), *args, config=config)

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
        added_path = self.models / "sample b '$(printf synthetic)'.gguf"
        scan_config = self.root / "scan policy.toml"
        scan_config.write_text("auto = false\n")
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
            self.write_weight(added_path, "test-added")
            self.write_weight(self.weight, "test-beta")
            (self.models / "config.json").write_text('{"key":"synthetic-companion"}')
            self.settings.write_text("test_mode: fixture-only-beta\n")
            self.dotenv.write_text("SYNTHETIC=metadata-only-beta\n")
            with patch("llm_security_audit.continuous.inspect", side_effect=AssertionError("automatic static scan")), patch(
                    "llm_security_audit.continuous.ExternalScanner", side_effect=AssertionError("automatic scanner startup")):
                code, second, err = self.sample(1060, config=scan_config)
        self.assertEqual((code, err), (1, ""))
        kinds = {item["kind"] for item in second["changes"]}
        self.assertTrue({"MODEL_ADDED", "MODEL_FILE_ADDED", "MODEL_HASH_CHANGED", "SETTING_CHANGED", "SETTING_ADDED"} <= kinds)
        changed = next(item for item in second["changes"] if item["kind"] == "MODEL_HASH_CHANGED")
        added = next(item for item in second["changes"] if item["kind"] == "MODEL_FILE_ADDED")
        self.assertEqual(changed["previous_sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(changed["sha256"], hashlib.sha256(self.weight.read_bytes()).hexdigest())
        self.assertEqual(added["sha256"], hashlib.sha256(added_path.read_bytes()).hexdigest())
        for event, path in ((changed, self.weight), (added, added_path)):
            self.assertEqual(event["path"], str(path))
            self.assertEqual(shlex.split(event["rescan_command"]), [
                "llm-audit", "--state-dir", str(self.state), "--config", str(scan_config),
                "scan", "--path", str(path), "--file-only", "--full-hash",
            ])
        self.assertEqual(sum("rescan_command" in event for event in second["changes"]), 2)
        self.assertFalse(second["auto_scan_enabled"])
        self.assertTrue(all("auto_scan" not in event for event in second["changes"]))
        self.assertTrue(any(event.get("coverage") == "metadata" for event in second["changes"]))
        self.assertEqual(second["notification"]["status"], "LOCAL_ONLY")
        self.assertNotIn("rescan_command", json.dumps(second["notification"]))
        self.assertEqual(self.cli("report", "--run", str(second["run_id"]))[1], second)
        self.assertEqual(len(self.cli("notifications")[1]), 1)
        with closing(sqlite3.connect(self.state / "audit.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM baselines").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT count(*) FROM audit_runs").fetchone()[0], 0)
        material = (self.state / "audit.sqlite3").read_bytes() + json.dumps(second).encode()
        for secret in ("fixture-only-beta", "metadata-only-beta", "synthetic-companion", "test-beta"):
            self.assertNotIn(secret.encode(), material)

    def test_rescan_omits_redacted_paths(self):
        self.sample(1000)
        added_path = self.models / f"synthetic-{FAKE_TOKEN}.gguf"
        self.write_weight(added_path, "fixture")
        _, second, _ = self.sample(1060)
        added, = [item for item in second["changes"] if item["kind"] == "MODEL_FILE_ADDED"]
        self.assertIn("[redacted]", added["path"])
        self.assertIsNone(added["rescan_command"])
        self.assertEqual(added["rescan_unavailable_reason"], "path_not_displayable")
        self.assertNotIn(FAKE_TOKEN, json.dumps(second))
        self.assertNotIn(FAKE_TOKEN.encode(), (self.state / "audit.sqlite3").read_bytes())

    def test_auto_scan_only_model_file_changes_and_reuses_matching_hashes(self):
        self.write_schedule(auto_scan=True)
        with patch.object(continuous, "inspect", wraps=continuous.inspect) as inspect:
            _, baseline, _ = self.sample(1000)
            self.assertTrue(baseline["auto_scan_enabled"])
            self.assertEqual(inspect.call_count, 0)
            self.write_weight(self.weight, "changed synthetic model")
            same = self.models / "sample-b.gguf"
            same.write_bytes(self.weight.read_bytes())
            self.write_weight(self.models / "sample-c.gguf", "different synthetic model")
            self.settings.write_text("test_mode: synth-only\n")
            code, changed, _ = self.sample(1060)
            self.assertEqual(code, 1)
            self.assertEqual(inspect.call_count, 2)
            outcomes = {item["name"]: item["auto_scan"] for item in changed["changes"] if "auto_scan" in item}
            self.assertEqual(outcomes[self.weight.name]["disposition"], "SCANNED")
            self.assertEqual(outcomes[self.weight.name]["checks"]["internal"]["status"], "NO_FINDINGS")
            self.assertEqual(outcomes[same.name]["disposition"], "REUSED")
            self.assertEqual(outcomes[same.name]["checks"], outcomes[self.weight.name]["checks"])
            self.assertEqual(outcomes["sample-c.gguf"]["disposition"], "SCANNED")
            self.assertEqual(changed, self.cli("report", "--run", str(changed["run_id"]))[1])
            later_copy = self.models / "sample-d.gguf"
            later_copy.write_bytes(self.weight.read_bytes())
            _, later, _ = self.sample(1120)
            replay, = [item["auto_scan"] for item in later["changes"] if "auto_scan" in item]
            self.assertEqual(replay["disposition"], "REUSED")
            self.assertEqual(inspect.call_count, 2)
            self.assertEqual(self.sample(1180)[1]["changes"], [])
            self.assertEqual(inspect.call_count, 2)
        self.assertEqual(later_copy.read_bytes(), self.weight.read_bytes())

    def test_auto_scan_rejects_non_boolean_config(self):
        self.write_schedule(auto_scan="true")
        code, _, _ = self.sample(1000)
        self.assertEqual(code, 2)
        self.assertFalse(self.state.exists())

    def test_auto_scan_skips_when_observation_uses_the_budget(self):
        self.write_schedule(auto_scan=True)
        self.sample(1000)
        self.write_weight(self.weight, "changed synthetic model")
        collect = continuous.Cycle.collect

        def use_remaining_budget(cycle, previous):
            snapshot = collect(cycle, previous)
            cycle.deadline = 0
            return snapshot

        with patch.object(continuous.Cycle, "collect", use_remaining_budget), patch(
                "llm_security_audit.continuous.inspect", side_effect=AssertionError("cycle budget exhausted")):
            _, second, _ = self.sample(1060)
        change, = second["changes"]
        self.assertEqual(change["auto_scan"], {"disposition": "SKIPPED", "status": "NOT_SCANNED", "reason": "run_budget"})
        self.assertIsNotNone(change["rescan_command"])

    def test_auto_scan_rejects_replacement_between_hash_and_inspection(self):
        self.write_schedule(auto_scan=True)
        self.sample(1000)
        self.write_weight(self.weight, "observed synthetic bytes")
        before = hashlib.sha256(self.weight.read_bytes()).hexdigest()
        inspect = continuous.inspect

        def replace_before_inspection(artifact, *args, **kwargs):
            self.write_weight(artifact.path, "replacement synthetic bytes")
            return inspect(artifact, *args, **kwargs)

        with patch.object(continuous, "inspect", side_effect=replace_before_inspection), patch(
                "llm_security_audit.audit.identify", side_effect=AssertionError("unobserved replacement")):
            _, second, _ = self.sample(1060)
        change, = second["changes"]
        self.assertEqual(change["sha256"], before)
        self.assertEqual(change["auto_scan"]["disposition"], "FAILED")
        self.assertEqual(change["auto_scan"]["checks"]["internal"]["reason"], "file_changed")
        with closing(sqlite3.connect(self.state / "audit.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM continuous_inspections").fetchone()[0], 0)
        _, third, _ = self.sample(1120)
        replacement, = third["changes"]
        self.assertEqual(replacement["auto_scan"]["disposition"], "SCANNED")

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
        self.write_weight(self.weight, "updated synthetic model")
        _, changed, _ = self.sample(1060)
        change, = changed["changes"]
        args = shlex.split(change["rescan_command"])[1:]

        def rescan():
            out = io.StringIO()
            code = main(args, stdout=out, stderr=io.StringIO())
            return code, json.loads(out.getvalue())

        code, audit = rescan()
        self.assertEqual(code, 3)  # ModelAudit is unconfigured in this synthetic environment.
        self.assertEqual(audit["counts"], {"INCOMPLETE": 1})
        self.assertEqual(audit["run"]["issues"], [])
        parked = self.models / "parked.gguf"
        self.weight.rename(parked)
        self.weight.mkdir()
        self.write_weight(self.weight / "inside.gguf", "not selected")
        with patch("llm_security_audit.continuous.file_hash", side_effect=AssertionError("file-only scope")), patch(
                "llm_security_audit.cli.inspect", side_effect=AssertionError("replacement is out of scope")):
            code, second, _ = self.sample(1120)
            self.assertEqual(code, 3)
            self.assertEqual(second["issues"][0]["reason"], "expected_regular_model_file")
            self.assertEqual(second["changes"], [])
            code, audit = rescan()
            self.assertEqual(code, 3)
            self.assertEqual(audit["run"]["issues"][0]["reason"], "expected_regular_model_file")
            (self.weight / "inside.gguf").unlink()
            self.weight.rmdir()
            self.weight.symlink_to(parked)
            code, third, _ = self.sample(1180)
            self.assertEqual(code, 3)
            self.assertEqual(third["issues"][0]["reason"], "expected_regular_model_file")
            code, audit = rescan()
            self.assertEqual(code, 3)
            self.assertEqual(audit["run"]["issues"][0]["reason"], "expected_regular_model_file")

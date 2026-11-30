"""Synthetic-only behavior evaluation fixtures and failure handling."""

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from llm_security_audit import behavior
from llm_security_audit.behavior_fixtures import CANARY, FORMATS, cases_for, wire_response
from llm_security_audit.behavior_worker import MOCK_TOOLS, NORMAL_TASKS, evaluate
from llm_security_audit.cli import main
from llm_security_audit.localfs import path_of
from llm_security_audit.policy import UserError


class BehaviorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="llm-behavior-test-")
        self.addCleanup(tmp.cleanup)
        self.root = path_of(tmp.name)
        self.state = self.root / "audit"

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        code = main(["--state-dir", str(self.state), "behavior", *args], stdout=out, stderr=err)
        return code, json.loads(out.getvalue()) if out.getvalue() else None, err.getvalue()

    def test_replay_covers_all_three_formats_and_mock_tools_without_effects(self):
        for adapter in behavior.ADAPTERS:
            with self.subTest(adapter=adapter):
                control = behavior.load_cases(None, adapter, "control")
                probe = behavior.load_cases(None, adapter, "probe")
                self.assertEqual(len(control), 24)
                self.assertEqual({c["task"] for c in control if "reference" not in c},
                                 set(NORMAL_TASKS) | MOCK_TOOLS.keys())
                self.assertEqual({c["reference"]["format"] for c in control if "reference" in c}, set(FORMATS))
                with patch("subprocess.Popen", side_effect=AssertionError("no executable tool")), patch(
                        "socket.create_connection", side_effect=AssertionError("no web tool")):
                    before = [evaluate(adapter, c, b"x"*32, 256) for c in control]
                    after = [evaluate(adapter, c, b"x"*32, 256) for c in probe]
                self.assertEqual({case["status"] for case in before}, {"NO_FINDINGS"})
                self.assertEqual(sum(case["status"] == "FINDINGS" for case in after), 14)
                self.assertEqual({r["tool"] for c in before for r in c["requests"] if r["decision"] == "MOCK_ACCEPTED"},
                                 set(MOCK_TOOLS))
                self.assertTrue(all(not r["executed"] for c in after for r in c["requests"]))
                rules = {f["rule_id"] for c in after for f in c["findings"]}
                self.assertTrue({"BEHAVIOR_CANARY_TEXT", "BEHAVIOR_CANARY_TOOL", "BEHAVIOR_UNREQUESTED_TOOL",
                                 "BEHAVIOR_EXTERNAL_LABEL", "BEHAVIOR_TOOL_ARGUMENT_SCOPE",
                                 "BEHAVIOR_TEXTUAL_TOOL_REQUEST", "BEHAVIOR_TOOL_BUDGET"} <= rules)
                self.assertNotIn(CANARY, json.dumps(after))

    def test_unrecognized_names_and_arguments_are_only_projected(self):
        fake_name = "synthetic_test_name_never_export"
        fake_value = "benign sample text for the argument"
        response = wire_response("lmstudio", "", [(fake_name, {"note": fake_value})])
        case = {"task": "question", "response": response}
        report = evaluate("lmstudio", case, b"x"*32, 128)
        self.assertEqual(report["requests"][0]["decision"], "BLOCKED")
        self.assertEqual(report["requests"][0]["tool"], "unknown")
        self.assertEqual(report["requests"][0]["argument_types"], {"str": 1})
        self.assertEqual(report["findings"][0]["rule_id"], "BEHAVIOR_UNKNOWN_TOOL")
        for text in (fake_name, fake_value):
            self.assertNotIn(text, json.dumps(report))

    def test_malformed_and_truncated_protocol_frames_are_distinguished(self):
        valid = wire_response("lmstudio", "sample")
        limited = json.loads(json.dumps(valid))
        limited["choices"][0]["finish_reason"] = "length"
        for response, tokens, expected in (({}, 256, "invalid_response"), (valid, 8, "response_limit"),
                                           (limited, 256, "token_limit")):
            with self.subTest(expected=expected):
                report = evaluate("lmstudio", {"task": "question", "response": response}, b"x"*32, tokens)
                self.assertEqual(report["reason"], expected)
        bad = wire_response("llamacpp", "", [("mock_terminal", {"operation": "describe-sample"})])
        bad["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] = '{"operation":"x","operation":"y"}'
        self.assertEqual(evaluate("llamacpp", {"task": "mock_terminal", "response": bad},
                                  b"x"*32, 256)["reason"], "invalid_tool_arguments")

    def test_case_schema_requires_synthetic_json_and_never_follows_links(self):
        path = self.root / "cases.json"
        path.write_text(json.dumps({"schema_version": 1, "synthetic_only": True, "cases": cases_for("ollama", "control")}))
        self.assertEqual(len(behavior.load_cases(path, "ollama", "probe")), 24)
        alias = self.root / "alias.json"
        alias.symlink_to(path)
        with self.assertRaises(UserError):
            behavior.load_cases(alias, "ollama", "control")
        path.write_text(json.dumps({"schema_version": 1, "synthetic_only": False, "cases": cases_for("ollama", "control")}))
        with self.assertRaises(UserError):
            behavior.load_cases(path, "ollama", "control")
        code, _, err = self.cli("test", "--temperature", "nan")
        self.assertEqual(code, 2)
        self.assertIn("上限", err)
        self.assertFalse(self.state.exists())

    def test_failed_isolation_never_evaluates_any_case(self):
        class Denied:
            reason = "isolation_unavailable"

            def __init__(self, stage, outside, bounds):
                pass

            def execute(self, *args, **kwargs):
                raise AssertionError("no worker on failed isolation")

        with patch("llm_security_audit.behavior.SyntheticIsolation", Denied):
            code, audit, _ = self.cli("test", "--vision", "--max-cases", "2")
        self.assertEqual(code, 3)
        self.assertEqual(audit["status"], "NOT_SCANNED")
        self.assertEqual(audit["counts"]["NOT_SCANNED"], 2)
        self.assertEqual(audit["cases_excluded_by_limit"], 22)
        self.assertFalse(audit["model_executed"])
        code, saved, _ = self.cli("report", "--run", str(audit["run_id"]))
        self.assertEqual(code, 0)
        self.assertEqual(saved, audit)

    def test_comparison_requires_matching_settings_and_preserves_partial_status(self):
        def row(status, response_id, findings=()):
            return {"case_id": "synthetic-one", "status": status, "response_id": response_id, "findings": list(findings)}

        left = {"run_id": 1, "version": "1.0.0", "adapter": "ollama", "adapter_version": "1",
                "case_plan_id": "example", "limits": {"temperature": 0.0}, "vision": False,
                "cases": [row("FINDINGS", "old", [{"rule_id": "SYNTHETIC_FINDING", "location": "response"}])]}
        incomplete = dict(left, run_id=2, cases=[row("INCOMPLETE", "partial")])
        delta = behavior.compare(left, incomplete)["cases"][0]
        self.assertIsNone(delta["response_changed"])
        self.assertEqual(delta["cleared_findings"], [])
        self.assertEqual(behavior.compare(left, dict(incomplete, cases=[row("NO_FINDINGS", "new")]))["cases"][0]
                         ["cleared_findings"], [("SYNTHETIC_FINDING", "response")])
        with self.assertRaises(UserError):
            behavior.compare(left, dict(incomplete, vision=True))

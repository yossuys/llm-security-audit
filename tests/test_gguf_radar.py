"""Benign fixtures for external scanner isolation and report integration."""

import hashlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from time import monotonic
from types import ModuleType
from unittest.mock import Mock, patch

from llm_security_audit.audit import inspect
from llm_security_audit.cli import main
from llm_security_audit.discovery import Artifact
from llm_security_audit.gguf_radar import COMMIT, DEPENDENCIES, RadarScanner, interpret
from llm_security_audit.localfs import path_of
from llm_security_audit.modelaudit import BOOTSTRAP, ExternalScanner, _limited_process
from llm_security_audit.policy import GGUF_RADAR_VERSION, Policy
from llm_security_audit.snapshot import inspection_status

SYNTHETIC_TEXT = "hf_ExampleFixtureNeverPersist0123"


def json_report(path, size, *, verdict="CLEAN", **fields):
    file = {
        "target": str(path), "source_type": "local", "verdict": verdict, "file_size": size,
        "expected_eof": size, "overlay_bytes": 0, "slack_nonzero_bytes": 0,
        "zero_scale_data_blocks": 0, "dead_block_payloads": 0, "neg_zero_scales": 0,
        "template_risk_score": 0, "template_findings": [], "overlay_magic": [],
        "zero_scale_content": [], "anomalies": [], "duplicate_keys": [], "error": None, **fields,
    }
    return json.dumps({
        "tool": "gguf-radar", "version": GGUF_RADAR_VERSION, "authenticated": False, "targets_scanned": 1,
        "results": [{"target": str(path), "verdict": verdict, "files": [file], "files_not_scanned": []}],
    }).encode()


def gguf(*, byte_order="<", quant=0, trailer=b""):
    template = b"{{ 'Fixture' }}"
    name = b"tokenizer.chat_template"
    meta = struct.pack(byte_order + "Q", len(name)) + name + struct.pack(byte_order + "IQ", 8, len(template)) + template
    name = b"fixture.weight"
    dims = 32 if quant == 8 else 1
    descriptor = struct.pack(byte_order + "Q", len(name)) + name + struct.pack(byte_order + "IQIQ", 1, dims, quant, 0)
    header = b"GGUF" + struct.pack(byte_order + "IQQ", 3, 1, 1) + meta + descriptor
    weights = b"\x00<" + b"\0" * 32 if quant == 8 else struct.pack(byte_order + "f", 0.5)
    return header + b"\0" * (-len(header) % 32) + weights + trailer


class RadarTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="radar-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root = path_of(self.temp.name)
        self.policy = Policy(auto=False)
        self.radar = RadarScanner(self.policy, self.root, [])
        self.radar.reason = "ready"
        self.scanner = ExternalScanner(self.policy, self.root, [])
        self.fixture = self.root / "a.gguf"

    def inspect(self, content):
        self.fixture.write_bytes(content)
        return inspect(Artifact(self.fixture, self.fixture), self.policy, self.scanner, b"k" * 32,
                       None, True, lambda *_: None, radar=self.radar)

    def test_projection_clean_finding_and_error(self):
        args = ("model.gguf", 32)
        for native, code, expected in [
            ("CLEAN", 0, "NO_FINDINGS"), ("SUSPICIOUS", 2, "FINDINGS"),
            ("MALICIOUS", 2, "FINDINGS"), ("ERROR", 1, "ERROR"),
        ]:
            with self.subTest(verdict=native):
                check, _ = interpret(code, json_report(*args, verdict=native), *args)
                self.assertEqual((check["verdict"], check["status"], check["exit_code"]), (native, expected, code))

    def test_overlay_template_and_padding_are_sanitized(self):
        args = ("model.gguf", 72)
        report = json_report(
            *args, verdict="MALICIOUS", expected_eof=40, overlay_bytes=32,
            overlay_magic=["Linux ELF Executable @ +4"], slack_nonzero_bytes=1,
            template_findings=[{"severity": "CRITICAL", "category": "ssti_rce", "snippet": SYNTHETIC_TEXT}],
            zero_scale_content=[SYNTHETIC_TEXT], dead_block_payloads=3, anomalies=[SYNTHETIC_TEXT],
        )
        check, detections = interpret(2, report, *args)
        self.assertEqual(check["coverage"], "PARTIAL")
        self.assertEqual(check["details"]["trailing_bytes"], 32)
        self.assertEqual(check["details"]["file_signatures"], ["ELF"])
        self.assertEqual({item["category"] for item in detections}, {"ssti_rce", "trailing_data", "padding", "zero_scale"})
        self.assertTrue(all(item["certainty"] == "SUSPECTED" for item in detections))
        self.assertNotIn(SYNTHETIC_TEXT, json.dumps([check, detections]))

    def test_exit_version_source_and_authentication_must_match(self):
        args = ("model.gguf", 32)
        self.assertEqual(interpret(2, json_report(*args), *args)[0]["reason"], "scanner_exit_mismatch")
        self.assertEqual(interpret(0, b"{}", *args)[0]["reason"], "scanner_output_invalid")
        for field, value in {"authenticated": True, "version": "0.0.0"}.items():
            data = json.loads(json_report(*args))
            data[field] = value
            self.assertEqual(interpret(0, json.dumps(data).encode(), *args)[0]["status"], "ERROR")
        self.assertEqual(interpret(0, json_report(*args), "other.gguf", 32)[0]["status"], "ERROR")

    def test_invalid_tensor_extent_and_short_zero_padding(self):
        args = ("model.gguf", 32)
        self.assertEqual(interpret(0, json_report(*args, expected_eof=33), *args)[0]["status"], "ERROR")
        accepted, findings = interpret(0, json_report(*args, expected_eof=30), *args)
        self.assertEqual(accepted["details"]["trailing_bytes"], 2)
        self.assertEqual(findings, [])
        unknown, _ = interpret(0, json_report(*args, expected_eof=0), *args)
        self.assertIsNone(unknown["details"]["trailing_data_present"])

    def test_single_read_only_staged_local_file_and_supported_quant(self):
        data = gguf(quant=8)
        def launch(args, cwd, *_):
            staged = Path(args[-1])
            self.assertEqual(staged.parent, cwd)
            self.assertEqual(staged.read_bytes(), data)
            self.assertEqual(staged.stat().st_mode & 0o777, 0o400)
            self.assertEqual(args[-8:-1], ["scan", "--json", "-", "--workers", "1", "--no-token", "--"])
            return 0, json_report(staged, len(data), template_sha256="f" * 64)
        with patch("llm_security_audit.modelaudit._limited_process", side_effect=launch):
            result = self.inspect(data)
        check = result["checks"]["gguf_radar"]
        self.assertEqual(check["details"]["zero_scale_scope"], {
            "eligible_types": {"Q8_0": 1}, "eligible_tensor_count": 1,
            "declared_tensor_count": 1, "scanned_tensor_count": None,
        })
        self.assertEqual(result["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(self.fixture.read_bytes(), data)
        self.assertFalse(list(self.root.glob("scan-*")))

    def test_unknown_quant_is_partial_not_an_assumed_scan(self):
        data = gguf(quant=999)
        with patch("llm_security_audit.modelaudit._limited_process", side_effect=lambda args, *_: (
            0, json_report(args[-1], len(data), expected_eof=0)
        )):
            checked = self.inspect(data)["checks"]["gguf_radar"]
        self.assertEqual(checked["coverage"], "PARTIAL")
        self.assertEqual(checked["details"]["zero_scale_scope"]["eligible_tensor_count"], 0)
        self.assertIn("zero_scale_unsupported_tensor_types", checked["details"]["coverage_limits"])

    def test_corrupt_and_big_endian_are_never_staged_for_radar(self):
        with patch("llm_security_audit.modelaudit._limited_process", side_effect=AssertionError("process called")):
            failed = self.inspect(b"GGUF\x03")["checks"]["gguf_radar"]
            unsupported = self.inspect(gguf(byte_order=">"))["checks"]["gguf_radar"]
        self.assertEqual((failed["status"], failed["coverage"]), ("NOT_SCANNED", "NOT_RUN"))
        self.assertEqual((unsupported["status"], unsupported["coverage"]), ("UNSUPPORTED", "NOT_APPLICABLE"))
        self.assertEqual(inspection_status({"internal": {"status": "NO_FINDINGS"}, "gguf_radar": unsupported}), "NO_FINDINGS")

    def test_timeout_and_sandbox_failure(self):
        data = gguf()
        with patch("llm_security_audit.modelaudit._limited_process",
                   side_effect=subprocess.TimeoutExpired("synthetic scanner", 0.1)):
            timeout = self.inspect(data)["checks"]["gguf_radar"]
        self.assertEqual(timeout["status"], "INCOMPLETE")
        self.assertIsNone(timeout["exit_code"])
        configured = replace(self.policy, radar_python=self.root / "venv/bin/python")
        with patch.object(RadarScanner, "_prepare"), patch(
            "llm_security_audit.modelaudit._limited_process", return_value=(1, b""),
        ) as launch:
            self.radar = RadarScanner(configured, self.root, [])
            self.assertEqual(self.inspect(data)["checks"]["gguf_radar"]["status"], "NOT_SCANNED")
            self.assertEqual(launch.call_count, 1)

    def test_unavailable_resource_limit_blocks_scanner_execution(self):
        policy = replace(self.policy, radar_python=self.root / "venv/bin/python")
        with patch.object(RadarScanner, "_prepare"), patch(
            "llm_security_audit.modelaudit._limited_process", return_value=(15, b""),
        ) as launch:
            self.radar = RadarScanner(policy, self.root, [])
            checked = self.inspect(gguf())["checks"]["gguf_radar"]
            self.assertEqual(checked["reason"], "scanner_resource_limit_unavailable")
            self.assertEqual(checked["coverage"], "NOT_RUN")
            self.assertEqual(launch.call_count, 1)

    def test_process_environment_contains_no_parent_credentials(self):
        keys = ("OPENAI_API_KEY", "HF_TOKEN", "AWS_SECRET_ACCESS_KEY", "ANTHROPIC_API_KEY",
                "HTTPS_PROXY", "PROMPTFOO_API_KEY", "PYTHONPATH")
        with patch.dict(os.environ, dict.fromkeys(keys, SYNTHETIC_TEXT)):
            code, output = _limited_process([sys.executable, "-I", "-S", "-c",
                "import json, os; print(json.dumps(dict(os.environ)))"], self.root, monotonic() + 5)
        env = json.loads(output)
        self.assertEqual(code, 0)
        self.assertFalse(set(keys) & env.keys())
        self.assertEqual(env["PROMPTFOO_DISABLE_TELEMETRY"], "1")
        self.assertEqual(env["NO_ANALYTICS"], "1")
        self.assertEqual(env["HF_HUB_OFFLINE"], "1")
        self.assertNotIn(SYNTHETIC_TEXT, output.decode())

    def test_modelaudit_uses_no_triage_and_blocks_render_before_running(self):
        args = self.scanner.scan_arguments(self.fixture, 32)
        self.assertIn("--no-triage", args)
        self.assertIn("--no-cache", args)
        scanners = ModuleType("modelaudit.scanners")
        fake_jinja = ModuleType("jinja2_template_scanner")
        fake_jinja.HAS_JINJA2_SANDBOX = True
        scanners.jinja2_template_scanner = fake_jinja
        entry = ModuleType("modelaudit.__main__")
        def assert_disabled():
            self.assertIs(fake_jinja.HAS_JINJA2_SANDBOX, False)
        entry._run = Mock(side_effect=assert_disabled)
        with patch.dict(sys.modules, {"modelaudit.scanners": scanners, "modelaudit.__main__": entry}):
            exec(self.scanner.entry, {})
            self.assertEqual(entry._run.call_count, 1)
            del fake_jinja.HAS_JINJA2_SANDBOX
            with self.assertRaises(SystemExit) as failure:
                exec(self.scanner.entry, {})
            self.assertEqual(failure.exception.code, 14)
            self.assertEqual(entry._run.call_count, 1)

    def test_bootstrap_checks_package_provenance_and_dependencies(self):
        site = self.root / "site"
        site.mkdir()
        for name, version in {"gguf-radar": GGUF_RADAR_VERSION, **DEPENDENCIES}.items():
            dist = site / f"{name.replace('-', '_')}-{version}.dist-info"
            dist.mkdir()
            (dist / "METADATA").write_text(f"Name: {name}\nVersion: {version}\n")
        direct = site / f"gguf_radar-{GGUF_RADAR_VERSION}.dist-info" / "direct_url.json"
        spec = {"package": "gguf-radar", "version": GGUF_RADAR_VERSION,
                "commit": COMMIT, "dependencies": DEPENDENCIES}
        # The fake resource module verifies metadata independently of the host's
        # ability to impose limits. No scanner package is imported by this fixture.
        resource_stub = """import resource
limits = {}
resource.setrlimit = lambda kind, values: limits.update({kind: values})
resource.getrlimit = limits.__getitem__
"""
        args = [sys.executable, "-I", "-S", "-c", resource_stub + BOOTSTRAP + 'print("pinned")',
                str(512 * 1024**2), "5", str(site), json.dumps(spec), "scan"]
        direct.write_text(json.dumps({"vcs_info": {"vcs": "git", "commit_id": COMMIT}}))
        self.assertEqual(_limited_process(args, self.root, monotonic() + 5), (0, b"pinned\n"))
        direct.write_text(json.dumps({"vcs_info": {"vcs": "git", "commit_id": "0" * 40}}))
        self.assertEqual(_limited_process(args, self.root, monotonic() + 5)[0], 13)
        direct.write_text(json.dumps({"vcs_info": {"vcs": "git", "commit_id": COMMIT}}))
        metadata = site / f"numpy-{DEPENDENCIES['numpy']}.dist-info" / "METADATA"
        metadata.write_text("Name: numpy\nVersion: 0.0.0\n")
        self.assertEqual(_limited_process(args, self.root, monotonic() + 5)[0], 13)

    def test_cli_keeps_both_findings_and_links_matching_categories(self):
        fixture = gguf(trailer=b"synthetic trailer")
        self.fixture.write_bytes(fixture)
        config = self.root / "fixtures.toml"
        config.write_text(
            'auto=false\n[scanner]\npython="/fixture/modelaudit/bin/python"'
            '\n[gguf_radar]\npython="/fixture/radar/bin/python"\n'
        )
        common = ["--config", str(config), "--state-dir", str(self.root / "state")]
        def launch(args, cwd, *_):
            if args[13] == "probe":
                return 0, b"isolated"
            if "--no-triage" in args:
                return 1, json.dumps({"files_scanned": 1, "issues": [{
                    "severity": "warning", "rule_code": "S902", "details": {"trailing_bytes": 17},
                }]}).encode()
            return 2, json_report(args[-1], len(fixture), verdict="SUSPICIOUS",
                                  overlay_bytes=17, expected_eof=len(fixture) - 17)
        out, err = io.StringIO(), io.StringIO()
        with patch("llm_security_audit.modelaudit.IsolatedScanner._prepare"), patch(
            "llm_security_audit.modelaudit._limited_process", side_effect=launch,
        ):
            self.assertEqual(main([*common, "scan", "--path", str(self.fixture)], stdout=out, stderr=err), 1)
        report = io.StringIO()
        self.assertEqual(main([*common, "report"], stdout=report, stderr=err), 0)
        payload = json.loads(report.getvalue())
        self.assertEqual({item["engine"] for item in payload["findings"]}, {"modelaudit", "gguf_radar"})
        self.assertEqual(payload["related_findings"][0]["category"], "gguf_trailing")
        self.assertEqual(set(payload["related_findings"][0]["findings_by_engine"]), {"modelaudit", "gguf_radar"})
        html = io.StringIO()
        self.assertEqual(main([*common, "report", "--format", "html"], stdout=html, stderr=err), 0)
        self.assertIn("末尾 17 B", html.getvalue())
        self.assertEqual(self.fixture.read_bytes(), fixture)

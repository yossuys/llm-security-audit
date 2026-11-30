"""Run production macOS isolation against generated fixtures."""

import argparse
import hashlib
import io
import json
import pickle
import signal
import sqlite3
import struct
import subprocess
import sys
import tempfile
import zipfile
from contextlib import closing
from pathlib import Path
from time import monotonic

from llm_security_audit.cli import main as audit
from llm_security_audit.gguf_radar import RadarScanner
from llm_security_audit.localfs import LimitError, path_of
from llm_security_audit.modelaudit import BOOTSTRAP, MAX_OUTPUT, ExternalScanner, _limited_process
from llm_security_audit.policy import GGUF_RADAR_VERSION, MODELAUDIT_VERSION, Policy


def _text(value: str) -> bytes:
    encoded = value.encode()
    return struct.pack("<Q", len(encoded)) + encoded


def _gguf(*, quantized=False) -> bytes:
    fields = (
        _text("general.architecture") + struct.pack("<I", 8) + _text("llama")
        + _text("general.name") + struct.pack("<I", 8) + _text("Synthetic fixture")
        + _text("general.file_type") + struct.pack("<II", 4, 7 if quantized else 0)
        + _text("tokenizer.chat_template") + struct.pack("<I", 8) + _text("{{ 'Synthetic conversation' }}")
    )
    descriptor = _text("sample.weight") + struct.pack("<IQIQ", 1, 32 if quantized else 1, 8 if quantized else 0, 0)
    header = b"GGUF" + struct.pack("<IQQ", 3, 1, 4) + fields + descriptor
    weight = struct.pack("<e", 0.5) + bytes(32) if quantized else struct.pack("<f", 0.5)
    return header + b"\0" * (-len(header) % 32) + weight


def _safetensors() -> bytes:
    tensor = {"sample.weight": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}
    header = json.dumps(tensor).encode()
    header += b" " * (-len(header) % 8)
    return struct.pack("<Q", len(header)) + header + struct.pack("<f", 0.5)


def _onnx() -> bytes:
    # ModelProto for a single Identity node with one float input and output.
    # These generated fields are all below 128 bytes, so their lengths are one-byte varints.
    def field(number, data):
        return bytes((number * 8 + 2, len(data))) + data

    def value_info(name):
        dimension = field(1, b"\x08\x01")
        tensor_type = b"\x08\x01" + field(2, dimension)
        return field(1, name) + field(2, field(1, tensor_type))

    node = field(1, b"input") + field(2, b"output") + field(4, b"Identity")
    graph = field(1, node) + field(2, b"synthetic") + field(11, value_info(b"input")) + field(12, value_info(b"output"))
    return b"\x08\x08" + field(7, graph) + field(8, b"\x10\x0d")


def _pytorch_container() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("archive/data.pkl", pickle.dumps({"fixture": [1, 2, 3]}, protocol=2))
        archive.writestr("archive/version", "3\n")
        archive.writestr("archive/byteorder", "little")
    return buffer.getvalue()


def _verify_resource_stops(scanner_type, python, parent):
    state = path_of(parent / scanner_type.package)
    state.mkdir(mode=0o700)
    policy = Policy(auto=False, scanner_seconds=1, scanner_python=python, radar_python=python)
    scanner = scanner_type(policy, state, [])
    checks = {"isolation_and_address_space": scanner.reason == "ready",
              "cpu_limit": False, "wall_limit": False, "output_limit": False}
    if scanner.reason != "ready":
        return checks

    # Use only trusted test code in the same bootstrap and Seatbelt profile.
    # The engine itself was already run on generated inputs by verify().
    def run(code, seconds):
        args = scanner.command(state, "scan")
        args[args.index("-c") + 1] = BOOTSTRAP + code
        return _limited_process(args, state, monotonic() + seconds)

    try:
        exit_code, _ = run("while True:\n    pass\n", 5)
        checks["cpu_limit"] = exit_code in {-signal.SIGKILL, -signal.SIGXCPU}
    except subprocess.TimeoutExpired:
        pass
    try:
        run("import time\ntime.sleep(5)\n", 0.5)
    except subprocess.TimeoutExpired:
        checks["wall_limit"] = True
    try:
        run(f"sys.stdout.write('x' * {MAX_OUTPUT + 65536})\n", 4)
    except LimitError:
        checks["output_limit"] = True
    return checks


def verify(scanner_python: Path, radar_python: Path | None = None) -> dict:
    if sys.platform != "darwin":
        raise RuntimeError("This integration check requires macOS")
    if not scanner_python.is_absolute() or (radar_python and not radar_python.is_absolute()):
        raise RuntimeError("Pass each dedicated venv Python as an absolute path")
    fixtures = {
        "fixture.gguf": _gguf(),
        "fixture.safetensors": _safetensors(),
        "fixture.pkl": pickle.dumps({"fixture": [1, 2, 3]}, protocol=4),
        "fixture.ggml": b"GGML" + struct.pack("<7I", 1, 1, 1, 1, 1, 1, 0),
        "fixture.onnx": _onnx(),
        "fixture.pt": _pytorch_container(),
    }
    if radar_python:
        fixtures["fixture-overlay.gguf"] = _gguf() + b"Synthetic non-executable trailing text."
        fixtures["fixture-quantized.gguf"] = _gguf(quantized=True)
    with tempfile.TemporaryDirectory(prefix="llm-audit-native-") as name:
        folder = Path(name)
        models, state, config = folder / "fixtures", folder / "state", folder / "fixture.toml"
        models.mkdir()
        for filename, content in fixtures.items():
            (models / filename).write_bytes(content)
        config_text = 'auto = false\n[scanner]\npython = ' + json.dumps(str(scanner_python), ensure_ascii=False) + '\n'
        if radar_python:
            config_text += '[gguf_radar]\npython = ' + json.dumps(str(radar_python), ensure_ascii=False) + '\n'
        config.write_text(config_text, encoding="utf-8")
        common = ["--config", str(config), "--state-dir", str(state)]
        out, err = io.StringIO(), io.StringIO()
        status = audit([*common, "scan", "--path", str(models), "--full-hash"], stdout=out, stderr=err)
        scan = json.loads(out.getvalue())
        report = io.StringIO()
        if audit([*common, "report", "--format", "json"], stdout=report, stderr=err):
            raise RuntimeError("Could not retrieve the fixture audit report")
        audit_report = json.loads(report.getvalue())
        rows = {
            Path(item["logical_path"]).name: item
            for model in audit_report["models"]
            for item in model["files"]
        }
        engines = {}
        issues = []
        archive_incomplete = False
        for filename, original in fixtures.items():
            item = rows.get(filename, {})
            check = item.get("checks", {}).get("modelaudit", {})
            if not check or check.get("version") != MODELAUDIT_VERSION:
                issues.append(f"{filename}: no verified ModelAudit version")
            elif filename == "fixture.pt" and (check["status"], check["reason"]) == (
                "INCOMPLETE", "scanner_coverage_limit",
            ):
                # The pinned PyTorch ZIP scanner needs writable temporary storage.
                archive_incomplete = True
            elif check["status"] not in {"NO_FINDINGS", "FINDINGS"}:
                issues.append(f"{filename}: {check['status']} ({check['reason']})")
            engines[filename] = check
            if item.get("sha256") != hashlib.sha256(original).hexdigest():
                issues.append(f"{filename}: unexpected audit hash")
            if (models / filename).read_bytes() != original:
                issues.append(f"{filename}: fixture content changed")
        with closing(sqlite3.connect(state / "audit.sqlite3")) as conn:
            persisted = conn.execute(
                "SELECT version,status FROM scan_results WHERE engine='modelaudit' ORDER BY version,status"
            ).fetchall()
        expected = sorted((check["version"], check["status"]) for check in engines.values() if check)
        if persisted != expected:
            issues.append("ModelAudit status was not persisted separately")
        expected_codes = {3} if archive_incomplete else {0, 1}
        if status not in expected_codes or scan["run"]["state"] != "FINISHED":
            issues.append(f"Fixture audit exit code: {status}")
        verification = {"modelaudit": engines, "audit_exit_code": status}
        if radar_python:
            radar = {name: item["checks"].get("gguf_radar", {}) for name, item in rows.items()}
            verification["gguf_radar"] = radar
            expectations = {name: "UNSUPPORTED" for name in fixtures if not name.endswith(".gguf")}
            expectations.update({"fixture.gguf": "NO_FINDINGS", "fixture-overlay.gguf": "FINDINGS",
                                 "fixture-quantized.gguf": "NO_FINDINGS"})
            for name, expected in expectations.items():
                check = radar.get(name, {})
                if (check.get("status") != expected or check.get("version") != GGUF_RADAR_VERSION
                        or check.get("coverage") != ("NOT_APPLICABLE" if expected == "UNSUPPORTED" else "PARTIAL")):
                    issues.append(f"{name}: Radar {check.get('status', 'missing')} ({check.get('reason', 'unknown')})")
            if (radar.get("fixture-quantized.gguf", {}).get("details", {}).get("zero_scale_scope", {})
                    .get("eligible_types")) != {"Q8_0": 1}:
                issues.append("The Q8_0 fixture did not report one eligible tensor")
            if not any(group["category"] == "gguf_trailing" for group in audit_report["related_findings"]):
                issues.append("The two engines did not correlate the trailing-data findings")
        if not issues:
            boundaries = {ExternalScanner.package: _verify_resource_stops(ExternalScanner, scanner_python, folder)}
            if radar_python:
                boundaries[RadarScanner.package] = _verify_resource_stops(RadarScanner, radar_python, folder)
            verification["resource_checks"] = boundaries
            for engine, checks in boundaries.items():
                issues.extend(f"{engine}: {name} did not pass" for name, passed in checks.items() if not passed)
        return {"verified": not issues, **verification, "issues": issues}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scanner-python", type=Path, required=True)
    parser.add_argument("--radar-python", type=Path)
    args = parser.parse_args()
    findings = verify(args.scanner_python, args.radar_python)
    print(json.dumps(findings, ensure_ascii=False, indent=2))
    raise SystemExit(0 if findings["verified"] else 1)

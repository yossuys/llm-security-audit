"""Verify a generated LaunchAgent command on disposable synthetic targets, without registration."""

import hashlib
import json
import plistlib
import subprocess
import sys
import tempfile
from pathlib import Path

from test_phase1 import gguf


def invoke(args, expected, *, env=None):
    proc = subprocess.run(args, env=env, capture_output=True, timeout=20)
    if proc.returncode != expected or proc.stderr:
        raise RuntimeError(f"Unexpected synthetic invocation result: {proc.returncode}")
    return proc.stdout


def verify():
    if sys.platform != "darwin":
        raise RuntimeError("macOS is required for plutil verification")
    with tempfile.TemporaryDirectory(prefix="audit-continuous-native-", dir="/private/tmp") as folder:
        root = Path(folder)
        models, state = root / "models", root / "state"
        models.mkdir()
        weight, setting, schedule = models / "sample.gguf", root / "synthetic.yaml", root / "schedule.toml"
        original = gguf({"general.name": "phase-five-a"}, tensors=True)
        weight.write_bytes(original)
        setting.write_bytes(b"mode: synthetic-only-before\n")
        schedule.write_text(f"interval_seconds = 60\nfull_hash_interval_seconds = 60\nsettings = [{json.dumps(str(setting))}]\n"
                            f"[model_roots]\ncustom = [{json.dumps(str(models))}]\n")
        prefix = [sys.executable, "-B", "-m", "llm_security_audit", "--state-dir", str(state), "continuous"]
        document = root / "candidate.plist"
        document.write_bytes(invoke([*prefix, "launch-agent", "--schedule", str(schedule)], 0))
        assert not state.exists()
        invoke(["/usr/bin/plutil", "-lint", "--", str(document)], 0)
        candidate = plistlib.loads(document.read_bytes())
        assert candidate["StartInterval"] == 60
        environment = {"HOME": str(root), **candidate["EnvironmentVariables"]}
        code = candidate["ProgramArguments"]
        prior = json.loads(invoke(code, 0, env=environment))
        assert prior["counts"]["hashed_files"] == 1 and not prior["changes"]
        updated = gguf({"general.name": "phase-five-b"}, tensors=True)
        weight.write_bytes(updated)
        (models / "added.gguf").write_bytes(gguf(tensors=True))
        setting.write_bytes(b"mode: synthetic-only-after\n")
        current = json.loads(invoke(code, 1, env=environment))
        assert {change["kind"] for change in current["changes"]} >= {"MODEL_ADDED", "MODEL_HASH_CHANGED", "SETTING_CHANGED"}
        hashes = next(item for item in current["changes"] if item["kind"] == "MODEL_HASH_CHANGED")
        assert hashes["previous_sha256"] == hashlib.sha256(original).hexdigest()
        assert hashes["sha256"] == hashlib.sha256(updated).hexdigest()
        assert current["notification"]["status"] == "LOCAL_ONLY"
        assert setting.read_bytes() == b"mode: synthetic-only-after\n"
        assert weight.read_bytes() == updated
        assert b"synthetic-only-after" not in (state / "audit.sqlite3").read_bytes()
        return {"verified": True, "plist_lint": True, "registered": False, "synthetic_runs": 2,
                "changes": sorted(item["kind"] for item in current["changes"]),
                "notification": current["notification"]["status"]}


if __name__ == "__main__":
    print(json.dumps(verify(), indent=2))

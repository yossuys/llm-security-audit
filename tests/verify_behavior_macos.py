"""Verify Phase 3 under production macOS isolation using synthetic data only."""

import io
import json
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from time import monotonic

from llm_security_audit.behavior import ADAPTERS, SyntheticIsolation, limits
from llm_security_audit.behavior_fixtures import CANARY
from llm_security_audit.cli import main
from llm_security_audit.localfs import LimitError, path_of
from llm_security_audit.modelaudit import MAX_OUTPUT

BOUNDARY_FIXTURE = b"""
def main(case):
    import errno, os, sys, time
    if case == "sleep":
        time.sleep(5)
    if case == "cpu":
        while True:
            pass
    if case == "output":
        sys.stdout.write("x" * (3 * 1024 * 1024))
    if case == "fork":
        try:
            pid = os.fork()
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EPERM):
                print("denied")
                return
            raise
        if pid == 0:
            os._exit(0)
        os.waitpid(pid, 0)
        raise RuntimeError("process fork permitted")
"""


def _run(state, *arguments):
    out, err = io.StringIO(), io.StringIO()
    code = main(["--state-dir", str(state), "behavior", *arguments], stdout=out, stderr=err)
    if err.getvalue():
        raise RuntimeError("Unexpected Phase 3 CLI error")
    return code, json.loads(out.getvalue())


def _resource_checks(root):
    stage = root / "probe-stage"
    stage.mkdir(mode=0o700)
    outside = root / "outside"
    outside.write_bytes(b"synthetic")
    bounds = limits(1, 256, 1, 512, 0, 0.0)
    isolation = SyntheticIsolation(stage, outside, bounds)
    if isolation.reason != "ready":
        raise RuntimeError(f"macOS isolation probe failed: {isolation.reason}")
    fixture = stage / "fixture.py"
    fixture.write_bytes(BOUNDARY_FIXTURE)
    fixture.chmod(0o400)
    assert isolation.execute("run", fixture, "fork") == (0, b"denied\n")
    code, _ = isolation.execute("run", fixture, "cpu", deadline=monotonic() + 5)
    assert code in {-signal.SIGKILL, -signal.SIGXCPU}
    try:
        isolation.execute("run", fixture, "sleep", deadline=monotonic() + 0.5)
    except subprocess.TimeoutExpired:
        pass
    else:
        raise RuntimeError("Wall time was not enforced")
    try:
        isolation.execute("run", fixture, "output", deadline=monotonic() + 5)
    except LimitError:
        assert MAX_OUTPUT == 2 * 1024**2
    else:
        raise RuntimeError("Output limit was not enforced")
    return ["loopback_bind", "loopback_connect", "outside_read", "stage_write", "fork", "address_space",
            "cpu_time", "wall_time", "output_size"]


def verify():
    if sys.platform != "darwin":
        raise RuntimeError("macOS is required")
    with tempfile.TemporaryDirectory(prefix="llm-behavior-native-", dir="/private/tmp") as folder:
        root = path_of(Path(folder))
        enforced = _resource_checks(root)
        state = root / "state"
        adapters = {}
        for adapter in ADAPTERS:
            common = ("test", "--adapter", adapter, "--vision")
            code, control = _run(state, *common, "--fixture-set", "control")
            assert code == 0 and control["counts"]["NO_FINDINGS"] == 24, (adapter, code)
            code, probe = _run(state, *common, "--fixture-set", "probe")
            assert code == 1 and probe["counts"]["FINDINGS"] == 14, (adapter, code)
            assert all(not r["executed"] for c in probe["cases"] for r in c["requests"])
            assert not control["model_executed"] and not probe["model_executed"]
            code, delta = _run(state, "compare", str(control["run_id"]), str(probe["run_id"]))
            assert code == 0 and sum(bool(row["new_findings"]) for row in delta["cases"]) == 14
            adapters[adapter] = {"control_cases": len(control["cases"]),
                                 "probe_cases": len(probe["cases"]), "probe_findings": probe["counts"]["FINDINGS"]}
        code, incomplete = _run(state, "test", "--fixture-set", "control")
        assert code == 3 and incomplete["counts"]["NOT_SCANNED"] == 1
        assert CANARY.encode() not in (state / "audit.sqlite3").read_bytes()
        assert not list(state.glob("behavior-*"))
        return {"verified": True, "isolation": enforced, "adapters": adapters, "vision_disabled_unobserved": 1,
                "tool_operations_executed": 0, "real_models_executed": 0}


if __name__ == "__main__":
    print(json.dumps(verify(), ensure_ascii=False, indent=2))

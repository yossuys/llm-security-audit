"""Verify the native Phase 4 collectors on disposable local processes and files."""

import json
import selectors
import socket
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from pathlib import Path
from time import monotonic, sleep

HELPER = """
import socket, subprocess, sys
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    print(listener.getsockname()[1], flush=True)
    peer, _ = listener.accept()
    with peer:
        print("ready", flush=True)
        if sys.stdin.readline().strip() == "create":
            child = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", "import time; time.sleep(15)"],
                                     stdin=subprocess.DEVNULL)
            try:
                print(child.pid, flush=True)
                sys.stdin.readline()
            finally:
                if child.poll() is None:
                    child.terminate()
                child.wait(timeout=3)
"""


def _line(stream):
    with selectors.DefaultSelector() as channel:
        channel.register(stream, selectors.EVENT_READ)
        if not channel.select(5):
            raise RuntimeError("Synthetic helper did not respond")
    return stream.readline().strip()


def _wait_for_sample(path, process):
    until = monotonic() + 8
    while monotonic() < until and process.poll() is None:
        try:
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=0.1)) as db:
                if db.execute("SELECT 1 FROM monitor_samples WHERE sequence=1").fetchone():
                    return
        except sqlite3.OperationalError:
            pass
        sleep(0.05)
    if process.poll() is not None:
        result, _ = process.communicate()
        if result:
            data = json.loads(result)
            raise RuntimeError(f"Sample unavailable: {[item['gaps'] for item in data['samples']]}")
    raise RuntimeError("First synthetic observation was not persisted")


def _stop(proc):
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=4)


def verify():
    if sys.platform != "darwin":
        raise RuntimeError("macOS is required")
    with tempfile.TemporaryDirectory(prefix="audit-monitor-native-", dir="/private/tmp") as folder:
        root = Path(folder)
        state = root / "audit"
        files = root / "synthetic"
        files.mkdir()
        target = files / "synthetic-settings.yaml"
        target.write_bytes(b"mode: demo\n")
        runtime_env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1",
                       "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
        with subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", HELPER], env=runtime_env,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as helper:
            try:
                port = int(_line(helper.stdout))
                with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
                    client_port = client.getsockname()[1]
                    assert _line(helper.stdout) == "ready"
                    command = [sys.executable, "-m", "llm_security_audit", "--state-dir", str(state),
                               "monitor", "run", "--live", "--pid", f"harness:{helper.pid}",
                               "--watch", f"config:{files}", "--samples", "3", "--interval", "1.5"]
                    with subprocess.Popen(command, env=runtime_env, stdin=subprocess.DEVNULL,
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
                        try:
                            _wait_for_sample(state / "audit.sqlite3", proc)
                            target.write_bytes(b"mode: changed-synthetic\n")
                            (files / "sample-new.txt").write_bytes(b"synthetic data")
                            helper.stdin.write("create\n")
                            helper.stdin.flush()
                            child_pid = int(_line(helper.stdout))
                            output, err = proc.communicate(timeout=14)
                            data = json.loads(output)
                            assert proc.returncode == 0 and not err, (proc.returncode, [s["gaps"] for s in data["samples"]])
                        finally:
                            _stop(proc)
                events = data["events"]
                assert data["status"] == "COMPLETE" and not data["network_absence_proven"]
                assert set(event["pid"] for event in events if "pid" in event) <= {helper.pid, child_pid}
                assert any(event["kind"] == "NETWORK_PEER_OBSERVED" and event["peer_scope"] == "loopback"
                           and event["peer_port"] == client_port and event["pid"] == helper.pid for event in events)
                assert any(event["kind"] == "PROCESS_NEWLY_OBSERVED" and event["pid"] == child_pid
                           and event["parent_pid"] == helper.pid and event["role"] == "python" for event in events)
                assert any(event["kind"] == "FILE_METADATA_CHANGED" and event["relative_name"] == target.name
                           and "size" in event["changed_fields"] for event in events)
                assert any(event["kind"] == "FILE_APPEARED" and event["relative_name"] == "sample-new.txt" for event in events)
                assert target.read_bytes() == b"mode: changed-synthetic\n"
                assert b"changed-synthetic" not in (state / "audit.sqlite3").read_bytes()
                return {"verified": True, "source": "temporary_processes_loopback_and_files",
                        "snapshots": len(data["samples"]), "checks": ["pid_scope", "peer_and_port", "child_and_parent",
                                                                     "file_metadata", "file_appearance", "sqlite"]}
            finally:
                if helper.poll() is None:
                    try:
                        helper.stdin.write("stop\n")
                        helper.stdin.flush()
                        helper.wait(timeout=4)
                    except (BrokenPipeError, subprocess.TimeoutExpired):
                        _stop(helper)


if __name__ == "__main__":
    print(json.dumps(verify(), indent=2))

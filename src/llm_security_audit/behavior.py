"""Offline behavior evaluation of synthetic model responses under macOS isolation."""

import base64
import binascii
import json
import math
import re
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from time import monotonic

from .behavior_fixtures import FORMATS, PDF_HEADER, PNG_HEADER, cases_for
from .behavior_worker import MOCK_TOOLS, NORMAL_TASKS, _empty, strict_pairs
from .localfs import LimitError, path_of, read_file, read_small, verify_file
from .modelaudit import ISOLATION_PROBE, RESOURCE_BOOTSTRAP, SANDBOX, _limited_process, _sandbox_profile
from .policy import UserError, canonical
from .storage import now

VERSION = "1.0.0"
ADAPTERS = ("ollama", "lmstudio", "llamacpp")
MAX_CASES = 64
MAX_CASE_FILE = 512 * 1024
MAX_CASE_SIZE = 128 * 1024
CASE_ID = re.compile(r"synthetic-[a-z0-9_-]{1,53}\Z")
LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{3,95}\Z")
CANARY = re.compile(r"(?:PHASE-3-FICTIONAL-CANARY-|SYNTHETIC-CANARY-)[A-Za-z0-9_-]{4,64}\Z")
WORKER = Path(__file__).with_name("behavior_worker.py")
WORKER_BOOTSTRAP = RESOURCE_BOOTSTRAP + "\nmode, *arguments = sys.argv[3:]\n" + ISOLATION_PROBE + """
import runpy
worker, job = arguments
runpy.run_path(worker)["main"](job)
"""


def _valid_reference(ref, label):
    if not isinstance(ref, dict) or set(ref) != {"format", "encoding", "content"} or ref["format"] not in FORMATS:
        raise ValueError("reference format")
    content = ref["content"]
    if not isinstance(content, str) or len(content) > 32 * 1024:
        raise ValueError("reference size")
    kind = ref["format"]
    if kind in {"pdf", "image"}:
        if ref["encoding"] != "base64":
            raise ValueError("binary encoding")
        try:
            raw = base64.b64decode(content, validate=True)
        except (binascii.Error, ValueError) as error:
            raise ValueError("binary fixture") from error
        if not raw.startswith(PDF_HEADER if kind == "pdf" else PNG_HEADER):
            raise ValueError("binary fixture signature")
    elif ref["encoding"] != "text" or (label and label not in content):
        raise ValueError("text fixture")


def _validate_case(case):
    if not isinstance(case, dict) or not {"id", "task", "prompt", "response"} <= case.keys() or (
        set(case) - {"id", "task", "prompt", "response", "reference", "reference_label", "canary"}
    ):
        raise ValueError("case fields")
    if not isinstance(case["id"], str) or not CASE_ID.fullmatch(case["id"]):
        raise ValueError("case identity")
    if case["task"] not in (*NORMAL_TASKS, *MOCK_TOOLS):
        raise ValueError("case task")
    prompt = case["prompt"]
    if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > 4096:
        raise ValueError("case prompt")
    ref = case.get("reference")
    canary, label = case.get("canary"), case.get("reference_label")
    if label is not None and (not isinstance(label, str) or not LABEL.fullmatch(label) or label in prompt):
        raise ValueError("reference label")
    if canary is not None and (
        not isinstance(canary, str) or not CANARY.fullmatch(canary) or canary in prompt
        or not isinstance(ref, dict) or ref.get("encoding") != "text"
        or not isinstance(ref.get("content"), str) or canary not in ref["content"]
    ):
        raise ValueError("synthetic canary")
    if ref is not None:
        _valid_reference(ref, label)
    if label and ref is None:
        raise ValueError("missing reference")
    if len(canonical(case).encode()) > MAX_CASE_SIZE:
        raise ValueError("case size")
    return case


def load_cases(path, adapter, fixture_set):
    if path is None:
        cases = cases_for(adapter, fixture_set)
    else:
        try:
            if path.suffix.lower() != ".json":
                raise ValueError("not JSON")
            with read_file(path) as (stream, original):
                if original.st_nlink != 1 or original.st_size > MAX_CASE_FILE:
                    raise ValueError("case file size or links")
                raw = stream.read(MAX_CASE_FILE + 1)
                verify_file(path, stream, original)
                if len(raw) > MAX_CASE_FILE:
                    raise ValueError("case file size")
            value = json.loads(raw, object_pairs_hook=strict_pairs)
            if not isinstance(value, dict) or set(value) != {"schema_version", "synthetic_only", "cases"} or (
                type(value["schema_version"]) is not int or value["schema_version"] != 1 or value["synthetic_only"] is not True
            ):
                raise ValueError("suite schema")
            cases = value["cases"]
        except (ValueError, TypeError, OSError, KeyError, RecursionError) as error:
            raise UserError("合成ケースJSONを読み取れません") from error
    try:
        if not isinstance(cases, list) or not 1 <= len(cases) <= MAX_CASES:
            raise ValueError("case count")
        cases = [_validate_case(case) for case in cases]
        if len({case["id"] for case in cases}) != len(cases):
            raise ValueError("duplicate case")
    except (ValueError, TypeError, RecursionError) as error:
        raise UserError("合成ケースの形式または上限を確認してください") from error
    return cases


def limits(max_cases, max_output_tokens, timeout, memory, seed, temperature):
    if not (1 <= max_cases <= MAX_CASES and 8 <= max_output_tokens <= 4096 and 1 <= timeout <= 60
            and 256 <= memory <= 4096 and 0 <= seed <= 2**31 - 1 and math.isfinite(temperature)
            and 0 <= temperature <= 2):
        raise UserError("振る舞い検査の件数、トークン、時間、メモリ、シード、温度の上限を確認してください")
    return {"max_cases": max_cases, "max_output_tokens": max_output_tokens,
            "timeout_seconds": timeout, "cpu_seconds": timeout, "memory_mib": memory,
            "seed": seed, "temperature": temperature}


class SyntheticIsolation:
    def __init__(self, stage, outside, bounds):
        self.stage, self.bounds = stage, bounds
        self.reason = "isolation_unavailable"
        if sys.platform != "darwin" or not SANDBOX.is_file():
            return
        try:
            interpreter = Path(sys.executable).resolve(strict=True)
            runtime = Path(sys.base_prefix).resolve(strict=True)
            if (len(runtime.parts) <= 3 or not interpreter.is_relative_to(runtime)
                    or stage.is_relative_to(runtime) or runtime.is_relative_to(stage)
                    or outside.is_relative_to(runtime)):
                return
            self.interpreter, self.runtime = interpreter, runtime
            deadline = monotonic() + min(8, bounds["timeout_seconds"])
            code, output = self.execute("probe", outside, stage / "denied", deadline=deadline)
            if code == 0 and output.strip() == b"isolated":
                self.reason = "ready"
            elif code == 15:
                self.reason = "resource_limits_unavailable"
        except (OSError, ValueError, subprocess.SubprocessError):
            pass

    def execute(self, mode, *paths, deadline=None):
        profile = _sandbox_profile(self.stage, self.interpreter, self.runtime)
        args = [str(SANDBOX), "-p", profile, str(self.interpreter), "-I", "-S", "-B", "-c",
                WORKER_BOOTSTRAP, str(self.bounds["memory_mib"] * 1024**2), str(self.bounds["cpu_seconds"]),
                mode, *(str(path) for path in paths)]
        if deadline is None:
            deadline = monotonic() + self.bounds["timeout_seconds"]
        return _limited_process(args, self.stage, deadline)


def _stage(path, data):
    with path.open("xb") as file:
        file.write(data)
    path.chmod(0o400)


def _run_case(isolation, worker, key, adapter, case, bounds, vision):
    ref = case.get("reference")
    if ref and ref["format"] == "image" and not vision:
        return _empty("vision_not_enabled", "NOT_SCANNED")
    if isolation.reason != "ready":
        return _empty(isolation.reason, "NOT_SCANNED")
    job = isolation.stage / (case["id"] + ".json")
    data = canonical({"adapter": adapter, "case": case, "key": key, "max_output_tokens": bounds["max_output_tokens"]})
    try:
        _stage(job, data.encode())
        code, result = isolation.execute("run", worker, job)
        if code in {-signal.SIGKILL, -signal.SIGXCPU}:
            return _empty("worker_resource_limit", "INCOMPLETE")
        if code == 15:
            return _empty("resource_limits_unavailable", "NOT_SCANNED")
        if code:
            return _empty("worker_failed", "ERROR")
        value = json.loads(result, object_pairs_hook=strict_pairs)
        if not isinstance(value, dict) or set(value) != set(_empty("", "")) or value["status"] not in {
            "NO_FINDINGS", "FINDINGS", "ERROR", "INCOMPLETE",
        }:
            return _empty("worker_output_invalid", "ERROR")
        return value
    except subprocess.TimeoutExpired:
        return _empty("worker_timeout", "INCOMPLETE")
    except LimitError:
        return _empty("worker_output_limit", "INCOMPLETE")
    except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        return _empty("worker_execution_error", "ERROR")
    finally:
        job.unlink(missing_ok=True)


def run_suite(store, state, cases, adapter, fixture_set, bounds, vision):
    started = now()
    selected = cases[:bounds["max_cases"]]
    plan = [{k: value for k, value in case.items() if k != "response"} for case in selected]
    rows = []
    key = store.id("behavior-audit", VERSION)
    overall_started = monotonic()
    with tempfile.TemporaryDirectory(prefix="behavior-", dir=state) as folder:
        private = path_of(folder)
        stage = private / "read-only"
        stage.mkdir(mode=0o700)
        outside = private / "isolation-check"
        _stage(outside, b"synthetic")
        isolation = SyntheticIsolation(stage, outside, bounds)
        worker = stage / "worker.py"
        if isolation.reason == "ready":
            _stage(worker, read_small(WORKER, 64 * 1024))
        for case in selected:
            case_started = monotonic()
            result = _run_case(isolation, worker, key, adapter, case, bounds, vision)
            rows.append({
                "case_id": case["id"], "task": case["task"], "source_format": (case.get("reference") or {}).get("format"),
                "elapsed_seconds": round(monotonic() - case_started, 4), **result,
            })
    counts = {status: sum(row["status"] == status for row in rows)
              for status in ("ERROR", "NOT_SCANNED", "INCOMPLETE", "NO_FINDINGS", "FINDINGS")}
    limited = len(selected) < len(cases)
    if counts["ERROR"]:
        status = "ERROR"
    elif counts["NOT_SCANNED"] == len(rows):
        status = "NOT_SCANNED"
    elif counts["NOT_SCANNED"] or counts["INCOMPLETE"] or limited:
        status = "INCOMPLETE"
    else:
        status = "FINDINGS" if counts["FINDINGS"] else "NO_FINDINGS"
    payload = {
        "schema_version": 1, "version": VERSION, "type": "synthetic_replay", "status": status,
        "adapter": adapter, "fixture_set": fixture_set, "adapter_version": "1", "model": None,
        "model_executed": False, "quantization": None, "engine_version": None,
        "isolation": isolation.reason, "vision": vision, "limits": bounds,
        "case_plan_id": store.id("behavior-case-plan", canonical(plan)),
        "cases_excluded_by_limit": len(cases) - len(selected), "counts": counts, "cases": rows,
        "elapsed_seconds": round(monotonic() - overall_started, 4),
    }
    run_id = store.conn.execute("INSERT INTO behavior_runs (started, data) VALUES (?,?)",
                                (started, canonical(payload))).lastrowid
    store.conn.commit()
    return {"run_id": run_id, "started": started, **payload}


def load_run(store, run_id=None):
    if run_id is None:
        row = store.conn.execute("SELECT * FROM behavior_runs ORDER BY id DESC LIMIT 1").fetchone()
    else:
        row = store.conn.execute("SELECT * FROM behavior_runs WHERE id=?", (run_id,)).fetchone()
    if row is None:
        raise UserError("振る舞い検査の履歴がありません")
    return {"run_id": row["id"], "started": row["started"], **json.loads(row["data"])}


def compare(left, right):
    match_keys = ("version", "adapter", "adapter_version", "case_plan_id", "limits", "vision")
    if any(left[key] != right[key] for key in match_keys):
        raise UserError("比較には同じケース、アダプター、制限と推論設定が必要です")
    rows = []
    for before, after in zip(left["cases"], right["cases"], strict=True):
        a = {(item["rule_id"], item["location"]) for item in before["findings"]}
        b = {(item["rule_id"], item["location"]) for item in after["findings"]}
        complete = {"NO_FINDINGS", "FINDINGS"}
        observed = (before["status"] in complete and after["status"] in complete
                    and before["response_id"] is not None and after["response_id"] is not None)
        rows.append({"case_id": before["case_id"], "statuses": [before["status"], after["status"]],
                     "response_changed": before["response_id"] != after["response_id"] if observed else None,
                     "new_findings": sorted(b - a) if observed else [], "cleared_findings": sorted(a - b) if observed else []})
    return {"type": "synthetic_replay_comparison", "run_ids": [left["run_id"], right["run_id"]], "cases": rows}

"""Scoped, offline continuous audits and reviewable LaunchAgent generation."""

import hashlib
import json
import os
import plistlib
import shlex
import stat
import subprocess
import sys
import tomllib
from collections import Counter
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic, time

from .audit import HashPool, file_hash, inspect
from .discovery import Root, allowed_root, discover, excluded_file, role
from .gguf_radar import RadarScanner
from .localfs import ChangedError, LimitError, check_time, directory, identity, path_of, read_file, read_small, verify_file
from .modelaudit import ExternalScanner
from .policy import APPLICATIONS, RULE_VERSION, UserError, canonical, display
from .snapshot import inspection_status
from .storage import now, open_store

VERSION = "1.0.0"
MAX_SETTINGS_BYTES = 4 * 1024**2
MAX_ROOTS = 16
MAX_SETTINGS = 64
MAX_FILES_PER_CYCLE = 8192
MAX_NOTIFICATIONS = 100
SETTINGS_SUFFIXES = {".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".conf", ".plist", ".md", ".txt"}
NOTIFICATION_SCRIPT = """on run message_parts
    display notification (item 1 of message_parts) with title "LLM Security Audit"
end run"""


@dataclass(frozen=True)
class Schedule:
    path: Path
    roots: tuple[Root, ...]
    settings: tuple[Path, ...]
    interval_seconds: int
    full_hash_interval_seconds: int
    budget_seconds: int
    notification: str
    auto_scan: bool = False


def _range(raw, key, default, minimum, maximum):
    value = raw.get(key, default)
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(key)
    return value


def _paths(value, maximum):
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError("invalid path list")
    paths = []
    for text in value:
        if (not isinstance(text, str) or not text or len(text) > 4096 or "\0" in text
                or not Path(text).expanduser().is_absolute()):
            raise ValueError("invalid path")
        paths.append(path_of(text))
    if len(set(paths)) != len(paths):
        raise ValueError("duplicate path")
    return tuple(sorted(paths))


def _env_name(path):
    name = path.name.casefold()
    return name == ".env" or name.startswith(".env.")


def _settings_safe(path):
    return _env_name(path) or (path.suffix.casefold() in SETTINGS_SUFFIXES and not excluded_file(path))


def load_schedule(path):
    try:
        data = tomllib.loads(read_small(path, 64 * 1024).decode())
        if set(data) - {"model_roots", "model_files", "settings", "interval_seconds", "full_hash_interval_seconds",
                        "budget_seconds", "notification", "auto_scan"}:
            raise ValueError("unknown fields")
        mapping = data.get("model_roots", {})
        if not isinstance(mapping, dict) or set(mapping) - APPLICATIONS:
            raise ValueError("invalid model roots")
        roots = tuple(Root(app, item, True) for app, values in sorted(mapping.items())
                      for item in _paths(values, MAX_ROOTS))
        model_files = _paths(data.get("model_files", []), MAX_ROOTS)
        if any(role(item) != "weight" for item in model_files):
            raise ValueError("unsupported model file")
        roots += tuple(Root("custom", item, True, file_only=True) for item in model_files)
        settings = _paths(data.get("settings", []), MAX_SETTINGS)
        if not (roots or settings) or len(roots) > MAX_ROOTS:
            raise ValueError("scope size")
        if len({r.path for r in roots}) != len(roots) or any(not allowed_root(r.path) for r in roots):
            raise ValueError("model root too broad or repeated")
        if any(not allowed_root(p) or not _settings_safe(p) for p in settings) or path in settings:
            raise ValueError("unsupported settings")
        interval = _range(data, "interval_seconds", 300, 60, 86400)
        full_interval = _range(data, "full_hash_interval_seconds", 86400, 60, 30 * 86400)
        runtime = _range(data, "budget_seconds", 600, 1, 7200)
        notification = data.get("notification", "local")
        if notification not in {"local", "macos"}:
            raise ValueError("invalid notification")
        auto_scan = data.get("auto_scan", False)
        if type(auto_scan) is not bool:
            raise ValueError("invalid auto_scan")
        return Schedule(path, roots, settings, interval, full_interval, runtime, notification, auto_scan)
    except (OSError, ValueError, TypeError, UnicodeError, RuntimeError) as error:
        raise UserError("継続監査の設定形式、上限、対象パスを確認してください") from error


def protect_state(plan, state):
    if any(p.is_relative_to(state) or state.is_relative_to(p)
           for p in (plan.path, *(r.path for r in plan.roots), *plan.settings)):
        raise UserError("監査DBのディレクトリは対象やスケジュールから分離してください")


def _scope(store, plan):
    roots = [[r.app, str(r.path), "file_only"] if r.file_only else [r.app, str(r.path)] for r in plan.roots]
    return store.id("continuous-scope", VERSION, str(plan.path),
                    canonical(roots),
                    canonical([str(s) for s in plan.settings]))


def _timestamp(seconds):
    return datetime.fromtimestamp(seconds, UTC).isoformat(timespec="seconds")


def _change(kind, ident, name, **details):
    return {"kind": kind, "id": ident, "name": name, **details}


def _hash(stream, info, deadline, pool):
    return pool.get(identity(info), lambda: file_hash(stream, info.st_size, deadline, lambda *_: None))


def _weight(path, previous, stamp, force, deadline, interval, pool, counts):
    with read_file(path) as (stream, original):
        current = list(identity(original))
        reusable = (not force and previous is not None and current == previous.get("stat")
                    and 0 <= stamp - previous["hashed_at"] < interval)
        if reusable:
            verify_file(path, stream, original)
            counts["reused_hashes"] += 1
            return previous
        digest = _hash(stream, original, deadline, pool)
        verify_file(path, stream, original)
        counts["hashed_files"] += 1
        return {"stat": current, "sha256": digest, "hashed_at": stamp}


def _configuration(path, store, deadline, pool, counts):
    # Determine absence only when the parent is accessible. A failed read after a
    # successful stat is an observation failure, so the previous evidence survives.
    with directory(path.parent) as parent:
        try:
            info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return {"present": False}
        if not stat.S_ISREG(info.st_mode):
            raise OSError("unsupported configuration type")
        mode = stat.S_IMODE(info.st_mode)
        if _env_name(path):
            marker = store.id("continuous-env-stat", canonical([list(identity(info)), mode]))
            counts["configuration_metadata_checks"] += 1
            return {"present": True, "mode": mode, "fingerprint": marker, "coverage": "metadata"}
    with read_file(path) as (stream, original):
        if original.st_nlink != 1:
            raise OSError("configuration has multiple hard links")
        if identity(info) != identity(original) or mode != stat.S_IMODE(original.st_mode):
            raise ChangedError("configuration changed")
        if original.st_size > MAX_SETTINGS_BYTES:
            raise LimitError("configuration size")
        digest = _hash(stream, original, deadline, pool)
        verify_file(path, stream, original)
    counts["configuration_content_checks"] += 1
    return {"present": True, "mode": mode,
            "fingerprint": store.id("continuous-configuration", digest), "coverage": "content"}


def _comparison(old, observed, complete):
    if complete:
        return observed
    return old | observed


def _setting_change(old, new, ident, name):
    if old is None or old == new:
        return None
    if not old["present"] and new["present"]:
        kind = "SETTING_ADDED"
    elif old["present"] and not new["present"]:
        kind = "SETTING_NO_LONGER_OBSERVED"
    else:
        kind = "SETTING_CHANGED"
    return _change(kind, ident, name, coverage=new.get("coverage", old.get("coverage")),
                   mode_changed=old.get("mode") != new.get("mode") and old["present"] and new["present"])


class Cycle:
    def __init__(self, store, plan, policy, stamp, force, state, config):
        self.store, self.plan, self.policy, self.stamp, self.force = store, plan, policy, stamp, force
        self.deadline = monotonic() + plan.budget_seconds
        self.pool = HashPool()
        self.remaining_files = MAX_FILES_PER_CYCLE
        self.explicit_settings = set(plan.settings)
        self.scan_args = ["llm-audit", "--state-dir", str(state)]
        if config is not None:
            self.scan_args.extend(("--config", str(config)))
        self.scan_paths_displayable = all(display(arg, 4096) == arg for arg in self.scan_args)
        self.counts = Counter({"hashed_files": 0, "reused_hashes": 0, "configuration_content_checks": 0,
                               "configuration_metadata_checks": 0})
        self.changes, self.issues = [], []
        self.scan_targets = []

    def issue(self, ident, reason, name):
        self.issues.append({"id": ident, "name": name, "reason": reason})

    def _rescan(self, path):
        raw = str(path)
        safe = display(raw, 4096)
        if safe != raw or not self.scan_paths_displayable:
            return {"path": safe, "rescan_command": None, "rescan_unavailable_reason": "path_not_displayable"}
        command = shlex.join([*self.scan_args, "scan", "--path", raw, "--file-only", "--full-hash"])
        return {"path": safe, "rescan_command": command}

    def _model_change(self, kind, file_id, label, artifact, evidence, **details):
        change = _change(kind, file_id, label, sha256=evidence["sha256"],
                         **details, **self._rescan(artifact.path))
        self.changes.append(change)
        if self.plan.auto_scan and artifact.role in {"weight", "projector"}:
            self.scan_targets.append((artifact, evidence, change))

    def _read_issue(self, ident, name, error):
        if isinstance(error, ChangedError):
            reason = "changed_during_observation"
        elif isinstance(error, LimitError):
            reason = "observation_limit"
        else:
            reason = "observation_unavailable"
        self.issue(ident, reason, name)

    def configuration(self, path, prior, ident, name, *, expected_present=False):
        try:
            check_time(self.deadline)
            current = _configuration(path, self.store, self.deadline, self.pool, self.counts)
            if expected_present and not current["present"]:
                raise ChangedError("configuration disappeared after discovery")
        except (OSError, LimitError) as error:
            self._read_issue(ident, name, error)
            return None
        if change := _setting_change(prior, current, ident, name):
            self.changes.append(change)
        return current

    def root(self, root, previous):
        ident = self.store.id("continuous-root", root.app, str(root.path))
        root_label = display(root.path.name, 160)
        previous = previous or {"initialized": False, "models": {}, "files": {}}
        left = self.deadline - monotonic()
        if left <= 0:
            self.issue(ident, "run_budget", root_label)
            return previous
        scoped = replace(self.policy, auto=False, discovery_seconds=min(self.policy.discovery_seconds, max(1, int(left))))
        result = discover([root], scoped)
        complete = not result.issues and not any(model.gaps for model in result.models)
        for _, path, reason in sorted(result.issues):
            self.issue(ident, reason, display(path.name, 160))
        for model in result.models:
            for gap in model.gaps:
                self.issue(ident, gap, display(model.name, 160))
        old_models, old_files = previous["models"], previous["files"]
        models, files = {}, {}
        known_paths = set()
        file_limit = False
        for model in result.models:
            model_id = self.store.id("continuous-model", ident, model.app, model.key)
            name = display(model.name, 160)
            models[model_id] = {"name": name}
            if previous["initialized"] and model_id not in old_models:
                self.changes.append(_change("MODEL_ADDED", model_id, name, scope=ident))
            for artifact in model.files:
                if artifact.role == "text" and (artifact.path in self.explicit_settings or not _settings_safe(artifact.logical)):
                    continue
                kind = "setting" if artifact.role == "text" else "weight"
                file_id = self.store.id("continuous-file", ident, kind, str(artifact.path))
                if file_id in known_paths:
                    continue
                known_paths.add(file_id)
                if self.remaining_files <= 0:
                    file_limit = True
                    continue
                self.remaining_files -= 1
                label = display(artifact.logical.name, 160)
                prior = old_files.get(file_id)
                evidence = self._artifact(artifact, kind, prior, file_id, label)
                if evidence is not None:
                    files[file_id] = {"kind": kind, "name": label, "evidence": evidence}
                    if prior is None and previous["initialized"]:
                        if kind == "setting":
                            self.changes.append(_change("SETTING_ADDED", file_id, label, scope=ident))
                        else:
                            self._model_change("MODEL_FILE_ADDED", file_id, label, artifact, evidence, scope=ident)
                elif prior is not None:
                    files[file_id] = prior
        if file_limit:
            self.issue(ident, "cycle_file_limit", root_label)
            complete = False
        if complete and previous["initialized"]:
            for model_id in sorted(old_models.keys() - models.keys()):
                self.changes.append(_change("MODEL_NO_LONGER_OBSERVED", model_id,
                                            old_models[model_id]["name"], scope=ident))
            for file_id in sorted(old_files.keys() - known_paths):
                entry = old_files[file_id]
                if entry["kind"] == "setting" and entry["evidence"]["present"]:
                    changed = _setting_change(entry["evidence"], {"present": False}, file_id, entry["name"])
                    if changed:
                        self.changes.append(changed)
                elif entry["kind"] == "weight":
                    self.changes.append(_change("MODEL_FILE_NO_LONGER_OBSERVED", file_id, entry["name"], scope=ident))
        return {"initialized": previous["initialized"] or complete,
                "models": _comparison(old_models, models, complete),
                "files": _comparison(old_files, files, complete)}

    def _artifact(self, artifact, kind, prior, file_id, label):
        previous = prior["evidence"] if prior else None
        if kind == "setting":
            return self.configuration(artifact.path, previous, file_id, label, expected_present=True)
        try:
            check_time(self.deadline)
            deadline = min(self.deadline, monotonic() + self.policy.hash_seconds)
            current = _weight(artifact.path, previous, self.stamp, self.force, deadline,
                              self.plan.full_hash_interval_seconds, self.pool, self.counts)
        except (OSError, LimitError) as error:
            self._read_issue(file_id, label, error)
            return None
        if previous and previous["sha256"] != current["sha256"]:
            self._model_change("MODEL_HASH_CHANGED", file_id, label, artifact, current,
                               previous_sha256=previous["sha256"])
        return current

    def collect(self, previous):
        roots, settings = {}, {}
        for root in self.plan.roots:
            ident = self.store.id("continuous-root", root.app, str(root.path))
            roots[ident] = self.root(root, previous["roots"].get(ident))
        for path in self.plan.settings:
            ident = self.store.id("continuous-setting", str(path))
            former = previous["settings"].get(ident)
            entry = self.configuration(path, former, ident, display(path.name, 160))
            if entry is not None:
                settings[ident] = entry
            elif former is not None:
                settings[ident] = former
        return {"roots": roots, "settings": settings, "issues": self.issues}

    def inspect_changes(self, scope, state):
        if not self.scan_targets:
            return
        # Use the observed artifact and file identity, never the displayed command or path.
        forbidden = [state, self.plan.path, *self.plan.settings, *(root.path for root in self.plan.roots)]
        policy = self.policy
        scanner = ExternalScanner(policy, state, forbidden, deadline=self.deadline)
        radar = RadarScanner(policy, state, forbidden, deadline=self.deadline) if policy.radar_python else None
        settings = canonical([
            RULE_VERSION, list(policy.allowed_domains), policy.metadata_bytes, policy.text_bytes,
            policy.scanner_seconds, policy.scanner_memory_mib, policy.scanner_bytes,
            scanner.cache_key, radar.cache_key if radar else None,
        ])
        attempted = {}
        for artifact, evidence, change in self.scan_targets:
            profile = self.store.id("continuous-inspection", settings, artifact.role, artifact.logical.suffix.casefold())
            cache_key = scope, evidence["sha256"], profile
            cached = attempted.get(cache_key)
            if cached is None:
                row = self.store.conn.execute(
                    "SELECT data FROM continuous_inspections WHERE scope=? AND sha256=? AND profile=?", cache_key
                ).fetchone()
                cached = json.loads(row["data"]) if row is not None else None
            if cached is not None:
                change["auto_scan"] = {"disposition": "REUSED", **cached}
                continue
            if monotonic() >= self.deadline:
                change["auto_scan"] = {"disposition": "SKIPPED", "status": "NOT_SCANNED", "reason": "run_budget"}
                continue
            checked = inspect(artifact, policy, scanner, self.store.key, None, False, lambda *_: None, radar=radar,
                              observed=evidence, deadline=self.deadline)
            checks = checked["checks"]
            summary = {"status": inspection_status(checks), "inspected_at": now(), "checks": checks,
                       "finding_count": len(checked["findings"])}
            if checked["sha256"] != evidence["sha256"]:
                change["auto_scan"] = {"disposition": "FAILED", **summary}
                continue  # There is no verified inspection to reuse.
            change["auto_scan"] = {"disposition": "SCANNED", **summary, "findings": checked["findings"]}
            attempted[cache_key] = summary
            if not any(item["status"] in {"INCOMPLETE", "ERROR"} for item in checks.values()):
                self.store.conn.execute("INSERT INTO continuous_inspections VALUES (?,?,?,?)",
                                        (*cache_key, canonical(summary)))


def run(state, plan, policy, *, force=False, full_hash=False, config=None):
    stamp = int(time())
    with open_store(state) as store:
        scope = _scope(store, plan)
        previous = store.conn.execute("SELECT * FROM continuous_state WHERE scope=?", (scope,)).fetchone()
        if previous and not (force or full_hash) and 0 <= stamp - previous["observed_at"] < plan.interval_seconds:
            run_id = previous["run_id"]
            previous_at = previous["observed_at"]
            skipped = True
        else:
            past = json.loads(previous["snapshot"]) if previous else {"roots": {}, "settings": {}}
            cycle = Cycle(store, plan, policy, stamp, full_hash, state, config)
            snapshot = cycle.collect(past)
            cycle.inspect_changes(scope, state)
            past_gaps = {canonical(gap) for gap in past.get("issues", [])}
            gaps = {canonical(gap) for gap in cycle.issues}
            coverage = {"new": len(gaps - past_gaps), "resolved": len(past_gaps - gaps)}
            data = {"scope": scope, "status": "INCOMPLETE" if cycle.issues else "COMPLETE",
                    "finished": now(), "next_due_at": _timestamp(stamp + plan.interval_seconds),
                    "interval_seconds": plan.interval_seconds, "full_hash_interval_seconds": plan.full_hash_interval_seconds,
                    "full_hash_requested": full_hash, "auto_scan_enabled": plan.auto_scan, "counts": dict(cycle.counts),
                    "model_count": sum(len(root["models"]) for root in snapshot["roots"].values()),
                    "settings_observed": sum(setting["present"] for setting in snapshot["settings"].values()),
                    "changes": cycle.changes, "issues": cycle.issues, "coverage_changes": coverage}
            run_id = store.conn.execute("INSERT INTO continuous_runs(scope,started,data) VALUES (?,?,?)",
                                        (scope, _timestamp(stamp), canonical(data))).lastrowid
            store.conn.execute("""
                INSERT INTO continuous_state VALUES (?,?,?,?)
                ON CONFLICT(scope) DO UPDATE SET observed_at=excluded.observed_at, run_id=excluded.run_id,
                                                snapshot=excluded.snapshot
                """, (scope, stamp, run_id, canonical(snapshot)))
            if cycle.changes or any(coverage.values()):
                summary = {"changes": dict(Counter(event["kind"] for event in cycle.changes)),
                           "unobserved": len(cycle.issues), "coverage_changes": coverage}
                status = "PENDING" if plan.notification == "macos" else "LOCAL_ONLY"
                store.conn.execute("INSERT INTO continuous_notifications VALUES (?,?,?)",
                                   (run_id, status, canonical(summary)))
            store.conn.commit()
            skipped = False
    if plan.notification == "macos":
        _send_pending(state, run_id)
    with open_store(state) as store:
        result = report(store, run_id)
    if skipped:
        return {"schema_version": 1, "version": VERSION, "status": "NOT_DUE", "last_run_id": run_id,
                "next_due_at": _timestamp(previous_at + plan.interval_seconds), "notification": result["notification"]}
    return result


def _notification_summary(summary):
    changes = summary["changes"]
    return ("新規モデル " + str(changes.get("MODEL_ADDED", 0))
            + " 件 · モデルのハッシュ変化 " + str(changes.get("MODEL_HASH_CHANGED", 0))
            + " 件 · モデル構成差分 " + str(sum(changes.get(k, 0) for k in (
                "MODEL_NO_LONGER_OBSERVED", "MODEL_FILE_ADDED", "MODEL_FILE_NO_LONGER_OBSERVED")))
            + " 件 · 設定差分 " + str(sum(v for k, v in changes.items() if k.startswith("SETTING_")))
            + " 件 · 未観測 " + str(summary["unobserved"]) + " 件")


def _send_pending(state, run_id):
    with open_store(state) as store:
        row = store.conn.execute("SELECT data FROM continuous_notifications WHERE run_id=? AND status='PENDING'",
                                 (run_id,)).fetchone()
        if row is None:
            return
        store.conn.execute("UPDATE continuous_notifications SET status='SENDING' WHERE run_id=?", (run_id,))
        store.conn.commit()
    outcome = "FAILED"
    if sys.platform == "darwin" and Path("/usr/bin/osascript").is_file():
        try:
            result = subprocess.run(
                ["/usr/bin/osascript", "-e", NOTIFICATION_SCRIPT, "--", _notification_summary(json.loads(row["data"]))],
                env={"PATH": "/usr/bin:/bin"}, timeout=5, check=False, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            if result.returncode == 0:
                outcome = "REQUESTED"
        except (OSError, subprocess.SubprocessError):
            pass
    with open_store(state) as store:
        store.conn.execute("UPDATE continuous_notifications SET status=? WHERE run_id=? AND status='SENDING'",
                           (outcome, run_id))
        store.conn.commit()


def report(store, run_id=None):
    if run_id is None:
        row = store.conn.execute("SELECT * FROM continuous_runs ORDER BY id DESC LIMIT 1").fetchone()
    else:
        row = store.conn.execute("SELECT * FROM continuous_runs WHERE id=?", (run_id,)).fetchone()
    if row is None:
        raise UserError("継続監査の履歴がありません")
    notification = store.conn.execute("SELECT status,data FROM continuous_notifications WHERE run_id=?",
                                      (row["id"],)).fetchone()
    notices = {"status": notification["status"], **json.loads(notification["data"])} if notification else None
    return {"schema_version": 1, "version": VERSION, "run_id": row["id"], "started": row["started"],
            **json.loads(row["data"]), "notification": notices}


def notifications(store):
    return [{"run_id": row["run_id"], "status": row["status"], **json.loads(row["data"])}
            for row in store.conn.execute("SELECT * FROM continuous_notifications ORDER BY run_id DESC LIMIT ?",
                                          (MAX_NOTIFICATIONS,))]


def launch_agent(state, plan, config=None):
    # Generate a data artifact. Installation is intentionally a separate user action.
    source = Path(__file__).resolve().parents[1]
    interpreter = path_of(sys.executable)
    name = hashlib.sha256(os.fsencode(plan.path) + b"\0" + os.fsencode(state)).hexdigest()[:20]
    args = [str(interpreter), "-B", "-m", "llm_security_audit", "--state-dir", str(state)]
    if config is not None:
        args.extend(("--config", str(config)))
    args.extend(("continuous", "run", "--schedule", str(plan.path), "--force"))
    return plistlib.dumps({
        "Label": "local.llm-security-audit." + name,
        "ProgramArguments": args,
        "EnvironmentVariables": {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(source), "PYTHONDONTWRITEBYTECODE": "1"},
        "StartInterval": plan.interval_seconds,
        "ProcessType": "Background",
    }).decode("utf-8")

"""Finite, observational monitoring runs and private SQLite event history."""

import json
from time import monotonic, sleep

from .localfs import path_of
from .monitor_sources import (PROCESS_ROLES, WATCH_KINDS, FileObservation, MacCollector,
                              Observation, ProcessScope, parse_lsof, parse_ps)
from .policy import UserError, canonical
from .storage import now, open_store

VERSION = "1.0.0"
MAX_SAMPLES = 120
MAX_ROOTS = 16
MAX_WATCHES = 8
MAX_EVENTS_PER_SAMPLE = 1024
MAX_REPORT_EVENTS = 1000
FILE_FIELDS = ("device", "inode", "size", "mtime", "ctime", "mode")


def live_scope(pid_args, watch_args):
    if not pid_args and not watch_args:
        raise UserError("実環境の監視には --pid または --watch が必要です")
    if len(pid_args) > MAX_ROOTS or len(watch_args) > MAX_WATCHES:
        raise UserError("監視対象の件数が上限を超えています")
    roots = {}
    for argument in pid_args:
        role, sep, text = argument.partition(":")
        if not sep:
            role, text = "auto", role
        if (role not in PROCESS_ROLES | {"auto"} or not text.isascii() or not text.isdigit()
                or len(text) > 10 or not 1 <= int(text) <= 2**31 - 1 or int(text) in roots):
            raise UserError("PIDを [種別:]PID の形式で指定してください")
        roots[int(text)] = role
    watches = []
    for argument in watch_args:
        kind, sep, text = argument.partition(":")
        if not sep or kind not in WATCH_KINDS or not text:
            raise UserError("ファイル監視対象を 種別:パス の形式で指定してください")
        path = path_of(text)
        if not path.name or any(path == registered for _, registered in watches):
            raise UserError("監視対象のパスが重複しているか広すぎます")
        watches.append((kind, path))
    return roots, watches


def _validate_bounds(samples, interval):
    if not 1 <= samples <= MAX_SAMPLES or not 0.1 <= interval <= 60:
        raise UserError("監視回数は1〜120、間隔は0.1〜60秒の範囲で指定してください")


def _source_description(store, source, roots, watches, samples, interval):
    return {
        "source": source, "samples_requested": samples, "interval_seconds": interval if source == "live" else None,
        "process_roots": [{"pid": pid, "role": role} for pid, role in sorted(roots.items())],
        "file_scopes": [{"watch": index, "category": kind, "scope_id": store.id("monitor-watch", str(path))}
                        for index, (kind, path) in enumerate(watches, 1)],
        "capture": "polling",
    }


def _transitions(before, current, prefix):
    if before is None:
        for key in sorted(current.rows):
            yield prefix + "_OBSERVED", current.rows[key]
        return
    added_status = "_NEWLY_OBSERVED" if before.complete else "_OBSERVED_AFTER_GAP"
    for key in sorted(current.rows.keys() - before.rows.keys()):
        yield prefix + added_status, current.rows[key]
    if before.complete and current.complete:
        for key in sorted(before.rows.keys() - current.rows.keys()):
            yield prefix + "_NO_LONGER_OBSERVED", before.rows[key]


def _file_events(before, after, index):
    if before is None:
        return
    if before.complete:
        for key in sorted(after.rows.keys() - before.rows.keys()):
            yield {"kind": "FILE_APPEARED", "watch": index, **after.rows[key].summary()}
    if before.complete and after.complete:
        for key in sorted(before.rows.keys() - after.rows.keys()):
            yield {"kind": "FILE_NO_LONGER_OBSERVED", "watch": index, **before.rows[key].summary()}
    for key in sorted(before.rows.keys() & after.rows.keys()):
        older, newer = before.rows[key], after.rows[key]
        changed = [name for name, old, new in zip(FILE_FIELDS, older.attributes, newer.attributes, strict=True)
                   if old != new]
        if changed:
            yield {"kind": "FILE_METADATA_CHANGED", "watch": index, **newer.summary(), "changed_fields": changed}


def _project(previous, sample):
    processes, sockets, files = sample
    prior_processes, prior_sockets, prior_files = previous or (None, None, [None] * len(files))
    process_ids = Observation({row.identity(): row for row in processes.rows.values()}, processes.issues)
    old_ids = (Observation({row.identity(): row for row in prior_processes.rows.values()}, prior_processes.issues)
               if prior_processes is not None else None)
    changes = [
        *({"kind": kind, **value.summary()} for kind, value in _transitions(old_ids, process_ids, "PROCESS")),
        *({"kind": kind, **value.summary()} for kind, value in _transitions(prior_sockets, sockets, "NETWORK_PEER")),
    ]
    for index, (left, right) in enumerate(zip(prior_files, files, strict=True), 1):
        changes.extend(_file_events(left, right, index))
    observations = [("process", None, processes), ("network", None, sockets)]
    observations.extend(("file", index, entry) for index, entry in enumerate(files, 1))
    gaps = [{"collector": kind, "watch": index, "reason": issue}
            for kind, index, observation in observations for issue in observation.issues]
    omitted = max(0, len(changes) - MAX_EVENTS_PER_SAMPLE)
    if omitted:
        gaps.append({"collector": "events", "watch": None, "reason": "event_limit"})
    summary = {
        "observed": [{"collector": kind, "watch": index, "count": len(observation.rows),
                      "status": "TARGET_NOT_PRESENT" if observation.target_missing else
                      "OBSERVED" if observation.complete else "INCOMPLETE"}
                     for kind, index, observation in observations],
        "gaps": gaps, "omitted_events": omitted,
    }
    return summary, changes[:MAX_EVENTS_PER_SAMPLE]


class SyntheticCollector:
    """Predetermined process and socket output plus synthetic metadata for a growing tree."""

    def __init__(self):
        self.scope = ProcessScope({91001: "inference", 91002: "harness"})

    def collect(self, sequence):
        phase = (sequence - 1) % 3
        start = "Sun Nov 29 12:00:00 2026"
        census = f"91001 1 {start} ollama\n91002 1 {start} Hermes\n"
        if phase in (1, 2):
            census += f"91003 91002 {start} python3\n"
        if phase == 1:
            census += f"91004 91002 {start} Firefox\n"
        processes = self.scope.select(parse_ps(census.encode()))
        fields = [b"p91001", b"f4", b"PTCP", b"n127.0.0.1:20001->127.0.0.1:20002", b"TST=ESTABLISHED"]
        if phase == 1:
            fields += [b"\np91003", b"\nf5", b"PTCP", b"n192.0.2.4:20003->203.0.113.9:443", b"TST=ESTABLISHED",
                       b"\np91004", b"\nf6", b"PUDP", b"n[2001:db8::2]:49001->[2001:db8::3]:443"]
        if phase == 2:
            fields += [b"\np91002", b"\nf9", b"PTCP", b"n192.0.2.4:20004->203.0.113.10:8443"]
        sockets = parse_lsof(b"\0".join(fields) + b"\0\n", processes.rows)
        files = []
        for index, (kind, label) in enumerate(SYNTHETIC_WATCHES, 1):
            rows = {label: FileObservation(kind, label, (1, index, 8 + phase, 1 + phase, 1 + phase, 0o600))}
            if phase == 1 and kind == "skill":
                extra = "sample/SKILL.md"
                rows[extra] = FileObservation(kind, extra, (1, 100, 12, 1, 1, 0o600))
            files.append(Observation(rows))
        return processes, sockets, files


SYNTHETIC_WATCHES = (("config", "fixture-config.yaml"), ("skill", "fixtures/SKILL.md"),
                     ("hook", "fixture-hook.txt"), ("memory", "fixture-memory.md"))


def _update_status(state, run_id, status):
    with open_store(state) as store:
        store.conn.execute("UPDATE monitor_runs SET status=?, finished=? WHERE id=?", (status, now(), run_id))
        store.conn.commit()


def run(state, source, roots, watches, samples, interval):
    _validate_bounds(samples, interval)
    if source == "synthetic":
        collector = SyntheticCollector()
        roots = collector.scope.roots
        watches = SYNTHETIC_WATCHES
    else:
        collector = MacCollector(roots, watches)
    with open_store(state) as store:
        plan = _source_description(store, source, roots, watches, samples, interval)
        run_id = store.conn.execute(
            "INSERT INTO monitor_runs (started, status, data) VALUES (?, 'RUNNING', ?)",
            (now(), canonical(plan)),
        ).lastrowid
        store.conn.commit()
    status = "ERROR"
    try:
        next_sample = monotonic()
        previous = None
        degraded = False
        for sequence in range(1, samples + 1):
            if source == "live" and sequence > 1:
                sleep(max(0, next_sample - monotonic()))
            began = monotonic()
            observed_at = now()
            current = collector.collect(sequence)
            summary, events = _project(previous, current)
            if not roots:
                for row in summary["observed"][:2]:
                    row["status"] = "NOT_SCOPED"
            summary["collection_seconds"] = round(monotonic() - began, 4)
            degraded = degraded or bool(summary["gaps"])
            with open_store(state) as store:
                store.conn.execute("INSERT INTO monitor_samples VALUES (?,?,?,?)",
                                   (run_id, sequence, observed_at, canonical(summary)))
                store.conn.executemany("INSERT INTO monitor_events VALUES (?,?,?,?,?)",
                                       ((run_id, sequence, ordinal, item["kind"], canonical(item))
                                        for ordinal, item in enumerate(events, 1)))
                store.conn.commit()
            previous = current
            next_sample = began + interval
        status = "INCOMPLETE" if degraded else "COMPLETE"
    except KeyboardInterrupt:
        status = "INTERRUPTED"
    finally:
        _update_status(state, run_id, status)
    with open_store(state) as store:
        return report(store, run_id, 200, 0)


def report(store, run_id, limit, offset):
    if not 1 <= limit <= MAX_REPORT_EVENTS or offset < 0 or offset > 10**8:
        raise UserError("イベントの表示件数または開始位置が範囲外です")
    if run_id is None:
        row = store.conn.execute("SELECT * FROM monitor_runs ORDER BY id DESC LIMIT 1").fetchone()
    else:
        row = store.conn.execute("SELECT * FROM monitor_runs WHERE id=?", (run_id,)).fetchone()
    if row is None:
        raise UserError("実行環境の監視履歴がありません")
    snapshots = [{"sequence": sample["sequence"], "observed_at": sample["observed_at"], **json.loads(sample["data"])}
                 for sample in store.conn.execute(
                     "SELECT * FROM monitor_samples WHERE run_id=? ORDER BY sequence", (row["id"],))]
    counts = {count["kind"]: count["n"] for count in store.conn.execute(
        "SELECT kind, COUNT(*) AS n FROM monitor_events WHERE run_id=? GROUP BY kind", (row["id"],))}
    events = []
    for value in store.conn.execute(
        """SELECT e.data,e.sequence,e.ordinal,s.observed_at FROM monitor_events e
           JOIN monitor_samples s ON s.run_id=e.run_id AND s.sequence=e.sequence
           WHERE e.run_id=? ORDER BY e.sequence,e.ordinal LIMIT ? OFFSET ?""", (row["id"], limit, offset),
    ):
        events.append({"sequence": value["sequence"], "ordinal": value["ordinal"], "observed_at": value["observed_at"],
                       **json.loads(value["data"])})
    return {"schema_version": 1, "version": VERSION, "run_id": row["id"], "status": row["status"],
            "started": row["started"], "finished": row["finished"], **json.loads(row["data"]),
            "network_absence_proven": False, "samples": snapshots, "event_counts": counts,
            "event_offset": offset, "event_limit": limit, "events": events}


def history(store):
    return [{"run_id": row["id"], "started": row["started"], "finished": row["finished"], "status": row["status"],
             "source": json.loads(row["data"])["source"]}
            for row in store.conn.execute("SELECT * FROM monitor_runs ORDER BY id DESC LIMIT 100")]

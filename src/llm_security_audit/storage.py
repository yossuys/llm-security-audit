"""Private SQLite state, audit snapshots, and per-file checkpoints."""

import fcntl
import json
import os
import secrets
import sqlite3
import stat
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from .audit import empty
from .localfs import directory
from .policy import UserError, REVIEWS, canonical, display, fingerprint

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS audit_runs (
  id INTEGER PRIMARY KEY, mode TEXT NOT NULL, scope TEXT NOT NULL, roots TEXT NOT NULL,
  issues TEXT NOT NULL, policy TEXT NOT NULL, started TEXT NOT NULL,
  finished TEXT, state TEXT NOT NULL, metrics TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS models (id TEXT PRIMARY KEY, first_seen TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS model_files (id TEXT PRIMARY KEY, first_seen TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS run_models (
  run_id INTEGER REFERENCES audit_runs, model_id TEXT REFERENCES models, data TEXT NOT NULL,
  PRIMARY KEY (run_id, model_id)
);
CREATE TABLE IF NOT EXISTS file_inspections (
  run_id INTEGER REFERENCES audit_runs, analysis_id TEXT NOT NULL,
  file_id TEXT NOT NULL REFERENCES model_files, data TEXT NOT NULL,
  PRIMARY KEY (run_id, analysis_id)
);
CREATE INDEX IF NOT EXISTS inspections_previous ON file_inspections (analysis_id, run_id DESC);
CREATE TABLE IF NOT EXISTS model_file_links (
  run_id INTEGER, model_id TEXT, ordinal INTEGER, analysis_id TEXT, data TEXT NOT NULL,
  PRIMARY KEY (run_id, model_id, ordinal),
  FOREIGN KEY (run_id, model_id) REFERENCES run_models,
  FOREIGN KEY (run_id, analysis_id) REFERENCES file_inspections
);
CREATE TABLE IF NOT EXISTS file_hashes (
  run_id INTEGER REFERENCES audit_runs, file_id TEXT REFERENCES model_files, sha256 TEXT NOT NULL,
  PRIMARY KEY (run_id, file_id)
);
CREATE INDEX IF NOT EXISTS hashes_previous ON file_hashes (file_id, run_id);
CREATE INDEX IF NOT EXISTS hashes_identical ON file_hashes (sha256, run_id);
CREATE TABLE IF NOT EXISTS scan_results (
  run_id INTEGER, analysis_id TEXT, engine TEXT, version TEXT, status TEXT NOT NULL, reason TEXT NOT NULL,
  inspected_at TEXT NOT NULL, PRIMARY KEY (run_id, analysis_id, engine),
  FOREIGN KEY (run_id, analysis_id) REFERENCES file_inspections
);
CREATE TABLE IF NOT EXISTS finding_reviews (
  finding_id TEXT PRIMARY KEY, status TEXT NOT NULL, reviewed_at TEXT NOT NULL, reason TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS baselines (
  id INTEGER PRIMARY KEY, run_id INTEGER UNIQUE REFERENCES audit_runs, scope TEXT NOT NULL,
  checksum TEXT NOT NULL, created TEXT NOT NULL, approved TEXT, approval_tag TEXT
);
CREATE TABLE IF NOT EXISTS baseline_items (
  baseline_id INTEGER REFERENCES baselines, model_id TEXT, data TEXT NOT NULL,
  PRIMARY KEY (baseline_id, model_id)
);
CREATE TABLE IF NOT EXISTS harness_runs (
  id INTEGER PRIMARY KEY, scope TEXT NOT NULL, started TEXT NOT NULL, data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS harness_previous ON harness_runs (scope, id DESC);
CREATE TABLE IF NOT EXISTS behavior_runs (
  id INTEGER PRIMARY KEY, started TEXT NOT NULL, data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS monitor_runs (
  id INTEGER PRIMARY KEY, started TEXT NOT NULL, finished TEXT, status TEXT NOT NULL, data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS monitor_samples (
  run_id INTEGER REFERENCES monitor_runs NOT NULL, sequence INTEGER NOT NULL, observed_at TEXT NOT NULL,
  data TEXT NOT NULL, PRIMARY KEY (run_id, sequence)
);
CREATE TABLE IF NOT EXISTS monitor_events (
  run_id INTEGER NOT NULL, sequence INTEGER NOT NULL, ordinal INTEGER NOT NULL, kind TEXT NOT NULL,
  data TEXT NOT NULL, PRIMARY KEY (run_id, sequence, ordinal),
  FOREIGN KEY (run_id, sequence) REFERENCES monitor_samples
);
CREATE INDEX IF NOT EXISTS monitor_events_by_kind ON monitor_events (run_id, kind);
CREATE TABLE IF NOT EXISTS continuous_runs (
  id INTEGER PRIMARY KEY, scope TEXT NOT NULL, started TEXT NOT NULL, data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS continuous_state (
  scope TEXT PRIMARY KEY, observed_at INTEGER NOT NULL, run_id INTEGER NOT NULL REFERENCES continuous_runs,
  snapshot TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS continuous_notifications (
  run_id INTEGER PRIMARY KEY REFERENCES continuous_runs, status TEXT NOT NULL, data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS continuous_inspections (
  scope TEXT NOT NULL, sha256 TEXT NOT NULL, profile TEXT NOT NULL,
  data TEXT NOT NULL, PRIMARY KEY (scope, sha256, profile)
);
PRAGMA user_version = 1;
"""


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _check_owned(info, *, is_dir: bool = False):
    valid_type = stat.S_ISDIR(info.st_mode) if is_dir else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    if not valid_type or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise UserError("監査DBには利用者専用のディレクトリとファイルが必要です")


def _private_dir(path: Path):
    try:
        with directory(path) as fd:
            _check_owned(os.fstat(fd), is_dir=True)
            return
    except FileNotFoundError:
        if path == path.parent:
            raise
    # Create missing components, without following any path component as a link.
    # Parents that already exist can have normal read permissions.
    ancestor = path.parent
    missing = [path]
    while True:
        try:
            with directory(ancestor):
                break
        except FileNotFoundError:
            missing.append(ancestor)
            ancestor = ancestor.parent
    for child in reversed(missing):
        with directory(child.parent) as fd:
            try:
                os.mkdir(child.name, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
    with directory(path) as fd:
        _check_owned(os.fstat(fd), is_dir=True)


@contextmanager
def open_store(path: Path):
    _private_dir(path)
    with directory(path) as parent:
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
        lock = os.open("audit.lock", flags, 0o600, dir_fd=parent)
        try:
            _check_owned(os.fstat(lock))
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            db = os.open("audit.sqlite3", flags, 0o600, dir_fd=parent)
            try:
                _check_owned(os.fstat(db))
            finally:
                os.close(db)
            for name in ("audit.sqlite3-journal", "audit.sqlite3-wal", "audit.sqlite3-shm"):
                try:
                    _check_owned(os.stat(name, dir_fd=parent, follow_symlinks=False))
                except FileNotFoundError:
                    pass
            old_umask = os.umask(0o077)
            try:
                with sqlite3.connect(path / "audit.sqlite3", timeout=5, autocommit=False) as conn:
                    conn.autocommit = True
                    conn.execute("PRAGMA trusted_schema = OFF")
                    conn.execute("PRAGMA foreign_keys = ON")
                    conn.execute("PRAGMA journal_mode = DELETE")
                    conn.execute("PRAGMA temp_store = MEMORY")
                    version = conn.execute("PRAGMA user_version").fetchone()[0]
                    if version not in {0, 1}:
                        raise UserError("監査DBのバージョンに対応していません")
                    conn.executescript(SCHEMA)
                    conn.autocommit = False
                    yield Store(conn)
            finally:
                if "conn" in locals():
                    conn.close()
                os.umask(old_umask)
        finally:
            os.close(lock)


class Store:
    def __init__(self, conn):
        self.conn = conn
        self.changed_files = set()
        conn.row_factory = sqlite3.Row
        self.conn.execute("INSERT OR IGNORE INTO settings VALUES ('fingerprint_key', ?)", (secrets.token_bytes(32),))
        self.key = self.conn.execute("SELECT value FROM settings WHERE name='fingerprint_key'").fetchone()[0]
        self.conn.commit()

    def id(self, entity: str, *parts: str) -> str:
        return fingerprint(self.key, entity, "\0".join(parts))

    def start(self, mode: str, scope: str, roots, issues, policy_id: str) -> int:
        run_id = self.conn.execute(
            "INSERT INTO audit_runs (mode, scope, roots, issues, policy, started, state) VALUES (?,?,?,?,?,?,'RUNNING')",
            (mode, scope, canonical(roots), canonical(issues), policy_id, now())
        ).lastrowid
        self.conn.commit()
        return run_id

    def register(self, run_id: int, models):
        todo = {}
        for model in models:
            model_id = self.id("model", model.app, model.key)
            self.conn.execute("INSERT OR IGNORE INTO models VALUES (?,?)", (model_id, now()))
            data = {
                "name": display(model.name), "application": model.app, "source": model.source,
                "repository": display(model.repository), "revision": model.revision, "gaps": model.gaps,
            }
            self.conn.execute("INSERT INTO run_models VALUES (?,?,?)", (run_id, model_id, canonical(data)))
            for index, artifact in enumerate(model.files):
                file_id = self.id("file", str(artifact.path))
                analysis_id = self.id("analysis", file_id, artifact.logical.name, artifact.role)
                self.conn.execute("INSERT OR IGNORE INTO model_files VALUES (?,?)", (file_id, now()))
                if analysis_id not in todo:
                    initial = {"kind": "unknown", "stat": None, "sha256": None, "metadata": {},
                               "metadata_id": None, "templates": {}, "references": [], "findings": [], "checks": {
                                   "internal": {"status": "NOT_SCANNED", "reason": "pending", "version": "unknown"},
                               }}
                    self.conn.execute("INSERT INTO file_inspections VALUES (?,?,?,?)",
                                      (run_id, analysis_id, file_id, canonical(initial)))
                    todo[analysis_id] = (file_id, artifact)
                link = {
                    "path": display(str(artifact.path)), "logical_path": display(str(artifact.logical)),
                    "role": artifact.role, "declared_sha256": artifact.declared_sha256,
                    "shard_id": self.id("shard-name", artifact.logical.name),
                    "link_id": self.id("link", file_id, str(artifact.logical), artifact.role),
                }
                self.conn.execute("INSERT INTO model_file_links VALUES (?,?,?,?,?)", (
                    run_id, model_id, index, analysis_id, canonical(link),
                ))
        self.conn.commit()
        return todo

    def cached(self, run_id, analysis_id, policy_id):
        row = self.conn.execute("""
            SELECT f.data FROM file_inspections f JOIN audit_runs r ON r.id=f.run_id
            WHERE f.analysis_id=? AND f.run_id<? AND r.mode<>'discover' AND r.policy=?
                AND EXISTS (SELECT 1 FROM file_hashes h WHERE h.run_id=f.run_id AND h.file_id=f.file_id)
            ORDER BY f.run_id DESC LIMIT 1
        """, (analysis_id, run_id, policy_id)).fetchone()
        return json.loads(row[0]) if row else None

    def inventory_match(self, current, run_id, analysis_id):
        if current["stat"] is None:
            return current
        row = self.conn.execute("""
            SELECT f.data, r.started, s.inspected_at FROM file_inspections f JOIN audit_runs r ON r.id=f.run_id
            JOIN scan_results s ON s.run_id=f.run_id AND s.analysis_id=f.analysis_id AND s.engine='internal'
            WHERE f.analysis_id=? AND f.run_id<? AND r.mode<>'discover'
            ORDER BY f.run_id DESC LIMIT 1
        """, (analysis_id, run_id)).fetchone()
        if row:
            payload = json.loads(row[0])
            if current["stat"] == payload["stat"]:
                return {**payload, "prior_audit": row[2]}
        return current

    def record(self, run_id, analysis_id, file_id, data, is_scan):
        self.conn.execute("UPDATE file_inspections SET data=? WHERE run_id=? AND analysis_id=?",
                          (canonical(data), run_id, analysis_id))
        if is_scan and (run_id, file_id) in self.changed_files:
            data = empty("ERROR", "changed_between_aliases")
            self.conn.execute("UPDATE file_inspections SET data=? WHERE run_id=? AND analysis_id=?",
                              (canonical(data), run_id, analysis_id))
        if is_scan and data["sha256"]:
            old = self.conn.execute("SELECT sha256 FROM file_hashes WHERE run_id=? AND file_id=?",
                                    (run_id, file_id)).fetchone()
            if old and old[0] != data["sha256"]:
                # A physical path shared by logical aliases changed between inspections.
                self.changed_files.add((run_id, file_id))
                self.conn.execute("DELETE FROM file_hashes WHERE run_id=? AND file_id=?", (run_id, file_id))
                for item in self.conn.execute(
                    "SELECT analysis_id FROM file_inspections WHERE run_id=? AND file_id=?", (run_id, file_id),
                ).fetchall():
                    updated = empty("ERROR", "changed_between_aliases")
                    self.conn.execute("UPDATE file_inspections SET data=? WHERE run_id=? AND analysis_id=?",
                                      (canonical(updated), run_id, item["analysis_id"]))
                    self.conn.execute("DELETE FROM scan_results WHERE run_id=? AND analysis_id=? AND engine<>'internal'",
                                      (run_id, item["analysis_id"]))
                    self.conn.execute("""
                        UPDATE scan_results SET status='ERROR',reason='changed_between_aliases'
                        WHERE run_id=? AND analysis_id=? AND engine='internal'
                    """, (run_id, item["analysis_id"]))
                data = empty("ERROR", "changed_between_aliases")
            elif not old:
                self.conn.execute("INSERT INTO file_hashes VALUES (?,?,?)", (run_id, file_id, data["sha256"]))
        for engine, check in data["checks"].items():
            self.conn.execute("INSERT INTO scan_results VALUES (?,?,?,?,?,?,?)", (
                run_id, analysis_id, engine, check["version"], check["status"], check["reason"],
                data.get("prior_audit", now()),
            ))
        self.conn.commit()

    def finish(self, run_id, state, metrics):
        self.conn.execute("UPDATE audit_runs SET state=?, finished=?, metrics=? WHERE id=?",
                          (state, now(), canonical(metrics), run_id))
        self.conn.commit()

    def run(self, run_id: int | None = None, *, kind: str = "audit") -> dict:
        if run_id is not None:
            row = self.conn.execute("SELECT * FROM audit_runs WHERE id=?", (run_id,)).fetchone()
        else:
            condition = {"any": "1", "audit": "mode<>'discover'", "all": "mode='all' AND state='FINISHED'"}[kind]
            row = self.conn.execute(f"SELECT * FROM audit_runs WHERE {condition} ORDER BY id DESC LIMIT 1").fetchone()
        if row is None:
            raise UserError("監査の実行履歴がありません")
        return {key: json.loads(row[key]) if key in {"issues", "roots", "metrics"} else row[key] for key in row.keys()}

    def models(self, run_id: int):
        rows = self.conn.execute("""
            SELECT r.model_id,m.first_seen,r.data FROM run_models r JOIN models m ON m.id=r.model_id
            WHERE r.run_id=? ORDER BY r.model_id
        """, (run_id,))
        for row in rows:
            yield {"id": row["model_id"], "first_detected_at": row["first_seen"], **json.loads(row["data"])}

    def links(self, run_id: int, model_id: str):
        rows = self.conn.execute("""
            SELECT f.file_id, f.analysis_id, f.data as inspection, l.data as link, s.inspected_at
            FROM model_file_links l JOIN file_inspections f USING (run_id,analysis_id)
            LEFT JOIN scan_results s ON s.run_id=f.run_id AND s.analysis_id=f.analysis_id AND s.engine='internal'
            WHERE l.run_id=? AND l.model_id=? ORDER BY l.ordinal
        """, (run_id, model_id))
        for row in rows:
            yield row["file_id"], row["analysis_id"], json.loads(row["link"]), json.loads(row["inspection"]), row["inspected_at"]

    def hashes(self, run_id: int, file_id: str):
        first = self.conn.execute("""
            SELECT sha256 FROM file_hashes WHERE file_id=? AND run_id<=? ORDER BY run_id LIMIT 1
        """, (file_id, run_id)).fetchone()
        previous = self.conn.execute("""
            SELECT sha256 FROM file_hashes WHERE file_id=? AND run_id<? ORDER BY run_id DESC LIMIT 1
        """, (file_id, run_id)).fetchone()
        return first[0] if first else None, previous[0] if previous else None

    def reviews(self):
        return {r["finding_id"]: (r["status"], r["reviewed_at"], r["reason"]) for r in self.conn.execute("SELECT * FROM finding_reviews")}

    def review(self, finding_id: str, state: str, reason: str):
        if state not in REVIEWS:
            raise UserError("確認状況の指定が不正です")
        self.conn.execute("""
            INSERT INTO finding_reviews VALUES (?,?,?,?)
            ON CONFLICT(finding_id) DO UPDATE SET status=excluded.status, reviewed_at=excluded.reviewed_at, reason=excluded.reason
        """, (finding_id, state, now(), reason))
        self.conn.commit()

    def saved_inspection(self, run_id, analysis_id):
        row = self.conn.execute("""
            SELECT f.data FROM file_inspections f
            JOIN scan_results s ON s.run_id=f.run_id AND s.analysis_id=f.analysis_id
            WHERE f.run_id=? AND f.analysis_id=? AND s.engine='internal'
        """, (run_id, analysis_id)).fetchone()
        if row:
            data = json.loads(row[0])
            if data["sha256"] and all(
                item["status"] not in {"ERROR", "INCOMPLETE", "NOT_SCANNED"}
                for item in data["checks"].values()
            ):
                return data
        return None

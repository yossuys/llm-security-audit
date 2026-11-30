"""Synthetic process/socket data and disposable file metadata for Phase 4."""

import io
import json
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing
from unittest.mock import patch

from llm_security_audit import monitor
from llm_security_audit.cli import main
from llm_security_audit.localfs import path_of
from llm_security_audit.monitor_sources import (FileObservation, Observation, ProcessScope,
                                              observe_files, observe_processes, observe_sockets, parse_lsof, parse_ps)

STAMP = "Sun Nov 29 10:00:00 2026"
NEW_STAMP = "Sun Nov 29 10:00:01 2026"


def ps(*rows):
    return ("\n".join(rows) + "\n").encode()


def fields(*rows):
    return b"\0".join(item.encode() for item in rows) + b"\0\n"


class MonitorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="audit-monitor-tests-")
        self.addCleanup(tmp.cleanup)
        self.root = path_of(tmp.name)
        self.state = self.root / "state"

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        code = main(["--state-dir", str(self.state), "monitor", *args], stdout=out, stderr=err)
        return code, json.loads(out.getvalue()) if out.getvalue() else None, err.getvalue()

    def test_synthetic_cli_records_network_process_and_files_without_using_host_tools(self):
        with patch("subprocess.Popen", side_effect=AssertionError("no host utility")), patch(
            "socket.create_connection", side_effect=AssertionError("no network")
        ), patch("llm_security_audit.monitor_sources.observe_files", side_effect=AssertionError("no real paths")):
            code, result, error = self.cli("run", "--synthetic")
        self.assertEqual((code, error), (0, ""))
        self.assertEqual(result["status"], "COMPLETE")
        self.assertFalse(result["network_absence_proven"])
        self.assertEqual(len(result["samples"]), 3)
        self.assertEqual(result["event_counts"]["NETWORK_PEER_NEWLY_OBSERVED"], 3)
        self.assertEqual(result["event_counts"]["PROCESS_NEWLY_OBSERVED"], 2)
        self.assertEqual(result["event_counts"]["FILE_METADATA_CHANGED"], 8)
        self.assertEqual(result["event_counts"]["FILE_APPEARED"], 1)
        self.assertEqual(result["event_counts"]["FILE_NO_LONGER_OBSERVED"], 1)
        self.assertEqual({event["role"] for event in result["events"] if event["kind"].startswith("NETWORK")},
                         {"inference", "harness", "python", "browser"})
        self.assertTrue(all(event["observed_at"] for event in result["events"]))
        code, page, _ = self.cli("report", "--run", str(result["run_id"]), "--limit", "2", "--offset", "1")
        self.assertEqual(code, 0)
        self.assertEqual(page["events"], result["events"][1:3])
        code, history, _ = self.cli("history")
        self.assertEqual(code, 0)
        self.assertEqual(history[0]["source"], "synthetic")
        with closing(sqlite3.connect(self.state / "audit.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM monitor_events").fetchone()[0],
                             sum(result["event_counts"].values()))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM audit_runs").fetchone()[0], 0)

    def test_scope_pins_the_original_pid_and_filters_unrelated_processes(self):
        scope = ProcessScope({41: "harness"})
        before = scope.select(parse_ps(ps(f"41 1 {STAMP} Demo harness", f"42 41 {STAMP} python3",
                                          f"43 42 {STAMP} Google Chrome", f"99 1 {STAMP} Unrelated")))
        self.assertEqual(set(before.rows), {41, 42, 43})
        self.assertEqual(before.rows[43].root_pid, 41)
        self.assertEqual(before.rows[43].role, "browser")
        after = scope.select(parse_ps(ps(f"41 1 {NEW_STAMP} Reused", f"42 41 {STAMP} python3")))
        self.assertEqual(after.rows, {})
        self.assertIn("process_root_identity_changed", after.issues)
        invalid = scope.select(parse_ps(b"unexpected ps data\n"))
        self.assertIn("invalid_process_record", invalid.issues)

    def test_lsof_fields_track_ipv6_and_filter_other_pids_without_urls(self):
        processes = parse_ps(ps(f"41 1 {STAMP} fixture", f"99 1 {STAMP} unrelated")).rows
        data = fields("p41", "f1", "PTCP", "n[::1]:49991->[::1]:49992", "TST=ESTABLISHED",
                      "\nf2", "PTCP", "n*:80", "TST=LISTEN",
                      "\np99", "\nf3", "PUDP", "n192.0.2.3:123->203.0.113.4:321",
                      "\np41", "\nf4", "PUDP", "n192.0.2.3:123->fixture.invalid:321")
        result = parse_lsof(data, {41: processes[41]})
        self.assertEqual(len(result.rows), 1)
        row, = result.rows.values()
        self.assertEqual((row.peer_address, row.peer_port, row.peer_scope, row.state),
                         ("::1", 49992, "loopback", "ESTABLISHED"))
        self.assertIn("unresolved_peer_endpoint", result.issues)
        self.assertNotIn("fixture.invalid", json.dumps(row.summary()))

    def test_native_collector_reports_tool_limits_and_filters_pid_reuse_race(self):
        scope = ProcessScope({41: "harness"})
        with patch("llm_security_audit.monitor_sources.capture", side_effect=subprocess.TimeoutExpired("ps", 1)):
            observed = observe_processes(scope)
        self.assertEqual(observed.issues, ("process_timeout",))
        before = scope.select(parse_ps(ps(f"41 1 {STAMP} fixture")))
        data = fields("p41", "f1", "PTCP", "n127.0.0.1:49100->127.0.0.1:49101")
        with patch("llm_security_audit.monitor_sources.capture",
                   side_effect=[(0, data, b"example warning"), (0, ps(f"41 1 {NEW_STAMP} reused"), b"")]) as tool:
            sockets = observe_sockets(before)
        self.assertFalse(sockets.rows)
        self.assertIn("socket_process_identity_changed", sockets.issues)
        self.assertIn("socket_observation_partial", sockets.issues)
        args, = tool.call_args_list[0].args
        self.assertEqual(args[:6], ("/usr/sbin/lsof", "-nP", "-a", "-p", "41", "-i"))

    def test_file_monitor_uses_metadata_without_opening_payloads_or_following_links(self):
        watch = self.root / "synthetic"
        watch.mkdir()
        fixture = watch / ".env"
        fixture.write_text("SYNTHETIC_VALUE=dummy-only\n")
        before = observe_files("config", watch)
        fixture.write_text("SYNTHETIC_VALUE=dummy-only-and-new\n")
        path = watch / "new-note.md"
        path.write_text("test")
        after = observe_files("config", watch)
        events = list(monitor._file_events(before, after, 1))
        self.assertEqual({event["kind"] for event in events}, {"FILE_METADATA_CHANGED", "FILE_APPEARED"})
        self.assertIn("size", next(event["changed_fields"] for event in events if event["kind"] == "FILE_METADATA_CHANGED"))
        self.assertNotIn("dummy-only", json.dumps(events))
        fixture.unlink()
        (watch / "external.md").symlink_to(path)
        incomplete = observe_files("config", watch)
        self.assertIn("symbolic_link_skipped", incomplete.issues)
        self.assertNotIn("external.md", incomplete.rows)
        self.assertFalse(list(monitor._file_events(after, incomplete, 1)))

    def test_partial_visibility_never_claims_process_or_socket_disappearance(self):
        proc = parse_ps(ps(f"41 1 {STAMP} fixture"))
        address = fields("p41", "f1", "PTCP", "n127.0.0.1:49100->127.0.0.1:49101")
        net = parse_lsof(address, proc.rows)
        file = FileObservation("memory", "sample.md", (1, 2, 3, 4, 5, 0o600))
        before = (proc, net, [Observation({"sample.md": file})])
        incomplete = (Observation({}, ("process_unavailable",)), Observation({}, ("socket_unavailable",)),
                      [Observation({}, ("watch_unavailable",))])
        summary, events = monitor._project(before, incomplete)
        self.assertFalse(events)
        self.assertEqual(len(summary["gaps"]), 3)
        _, recovered = monitor._project(incomplete, before)
        self.assertEqual({event["kind"] for event in recovered},
                         {"PROCESS_OBSERVED_AFTER_GAP", "NETWORK_PEER_OBSERVED_AFTER_GAP"})

    def test_direct_file_absence_is_reported_only_when_parent_is_accessible(self):
        target = self.root / "observed" / "sample.cfg"
        target.parent.mkdir()
        target.write_text("synthetic")
        before = observe_files("config", target)
        target.unlink()
        absent = observe_files("config", target)
        self.assertTrue(absent.target_missing)
        self.assertEqual([item["kind"] for item in monitor._file_events(before, absent, 1)],
                         ["FILE_NO_LONGER_OBSERVED"])
        target.parent.rmdir()
        inaccessible = observe_files("config", target)
        self.assertFalse(inaccessible.complete)
        self.assertFalse(list(monitor._file_events(before, inaccessible, 1)))

    def test_interrupt_preserves_a_committed_sample_and_does_not_invent_a_gap(self):
        with patch("llm_security_audit.monitor.SyntheticCollector.collect",
                   side_effect=[(Observation({}), Observation({}), [Observation({})] * 4), KeyboardInterrupt]):
            code, run, _ = self.cli("run", "--synthetic")
        self.assertEqual(code, 130)
        self.assertEqual(run["status"], "INTERRUPTED")
        self.assertEqual(len(run["samples"]), 1)
        self.assertEqual(self.cli("report")[1], run)

    def test_invalid_or_overlapping_scope_does_not_create_a_state_directory(self):
        target = self.root / "scope"
        target.mkdir()
        for args in (("run", "--live"), ("run", "--synthetic", "--pid", "41"),
                     ("run", "--live", "--pid", "browser:-41"), ("run", "--synthetic", "--interval", "nan"),
                     ("run", "--live", "--watch", f"files:{self.root}")):
            with self.subTest(args=args):
                code, _, _ = self.cli(*args)
                self.assertEqual(code, 2)
        self.assertFalse(self.state.exists())

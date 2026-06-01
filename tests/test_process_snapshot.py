"""Tests für N6: process_snapshot — Prozess-Snapshot und Diff."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, PropertyMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

import psutil

from process_snapshot import (
    ProcessSnapshotDiff,
    ProcessSnapshotEntry,
    collect_process_snapshot,
    diff_process_snapshots,
)

# ─────────────────────────────────────────────────────────────
# Hilfsfunktionen
# ─────────────────────────────────────────────────────────────

def _entry(pid: int, name: str = "proc.exe",
           created_at: float | None = 1000.0) -> ProcessSnapshotEntry:
    """Erstellt einen minimalen ProcessSnapshotEntry für Tests."""
    return ProcessSnapshotEntry(
        pid=pid, name=name, exe=None, cmdline=None,
        username=None, parent_pid=None, created_at=created_at,
    )


def _mock_proc(pid: int = 1, name: str = "test.exe",
               exe: str | None = None, cmdline: list | None = None,
               username: str | None = "Admin", ppid: int | None = 0,
               create_time: float | None = 1000.0) -> MagicMock:
    """Erstellt einen Mock-Prozess wie er von psutil.process_iter geliefert wird."""
    proc = MagicMock()
    proc.info = {
        "pid": pid, "name": name, "exe": exe,
        "cmdline": cmdline or [], "username": username,
        "ppid": ppid, "create_time": create_time,
    }
    return proc


# ─────────────────────────────────────────────────────────────
# ProcessSnapshotEntry Dataclass
# ─────────────────────────────────────────────────────────────

class TestProcessSnapshotEntry(unittest.TestCase):

    def test_is_frozen(self):
        """ProcessSnapshotEntry ist immutable (frozen dataclass)."""
        entry = _entry(1234)
        with self.assertRaises((AttributeError, TypeError)):
            entry.pid = 9999  # type: ignore[misc]

    def test_required_fields(self):
        entry = _entry(pid=42, name="chrome.exe", created_at=1234567890.0)
        self.assertEqual(entry.pid, 42)
        self.assertEqual(entry.name, "chrome.exe")
        self.assertEqual(entry.created_at, 1234567890.0)

    def test_optional_fields_default_none(self):
        entry = _entry(1)
        self.assertIsNone(entry.sha256)
        self.assertIsNone(entry.signed)
        self.assertIsNone(entry.signer)

    def test_none_exe_allowed(self):
        entry = ProcessSnapshotEntry(pid=1, name="sys", exe=None, cmdline=None,
                                     username=None, parent_pid=None, created_at=None)
        self.assertIsNone(entry.exe)

    def test_none_created_at_allowed(self):
        entry = _entry(1, created_at=None)
        self.assertIsNone(entry.created_at)


# ─────────────────────────────────────────────────────────────
# ProcessSnapshotDiff Dataclass
# ─────────────────────────────────────────────────────────────

class TestProcessSnapshotDiff(unittest.TestCase):

    def test_has_started_terminated_unchanged(self):
        diff = ProcessSnapshotDiff(
            started=[_entry(1)],
            terminated=[_entry(2)],
            unchanged=[_entry(3)],
        )
        self.assertEqual(len(diff.started), 1)
        self.assertEqual(len(diff.terminated), 1)
        self.assertEqual(len(diff.unchanged), 1)

    def test_empty_lists_allowed(self):
        diff = ProcessSnapshotDiff(started=[], terminated=[], unchanged=[])
        self.assertEqual(diff.started, [])

    def test_is_frozen(self):
        diff = ProcessSnapshotDiff(started=[], terminated=[], unchanged=[])
        with self.assertRaises((AttributeError, TypeError)):
            diff.started = [_entry(1)]  # type: ignore[misc]


# ─────────────────────────────────────────────────────────────
# collect_process_snapshot
# ─────────────────────────────────────────────────────────────

class TestCollectProcessSnapshot(unittest.TestCase):

    @patch("process_snapshot.psutil.process_iter")
    def test_returns_list(self, mock_iter):
        mock_iter.return_value = []
        result = collect_process_snapshot()
        self.assertIsInstance(result, list)

    @patch("process_snapshot.psutil.process_iter")
    def test_empty_process_list(self, mock_iter):
        mock_iter.return_value = []
        result = collect_process_snapshot()
        self.assertEqual(result, [])

    @patch("process_snapshot.psutil.process_iter")
    def test_collects_process_pid_and_name(self, mock_iter):
        mock_iter.return_value = [_mock_proc(pid=1234, name="chrome.exe")]
        result = collect_process_snapshot()
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].pid, 1234)
        self.assertEqual(result[0].name, "chrome.exe")

    @patch("process_snapshot.psutil.process_iter")
    def test_collects_created_at(self, mock_iter):
        mock_iter.return_value = [_mock_proc(create_time=9876543210.0)]
        result = collect_process_snapshot()
        self.assertEqual(result[0].created_at, 9876543210.0)

    @patch("process_snapshot.psutil.process_iter")
    def test_collects_cmdline_joined(self, mock_iter):
        mock_iter.return_value = [_mock_proc(cmdline=["python.exe", "script.py"])]
        result = collect_process_snapshot()
        self.assertEqual(result[0].cmdline, "python.exe script.py")

    @patch("process_snapshot.psutil.process_iter")
    def test_empty_cmdline_is_none(self, mock_iter):
        mock_iter.return_value = [_mock_proc(cmdline=[])]
        result = collect_process_snapshot()
        self.assertIsNone(result[0].cmdline)

    @patch("process_snapshot.psutil.process_iter")
    def test_collects_parent_pid(self, mock_iter):
        mock_iter.return_value = [_mock_proc(ppid=100)]
        result = collect_process_snapshot()
        self.assertEqual(result[0].parent_pid, 100)

    @patch("process_snapshot.psutil.process_iter")
    def test_sha256_always_none(self, mock_iter):
        """sha256 wird in N6 nicht befüllt."""
        mock_iter.return_value = [_mock_proc()]
        result = collect_process_snapshot()
        self.assertIsNone(result[0].sha256)
        self.assertIsNone(result[0].signed)
        self.assertIsNone(result[0].signer)

    @patch("process_snapshot.psutil.process_iter")
    def test_ignores_access_denied_per_process(self, mock_iter):
        """AccessDenied für einzelnen Prozess → überspringen, Rest weiter."""
        good = _mock_proc(pid=1, name="good.exe")
        bad  = MagicMock()
        type(bad).info = PropertyMock(side_effect=psutil.AccessDenied(0))
        mock_iter.return_value = [bad, good]
        result = collect_process_snapshot()
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].name, "good.exe")

    @patch("process_snapshot.psutil.process_iter")
    def test_ignores_no_such_process(self, mock_iter):
        """NoSuchProcess → überspringen."""
        bad  = MagicMock()
        type(bad).info = PropertyMock(side_effect=psutil.NoSuchProcess(0))
        good = _mock_proc(pid=2, name="ok.exe")
        mock_iter.return_value = [bad, good]
        result = collect_process_snapshot()
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0].name, "ok.exe")

    @patch("process_snapshot.psutil.process_iter")
    def test_ignores_generic_exception_per_process(self, mock_iter):
        """Beliebige Exception pro Prozess → überspringen, nicht crashen."""
        bad  = MagicMock()
        type(bad).info = PropertyMock(side_effect=RuntimeError("unexpected"))
        good = _mock_proc(pid=3, name="stable.exe")
        mock_iter.return_value = [bad, good]
        result = collect_process_snapshot()
        self.assertEqual(len(result), 1)

    @patch("process_snapshot.psutil.process_iter", side_effect=RuntimeError("total fail"))
    def test_returns_empty_list_on_total_failure(self, _):
        """Wenn process_iter selbst crasht → leere Liste, kein Crash."""
        result = collect_process_snapshot()
        self.assertEqual(result, [])

    @patch("process_snapshot.psutil.process_iter")
    def test_multiple_processes_all_collected(self, mock_iter):
        mock_iter.return_value = [
            _mock_proc(pid=1, name="a.exe"),
            _mock_proc(pid=2, name="b.exe"),
            _mock_proc(pid=3, name="c.exe"),
        ]
        result = collect_process_snapshot()
        self.assertEqual(len(result), 3)

    @patch("process_snapshot.psutil.process_iter")
    def test_entries_are_frozen_dataclasses(self, mock_iter):
        mock_iter.return_value = [_mock_proc()]
        result = collect_process_snapshot()
        with self.assertRaises((AttributeError, TypeError)):
            result[0].pid = 9999  # type: ignore[misc]


# ─────────────────────────────────────────────────────────────
# diff_process_snapshots
# ─────────────────────────────────────────────────────────────

class TestDiffProcessSnapshots(unittest.TestCase):

    def test_empty_before_and_after(self):
        diff = diff_process_snapshots([], [])
        self.assertEqual(diff.started, [])
        self.assertEqual(diff.terminated, [])
        self.assertEqual(diff.unchanged, [])

    def test_empty_before_all_started(self):
        """Leeres before → alle after-Prozesse sind neu gestartet."""
        after = [_entry(1), _entry(2)]
        diff = diff_process_snapshots([], after)
        self.assertEqual(len(diff.started), 2)
        self.assertEqual(diff.terminated, [])
        self.assertEqual(diff.unchanged, [])

    def test_empty_after_all_terminated(self):
        """Leeres after → alle before-Prozesse wurden beendet."""
        before = [_entry(1), _entry(2)]
        diff = diff_process_snapshots(before, [])
        self.assertEqual(diff.started, [])
        self.assertEqual(len(diff.terminated), 2)
        self.assertEqual(diff.unchanged, [])

    def test_same_snapshots_all_unchanged(self):
        procs = [_entry(1), _entry(2), _entry(3)]
        diff = diff_process_snapshots(procs, procs)
        self.assertEqual(diff.started, [])
        self.assertEqual(diff.terminated, [])
        self.assertEqual(len(diff.unchanged), 3)

    def test_new_process_detected_as_started(self):
        before = [_entry(1)]
        after  = [_entry(1), _entry(2, name="new.exe", created_at=2000.0)]
        diff = diff_process_snapshots(before, after)
        self.assertEqual(len(diff.started), 1)
        self.assertEqual(diff.started[0].name, "new.exe")

    def test_terminated_process_detected(self):
        before = [_entry(1, name="short.exe"), _entry(2)]
        after  = [_entry(2)]
        diff = diff_process_snapshots(before, after)
        self.assertEqual(len(diff.terminated), 1)
        self.assertEqual(diff.terminated[0].name, "short.exe")

    def test_unchanged_process_in_result(self):
        shared = _entry(42, name="steady.exe", created_at=500.0)
        diff = diff_process_snapshots([shared], [shared])
        self.assertEqual(len(diff.unchanged), 1)
        self.assertEqual(diff.unchanged[0].name, "steady.exe")

    def test_pid_reuse_detected_via_created_at(self):
        """PID-Recycling: gleiche PID, andere created_at → neuer Prozess erkannt."""
        old_proc = _entry(pid=1000, name="old.exe", created_at=1000.0)
        new_proc = _entry(pid=1000, name="new.exe", created_at=9000.0)
        diff = diff_process_snapshots([old_proc], [new_proc])
        # old_proc wurde beendet, new_proc wurde gestartet
        self.assertEqual(len(diff.started),    1)
        self.assertEqual(len(diff.terminated), 1)
        self.assertEqual(len(diff.unchanged),  0)
        self.assertEqual(diff.started[0].name,    "new.exe")
        self.assertEqual(diff.terminated[0].name, "old.exe")

    def test_same_pid_same_created_at_is_unchanged(self):
        """Gleiche PID + gleiche created_at → unverändert."""
        proc = _entry(pid=100, created_at=5000.0)
        diff = diff_process_snapshots([proc], [proc])
        self.assertEqual(len(diff.unchanged), 1)
        self.assertEqual(len(diff.started),   0)

    def test_none_created_at_both_snapshots(self):
        """None created_at in before und after → robust behandelt."""
        before = [_entry(pid=1, created_at=None)]
        after  = [_entry(pid=1, created_at=None)]
        diff = diff_process_snapshots(before, after)
        self.assertEqual(len(diff.unchanged), 1)
        self.assertEqual(len(diff.started),   0)

    def test_none_created_at_only_in_before(self):
        """None created_at in before, Wert in after → als neuer Prozess erkannt."""
        before = [_entry(pid=1, created_at=None)]
        after  = [_entry(pid=1, created_at=1000.0)]
        diff = diff_process_snapshots(before, after)
        # Unterschiedliche Schlüssel: (1, None) vs (1, 1000.0)
        self.assertEqual(len(diff.started),    1)
        self.assertEqual(len(diff.terminated), 1)

    def test_mixed_scenario(self):
        """Gemischtes Szenario: gestartet, beendet, unverändert gleichzeitig."""
        before = [
            _entry(pid=1, name="a.exe", created_at=100.0),  # bleibt
            _entry(pid=2, name="b.exe", created_at=200.0),  # wird beendet
        ]
        after = [
            _entry(pid=1, name="a.exe", created_at=100.0),  # bleibt
            _entry(pid=3, name="c.exe", created_at=300.0),  # wird gestartet
        ]
        diff = diff_process_snapshots(before, after)
        self.assertEqual(len(diff.unchanged),  1)
        self.assertEqual(len(diff.started),    1)
        self.assertEqual(len(diff.terminated), 1)
        self.assertEqual(diff.started[0].name,    "c.exe")
        self.assertEqual(diff.terminated[0].name, "b.exe")
        self.assertEqual(diff.unchanged[0].name,  "a.exe")

    def test_returns_processsnapshotdiff(self):
        diff = diff_process_snapshots([], [])
        self.assertIsInstance(diff, ProcessSnapshotDiff)

    def test_started_entries_are_from_after(self):
        """Gestartete Prozesse kommen aus dem after-Snapshot."""
        after_proc = _entry(pid=999, name="after.exe", created_at=5000.0)
        diff = diff_process_snapshots([], [after_proc])
        self.assertEqual(diff.started[0].name, "after.exe")

    def test_terminated_entries_are_from_before(self):
        """Beendete Prozesse kommen aus dem before-Snapshot."""
        before_proc = _entry(pid=999, name="before.exe", created_at=1000.0)
        diff = diff_process_snapshots([before_proc], [])
        self.assertEqual(diff.terminated[0].name, "before.exe")


# ─────────────────────────────────────────────────────────────
# _apply_process_snapshot_diff (web_app Helfer)
# ─────────────────────────────────────────────────────────────

class TestApplyProcessSnapshotDiff(unittest.TestCase):
    """Tests für den _apply_process_snapshot_diff Web-Helfer in web_app.py."""

    def setUp(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def tearDown(self):
        from web_scan_store import clear_latest_scan
        clear_latest_scan()

    def test_adds_process_snapshot_diff_key(self):
        """process_snapshot_diff wird zu report_data hinzugefügt."""
        from web_app import _apply_process_snapshot_diff

        before = [_entry(pid=1, created_at=100.0)]
        after  = [_entry(pid=1, created_at=100.0)]

        with patch("web_app.collect_process_snapshot", return_value=after):
            report_data: dict = {}
            _apply_process_snapshot_diff(report_data, before)

        self.assertIn("process_snapshot_diff", report_data)

    def test_started_processes_detected(self):
        """Neu gestartete Prozesse landen in started."""
        from web_app import _apply_process_snapshot_diff

        before = [_entry(pid=1, created_at=100.0)]
        after  = [
            _entry(pid=1, created_at=100.0),
            _entry(pid=9999, name="new.exe", created_at=5000.0),
        ]

        with patch("web_app.collect_process_snapshot", return_value=after):
            report_data: dict = {}
            _apply_process_snapshot_diff(report_data, before)

        diff = report_data["process_snapshot_diff"]
        self.assertEqual(len(diff["started"]), 1)
        self.assertEqual(diff["started"][0]["name"], "new.exe")

    def test_terminated_processes_detected(self):
        """Beendete Prozesse landen in terminated."""
        from web_app import _apply_process_snapshot_diff

        before = [
            _entry(pid=1, created_at=100.0),
            _entry(pid=2, name="gone.exe", created_at=200.0),
        ]
        after = [_entry(pid=1, created_at=100.0)]

        with patch("web_app.collect_process_snapshot", return_value=after):
            report_data: dict = {}
            _apply_process_snapshot_diff(report_data, before)

        diff = report_data["process_snapshot_diff"]
        self.assertEqual(len(diff["terminated"]), 1)
        self.assertEqual(diff["terminated"][0]["name"], "gone.exe")

    def test_unchanged_count_correct(self):
        """unchanged_count zählt unveränderte Prozesse."""
        from web_app import _apply_process_snapshot_diff

        procs = [_entry(pid=i, created_at=float(i)) for i in range(5)]

        with patch("web_app.collect_process_snapshot", return_value=procs):
            report_data: dict = {}
            _apply_process_snapshot_diff(report_data, procs)

        self.assertEqual(report_data["process_snapshot_diff"]["unchanged_count"], 5)

    def test_no_crash_on_collect_exception(self):
        """collect_process_snapshot wirft Exception → kein Crash, leeres Diff."""
        from web_app import _apply_process_snapshot_diff

        with patch("web_app.collect_process_snapshot",
                   side_effect=RuntimeError("psutil gone")):
            report_data: dict = {}
            _apply_process_snapshot_diff(report_data, [])

        # Kein Crash + fallback-Struktur
        diff = report_data.get("process_snapshot_diff", {})
        self.assertIsInstance(diff.get("started", []), list)

    def test_result_is_json_serializable(self):
        """process_snapshot_diff muss JSON-serialisierbar sein."""
        import json

        from web_app import _apply_process_snapshot_diff

        before = [_entry(pid=1, created_at=1000.0)]
        after  = [_entry(pid=1, created_at=1000.0),
                  _entry(pid=2, name="new.exe", created_at=2000.0)]

        with patch("web_app.collect_process_snapshot", return_value=after):
            report_data: dict = {}
            _apply_process_snapshot_diff(report_data, before)

        # Sollte nicht werfen
        serialized = json.dumps(report_data["process_snapshot_diff"])
        self.assertIn("started", serialized)

    def test_empty_before_and_after(self):
        """Leere before und after → kein Crash, leeres Diff."""
        from web_app import _apply_process_snapshot_diff

        with patch("web_app.collect_process_snapshot", return_value=[]):
            report_data: dict = {}
            _apply_process_snapshot_diff(report_data, [])

        diff = report_data["process_snapshot_diff"]
        self.assertEqual(diff["started"],          [])
        self.assertEqual(diff["terminated"],       [])
        self.assertEqual(diff["unchanged_count"],  0)


if __name__ == "__main__":
    unittest.main()

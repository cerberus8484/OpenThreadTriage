"""Tests fuer collectors.eventlog.windows_eventlog."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

from collectors.eventlog.windows_eventlog import (
    WATCH_EVENT_IDS,
    WindowsEventLogCollector,
    collect_eventlog_artifacts,
)


class TestWindowsEventLogCollectorNonWindows(unittest.TestCase):
    @patch("collectors.eventlog.windows_eventlog.platform.system", return_value="Linux")
    def test_non_windows_returns_empty(self, _):
        result = WindowsEventLogCollector().collect()
        self.assertEqual(result, [])

    @patch("collectors.eventlog.windows_eventlog.platform.system", return_value="Darwin")
    def test_macos_returns_empty(self, _):
        result = WindowsEventLogCollector().collect()
        self.assertEqual(result, [])


class TestWindowsEventLogCollectorPowerShell(unittest.TestCase):
    def _make_collector(self):
        return WindowsEventLogCollector(max_events=10)

    def _ps_ok(self, data):
        """Simuliert erfolgreichen PowerShell-Aufruf."""
        mock_result = MagicMock()
        mock_result.returncode = 0
        mock_result.stdout = json.dumps(data)
        return mock_result

    @patch("collectors.eventlog.windows_eventlog.platform.system", return_value="Windows")
    @patch("collectors.eventlog.windows_eventlog.subprocess.run")
    def test_ps_error_returns_empty(self, mock_run, _):
        mock_run.side_effect = OSError("PS not found")
        result = self._make_collector().collect()
        self.assertEqual(result, [])

    @patch("collectors.eventlog.windows_eventlog.platform.system", return_value="Windows")
    @patch("collectors.eventlog.windows_eventlog.subprocess.run")
    def test_ps_timeout_returns_empty(self, mock_run, _):
        import subprocess
        mock_run.side_effect = subprocess.TimeoutExpired("ps", 20)
        result = self._make_collector().collect()
        self.assertEqual(result, [])

    @patch("collectors.eventlog.windows_eventlog.platform.system", return_value="Windows")
    @patch("collectors.eventlog.windows_eventlog.subprocess.run")
    def test_empty_output_returns_empty(self, mock_run, _):
        mock_result = MagicMock()
        mock_result.stdout = "[]"
        mock_run.return_value = mock_result
        result = self._make_collector().collect()
        self.assertEqual(result, [])

    @patch("collectors.eventlog.windows_eventlog.platform.system", return_value="Windows")
    @patch("collectors.eventlog.windows_eventlog.subprocess.run")
    def test_invalid_json_returns_empty(self, mock_run, _):
        mock_result = MagicMock()
        mock_result.stdout = "not json {{{ broken"
        mock_run.return_value = mock_result
        result = self._make_collector().collect()
        self.assertEqual(result, [])

    @patch("collectors.eventlog.windows_eventlog.platform.system", return_value="Windows")
    @patch("collectors.eventlog.windows_eventlog.subprocess.run")
    def test_single_event_as_dict(self, mock_run, _):
        """PowerShell gibt dict (nicht list) zurueck bei 1 Event."""
        evt = {"id": 4625, "log": "Security", "t": "2026-05-26T10:00:00", "rid": 42, "msg": "Failed logon"}
        mock_run.return_value = self._ps_ok(evt)
        result = self._make_collector().collect()
        self.assertEqual(len(result), 1)

    @patch("collectors.eventlog.windows_eventlog.platform.system", return_value="Windows")
    @patch("collectors.eventlog.windows_eventlog.subprocess.run")
    def test_list_of_events(self, mock_run, _):
        events = [
            {"id": 4625, "log": "Security", "t": "2026-05-26T10:00:00", "rid": 1, "msg": "Failed logon A"},
            {"id": 4625, "log": "Security", "t": "2026-05-26T10:01:00", "rid": 2, "msg": "Failed logon B"},
            {"id": 4698, "log": "Security", "t": "2026-05-26T10:02:00", "rid": 3, "msg": "Task created"},
        ]
        mock_run.return_value = self._ps_ok(events)
        result = self._make_collector().collect()
        self.assertEqual(len(result), 3)

    @patch("collectors.eventlog.windows_eventlog.platform.system", return_value="Windows")
    @patch("collectors.eventlog.windows_eventlog.subprocess.run")
    def test_unknown_event_id_filtered(self, mock_run, _):
        events = [
            {"id": 9999, "log": "Security", "t": "2026-05-26T10:00:00", "rid": 1, "msg": "Unknown"},
            {"id": 4625, "log": "Security", "t": "2026-05-26T10:01:00", "rid": 2, "msg": "Failed"},
        ]
        mock_run.return_value = self._ps_ok(events)
        result = self._make_collector().collect()
        self.assertEqual(len(result), 1)
        self.assertIn("4625", result[0].name)

    @patch("collectors.eventlog.windows_eventlog.platform.system", return_value="Windows")
    @patch("collectors.eventlog.windows_eventlog.subprocess.run")
    def test_artifact_source_is_windows_eventlog(self, mock_run, _):
        events = [{"id": 4625, "log": "Security", "t": "2026-05-26T10:00:00", "rid": 1, "msg": "x"}]
        mock_run.return_value = self._ps_ok(events)
        result = self._make_collector().collect()
        self.assertEqual(result[0].source, "windows_eventlog")

    @patch("collectors.eventlog.windows_eventlog.platform.system", return_value="Windows")
    @patch("collectors.eventlog.windows_eventlog.subprocess.run")
    def test_artifact_type_is_event_log_entry(self, mock_run, _):
        events = [{"id": 4698, "log": "Security", "t": "2026-05-26T10:00:00", "rid": 5, "msg": "Task"}]
        mock_run.return_value = self._ps_ok(events)
        result = self._make_collector().collect()
        self.assertEqual(result[0].artifact_type, "event_log_entry")

    @patch("collectors.eventlog.windows_eventlog.platform.system", return_value="Windows")
    @patch("collectors.eventlog.windows_eventlog.subprocess.run")
    def test_artifact_name_contains_eventid(self, mock_run, _):
        events = [{"id": 7045, "log": "System", "t": "2026-05-26T10:00:00", "rid": 7, "msg": "Service"}]
        mock_run.return_value = self._ps_ok(events)
        result = self._make_collector().collect()
        self.assertIn("7045", result[0].name)
        self.assertIn("System", result[0].name)

    @patch("collectors.eventlog.windows_eventlog.platform.system", return_value="Windows")
    @patch("collectors.eventlog.windows_eventlog.subprocess.run")
    def test_artifact_value_contains_key_fields(self, mock_run, _):
        events = [{"id": 4625, "log": "Security", "t": "2026-05-26T10:00:00", "rid": 99, "msg": "Bad creds"}]
        mock_run.return_value = self._ps_ok(events)
        result = self._make_collector().collect()
        val = result[0].value
        self.assertIn("EventID:4625", val)
        self.assertIn("RecordID:99", val)
        self.assertIn("Bad creds", val)

    @patch("collectors.eventlog.windows_eventlog.platform.system", return_value="Windows")
    @patch("collectors.eventlog.windows_eventlog.subprocess.run")
    def test_artifact_raw_ref_contains_record_id(self, mock_run, _):
        events = [{"id": 1102, "log": "Security", "t": "2026-05-26T10:00:00", "rid": 123, "msg": "Cleared"}]
        mock_run.return_value = self._ps_ok(events)
        result = self._make_collector().collect()
        self.assertIn("123", result[0].raw_ref)

    @patch("collectors.eventlog.windows_eventlog.platform.system", return_value="Windows")
    @patch("collectors.eventlog.windows_eventlog.subprocess.run")
    def test_artifact_timestamp_from_event(self, mock_run, _):
        events = [{"id": 4720, "log": "Security", "t": "2026-05-26T14:30:00", "rid": 1, "msg": "x"}]
        mock_run.return_value = self._ps_ok(events)
        result = self._make_collector().collect()
        self.assertEqual(result[0].timestamp, "2026-05-26T14:30:00")

    @patch("collectors.eventlog.windows_eventlog.platform.system", return_value="Windows")
    @patch("collectors.eventlog.windows_eventlog.subprocess.run")
    def test_all_17_event_ids_in_watch_table(self, mock_run, _):
        """Alle 17 Event-IDs aus WATCH_EVENT_IDS erzeugen Artefakte."""
        events = [
            {"id": eid, "log": info[0], "t": "2026-05-26T10:00:00", "rid": i + 1, "msg": "test"}
            for i, (eid, info) in enumerate(WATCH_EVENT_IDS.items())
        ]
        mock_run.return_value = self._ps_ok(events)
        result = self._make_collector().collect()
        self.assertEqual(len(result), len(WATCH_EVENT_IDS))

    @patch("collectors.eventlog.windows_eventlog.platform.system", return_value="Linux")
    def test_convenience_function_non_windows(self, _):
        result = collect_eventlog_artifacts()
        self.assertEqual(result, [])


class TestWatchEventIdsTable(unittest.TestCase):
    def test_all_entries_have_three_fields(self):
        for eid, entry in WATCH_EVENT_IDS.items():
            self.assertEqual(len(entry), 3, f"EventID {eid} hat falsche Felder-Anzahl")

    def test_log_name_is_security_or_system(self):
        for eid, (lname, _, _) in WATCH_EVENT_IDS.items():
            self.assertIn(lname, ("Security", "System"), f"EventID {eid} hat unbekannten Log-Namen")

    def test_no_duplicate_event_ids(self):
        self.assertEqual(len(WATCH_EVENT_IDS), len(set(WATCH_EVENT_IDS.keys())))

    def test_minimum_17_event_ids(self):
        self.assertGreaterEqual(len(WATCH_EVENT_IDS), 17)


if __name__ == "__main__":
    unittest.main()

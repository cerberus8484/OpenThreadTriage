"""Tests für N5: hunt_events_export — CSV/JSON Export."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).parent.parent))

from hunt_events_export import (
    ALL_COLS,
    build_export_rows,
    rows_to_csv,
    rows_to_json,
)


def _mock_finding(rule_id="H-TEST-001", title="Test Finding",
                  severity="warning", confidence="high",
                  category="remote_access", summary="Test summary",
                  evidence=None):
    """Erstellt einen MockFindingEvent für Tests."""
    ev = MagicMock()
    ev.event_id   = "FE-abcdef01"
    ev.timestamp  = "2026-05-26T10:00:00+00:00"
    ev.title      = title
    ev.rule_id    = rule_id
    ev.category   = category
    ev.severity   = severity
    ev.confidence = confidence
    ev.summary    = summary
    ev.evidence   = evidence if evidence is not None else []
    return ev


def _mock_nf(event_type="external_connection_seen", direction="outbound",
             risk="LOW", process="chrome.exe", dest_ip="8.8.8.8"):
    """Erstellt einen MockNetworkFlowHuntEvent für Tests."""
    nf = MagicMock()
    nf.event_id          = "NFE-abcdef01"
    nf.timestamp         = "2026-05-26T10:00:00+00:00"
    nf.event_type        = event_type
    nf.direction         = direction
    nf.risk              = risk
    nf.protocol          = "TCP"
    nf.status            = "ESTABLISHED"
    nf.source_ip         = "192.168.1.10"
    nf.source_port       = 51000
    nf.source_mac        = "AA:BB:CC:DD:EE:FF"
    nf.source_interface  = "Ethernet"
    nf.destination_ip    = dest_ip
    nf.destination_port  = 443
    nf.destination_fqdn  = ""
    nf.geoip_country     = "Ireland"
    nf.geoip_city        = "Dublin"
    nf.geoip_org         = "Amazon.com"
    nf.geoip_asn         = "AS16509"
    nf.process_name      = process
    nf.pid               = 1234
    nf.process_path      = rf"C:\Programs\{process}"
    nf.process_user      = "Admin"
    return nf


_META = ("SCAN-ID-001", "full", "2026-05-26T10:00:00+00:00")


# ─────────────────────────────────────────────────────────────
# build_export_rows
# ─────────────────────────────────────────────────────────────

class TestBuildExportRows(unittest.TestCase):

    def test_empty_inputs_return_empty_list(self):
        rows = build_export_rows([], [], *_META)
        self.assertEqual(rows, [])

    def test_finding_event_kind(self):
        rows = build_export_rows([_mock_finding()], [], *_META)
        self.assertEqual(rows[0]["event_kind"], "finding_event")

    def test_nf_event_kind(self):
        rows = build_export_rows([], [_mock_nf()], *_META)
        self.assertEqual(rows[0]["event_kind"], "network_flow_event")

    def test_finding_events_before_nf_events(self):
        rows = build_export_rows([_mock_finding()], [_mock_nf()], *_META)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["event_kind"], "finding_event")
        self.assertEqual(rows[1]["event_kind"], "network_flow_event")

    def test_scan_meta_in_finding_row(self):
        rows = build_export_rows([_mock_finding()], [], *_META)
        self.assertEqual(rows[0]["scan_id"],         "SCAN-ID-001")
        self.assertEqual(rows[0]["scan_type"],       "full")
        self.assertEqual(rows[0]["scan_created_at"], "2026-05-26T10:00:00+00:00")

    def test_scan_meta_in_nf_row(self):
        rows = build_export_rows([], [_mock_nf()], *_META)
        self.assertEqual(rows[0]["scan_id"],   "SCAN-ID-001")
        self.assertEqual(rows[0]["scan_type"], "full")

    def test_finding_fields_populated(self):
        ev = _mock_finding(rule_id="H-RAL-001", title="VNC lauscht",
                           severity="warning", confidence="high",
                           category="remote_access", summary="Zusammenfassung")
        rows = build_export_rows([ev], [], *_META)
        r = rows[0]
        self.assertEqual(r["rule_id"],    "H-RAL-001")
        self.assertEqual(r["title"],      "VNC lauscht")
        self.assertEqual(r["severity"],   "warning")
        self.assertEqual(r["confidence"], "high")
        self.assertEqual(r["category"],   "remote_access")
        self.assertEqual(r["message"],    "Zusammenfassung")
        self.assertEqual(r["finding_ref"], "H-RAL-001")

    def test_finding_evidence_count(self):
        ev = _mock_finding(evidence=[{"source": "x"}, {"source": "y"}])
        rows = build_export_rows([ev], [], *_META)
        self.assertEqual(rows[0]["evidence_count"], 2)

    def test_finding_empty_evidence_count_zero(self):
        ev = _mock_finding(evidence=[])
        rows = build_export_rows([ev], [], *_META)
        self.assertEqual(rows[0]["evidence_count"], 0)

    def test_nf_fields_populated(self):
        nf = _mock_nf(event_type="listening_port_seen", direction="listen",
                      risk="HIGH", process="tvnserver.exe")
        rows = build_export_rows([], [nf], *_META)
        r = rows[0]
        self.assertEqual(r["event_type"], "listening_port_seen")
        self.assertEqual(r["direction"],  "listen")
        self.assertEqual(r["risk"],       "HIGH")
        self.assertEqual(r["process_name"], "tvnserver.exe")

    def test_nf_bytes_always_none(self):
        """Bytes sind im psutil-Snapshot nicht verfügbar — immer None."""
        rows = build_export_rows([], [_mock_nf()], *_META)
        self.assertIsNone(rows[0]["bytes_sent"])
        self.assertIsNone(rows[0]["bytes_received"])

    def test_nf_collection_method_none(self):
        """collection_method ist nicht in NetworkFlowHuntEvent — immer None."""
        rows = build_export_rows([], [_mock_nf()], *_META)
        self.assertIsNone(rows[0]["collection_method"])

    def test_nf_user_maps_process_user(self):
        """Feld 'user' im Export kommt aus process_user."""
        rows = build_export_rows([], [_mock_nf()], *_META)
        self.assertEqual(rows[0]["user"], "Admin")

    def test_nf_geoip_fields_present(self):
        rows = build_export_rows([], [_mock_nf()], *_META)
        r = rows[0]
        self.assertEqual(r["geoip_country"], "Ireland")
        self.assertEqual(r["geoip_city"],    "Dublin")
        self.assertEqual(r["geoip_org"],     "Amazon.com")
        self.assertEqual(r["geoip_asn"],     "AS16509")

    def test_multiple_flows(self):
        flows = [_mock_nf(dest_ip="8.8.8.8"), _mock_nf(dest_ip="1.1.1.1")]
        rows = build_export_rows([], flows, *_META)
        self.assertEqual(len(rows), 2)

    def test_none_geoip_country_allowed(self):
        """None-Felder dürfen nicht crashen."""
        nf = _mock_nf()
        nf.geoip_country = None
        nf.destination_fqdn = None
        rows = build_export_rows([], [nf], *_META)
        self.assertIsNone(rows[0]["geoip_country"])

    def test_dict_finding_event_supported(self):
        """Finding Event als Dict (aus JSON Store) wird korrekt verarbeitet."""
        ev_dict = {
            "event_id": "EVT-001", "timestamp": "2026-05-26T10:00:00+00:00",
            "title": "Dict Finding", "rule_id": "H-DICT-001",
            "category": "remote_access", "severity": "warning",
            "confidence": "medium", "summary": "Dict summary",
            "evidence": [{"source": "network"}],
        }
        rows = build_export_rows([ev_dict], [], *_META)
        self.assertEqual(rows[0]["event_kind"], "finding_event")
        self.assertEqual(rows[0]["rule_id"],    "H-DICT-001")
        self.assertEqual(rows[0]["evidence_count"], 1)


# ─────────────────────────────────────────────────────────────
# rows_to_json
# ─────────────────────────────────────────────────────────────

class TestRowsToJson(unittest.TestCase):

    def test_empty_list_produces_valid_json(self):
        result = rows_to_json([])
        parsed = json.loads(result)
        self.assertEqual(parsed, [])

    def test_none_field_is_null_in_json(self):
        rows = [{"event_kind": "nf", "geoip_country": None}]
        parsed = json.loads(rows_to_json(rows))
        self.assertIsNone(parsed[0]["geoip_country"])

    def test_finding_event_serialized(self):
        rows = build_export_rows([_mock_finding()], [], *_META)
        parsed = json.loads(rows_to_json(rows))
        self.assertEqual(parsed[0]["event_kind"], "finding_event")

    def test_nf_event_serialized(self):
        rows = build_export_rows([], [_mock_nf()], *_META)
        parsed = json.loads(rows_to_json(rows))
        self.assertEqual(parsed[0]["event_kind"], "network_flow_event")

    def test_scan_id_in_json(self):
        rows = build_export_rows([_mock_finding()], [], *_META)
        parsed = json.loads(rows_to_json(rows))
        self.assertEqual(parsed[0]["scan_id"], "SCAN-ID-001")

    def test_output_is_utf8_compatible(self):
        rows = [{"event_kind": "nf", "geoip_country": "Österreich"}]
        result = rows_to_json(rows)
        self.assertIn("Österreich", result)

    def test_integer_fields_preserved(self):
        rows = build_export_rows([], [_mock_nf()], *_META)
        parsed = json.loads(rows_to_json(rows))
        self.assertEqual(parsed[0]["source_port"], 51000)


# ─────────────────────────────────────────────────────────────
# rows_to_csv
# ─────────────────────────────────────────────────────────────

class TestRowsToCsv(unittest.TestCase):

    def test_empty_list_produces_header_only(self):
        result = rows_to_csv([])
        lines = result.strip().split("\n")
        self.assertEqual(len(lines), 1)
        self.assertIn("event_kind", lines[0])

    def test_header_contains_all_expected_columns(self):
        result = rows_to_csv([])
        header = result.split("\n")[0]
        self.assertIn("event_kind",        header)
        self.assertIn("scan_id",           header)
        self.assertIn("destination_ip",    header)
        self.assertIn("geoip_country",     header)
        self.assertIn("process_name",      header)
        self.assertIn("bytes_sent",        header)

    def test_finding_row_in_csv(self):
        rows = build_export_rows([_mock_finding()], [], *_META)
        csv_str = rows_to_csv(rows)
        self.assertIn("finding_event", csv_str)

    def test_nf_row_in_csv(self):
        rows = build_export_rows([], [_mock_nf()], *_META)
        csv_str = rows_to_csv(rows)
        self.assertIn("network_flow_event", csv_str)

    def test_none_becomes_empty_string_not_none(self):
        """None-Felder werden zu "" in CSV, nicht zum String 'None'."""
        rows = [{"event_kind": "nf", "geoip_country": None, "scan_id": "S"}]
        csv_str = rows_to_csv(rows)
        self.assertNotIn(",None,", csv_str)
        self.assertNotIn(",None\n", csv_str)

    def test_scan_id_in_csv_row(self):
        rows = build_export_rows([_mock_finding()], [], *_META)
        csv_str = rows_to_csv(rows)
        self.assertIn("SCAN-ID-001", csv_str)

    def test_two_rows_three_lines(self):
        """Header + 2 Datenzeilen = 3 Zeilen."""
        rows = build_export_rows([_mock_finding()], [_mock_nf()], *_META)
        lines = rows_to_csv(rows).strip().split("\n")
        self.assertEqual(len(lines), 3)

    def test_utf8_content_in_csv(self):
        nf = _mock_nf()
        nf.geoip_country = "Österreich"
        rows = build_export_rows([], [nf], *_META)
        csv_str = rows_to_csv(rows)
        self.assertIn("Österreich", csv_str)

    def test_all_cols_constant_is_list_of_strings(self):
        self.assertIsInstance(ALL_COLS, list)
        self.assertTrue(all(isinstance(c, str) for c in ALL_COLS))
        self.assertGreater(len(ALL_COLS), 10)


if __name__ == "__main__":
    unittest.main()

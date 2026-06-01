"""Tests fuer N3: network_flow_events — NetworkFlow → HuntEvent Adapter."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from network_flow_events import (
    FLOW_EVENT_TYPES,
    network_flows_to_hunt_events,
)


def _flow(
    direction: str = "outbound",
    status: str = "ESTABLISHED",
    destination_ip: str = "146.75.117.21",
    destination_port: int = 443,
    source_ip: str = "192.168.1.102",
    source_port: int = 52000,
    process_name: str = "brave.exe",
    pid: int = 1234,
    protocol: str = "TCP",
    geoip_country: str = "Ireland",
    geoip_org: str = "Amazon.com",
    geoip_asn: str = "AS16509",
    risk: str = "LOW",
) -> dict:
    """Erstellt einen minimalen NetworkFlow-Dict für Tests."""
    return {
        "flow_id": f"NF-test-{direction}-{destination_ip}",
        "timestamp": "2026-05-26T10:00:00+00:00",
        "source_ip": source_ip,
        "source_port": source_port,
        "source_mac": "AA:BB:CC:DD:EE:FF",
        "source_interface": "Ethernet",
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "destination_fqdn": "",
        "destination_mac": "",
        "protocol": protocol,
        "direction": direction,
        "status": status,
        "process_name": process_name,
        "pid": pid,
        "process_path": rf"C:\Program Files\{process_name}",
        "process_user": "Admin",
        "bytes_sent": None,
        "bytes_received": None,
        "collection_method": "psutil",
        "geoip_country": geoip_country,
        "geoip_country_code": "IE",
        "geoip_city": "Dublin",
        "geoip_org": geoip_org,
        "geoip_asn": geoip_asn,
        "risk": risk,
        "flags": [],
    }


# ─────────────────────────────────────────────────────────────
# Tests: Event-Typen
# ─────────────────────────────────────────────────────────────

class TestEventTypeMapping(unittest.TestCase):

    def test_outbound_public_is_external_connection(self):
        flow = _flow(direction="outbound", destination_ip="8.8.8.8")
        events = network_flows_to_hunt_events([flow])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "external_connection_seen")

    def test_listen_is_listening_port(self):
        flow = _flow(direction="listen", status="LISTEN",
                     destination_ip="", destination_port=5900)
        events = network_flows_to_hunt_events([flow])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "listening_port_seen")

    def test_local_is_local_connection(self):
        flow = _flow(direction="local", destination_ip="192.168.1.1")
        events = network_flows_to_hunt_events([flow])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "local_connection_seen")

    def test_unknown_direction_still_creates_event(self):
        flow = _flow(direction="unknown")
        events = network_flows_to_hunt_events([flow])
        self.assertEqual(len(events), 1)

    def test_all_event_types_in_constants(self):
        required = {"external_connection_seen", "listening_port_seen",
                    "local_connection_seen"}
        for et in required:
            self.assertIn(et, FLOW_EVENT_TYPES)


# ─────────────────────────────────────────────────────────────
# Tests: NetworkFlowHuntEvent Struktur
# ─────────────────────────────────────────────────────────────

class TestNetworkFlowHuntEventStructure(unittest.TestCase):

    def setUp(self):
        flow = _flow()
        self.event = network_flows_to_hunt_events([flow])[0]

    def test_has_event_id(self):
        self.assertTrue(len(self.event.event_id) > 0)

    def test_has_event_type(self):
        self.assertTrue(len(self.event.event_type) > 0)

    def test_has_timestamp(self):
        self.assertTrue(len(self.event.timestamp) > 0)

    def test_source_ip_preserved(self):
        self.assertEqual(self.event.source_ip, "192.168.1.102")

    def test_destination_ip_preserved(self):
        self.assertEqual(self.event.destination_ip, "146.75.117.21")

    def test_process_name_preserved(self):
        self.assertEqual(self.event.process_name, "brave.exe")

    def test_geoip_country_preserved(self):
        self.assertEqual(self.event.geoip_country, "Ireland")

    def test_geoip_org_preserved(self):
        self.assertEqual(self.event.geoip_org, "Amazon.com")

    def test_direction_preserved(self):
        self.assertEqual(self.event.direction, "outbound")

    def test_protocol_preserved(self):
        self.assertEqual(self.event.protocol, "TCP")

    def test_risk_preserved(self):
        self.assertEqual(self.event.risk, "LOW")

    def test_flow_id_in_raw(self):
        self.assertIn("flow_id", self.event.raw)


# ─────────────────────────────────────────────────────────────
# Tests: Titel-Generierung
# ─────────────────────────────────────────────────────────────

class TestTitleGeneration(unittest.TestCase):

    def test_external_title_contains_process_and_dest(self):
        flow = _flow(process_name="chrome.exe", destination_ip="8.8.8.8",
                     destination_port=443)
        event = network_flows_to_hunt_events([flow])[0]
        self.assertIn("chrome.exe", event.title)
        self.assertIn("8.8.8.8", event.title)

    def test_listen_title_contains_port(self):
        flow = _flow(direction="listen", status="LISTEN",
                     destination_ip="", source_port=5900, process_name="tvnserver.exe")
        event = network_flows_to_hunt_events([flow])[0]
        self.assertIn("5900", event.title)

    def test_local_title_indicates_local(self):
        flow = _flow(direction="local", destination_ip="192.168.1.1")
        event = network_flows_to_hunt_events([flow])[0]
        self.assertTrue(len(event.title) > 0)


# ─────────────────────────────────────────────────────────────
# Tests: Batch-Konvertierung
# ─────────────────────────────────────────────────────────────

class TestBatchConversion(unittest.TestCase):

    def test_empty_list(self):
        self.assertEqual(network_flows_to_hunt_events([]), [])

    def test_converts_all(self):
        flows = [
            _flow(direction="outbound", destination_ip="8.8.8.8"),
            _flow(direction="listen", status="LISTEN", destination_ip="",
                  source_port=5900),
            _flow(direction="local", destination_ip="192.168.1.1"),
        ]
        events = network_flows_to_hunt_events(flows)
        self.assertEqual(len(events), 3)

    def test_types_match(self):
        flows = [
            _flow(direction="outbound", destination_ip="8.8.8.8"),
            _flow(direction="listen", status="LISTEN", destination_ip=""),
            _flow(direction="local", destination_ip="192.168.1.1"),
        ]
        events = network_flows_to_hunt_events(flows)
        types = [e.event_type for e in events]
        self.assertIn("external_connection_seen", types)
        self.assertIn("listening_port_seen", types)
        self.assertIn("local_connection_seen", types)

    def test_unique_event_ids(self):
        flows = [_flow(source_port=50000 + i) for i in range(10)]
        events = network_flows_to_hunt_events(flows)
        ids = {e.event_id for e in events}
        self.assertEqual(len(ids), 10)

    def test_invalid_entry_skipped(self):
        flows = [_flow(), {"broken": True}, _flow(direction="listen")]
        try:
            events = network_flows_to_hunt_events(flows)
        except Exception as e:
            self.fail(f"Exception bei defektem Eintrag: {e}")
        self.assertGreaterEqual(len(events), 2)


# ─────────────────────────────────────────────────────────────
# Tests: Risk → Severity Mapping
# ─────────────────────────────────────────────────────────────

class TestRiskSeverityMapping(unittest.TestCase):

    def _sev(self, risk: str) -> str:
        flow = _flow(risk=risk)
        return network_flows_to_hunt_events([flow])[0].severity

    def test_high_risk_is_warning(self):
        self.assertEqual(self._sev("HIGH"), "warning")

    def test_medium_risk_is_info(self):
        self.assertEqual(self._sev("MEDIUM"), "info")

    def test_low_risk_is_info(self):
        self.assertEqual(self._sev("LOW"), "info")

    def test_unknown_risk_defaults_to_info(self):
        self.assertEqual(self._sev(""), "info")


if __name__ == "__main__":
    unittest.main()

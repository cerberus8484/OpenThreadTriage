"""Tests fuer hunting.network_identity und NetworkFlowEvent."""

from __future__ import annotations

import unittest

from hunting.hunt_events import (
    NetworkFlowEvent,
    _extract_network_context,
    _extract_process_context,
    hunt_findings_to_flow_events,
)
from hunting.network_identity import (
    LocalInterface,
    _is_private_ip,
    determine_flow_direction,
    find_mac_for_ip,
)


class TestDetermineFlowDirection(unittest.TestCase):
    """Tests fuer determine_flow_direction()."""

    def test_listen_state(self):
        self.assertEqual(determine_flow_direction("0.0.0.0", "", "LISTENING"), "listen")

    def test_listen_state_upper(self):
        self.assertEqual(determine_flow_direction("0.0.0.0", "", "LISTEN"), "listen")

    def test_no_remote_ip(self):
        self.assertEqual(determine_flow_direction("192.168.1.1", "", ""), "listen")

    def test_remote_wildcard(self):
        self.assertEqual(determine_flow_direction("0.0.0.0", "0.0.0.0", ""), "listen")

    def test_public_remote_is_outbound(self):
        self.assertEqual(determine_flow_direction("192.168.1.1", "142.250.185.110", "ESTABLISHED"), "outbound")

    def test_private_remote_is_local(self):
        self.assertEqual(determine_flow_direction("192.168.1.1", "192.168.1.50", "ESTABLISHED"), "local")

    def test_ten_network_is_local(self):
        self.assertEqual(determine_flow_direction("10.0.0.1", "10.0.0.2", "ESTABLISHED"), "local")

    def test_loopback_is_local(self):
        self.assertEqual(determine_flow_direction("127.0.0.1", "127.0.0.1", "ESTABLISHED"), "local")

    def test_none_values_no_crash(self):
        self.assertEqual(determine_flow_direction(None, None, None), "listen")


class TestFindMacForIp(unittest.TestCase):
    """Tests fuer find_mac_for_ip()."""

    def test_found(self):
        ifaces = [LocalInterface("Ethernet", "AA:BB:CC:DD:EE:FF", ("192.168.1.100",))]
        self.assertEqual(find_mac_for_ip("192.168.1.100", ifaces), "AA:BB:CC:DD:EE:FF")

    def test_not_found(self):
        ifaces = [LocalInterface("Ethernet", "AA:BB:CC:DD:EE:FF", ("192.168.1.100",))]
        self.assertIsNone(find_mac_for_ip("10.0.0.1", ifaces))

    def test_empty_ip(self):
        ifaces = [LocalInterface("Ethernet", "AA:BB:CC:DD:EE:FF", ("192.168.1.100",))]
        self.assertIsNone(find_mac_for_ip("", ifaces))

    def test_empty_identities(self):
        self.assertIsNone(find_mac_for_ip("192.168.1.100", []))


class TestIsPrivateIp(unittest.TestCase):
    """Tests fuer _is_private_ip()."""

    def test_192_168(self):
        self.assertTrue(_is_private_ip("192.168.1.1"))

    def test_10_network(self):
        self.assertTrue(_is_private_ip("10.0.0.1"))

    def test_loopback(self):
        self.assertTrue(_is_private_ip("127.0.0.1"))

    def test_public(self):
        self.assertFalse(_is_private_ip("142.250.185.110"))

    def test_empty(self):
        self.assertFalse(_is_private_ip(""))


class TestHuntFindingsToFlowEvents(unittest.TestCase):
    """Tests fuer hunt_findings_to_flow_events()."""

    def _make_finding_listen(self, **overrides):
        """Finding mit echtem Network-Evidence Format (LISTEN)."""
        base = {
            "rule_id": "H-RAL-001",
            "category": "remote_access",
            "severity": "warning",
            "confidence": "high",
            "title": "Remote-Zugriffsprozess lauscht",
            "summary": "tvnserver.exe lauscht auf Port 5900",
            "recommendation": "Prüfen ob benötigt",
            "evidence": [
                {"source": "network", "check_id": "connection_listen",
                 "title": "tvnserver.exe",
                 "value": "LISTEN 0.0.0.0:5900",
                 "raw_ref": "C:\\Program Files\\TightVNC\\tvnserver.exe"},
                {"source": "process", "check_id": "process_context",
                 "title": "tvnserver.exe",
                 "value": "pid:1234 | signed:True | signer:GlavSoft | parent:services.exe | cmd:tvnserver.exe -service | user:SYSTEM | path:C:\\Program Files\\TightVNC\\tvnserver.exe | start:2026-05-25T10:00:00 | connection:0.0.0.0:5900 LISTEN TCP",
                 "raw_ref": "C:\\Program Files\\TightVNC\\tvnserver.exe"},
            ],
        }
        base.update(overrides)
        return base

    def _make_finding_outbound(self, **overrides):
        """Finding mit echtem Network-Evidence Format (ESTABLISHED outbound)."""
        base = {
            "rule_id": "H-UPO-001",
            "category": "process_context",
            "severity": "warning",
            "confidence": "medium",
            "title": "Unsignierter Prozess mit externer Verbindung",
            "summary": "RoboShadow Agent kommuniziert extern",
            "recommendation": "Prüfen",
            "evidence": [
                {"source": "network", "check_id": "connection_established",
                 "title": "Rubicon.Thames.AgentService.exe",
                 "value": "ESTABLISHED 0.0.0.0:49731 -> 108.128.9.231:443",
                 "raw_ref": "C:\\Program Files\\RoboShadow\\AgentService.exe"},
                {"source": "process", "check_id": "unsigned_network_process",
                 "title": "Rubicon.Thames.AgentService.exe",
                 "value": "pid:7004 | signed:False | signer: | parent:services.exe | cmd:AgentService.exe | user:SYSTEM | path:C:\\Program Files\\RoboShadow\\AgentService.exe | start:2026-05-25T10:00:00 | connection:108.128.9.231:443 ESTABLISHED TCP",
                 "raw_ref": "C:\\Program Files\\RoboShadow\\AgentService.exe"},
            ],
        }
        base.update(overrides)
        return base

    def test_empty_findings_returns_empty(self):
        self.assertEqual(hunt_findings_to_flow_events([]), [])

    def test_single_finding_returns_flow_event(self):
        events = hunt_findings_to_flow_events([self._make_finding_listen()])
        self.assertEqual(len(events), 1)
        self.assertIsInstance(events[0], NetworkFlowEvent)

    def test_flow_event_has_rule_id(self):
        events = hunt_findings_to_flow_events([self._make_finding_listen()])
        self.assertEqual(events[0].rule_id, "H-RAL-001")

    def test_flow_event_has_severity(self):
        events = hunt_findings_to_flow_events([self._make_finding_listen()])
        self.assertEqual(events[0].severity, "warning")

    def test_flow_event_has_direction_listen(self):
        events = hunt_findings_to_flow_events([self._make_finding_listen()])
        self.assertEqual(events[0].direction, "listen")

    def test_flow_event_bytes_dash_when_no_io(self):
        """Bytes zeigen Dash wenn keine I/O-Daten vorhanden."""
        events = hunt_findings_to_flow_events([self._make_finding_listen()])
        self.assertIn(events[0].bytes_sent, ("—", ""))
        self.assertIn(events[0].bytes_received, ("—", ""))

    def test_flow_event_bytes_from_io_counters(self):
        """Bytes werden aus io_read/io_write geparst und formatiert."""
        f = self._make_finding_outbound(evidence=[
            {"source": "process", "check_id": "unsigned_network_process",
             "title": "agent.exe",
             "value": "pid:7004 | signed:False | connection:108.128.9.231:443 ESTABLISHED TCP | io_read:1048576 | io_write:524288",
             "raw_ref": "r"},
        ])
        events = hunt_findings_to_flow_events([f])
        self.assertEqual(events[0].bytes_received, "1.0 MB")
        self.assertEqual(events[0].bytes_sent, "512.0 KB")

    def test_none_evidence_no_crash(self):
        f = self._make_finding_listen(evidence=None)
        events = hunt_findings_to_flow_events([f])
        self.assertEqual(len(events), 1)

    def test_outbound_direction(self):
        events = hunt_findings_to_flow_events([self._make_finding_outbound()])
        self.assertEqual(events[0].direction, "outbound")

    def test_outbound_extracts_remote_ip(self):
        events = hunt_findings_to_flow_events([self._make_finding_outbound()])
        self.assertEqual(events[0].destination_ip, "108.128.9.231")
        self.assertEqual(events[0].destination_port, "443")

    def test_listen_extracts_local_ip(self):
        events = hunt_findings_to_flow_events([self._make_finding_listen()])
        self.assertEqual(events[0].source_ip, "0.0.0.0")
        self.assertEqual(events[0].source_port, "5900")

    def test_process_name_from_evidence_title(self):
        events = hunt_findings_to_flow_events([self._make_finding_outbound()])
        self.assertEqual(events[0].process_name, "Rubicon.Thames.AgentService.exe")

    def test_process_pid_from_evidence(self):
        events = hunt_findings_to_flow_events([self._make_finding_outbound()])
        self.assertEqual(events[0].pid, "7004")

    def test_process_path_from_evidence(self):
        events = hunt_findings_to_flow_events([self._make_finding_outbound()])
        self.assertIn("RoboShadow", events[0].process_path)

    def test_process_parent_from_evidence(self):
        events = hunt_findings_to_flow_events([self._make_finding_outbound()])
        self.assertEqual(events[0].parent_process, "services.exe")

    def test_process_signed_from_evidence(self):
        events = hunt_findings_to_flow_events([self._make_finding_outbound()])
        self.assertEqual(events[0].signed, "False")

    def test_hostname_passed_through(self):
        events = hunt_findings_to_flow_events(
            [self._make_finding_listen()], hostname="DESKTOP-XYZ",
        )
        self.assertEqual(events[0].source_host, "DESKTOP-XYZ")

    def test_multiple_findings(self):
        events = hunt_findings_to_flow_events([
            self._make_finding_listen(),
            self._make_finding_outbound(),
        ])
        self.assertEqual(len(events), 2)

    def test_source_mac_set_via_identity(self):
        ifaces = [LocalInterface("Ethernet", "AA:BB:CC:DD:EE:FF", ("0.0.0.0",))]
        events = hunt_findings_to_flow_events(
            [self._make_finding_listen()], local_identities=ifaces,
        )
        self.assertEqual(events[0].source_mac, "AA:BB:CC:DD:EE:FF")

    def test_source_mac_via_fallback_ip(self):
        """Fallback: LISTEN-Socket hat source_ip=0.0.0.0 → iface-IP wird verwendet.

        Der Fallback weist dem LISTEN-Event die erste routbare iface-IP zu.
        Damit findet find_mac_for_ip() die MAC auch ohne direkten IP-Match.
        """
        ifaces = [LocalInterface("Ethernet", "AA:BB:CC:DD:EE:FF", ("10.0.0.1",))]
        events = hunt_findings_to_flow_events(
            [self._make_finding_listen()], local_identities=ifaces,
        )
        # Fallback belegt source_ip mit "10.0.0.1" → MAC wird gefunden
        self.assertEqual(events[0].source_mac, "AA:BB:CC:DD:EE:FF")

    def test_source_mac_empty_when_no_identities(self):
        """Ohne Identities bleibt source_mac leer."""
        events = hunt_findings_to_flow_events(
            [self._make_finding_listen()], local_identities=[],
        )
        self.assertEqual(events[0].source_mac, "")


class TestExtractProcessContext(unittest.TestCase):
    """Tests fuer _extract_process_context() — echtes key:value Format."""

    def test_extracts_from_real_process_evidence(self):
        ev = [{"source": "process", "check_id": "process_context",
               "title": "tvnserver.exe",
               "value": "pid:1234 | signed:True | signer:GlavSoft | parent:services.exe | cmd:tvn.exe -service | user:SYSTEM | path:C:\\TightVNC\\tvn.exe",
               "raw_ref": "r"}]
        ctx = _extract_process_context(ev)
        self.assertEqual(ctx["name"], "tvnserver.exe")
        self.assertEqual(ctx["pid"], "1234")
        self.assertEqual(ctx["signed"], "True")
        self.assertEqual(ctx["signer"], "GlavSoft")
        self.assertEqual(ctx["parent"], "services.exe")
        self.assertEqual(ctx["user"], "SYSTEM")
        self.assertIn("TightVNC", ctx["path"])

    def test_extracts_connection_info(self):
        ev = [{"source": "process", "check_id": "unsigned_network_process",
               "title": "agent.exe",
               "value": "pid:7004 | signed:False | signer: | parent:services.exe | connection:108.128.9.231:443 ESTABLISHED TCP",
               "raw_ref": "r"}]
        ctx = _extract_process_context(ev)
        self.assertEqual(ctx["remote_ip"], "108.128.9.231")
        self.assertEqual(ctx["remote_port"], "443")
        self.assertEqual(ctx["state"], "ESTABLISHED")
        self.assertEqual(ctx["protocol"], "TCP")

    def test_extracts_name_from_network_title(self):
        ev = [{"source": "network", "check_id": "connection_listen",
               "value": "LISTEN 0.0.0.0:5900",
               "title": "tvnserver.exe", "raw_ref": "r"}]
        ctx = _extract_process_context(ev)
        self.assertEqual(ctx.get("name"), "tvnserver.exe")

    def test_empty_evidence(self):
        ctx = _extract_process_context([])
        self.assertEqual(ctx, {})


class TestExtractNetworkContext(unittest.TestCase):
    """Tests fuer _extract_network_context() — echtes Format."""

    def test_extracts_listen_state(self):
        ev = [{"source": "network", "check_id": "connection_listen",
               "value": "LISTEN 0.0.0.0:5900",
               "title": "tvnserver.exe", "raw_ref": "r"}]
        ctx = _extract_network_context(ev)
        self.assertEqual(ctx.get("state"), "LISTEN")
        self.assertEqual(ctx.get("local_ip"), "0.0.0.0")
        self.assertEqual(ctx.get("local_port"), "5900")

    def test_extracts_arrow_format_established(self):
        ev = [{"source": "network", "check_id": "connection_established",
               "value": "ESTABLISHED 0.0.0.0:49731 -> 108.128.9.231:443",
               "title": "agent.exe", "raw_ref": "r"}]
        ctx = _extract_network_context(ev)
        self.assertEqual(ctx.get("state"), "ESTABLISHED")
        self.assertEqual(ctx.get("local_ip"), "0.0.0.0")
        self.assertEqual(ctx.get("local_port"), "49731")
        self.assertEqual(ctx.get("remote_ip"), "108.128.9.231")
        self.assertEqual(ctx.get("remote_port"), "443")

    def test_extracts_from_process_connection(self):
        ev = [{"source": "process", "check_id": "process_context",
               "value": "pid:7004 | connection:108.128.9.231:443 ESTABLISHED TCP",
               "title": "agent.exe", "raw_ref": "r"}]
        ctx = _extract_network_context(ev)
        self.assertEqual(ctx.get("remote_ip"), "108.128.9.231")
        self.assertEqual(ctx.get("remote_port"), "443")
        self.assertEqual(ctx.get("state"), "ESTABLISHED")
        self.assertEqual(ctx.get("protocol"), "TCP")

    def test_empty_evidence(self):
        ctx = _extract_network_context([])
        self.assertEqual(ctx, {})


if __name__ == "__main__":
    unittest.main()

"""Tests fuer hunting.hunt_events — HuntEvent Datenmodell und Adapter."""

from __future__ import annotations

import unittest

from collectors.base_collector import CollectedArtifact
from hunting.hunt_events import HuntEvent, network_artifacts_to_hunt_events


class TestHuntEventDataclass(unittest.TestCase):
    """Tests fuer das HuntEvent Datenmodell."""

    def test_create_hunt_event(self):
        """HuntEvent kann mit allen Feldern erstellt werden."""
        ev = HuntEvent(
            event_id="EVT-test-001",
            event_type="connection_seen",
            source="network_snapshot",
            title="TCP Connection",
            value="192.168.1.1:443",
            timestamp="2025-01-01T00:00:00Z",
            artifact_refs=("netstat",),
            raw={"ip": "192.168.1.1"},
        )
        self.assertEqual(ev.event_id, "EVT-test-001")
        self.assertEqual(ev.event_type, "connection_seen")

    def test_hunt_event_is_frozen(self):
        """HuntEvent ist immutable (frozen)."""
        ev = HuntEvent(
            event_id="EVT-x", event_type="t", source="s",
            title="t", value="v", timestamp="ts",
        )
        with self.assertRaises(AttributeError):
            ev.event_id = "changed"  # type: ignore[misc]

    def test_hunt_event_defaults(self):
        """HuntEvent hat sinnvolle Defaults fuer optionale Felder."""
        ev = HuntEvent(
            event_id="EVT-x", event_type="t", source="s",
            title="t", value="v", timestamp="ts",
        )
        self.assertEqual(ev.artifact_refs, ())
        self.assertEqual(ev.raw, {})

    def test_hunt_event_raw_is_dict(self):
        """raw-Feld ist ein dict."""
        ev = HuntEvent(
            event_id="EVT-x", event_type="t", source="s",
            title="t", value="v", timestamp="ts",
            raw={"key": "value"},
        )
        self.assertIsInstance(ev.raw, dict)
        self.assertEqual(ev.raw["key"], "value")


class TestNetworkArtifactsToHuntEvents(unittest.TestCase):
    """Tests fuer network_artifacts_to_hunt_events()."""

    def test_empty_input_returns_empty(self):
        """Leere Artifact-Liste ergibt leere Event-Liste."""
        result = network_artifacts_to_hunt_events([])
        self.assertEqual(result, [])

    def test_active_connection_becomes_connection_seen(self):
        """active_connection Artifact wird zu connection_seen Event."""
        art = CollectedArtifact(
            source="network",
            artifact_type="active_connection",
            name="tcp_connection",
            value="192.168.1.10:51234 -> 142.250.185.110:443 ESTABLISHED",
            raw_ref="netstat",
            timestamp="2025-01-01T00:00:00Z",
        )
        events = network_artifacts_to_hunt_events([art])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "connection_seen")
        self.assertIn("192.168.1.10", events[0].value)

    def test_listening_port_becomes_listening_port_seen(self):
        """listening_port Artifact wird zu listening_port_seen Event."""
        art = CollectedArtifact(
            source="network",
            artifact_type="listening_port",
            name="listening",
            value="0.0.0.0:5800 LISTENING",
            raw_ref="netstat",
            timestamp="2025-01-01T00:00:00Z",
        )
        events = network_artifacts_to_hunt_events([art])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "listening_port_seen")

    def test_arp_entry_becomes_arp_neighbor_seen(self):
        """arp_entry Artifact wird zu arp_neighbor_seen Event."""
        art = CollectedArtifact(
            source="network",
            artifact_type="arp_entry",
            name="arp_neighbor",
            value="192.168.1.1  aa-bb-cc-dd-ee-ff  dynamic",
            raw_ref="arp -a",
            timestamp="2025-01-01T00:00:00Z",
        )
        events = network_artifacts_to_hunt_events([art])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "arp_neighbor_seen")

    def test_interface_becomes_network_interface_seen(self):
        """network_interface wird zu network_interface_seen."""
        art = CollectedArtifact(
            source="network",
            artifact_type="network_interface",
            name="Ethernet",
            value="192.168.1.100/24",
            raw_ref="Get-NetIPAddress",
            timestamp="2025-01-01T00:00:00Z",
        )
        events = network_artifacts_to_hunt_events([art])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "network_interface_seen")

    def test_dns_config_becomes_dns_config_seen(self):
        """dns_config wird zu dns_config_seen."""
        art = CollectedArtifact(
            source="network",
            artifact_type="dns_config",
            name="DNS:Ethernet",
            value="8.8.8.8, 8.8.4.4",
            raw_ref="Get-DnsClientServerAddress",
            timestamp="2025-01-01T00:00:00Z",
        )
        events = network_artifacts_to_hunt_events([art])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "dns_config_seen")

    def test_route_becomes_route_seen(self):
        """route_entry wird zu route_seen."""
        art = CollectedArtifact(
            source="network",
            artifact_type="route_entry",
            name="route",
            value="0.0.0.0/0 via 192.168.1.1",
            raw_ref="route print",
            timestamp="2025-01-01T00:00:00Z",
        )
        events = network_artifacts_to_hunt_events([art])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "route_seen")

    def test_unknown_artifact_type_skipped(self):
        """Unbekannter artifact_type wird uebersprungen."""
        art = CollectedArtifact(
            source="network",
            artifact_type="unknown_thing",
            name="x",
            value="y",
            raw_ref=None,
            timestamp="2025-01-01T00:00:00Z",
        )
        events = network_artifacts_to_hunt_events([art])
        self.assertEqual(len(events), 0)

    def test_event_ids_are_stable(self):
        """Gleiche Eingabe erzeugt gleiche Event-ID."""
        art = CollectedArtifact(
            source="network",
            artifact_type="listening_port",
            name="listening",
            value="0.0.0.0:80 LISTENING",
            raw_ref="netstat",
            timestamp="2025-01-01T00:00:00Z",
        )
        events1 = network_artifacts_to_hunt_events([art])
        events2 = network_artifacts_to_hunt_events([art])
        self.assertEqual(events1[0].event_id, events2[0].event_id)

    def test_event_has_artifact_refs(self):
        """Event enthaelt artifact_refs aus raw_ref."""
        art = CollectedArtifact(
            source="network",
            artifact_type="active_connection",
            name="conn",
            value="1.2.3.4:80",
            raw_ref="netstat",
            timestamp="2025-01-01T00:00:00Z",
        )
        events = network_artifacts_to_hunt_events([art])
        self.assertIn("netstat", events[0].artifact_refs)

    def test_event_raw_contains_original_data(self):
        """Event.raw enthaelt Originaldaten."""
        art = CollectedArtifact(
            source="network",
            artifact_type="arp_entry",
            name="arp",
            value="192.168.1.1 aa:bb:cc:dd:ee:ff",
            raw_ref="arp -a",
            timestamp="2025-01-01T00:00:00Z",
        )
        events = network_artifacts_to_hunt_events([art])
        self.assertIn("value", events[0].raw)
        self.assertIn("192.168.1.1", events[0].raw["value"])

    def test_none_raw_ref_no_crash(self):
        """raw_ref=None crasht nicht, artifact_refs ist leer."""
        art = CollectedArtifact(
            source="network",
            artifact_type="listening_port",
            name="x",
            value="v",
            raw_ref=None,
            timestamp="2025-01-01T00:00:00Z",
        )
        events = network_artifacts_to_hunt_events([art])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].artifact_refs, ())

    def test_multiple_artifacts_produce_multiple_events(self):
        """Mehrere Artifacts erzeugen mehrere Events."""
        arts = [
            CollectedArtifact("network", "active_connection", "c1", "a", None, "ts"),
            CollectedArtifact("network", "listening_port", "l1", "b", None, "ts"),
            CollectedArtifact("network", "arp_entry", "a1", "c", None, "ts"),
        ]
        events = network_artifacts_to_hunt_events(arts)
        self.assertEqual(len(events), 3)
        types = {e.event_type for e in events}
        self.assertIn("connection_seen", types)
        self.assertIn("listening_port_seen", types)
        self.assertIn("arp_neighbor_seen", types)

    def test_dict_artifact_also_works(self):
        """Adapter verarbeitet auch dict-Artifacts (Robustheit)."""
        art_dict = {
            "source": "network",
            "artifact_type": "active_connection",
            "name": "conn",
            "value": "1.2.3.4:443",
            "raw_ref": "netstat",
            "timestamp": "2025-01-01T00:00:00Z",
        }
        events = network_artifacts_to_hunt_events([art_dict])
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].event_type, "connection_seen")


if __name__ == "__main__":
    unittest.main()

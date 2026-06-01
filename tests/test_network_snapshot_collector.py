"""Tests fuer collectors.network.snapshot — Network Snapshot Collector N1."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from collectors.base_collector import CollectedArtifact


class TestCollectNetworkSnapshot(unittest.TestCase):
    """Tests fuer collect_network_snapshot()."""

    def test_returns_list(self):
        """collect_network_snapshot() gibt immer eine Liste zurueck."""
        from collectors.network.snapshot import collect_network_snapshot
        result = collect_network_snapshot()
        self.assertIsInstance(result, list)

    def test_all_items_are_collected_artifacts(self):
        """Alle Ergebnisse sind CollectedArtifact-Instanzen."""
        from collectors.network.snapshot import collect_network_snapshot
        for item in collect_network_snapshot():
            self.assertIsInstance(item, CollectedArtifact)

    def test_artifacts_have_source_network(self):
        """Alle Artifacts haben source='network'."""
        from collectors.network.snapshot import collect_network_snapshot
        for item in collect_network_snapshot():
            self.assertEqual(item.source, "network")

    def test_artifacts_have_timestamp(self):
        """Alle Artifacts haben einen Timestamp."""
        from collectors.network.snapshot import collect_network_snapshot
        for item in collect_network_snapshot():
            self.assertTrue(item.timestamp, "Timestamp darf nicht leer sein")

    def test_artifact_types_are_known(self):
        """Alle artifact_types gehoeren zum Network-Snapshot-Schema."""
        known = {
            "network_interface", "dns_config", "route_entry",
            "active_connection", "listening_port", "arp_entry",
        }
        from collectors.network.snapshot import collect_network_snapshot
        for item in collect_network_snapshot():
            self.assertIn(item.artifact_type, known,
                          f"Unbekannter artifact_type: {item.artifact_type}")


class TestCollectNetworkSnapshotCrashSafe(unittest.TestCase):
    """Crash-Safety: einzelne Sub-Collectors duerfen fehlschlagen."""

    @patch("collectors.network.snapshot._collect_interfaces", side_effect=RuntimeError("boom"))
    @patch("collectors.network.snapshot._collect_dns_config", return_value=[])
    @patch("collectors.network.snapshot._collect_routing_table", return_value=[])
    @patch("collectors.network.snapshot._collect_active_connections", return_value=[])
    @patch("collectors.network.snapshot._collect_listening_ports", return_value=[])
    @patch("collectors.network.snapshot._collect_arp_cache", return_value=[])
    def test_interface_crash_does_not_break_snapshot(self, *_mocks):
        """Interface-Collector crasht -> Snapshot laeuft weiter."""
        from collectors.network.snapshot import collect_network_snapshot
        result = collect_network_snapshot()
        self.assertIsInstance(result, list)

    @patch("collectors.network.snapshot._run_cmd", return_value="")
    def test_empty_cmd_output_no_crash(self, _mock):
        """Leere Kommando-Ausgabe erzeugt leere Liste, keinen Crash."""
        from collectors.network.snapshot import collect_network_snapshot
        result = collect_network_snapshot()
        self.assertIsInstance(result, list)

    @patch("collectors.network.snapshot._run_cmd", side_effect=Exception("cmd failed"))
    def test_cmd_exception_no_crash(self, _mock):
        """Kommando-Exception erzeugt leere Liste, keinen Crash."""
        from collectors.network.snapshot import collect_network_snapshot
        result = collect_network_snapshot()
        self.assertIsInstance(result, list)


class TestCollectInterfaces(unittest.TestCase):
    """Tests fuer _collect_interfaces()."""

    @patch("collectors.network.snapshot._run_cmd")
    @patch("collectors.network.snapshot.platform")
    def test_windows_parses_interface(self, mock_platform, mock_cmd):
        mock_platform.system.return_value = "Windows"
        mock_cmd.return_value = (
            "InterfaceAlias   IPAddress      PrefixLength\n"
            "--------------   ---------      ------------\n"
            "Ethernet         192.168.1.100  24\n"
            "Loopback         127.0.0.1      8\n"
        )
        from collectors.network.snapshot import _collect_interfaces
        result = _collect_interfaces("2025-01-01T00:00:00Z")
        self.assertTrue(len(result) >= 2)
        self.assertEqual(result[0].artifact_type, "network_interface")
        self.assertIn("192.168.1.100", result[0].value)


class TestCollectActiveConnections(unittest.TestCase):
    """Tests fuer _collect_active_connections()."""

    @patch("collectors.network.snapshot._run_cmd")
    @patch("collectors.network.snapshot.platform")
    def test_windows_parses_established(self, mock_platform, mock_cmd):
        mock_platform.system.return_value = "Windows"
        mock_cmd.return_value = (
            "  TCP    192.168.1.10:51234    142.250.185.110:443    ESTABLISHED\n"
            "  TCP    192.168.1.10:51240    20.190.159.4:443       ESTABLISHED\n"
            "  TCP    0.0.0.0:135           0.0.0.0:0              LISTENING\n"
        )
        from collectors.network.snapshot import _collect_active_connections
        result = _collect_active_connections("2025-01-01T00:00:00Z")
        self.assertEqual(len(result), 2)
        for a in result:
            self.assertEqual(a.artifact_type, "active_connection")
            self.assertIn("ESTABLISHED", a.value)


class TestCollectListeningPorts(unittest.TestCase):
    """Tests fuer _collect_listening_ports()."""

    @patch("collectors.network.snapshot._run_cmd")
    @patch("collectors.network.snapshot.platform")
    def test_windows_parses_listening(self, mock_platform, mock_cmd):
        mock_platform.system.return_value = "Windows"
        mock_cmd.return_value = (
            "  TCP    0.0.0.0:135           0.0.0.0:0              LISTENING\n"
            "  TCP    0.0.0.0:5800          0.0.0.0:0              LISTENING\n"
            "  TCP    192.168.1.10:443      20.1.2.3:80            ESTABLISHED\n"
        )
        from collectors.network.snapshot import _collect_listening_ports
        result = _collect_listening_ports("2025-01-01T00:00:00Z")
        self.assertEqual(len(result), 2)
        for a in result:
            self.assertEqual(a.artifact_type, "listening_port")
            self.assertIn("LISTENING", a.value)


class TestCollectArpCache(unittest.TestCase):
    """Tests fuer _collect_arp_cache()."""

    @patch("collectors.network.snapshot._run_cmd")
    def test_parses_arp_entries(self, mock_cmd):
        mock_cmd.return_value = (
            "Interface: 192.168.1.100 --- 0xa\n"
            "  192.168.1.1          aa-bb-cc-dd-ee-ff     dynamic\n"
            "  192.168.1.254        11-22-33-44-55-66     dynamic\n"
        )
        from collectors.network.snapshot import _collect_arp_cache
        result = _collect_arp_cache("2025-01-01T00:00:00Z")
        self.assertEqual(len(result), 2)
        for a in result:
            self.assertEqual(a.artifact_type, "arp_entry")


class TestCollectDnsConfig(unittest.TestCase):
    """Tests fuer _collect_dns_config()."""

    @patch("collectors.network.snapshot._run_cmd")
    @patch("collectors.network.snapshot.platform")
    def test_windows_parses_dns(self, mock_platform, mock_cmd):
        mock_platform.system.return_value = "Windows"
        mock_cmd.return_value = (
            "InterfaceAlias  ServerAddresses\n"
            "--------------  ---------------\n"
            "Ethernet        {8.8.8.8, 8.8.4.4}\n"
        )
        from collectors.network.snapshot import _collect_dns_config
        result = _collect_dns_config("2025-01-01T00:00:00Z")
        self.assertTrue(len(result) >= 1)
        self.assertEqual(result[0].artifact_type, "dns_config")
        self.assertIn("8.8.8.8", result[0].value)


class TestRunCmd(unittest.TestCase):
    """Tests fuer _run_cmd() Hilfsfunktion."""

    def test_returns_string(self):
        """_run_cmd gibt immer einen String zurueck."""
        from collectors.network.snapshot import _run_cmd
        result = _run_cmd(["echo", "hello"])
        self.assertIsInstance(result, str)

    def test_nonexistent_command_returns_empty(self):
        """Nicht existierendes Kommando gibt leeren String zurueck."""
        from collectors.network.snapshot import _run_cmd
        result = _run_cmd(["__nonexistent_cmd_99__"])
        self.assertEqual(result, "")


if __name__ == "__main__":
    unittest.main()

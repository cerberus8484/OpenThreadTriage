"""Tests fuer network_flow — NetworkFlow Datenmodell und Adapter."""

from __future__ import annotations

import socket
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent.parent))

import network_flow as _nf_module
from network_flow import (
    NetworkFlow,
    flows_to_dicts,
    network_result_to_flow,
    network_results_to_flows,
)

# ─────────────────────────────────────────────────────────────
# Fixtures
# ─────────────────────────────────────────────────────────────

def _established(
    remote_ip: str = "146.75.117.21",
    remote_port: int = 443,
    process: str = "brave.exe",
    local_ip: str = "192.168.1.102",
    local_port: int = 49208,
    country: str = "Ireland",
    org: str = "Amazon.com, Inc.",
    asn: str = "AS16509 Amazon.com, Inc.",
) -> dict:
    return {
        "status": "ESTABLISHED",
        "local_ip": local_ip, "local_port": local_port,
        "local_addr": f"{local_ip}:{local_port}",
        "remote_ip": remote_ip, "remote_port": remote_port,
        "protocol": "TCP",
        "process": process,
        "proc_exe": rf"C:\Program Files\{process}",
        "proc_user": "CERBERUS\\Admin",
        "pid": 1234,
        "flags": [], "risk": "LOW",
        "country": country, "org": org, "asn": asn, "city": "Dublin",
    }


def _listen(
    local_port: int = 5900,
    process: str = "tvnserver.exe",
) -> dict:
    return {
        "status": "LISTEN",
        "local_ip": "0.0.0.0", "local_port": local_port,
        "local_addr": f"0.0.0.0:{local_port}",
        "remote_ip": "", "remote_port": 0,
        "protocol": "TCP",
        "process": process,
        "proc_exe": rf"C:\TightVNC\{process}",
        "proc_user": "CERBERUS\\Admin",
        "pid": 5678,
        "flags": [], "risk": "HIGH",
        "country": "", "org": "", "asn": "", "city": "",
    }


# ─────────────────────────────────────────────────────────────
# Tests: NetworkFlow Struktur
# ─────────────────────────────────────────────────────────────

class TestNetworkFlowStructure(unittest.TestCase):
    def test_is_frozen(self):
        flow = network_result_to_flow(_established())
        with self.assertRaises((AttributeError, TypeError)):
            flow.process_name = "x"  # type: ignore[misc]

    def test_has_flow_id(self):
        flow = network_result_to_flow(_established())
        self.assertTrue(len(flow.flow_id) > 0)

    def test_has_timestamp(self):
        flow = network_result_to_flow(_established())
        self.assertTrue(len(flow.timestamp) > 0)

    def test_collection_method_is_psutil(self):
        flow = network_result_to_flow(_established())
        self.assertEqual(flow.collection_method, "psutil")

    def test_bytes_are_none_psutil(self):
        """psutil liefert keine per-connection bytes — explizit None."""
        flow = network_result_to_flow(_established())
        self.assertIsNone(flow.bytes_sent)
        self.assertIsNone(flow.bytes_received)


# ─────────────────────────────────────────────────────────────
# Tests: ESTABLISHED Verbindung
# ─────────────────────────────────────────────────────────────

class TestEstablishedFlow(unittest.TestCase):
    def setUp(self):
        self.flow = network_result_to_flow(_established())

    def test_source_ip(self):
        self.assertEqual(self.flow.source_ip, "192.168.1.102")

    def test_source_port(self):
        self.assertEqual(self.flow.source_port, 49208)

    def test_destination_ip(self):
        self.assertEqual(self.flow.destination_ip, "146.75.117.21")

    def test_destination_port(self):
        self.assertEqual(self.flow.destination_port, 443)

    def test_protocol(self):
        self.assertEqual(self.flow.protocol, "TCP")

    def test_status(self):
        self.assertEqual(self.flow.status, "ESTABLISHED")

    def test_direction_is_outbound(self):
        self.assertEqual(self.flow.direction, "outbound")

    def test_process_name(self):
        self.assertEqual(self.flow.process_name, "brave.exe")

    def test_pid(self):
        self.assertEqual(self.flow.pid, 1234)

    def test_process_path(self):
        self.assertIn("brave.exe", self.flow.process_path or "")

    def test_process_user(self):
        self.assertIn("Admin", self.flow.process_user or "")

    def test_geoip_country(self):
        self.assertEqual(self.flow.geoip_country, "Ireland")

    def test_geoip_org(self):
        self.assertIn("Amazon", self.flow.geoip_org or "")

    def test_geoip_asn(self):
        self.assertIn("AS16509", self.flow.geoip_asn or "")

    def test_raw_preserved(self):
        self.assertIsInstance(self.flow.raw, dict)
        self.assertIn("status", self.flow.raw)


# ─────────────────────────────────────────────────────────────
# Tests: LISTEN Socket
# ─────────────────────────────────────────────────────────────

class TestListenFlow(unittest.TestCase):
    def setUp(self):
        self.flow = network_result_to_flow(_listen())

    def test_direction_is_listen(self):
        self.assertEqual(self.flow.direction, "listen")

    def test_status(self):
        self.assertEqual(self.flow.status, "LISTEN")

    def test_source_port(self):
        self.assertEqual(self.flow.source_port, 5900)

    def test_destination_ip_empty(self):
        self.assertFalse(self.flow.destination_ip)

    def test_no_geoip_for_empty_remote(self):
        self.assertIsNone(self.flow.geoip_country)


# ─────────────────────────────────────────────────────────────
# Tests: Richtungsbestimmung
# ─────────────────────────────────────────────────────────────

class TestDirection(unittest.TestCase):
    def test_established_public_is_outbound(self):
        flow = network_result_to_flow(_established(remote_ip="8.8.8.8"))
        self.assertEqual(flow.direction, "outbound")

    def test_established_private_is_local(self):
        flow = network_result_to_flow(_established(remote_ip="192.168.1.1"))
        self.assertEqual(flow.direction, "local")

    def test_listen_is_listen(self):
        flow = network_result_to_flow(_listen())
        self.assertEqual(flow.direction, "listen")

    def test_no_remote_is_listen(self):
        net = _established(remote_ip="")
        flow = network_result_to_flow(net)
        self.assertEqual(flow.direction, "listen")


# ─────────────────────────────────────────────────────────────
# Tests: Batch-Konvertierung
# ─────────────────────────────────────────────────────────────

class TestBatchConversion(unittest.TestCase):
    def test_empty_list(self):
        self.assertEqual(network_results_to_flows([]), [])

    def test_converts_all(self):
        nets = [_established(), _listen()]
        flows = network_results_to_flows(nets)
        self.assertEqual(len(flows), 2)

    def test_all_are_network_flow(self):
        flows = network_results_to_flows([_established(), _listen()])
        for f in flows:
            self.assertIsInstance(f, NetworkFlow)

    def test_unique_flow_ids(self):
        nets = [_established(local_port=i) for i in range(10)]
        flows = network_results_to_flows(nets)
        ids = {f.flow_id for f in flows}
        self.assertEqual(len(ids), 10)

    def test_invalid_entry_skipped(self):
        """Defekte Eintraege werden uebersprungen — kein Crash."""
        nets = [_established(), {"broken": True}, _listen()]
        try:
            flows = network_results_to_flows(nets)
        except Exception as e:
            self.fail(f"Exception bei defektem Eintrag: {e}")
        self.assertGreaterEqual(len(flows), 2)


# ─────────────────────────────────────────────────────────────
# Tests: GeoIP Felder leer bei privaten IPs
# ─────────────────────────────────────────────────────────────

class TestGeoIPFields(unittest.TestCase):
    def test_private_remote_has_no_geoip(self):
        flow = network_result_to_flow(_established(
            remote_ip="192.168.1.1",
            country="", org="", asn="",
        ))
        self.assertIsNone(flow.geoip_country)
        self.assertIsNone(flow.geoip_org)

    def test_public_remote_uses_country_field(self):
        flow = network_result_to_flow(_established(
            remote_ip="8.8.8.8",
            country="United States",
            org="Google LLC",
            asn="AS15169 Google LLC",
        ))
        self.assertEqual(flow.geoip_country, "United States")
        self.assertEqual(flow.geoip_org, "Google LLC")

    def test_unknown_country_becomes_none(self):
        flow = network_result_to_flow(_established(
            remote_ip="8.8.8.8", country="Unknown", org="", asn=""
        ))
        self.assertIsNone(flow.geoip_country)


# ─────────────────────────────────────────────────────────────
# Tests: FQDN-Auflösung für öffentliche Destination IPs
# ─────────────────────────────────────────────────────────────

class TestFqdnResolution(unittest.TestCase):
    """FQDN-Aufloesung fuer oeffentliche Destination IPs in NetworkFlows.

    Erwartet:
    - Oeffentliche IP mit PTR-Record → destination_fqdn gesetzt
    - Private / Loopback / Listen-IPs → kein Resolver-Aufruf, None
    - Resolver-Fehler → None, kein Absturz
    - Mehrere Flows zur gleichen IP → Resolver nur einmal aufgerufen (Cache)
    - flows_to_dicts() serialisiert None als '' und String als String
    """

    def setUp(self) -> None:
        """lru_cache leeren — Test-Isolation bei gecachten Lookups."""
        _nf_module._resolve_fqdn_for_flow.cache_clear()

    def test_public_ip_sets_destination_fqdn(self) -> None:
        """Oeffentliche IP mit Reverse-DNS → destination_fqdn gesetzt."""
        with patch("socket.gethostbyaddr", return_value=("dns.google", [], ["8.8.8.8"])):
            flows = network_results_to_flows([_established(remote_ip="8.8.8.8")])
        self.assertEqual(flows[0].destination_fqdn, "dns.google")

    def test_private_ip_has_no_fqdn(self) -> None:
        """Private IP → kein Resolver-Aufruf → destination_fqdn ist None."""
        with patch("socket.gethostbyaddr") as mock_gba:
            flows = network_results_to_flows([_established(remote_ip="192.168.1.1")])
        mock_gba.assert_not_called()
        self.assertIsNone(flows[0].destination_fqdn)

    def test_loopback_has_no_fqdn(self) -> None:
        """127.0.0.1 ist privat → kein Resolver-Aufruf → None."""
        with patch("socket.gethostbyaddr") as mock_gba:
            flows = network_results_to_flows([_established(remote_ip="127.0.0.1")])
        mock_gba.assert_not_called()
        self.assertIsNone(flows[0].destination_fqdn)

    def test_empty_remote_ip_no_fqdn(self) -> None:
        """LISTEN-Socket ohne remote_ip → kein Resolver-Aufruf."""
        with patch("socket.gethostbyaddr") as mock_gba:
            flows = network_results_to_flows([_listen()])
        mock_gba.assert_not_called()
        # destination_fqdn ist None fuer Listen-Sockets
        self.assertIsNone(flows[0].destination_fqdn)

    def test_link_local_has_no_fqdn(self) -> None:
        """169.254.x.x (APIPA) → privat → kein Resolver-Aufruf."""
        with patch("socket.gethostbyaddr") as mock_gba:
            flows = network_results_to_flows([_established(remote_ip="169.254.1.1")])
        mock_gba.assert_not_called()
        self.assertIsNone(flows[0].destination_fqdn)

    def test_resolver_herror_gives_none(self) -> None:
        """Resolver: kein PTR-Eintrag → None, kein Absturz."""
        with patch("socket.gethostbyaddr", side_effect=socket.herror("no PTR")):
            try:
                flows = network_results_to_flows([_established(remote_ip="8.8.8.8")])
            except Exception as exc:
                self.fail(f"Unerwartete Exception: {exc}")
        self.assertIsNone(flows[0].destination_fqdn)

    def test_resolver_gaierror_gives_none(self) -> None:
        """Resolver: Netzwerkfehler → None, kein Absturz."""
        with patch("socket.gethostbyaddr", side_effect=socket.gaierror("timeout")):
            flows = network_results_to_flows([_established(remote_ip="8.8.8.8")])
        self.assertIsNone(flows[0].destination_fqdn)

    def test_resolver_empty_host_gives_none(self) -> None:
        """Resolver gibt leeren String zurueck → None."""
        with patch("socket.gethostbyaddr", return_value=("", [], ["8.8.8.8"])):
            flows = network_results_to_flows([_established(remote_ip="8.8.8.8")])
        self.assertIsNone(flows[0].destination_fqdn)

    def test_same_ip_resolver_called_once(self) -> None:
        """Drei Flows zur gleichen IP → Resolver exakt einmal aufgerufen (lru_cache)."""
        with patch("socket.gethostbyaddr",
                   return_value=("dns.google", [], ["8.8.8.8"])) as mock_gba:
            nets = [
                _established(remote_ip="8.8.8.8", local_port=49000),
                _established(remote_ip="8.8.8.8", local_port=49001),
                _established(remote_ip="8.8.8.8", local_port=49002),
            ]
            flows = network_results_to_flows(nets)
        mock_gba.assert_called_once_with("8.8.8.8")
        for f in flows:
            self.assertEqual(f.destination_fqdn, "dns.google")

    def test_different_ips_each_resolved_separately(self) -> None:
        """Zwei verschiedene oeffentliche IPs → je ein Resolver-Aufruf."""
        responses = {
            "8.8.8.8": ("dns.google", [], ["8.8.8.8"]),
            "8.8.4.4": ("dns2.google", [], ["8.8.4.4"]),
        }
        with patch("socket.gethostbyaddr", side_effect=lambda ip: responses[ip]):
            nets = [
                _established(remote_ip="8.8.8.8", local_port=49000),
                _established(remote_ip="8.8.4.4", local_port=49001),
            ]
            flows = network_results_to_flows(nets)
        self.assertEqual(flows[0].destination_fqdn, "dns.google")
        self.assertEqual(flows[1].destination_fqdn, "dns2.google")

    def test_flows_to_dicts_preserves_fqdn_string(self) -> None:
        """flows_to_dicts() serialisiert destination_fqdn korrekt."""
        with patch("socket.gethostbyaddr", return_value=("example.com", [], ["8.8.8.8"])):
            flows = network_results_to_flows([_established(remote_ip="8.8.8.8")])
        d = flows_to_dicts(flows)[0]
        self.assertEqual(d["destination_fqdn"], "example.com")

    def test_flows_to_dicts_none_fqdn_becomes_empty_string(self) -> None:
        """flows_to_dicts() wandelt None destination_fqdn in '' um."""
        with patch("socket.gethostbyaddr", side_effect=socket.herror("no PTR")):
            flows = network_results_to_flows([_established(remote_ip="8.8.8.8")])
        d = flows_to_dicts(flows)[0]
        self.assertEqual(d["destination_fqdn"], "")


if __name__ == "__main__":
    unittest.main()

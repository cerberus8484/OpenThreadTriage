"""Tests fuer collectors.geoip — GeoIP-Lookup mit File-Cache."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).parent.parent))

import collectors.geoip as geoip_mod
from collectors.geoip import GeoIPResult, clear_cache, lookup_geoip


def _mock_resp(data: dict, status: int = 200) -> MagicMock:
    m = MagicMock()
    m.status_code = status
    m.json.return_value = data
    return m


_SAMPLE_GEO = {
    "status": "success",
    "country": "Ireland",
    "countryCode": "IE",
    "city": "Dublin",
    "org": "Amazon.com, Inc.",
    "as": "AS16509 Amazon.com, Inc.",
    "query": "146.75.117.21",
}


class TestGeoIPResult(unittest.TestCase):
    def test_dataclass_fields(self):
        r = GeoIPResult(
            ip="1.2.3.4", country="Germany", country_code="DE",
            city="Berlin", org="Test Org", asn="AS1234", raw={},
        )
        self.assertEqual(r.ip, "1.2.3.4")
        self.assertEqual(r.country, "Germany")
        self.assertEqual(r.country_code, "DE")
        self.assertEqual(r.asn, "AS1234")

    def test_is_frozen(self):
        r = GeoIPResult(ip="1.2.3.4", country="", country_code="",
                        city="", org="", asn="", raw={})
        with self.assertRaises((AttributeError, TypeError)):
            r.country = "X"  # type: ignore[misc]

    def test_unknown_factory(self):
        r = GeoIPResult.unknown("8.8.8.8")
        self.assertEqual(r.ip, "8.8.8.8")
        self.assertEqual(r.country, "Unknown")


class TestLookupPrivateIPs(unittest.TestCase):
    """Private IPs duerfen nie an externe API gesendet werden."""

    def setUp(self):
        clear_cache()

    def tearDown(self):
        clear_cache()

    def _assert_no_api_call(self, ip: str) -> None:
        with patch("collectors.geoip.requests") as mock_req:
            result = lookup_geoip(ip)
            mock_req.get.assert_not_called()
            self.assertIsInstance(result, GeoIPResult)

    def test_loopback_no_api_call(self):
        self._assert_no_api_call("127.0.0.1")

    def test_rfc1918_192_no_api_call(self):
        self._assert_no_api_call("192.168.1.100")

    def test_rfc1918_10_no_api_call(self):
        self._assert_no_api_call("10.0.0.1")

    def test_rfc1918_172_no_api_call(self):
        self._assert_no_api_call("172.16.0.1")

    def test_apipa_no_api_call(self):
        self._assert_no_api_call("169.254.0.1")

    def test_empty_ip_no_api_call(self):
        self._assert_no_api_call("")

    def test_zero_ip_no_api_call(self):
        self._assert_no_api_call("0.0.0.0")


class TestLookupPublicIP(unittest.TestCase):
    def setUp(self):
        clear_cache()

    def tearDown(self):
        clear_cache()

    def test_successful_lookup(self):
        with patch("collectors.geoip.requests") as mock_req:
            mock_req.get.return_value = _mock_resp(_SAMPLE_GEO)
            result = lookup_geoip("146.75.117.21")
        self.assertEqual(result.country, "Ireland")
        self.assertEqual(result.country_code, "IE")
        self.assertEqual(result.city, "Dublin")
        self.assertIn("Amazon", result.org)

    def test_asn_extracted(self):
        with patch("collectors.geoip.requests") as mock_req:
            mock_req.get.return_value = _mock_resp(_SAMPLE_GEO)
            result = lookup_geoip("146.75.117.21")
        self.assertIn("AS16509", result.asn)

    def test_api_error_returns_unknown(self):
        with patch("collectors.geoip.requests") as mock_req:
            mock_req.get.side_effect = Exception("Timeout")
            result = lookup_geoip("8.8.8.8")
        self.assertEqual(result.country, "Unknown")
        self.assertEqual(result.ip, "8.8.8.8")

    def test_api_failure_status_returns_unknown(self):
        with patch("collectors.geoip.requests") as mock_req:
            mock_req.get.return_value = _mock_resp({"status": "fail"}, 200)
            result = lookup_geoip("8.8.8.8")
        self.assertEqual(result.country, "Unknown")

    def test_non_200_returns_unknown(self):
        with patch("collectors.geoip.requests") as mock_req:
            mock_req.get.return_value = _mock_resp({}, 429)
            result = lookup_geoip("8.8.8.8")
        self.assertEqual(result.country, "Unknown")


class TestCache(unittest.TestCase):
    """Zweiter Lookup darf keine API-Call machen."""

    def setUp(self):
        clear_cache()

    def tearDown(self):
        clear_cache()

    def test_second_lookup_uses_cache(self):
        with patch("collectors.geoip.requests") as mock_req:
            mock_req.get.return_value = _mock_resp(_SAMPLE_GEO)
            r1 = lookup_geoip("146.75.117.21")
            r2 = lookup_geoip("146.75.117.21")
        self.assertEqual(mock_req.get.call_count, 1)  # nur 1 API-Call
        self.assertEqual(r1.country, r2.country)

    def test_different_ips_each_call_api(self):
        with patch("collectors.geoip.requests") as mock_req:
            mock_req.get.return_value = _mock_resp(_SAMPLE_GEO)
            lookup_geoip("1.1.1.1")
            lookup_geoip("8.8.8.8")
        self.assertEqual(mock_req.get.call_count, 2)

    def test_clear_cache_forces_new_lookup(self):
        with patch("collectors.geoip.requests") as mock_req:
            mock_req.get.return_value = _mock_resp(_SAMPLE_GEO)
            lookup_geoip("1.1.1.1")
            clear_cache()
            lookup_geoip("1.1.1.1")
        self.assertEqual(mock_req.get.call_count, 2)

    def test_cache_survives_module_reload(self):
        """Cache wird in Datei persistiert."""
        with patch("collectors.geoip.requests") as mock_req:
            mock_req.get.return_value = _mock_resp(_SAMPLE_GEO)
            lookup_geoip("146.75.117.21")
        # Reload: In-Memory-Cache leeren, nur Datei-Cache bleibt
        geoip_mod._memory_cache.clear()
        with patch("collectors.geoip.requests") as mock_req2:
            mock_req2.get.return_value = _mock_resp(_SAMPLE_GEO)
            result = lookup_geoip("146.75.117.21")
        mock_req2.get.assert_not_called()  # Datei-Cache getroffen
        self.assertEqual(result.country, "Ireland")


class TestEnrichFlows(unittest.TestCase):
    """enrich_flows_with_geoip() reichert NetworkFlow-Listen an."""

    def setUp(self):
        clear_cache()

    def tearDown(self):
        clear_cache()

    def test_enriches_public_ip(self):
        from collectors.geoip import enrich_network_results
        nets = [{"remote_ip": "146.75.117.21", "status": "ESTABLISHED",
                 "local_ip": "192.168.1.100", "local_port": 52000,
                 "remote_port": 443, "protocol": "TCP",
                 "process": "test.exe", "pid": 1, "country": "",
                 "org": "", "asn": "", "city": ""}]
        with patch("collectors.geoip.requests") as mock_req:
            mock_req.get.return_value = _mock_resp(_SAMPLE_GEO)
            enriched = enrich_network_results(nets)
        self.assertEqual(enriched[0]["country"], "Ireland")
        self.assertIn("Amazon", enriched[0]["org"])

    def test_skips_private_ip(self):
        from collectors.geoip import enrich_network_results
        nets = [{"remote_ip": "192.168.1.1", "status": "ESTABLISHED",
                 "local_ip": "192.168.1.100", "local_port": 52000,
                 "remote_port": 80, "protocol": "TCP",
                 "process": "test.exe", "pid": 1, "country": "",
                 "org": "", "asn": "", "city": ""}]
        with patch("collectors.geoip.requests") as mock_req:
            mock_req.get.return_value = _mock_resp(_SAMPLE_GEO)
            enrich_network_results(nets)
        mock_req.get.assert_not_called()

    def test_empty_list_returns_empty(self):
        from collectors.geoip import enrich_network_results
        self.assertEqual(enrich_network_results([]), [])


if __name__ == "__main__":
    unittest.main()

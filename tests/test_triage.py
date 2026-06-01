"""
Tests fuer das HuntingThreats Security Triage Tool.

Testet alle Kernfunktionen isoliert (ohne echte API-Calls oder OS-Zugriffe).
Ausfuehren: python -m pytest tests/ -v
"""

import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

# Projektpfad einbinden
sys.path.insert(0, str(Path(__file__).parent.parent))

import triage

try:
    import report_renderer
except ImportError:
    report_renderer = None

# ─────────────────────────────────────────────────────────────
# 1. SYSTEM-INFORMATIONEN
# ─────────────────────────────────────────────────────────────

class TestSystemInfo(unittest.TestCase):
    """get_system_info() liefert vollstaendige, anonymisierte Systemdaten."""

    def test_returns_required_keys(self):
        info = triage.get_system_info()
        required = {"os", "os_version", "os_release", "architecture", "hostname", "scan_time"}
        self.assertTrue(required.issubset(info.keys()), f"Fehlende Keys: {required - info.keys()}")

    def test_hostname_is_hashed_not_plaintext(self):
        """Hostname darf NIE im Klartext zurueckgegeben werden."""
        import socket
        info = triage.get_system_info()
        self.assertNotEqual(info["hostname"], socket.gethostname())
        # SHA-256 Hash ist immer 64 Zeichen lang, wir nehmen 12
        self.assertEqual(len(info["hostname"]), 12)

    def test_scan_time_is_iso_format(self):
        from datetime import datetime
        info = triage.get_system_info()
        # Darf nicht werfen
        dt = datetime.fromisoformat(info["scan_time"])
        self.assertIsNotNone(dt)

    def test_os_field_matches_platform(self):
        import platform
        info = triage.get_system_info()
        self.assertEqual(info["os"], platform.system())


# ─────────────────────────────────────────────────────────────
# 2. PARSE / FILTER CVE-ERGEBNISSE
# ─────────────────────────────────────────────────────────────

class TestCveSeverityMapping(unittest.TestCase):
    """CVSS-Scores werden korrekt auf Severity-Labels gemappt."""

    def _make_nvd_response(self, score: float, cve_id: str = "CVE-2024-1234") -> dict:
        return {
            "vulnerabilities": [{
                "cve": {
                    "id": cve_id,
                    "descriptions": [{"lang": "en", "value": "Test vulnerability description."}],
                    "metrics": {
                        "cvssMetricV31": [{
                            "cvssData": {"baseScore": score},
                            "baseSeverity": "MEDIUM",   # Absichtlich falsch — wird ueberschrieben
                        }]
                    },
                    "configurations": [],
                    "references": [],
                }
            }]
        }

    def _parse_first_cve(self, score: float) -> dict:
        mock_resp = MagicMock()
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = self._make_nvd_response(score)

        with patch("triage.requests.get", return_value=mock_resp), \
             patch("triage._load_cache", return_value=None), \
             patch("triage._save_cache"):
            result = triage.search_cves_for_package("testpackage", "1.0.0")
        return result[0] if result else {}

    def test_score_9_8_is_critical(self):
        cve = self._parse_first_cve(9.8)
        self.assertEqual(cve.get("severity"), "CRITICAL")

    def test_score_7_5_is_high(self):
        cve = self._parse_first_cve(7.5)
        self.assertEqual(cve.get("severity"), "HIGH")

    def test_score_5_4_is_medium(self):
        cve = self._parse_first_cve(5.4)
        self.assertEqual(cve.get("severity"), "MEDIUM")

    def test_score_3_1_is_low(self):
        cve = self._parse_first_cve(3.1)
        self.assertEqual(cve.get("severity"), "LOW")

    def test_score_boundary_9_0_is_critical(self):
        cve = self._parse_first_cve(9.0)
        self.assertEqual(cve.get("severity"), "CRITICAL")

    def test_score_boundary_7_0_is_high(self):
        cve = self._parse_first_cve(7.0)
        self.assertEqual(cve.get("severity"), "HIGH")


class TestCacheUsage(unittest.TestCase):
    """Cache verhindert doppelte NVD-API-Anfragen."""

    def test_uses_cache_when_available(self):
        """Cache-Eintraege mit aktuellem _classifier_version werden direkt zurueckgegeben."""
        cached = {"cves": [{"cve_id": "CVE-2024-CACHED", "score": 7.5, "severity": "HIGH",
                             "description": "From cache", "patch_url": "", "nvd_url": "", "ht_url": "",
                             "_match_status": "confirmed", "_match_confidence": "high",
                             "_match_reasons": ["version_in_affected_range"],
                             "_classifier_version": triage._CLASSIFIER_VERSION}]}
        with patch("triage._load_cache", return_value=cached), \
             patch("triage.requests.get") as mock_get:
            result = triage.search_cves_for_package("anything", "1.0")
        mock_get.assert_not_called()
        self.assertEqual(result[0]["cve_id"], "CVE-2024-CACHED")

    def test_old_cache_without_metadata_is_refetched(self):
        """Cache-Eintraege ohne _match_status werden verworfen und neu abgerufen."""
        old_cache = {"cves": [{"cve_id": "CVE-2020-OLD", "score": 7.5, "severity": "HIGH",
                                "description": "Old", "patch_url": "", "nvd_url": "", "ht_url": ""}]}
        mock_resp = MagicMock()
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = {"vulnerabilities": []}
        with patch("triage._load_cache", return_value=old_cache), \
             patch("triage._save_cache"), \
             patch("triage.requests.get", return_value=mock_resp) as mock_get:
            triage.search_cves_for_package("anything", "1.0")
        mock_get.assert_called_once()  # Neuer Fetch wegen fehlendem _match_status

    def test_outdated_classifier_version_triggers_refetch(self):
        """Cache-Eintraege mit veralteter _classifier_version werden neu abgerufen.

        Regression fuer Copilot-Studio-False-Positive: nach Einfuehren der
        strengeren Ratio-Regel (v1 -> v2) sollen alte Eintraege nicht mehr
        aus dem Cache bedient werden, damit classify_cve_match neu laeuft.
        """
        old_version_cache = {"cves": [{"cve_id": "CVE-2024-38206", "score": 8.5,
                                        "severity": "HIGH", "description": "Copilot Studio",
                                        "patch_url": "", "nvd_url": "", "ht_url": "",
                                        "_match_status": "likely", "_match_confidence": "medium",
                                        "_match_reasons": ["product_match", "no_version_range"],
                                        "_classifier_version": triage._CLASSIFIER_VERSION - 1}]}
        mock_resp = MagicMock()
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = {"vulnerabilities": []}
        with patch("triage._load_cache", return_value=old_version_cache), \
             patch("triage._save_cache"), \
             patch("triage.requests.get", return_value=mock_resp) as mock_get:
            triage.search_cves_for_package("Copilot", "148.0.3967.70")
        mock_get.assert_called_once()  # Neuer Fetch wegen veralteter _classifier_version

    def test_calls_api_when_cache_miss(self):
        mock_resp = MagicMock()
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = {"vulnerabilities": []}
        with patch("triage._load_cache", return_value=None), \
             patch("triage._save_cache"), \
             patch("triage.requests.get", return_value=mock_resp) as mock_get:
            triage.search_cves_for_package("testpkg", "1.0")
        mock_get.assert_called_once()

    def test_saves_result_to_cache(self):
        mock_resp = MagicMock()
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = {"vulnerabilities": []}
        with patch("triage._load_cache", return_value=None), \
             patch("triage.requests.get", return_value=mock_resp), \
             patch("triage._save_cache") as mock_save:
            triage.search_cves_for_package("testpkg", "1.0")
        mock_save.assert_called_once()


class TestSearchCvesIntegration(unittest.TestCase):
    """Integrationstest: search_cves_for_package() nutzt classify_cve_match()."""

    def _mock_api(self, vulnerabilities: list):
        """Erstellt einen Mock-Response fuer die NVD-API."""
        mock_resp = MagicMock()
        mock_resp.raise_for_status = MagicMock()
        mock_resp.json.return_value = {"vulnerabilities": vulnerabilities}
        return mock_resp

    def _make_nvd_entry(
        self,
        cve_id: str,
        vendor: str,
        product: str,
        end_excl: str = "",
        target_sw: str = "",
        cpe_type: str = "a",
    ) -> dict:
        """Erstellt einen minimalen NVD-API-Eintrag."""
        criteria = f"cpe:2.3:{cpe_type}:{vendor}:{product}:*:*:*:*:*:{target_sw}:*:*"
        match: dict = {"vulnerable": True, "criteria": criteria}
        if end_excl:
            match["versionEndExcluding"] = end_excl
        return {
            "cve": {
                "id": cve_id,
                "configurations": [{"nodes": [{"cpeMatch": [match]}]}],
                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}, "baseSeverity": "HIGH"}]},
                "descriptions": [{"lang": "en", "value": f"Test: {cve_id}"}],
                "references": [],
            }
        }

    def test_filtered_cve_not_in_results(self):
        """CVEs mit assessment.status='filtered' duerfen nicht in den Ergebnissen landen."""
        # Android-Platform-CVE fuer OneDrive → wird gefiltert
        entry = self._make_nvd_entry(
            "CVE-2020-0654", "microsoft", "onedrive",
            end_excl="5.0", target_sw="android",
        )
        with patch("triage._load_cache", return_value=None), \
             patch("triage._save_cache"), \
             patch("triage.requests.get", return_value=self._mock_api([entry])):
            results = triage.search_cves_for_package("Microsoft OneDrive", "26.0")
        cve_ids = [r["cve_id"] for r in results]
        self.assertNotIn("CVE-2020-0654", cve_ids,
                         "Android-Platform-CVE darf nicht fuer Windows OneDrive erscheinen")

    def test_confirmed_cve_has_match_metadata(self):
        """CVEs mit assessment.status='confirmed' enthalten _match_status."""
        entry = self._make_nvd_entry(
            "CVE-2024-9999", "greenshot", "greenshot", end_excl="1.3.302"
        )
        with patch("triage._load_cache", return_value=None), \
             patch("triage._save_cache"), \
             patch("triage.requests.get", return_value=self._mock_api([entry])):
            results = triage.search_cves_for_package("Greenshot", "1.3.301")
        self.assertEqual(len(results), 1)
        r = results[0]
        self.assertEqual(r["_match_status"],     triage.CVE_CONFIRMED)
        self.assertEqual(r["_match_confidence"], triage.CONF_HIGH)
        self.assertIn("version_in_affected_range", r["_match_reasons"])

    def test_needs_review_cve_in_results_with_metadata(self):
        """CVEs mit assessment.status='needs_review' landen im Ergebnis, aber markiert."""
        # Altes CVE ohne Range → needs_review
        entry = self._make_nvd_entry("CVE-2005-4048", "ffmpeg", "ffmpeg")
        with patch("triage._load_cache", return_value=None), \
             patch("triage._save_cache"), \
             patch("triage.requests.get", return_value=self._mock_api([entry])):
            results = triage.search_cves_for_package("FFmpeg", "8.1.1")
        self.assertEqual(len(results), 1)
        r = results[0]
        self.assertEqual(r["_match_status"], triage.CVE_NEEDS_REVIEW)
        self.assertIn("old_cve", r["_match_reasons"])

    def test_results_always_have_match_metadata_keys(self):
        """Jedes Ergebnis muss _match_status, _match_confidence, _match_reasons haben."""
        entry = self._make_nvd_entry(
            "CVE-2024-9999", "greenshot", "greenshot", end_excl="1.3.302"
        )
        with patch("triage._load_cache", return_value=None), \
             patch("triage._save_cache"), \
             patch("triage.requests.get", return_value=self._mock_api([entry])):
            results = triage.search_cves_for_package("Greenshot", "1.3.301")
        for r in results:
            self.assertIn("_match_status",     r, "Metadaten fehlen: _match_status")
            self.assertIn("_match_confidence", r, "Metadaten fehlen: _match_confidence")
            self.assertIn("_match_reasons",    r, "Metadaten fehlen: _match_reasons")

    def test_version_outside_range_is_filtered(self):
        """Installierte Version ausserhalb des CVE-Bereichs → nicht in results."""
        entry = self._make_nvd_entry(
            "CVE-2024-0132", "nvidia", "nvidia_container_toolkit", end_excl="1.16.2"
        )
        with patch("triage._load_cache", return_value=None), \
             patch("triage._save_cache"), \
             patch("triage.requests.get", return_value=self._mock_api([entry])):
            results = triage.search_cves_for_package("NVIDIA Container", "1.48")
        self.assertEqual(len(results), 0,
                         "Version 1.48 > 1.16.2 darf kein CVE-Ergebnis produzieren")


class TestApiErrorHandling(unittest.TestCase):
    """API-Fehler werden abgefangen, kein Absturz."""

    def test_network_error_returns_empty_list(self):
        with patch("triage._load_cache", return_value=None), \
             patch("triage.requests.get", side_effect=Exception("Network unreachable")):
            result = triage.search_cves_for_package("testpkg", "1.0")
        self.assertEqual(result, [])

    def test_empty_keyword_returns_empty_list(self):
        result = triage.search_cves_for_package("", "1.0")
        self.assertEqual(result, [])

    def test_special_chars_in_package_name_are_stripped(self):
        """Sonderzeichen werden bereinigt, kein Injection-Risiko."""
        with patch("triage._load_cache", return_value=None), \
             patch("triage.requests.get", side_effect=Exception("not reached")) as mock_get, \
             patch("triage._save_cache"):
            # Leerer Keyword nach Strip -> fruehzeitiger Return
            triage.search_cves_for_package("!!!@@@###", "1.0")
        mock_get.assert_not_called()


# ─────────────────────────────────────────────────────────────
# 3. SOFTWARE-INVENTAR
# ─────────────────────────────────────────────────────────────

class TestSoftwareInventory(unittest.TestCase):
    """collect_software() liefert plattformabhaengig die richtigen Pakete."""

    @patch("triage.platform.system", return_value="Linux")
    @patch("triage.collect_software_linux", return_value=[
        {"name": "curl", "version": "7.88.1", "vendor": "", "source": "dpkg"}
    ])
    def test_linux_dispatches_to_linux_collector(self, mock_collector, _mock_os):
        result = triage.collect_software()
        mock_collector.assert_called_once()
        self.assertEqual(result[0]["name"], "curl")

    @patch("triage.platform.system", return_value="Windows")
    @patch("triage.collect_software_windows", return_value=[
        {"name": "7-Zip 23.01", "version": "23.01.00", "vendor": "Igor Pavlov", "source": "registry"}
    ])
    def test_windows_dispatches_to_windows_collector(self, mock_collector, _mock_os):
        result = triage.collect_software()
        mock_collector.assert_called_once()
        self.assertEqual(result[0]["source"], "registry")

    @patch("triage.platform.system", return_value="Darwin")
    @patch("triage.collect_software_macos", return_value=[])
    def test_macos_dispatches_to_macos_collector(self, mock_collector, _mock_os):
        triage.collect_software()
        mock_collector.assert_called_once()

    @patch("triage.platform.system", return_value="FreeBSD")
    def test_unknown_os_returns_empty_list(self, _mock_os):
        result = triage.collect_software()
        self.assertEqual(result, [])


# ─────────────────────────────────────────────────────────────
# 4. NETZWERK-ANALYSE
# ─────────────────────────────────────────────────────────────

class TestNetworkConsentGate(unittest.TestCase):
    """Netzwerkanalyse laeuft NUR nach expliziter Benutzerbestaetigung."""

    def test_rejects_empty_input(self):
        """Leere Eingabe -> Netzwerkanalyse wird NICHT gestartet."""
        with patch("builtins.input", return_value=""):
            result = triage.run_network_analysis(skip_consent=False)
        self.assertEqual(result, [])

    def test_rejects_ambiguous_input(self):
        for bad in ("nein", "no", "n", "vielleicht", "1", " "):
            with patch("builtins.input", return_value=bad):
                result = triage.run_network_analysis(skip_consent=False)
            self.assertEqual(result, [], f"Sollte bei '{bad}' abgelehnt werden")

    def test_accepts_ja(self):
        mock_conns = [{"local_addr": "0.0.0.0:12345", "remote_ip": "1.2.3.4",
                       "remote_port": 443, "protocol": "TCP", "process": "chrome", "pid": 1}]
        with patch("builtins.input", return_value="ja"), \
             patch("triage.get_network_connections", return_value=mock_conns), \
             patch("triage.analyze_connection", side_effect=lambda c: {**c, "flags": [], "risk": "LOW",
                                                                        "country": "DE", "org": "Test"}):
            result = triage.run_network_analysis(skip_consent=False)
        self.assertEqual(len(result), 1)

    def test_accepts_j_shorthand(self):
        with patch("builtins.input", return_value="j"), \
             patch("triage.get_network_connections", return_value=[]), \
             patch("triage.analyze_connection", return_value={}):
            result = triage.run_network_analysis(skip_consent=False)
        self.assertEqual(result, [])  # Leer weil keine Verbindungen, aber kein Abbruch

    def test_skip_consent_bypasses_dialog(self):
        """skip_consent=True darf keinen Input-Prompt anzeigen."""
        with patch("builtins.input") as mock_input, \
             patch("triage.get_network_connections", return_value=[]):
            triage.run_network_analysis(skip_consent=True)
        mock_input.assert_not_called()

    def test_eof_error_returns_empty(self):
        """Kein TTY (z.B. CI-Pipeline) -> kein Absturz."""
        with patch("builtins.input", side_effect=EOFError):
            result = triage.run_network_analysis(skip_consent=False)
        self.assertEqual(result, [])

    def test_keyboard_interrupt_returns_empty(self):
        """STRG+C -> kein Absturz, leeres Ergebnis."""
        with patch("builtins.input", side_effect=KeyboardInterrupt):
            result = triage.run_network_analysis(skip_consent=False)
        self.assertEqual(result, [])


class TestConnectionAnalysis(unittest.TestCase):
    """analyze_connection() bewertet Verbindungen korrekt."""

    def _conn(self, ip: str, port: int, process: str = "chrome") -> dict:
        return {"local_addr": "0.0.0.0:9999", "remote_ip": ip,
                "remote_port": port, "protocol": "TCP",
                "process": process, "pid": 1}

    @patch("triage.requests.get", side_effect=Exception("no network"))
    def test_known_c2_port_is_high_risk(self, _):
        result = triage.analyze_connection(self._conn("8.8.8.8", 4444))
        self.assertEqual(result["risk"], "HIGH")
        self.assertTrue(any("4444" in f for f in result["flags"]))

    @patch("triage.requests.get", side_effect=Exception("no network"))
    def test_private_ip_is_info(self, _):
        result = triage.analyze_connection(self._conn("192.168.1.1", 80))
        self.assertEqual(result["risk"], "INFO")

    @patch("triage.requests.get", side_effect=Exception("no network"))
    def test_tor_exit_node_prefix_is_medium(self, _):
        result = triage.analyze_connection(self._conn("185.220.101.5", 443))
        self.assertEqual(result["risk"], "MEDIUM")
        self.assertTrue(any("Tor" in f for f in result["flags"]))

    @patch("triage.requests.get", side_effect=Exception("no network"))
    def test_normal_ip_normal_port_is_low(self, _):
        result = triage.analyze_connection(self._conn("151.101.1.140", 443))
        self.assertEqual(result["risk"], "LOW")
        self.assertEqual(result["flags"], [])


# ─────────────────────────────────────────────────────────────
# 5. HTML-REPORT GENERIERUNG
# ─────────────────────────────────────────────────────────────

class TestHtmlReportGeneration(unittest.TestCase):
    """generate_html_report() erzeugt valides, vollstaendiges HTML."""

    def _minimal_sys_info(self) -> dict:
        return {
            "os": "Linux", "os_name": "Ubuntu 22.04", "os_version": "22.04",
            "os_release": "22.04", "architecture": "x86_64",
            "hostname": "abc123def456", "scan_time": "2026-05-23T14:00:00+00:00",
            "python": "3.11.0",
        }

    def _make_cve_result(self, pkg_name: str, cve_id: str, score: float, severity: str) -> dict:
        return {
            "package": {"name": pkg_name, "version": "1.0.0", "source": "dpkg"},
            "cves": [{
                "cve_id": cve_id, "score": score, "severity": severity,
                "description": "Test description " * 5,
                "patch_url": "https://example.com/patch",
                "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                "ht_url": f"https://huntingthreats.de/?s={cve_id}",
            }],
            "max_score": score,
        }

    def test_produces_valid_html_structure(self):
        html = triage.generate_html_report(
            self._minimal_sys_info(), [], [], []
        )
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("<html", html)
        self.assertIn("</html>", html)
        self.assertIn("HuntingThreats", html)

    def test_critical_cve_shows_critical_label(self):
        cve_results = [self._make_cve_result("openssl", "CVE-2024-0001", 9.8, "CRITICAL")]
        html = triage.generate_html_report(self._minimal_sys_info(), cve_results, [], [])
        self.assertIn("CVE-2024-0001", html)
        self.assertIn("CRITICAL", html)

    def test_clean_scan_shows_clean_status(self):
        html = triage.generate_html_report(self._minimal_sys_info(), [], [], [])
        self.assertIn("CLEAN", html)

    def test_cve_count_in_stats(self):
        cve_results = [
            self._make_cve_result("pkg1", "CVE-2024-0001", 9.8, "CRITICAL"),
            self._make_cve_result("pkg2", "CVE-2024-0002", 7.5, "HIGH"),
        ]
        html = triage.generate_html_report(self._minimal_sys_info(), cve_results, [], [])
        self.assertIn("CVE-2024-0001", html)
        self.assertIn("CVE-2024-0002", html)

    def test_xss_in_package_name_is_escaped(self):
        """Kein XSS durch schaedliche Paketnamen."""
        packages = [{"name": "<script>alert(1)</script>",
                     "version": "1.0", "source": "dpkg"}]
        cve_results = [self._make_cve_result(
            "<script>alert(1)</script>", "CVE-2024-0001", 7.5, "HIGH"
        )]
        html = triage.generate_html_report(
            self._minimal_sys_info(), cve_results, [], packages
        )
        # Das Script-Tag darf nicht als ausfuehrbares Tag im HTML landen
        # (Wir pruefen hier, dass der Browser es nicht als Script interpretiert)
        self.assertNotIn("<script>alert(1)</script>", html)

    def test_report_contains_nvd_link(self):
        cve_results = [self._make_cve_result("curl", "CVE-2024-5678", 7.2, "HIGH")]
        html = triage.generate_html_report(self._minimal_sys_info(), cve_results, [], [])
        self.assertIn("nvd.nist.gov/vuln/detail/CVE-2024-5678", html)

    def test_report_contains_huntingthreats_link(self):
        html = triage.generate_html_report(self._minimal_sys_info(), [], [], [])
        self.assertIn("huntingthreats.de", html)

    def test_network_section_absent_when_no_results(self):
        html = triage.generate_html_report(self._minimal_sys_info(), [], [], [])
        # Kein Netzwerk-Abschnitt wenn keine Analyse
        self.assertNotIn("Netzwerkanalyse", html)

    def test_network_section_present_when_results_exist(self):
        net = [{
            "local_addr": "0.0.0.0:1234", "remote_ip": "1.2.3.4",
            "remote_port": 4444, "protocol": "TCP", "process": "malware",
            "flags": ["Verdaechtiger Port 4444"],
            "risk": "HIGH", "country": "Unknown", "org": "Unknown",
        }]
        html = triage.generate_html_report(self._minimal_sys_info(), [], net, [])
        self.assertIn("Netzwerkanalyse", html)
        self.assertIn("1.2.3.4", html)

    # ── PC-Sicherheitschecks ───────────────────────────────────

    def _make_security_check(self, status: str, title: str = "Test", summary: str = "ok") -> dict:
        return {
            "id": "test_check", "title": title, "status": status,
            "summary": summary, "details": ["Detail 1"],
            "recommendation": "Empfehlung hier.",
        }

    def test_security_section_absent_when_no_checks(self):
        html = triage.generate_html_report(self._minimal_sys_info(), [], [], [])
        self.assertNotIn("PC-Sicherheitschecks", html)

    def test_security_section_absent_when_empty_list(self):
        html = triage.generate_html_report(
            self._minimal_sys_info(), [], [], [], security_results=[]
        )
        self.assertNotIn("PC-Sicherheitschecks", html)

    def test_security_section_present_when_checks_given(self):
        checks = [self._make_security_check("ok", "Windows Update")]
        html = triage.generate_html_report(
            self._minimal_sys_info(), [], [], [], security_results=checks
        )
        self.assertIn("PC-Sicherheitschecks", html)
        self.assertIn("Windows Update", html)

    def test_security_critical_status_shown(self):
        checks = [self._make_security_check("critical", "Virenschutz", "Kein AV!")]
        html = triage.generate_html_report(
            self._minimal_sys_info(), [], [], [], security_results=checks
        )
        self.assertIn("Kritisch", html)
        self.assertIn("Kein AV!", html)

    def test_security_ok_status_shown(self):
        checks = [self._make_security_check("ok", "SMB/RDP", "Alles sicher.")]
        html = triage.generate_html_report(
            self._minimal_sys_info(), [], [], [], security_results=checks
        )
        self.assertIn("Sicher", html)

    def test_security_xss_in_title_escaped(self):
        checks = [self._make_security_check("ok", '<script>alert("xss")</script>')]
        html = triage.generate_html_report(
            self._minimal_sys_info(), [], [], [], security_results=checks
        )
        self.assertNotIn('<script>alert("xss")</script>', html)

    def test_security_xss_in_detail_escaped(self):
        checks = [{
            "id": "x", "title": "Test", "status": "warning",
            "summary": "ok", "details": ['<img src=x onerror=alert(1)>'],
            "recommendation": "",
        }]
        html = triage.generate_html_report(
            self._minimal_sys_info(), [], [], [], security_results=checks
        )
        self.assertNotIn('<img src=x onerror=alert(1)>', html)

    def test_security_section_shows_all_four_checks(self):
        checks = [
            self._make_security_check("ok",       "Windows Update"),
            self._make_security_check("ok",       "Virenschutz"),
            self._make_security_check("warning",  "SMB/RDP"),
            self._make_security_check("critical", "Hosts-Datei"),
        ]
        html = triage.generate_html_report(
            self._minimal_sys_info(), [], [], [], security_results=checks
        )
        for title in ("Windows Update", "Virenschutz", "SMB/RDP", "Hosts-Datei"):
            self.assertIn(title, html)

    # ── security_only=True ────────────────────────────────────

    def test_security_only_no_clean_banner(self):
        """security_only-Report darf niemals 'CLEAN' anzeigen."""
        html = triage.generate_html_report(
            self._minimal_sys_info(), [], [], [], security_only=True
        )
        self.assertNotIn("CLEAN", html)

    def test_security_only_no_cve_count(self):
        """security_only-Report darf keine CVE-Zaehler anzeigen."""
        html = triage.generate_html_report(
            self._minimal_sys_info(), [], [], [], security_only=True
        )
        self.assertNotIn("CVEs gefunden", html)
        self.assertNotIn("Pakete gescannt", html)

    def test_security_only_no_schwachstellen_message(self):
        """'Keine bekannten Sicherheitsluecken' darf bei security_only nicht stehen."""
        html = triage.generate_html_report(
            self._minimal_sys_info(), [], [], [], security_only=True
        )
        self.assertNotIn("Keine bekannten Sicherheitsl", html)
        self.assertNotIn("sauber aus", html)

    def test_security_only_shows_disclaimer(self):
        """security_only-Report muss klar auf fehlenden CVE-Scan hinweisen."""
        html = triage.generate_html_report(
            self._minimal_sys_info(), [], [], [], security_only=True
        )
        self.assertIn("keinen CVE-Scan", html)

    def test_security_only_shows_scan_hint(self):
        """Nutzer muss wissen, wie er einen vollstaendigen Scan starten kann."""
        html = triage.generate_html_report(
            self._minimal_sys_info(), [], [], [], security_only=True
        )
        self.assertIn("Schnell-Scan", html)

    def test_security_only_still_shows_security_checks(self):
        """security_only-Report zeigt weiterhin die lokalen Checks."""
        checks = [self._make_security_check("ok", "Windows Update")]
        html = triage.generate_html_report(
            self._minimal_sys_info(), [], [], [],
            security_results=checks, security_only=True,
        )
        self.assertIn("PC-Sicherheitschecks", html)
        self.assertIn("Windows Update", html)

    def test_normal_scan_still_shows_clean_when_no_cves(self):
        """Im normalen Scan-Modus (security_only=False) weiterhin CLEAN anzeigen."""
        html = triage.generate_html_report(
            self._minimal_sys_info(), [], [], [], security_only=False
        )
        self.assertIn("CLEAN", html)


# ─────────────────────────────────────────────────────────────
# TESTS: run_home_security_checks_safe
# ─────────────────────────────────────────────────────────────

class TestRunHomeSecurityChecksSafe(unittest.TestCase):

    def test_returns_list(self):
        result = triage.run_home_security_checks_safe()
        self.assertIsInstance(result, list)

    @patch("triage._SECURITY_CHECKS_AVAILABLE", False)
    def test_returns_empty_when_module_unavailable(self):
        result = triage.run_home_security_checks_safe()
        self.assertEqual(result, [])

    @patch("triage._SECURITY_CHECKS_AVAILABLE", True)
    @patch("triage._run_home_checks", side_effect=RuntimeError("Crash"))
    def test_returns_empty_on_unexpected_error(self, _):
        result = triage.run_home_security_checks_safe()
        self.assertEqual(result, [])

    @patch("triage._SECURITY_CHECKS_AVAILABLE", True)
    @patch("triage._run_home_checks", return_value=[
        {"id": "x", "title": "T", "status": "ok", "summary": "s",
         "details": [], "recommendation": "r"}
    ])
    def test_passes_through_check_results(self, _):
        result = triage.run_home_security_checks_safe()
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["status"], "ok")


# ─────────────────────────────────────────────────────────────
# 6. SEVERITY BADGE HELPER
# ─────────────────────────────────────────────────────────────

class TestSeverityBadge(unittest.TestCase):
    """_severity_badge() gibt korrekte farbige Badges zurueck."""

    def test_critical_badge_has_red(self):
        badge = triage._severity_badge("CRITICAL")
        self.assertIn("#ff1744", badge)
        self.assertIn("CRITICAL", badge)

    def test_high_badge_has_orange(self):
        badge = triage._severity_badge("HIGH")
        self.assertIn("#ff6d00", badge)

    def test_medium_badge_has_yellow(self):
        badge = triage._severity_badge("MEDIUM")
        self.assertIn("#ffd600", badge)

    def test_unknown_severity_has_fallback_color(self):
        badge = triage._severity_badge("UNKNOWN_LEVEL")
        self.assertIn("span", badge)  # Kein Absturz, valides HTML


# ─────────────────────────────────────────────────────────────
# 7. UPLOAD / ANONYMISIERUNG
# ─────────────────────────────────────────────────────────────

class TestUploadAnonymization(unittest.TestCase):
    """upload_report() sendet keine sensiblen Daten."""

    def test_no_upload_without_api_key(self):
        """Kein Upload wenn kein API-Key."""
        with patch("triage.requests.post") as mock_post:
            triage.upload_report({}, [], [], api_key="")
        mock_post.assert_not_called()

    def test_upload_payload_has_no_hostname(self):
        """Payload enthaelt keinen Klartext-Hostname."""
        import socket
        captured = {}

        def capture_call(url, json=None, headers=None, timeout=None):
            captured["payload"] = json
            m = MagicMock()
            m.status_code = 200
            m.json.return_value = {}
            return m

        sys_info = triage.get_system_info()
        with patch("triage.requests.post", side_effect=capture_call):
            triage.upload_report(sys_info, [], [], api_key="testkey")

        payload_str = str(captured.get("payload", ""))
        self.assertNotIn(socket.gethostname(), payload_str)

    def test_upload_payload_structure(self):
        """Payload hat genau die erwarteten Felder."""
        captured = {}

        def capture_call(url, json=None, headers=None, timeout=None):
            captured["payload"] = json
            m = MagicMock()
            m.status_code = 200
            m.json.return_value = {}
            return m

        sys_info = triage.get_system_info()
        with patch("triage.requests.post", side_effect=capture_call):
            triage.upload_report(sys_info, [], [], api_key="key")

        p = captured["payload"]
        self.assertIn("tool_version", p)
        self.assertIn("os", p)
        self.assertIn("cve_summary", p)
        self.assertIn("top_cves", p)
        # Kein komplettes Software-Inventar im Upload
        self.assertNotIn("packages", p)

    def test_upload_top_cves_capped_at_10(self):
        """Maximal 10 CVEs im Upload (kein Massendaten-Leak)."""
        cve_results = [
            {
                "package": {"name": f"pkg{i}", "version": "1.0"},
                "cves": [{"cve_id": f"CVE-2024-{i:04d}", "score": 7.0,
                          "severity": "HIGH", "description": "", "patch_url": "",
                          "nvd_url": "", "ht_url": ""}],
                "max_score": 7.0,
            }
            for i in range(20)  # 20 Pakete mit je 2 CVEs = 40 CVEs
        ]
        captured = {}

        def capture_call(url, json=None, **kwargs):
            captured["payload"] = json
            m = MagicMock()
            m.status_code = 200
            m.json.return_value = {}
            return m

        sys_info = triage.get_system_info()
        with patch("triage.requests.post", side_effect=capture_call):
            triage.upload_report(sys_info, cve_results, [], api_key="key")

        top_cves = captured["payload"].get("top_cves", [])
        self.assertLessEqual(len(top_cves), 10, "Maximal 10 CVEs im Upload erlaubt")


# ─────────────────────────────────────────────────────────────
# 8. VERSIONS-RANGE-PRUEFUNG (False Positive Filter)
# ─────────────────────────────────────────────────────────────

class TestParseVersion(unittest.TestCase):
    """_parse_version() parst Versionsstrings korrekt."""

    def test_simple_version(self):
        self.assertEqual(triage._parse_version("3.4.2"), (3, 4, 2))

    def test_single_number(self):
        self.assertEqual(triage._parse_version("5"), (5,))

    def test_four_parts(self):
        self.assertEqual(triage._parse_version("1.2.3.4"), (1, 2, 3, 4))

    def test_version_with_suffix(self):
        self.assertEqual(triage._parse_version("1.0-beta"), (1, 0))

    def test_wildcard_returns_none(self):
        self.assertIsNone(triage._parse_version("*"))

    def test_empty_returns_none(self):
        self.assertIsNone(triage._parse_version(""))

    def test_na_returns_none(self):
        self.assertIsNone(triage._parse_version("N/A"))

    def test_dash_returns_none(self):
        self.assertIsNone(triage._parse_version("-"))

    def test_real_world_heimdal(self):
        self.assertEqual(triage._parse_version("5.3.3"),  (5, 3, 3))
        self.assertEqual(triage._parse_version("3.7.0"),  (3, 7, 0))
        self.assertEqual(triage._parse_version("3.4.2"),  (3, 4, 2))


class TestVersionCompare(unittest.TestCase):
    """_version_compare() vergleicht Tupel korrekt."""

    def test_less_than(self):
        self.assertEqual(triage._version_compare((3, 4, 2), (3, 7, 0)), -1)

    def test_greater_than(self):
        self.assertEqual(triage._version_compare((5, 3, 3), (3, 7, 0)), 1)

    def test_equal(self):
        self.assertEqual(triage._version_compare((3, 7, 0), (3, 7, 0)), 0)

    def test_different_lengths_padded(self):
        """(1, 0) soll wie (1, 0, 0) behandelt werden."""
        self.assertEqual(triage._version_compare((1, 0), (1, 0, 0)), 0)

    def test_major_version_dominates(self):
        self.assertEqual(triage._version_compare((2, 0, 0), (1, 9, 9)), 1)


class TestVersionInRange(unittest.TestCase):
    """_version_in_range() erkennt betroffene Versionen korrekt."""

    # Heimdal-Szenario: CVE betrifft < 3.7.0, installiert 5.3.3 -> SICHER
    def test_heimdal_5_3_3_not_affected_by_pre_3_7_cve(self):
        result = triage._version_in_range("5.3.3", version_end_excluding="3.7.0")
        self.assertFalse(result, "Heimdal 5.3.3 sollte NICHT betroffen sein")

    def test_old_version_is_affected(self):
        result = triage._version_in_range("3.4.2", version_end_excluding="3.7.0")
        self.assertTrue(result, "Version 3.4.2 sollte betroffen sein")

    def test_exact_end_version_not_affected(self):
        """versionEndExcluding='3.7.0' bedeutet < 3.7.0, NICHT <=."""
        result = triage._version_in_range("3.7.0", version_end_excluding="3.7.0")
        self.assertFalse(result, "3.7.0 ist der Fix, also NICHT betroffen")

    def test_end_including_exact_version_affected(self):
        result = triage._version_in_range("3.7.0", version_end_including="3.7.0")
        self.assertTrue(result)

    def test_end_including_newer_not_affected(self):
        result = triage._version_in_range("3.7.1", version_end_including="3.7.0")
        self.assertFalse(result)

    def test_start_including_too_old_not_affected(self):
        """Paket ist aelter als der Beginn der betroffenen Range."""
        result = triage._version_in_range("2.0.0", version_start_including="3.0.0")
        self.assertFalse(result)

    def test_range_start_and_end(self):
        """Betroffen: >= 3.0.0 und < 4.0.0."""
        self.assertTrue( triage._version_in_range("3.5.0", "3.0.0", "", "", "4.0.0"))
        self.assertFalse(triage._version_in_range("2.9.0", "3.0.0", "", "", "4.0.0"))
        self.assertFalse(triage._version_in_range("4.0.0", "3.0.0", "", "", "4.0.0"))

    def test_unknown_version_returns_true(self):
        """Unbekannte Version -> sicherheitshalber als betroffen zeigen."""
        self.assertTrue(triage._version_in_range("N/A", version_end_excluding="3.7.0"))
        self.assertTrue(triage._version_in_range("",    version_end_excluding="3.7.0"))

    def test_no_range_specified_returns_true(self):
        """Keine Range-Felder -> alle Versionen betroffen."""
        self.assertTrue(triage._version_in_range("99.0.0"))


class TestCpeProductMatch(unittest.TestCase):
    """_cpe_product_matches_package() filtert False Positives korrekt."""

    # -- Echte Matches --
    def test_greenshot_matches(self):
        cpe = "cpe:2.3:a:greenshot:greenshot:1.3.300:*:*:*:*:windows:*:*"
        self.assertTrue(triage._cpe_product_matches_package(cpe, "Greenshot 1.3.301"))

    def test_wazuh_matches(self):
        cpe = "cpe:2.3:a:wazuh:wazuh:4.2.0:*:*:*:*:*:*:*"
        self.assertTrue(triage._cpe_product_matches_package(cpe, "Wazuh Agent 4.12.0"))

    def test_heimdal_matches(self):
        cpe = "cpe:2.3:a:heimdalsecurity:heimdal_thor_agent:3.4.2:*:*:*:*:windows:*:*"
        self.assertTrue(triage._cpe_product_matches_package(cpe, "Heimdal Thor Agent 5.3.3"))

    def test_github_desktop_matches(self):
        cpe = "cpe:2.3:a:github:desktop:3.5.0:*:*:*:*:*:*:*"
        self.assertTrue(triage._cpe_product_matches_package(cpe, "GitHub Desktop"))

    def test_putty_matches(self):
        cpe = "cpe:2.3:a:putty:putty:0.83:*:*:*:*:*:*:*"
        self.assertTrue(triage._cpe_product_matches_package(cpe, "PuTTY release 0.83"))

    # -- False Positives die NICHT matchen duerfen --
    def test_steam_does_not_match_steamcast(self):
        """'Steam' darf nicht Steamcast-CVEs matchen."""
        cpe = "cpe:2.3:a:oddsock:steamcast:0.9.75:*:*:*:*:*:*:*"
        self.assertFalse(triage._cpe_product_matches_package(cpe, "Steam"))

    def test_minion_does_not_match_saltstack(self):
        """'Minion' darf nicht SaltStack-CVEs matchen."""
        cpe = "cpe:2.3:a:saltstack:salt:2015.8.0:*:*:*:*:*:*:*"
        self.assertFalse(triage._cpe_product_matches_package(cpe, "Minion 3.0.12"))

    def test_discord_does_not_match_red_discordbot(self):
        """'Discord' darf nicht Red-DiscordBot-CVEs matchen."""
        cpe = "cpe:2.3:a:cogcreators:red_discordbot:3.3.10:*:*:*:*:*:*:*"
        self.assertFalse(triage._cpe_product_matches_package(cpe, "Discord"))

    def test_copilot_does_not_match_irix_pcp(self):
        """'Copilot' darf nicht den uralten IRIX Performance Copilot matchen."""
        cpe = "cpe:2.3:a:performancecopilot:pcp:3.10.0:*:*:*:*:irix:*:*"
        self.assertFalse(triage._cpe_product_matches_package(cpe, "Copilot"))

    def test_copilot_does_not_match_copilot_studio(self):
        """Windows Copilot-App darf nicht Copilot Studio (Cloud-Service) matchen.

        Regression fuer False Positive: CVE-2024-38206 und CVE-2024-43610 betreffen
        Microsoft Copilot Studio (Enterprise-Cloud-Plattform, CPE: copilot_studio),
        nicht die Windows Copilot Desktop-App (CPE waere: copilot).

        Die strenge Ratio-Regel (unmatched < matched) lehnt 1:1-Gleichstand ab:
          matched   = {"copilot"}  (1 Wort)
          unmatched = {"studio"}   (1 Wort)
          1 < 1 = False → kein Match (studio differenziert klar ein anderes Produkt)
        """
        cpe = "cpe:2.3:a:microsoft:copilot_studio:-:*:*:*:*:*:*:*"
        self.assertFalse(
            triage._cpe_product_matches_package(cpe, "Copilot"),
            "copilot_studio (Cloud-Service) != Copilot (Windows-Desktop-App)",
        )

    def test_windows_sdk_does_not_match_xnview(self):
        cpe = "cpe:2.3:a:pierre_emmanuel_gougelet:xnview:1.91:*:*:*:*:*:*:*"
        self.assertFalse(triage._cpe_product_matches_package(cpe, "Windows SDK"))

    def test_nvidia_container_does_not_match_gpu_operator(self):
        """NVIDIA Container darf nicht nvidia_gpu_operator-CVEs matchen.

        Regression fuer CVE-2024-0132: Die zweite Konfiguration betrifft
        nvidia_gpu_operator <= 24.6.2. Da 'nvidia' als Vendor-Wort im
        Produktnamen vorkommt, darf es NICHT als Match-Grund gelten.
        """
        cpe = "cpe:2.3:a:nvidia:nvidia_gpu_operator:*:*:*:*:*:*:*:*"
        self.assertFalse(
            triage._cpe_product_matches_package(cpe, "NVIDIA Container"),
            "nvidia_gpu_operator ist ein anderes Produkt als nvidia_container_toolkit",
        )

    def test_nvidia_container_does_not_match_container_toolkit(self):
        """NVIDIA Container (Windows-App) darf nvidia_container_toolkit-CVEs nicht matchen.

        'container' passt, aber 'toolkit' bleibt unmatched (matched == unmatched).
        Die strenge Regel unmatched < matched lehnt 1:1-Gleichstand ab, weil
        'toolkit' auf eine andere Produktfamilie hinweist (Linux-Container-Runtime
        vs Windows Desktop-App).
        """
        cpe = "cpe:2.3:a:nvidia:nvidia_container_toolkit:*:*:*:*:*:*:*:*"
        self.assertFalse(
            triage._cpe_product_matches_package(cpe, "NVIDIA Container"),
            "nvidia_container_toolkit (Linux-Runtime) != NVIDIA Container (Windows-App)",
        )

    def test_discord_client_does_not_match_red_discord_bot(self):
        """Discord-Client darf nicht Red-Discord-Bot-CVEs matchen.

        Der echte NVD-CPE fuer CVE-2020-15140 hat vendor='cogboard',
        product='red_discord_bot'. 'discord' erscheint im Produktnamen
        als eigenstaendiges Wort, aber es ist ein BOT-Framework.
        """
        cpe = "cpe:2.3:a:cogboard:red_discord_bot:*:*:*:*:*:*:*:*"
        self.assertFalse(
            triage._cpe_product_matches_package(cpe, "Discord"),
            "red_discord_bot ist ein anderes Produkt als der Discord-Client",
        )

    def test_android_studio_does_not_match_blu_studio_firmware(self):
        """Android Studio (IDE) darf nicht BLU-Handy-Firmware-CVEs matchen.

        CVE-2016-6564 betrifft BLU Studio G Firmware (CPE-Typ 'o' = OS/Firmware).
        Unser Scanner prüft installierte Software (Typ 'a'), keine Geraete-Firmware.
        """
        cpe = "cpe:2.3:o:bluproducts:studio_g_firmware:-:*:*:*:*:*:*:*"
        self.assertFalse(
            triage._cpe_product_matches_package(cpe, "Android Studio"),
            "Firmware-CVEs (CPE-Typ 'o') duerfen nicht auf Software-Pakete matchen",
        )

    def test_application_cpe_type_matches(self):
        """CPE-Typ 'a' (Application) soll weiterhin matchen."""
        cpe = "cpe:2.3:a:google:android_studio:*:*:*:*:*:*:*:*"
        self.assertTrue(
            triage._cpe_product_matches_package(cpe, "Android Studio"),
            "CPE-Typ 'a' (Application) soll matchen",
        )


class TestCheckCpeVersion(unittest.TestCase):
    """_check_cpe_version() kombiniert Produkt-Match und Versions-Range."""

    def _make_cve(self, cpe_criteria: str,
                  end_excl: str = "",
                  end_incl: str = "") -> dict:
        match = {"vulnerable": True, "criteria": cpe_criteria}
        if end_excl:
            match["versionEndExcluding"] = end_excl
        if end_incl:
            match["versionEndIncluding"] = end_incl
        return {"configurations": [{"nodes": [{"cpeMatch": [match]}]}]}

    def test_heimdal_5_3_3_not_affected(self):
        """Heimdal 5.3.3 darf fuer CVEs die < 3.7.0 betreffen NICHT angezeigt werden."""
        cve = self._make_cve(
            "cpe:2.3:a:heimdalsecurity:heimdal_thor_agent:*:*:*:*:*:windows:*:*",
            end_excl="3.7.0"
        )
        matched, affected = triage._check_cpe_version(
            cve, "Heimdal Thor Agent 5.3.3", "5.3.3"
        )
        self.assertTrue(matched,   "CPE-Produkt sollte matchen")
        self.assertFalse(affected, "Version 5.3.3 ist sicher (Fix-Version 3.7.0)")

    def test_old_heimdal_is_affected(self):
        cve = self._make_cve(
            "cpe:2.3:a:heimdalsecurity:heimdal_thor_agent:*:*:*:*:*:windows:*:*",
            end_excl="3.7.0"
        )
        matched, affected = triage._check_cpe_version(
            cve, "Heimdal Thor Agent", "3.4.2"
        )
        self.assertTrue(matched)
        self.assertTrue(affected)

    def test_steam_false_positive_filtered(self):
        """Steamcast-CVE darf nicht fuer Steam-Paket angezeigt werden."""
        cve = self._make_cve(
            "cpe:2.3:a:oddsock:steamcast:0.9.75:*:*:*:*:*:*:*",
            end_incl="0.9.75"
        )
        matched, _ = triage._check_cpe_version(cve, "Steam", "2.10.91.91")
        self.assertFalse(matched, "Steamcast-CVE ist kein False Positive fuer Steam")

    def test_no_config_shows_cve(self):
        """Ohne CPE-Config: CVE zeigen (sicherer Fallback)."""
        cve = {"configurations": []}
        matched, affected = triage._check_cpe_version(cve, "SomeApp", "1.0")
        self.assertTrue(matched)
        self.assertTrue(affected)

    def test_greenshot_cve_2025_matches(self):
        """Echter Greenshot-CVE soll angezeigt werden."""
        cve = self._make_cve(
            "cpe:2.3:a:greenshot:greenshot:*:*:*:*:*:windows:*:*",
            end_excl="1.3.302"   # Betrifft < 1.3.302
        )
        matched, affected = triage._check_cpe_version(
            cve, "Greenshot 1.3.301", "1.3.301"
        )
        self.assertTrue(matched)
        self.assertTrue(affected)

    def test_greenshot_patched_version_not_affected(self):
        cve = self._make_cve(
            "cpe:2.3:a:greenshot:greenshot:*:*:*:*:*:windows:*:*",
            end_excl="1.3.302"
        )
        matched, affected = triage._check_cpe_version(
            cve, "Greenshot 1.3.315", "1.3.315"
        )
        self.assertTrue(matched)
        self.assertFalse(affected, "1.3.315 ist neuer als Fix-Version 1.3.302")

    def test_nvidia_container_1_48_not_affected_by_toolkit_cve(self):
        """NVIDIA Container (Windows-App) matcht container_toolkit-CPEs nicht mehr.

        Mit der strikten Regel (unmatched < matched) wird 'container_toolkit'
        nicht auf 'NVIDIA Container' abgebildet: matched=1('container'),
        unmatched=1('toolkit') → 1 < 1 = False → kein Match.

        Damit entsteht kein False Positive durch NVIDIA-Container-Toolkit-CVEs
        fuer die Windows Desktop-Applikation.
        """
        cve = self._make_cve(
            "cpe:2.3:a:nvidia:container_toolkit:*:*:*:*:*:*:*:*",
            end_excl="1.16.2",
        )
        matched, affected = triage._check_cpe_version(
            cve, "NVIDIA Container", "1.48"
        )
        self.assertFalse(matched,  "container_toolkit passt nicht auf NVIDIA Container (Windows-App)")
        self.assertFalse(affected, "kein Match → keine Betroffenheit")

    def test_nvidia_container_old_version_toolkit_no_match(self):
        """Auch alte NVIDIA Container Versionen matchen container_toolkit-CVEs nicht.

        Die Windows-App ist eine andere Produktlinie als die Linux-Container-Runtime.
        """
        cve = self._make_cve(
            "cpe:2.3:a:nvidia:container_toolkit:*:*:*:*:*:*:*:*",
            end_excl="1.16.2",
        )
        matched, _ = triage._check_cpe_version(
            cve, "NVIDIA Container", "1.15.0"
        )
        self.assertFalse(matched, "container_toolkit (Linux) != NVIDIA Container (Windows-App)")

    def test_version_1_48_greater_than_1_16_2(self):
        """Sicherstellen dass 1.48 als groesser als 1.16.2 interpretiert wird."""
        result = triage._version_in_range("1.48", version_end_excluding="1.16.2")
        self.assertFalse(result, "1.48 > 1.16.2 -> nicht betroffen")

    def test_version_1_48_greater_than_1_16_1_including(self):
        """Sicherstellen dass 1.48 auch mit versionEndIncluding 1.16.1 korrekt filtert."""
        result = triage._version_in_range("1.48", version_end_including="1.16.1")
        self.assertFalse(result, "1.48 > 1.16.1 -> nicht betroffen")


# ─────────────────────────────────────────────────────────────
# 9. PATCH MANAGER
# ─────────────────────────────────────────────────────────────

class TestWingetTableParser(unittest.TestCase):
    """_parse_winget_table() parst die winget-Tabellenausgabe korrekt."""

    WINGET_OUTPUT = (
        "Name                           ID                              Version    Verfuegbar  Quelle\n"
        "----------------------------------------------------------------------------------------------\n"
        "PuTTY release 0.83 (64-bit)    PuTTY.PuTTY                     0.83.0.0   0.84.0.0    winget\n"
        "TigerVNC 1.16.0                TigerVNC.TigerVNC               1.16.0     1.16.2      winget\n"
        "Signal 8.7.0                   OpenWhisperSystems.Signal        8.7.0      8.11.0      winget\n"
    )

    def test_parses_correct_number_of_packages(self):
        result = triage._parse_winget_table(self.WINGET_OUTPUT)
        self.assertEqual(len(result), 3)

    def test_parses_package_name(self):
        result = triage._parse_winget_table(self.WINGET_OUTPUT)
        names = [r["name"] for r in result]
        self.assertTrue(any("PuTTY" in n for n in names))

    def test_parses_package_id(self):
        result = triage._parse_winget_table(self.WINGET_OUTPUT)
        ids = [r["id"] for r in result]
        self.assertIn("PuTTY.PuTTY", ids)

    def test_parses_current_and_available_version(self):
        result = triage._parse_winget_table(self.WINGET_OUTPUT)
        putty = next(r for r in result if r["id"] == "PuTTY.PuTTY")
        self.assertEqual(putty["current_version"],   "0.83.0.0")
        self.assertEqual(putty["available_version"], "0.84.0.0")

    def test_empty_output_returns_empty_list(self):
        self.assertEqual(triage._parse_winget_table(""), [])

    def test_output_without_separator_returns_empty_list(self):
        self.assertEqual(triage._parse_winget_table("Kein Trennzeichen hier"), [])


class TestColumnPositionParser(unittest.TestCase):
    """_parse_column_positions() ermittelt Spalten korrekt aus Separator-Zeile."""

    def test_two_columns(self):
        sep    = "------  --------"
        result = triage._parse_column_positions(sep)
        self.assertEqual(len(result), 2)

    def test_three_columns_correct_positions(self):
        sep    = "----  ----  ----"
        result = triage._parse_column_positions(sep)
        self.assertEqual(len(result), 3)
        self.assertEqual(result[0], (0, 4))
        self.assertEqual(result[1], (6, 10))
        self.assertEqual(result[2], (12, 16))

    def test_trailing_column_without_space(self):
        """Letzte Spalte ohne abschliessendes Leerzeichen wird korrekt erkannt."""
        sep    = "----  ----  --------"
        result = triage._parse_column_positions(sep)
        self.assertEqual(len(result), 3)
        self.assertEqual(result[2][0], 12)


class TestNamingMatch(unittest.TestCase):
    """_names_match() erkennt gleiche Pakete trotz Namens-Unterschieden."""

    def test_exact_match(self):
        self.assertTrue(triage._names_match("putty", "putty"))

    def test_case_insensitive(self):
        self.assertTrue(triage._names_match("PuTTY", "putty"))

    def test_version_in_name_ignored(self):
        self.assertTrue(triage._names_match("PuTTY release 0.83", "PuTTY.PuTTY"))

    def test_partial_match_contained(self):
        self.assertTrue(triage._names_match("signal", "Signal 8.7.0"))

    def test_different_packages_no_match(self):
        self.assertFalse(triage._names_match("firefox", "thunderbird"))

    def test_empty_strings_no_match(self):
        self.assertFalse(triage._names_match("", "putty"))
        self.assertFalse(triage._names_match("putty", ""))

    def test_crystal_disk_info(self):
        self.assertTrue(triage._names_match("CrystalDiskInfo 9.7.2", "CrystalDiskInfo 9.7.2"))


class TestMatchUpdatesWithCves(unittest.TestCase):
    """match_updates_with_cves() verknuepft CVE-Ergebnisse mit verfuegbaren Updates."""

    def _make_cve_result(self, pkg_name: str, score: float = 7.5) -> dict:
        return {
            "package": {"name": pkg_name, "version": "1.0.0", "source": "registry"},
            "cves": [{"cve_id": "CVE-2024-0001", "score": score, "severity": "HIGH",
                      "description": "Test", "patch_url": "", "nvd_url": "", "ht_url": ""}],
            "max_score": score,
        }

    def _make_update(self, name: str, winget_id: str = "Publisher.App") -> dict:
        return {"name": name, "id": winget_id,
                "current_version": "1.0", "available_version": "2.0"}

    def test_matching_package_is_returned(self):
        cves    = [self._make_cve_result("PuTTY release 0.83")]
        updates = [self._make_update("PuTTY release 0.83", "PuTTY.PuTTY")]
        result  = triage.match_updates_with_cves(cves, updates)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["update"]["id"], "PuTTY.PuTTY")

    def test_non_matching_package_is_not_returned(self):
        cves    = [self._make_cve_result("Firefox")]
        updates = [self._make_update("Thunderbird", "Mozilla.Thunderbird")]
        result  = triage.match_updates_with_cves(cves, updates)
        self.assertEqual(len(result), 0)

    def test_results_sorted_by_cvss_descending(self):
        cves = [
            self._make_cve_result("Signal", score=5.0),
            self._make_cve_result("PuTTY", score=9.8),
        ]
        updates = [
            self._make_update("Signal", "OpenWhisperSystems.Signal"),
            self._make_update("PuTTY",  "PuTTY.PuTTY"),
        ]
        result = triage.match_updates_with_cves(cves, updates)
        self.assertEqual(len(result), 2)
        self.assertGreaterEqual(result[0]["max_score"], result[1]["max_score"])

    def test_empty_cves_returns_empty(self):
        updates = [self._make_update("Signal")]
        self.assertEqual(triage.match_updates_with_cves([], updates), [])

    def test_empty_updates_returns_empty(self):
        cves = [self._make_cve_result("Signal")]
        self.assertEqual(triage.match_updates_with_cves(cves, []), [])

    def test_each_package_matched_at_most_once(self):
        """Kein Paket soll doppelt im Ergebnis erscheinen."""
        cves = [self._make_cve_result("PuTTY")]
        updates = [
            self._make_update("PuTTY release 0.83", "PuTTY.PuTTY"),
            self._make_update("PuTTY",               "PuTTY.PuTTY"),
        ]
        result = triage.match_updates_with_cves(cves, updates)
        self.assertEqual(len(result), 1)


class TestPatchConsentGate(unittest.TestCase):
    """prompt_and_install_patch() installiert NUR nach 'ja'."""

    def _make_match(self) -> dict:
        return {
            "package": {"name": "PuTTY", "version": "0.83.0.0", "source": "registry"},
            "cves": [{"cve_id": "CVE-2024-0001", "score": 8.1, "severity": "HIGH",
                      "description": "Remote code execution in PuTTY",
                      "patch_url": "", "nvd_url": "", "ht_url": ""}],
            "max_score": 8.1,
            "update": {"name": "PuTTY release 0.84",
                       "id": "PuTTY.PuTTY",
                       "current_version": "0.83.0.0",
                       "available_version": "0.84.0.0"},
        }

    def test_skips_on_empty_input(self):
        with patch("builtins.input", return_value=""):
            result = triage.prompt_and_install_patch(self._make_match())
        self.assertEqual(result, "skipped")

    def test_skips_on_nein(self):
        with patch("builtins.input", return_value="nein"):
            result = triage.prompt_and_install_patch(self._make_match())
        self.assertEqual(result, "skipped")

    def test_skips_on_no(self):
        with patch("builtins.input", return_value="no"):
            result = triage.prompt_and_install_patch(self._make_match())
        self.assertEqual(result, "skipped")

    def test_skips_on_eof(self):
        with patch("builtins.input", side_effect=EOFError):
            result = triage.prompt_and_install_patch(self._make_match())
        self.assertEqual(result, "skipped")

    def test_skips_on_keyboard_interrupt(self):
        with patch("builtins.input", side_effect=KeyboardInterrupt):
            result = triage.prompt_and_install_patch(self._make_match())
        self.assertEqual(result, "skipped")

    def test_installs_on_ja(self):
        with patch("builtins.input", return_value="ja"), \
             patch("triage._execute_patch", return_value="installed") as mock_exec:
            result = triage.prompt_and_install_patch(self._make_match())
        mock_exec.assert_called_once()
        self.assertEqual(result, "installed")

    def test_installs_on_j_shorthand(self):
        with patch("builtins.input", return_value="j"), \
             patch("triage._execute_patch", return_value="installed"):
            result = triage.prompt_and_install_patch(self._make_match())
        self.assertEqual(result, "installed")

    def test_does_not_call_execute_on_skip(self):
        with patch("builtins.input", return_value="nein"), \
             patch("triage._execute_patch") as mock_exec:
            triage.prompt_and_install_patch(self._make_match())
        mock_exec.assert_not_called()


class TestPatchManagerOsDispatch(unittest.TestCase):
    """get_available_updates() leitet an den richtigen OS-Collector weiter."""

    @patch("triage.platform.system", return_value="Windows")
    @patch("triage.get_available_updates_windows", return_value=[])
    def test_windows_uses_winget(self, mock_win, _):
        triage.get_available_updates()
        mock_win.assert_called_once()

    @patch("triage.platform.system", return_value="Linux")
    @patch("triage.get_available_updates_linux", return_value=[])
    def test_linux_uses_apt(self, mock_lin, _):
        triage.get_available_updates()
        mock_lin.assert_called_once()

    @patch("triage.platform.system", return_value="Darwin")
    @patch("triage.get_available_updates_macos", return_value=[])
    def test_macos_uses_brew(self, mock_mac, _):
        triage.get_available_updates()
        mock_mac.assert_called_once()

    @patch("triage.platform.system", return_value="FreeBSD")
    def test_unknown_os_returns_empty(self, _):
        self.assertEqual(triage.get_available_updates(), [])


class TestWingetInstall(unittest.TestCase):
    """_install_via_winget() verhaelt sich korrekt bei Erfolg und Fehler."""

    def test_returns_installed_on_success(self):
        mock_result            = MagicMock()
        mock_result.returncode = 0
        with patch("triage.subprocess.run", return_value=mock_result):
            result = triage._install_via_winget("PuTTY.PuTTY")
        self.assertEqual(result, "installed")

    def test_returns_error_on_nonzero_exit(self):
        mock_result            = MagicMock()
        mock_result.returncode = 1
        with patch("triage.subprocess.run", return_value=mock_result):
            result = triage._install_via_winget("PuTTY.PuTTY")
        self.assertEqual(result, "error")

    def test_returns_error_on_timeout(self):
        with patch("triage.subprocess.run",
                   side_effect=subprocess.TimeoutExpired(cmd="winget", timeout=300)):
            result = triage._install_via_winget("PuTTY.PuTTY")
        self.assertEqual(result, "error")

    def test_returns_error_on_exception(self):
        with patch("triage.subprocess.run", side_effect=OSError("not found")):
            result = triage._install_via_winget("PuTTY.PuTTY")
        self.assertEqual(result, "error")


# ─────────────────────────────────────────────────────────────
# 10. PRIVATNUTZER-AMPEL
# ─────────────────────────────────────────────────────────────

class TestClassifyUserRisk(unittest.TestCase):
    """classify_user_risk() gibt die korrekte Ampel-Stufe zurueck."""

    def _cve(self, score):
        return {"score": score, "severity": "HIGH", "cve_id": "CVE-2024-0001",
                "description": "Test", "patch_url": "", "nvd_url": "", "ht_url": ""}

    def test_score_9_is_rot(self):
        result = triage.classify_user_risk(self._cve(9.0))
        self.assertEqual(result["level"], "rot")

    def test_score_9_8_is_rot(self):
        result = triage.classify_user_risk(self._cve(9.8))
        self.assertEqual(result["level"], "rot")

    def test_score_7_0_is_gelb(self):
        result = triage.classify_user_risk(self._cve(7.0))
        self.assertEqual(result["level"], "gelb")

    def test_score_8_9_is_gelb(self):
        """Score zwischen 7.0 und 9.0 ist gelb, nicht rot."""
        result = triage.classify_user_risk(self._cve(8.9))
        self.assertEqual(result["level"], "gelb")

    def test_score_4_0_is_blau(self):
        result = triage.classify_user_risk(self._cve(4.0))
        self.assertEqual(result["level"], "blau")

    def test_score_3_9_is_gruen(self):
        result = triage.classify_user_risk(self._cve(3.9))
        self.assertEqual(result["level"], "gruen")

    def test_score_none_is_gruen(self):
        """Kein Score: Fallback auf gruen."""
        result = triage.classify_user_risk({"score": None})
        self.assertEqual(result["level"], "gruen")

    def test_result_has_all_required_keys(self):
        result = triage.classify_user_risk(self._cve(7.5))
        for key in ("level", "color", "emoji", "label", "message", "action"):
            self.assertIn(key, result, f"Schluessel '{key}' fehlt im Ergebnis")

    def test_action_is_non_empty_string(self):
        for score in (9.5, 7.5, 5.0, 2.0):
            result = triage.classify_user_risk(self._cve(score))
            self.assertIsInstance(result["action"], str)
            self.assertGreater(len(result["action"]), 0)

    def test_color_is_valid_hex(self):
        """Jede Stufe liefert eine gueltige HEX-Farbe."""
        import re
        hex_pattern = re.compile(r"^#[0-9a-fA-F]{6}$")
        for score in (9.5, 7.5, 5.0, 2.0):
            result = triage.classify_user_risk(self._cve(score))
            self.assertRegex(result["color"], hex_pattern,
                             f"Ungueltige Farbe bei Score {score}: {result['color']}")


class TestBuildUserSummary(unittest.TestCase):
    """build_user_summary() aggregiert CVE-Ergebnisse korrekt."""

    def _result(self, pkg_name: str, max_score: float) -> dict:
        return {
            "package":   {"name": pkg_name, "version": "1.0", "source": "registry"},
            "cves":      [{"score": max_score, "severity": "HIGH", "cve_id": "CVE-X",
                           "description": "", "patch_url": "", "nvd_url": "", "ht_url": ""}],
            "max_score": max_score,
        }

    def test_no_cves_returns_all_sicher(self):
        packages = [{"name": "A"}, {"name": "B"}, {"name": "C"}]
        summary  = triage.build_user_summary([], packages)
        self.assertEqual(summary["rot_count"],   0)
        self.assertEqual(summary["gelb_count"],  0)
        self.assertEqual(summary["blau_count"],  0)
        self.assertEqual(summary["sicher_count"], 3)

    def test_critical_score_is_rot(self):
        pkgs    = [{"name": "VulnApp"}]
        results = [self._result("VulnApp", 9.8)]
        summary = triage.build_user_summary(results, pkgs)
        self.assertEqual(summary["rot_count"],  1)
        self.assertEqual(summary["gelb_count"], 0)

    def test_high_score_is_gelb(self):
        pkgs    = [{"name": "VulnApp"}]
        results = [self._result("VulnApp", 7.5)]
        summary = triage.build_user_summary(results, pkgs)
        self.assertEqual(summary["gelb_count"], 1)
        self.assertEqual(summary["rot_count"],  0)

    def test_medium_score_is_blau(self):
        pkgs    = [{"name": "VulnApp"}]
        results = [self._result("VulnApp", 5.0)]
        summary = triage.build_user_summary(results, pkgs)
        self.assertEqual(summary["blau_count"], 1)

    def test_safe_count_is_packages_minus_affected(self):
        """Sichere Programme = alle Pakete minus betroffene."""
        pkgs = [{"name": "A"}, {"name": "B"}, {"name": "C"}, {"name": "D"}]
        results = [self._result("A", 9.0), self._result("B", 7.0)]
        summary = triage.build_user_summary(results, pkgs)
        self.assertEqual(summary["sicher_count"], 2)

    def test_mixed_results_correct_counts(self):
        pkgs = [{"name": f"pkg{i}"} for i in range(6)]
        results = [
            self._result("pkg0", 9.5),   # rot
            self._result("pkg1", 9.0),   # rot
            self._result("pkg2", 7.5),   # gelb
            self._result("pkg3", 5.0),   # blau
        ]
        summary = triage.build_user_summary(results, pkgs)
        self.assertEqual(summary["rot_count"],    2)
        self.assertEqual(summary["gelb_count"],   1)
        self.assertEqual(summary["blau_count"],   1)
        self.assertEqual(summary["sicher_count"], 2)

    def test_rot_headline_present_when_critical(self):
        pkgs    = [{"name": "VulnApp"}]
        results = [self._result("VulnApp", 9.8)]
        summary = triage.build_user_summary(results, pkgs)
        self.assertIn("kritisch", summary["headline"].lower())

    def test_summary_has_required_keys(self):
        summary = triage.build_user_summary([], [])
        for key in ("overall_color", "headline", "action",
                    "rot_count", "gelb_count", "blau_count", "sicher_count"):
            self.assertIn(key, summary, f"Schluessel '{key}' fehlt")


class TestPrintSummary(unittest.TestCase):
    """print_summary() Konsolenausgabe — Crash-Schutz und needs_review-Filterung."""

    def _make_cve_entry(self, cve_id: str, score, severity: str,
                        status: str = triage.CVE_LIKELY) -> dict:
        return {
            "cve_id":              cve_id,
            "score":               score,
            "severity":            severity,
            "description":         "Test",
            "patch_url":           "",
            "nvd_url":             f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            "ht_url":              "",
            "_match_status":       status,
            "_match_confidence":   triage.CONF_MEDIUM,
            "_match_reasons":      ["product_match"],
        }

    def _make_result(self, pkg_name: str, cves: list) -> dict:
        scores = [c["score"] or 0 for c in cves]
        actionable = [c for c in cves
                      if c.get("_match_status") in (triage.CVE_CONFIRMED, triage.CVE_LIKELY)]
        return {
            "package":             {"name": pkg_name, "version": "1.0", "source": "registry"},
            "cves":                cves,
            "max_score":           max(scores) if scores else 0.0,
            "confirmed_max_score": max((c["score"] or 0 for c in actionable), default=0.0),
        }

    def _capture(self, cve_results, net_results=None):
        """Fuehrt print_summary aus und gibt stdout als String zurueck."""
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            triage.print_summary(cve_results, net_results or [])
        return buf.getvalue()

    def test_none_score_does_not_crash(self):
        """Regression: score=None (UNKNOWN CVEs) darf print_summary nicht crashen."""
        result = self._make_result("Copilot", [
            self._make_cve_entry("CVE-2024-9333", None,  "UNKNOWN", triage.CVE_LIKELY),
            self._make_cve_entry("CVE-2024-38206", 8.5, "HIGH",    triage.CVE_LIKELY),
        ])
        # Darf KEINEN TypeError werfen
        out = self._capture([result])
        self.assertIn("CVE-2024-38206", out)

    def test_none_score_shows_NA(self):
        """score=None wird als 'N/A' ausgegeben, nicht als '0.0'."""
        result = self._make_result("TestPkg", [
            self._make_cve_entry("CVE-2024-NOSCR", None, "UNKNOWN", triage.CVE_LIKELY),
        ])
        out = self._capture([result])
        self.assertIn("N/A", out)
        self.assertNotIn("0.0", out)

    def test_needs_review_not_in_top5(self):
        """needs_review-CVEs (z. B. Edge 2015) erscheinen nicht in der Top-5-Liste."""
        edge_result = self._make_result("Microsoft Edge", [
            self._make_cve_entry("CVE-2015-2441", 9.3, "CRITICAL", triage.CVE_NEEDS_REVIEW),
        ])
        out = self._capture([edge_result])
        self.assertNotIn("CVE-2015-2441", out, "needs_review-CVE darf nicht in Top 5 erscheinen")

    def test_needs_review_not_counted_as_critical(self):
        """CRITICAL-Zaehler bleibt 0 wenn alle CVEs needs_review sind."""
        edge_result = self._make_result("Microsoft Edge", [
            self._make_cve_entry("CVE-2015-2441", 9.3, "CRITICAL", triage.CVE_NEEDS_REVIEW),
        ])
        out = self._capture([edge_result])
        # Keine "Betroffene Pakete" in Handlungsbedarf-Sektion, aber "Zur Pruefung" erscheint
        self.assertIn("Zur Pruefung", out)
        self.assertNotIn("CVE-2015-2441", out)

    def test_actionable_cves_appear_in_top5(self):
        """confirmed/likely CVEs erscheinen in der Top-5-Liste."""
        onedrive_result = self._make_result("Microsoft OneDrive", [
            self._make_cve_entry("CVE-2018-0592", 7.8, "HIGH", triage.CVE_LIKELY),
        ])
        out = self._capture([onedrive_result])
        self.assertIn("CVE-2018-0592", out)
        self.assertIn("7.8", out)

    def test_top5_sorted_by_confirmed_max_score(self):
        """Top 5 werden nach confirmed_max_score absteigend sortiert."""
        low_result  = self._make_result("LowPkg", [
            self._make_cve_entry("CVE-2024-LOW",  4.0, "MEDIUM", triage.CVE_LIKELY),
        ])
        high_result = self._make_result("HighPkg", [
            self._make_cve_entry("CVE-2024-HIGH", 9.8, "CRITICAL", triage.CVE_CONFIRMED),
        ])
        out = self._capture([low_result, high_result])
        # HighPkg muss vor LowPkg erscheinen
        pos_high = out.find("HighPkg")
        pos_low  = out.find("LowPkg")
        self.assertLess(pos_high, pos_low, "Hoechster Score muss zuerst erscheinen")


class TestBuildUserStatusSection(unittest.TestCase):
    """_build_user_status_section() generiert valides HTML."""

    def _cve_result(self, pkg_name: str, score: float) -> dict:
        return {
            "package":   {"name": pkg_name, "version": "1.0.0", "source": "registry"},
            "cves":      [{"score": score, "severity": "HIGH", "cve_id": "CVE-2024-0001",
                           "description": "Test vulnerability", "patch_url": "",
                           "nvd_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
                           "ht_url": ""}],
            "max_score": score,
        }

    def test_returns_string(self):
        summary = triage.build_user_summary([], [])
        html    = triage._build_user_status_section(summary, [])
        self.assertIsInstance(html, str)

    def test_contains_sicherheitsstatus_heading(self):
        summary = triage.build_user_summary([], [])
        html    = triage._build_user_status_section(summary, [])
        self.assertIn("Sicherheitsstatus", html)

    def test_shows_green_message_when_no_cves(self):
        summary = triage.build_user_summary([], [{"name": "SafeApp"}])
        html    = triage._build_user_status_section(summary, [])
        self.assertIn("00e676", html)  # Gruen vorhanden

    def test_shows_package_name_in_card(self):
        pkgs    = [{"name": "VulnApp"}]
        results = [self._cve_result("VulnApp", 9.8)]
        summary = triage.build_user_summary(results, pkgs)
        html    = triage._build_user_status_section(summary, results)
        self.assertIn("VulnApp", html)

    def test_xss_prevention_in_package_name(self):
        """Schaedliche Zeichen im Paketnamen muessen escaped werden."""
        malicious_name = '<script>alert("xss")</script>'
        pkgs    = [{"name": malicious_name}]
        results = [self._cve_result(malicious_name, 9.8)]
        summary = triage.build_user_summary(results, pkgs)
        html    = triage._build_user_status_section(summary, results)
        self.assertNotIn("<script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_patch_button_shown_when_patch_url_present(self):
        result = {
            "package":   {"name": "VulnApp", "version": "1.0", "source": "registry"},
            "cves":      [{"score": 9.0, "severity": "CRITICAL", "cve_id": "CVE-X",
                           "description": "Test", "patch_url": "https://example.com/patch",
                           "nvd_url": "", "ht_url": ""}],
            "max_score": 9.0,
        }
        summary = triage.build_user_summary([result], [{"name": "VulnApp"}])
        html    = triage._build_user_status_section(summary, [result])
        self.assertIn("Patch", html)
        self.assertIn("example.com/patch", html)

    def test_no_patch_button_when_no_patch_url(self):
        results = [self._cve_result("VulnApp", 8.0)]
        summary = triage.build_user_summary(results, [{"name": "VulnApp"}])
        html    = triage._build_user_status_section(summary, results)
        # Kein Patch-Button, wenn patch_url leer
        self.assertNotIn("example.com/patch", html)

    def test_ampel_counts_rendered(self):
        """Ampel-Zaehler muessen sichtbar im HTML erscheinen."""
        pkgs    = [{"name": f"p{i}"} for i in range(5)]
        results = [self._cve_result("p0", 9.8), self._cve_result("p1", 7.0)]
        summary = triage.build_user_summary(results, pkgs)
        html    = triage._build_user_status_section(summary, results)
        # Rot=1, Gelb=1, Sicher=3 müssen alle im HTML stehen
        self.assertIn(">1<", html)   # rot + gelb count
        self.assertIn(">3<", html)   # sicher count


# ─────────────────────────────────────────────────────────────
# 11. FIND_UPDATE_LINK
# ─────────────────────────────────────────────────────────────

class TestFindUpdateLink(unittest.TestCase):
    """find_update_link() liefert sichere, korrekt kategorisierte Update-Quellen."""

    def _pkg(self, name: str, url_info: str = "", vendor: str = "") -> dict:
        return {"name": name, "version": "1.0", "vendor": vendor,
                "url_info": url_info, "source": "registry"}

    # ── Registry-URL ────────────────────────────────────────────

    def test_registry_https_url_is_returned(self):
        pkg    = self._pkg("SomeApp", url_info="https://example.com/update")
        result = triage.find_update_link(pkg)
        self.assertEqual(result["action"], triage.UPDATE_ACTION_VENDOR_LINK)
        self.assertEqual(result["url"], "https://example.com/update")
        self.assertEqual(result["source"], "registry")

    def test_registry_http_url_is_rejected(self):
        """HTTP (nicht HTTPS) darf nicht als sicher durchgehen."""
        pkg    = self._pkg("SomeApp", url_info="http://example.com/update")
        result = triage.find_update_link(pkg)
        # Kein registry-Treffer, fällt auf known_vendor oder manual_check zurück
        self.assertNotEqual(result["source"], "registry")

    def test_registry_empty_url_uses_fallback(self):
        pkg    = self._pkg("Discord", url_info="")
        result = triage.find_update_link(pkg)
        self.assertEqual(result["source"], "known_vendor")

    # ── Bekannte Hersteller ─────────────────────────────────────

    def test_microsoft_edge_returns_known_vendor(self):
        pkg    = self._pkg("Microsoft Edge")
        result = triage.find_update_link(pkg)
        self.assertEqual(result["action"], triage.UPDATE_ACTION_VENDOR_LINK)
        self.assertEqual(result["source"], "known_vendor")
        self.assertIn("microsoft.com", result["url"])

    def test_nvidia_returns_driver_page(self):
        pkg    = self._pkg("NVIDIA Container")
        result = triage.find_update_link(pkg)
        self.assertEqual(result["action"], triage.UPDATE_ACTION_VENDOR_LINK)
        self.assertIn("nvidia.com", result["url"])

    def test_discord_returns_discord_url(self):
        pkg    = self._pkg("Discord")
        result = triage.find_update_link(pkg)
        self.assertEqual(result["action"], triage.UPDATE_ACTION_VENDOR_LINK)
        self.assertIn("discord.com", result["url"])

    def test_android_studio_returns_developer_url(self):
        pkg    = self._pkg("Android Studio 2025.3")
        result = triage.find_update_link(pkg)
        self.assertIn("developer.android.com", result["url"])

    def test_ffmpeg_returns_ffmpeg_org(self):
        pkg    = self._pkg("FFmpeg")
        result = triage.find_update_link(pkg)
        self.assertIn("ffmpeg.org", result["url"])

    def test_bluestacks_returns_bluestacks_url(self):
        pkg    = self._pkg("BlueStacks 5")
        result = triage.find_update_link(pkg)
        self.assertIn("bluestacks.com", result["url"])

    # ── Fallback ────────────────────────────────────────────────

    def test_unknown_app_returns_manual_check(self):
        pkg    = self._pkg("SomeObscureApp3000")
        result = triage.find_update_link(pkg)
        self.assertEqual(result["action"], triage.UPDATE_ACTION_MANUAL_CHECK)
        self.assertIsNone(result["url"])
        self.assertEqual(result["source"], "none")
        self.assertEqual(result["confidence"], "low")

    def test_manual_check_has_label(self):
        pkg    = self._pkg("UnknownTool")
        result = triage.find_update_link(pkg)
        self.assertIsInstance(result["label"], str)
        self.assertGreater(len(result["label"]), 0)

    # ── Sicherheit ──────────────────────────────────────────────

    def test_result_always_has_required_keys(self):
        for name in ("Microsoft Edge", "SomeUnknownApp", "NVIDIA Backend"):
            pkg    = self._pkg(name)
            result = triage.find_update_link(pkg)
            for key in ("action", "url", "label", "source", "confidence"):
                self.assertIn(key, result,
                              f"Schluessel '{key}' fehlt fuer Paket '{name}'")

    def test_url_is_always_https_or_none(self):
        """Jede zurueckgegebene URL muss https sein oder None."""
        test_packages = [
            self._pkg("Microsoft Edge"),
            self._pkg("Discord"),
            self._pkg("NVIDIA Container"),
            self._pkg("SomeUnknownApp"),
            self._pkg("Firefox"),
            self._pkg("UnknownApp", url_info="http://insecure.example.com"),
        ]
        for pkg in test_packages:
            result = triage.find_update_link(pkg)
            if result["url"] is not None:
                self.assertTrue(
                    result["url"].startswith("https://"),
                    f"Unsichere URL fuer {pkg['name']}: {result['url']}"
                )

    def test_registry_ip_address_url_rejected(self):
        """IP-Adressen als URLs sollen nicht als sicher gelten."""
        pkg    = self._pkg("SomeApp", url_info="https://192.168.1.1/update")
        result = triage.find_update_link(pkg)
        self.assertNotEqual(result["source"], "registry")

    def test_copilot_maps_to_edge(self):
        """Copilot ist ein Edge-Ableger — soll auf Edge-Update-Seite verweisen."""
        pkg    = self._pkg("Copilot")
        result = triage.find_update_link(pkg)
        self.assertEqual(result["action"], triage.UPDATE_ACTION_VENDOR_LINK)
        self.assertIn("microsoft.com", result["url"])


# ─────────────────────────────────────────────────────────────
# TESTS: classify_cve_match
# ─────────────────────────────────────────────────────────────

class TestClassifyCveMatch(unittest.TestCase):
    """classify_cve_match() bewertet die Qualitaet eines CVE-Treffers."""

    # ── Hilfsmethoden ─────────────────────────────────────────

    def _make_cve(
        self,
        cve_id: str,
        vendor: str,
        product: str,
        end_excl: str = "",
        end_incl: str = "",
        target_sw: str = "",
        cpe_type: str = "a",
    ) -> dict:
        """Erstellt ein minimales CVE-Dict mit einer CPE-Konfiguration."""
        criteria = f"cpe:2.3:{cpe_type}:{vendor}:{product}:*:*:*:*:*:{target_sw}:*:*"
        match: dict = {"vulnerable": True, "criteria": criteria}
        if end_excl:
            match["versionEndExcluding"] = end_excl
        if end_incl:
            match["versionEndIncluding"] = end_incl
        return {
            "id": cve_id,
            "configurations": [{"nodes": [{"cpeMatch": [match]}]}],
        }

    def _assert_status(self, result, expected_status: str) -> None:
        self.assertEqual(
            result.status, expected_status,
            f"Erwartet '{expected_status}', erhalten '{result.status}' "
            f"(reasons={result.reasons})",
        )

    # ── Gate 1: Versionsbereich ────────────────────────────────

    def test_nvidia_container_toolkit_cve_no_product_match(self):
        """NVIDIA Container (Windows-App) matcht nvidia_container_toolkit-CVEs nicht.

        nvidia_container_toolkit ist eine Linux-Container-Runtime, keine Windows-App.
        Mit strikter Ratio-Regel (unmatched < matched) → no_product_match → filtered.
        Das gilt sowohl fuer gepatchte (v1.48) als auch aeltere Versionen.
        """
        cve = self._make_cve(
            "CVE-2024-0132", "nvidia", "nvidia_container_toolkit", end_excl="1.16.2"
        )
        result_new   = triage.classify_cve_match("NVIDIA Container", "1.48",  cve)
        result_old   = triage.classify_cve_match("NVIDIA Container", "1.15.0", cve)

        self._assert_status(result_new, triage.CVE_FILTERED)
        self.assertIn("no_product_match", result_new.reasons,
                      "v1.48: kein Produkt-Match → filtered/no_product_match")

        self._assert_status(result_old, triage.CVE_FILTERED)
        self.assertIn("no_product_match", result_old.reasons,
                      "v1.15.0: kein Produkt-Match → filtered/no_product_match")

    def test_greenshot_patched_is_filtered(self):
        """Gepatchte Version muss als filtered gelten."""
        cve = self._make_cve(
            "CVE-2024-9999", "greenshot", "greenshot", end_excl="1.3.302"
        )
        result = triage.classify_cve_match("Greenshot", "1.3.315", cve)
        self._assert_status(result, triage.CVE_FILTERED)

    def test_greenshot_vuln_version_is_confirmed(self):
        """Ungepatchte Version muss als confirmed gelten."""
        cve = self._make_cve(
            "CVE-2024-9999", "greenshot", "greenshot", end_excl="1.3.302"
        )
        result = triage.classify_cve_match("Greenshot", "1.3.301", cve)
        self._assert_status(result, triage.CVE_CONFIRMED)
        self.assertIn("version_in_affected_range", result.reasons)

    # ── Gate 2: Plattform ──────────────────────────────────────

    def test_windows_onedrive_android_cve_is_filtered(self):
        """Windows OneDrive darf nicht Android-OneDrive-CVEs matchen.

        CPE enthaelt 'android' als Plattform-Feld → platform_mismatch.
        """
        cve = self._make_cve(
            "CVE-2020-0654", "microsoft", "onedrive",
            end_excl="5.0", target_sw="android",
        )
        result = triage.classify_cve_match("Microsoft OneDrive", "26.074.0420.0001", cve)
        self._assert_status(result, triage.CVE_FILTERED)
        self.assertIn("platform_mismatch", result.reasons)

    def test_windows_app_ios_cve_is_filtered(self):
        """iOS-CVEs sollen auf Windows-Software-Paketen nicht angezeigt werden."""
        cve = self._make_cve(
            "CVE-2023-9999", "microsoft", "outlook",
            end_excl="4.0", target_sw="ios",
        )
        result = triage.classify_cve_match("Microsoft Outlook", "16.0", cve)
        self._assert_status(result, triage.CVE_FILTERED)
        self.assertIn("platform_mismatch", result.reasons)

    # ── Gate 3: Alter ohne Range ───────────────────────────────

    def test_edge_2015_cve_no_range_is_needs_review(self):
        """Edge v148 darf alte Legacy-EdgeHTML-CVEs (2015) nicht als confirmed zeigen.

        CVE ist 11+ Jahre alt, keine Versionseinschraenkung → needs_review.
        """
        cve = self._make_cve("CVE-2015-2441", "microsoft", "edge")
        result = triage.classify_cve_match("Microsoft Edge", "148.0.3967.83", cve)
        self._assert_status(result, triage.CVE_NEEDS_REVIEW)
        self.assertIn("old_cve", result.reasons)

    def test_ffmpeg_2005_cve_no_range_is_needs_review(self):
        """FFmpeg 8.1.1 + CVE-2005 ohne Range → needs_review."""
        cve = self._make_cve("CVE-2005-4048", "ffmpeg", "ffmpeg")
        result = triage.classify_cve_match("FFmpeg", "8.1.1", cve)
        self._assert_status(result, triage.CVE_NEEDS_REVIEW)
        self.assertIn("old_cve", result.reasons)
        self.assertIn("no_version_range", result.reasons)

    def test_cve_at_exact_old_threshold_no_range_is_needs_review(self):
        """CVE genau am Alters-Grenzwert (age == threshold) ohne Range → needs_review.

        Regression fuer OneDrive CVE-2018-0592/0593: beide sind exakt 8 Jahre alt
        (2026-2018=8) ohne Versionsbereich. Mit 'age > 8' (strikt) wurden sie als
        'likely' eingestuft — zu stark fuer DLL-Hijacking auf einer aktuellen Version.

        Die inklusive Grenze 'age >= threshold' ist korrekt:
          age == threshold, kein Range → needs_review  (Confidence zu niedrig)
          age  < threshold, kein Range → likely         (noch plausible Luecke)
        """
        from datetime import datetime
        boundary_year = datetime.now().year - triage._CVE_OLD_THRESHOLD_YEARS
        cve_id = f"CVE-{boundary_year}-0592"
        cve = self._make_cve(cve_id, "microsoft", "onedrive")
        result = triage.classify_cve_match("Microsoft OneDrive", "26.074.0420.0001", cve)
        self._assert_status(result, triage.CVE_NEEDS_REVIEW)
        self.assertIn("old_cve",          result.reasons)
        self.assertIn("no_version_range", result.reasons)

    def test_cve_one_year_below_threshold_no_range_is_likely(self):
        """CVE ein Jahr unterhalb des Grenzwerts ohne Range → noch likely.

        Stellt sicher dass die inklusive Grenze keinen Seiteneffekt auf
        juengere CVEs hat.
        """
        from datetime import datetime
        below_year = datetime.now().year - triage._CVE_OLD_THRESHOLD_YEARS + 1
        cve_id = f"CVE-{below_year}-0001"
        cve = self._make_cve(cve_id, "microsoft", "onedrive")
        result = triage.classify_cve_match("Microsoft OneDrive", "26.074.0420.0001", cve)
        self._assert_status(result, triage.CVE_LIKELY)
        self.assertIn("no_version_range", result.reasons)

    def test_recent_cve_without_range_is_likely(self):
        """Neueres CVE ohne Range, Produkt passt → likely (nicht confirmed)."""
        cve = self._make_cve("CVE-2024-9999", "greenshot", "greenshot")
        result = triage.classify_cve_match("Greenshot", "1.3.301", cve)
        self._assert_status(result, triage.CVE_LIKELY)
        self.assertIn("no_version_range", result.reasons)

    # ── Keine Konfigurationsdaten ──────────────────────────────

    def test_no_cpe_config_is_needs_review(self):
        """CVE ohne Konfigurationsdaten → needs_review (kein Beweis verfuegbar)."""
        cve = {"id": "CVE-2024-9999", "configurations": []}
        result = triage.classify_cve_match("SomeApp", "1.0", cve)
        self._assert_status(result, triage.CVE_NEEDS_REVIEW)
        self.assertIn("no_cpe_configuration", result.reasons)

    def test_missing_configurations_key_is_needs_review(self):
        """CVE ohne 'configurations'-Schluessel → needs_review."""
        cve = {"id": "CVE-2024-9999"}
        result = triage.classify_cve_match("SomeApp", "1.0", cve)
        self._assert_status(result, triage.CVE_NEEDS_REVIEW)

    # ── Kein Produkt-Match ─────────────────────────────────────

    def test_no_product_match_is_filtered(self):
        """Kein CPE-Produkt-Match → filtered."""
        cve = self._make_cve("CVE-2024-9999", "completely", "different")
        result = triage.classify_cve_match("SomeApp", "1.0", cve)
        self._assert_status(result, triage.CVE_FILTERED)
        self.assertIn("no_product_match", result.reasons)

    # ── Assessment-Struktur ────────────────────────────────────

    def test_assessment_always_has_reasons(self):
        """Jede Bewertung muss mindestens einen Grund enthalten."""
        for cve, pkg, ver in [
            (self._make_cve("CVE-2024-9999", "greenshot", "greenshot", end_excl="1.3.302"),
             "Greenshot", "1.3.301"),
            ({"id": "CVE-2024-9999", "configurations": []}, "X", "1.0"),
        ]:
            result = triage.classify_cve_match(pkg, ver, cve)
            self.assertTrue(
                len(result.reasons) > 0,
                f"reasons ist leer fuer status={result.status}",
            )

    def test_status_values_are_valid(self):
        """status muss immer ein bekannter Wert sein."""
        valid = {triage.CVE_CONFIRMED, triage.CVE_LIKELY,
                 triage.CVE_NEEDS_REVIEW, triage.CVE_FILTERED}
        for cve, pkg, ver in [
            (self._make_cve("CVE-2024-0001", "greenshot", "greenshot", end_excl="1.3.302"),
             "Greenshot", "1.3.301"),
            (self._make_cve("CVE-2015-0001", "microsoft", "edge"), "Microsoft Edge", "148.0"),
        ]:
            result = triage.classify_cve_match(pkg, ver, cve)
            self.assertIn(result.status, valid, f"Unbekannter Status: {result.status!r}")


# ─────────────────────────────────────────────────────────────
# Tests: build_findings_safe()
# ─────────────────────────────────────────────────────────────

class TestBuildFindingsSafe(unittest.TestCase):
    """build_findings_safe() darf den Scan niemals abbrechen."""

    def test_returns_empty_on_exception(self):
        """Wenn build_findings() crasht, liefert safe-Wrapper leere Liste."""
        with patch("triage.build_findings", side_effect=RuntimeError("boom")):
            result = triage.build_findings_safe([], [], [])
        self.assertEqual(result, [])

    def test_returns_findings_on_success(self):
        """Gibt Findings-Liste durch wenn kein Fehler auftritt."""
        mock_finding = object()
        with patch("triage.build_findings", return_value=[mock_finding]):
            result = triage.build_findings_safe([], [], [])
        self.assertEqual(result, [mock_finding])

    def test_returns_list_type(self):
        """Rueckgabe ist immer eine Liste, nie None."""
        result = triage.build_findings_safe([], [], [])
        self.assertIsInstance(result, list)


# ─────────────────────────────────────────────────────────────
# Tests: generate_html_report() — Triage Findings Sektion
# ─────────────────────────────────────────────────────────────

import findings as _findings_mod  # noqa: E402 — nach sys.path.insert


def _make_test_finding() -> "_findings_mod.Finding":
    """Erstellt ein Finding-Objekt fuer Report-Tests."""
    ev_rdp = _findings_mod.Evidence(
        source="security_check", check_id="smb_rdp",
        title="RDP aktiv", value="Remote Desktop (RDP): Aktiv",
    )
    ev_auto = _findings_mod.Evidence(
        source="security_check", check_id="autostart",
        title="Remote-Tool im Autostart",
        value="TightVNC im Autostart",
    )
    return _findings_mod.Finding(
        finding_id="F-RAS-001",
        rule_id="remote_access_stacking",
        severity="warning",
        confidence="medium",
        category="remote_access",
        title="Gestapelter Fernzugriff",
        summary="RDP und Remote-Zugriff-Tool gleichzeitig aktiv.",
        evidence=(ev_rdp, ev_auto),
        recommendation="Pruefen ob beide Zugaenge benoetigt werden.",
    )


class TestGenerateHtmlReportFindings(unittest.TestCase):
    """generate_html_report() zeigt Triage-Findings korrekt an."""

    def _sys_info(self) -> dict:
        return {
            "os": "Windows 11", "os_name": "Windows 11 Pro",
            "hostname_hash": "abc123", "architecture": "x86_64",
        }

    def test_findings_section_shown_when_findings_given(self):
        f = _make_test_finding()
        html = triage.generate_html_report(
            self._sys_info(), [], [], [], findings=[f]
        )
        self.assertIn("Triage Findings", html)

    def test_findings_section_absent_when_empty_list(self):
        html = triage.generate_html_report(
            self._sys_info(), [], [], [], findings=[]
        )
        self.assertNotIn("Triage Findings", html)

    def test_findings_section_absent_when_findings_none(self):
        """Kein findings-Parameter → keine Sektion."""
        html = triage.generate_html_report(self._sys_info(), [], [], [])
        self.assertNotIn("Triage Findings", html)

    def test_findings_section_shows_evidence_title(self):
        f = _make_test_finding()
        html = triage.generate_html_report(
            self._sys_info(), [], [], [], findings=[f]
        )
        self.assertIn("RDP aktiv", html)

    def test_findings_section_shows_evidence_value(self):
        f = _make_test_finding()
        html = triage.generate_html_report(
            self._sys_info(), [], [], [], findings=[f]
        )
        self.assertIn("Remote Desktop (RDP): Aktiv", html)

    def test_findings_section_shows_recommendation(self):
        f = _make_test_finding()
        html = triage.generate_html_report(
            self._sys_info(), [], [], [], findings=[f]
        )
        self.assertIn("Pruefen ob beide Zugaenge", html)

    def test_findings_section_shows_rule_id(self):
        f = _make_test_finding()
        html = triage.generate_html_report(
            self._sys_info(), [], [], [], findings=[f]
        )
        self.assertIn("remote_access_stacking", html)

    def test_findings_does_not_claim_malware(self):
        """Report darf niemals Malware-Aussagen enthalten."""
        f = _make_test_finding()
        html = triage.generate_html_report(
            self._sys_info(), [], [], [], findings=[f]
        )
        for word in ["malware", "infiziert", "virus", "schadsoftware",
                     "trojaner", "backdoor", "kompromittiert"]:
            self.assertNotIn(word, html.lower(),
                             f"Report enthaelt verbotenes Wort: '{word}'")

    def test_security_only_report_can_include_findings(self):
        """security_only-Report zeigt Findings wenn welche vorhanden sind."""
        f = _make_test_finding()
        html = triage.generate_html_report(
            self._sys_info(), [], [], [],
            security_only=True, findings=[f]
        )
        self.assertIn("Triage Findings", html)

    def test_findings_xss_in_title_escaped(self):
        """XSS im Finding-Titel muss escaped werden."""
        ev = _findings_mod.Evidence(
            source="security_check", check_id="smb_rdp",
            title='<script>alert("xss")</script>', value="x",
        )
        f = _findings_mod.Finding(
            finding_id="F-XSS-001", rule_id="test_rule",
            severity="warning", confidence="low", category="test",
            title='<img src=x onerror=alert(1)>',
            summary="test", evidence=(ev,), recommendation="test",
        )
        html = triage.generate_html_report(
            self._sys_info(), [], [], [], findings=[f]
        )
        self.assertNotIn('<img src=x onerror=alert(1)>', html)
        self.assertNotIn('<script>alert("xss")</script>', html)


# ─────────────────────────────────────────────────────────────
# REPORT DATA STRUKTUR — Commit 8
# ─────────────────────────────────────────────────────────────

class TestGetReportData(unittest.TestCase):
    """get_report_data() strukturiert alle Report-Daten sauber."""

    def _sys_info(self) -> dict:
        """Test Systeminfo."""
        return {
            "os": "Windows 11",
            "os_name": "Windows 11 Pro",
            "hostname_hash": "abc123hash",
            "architecture": "x86_64",
        }

    def _make_cve_result_confirmed(self) -> dict:
        """CVE mit confirmed match_status."""
        return {
            "package": {
                "name": "Test-Package",
                "version": "1.0.0",
                "vendor": "TestVendor",
                "source": "test",
            },
            "cves": [
                {
                    "cve_id": "CVE-2024-0001",
                    "score": 9.0,
                    "severity": "CRITICAL",
                    "_match_status": "confirmed",
                    "_match_confidence": "high",
                }
            ],
        }

    def _make_cve_result_likely(self) -> dict:
        """CVE mit likely match_status."""
        return {
            "package": {
                "name": "OneDrive",
                "version": "26.0.0",
                "vendor": "Microsoft",
                "source": "windows",
            },
            "cves": [
                {
                    "cve_id": "CVE-2020-1465",
                    "score": 7.8,
                    "severity": "HIGH",
                    "_match_status": "likely",
                    "_match_confidence": "medium",
                }
            ],
        }

    def test_get_report_data_returns_dict(self):
        """get_report_data() gibt ein Dictionary zurück."""
        data = triage.get_report_data(
            sys_info=self._sys_info(),
            packages=[],
            cve_results=[],
            network_results=[],
        )
        self.assertIsInstance(data, dict)

    def test_get_report_data_contains_all_required_fields(self):
        """get_report_data() enthaelt alle erforderlichen Felder."""
        data = triage.get_report_data(
            sys_info=self._sys_info(),
            packages=[],
            cve_results=[],
            network_results=[],
        )
        required_keys = {
            "scan_mode",
            "generated_at",
            "sys_info",
            "packages",
            "cve_results",
            "actionable_cves",
            "review_only_cves",
            "network_results",
            "security_results",
            "findings",
            "hunt_findings",
            "patchable_names",
            "summary",
        }
        self.assertTrue(required_keys.issubset(data.keys()),
                        f"Fehlende Keys: {required_keys - data.keys()}")

    def test_get_report_data_contains_findings(self):
        """get_report_data() enthaelt findings wenn uebergeben."""
        test_finding = _make_test_finding()
        data = triage.get_report_data(
            sys_info=self._sys_info(),
            packages=[],
            cve_results=[],
            network_results=[],
            findings=[test_finding],
        )
        self.assertEqual(len(data["findings"]), 1)
        self.assertEqual(data["findings"][0].rule_id, "remote_access_stacking")

    def test_get_report_data_contains_cve_results(self):
        """get_report_data() enthaelt alle CVE-Resultate."""
        cve = self._make_cve_result_confirmed()
        data = triage.get_report_data(
            sys_info=self._sys_info(),
            packages=[],
            cve_results=[cve],
            network_results=[],
        )
        self.assertEqual(len(data["cve_results"]), 1)
        self.assertEqual(data["cve_results"][0]["package"]["name"], "Test-Package")

    def test_get_report_data_contains_security_results(self):
        """get_report_data() enthaelt Sicherheitschecks."""
        sec_result = {
            "id": "smb_rdp",
            "title": "RDP Status",
            "status": "warning",
            "summary": "RDP aktiv",
            "details": [],
            "recommendation": "RDP deaktivieren",
        }
        data = triage.get_report_data(
            sys_info=self._sys_info(),
            packages=[],
            cve_results=[],
            network_results=[],
            security_results=[sec_result],
        )
        self.assertEqual(len(data["security_results"]), 1)
        self.assertEqual(data["security_results"][0]["id"], "smb_rdp")

    def test_get_report_data_counts_summary_correctly(self):
        """get_report_data() zaehlt Zusammenfassung korrekt."""
        cve1 = self._make_cve_result_confirmed()
        cve2 = self._make_cve_result_likely()
        pkg = {"name": "test", "version": "1.0"}
        test_finding = _make_test_finding()
        net = {"process": "test.exe", "status": "ESTABLISHED"}

        data = triage.get_report_data(
            sys_info=self._sys_info(),
            packages=[pkg],
            cve_results=[cve1, cve2],
            network_results=[net],
            security_results=[],
            findings=[test_finding],
        )

        summary = data["summary"]
        self.assertEqual(summary["packages_scanned"], 1)
        self.assertEqual(summary["cves_total"], 2)
        self.assertEqual(summary["findings_total"], 1)
        self.assertEqual(summary["network_connections_total"], 1)

    def test_get_report_data_separates_actionable_from_review_only(self):
        """get_report_data() trennt actionable von review_only CVEs."""
        confirmed = self._make_cve_result_confirmed()
        likely = self._make_cve_result_likely()

        data = triage.get_report_data(
            sys_info=self._sys_info(),
            packages=[],
            cve_results=[confirmed, likely],
            network_results=[],
        )

        # Beide sollten in cve_results sein
        self.assertEqual(len(data["cve_results"]), 2)
        # actionable_cves sollte beide enthalten (confirmed + likely)
        self.assertEqual(len(data["actionable_cves"]), 2)
        # review_only sollte leer sein
        self.assertEqual(len(data["review_only_cves"]), 0)

    def test_get_report_data_handles_none_optional_params(self):
        """get_report_data() verarbeitet None für optionale Parameter."""
        data = triage.get_report_data(
            sys_info=self._sys_info(),
            packages=[],
            cve_results=[],
            network_results=[],
            security_results=None,
            findings=None,
            patchable_names=None,
        )
        self.assertEqual(data["security_results"], [])
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["patchable_names"], [])

    def test_get_report_data_includes_hunt_findings_key(self):
        """get_report_data() enthaelt hunt_findings Schluessel."""
        data = triage.get_report_data(
            sys_info=self._sys_info(), packages=[], cve_results=[], network_results=[],
        )
        self.assertIn("hunt_findings", data)

    def test_get_report_data_hunt_findings_default_empty(self):
        """hunt_findings ist [] wenn nicht uebergeben."""
        data = triage.get_report_data(
            sys_info=self._sys_info(), packages=[], cve_results=[], network_results=[],
        )
        self.assertEqual(data["hunt_findings"], [])

    def test_get_report_data_hunt_findings_passed_correctly(self):
        """Uebergebene hunt_findings erscheinen im Report-Dict."""
        hunt_finding = _make_test_finding()
        data = triage.get_report_data(
            sys_info=self._sys_info(), packages=[], cve_results=[], network_results=[],
            hunt_findings=[hunt_finding],
        )
        self.assertEqual(len(data["hunt_findings"]), 1)
        self.assertEqual(data["hunt_findings"][0].rule_id, hunt_finding.rule_id)

    def test_get_report_data_hunt_findings_none_becomes_empty(self):
        """hunt_findings=None wird zu [] normalisiert."""
        data = triage.get_report_data(
            sys_info=self._sys_info(), packages=[], cve_results=[], network_results=[],
            hunt_findings=None,
        )
        self.assertEqual(data["hunt_findings"], [])

    def test_get_report_data_summary_includes_hunt_findings_total(self):
        """Summary enthaelt hunt_findings_total."""
        hunt_finding = _make_test_finding()
        data = triage.get_report_data(
            sys_info=self._sys_info(), packages=[], cve_results=[], network_results=[],
            hunt_findings=[hunt_finding],
        )
        self.assertIn("hunt_findings_total", data["summary"])
        self.assertEqual(data["summary"]["hunt_findings_total"], 1)

    def test_get_report_data_summary_hunt_findings_total_zero_by_default(self):
        data = triage.get_report_data(
            sys_info=self._sys_info(), packages=[], cve_results=[], network_results=[],
        )
        self.assertEqual(data["summary"].get("hunt_findings_total", 0), 0)

    def test_get_report_data_generated_at_is_iso_format(self):
        """generated_at ist im ISO-Format."""
        from datetime import datetime

        data = triage.get_report_data(
            sys_info=self._sys_info(),
            packages=[],
            cve_results=[],
            network_results=[],
        )
        # Should be parseable as ISO format
        try:
            datetime.fromisoformat(data["generated_at"])
            is_valid = True
        except ValueError:
            is_valid = False
        self.assertTrue(is_valid, "generated_at ist kein gültiges ISO-Format")

    def test_generate_html_report_still_works_with_get_report_data(self):
        """generate_html_report() funktioniert weiterhin unverändert."""
        html = triage.generate_html_report(
            sys_info=self._sys_info(),
            cve_results=[],
            net_results=[],
            packages=[],
        )
        self.assertIsInstance(html, str)
        self.assertIn("HuntingThreats", html)


# ─────────────────────────────────────────────────────────────
# TEMPLATE RENDERER — Commit 9
# ─────────────────────────────────────────────────────────────

class TestRenderReportHtml(unittest.TestCase):
    """render_report_html() rendert Report-Daten mit Jinja2-Template zu HTML."""

    def _sys_info(self) -> dict:
        """Test Systeminfo."""
        return {
            "os": "Windows 11",
            "os_name": "Windows 11 Pro",
            "hostname_hash": "abc123hash",
            "architecture": "x86_64",
        }

    def _make_sample_report_data(self) -> dict:
        """Erstelle Sample-Report-Daten aus get_report_data()."""
        return {
            "scan_mode": "full",
            "generated_at": "2026-05-25T10:00:00",
            "sys_info": self._sys_info(),
            "packages": [{"name": "test-pkg", "version": "1.0.0"}],
            "cve_results": [
                {
                    "package": {"name": "test-pkg", "version": "1.0.0"},
                    "cves": [
                        {
                            "cve_id": "CVE-2024-0001",
                            "score": 9.0,
                            "_match_status": "confirmed",
                        }
                    ],
                }
            ],
            "actionable_cves": [
                {
                    "package": {"name": "test-pkg", "version": "1.0.0"},
                    "cves": [
                        {
                            "cve_id": "CVE-2024-0001",
                            "score": 9.0,
                            "_match_status": "confirmed",
                        }
                    ],
                }
            ],
            "review_only_cves": [],
            "network_results": [],
            "security_results": [
                {
                    "id": "test_check",
                    "title": "Test Check",
                    "status": "ok",
                    "summary": "Test summary",
                    "details": [],
                    "recommendation": "No action needed",
                }
            ],
            "findings": [],
            "hunt_findings": [],
            "patchable_names": [],
            "summary": {
                "packages_scanned": 1,
                "cves_total": 1,
                "actionable_cves": 1,
                "findings_total": 0,
                "hunt_findings_total": 0,
                "security_checks_total": 1,
                "network_connections_total": 0,
            },
        }

    def test_render_report_html_returns_string(self):
        """render_report_html() gibt einen String zurück."""
        if report_renderer is None:
            self.skipTest("report_renderer not yet implemented")

        data = self._make_sample_report_data()
        html = report_renderer.render_report_html(data)
        self.assertIsInstance(html, str)
        self.assertGreater(len(html), 100)

    def test_render_report_html_embeds_css(self):
        """CSS ist in <style> Block eingebettet (offline-ready)."""
        if report_renderer is None:
            self.skipTest("report_renderer not yet implemented")

        data = self._make_sample_report_data()
        html = report_renderer.render_report_html(data)
        # Check that CSS is embedded inline
        self.assertIn("<style>", html)
        self.assertIn("</style>", html)
        # Should contain at least some CSS rules
        self.assertIn("color:", html.lower())  # CSS property

    def test_render_report_html_includes_findings(self):
        """Findings-Sektion wird in HTML angezeigt wenn vorhanden."""
        if report_renderer is None:
            self.skipTest("report_renderer not yet implemented")

        # Add a finding
        data = self._make_sample_report_data()
        data["findings"] = [_make_test_finding()]

        html = report_renderer.render_report_html(data)
        # Should include finding-related content
        self.assertIn("Triage", html)  # Should mention triage findings
        self.assertIn("remote_access_stacking", html)  # Rule ID

    def test_render_report_html_shows_evidence(self):
        """Evidence aus Findings wird in Tabelle angezeigt."""
        if report_renderer is None:
            self.skipTest("report_renderer not yet implemented")

        data = self._make_sample_report_data()
        data["findings"] = [_make_test_finding()]

        html = report_renderer.render_report_html(data)
        # Check for evidence content
        finding = data["findings"][0]
        # Evidence should be present
        for evidence in finding.evidence:
            self.assertIn(evidence.title, html)
            self.assertIn(evidence.value, html)

    def test_render_report_html_escapes_user_data(self):
        """HTML wird escaped — keine XSS Vulnerability."""
        if report_renderer is None:
            self.skipTest("report_renderer not yet implemented")

        data = self._make_sample_report_data()
        # Inject malicious content
        data["cve_results"][0]["package"]["name"] = '<script>alert("xss")</script>'

        html = report_renderer.render_report_html(data)
        # Should be escaped — raw script tag should NOT appear
        self.assertNotIn('<script>alert("xss")</script>', html)
        # Jinja2 auto-escape converts < to &lt; or &#60; etc
        # Just verify the dangerous tag is not executable
        self.assertNotIn('<script>', html)

    def test_render_report_html_shows_actionable_and_review_cves(self):
        """Actionable und Zur-Prüfung CVEs werden separat angezeigt."""
        if report_renderer is None:
            self.skipTest("report_renderer not yet implemented")

        data = self._make_sample_report_data()
        # Add a review-only CVE
        data["review_only_cves"] = [
            {
                "package": {"name": "old-pkg", "version": "1.0.0"},
                "cves": [
                    {
                        "cve_id": "CVE-2015-0001",
                        "score": 5.0,
                        "_match_status": "needs_review",
                    }
                ],
            }
        ]

        html = report_renderer.render_report_html(data)
        # Should mention both sections
        self.assertIn("Handlungsbedarf", html)  # Actionable section
        self.assertIn("Zur", html)  # Zur Prüfung section

    def test_render_report_html_shows_security_checks(self):
        """PC-Sicherheitschecks werden angezeigt."""
        if report_renderer is None:
            self.skipTest("report_renderer not yet implemented")

        data = self._make_sample_report_data()
        html = report_renderer.render_report_html(data)

        # Check for security checks (case-insensitive variant without encoding issues)
        self.assertIn("Sicherheit", html)  # Part of "PC-Sicherheitschecks"
        self.assertIn("Test Check", html)

    def test_render_report_html_shows_threat_hunting_section(self):
        """Threat Hunting Findings Sektion wird angezeigt wenn hunt_findings vorhanden."""
        if report_renderer is None:
            self.skipTest("report_renderer not yet implemented")

        hunt_finding = _make_test_finding()
        data = self._make_sample_report_data()
        data["hunt_findings"] = [hunt_finding]
        data["summary"]["hunt_findings_total"] = 1

        html = report_renderer.render_report_html(data)

        self.assertIn("Threat Hunting", html)
        self.assertIn(hunt_finding.title, html)

    def test_render_report_html_hides_hunt_section_when_empty(self):
        """Threat Hunting Sektion wird nicht angezeigt wenn hunt_findings leer."""
        if report_renderer is None:
            self.skipTest("report_renderer not yet implemented")

        data = self._make_sample_report_data()
        data["hunt_findings"] = []

        html = report_renderer.render_report_html(data)

        self.assertNotIn("Threat Hunting Findings", html)


# ─────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    unittest.main(verbosity=2)

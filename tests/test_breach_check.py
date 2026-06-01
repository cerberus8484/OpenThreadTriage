"""
Tests fuer breach_check.py

Pflicht-Garantien:
  - Deaktiviert = garantiert kein Netzwerk
  - Deaktiviert = keine Email-Abfrage noetig
  - Consent abgelehnt = unknown
  - Ungueltige Email = unknown
  - Niemals "critical" als Status
  - Email-Adresse wird immer maskiert
"""
import os
import sys
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import breach_check as bc

# ─── Hilfsfunktion ────────────────────────────────────────────────────────────

def _assert_valid_result(test, result):
    """Prueft ob ein BreachCheckResult das erwartete Basisformat hat."""
    test.assertIsInstance(result, bc.BreachCheckResult)
    test.assertIn(result.status, ("ok", "warning", "unknown"),
                  f"Unerwarteter Status: {result.status!r}")
    test.assertNotEqual(result.status, "critical",
                        "critical ist kein erlaubter Status fuer Breach-Checks")
    test.assertIsInstance(result.summary, str)
    test.assertTrue(len(result.summary) > 0, "summary darf nicht leer sein")
    test.assertIsInstance(result.details, list)
    test.assertIsInstance(result.recommendation, str)


# ═══════════════════════════════════════════════════════════
# HILFSFUNKTIONEN
# ═══════════════════════════════════════════════════════════

class TestMaskEmail(unittest.TestCase):

    def test_standard_email_is_masked(self):
        self.assertEqual(bc.mask_email("benutzer@gmail.com"), "***@gmail.com")

    def test_domain_is_preserved(self):
        result = bc.mask_email("admin@huntingthreats.de")
        self.assertEqual(result, "***@huntingthreats.de")

    def test_subdomain_preserved(self):
        result = bc.mask_email("user@mail.company.com")
        self.assertEqual(result, "***@mail.company.com")

    def test_no_at_returns_stars(self):
        self.assertEqual(bc.mask_email("keineat"), "***")

    def test_empty_string_returns_stars(self):
        self.assertEqual(bc.mask_email(""), "***")

    def test_local_part_is_not_visible(self):
        result = bc.mask_email("geheim@example.com")
        self.assertNotIn("geheim", result)


class TestValidateEmail(unittest.TestCase):

    def test_valid_email(self):
        self.assertTrue(bc.validate_email("user@example.com"))

    def test_valid_email_short(self):
        self.assertTrue(bc.validate_email("a@b.de"))

    def test_valid_email_with_plus(self):
        self.assertTrue(bc.validate_email("user+tag@example.com"))

    def test_missing_at(self):
        self.assertFalse(bc.validate_email("usergmail.com"))

    def test_missing_domain(self):
        self.assertFalse(bc.validate_email("user@"))

    def test_missing_tld(self):
        self.assertFalse(bc.validate_email("user@domain"))

    def test_empty_string(self):
        self.assertFalse(bc.validate_email(""))

    def test_whitespace_only(self):
        self.assertFalse(bc.validate_email("   "))

    def test_leading_whitespace_is_stripped(self):
        self.assertTrue(bc.validate_email("  user@example.com  "))

    def test_at_only(self):
        self.assertFalse(bc.validate_email("@"))


# ═══════════════════════════════════════════════════════════
# DISABLED BREACH PROVIDER
# ═══════════════════════════════════════════════════════════

class TestDisabledBreachProvider(unittest.TestCase):

    def setUp(self):
        self.provider = bc.DisabledBreachProvider()

    def test_returns_unknown_status(self):
        result = self.provider.check("any@email.com")
        self.assertEqual(result.status, "unknown")

    def test_makes_no_network_request(self):
        """DisabledBreachProvider darf unter keinen Umstaenden Netzwerk nutzen.

        socket.getaddrinfo ist der Einstiegspunkt fuer jeden DNS-Lookup.
        Wenn er nicht aufgerufen wird, findet kein Netzwerkzugriff statt.
        """
        with patch("socket.getaddrinfo", side_effect=RuntimeError("Kein Netzwerk!")):
            result = self.provider.check("any@email.com")
        self.assertEqual(result.status, "unknown")

    def test_summary_explains_disabled(self):
        result = self.provider.check("")
        self.assertIn("nicht aktiviert", result.summary.lower())

    def test_details_mention_no_network(self):
        result = self.provider.check("")
        details_text = " ".join(result.details).lower()
        self.assertIn("netzwerk", details_text)

    def test_details_mention_no_email_prompt(self):
        result = self.provider.check("")
        details_text = " ".join(result.details).lower()
        self.assertIn("email", details_text)

    def test_recommendation_includes_hibp_link(self):
        result = self.provider.check("")
        self.assertIn("haveibeenpwned.com", result.recommendation)

    def test_result_has_valid_format(self):
        _assert_valid_result(self, self.provider.check("x@y.de"))

    def test_implements_breach_provider_protocol(self):
        self.assertIsInstance(self.provider, bc.BreachProvider)

    def test_any_email_gives_same_result(self):
        """Eingabe ist egal — Ergebnis ist immer gleich wenn deaktiviert."""
        result_a = self.provider.check("a@a.com")
        result_b = self.provider.check("b@b.com")
        self.assertEqual(result_a.status, result_b.status)
        self.assertEqual(result_a.summary, result_b.summary)


# ═══════════════════════════════════════════════════════════
# HIBP PROVIDER (Stub)
# ═══════════════════════════════════════════════════════════

class TestHibpProviderStub(unittest.TestCase):

    def test_check_raises_not_implemented(self):
        """HibpProvider ist Stub — check() darf noch nicht ausfuehrbar sein."""
        provider = bc.HibpProvider(api_key="test-key")
        with self.assertRaises(NotImplementedError):
            provider.check("user@example.com")

    def test_implements_breach_provider_protocol(self):
        provider = bc.HibpProvider(api_key="test-key")
        self.assertIsInstance(provider, bc.BreachProvider)

    def test_accepts_custom_user_agent(self):
        """Initialisierung mit eigenem User-Agent darf nicht fehlschlagen."""
        provider = bc.HibpProvider(api_key="key", user_agent="MyTool/1.0")
        self.assertIsNotNone(provider)


# ═══════════════════════════════════════════════════════════
# BREACH CHECK RESULT
# ═══════════════════════════════════════════════════════════

class TestBreachCheckResult(unittest.TestCase):

    def test_as_check_dict_has_all_required_keys(self):
        result = bc.BreachCheckResult(status="unknown", summary="Test")
        d = result.as_check_dict()
        for key in ("id", "title", "status", "summary", "details", "recommendation"):
            self.assertIn(key, d, f"Pflichtfeld fehlt: {key!r}")

    def test_as_check_dict_id_is_breach_check(self):
        result = bc.BreachCheckResult(status="unknown", summary="Test")
        self.assertEqual(result.as_check_dict()["id"], "breach_check")

    def test_as_check_dict_title_is_human_readable(self):
        result = bc.BreachCheckResult(status="unknown", summary="Test")
        title = result.as_check_dict()["title"]
        self.assertIn("Email", title)

    def test_as_check_dict_preserves_status(self):
        for status in ("ok", "warning", "unknown"):
            result = bc.BreachCheckResult(status=status, summary="Test")
            self.assertEqual(result.as_check_dict()["status"], status)

    def test_as_check_dict_details_is_list(self):
        result = bc.BreachCheckResult(status="unknown", summary="Test")
        self.assertIsInstance(result.as_check_dict()["details"], list)


# ═══════════════════════════════════════════════════════════
# CHECK_EMAIL_BREACH — STANDARDMODUS (DEAKTIVIERT)
# ═══════════════════════════════════════════════════════════

class TestCheckEmailBreachDisabled(unittest.TestCase):
    """Prueft check_email_breach() wenn BREACH_PROVIDER='disabled' (Standard)."""

    def test_returns_unknown_when_disabled(self):
        result = bc.check_email_breach()
        self.assertEqual(result.status, "unknown")

    def test_makes_no_network_request_when_disabled(self):
        """Standard-Modus garantiert kein Netzwerkzugriff."""
        with patch("socket.getaddrinfo", side_effect=RuntimeError("Kein Netzwerk!")):
            result = bc.check_email_breach()
        self.assertEqual(result.status, "unknown")

    def test_no_email_needed_when_disabled(self):
        """Kein email-Parameter noetig wenn Feature deaktiviert."""
        result = bc.check_email_breach()
        _assert_valid_result(self, result)

    def test_email_param_ignored_when_disabled(self):
        """Email-Parameter hat keinen Einfluss wenn Feature deaktiviert."""
        result_no_email = bc.check_email_breach()
        result_with_email = bc.check_email_breach(email="user@example.com")
        self.assertEqual(result_no_email.status, result_with_email.status)

    def test_result_is_never_critical(self):
        result = bc.check_email_breach()
        self.assertNotEqual(result.status, "critical")

    def test_disabled_message_in_summary(self):
        result = bc.check_email_breach()
        self.assertIn("nicht aktiviert", result.summary.lower())

    def test_result_is_breach_check_result(self):
        result = bc.check_email_breach()
        self.assertIsInstance(result, bc.BreachCheckResult)

    def test_as_check_dict_works_on_disabled_result(self):
        """Das Ergebnis muss in die security_checks-Pipeline passen."""
        d = bc.check_email_breach().as_check_dict()
        self.assertIn("id", d)
        self.assertIn("status", d)


# ═══════════════════════════════════════════════════════════
# CHECK_EMAIL_BREACH — MIT MOCK-PROVIDER
# ═══════════════════════════════════════════════════════════

class TestCheckEmailBreachWithMockProvider(unittest.TestCase):
    """Prueft check_email_breach() mit einem konfigurierbaren Mock-Provider.

    Mock-Provider erlaubt Tests fuer den aktiven Pfad ohne echte API-Aufrufe.
    """

    def _make_mock(self, result: bc.BreachCheckResult) -> MagicMock:
        mock = MagicMock(spec=bc.BreachProvider)
        mock.check.return_value = result
        return mock

    def test_consent_declined_returns_unknown(self):
        """Ohne Zustimmung → unknown, Provider wird nie aufgerufen."""
        mock = self._make_mock(bc.BreachCheckResult(status="ok", summary="Keine Lecks"))
        result = bc.check_email_breach(
            email="user@example.com",
            provider=mock,
            skip_consent=False,
        )
        self.assertEqual(result.status, "unknown")
        mock.check.assert_not_called()

    def test_consent_declined_summary_explains(self):
        mock = self._make_mock(bc.BreachCheckResult(status="ok", summary="Keine Lecks"))
        result = bc.check_email_breach(
            email="user@example.com",
            provider=mock,
            skip_consent=False,
        )
        self.assertIn("zustimmung", result.summary.lower() + " ".join(result.details).lower())

    def test_invalid_email_returns_unknown(self):
        """Ungueltige Email → unknown, Provider wird nicht aufgerufen."""
        mock = self._make_mock(bc.BreachCheckResult(status="ok", summary="Keine Lecks"))
        result = bc.check_email_breach(
            email="keine-gueltige-email",
            provider=mock,
            skip_consent=True,
        )
        self.assertEqual(result.status, "unknown")
        mock.check.assert_not_called()

    def test_empty_email_returns_unknown(self):
        mock = self._make_mock(bc.BreachCheckResult(status="ok", summary="Keine Lecks"))
        result = bc.check_email_breach(
            email="",
            provider=mock,
            skip_consent=True,
        )
        self.assertEqual(result.status, "unknown")
        mock.check.assert_not_called()

    def test_none_email_returns_unknown(self):
        mock = self._make_mock(bc.BreachCheckResult(status="ok", summary="Keine Lecks"))
        result = bc.check_email_breach(
            email=None,
            provider=mock,
            skip_consent=True,
        )
        self.assertEqual(result.status, "unknown")
        mock.check.assert_not_called()

    def test_critical_result_is_downgraded_to_warning(self):
        """Ein Provider der 'critical' zurueckgibt wird auf 'warning' korrigiert.

        Datenleck != PC kompromittiert — daher kein critical erlaubt.
        """
        mock = self._make_mock(
            bc.BreachCheckResult(status="critical", summary="Sehr kritisch!")
        )
        result = bc.check_email_breach(
            email="user@example.com",
            provider=mock,
            skip_consent=True,
        )
        self.assertEqual(result.status, "warning")

    def test_email_is_masked_in_result(self):
        """Email-Adresse wird nach Provider-Aufruf maskiert."""
        mock = self._make_mock(bc.BreachCheckResult(status="ok", summary="Keine Lecks"))
        result = bc.check_email_breach(
            email="geheim@gmail.com",
            provider=mock,
            skip_consent=True,
        )
        self.assertEqual(result.checked_email_masked, "***@gmail.com")
        self.assertNotIn("geheim", result.checked_email_masked)

    def test_warning_result_passes_through(self):
        """Legitimes 'warning' (Lecks gefunden) wird korrekt durchgereicht."""
        mock = self._make_mock(
            bc.BreachCheckResult(
                status="warning",
                summary="3 Datenlecks gefunden.",
                details=["Adobe (2013)", "LinkedIn (2021)"],
            )
        )
        result = bc.check_email_breach(
            email="user@example.com",
            provider=mock,
            skip_consent=True,
        )
        self.assertEqual(result.status, "warning")
        _assert_valid_result(self, result)

    def test_ok_result_passes_through(self):
        """Legitimes 'ok' (keine Lecks) wird korrekt durchgereicht."""
        mock = self._make_mock(bc.BreachCheckResult(status="ok", summary="Keine Lecks"))
        result = bc.check_email_breach(
            email="user@example.com",
            provider=mock,
            skip_consent=True,
        )
        self.assertEqual(result.status, "ok")
        _assert_valid_result(self, result)

    def test_provider_receives_correct_email(self):
        """Provider erhaelt die unveraenderte Email-Adresse."""
        mock = self._make_mock(bc.BreachCheckResult(status="ok", summary="OK"))
        bc.check_email_breach(
            email="test@example.com",
            provider=mock,
            skip_consent=True,
        )
        mock.check.assert_called_once_with("test@example.com")

    def test_result_never_uses_critical(self):
        """check_email_breach gibt niemals 'critical' zurueck — aus keiner Quelle."""
        for input_status in ("ok", "warning", "unknown", "critical"):
            mock = self._make_mock(
                bc.BreachCheckResult(status=input_status, summary="Test")
            )
            result = bc.check_email_breach(
                email="user@example.com",
                provider=mock,
                skip_consent=True,
            )
            self.assertNotEqual(
                result.status, "critical",
                f"critical darf nicht zurueckgegeben werden (Eingabe war {input_status!r})"
            )


if __name__ == "__main__":
    unittest.main()

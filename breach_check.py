#!/usr/bin/env python3
"""
HuntingThreats Security Triage — Email-Datenleck-Check
=======================================================
Strukturell vorbereitet, standardmaessig deaktiviert.

Feature-Gate (BREACH_PROVIDER):
    "disabled"     → DisabledBreachProvider — kein Netzwerk, kein API-Key (Standard)
    "hibp_direct"  → HibpProvider — BYO-Key, nur fuer Entwickler
    "hibp_proxy"   → kuenftig: HuntingThreats-Backend-Proxy (wenn Umsatz vorhanden)

Aktivierung:
    Nie als Standard. Nur ueber explizite Konfiguration.
    Kein API-Key wird im Client gespeichert.

Statuswerte:
    "ok"       → keine bekannten Datenlecks gefunden
    "warning"  → Email-Adresse in Datenlecks gefunden
    "unknown"  → deaktiviert / Fehler / kein Consent / ungueltige Eingabe
    KEIN "critical" — ein Datenleck bedeutet nicht automatisch PC kompromittiert.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

# ═══════════════════════════════════════════════════════════
# FEATURE GATE
# ═══════════════════════════════════════════════════════════

# Aktivierung nur ueber explizite Konfiguration.
# Defaultwert "disabled" → DisabledBreachProvider → kein Netzwerk, garantiert.
BREACH_PROVIDER: str = "disabled"


# ═══════════════════════════════════════════════════════════
# ERGEBNIS-DATENKLASSE
# ═══════════════════════════════════════════════════════════

@dataclass
class BreachCheckResult:
    """Ergebnis des Email-Datenleck-Checks.

    status darf niemals "critical" sein — ein Datenleck ist ein Hinweis,
    kein Beweis fuer eine aktive Kompromittierung des Systems.

    checked_email_masked: z.B. "***@gmail.com"
        Die vollstaendige Email-Adresse wird nie gespeichert, da Reports
        geteilt oder an Support geschickt werden koennen.
    """

    status: str                           # "ok" | "warning" | "unknown"
    summary: str
    details: list[str] = field(default_factory=list)
    recommendation: str = ""
    checked_email_masked: str = ""        # niemals die volle Adresse

    def as_check_dict(self) -> dict:
        """Gibt das security_checks-kompatible Format zurueck.

        Erlaubt die direkte Einbindung in die bestehende Checks-Pipeline
        ohne dass triage.py den Typ kennen muss.
        """
        return {
            "id":             "breach_check",
            "title":          "Email-Datenleck-Check",
            "status":         self.status,
            "summary":        self.summary,
            "details":        self.details,
            "recommendation": self.recommendation,
        }


# ═══════════════════════════════════════════════════════════
# PROVIDER-INTERFACE
# ═══════════════════════════════════════════════════════════

@runtime_checkable
class BreachProvider(Protocol):
    """Austauschbares Backend fuer Breach-Abfragen.

    Duck-typed via Protocol — kein explizites Erben noetig.
    Neue Provider implementieren einfach ``check(email) -> BreachCheckResult``.
    """

    def check(self, email: str) -> BreachCheckResult:
        ...


# ═══════════════════════════════════════════════════════════
# DISABLED BREACH PROVIDER (Standard)
# ═══════════════════════════════════════════════════════════

class DisabledBreachProvider:
    """Standardmaessig aktiver Provider — garantiert kein Netzwerkzugriff.

    Gibt immer "unknown" zurueck mit einer verstaendlichen Erklaerung.
    Die Struktur ist vollstaendig testbar ohne echte Daten zu uebertragen.

    Aktivierung des echten Checks: nur ueber BREACH_PROVIDER-Konfiguration.
    """

    def check(self, email: str) -> BreachCheckResult:
        return BreachCheckResult(
            status="unknown",
            summary="Email-Datenleck-Check ist derzeit nicht aktiviert.",
            details=[
                "Es wird keine Email-Adresse abgefragt.",
                "Es findet kein Netzwerkzugriff statt.",
            ],
            recommendation=(
                "Du kannst deine Email-Adresse freiwillig direkt auf "
                "https://haveibeenpwned.com pruefen."
            ),
        )


# ═══════════════════════════════════════════════════════════
# HIBP PROVIDER (Stub — nicht im Standardmodus verwendet)
# ═══════════════════════════════════════════════════════════

class HibpProvider:
    """HIBP-API-Provider — nur fuer BYO-Key / Entwickler-Modus.

    NICHT im Standardmodus aktiv.
    Erfordert einen persoenlichen HIBP-API-Key (Core-Tier, ~4 USD/Monat).

    WICHTIG:
      - Core-Tier: sendet vollstaendige Email-Adresse an HIBP
      - k-Anonymity waere Pro-Tier (~379 USD/Monat) — wirtschaftlich nicht sinnvoll
      - Nutzer muss explizit zustimmen bevor die Email uebertragen wird
      - API-Key darf niemals im Client-Code hardcodiert werden

    Vollstaendige Implementierung folgt wenn Feature aktiviert wird.
    Bis dahin wirft check() NotImplementedError.
    """

    BASE_URL = "https://haveibeenpwned.com/api/v3"
    DEFAULT_USER_AGENT = "HuntingThreats-TriageTool/0.2"

    def __init__(
        self,
        api_key: str,
        user_agent: str = DEFAULT_USER_AGENT,
    ) -> None:
        self._api_key = api_key
        self._user_agent = user_agent

    def check(self, email: str) -> BreachCheckResult:
        raise NotImplementedError(
            "HibpProvider ist nur fuer Entwickler/BYO-Key verfuegbar. "
            "Aktivierung erfordert explizite Konfiguration und persoenlichen API-Key. "
            "Siehe docs/breach_check_plan.md fuer Details."
        )


# ═══════════════════════════════════════════════════════════
# HILFSFUNKTIONEN
# ═══════════════════════════════════════════════════════════

_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_email(email: str) -> bool:
    """Prueft das Email-Format lokal — absolut kein Netzwerkzugriff.

    Einfacher Regex-Check auf ``local@domain.tld``.
    Kein DNS-Lookup, kein MX-Check.
    """
    return bool(_EMAIL_PATTERN.match(email.strip()))


def mask_email(email: str) -> str:
    """Maskiert die lokale Adresse fuer Report-Ausgaben.

    ``benutzer@gmail.com`` → ``***@gmail.com``

    Hintergrund: Reports koennen gespeichert, geteilt oder an Support geschickt
    werden. Die vollstaendige Email-Adresse soll dabei nicht exponiert werden.
    """
    if "@" not in email:
        return "***"
    _, domain = email.split("@", 1)
    return f"***@{domain}"


def _build_provider() -> BreachProvider:
    """Erzeugt den konfigurierten Provider anhand von BREACH_PROVIDER.

    Default: DisabledBreachProvider — kein Netzwerk, kein API-Key.
    Weitere Provider werden hier ergaenzt wenn BREACH_PROVIDER neue Werte erhaelt.
    """
    if BREACH_PROVIDER == "disabled":
        return DisabledBreachProvider()
    # Erweiterungspunkte (noch nicht aktiv):
    # if BREACH_PROVIDER == "hibp_direct":
    #     api_key = _load_api_key()
    #     return HibpProvider(api_key=api_key)
    # if BREACH_PROVIDER == "hibp_proxy":
    #     return HibpProxyProvider(endpoint="https://huntingthreats.de/api/breach")
    return DisabledBreachProvider()


# ═══════════════════════════════════════════════════════════
# OEFFENTLICHE API
# ═══════════════════════════════════════════════════════════

def check_email_breach(
    email: str | None = None,
    *,
    provider: BreachProvider | None = None,
    skip_consent: bool = False,
) -> BreachCheckResult:
    """Fuehrt den Email-Datenleck-Check durch.

    Im Standardmodus (BREACH_PROVIDER='disabled'):
      - Kein Consent-Dialog
      - Keine Email-Eingabe
      - Kein Netzwerkzugriff
      - Gibt immer "unknown" zurueck

    Ergebnis ist niemals "critical" — auch wenn ein Provider es falsch zurueckgibt,
    wird es auf "warning" korrigiert.

    Args:
        email:        Email-Adresse. Im Standardmodus ignoriert.
        provider:     Ueberschreibt den konfigurierten Provider. Nur fuer Tests.
        skip_consent: Umgeht den Consent-Dialog. Nur fuer Tests mit aktivem Provider.

    Returns:
        BreachCheckResult — status ist "ok", "warning" oder "unknown".
    """
    active_provider = provider or _build_provider()

    # Wenn Feature deaktiviert: sofort zurueck, kein Netzwerk, keine Email-Abfrage
    if isinstance(active_provider, DisabledBreachProvider):
        return active_provider.check("")

    # ── Ab hier: aktiver Provider ─────────────────────────────────────────────
    # (im Standardmodus nicht erreichbar)

    # Consent muss explizit erteilt worden sein
    if not skip_consent:
        return BreachCheckResult(
            status="unknown",
            summary="Email-Datenleck-Check nicht durchgefuehrt.",
            details=["Keine Zustimmung erteilt."],
            recommendation=(
                "Starte den Check erneut und bestatige die Datenschutzhinweise."
            ),
        )

    # Email-Format validieren (lokal, kein Netzwerk)
    if not email or not validate_email(email):
        return BreachCheckResult(
            status="unknown",
            summary="Ungueltige Email-Adresse.",
            details=["Bitte pruefe das Format: benutzer@domain.de"],
            recommendation="Gib eine gueltige Email-Adresse ein.",
        )

    # Provider aufrufen
    result = active_provider.check(email)

    # Sicherheitsnetz: "critical" darf als Ergebnis-Status nie erscheinen
    if result.status == "critical":
        result.status = "warning"

    # Email im Ergebnis maskieren (falls Provider das vergessen hat)
    if not result.checked_email_masked:
        result.checked_email_masked = mask_email(email)

    return result

"""Hunt Engine H7 — ServiceMasqueradingHunt.

Erkennt Windows-Dienste, deren ServiceName einen bekannten Windows-Systemprozess-Namen
imitiert (z.B. 'svchost', 'lsass', 'csrss'), deren BinaryPath aber NICHT unter
C:\\Windows\\ liegt.

Hypothese:
  Ein Windows-Dienst hat denselben Namen wie ein bekannter Windows-Kern-Prozess,
  die zugehoerige Executable befindet sich aber nicht im Windows-Systemverzeichnis.
  Das ist ein klassisches Masquerading-Muster (MITRE ATT&CK T1036.004).

Beispiele:
  ServiceName=svchost,  BinaryPath=C:\\Temp\\svchost.exe         ← pruefwuerdig
  ServiceName=lsass,    BinaryPath=C:\\ProgramData\\lsass.exe    ← pruefwuerdig
  ServiceName=svchost,  BinaryPath=C:\\Windows\\System32\\svchost.exe -k netsvcs ← sauber
  ServiceName=GamingServices, BinaryPath=C:\\Program Files\\...  ← sauber (kein exakter Match)

Scope:
  - Exaktes Name-Matching (case-insensitive) gegen _MASQUERADE_NAMES
  - KEINE Substring-Matches — 'GamingServices' ≠ 'services'
  - KEIN Fuzzing oder Levenshtein
  - C:\\Windows\\Temp\\ gilt als System-Pfad — kein Trigger (konservativ)

Kein Malware-Claim. Kein Dienst wird deaktiviert. Keine System-Aenderung.

Architektur-Fluss:
  security_checks.check_windows_services() → warning + detail lines
      ↓ artifact_adapters.security_results_to_artifacts()
  CollectedArtifact(artifact_type="windows_service")
      ↓ ServiceMasqueradingHunt.hunt()
  Finding(rule_id="hunt_service_masquerading")
"""

from __future__ import annotations

import json

from collectors.base_collector import CollectedArtifact
from findings import Evidence, Finding
from hunting.base_hunt import BaseHunt

# Bekannte Windows-Kern-Prozess-Namen die haeufig imitiert werden.
# Exakte Matches (case-insensitive) — keine Substring-Logik.
_MASQUERADE_NAMES: frozenset[str] = frozenset({
    "svchost",
    "lsass",
    "winlogon",
    "csrss",
    "wininit",
    "services",
    "smss",
    "spoolsv",
    "lsm",
    "taskhostw",
    "taskhost",
})

# Pfad-Praefix der als legitimer System-Pfad gilt.
# Alles unter C:\Windows\ (einschliesslich System32, SysWOW64, Temp, ...) ist sauber.
_WINDOWS_ROOT: str = "c:\\windows\\"


def _looks_like_system_name(name: str) -> bool:
    """Prueft ob der Service-Name exakt einem bekannten Windows-Systemprozess-Namen entspricht.

    Case-insensitiv. Exakter Match — kein Substring, kein Fuzzing.
    'svchost32' oder 'GamingServices' feuern NICHT.

    IOSP: nur Boole-Entscheidung, kein Seiteneffekt.

    Args:
        name: ServiceName des Dienstes.

    Returns:
        True wenn exakter (case-insensitiver) Treffer in _MASQUERADE_NAMES.
    """
    return name.strip().lower() in _MASQUERADE_NAMES


def _is_system_path(value: str) -> bool:
    """Prueft ob der BinaryPath unter C:\\Windows\\ liegt (System-Pfad).

    Entfernt fuehrendes Anführungszeichen vor dem Vergleich.
    C:\\Windows\\Temp\\ gilt als System-Pfad (konservativ).

    IOSP: nur Boole-Entscheidung, kein Seiteneffekt.

    Args:
        value: Roher BinaryPath-Wert des Dienstes.

    Returns:
        True wenn der Pfad unter C:\\Windows\\ liegt.
    """
    if not value or not value.strip():
        return False
    path_lower = value.strip().lstrip('"').lower()
    return path_lower.startswith(_WINDOWS_ROOT)


def _decode_raw_ref(raw_ref: str | None) -> dict:
    """Dekodiert das JSON-kodierte raw_ref-Feld eines windows_service-Artefakts.

    Fallback: leeres Dict bei None oder ungueltigem JSON.

    IOSP: reine Transformation, kein Seiteneffekt.
    """
    if raw_ref is None:
        return {}
    try:
        data = json.loads(raw_ref)
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, ValueError):
        return {}


def _build_evidence(artifact: CollectedArtifact) -> tuple[Evidence, ...]:
    """Erzeugt strukturierte Evidence-Objekte fuer einen Masquerading-Fund.

    Gibt immer mindestens 3 Evidence-Objekte zurueck:
      - 'Windows-Dienst'   → Service-Name
      - 'BinaryPath'       → auffaelliger Pfad
      - 'Verdachtsgrund'   → Erklaerung des Masquerading-Musters

    Optional aus raw_ref:
      - 'Starttyp'         → StartMode
      - 'Startkonto'       → StartName

    IOSP: keine Steuerlogik hier — nur Transformation.
    """
    meta = _decode_raw_ref(artifact.raw_ref)

    ev_name = Evidence(
        source   = artifact.source,
        check_id = artifact.artifact_type,
        title    = "Windows-Dienst",
        value    = artifact.name,
    )
    ev_path = Evidence(
        source   = artifact.source,
        check_id = artifact.artifact_type,
        title    = "BinaryPath",
        value    = artifact.value,
        raw_ref  = artifact.raw_ref,
    )
    ev_reason = Evidence(
        source   = artifact.source,
        check_id = artifact.artifact_type,
        title    = "Verdachtsgrund",
        value    = (
            f"Service Masquerading: Der ServiceName '{artifact.name}' imitiert einen "
            "bekannten Windows-Kern-Prozess, die Executable liegt aber nicht unter "
            "C:\\Windows\\ — moeglicher Tarnversuch."
        ),
    )
    parts: list[Evidence] = [ev_name, ev_path, ev_reason]

    if meta.get("start_mode"):
        parts.append(Evidence(
            source   = artifact.source,
            check_id = artifact.artifact_type,
            title    = "Starttyp",
            value    = meta["start_mode"],
        ))
    if meta.get("start_name"):
        parts.append(Evidence(
            source   = artifact.source,
            check_id = artifact.artifact_type,
            title    = "Startkonto",
            value    = meta["start_name"],
        ))

    return tuple(parts)


class ServiceMasqueradingHunt(BaseHunt):
    """Hunt Pack H7: Service Masquerading erkennen.

    Verarbeitet CollectedArtifact-Objekte mit artifact_type='windows_service'.
    Erzeugt ein Finding wenn der ServiceName einem bekannten Windows-Kern-Prozess-Namen
    entspricht (exakter Match) und der BinaryPath NICHT unter C:\\Windows\\ liegt.

    Kein Malware-Claim. Kein Deaktivieren. Keine System-Aenderung.
    Komplementaer zu H5 (BinaryPath-Klassifikation) und H6 (Quoting).
    """

    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        """Prueft Masquerading-Hypothese gegen windows_service-Artefakte.

        Args:
            artifacts: Vollstaendige Artefakt-Liste aus allen Adaptern.
                       Filtert selbst nach artifact_type='windows_service'.

        Returns:
            Ein Finding pro einzigartigem Dienst mit Masquerading-Muster.
            Leer wenn keine passenden Artefakte oder kein Treffer.
        """
        service_artifacts = [
            a for a in artifacts
            if a.source == "security_check" and a.artifact_type == "windows_service"
        ]

        findings: list[Finding] = []
        seen: set[str] = set()

        for idx, art in enumerate(service_artifacts, 1):
            key = art.name.lower()
            if key in seen:
                continue

            if not _looks_like_system_name(art.name):
                continue

            if _is_system_path(art.value):
                continue

            seen.add(key)
            findings.append(Finding(
                finding_id     = f"H-MSQ-{idx:03d}",
                rule_id        = "hunt_service_masquerading",
                severity       = "warning",
                confidence     = "medium",
                category       = "defense_evasion",
                title          = f"Service Masquerading: {art.name}",
                summary        = (
                    f"Der Dienst '{art.name}' traegt den Namen eines bekannten "
                    "Windows-Kern-Prozesses, die Executable liegt aber nicht unter "
                    f"C:\\Windows\\ — moeglicher Tarnversuch. "
                    f"Pfad: {art.value or '(unbekannt)'}."
                ),
                evidence       = _build_evidence(art),
                recommendation = (
                    f"Dienst '{art.name}' pruefen: Ist dieser Dienst bekannt und erwartet? "
                    "Pruefen: sc qc ServiceName oder "
                    f"Get-CimInstance Win32_Service -Filter \"Name='{art.name}'\". "
                    "Den Hersteller und Hash der Executable pruefen. "
                    "Kein automatisches Deaktivieren — nur nach expliziter Analyse."
                ),
            ))

        return findings

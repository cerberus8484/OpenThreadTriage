"""Hunt Engine H6 — UnquotedServicePathHunt.

Erkennt Windows-Dienste, deren BinaryPath ein Leerzeichen enthaelt
aber nicht korrekt in Anführungszeichen steht (Unquoted Service Path).

Hypothese:
  Ein Windows-Dienst nutzt einen PathName mit Leerzeichen im Pfadteil,
  ohne den ausfuehrbaren Pfad in Anführungszeichen zu setzen. Windows
  interpretiert Leerzeichen als Argument-Trennzeichen und koennte beim
  Suchen der Executable einen falschen Pfad ausfuehren.

Beispiele:
  C:\\Program Files\\Vendor App\\svc.exe --run  ← pruefwuerdig (Leerzeichen im Pfad, kein Quote)
  "C:\\Program Files\\Vendor App\\svc.exe" --run ← sauber (korrekt gequotet)
  C:\\Windows\\System32\\svchost.exe -k netsvcs  ← sauber (kein Leerzeichen im Pfadteil)

Kein Malware-Claim. Kein Dienst wird deaktiviert. Keine System-Aenderung.

Architektur-Fluss:
  security_checks.check_windows_services() → warning + detail lines
      ↓ artifact_adapters.security_results_to_artifacts()
  CollectedArtifact(artifact_type="windows_service")
      ↓ UnquotedServicePathHunt.hunt()
  Finding(rule_id="hunt_unquoted_service_path")
"""

from __future__ import annotations

import json

from collectors.base_collector import CollectedArtifact
from findings import Evidence, Finding
from hunting.base_hunt import BaseHunt

# Executable-Erweiterungen die den Pfadteil vom Argumentteil trennen.
# Alles vor (und einschliesslich) der Extension gehoert zum Pfad.
_EXECUTABLE_EXTENSIONS: tuple[str, ...] = (
    ".exe",
    ".dll",
    ".sys",
    ".bat",
    ".cmd",
)


def _has_unquoted_space_in_path(value: str) -> bool:
    """Prueft ob ein BinaryPath ein Leerzeichen im Pfadteil hat und nicht gequotet ist.

    Algorithmus:
    1. Leerer/Whitespace-Wert → nicht pruefwuerdig
    2. Pfad beginnt mit '"' → bereits gequotet → nicht pruefwuerdig
    3. Suche die erste bekannte Executable-Extension im Pfad
    4. Alles von Anfang bis einschliesslich der Extension = Pfadteil
    5. Wenn der Pfadteil ein Leerzeichen enthaelt → pruefwuerdig

    IOSP: nur Boole-Entscheidung, kein Seiteneffekt.

    Args:
        value: Roher BinaryPath-Wert des Dienstes.

    Returns:
        True wenn Unquoted Service Path erkannt, False sonst.
    """
    if not value or not value.strip():
        return False
    path = value.strip()
    if path.startswith('"'):
        return False
    path_lower = path.lower()
    for ext in _EXECUTABLE_EXTENSIONS:
        idx = path_lower.find(ext)
        if idx != -1:
            # Pfadteil: von Anfang bis einschliesslich der Extension
            path_part = path[: idx + len(ext)]
            return " " in path_part
    # Keine erkannte Extension gefunden: kein Urteil (konservativ)
    return False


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
    """Erzeugt strukturierte Evidence-Objekte fuer einen Unquoted-Service-Path-Fund.

    Gibt immer mindestens 3 Evidence-Objekte zurueck:
      - 'Windows-Dienst'   → Service-Name
      - 'BinaryPath'       → unquoted Pfad
      - 'Verdachtsgrund'   → Erklaerung des Unquoted-Path-Musters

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
            "Unquoted Service Path: Pfad enthaelt Leerzeichen ohne "
            "Anführungszeichen — Windows könnte eine falsche Executable starten."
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


class UnquotedServicePathHunt(BaseHunt):
    """Hunt Pack H6: Unquoted Service Path erkennen.

    Verarbeitet CollectedArtifact-Objekte mit artifact_type='windows_service'.
    Erzeugt ein Finding wenn der BinaryPath ein Leerzeichen im Pfadteil hat
    und nicht in Anführungszeichen steht.

    Kein Malware-Claim. Kein Deaktivieren. Keine System-Aenderung.
    Komplementaer zu WindowsServiceHunt (H5) — prueft ausschliesslich Quoting.
    """

    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        """Prueft Unquoted-Service-Path-Hypothese gegen windows_service-Artefakte.

        Args:
            artifacts: Vollstaendige Artefakt-Liste aus allen Adaptern.
                       Filtert selbst nach artifact_type='windows_service'.

        Returns:
            Ein Finding pro einzigartigem Dienst mit unquoted Pfad.
            Leer wenn keine passenden Artefakte oder kein pruefwuerdiger Pfad.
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

            if not _has_unquoted_space_in_path(art.value):
                continue

            seen.add(key)
            findings.append(Finding(
                finding_id     = f"H-USP-{idx:03d}",
                rule_id        = "hunt_unquoted_service_path",
                severity       = "warning",
                confidence     = "medium",
                category       = "persistence",
                title          = f"Unquoted Service Path: {art.name}",
                summary        = (
                    "Der BinaryPath dieses Dienstes enthaelt Leerzeichen, ist aber "
                    "nicht in Anführungszeichen gesetzt. Windows koennte beim Starten "
                    "eine falsche Executable ausfuehren. "
                    f"Dienst: '{art.name}' — Pfad: {art.value or '(unbekannt)'}."
                ),
                evidence       = _build_evidence(art),
                recommendation = (
                    "BinaryPath in Anführungszeichen setzen oder pruefen, ob der Dienst "
                    "korrekt konfiguriert ist. "
                    "Pruefen: sc qc ServiceName oder "
                    "Get-CimInstance Win32_Service -Filter \"Name='ServiceName'\". "
                    "Fix (nur nach Analyse und Bestätigung): sc config ServiceName "
                    "binpath= '\"C:\\Pfad mit Leerzeichen\\svc.exe\"'. "
                    "Keine automatische Aenderung — nur nach expliziter Freigabe."
                ),
            ))

        return findings

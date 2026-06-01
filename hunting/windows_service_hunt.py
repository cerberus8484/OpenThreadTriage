"""Hunt Engine H5 — WindowsServiceHunt.

Erkennt pruefwuerdige Windows-Dienste aus security_check-Artefakten
(Typ windows_service), die vom Artifact Adapter aus check_windows_services()
erzeugt wurden.

Hypothese:
  Ein Windows-Dienst startet eine Executable aus einem Benutzer-/Temp-Pfad
  oder nutzt einen Shell-/Script-Interpreter als BinaryPath.

Ein Finding pro markiertem Dienst — mit vollstaendiger Evidence-Kette.
Kein Malware-Claim. Keine Dienst-Deaktivierung. Keine Aenderung am System.

Architektur-Fluss:
  security_checks.check_windows_services() → warning + detail lines
      ↓ artifact_adapters.security_results_to_artifacts()
  CollectedArtifact(artifact_type="windows_service")
      ↓ WindowsServiceHunt.hunt()
  Finding(rule_id="hunt_suspicious_windows_service")
"""

from __future__ import annotations

import json

from collectors.base_collector import CollectedArtifact
from findings import Evidence, Finding
from hunting.base_hunt import BaseHunt

# Pfad-Segmente die auf nutzerschreibbare Verzeichnisse hinweisen (lowercase).
# AppData deckt Roaming, Local und Local\Temp ab.
_USER_PATH_SEGMENTS: tuple[str, ...] = (
    "\\appdata\\",   # %AppData%, %LocalAppData%, Local\Temp
    "\\temp\\",      # %Temp%, Windows\Temp
    "\\downloads\\", # %USERPROFILE%\Downloads
    "\\desktop\\",   # %USERPROFILE%\Desktop
)

# Shell-Interpreter und Script-Hosts die als Service-BinaryPath pruefwuerdig sind.
# Legitime Dienste nutzen keine Script-Hosts als Executable.
_SERVICE_INTERPRETERS: tuple[str, ...] = (
    "powershell",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
)


def _clean_path(raw: str) -> str:
    """Gibt den BinaryPath lowercase zurueck — Anfuehrungszeichen entfernt.

    IOSP: reine Transformation, kein Seiteneffekt.
    """
    return raw.strip().strip('"').lower()


def _is_suspicious_path(value: str) -> bool:
    """Prueft ob ein Service-BinaryPath als pruefwuerdig einzustufen ist.

    Kriterien (konservativ, in Reihenfolge):
    1. Kein Pfad vorhanden → nicht pruefwuerdig (kein Urteil moeglich)
    2. Shell-Interpreter im Pfad → pruefwuerdig
    3. Benutzer-/Temp-Pfad → pruefwuerdig
    4. Sonst → nicht pruefwuerdig (System-/Program-Files-Pfade, unbekannte Pfade)

    IOSP: nur Boole-Entscheidung, kein Seiteneffekt.
    """
    path_lower = _clean_path(value)
    if not path_lower:
        return False

    if any(interp in path_lower for interp in _SERVICE_INTERPRETERS):
        return True

    return any(seg in path_lower for seg in _USER_PATH_SEGMENTS)


def _decode_raw_ref(raw_ref: str | None) -> dict:
    """Dekodiert das JSON-kodierte raw_ref-Feld eines windows_service-Artefakts.

    Erwartet: JSON mit optionalen Keys 'start_mode', 'start_name', 'reason'.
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
    """Erzeugt strukturierte Evidence-Objekte fuer einen pruefwuerdigen Dienst.

    Gibt immer mindestens 2 Evidence-Objekte zurueck:
      - 'Windows-Dienst'  → Service-Name (artifact.name)
      - 'BinaryPath'      → Pfad der Executable (artifact.value)

    Optionale Evidence aus raw_ref (JSON):
      - 'Starttyp'        → StartMode (Auto/Manual/Disabled)
      - 'Startkonto'      → StartName (LocalSystem, NetworkService, ...)
      - 'Verdachtsgrund'  → Klartext-Grund aus Security-Check-Klassifikation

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
    parts: list[Evidence] = [ev_name, ev_path]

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
    if meta.get("reason"):
        parts.append(Evidence(
            source   = artifact.source,
            check_id = artifact.artifact_type,
            title    = "Verdachtsgrund",
            value    = meta["reason"],
        ))

    return tuple(parts)


class WindowsServiceHunt(BaseHunt):
    """Hunt Pack H5: pruefwuerdige Windows-Dienste erkennen.

    Verarbeitet CollectedArtifact-Objekte mit artifact_type='windows_service'.
    Diese werden vom Artifact Adapter aus check_windows_services()-Warnung-Zeilen
    erzeugt (Win32_Service via Get-CimInstance).

    Pro Artefakt (= Dienst) ein Finding wenn der BinaryPath pruefwuerdig ist.
    Deduplication per Service-Name (case-insensitive).
    Kein 'Malware', kein 'infiziert' — nur 'pruefwuerdig'.
    """

    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        """Prueft Service-Persistence-Hypothese gegen windows_service-Artefakte.

        Args:
            artifacts: Vollstaendige Artefakt-Liste aus allen Adaptern.
                       Filtert selbst nach artifact_type='windows_service'.

        Returns:
            Ein Finding pro einzigartigem pruefwuerdigem Dienst.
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

            if not _is_suspicious_path(art.value):
                continue

            seen.add(key)
            findings.append(Finding(
                finding_id     = f"H-SVC-{idx:03d}",
                rule_id        = "hunt_suspicious_windows_service",
                severity       = "warning",
                confidence     = "medium",
                category       = "persistence",
                title          = f"Pruefwuerdiger Windows-Dienst: {art.name}",
                summary        = (
                    "Ein Windows-Dienst startet eine Executable aus einem "
                    "pruefwuerdigen Pfad oder nutzt einen Script-Interpreter. "
                    f"Dienst: '{art.name}' — BinaryPath: {art.value or '(unbekannt)'}."
                ),
                evidence       = _build_evidence(art),
                recommendation = (
                    "Dienstnamen, BinaryPath und Hersteller pruefen. "
                    "Bekannte Dienste aus Program Files koennen ignoriert werden. "
                    "Dienste koennen in der Dienste-Verwaltung (services.msc) "
                    "oder via PowerShell (Get-Service, Get-CimInstance Win32_Service) "
                    "eingesehen werden. "
                    "Dienste mit BinaryPath aus AppData- oder Temp-Pfaden sind "
                    "pruefwuerdig — nicht automatisch gefaehrlich."
                ),
            ))

        return findings

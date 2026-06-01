"""Hunt Engine H9 — SuspiciousProcessPathHunt.

Erkennt laufende Prozesse, deren Executable aus einem User-writable oder
anderweitig riskanten Pfad gestartet wurde.

Hypothese:
  Ein Prozess laeuft aus einem Pfad, der typischerweise nicht fuer
  installierte Software genutzt wird: AppData, Temp, Downloads, Desktop, Public.
  Das kann auf ungewollte Ausfuehrung, Dropper oder unauthorized Software hinweisen.

Riskante Pfade (Trigger):
  \\AppData\\ — Benutzer-Profil-Verzeichnis, schreibbar
  \\Temp\\    — temporaere Verzeichnisse (inkl. C:\\Windows\\Temp\\)
  \\Downloads\\ — Downloads-Ordner
  \\Desktop\\ — Desktop
  \\Users\\Public\\ — Public-Verzeichnis

Sichere Pfade (kein Trigger):
  C:\\Windows\\System32\\   — Windows-Systemverzeichnis
  C:\\Windows\\SysWOW64\\  — 32-Bit-Compatibility-Layer
  C:\\Program Files\\       — Standard-Installationspfad
  C:\\Program Files (x86)\\ — 32-Bit-Programme

Wichtig: C:\\Windows\\Temp\\ ist NICHT sicher — \\Temp\\ wird erkannt.

Kein Malware-Claim. Kein Prozess wird beendet. Keine System-Aenderung.
Abgrenzung zu H8: H8 erkennt bekannte Tool-Namen; H9 erkennt riskante Pfade.
Beide koennen fuer denselben Prozess feuern (z.B. AnyDesk aus AppData).

Architektur-Fluss:
  enrich_network_processes() → process_context_to_artifacts()
      ↓ CollectedArtifact(artifact_type="process_context", raw_ref=exe_path)
  SuspiciousProcessPathHunt.hunt()
      ↓ _extract_exe_path() + _is_suspicious_process_path()
  Finding(rule_id="hunt_suspicious_process_path")
"""

from __future__ import annotations

from collectors.base_collector import CollectedArtifact
from findings import Evidence, Finding
from hunting.base_hunt import BaseHunt

# Pfad-Segmente die auf riskante Ausfuehrungsumgebungen hinweisen.
# Lowercase-Substring-Match gegen den normalisierten Pfad.
_SUSPICIOUS_SEGMENTS: tuple[str, ...] = (
    "\\appdata\\",
    "\\temp\\",
    "\\downloads\\",
    "\\desktop\\",
    "\\users\\public\\",
)

# Pfad-Praefix die als sichere Installationsorte gelten.
# Wenn der Pfad mit einem dieser Praefix beginnt, ist er NICHT prüfwürdig
# (ausser \\Temp\\ überschreibt, aber die sicheren Praefix beinhalten kein \\Temp\\).
_SAFE_PREFIXES: tuple[str, ...] = (
    "c:\\windows\\system32\\",
    "c:\\windows\\syswow64\\",
    "c:\\program files\\",
    "c:\\program files (x86)\\",
)

# Menschenlesbare Erklaerungen fuer erkannte Pfad-Segmente.
_SEGMENT_REASONS: dict[str, str] = {
    "\\appdata\\":      "Prozess aus AppData — Benutzerprofil-Verzeichnis",
    "\\temp\\":         "Prozess aus Temp — temporaeres Verzeichnis",
    "\\downloads\\":    "Prozess aus Downloads-Ordner",
    "\\desktop\\":      "Prozess vom Desktop",
    "\\users\\public\\": "Prozess aus Public-Verzeichnis",
}


def _is_suspicious_process_path(path: str) -> bool:
    """Prueft ob ein Prozess-Pfad auf eine riskante Ausfuehrungsumgebung hinweist.

    Gibt zuerst sichere Praefix-Matches aus — C:\\Windows\\System32\\ und
    C:\\Program Files\\ gelten nie als verdaechtig. Anschliessend wird auf
    verdaechtige Pfad-Segmente geprueft.

    C:\\Windows\\Temp\\ ist NICHT sicher: kein sicherer Praefix-Match,
    \\Temp\\ wird als verdaechtig erkannt.

    IOSP: nur Boole-Entscheidung, kein Seiteneffekt.

    Args:
        path: Pfad zur Executable des Prozesses.

    Returns:
        True wenn der Pfad ein verdaechtiges Segment enthaelt.
    """
    if not path or not path.strip():
        return False
    path_lower = path.strip().lower()
    if any(path_lower.startswith(prefix) for prefix in _SAFE_PREFIXES):
        return False
    return any(seg in path_lower for seg in _SUSPICIOUS_SEGMENTS)


def _get_path_reason(path: str) -> str:
    """Gibt den Verdachtsgrund fuer einen erkannten Pfad zurueck.

    IOSP: reine Transformation, kein Seiteneffekt.
    """
    path_lower = path.lower()
    for seg, reason in _SEGMENT_REASONS.items():
        if seg in path_lower:
            return reason
    return "Prozess aus prüfwürdigem Pfad"


def _extract_exe_path(artifact: CollectedArtifact) -> str:
    """Extrahiert den Executable-Pfad aus einem process_context-Artefakt.

    Primaer: raw_ref (direkt exe_path aus ProcessContext).
    Fallback: parst 'path:...' aus dem pipe-separierten value-String.

    IOSP: reine Transformation, kein Seiteneffekt.

    Args:
        artifact: process_context-Artefakt.

    Returns:
        Executable-Pfad als String, oder '' wenn nicht ermittelbar.
    """
    if artifact.raw_ref and artifact.raw_ref.strip():
        return artifact.raw_ref.strip()
    # Fallback: Parse pipe-separated value
    if artifact.value:
        for part in artifact.value.split(" | "):
            part = part.strip()
            if part.startswith("path:"):
                extracted = part[5:].strip()
                if extracted:
                    return extracted
    return ""


def _build_evidence(artifact: CollectedArtifact, exe_path: str) -> tuple[Evidence, ...]:
    """Erzeugt strukturierte Evidence-Objekte fuer einen Suspicious-Path-Fund.

    Gibt immer mindestens 3 Evidence-Objekte zurueck:
      - 'Prozessname'      → artifact.name
      - 'Executable-Pfad'  → exe_path
      - 'Verdachtsgrund'   → erklaerung des Pfad-Musters

    IOSP: keine Steuerlogik hier — nur Transformation.
    """
    ev_name = Evidence(
        source   = artifact.source,
        check_id = artifact.artifact_type,
        title    = "Prozessname",
        value    = artifact.name,
    )
    ev_path = Evidence(
        source   = artifact.source,
        check_id = artifact.artifact_type,
        title    = "Executable-Pfad",
        value    = exe_path,
        raw_ref  = artifact.value,  # vollstaendiger Prozesskontext als Rohdaten
    )
    ev_reason = Evidence(
        source   = artifact.source,
        check_id = artifact.artifact_type,
        title    = "Verdachtsgrund",
        value    = _get_path_reason(exe_path),
    )
    return (ev_name, ev_path, ev_reason)


class SuspiciousProcessPathHunt(BaseHunt):
    """Hunt Pack H9: Prozesse aus riskanten Pfaden erkennen.

    Verarbeitet CollectedArtifact-Objekte mit artifact_type='process_context'.
    Erzeugt ein Finding wenn der Executable-Pfad ein verdaechtiges Segment enthaelt.

    Kein Malware-Claim. Kein Prozess-Beenden. Keine System-Aenderung.
    """

    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        """Prueft Suspicious-Path-Hypothese gegen process_context-Artefakte.

        Args:
            artifacts: Vollstaendige Artefakt-Liste aus allen Adaptern.
                       Filtert selbst nach artifact_type='process_context'.

        Returns:
            Ein Finding pro einzigartigem Executable-Pfad mit riskantem Segment.
            Leer wenn keine passenden Artefakte oder kein prüfwuerdiger Pfad.
        """
        process_artifacts = [
            a for a in artifacts
            if a.artifact_type == "process_context"
        ]

        findings: list[Finding] = []
        seen_paths: set[str] = set()
        idx = 0

        for art in process_artifacts:
            exe_path = _extract_exe_path(art)
            if not _is_suspicious_process_path(exe_path):
                continue

            path_key = exe_path.lower()
            if path_key in seen_paths:
                continue

            seen_paths.add(path_key)
            idx += 1

            findings.append(Finding(
                finding_id     = f"H-PPH-{idx:03d}",
                rule_id        = "hunt_suspicious_process_path",
                severity       = "warning",
                confidence     = "medium",
                category       = "execution",
                title          = f"Prozess aus riskantem Pfad: {art.name}",
                summary        = (
                    f"Der Prozess '{art.name}' wurde aus einem prüfwürdigen Pfad gestartet: "
                    f"{exe_path}. "
                    "Prozesse aus AppData/Temp/Downloads/Desktop werden selten von "
                    "legitimen installierten Programmen verwendet."
                ),
                evidence       = _build_evidence(art, exe_path),
                recommendation = (
                    f"Pruefen: Ist '{art.name}' an diesem Speicherort bekannt und erwartet? "
                    "Hash der Executable pruefen (z.B. mit Get-FileHash). "
                    "Wer hat diese Datei an diesen Ort gebracht? "
                    "Weitere Beweise: Netzwerkverbindungen im Hunt Events Tab, "
                    "Process Context fuer Signatur und Parent-Prozess. "
                    "Kein automatisches Beenden — nur nach expliziter Analyse."
                ),
            ))

        return findings

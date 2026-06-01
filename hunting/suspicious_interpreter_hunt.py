"""Hunt Engine H10 — SuspiciousInterpreterHunt.

Erkennt process_context-Artefakte, bei denen ein bekannter Script-Interpreter
oder LOLBin mit verdaechtigen Flags oder in einem auffaelligen Kontext ausgefuehrt wird.

Hypothese:
  Ein Prozess nutzt einen legitimen Windows-Interpreter (PowerShell, cmd, wscript,
  mshta, rundll32, regsvr32) auf eine Art und Weise, die typischerweise fuer
  Angriffe, Lateral Movement oder Persistence genutzt wird.

Erkannte Muster:
  PowerShell:   -EncodedCommand / -Enc (Base64-kodierter Code)
                -ExecutionPolicy Bypass / -ep bypass (Policy-Umgehung)
                -WindowStyle Hidden / -w hidden (verstecktes Fenster)
  cmd.exe:      /c + HTTP-Muster (Download via curl/wget/iwr/Invoke-WebRequest)
  wscript.exe:  Beliebige Commandline (Script-Ausfuehrung ausserhalb Verwaltungskontext)
  cscript.exe:  Beliebige Commandline (wie wscript)
  mshta.exe:    Beliebige Commandline (HTML-Anwendung mit JScript/VBScript)
  rundll32.exe: User-Pfad im Argument (DLL aus Benutzerverzeichnis)
  regsvr32.exe: HTTP-URL im Argument (Squiblydoo — COM-Scriptlet via URL)

Kein Malware-Claim. Kein Prozess-Beenden. Keine System-Aenderung.
Abgrenzung zu H9: H9 prüft den EXE-Pfad; H10 prüft die Commandline / Ausfuehrungsart.

MITRE ATT&CK:
  T1059.001 — Command and Scripting Interpreter: PowerShell
  T1059.003 — Command and Scripting Interpreter: Windows Command Shell
  T1059.005 — Command and Scripting Interpreter: Visual Basic
  T1218.005 — System Binary Proxy Execution: Mshta
  T1218.010 — System Binary Proxy Execution: Regsvr32 (Squiblydoo)
  T1218.011 — System Binary Proxy Execution: Rundll32

Architektur-Fluss:
  process_context_to_artifacts()
      ↓ CollectedArtifact(artifact_type="process_context", value=pipe_string)
  SuspiciousInterpreterHunt.hunt()
      ↓ _extract_commandline() → _detect_suspicious_interpreter()
  Finding(rule_id="hunt_suspicious_interpreter")
"""

from __future__ import annotations

from collectors.base_collector import CollectedArtifact
from findings import Evidence, Finding
from hunting.base_hunt import BaseHunt

# Pfad-Segmente die als User-writable gelten (fuer rundll32-Check).
_USER_PATH_SEGMENTS: tuple[str, ...] = (
    "\\appdata\\",
    "\\temp\\",
    "\\downloads\\",
    "\\desktop\\",
    "\\users\\public\\",
)

# PowerShell-Flags die auf verdaechtige Ausfuehrung hinweisen.
_PS_SUSPICIOUS_FLAGS: tuple[tuple[str, str], ...] = (
    ("-encodedcommand",   "Base64-kodierter Code (-EncodedCommand)"),
    ("-enc ",             "Base64-kodierter Code (-Enc Kurzform)"),
    ("bypass",           "ExecutionPolicy Bypass"),
    ("-windowstyle hidden", "Verstecktes Fenster (-WindowStyle Hidden)"),
    ("-w hidden",         "Verstecktes Fenster (-w hidden Kurzform)"),
    ("-noni",             "Non-Interactive Modus"),
    ("-nop",              "Kein Profil (-NoProfile) — haeufig in Scripts"),
)

# HTTP/Download-Muster fuer cmd.exe /c Check.
_DOWNLOAD_PATTERNS: tuple[str, ...] = (
    "http://",
    "https://",
    "invoke-webrequest",
    "iwr ",
    "wget ",
    "curl ",
    "downloadstring",
    "downloadfile",
)


def _extract_commandline(artifact: CollectedArtifact) -> str:
    """Extrahiert die Commandline aus dem pipe-separierten value-String.

    Parst das 'cmd:'-Segment aus dem process_context-Artefakt.
    Gibt den Teil nach 'cmd:' bis zum naechsten ' | '-Trennzeichen zurueck.

    IOSP: reine Transformation, kein Seiteneffekt.

    Args:
        artifact: process_context-Artefakt.

    Returns:
        Commandline als String, oder '' wenn nicht gefunden.
    """
    if not artifact.value:
        return ""
    for part in artifact.value.split(" | "):
        part = part.strip()
        if part.startswith("cmd:"):
            return part[4:].strip()
    return ""


def _detect_suspicious_interpreter(cmdline: str) -> str | None:
    """Prueft eine Commandline auf verdaechtige Interpreter-Muster.

    Prueft nacheinander PowerShell-, cmd.exe-, wscript/cscript-, mshta-,
    rundll32- und regsvr32-Muster.

    IOSP: gibt Verdachtsgrund-String zurueck oder None, kein Seiteneffekt.

    Args:
        cmdline: Vollstaendige Commandline des Prozesses.

    Returns:
        Beschreibender Verdachtsgrund-String oder None wenn kein Muster erkannt.
    """
    if not cmdline or not cmdline.strip():
        return None

    cmd_lower = cmdline.lower()

    # PowerShell-Muster — nur wenn powershell.exe direkt ausgefuehrt wird
    if cmd_lower.startswith("powershell"):
        # Reine powershell.exe ohne verdaechtige Flags ist OK
        for flag, reason in _PS_SUSPICIOUS_FLAGS:
            # -noni und -nop sind fuer sich genommen schwache Signale — nur mit anderen Flags
            if flag in ("-noni", "-nop"):
                continue
            if flag in cmd_lower:
                return f"PowerShell mit verdaechtigem Flag: {reason}"
        return None

    # cmd.exe + Download-Muster
    if cmd_lower.startswith("cmd") and "/c" in cmd_lower:
        for pattern in _DOWNLOAD_PATTERNS:
            if pattern in cmd_lower:
                return f"cmd.exe /c mit Download-Muster: '{pattern}'"
        return None

    # wscript.exe — jede Commandline ist auffaellig
    if cmd_lower.startswith("wscript"):
        return "wscript.exe ausgefuehrt — Script-Interpreter ausserhalb Verwaltungskontext"

    # cscript.exe — wie wscript
    if cmd_lower.startswith("cscript"):
        return "cscript.exe ausgefuehrt — Script-Interpreter ausserhalb Verwaltungskontext"

    # mshta.exe — jede Commandline ist auffaellig
    if cmd_lower.startswith("mshta"):
        return "mshta.exe ausgefuehrt — HTML-Anwendung kann JScript/VBScript ausfuehren"

    # rundll32.exe + User-Pfad (DLL aus Benutzerverzeichnis)
    if cmd_lower.startswith("rundll32"):
        if any(seg in cmd_lower for seg in _USER_PATH_SEGMENTS):
            return "rundll32.exe mit DLL aus Benutzer-Pfad"
        return None

    # regsvr32.exe + HTTP-URL (Squiblydoo-Muster)
    if cmd_lower.startswith("regsvr32"):
        if any(p in cmd_lower for p in ("http://", "https://")):
            return "regsvr32.exe mit externer URL — moegliches Squiblydoo-Muster (T1218.010)"
        return None

    return None


def _build_evidence(
    artifact: CollectedArtifact,
    cmdline: str,
    reason: str,
) -> tuple[Evidence, ...]:
    """Erzeugt strukturierte Evidence-Objekte fuer einen Interpreter-Fund.

    Gibt immer 3 Evidence-Objekte zurueck:
      - 'Prozessname'   → artifact.name
      - 'Commandline'   → erkannte Commandline
      - 'Verdachtsgrund' → warum prüfwuerdig

    IOSP: keine Steuerlogik hier — nur Transformation.
    """
    return (
        Evidence(
            source   = artifact.source,
            check_id = artifact.artifact_type,
            title    = "Prozessname",
            value    = artifact.name,
        ),
        Evidence(
            source   = artifact.source,
            check_id = artifact.artifact_type,
            title    = "Commandline",
            value    = cmdline,
            raw_ref  = artifact.value,
        ),
        Evidence(
            source   = artifact.source,
            check_id = artifact.artifact_type,
            title    = "Verdachtsgrund",
            value    = reason,
        ),
    )


class SuspiciousInterpreterHunt(BaseHunt):
    """Hunt Pack H10: Verdaechtige Script-Interpreter / LOLBin-Nutzung erkennen.

    Verarbeitet CollectedArtifact-Objekte mit artifact_type='process_context'.
    Extrahiert die Commandline aus dem pipe-separierten value-String und
    prueft auf bekannte Angriffsmuster.

    Kein Malware-Claim. Kein Prozess-Beenden. Keine System-Aenderung.
    """

    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        """Prueft Interpreter-Muster-Hypothese gegen process_context-Artefakte.

        Args:
            artifacts: Vollstaendige Artefakt-Liste aus allen Adaptern.
                       Filtert selbst nach artifact_type='process_context'.

        Returns:
            Ein Finding pro einzigartiger verdaechtiger Commandline.
            Leer wenn keine passenden Artefakte oder kein prüfwuerdiges Muster.
        """
        process_artifacts = [
            a for a in artifacts
            if a.artifact_type == "process_context"
        ]

        findings: list[Finding] = []
        seen_cmds: set[str] = set()
        idx = 0

        for art in process_artifacts:
            cmdline = _extract_commandline(art)
            reason = _detect_suspicious_interpreter(cmdline)
            if reason is None:
                continue

            cmd_key = cmdline.lower()
            if cmd_key in seen_cmds:
                continue

            seen_cmds.add(cmd_key)
            idx += 1

            findings.append(Finding(
                finding_id     = f"H-SIH-{idx:03d}",
                rule_id        = "hunt_suspicious_interpreter",
                severity       = "warning",
                confidence     = "medium",
                category       = "execution",
                title          = f"Verdaechtiger Interpreter: {art.name}",
                summary        = (
                    f"'{art.name}' wurde mit einer prüfwürdigen Commandline ausgefuehrt. "
                    f"Verdachtsgrund: {reason}. "
                    "Solche Ausfuehrungsmuster werden haeufig fuer Angriffe genutzt, "
                    "koennen aber auch bei legitimer Administration auftreten."
                ),
                evidence       = _build_evidence(art, cmdline, reason),
                recommendation = (
                    f"Commandline von '{art.name}' pruefen: Ist diese Ausfuehrung bekannt und erwartet? "
                    "Wer hat diesen Prozess gestartet? Welcher Parent-Prozess ist verantwortlich? "
                    "Hash und Signatur der aufgerufenen Dateien pruefen. "
                    "Bei PowerShell -EncodedCommand: Base64-String dekodieren und pruefen. "
                    "Kein automatisches Beenden — nur nach expliziter Analyse."
                ),
            ))

        return findings

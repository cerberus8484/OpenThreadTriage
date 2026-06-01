"""Hunt Engine H3 — RemoteAccessHunt.

Erstes echtes Hunt Pack: erkennt Remote-Zugriffs-Muster aus CollectedArtifact-Daten.

Zwei Hypothesen:
  1. hunt_remote_access_stacking:
     RDP aktiv (security_check) + Remote-Tool im Autostart (persistence_entry)
  2. hunt_remote_access_listening:
     Remote-Tool haelt LISTEN-Socket auf Nicht-Loopback-Adresse (network)

Parallel zur bestehenden Findings Engine — kein Refactor, kein Ersatz.
Keine Systemcalls, keine Integration in triage.py.
"""

from __future__ import annotations

from collectors.base_collector import CollectedArtifact
from findings import Evidence, Finding
from hunting.base_hunt import BaseHunt

# Bekannte Remote-Access-Tool-Keywords fuer Keyword-Matching.
# Analog zu _REMOTE_TOOL_KEYWORDS / _REMOTE_LISTEN_KEYWORDS in findings.py.
# Lokal definiert — Hunt Packs sind eigenstaendig (YAGNI: kein shared-constants-Modul jetzt).
_REMOTE_KEYWORDS: tuple[str, ...] = (
    "teamviewer", "tightvnc", "tvnserver", "tvncontrol",
    "anydesk", "vnc", "ultravnc", "realvnc", "rustdesk",
    "logmein", "splashtop", "supremo", "dameware",
    "remotinghost", "radmin",
)

_LOOPBACK_MARKERS: tuple[str, ...] = ("127.", "::1", "localhost")


def _is_rdp_active(artifact: CollectedArtifact) -> bool:
    """Gibt True zurueck wenn das smb_rdp-Artefakt RDP als aktiv zeigt."""
    if artifact.source != "security_check" or artifact.artifact_type != "smb_rdp":
        return False
    val = artifact.value.lower()
    return "rdp" in val and ("aktiv" in val or "active" in val or "enabled" in val)


def _has_remote_tool_keyword(text: str) -> bool:
    """Gibt True zurueck wenn text ein bekanntes Remote-Tool-Keyword enthaelt."""
    text_lower = text.lower()
    return any(kw in text_lower for kw in _REMOTE_KEYWORDS)


def _is_persistence_remote_tool(artifact: CollectedArtifact) -> bool:
    """Gibt True zurueck wenn das Artefakt ein Remote-Tool-Persistence-Eintrag ist."""
    if artifact.artifact_type != "persistence_entry":
        return False
    return (
        _has_remote_tool_keyword(artifact.name)
        or _has_remote_tool_keyword(artifact.value)
    )


def _is_listen_remote_tool(artifact: CollectedArtifact) -> bool:
    """Gibt True zurueck wenn das Artefakt ein Remote-Tool-LISTEN-Socket ist."""
    if artifact.source != "network" or "listen" not in artifact.artifact_type.lower():
        return False
    return (
        _has_remote_tool_keyword(artifact.name)
        or _has_remote_tool_keyword(artifact.value)
        or _has_remote_tool_keyword(artifact.raw_ref or "")
    )


def _is_loopback(artifact: CollectedArtifact) -> bool:
    """Gibt True zurueck wenn der LISTEN-Socket auf einer Loopback-Adresse liegt."""
    val = artifact.value.lower()
    return any(marker in val for marker in _LOOPBACK_MARKERS)


def _to_evidence(artifact: CollectedArtifact) -> Evidence:
    """Leitet Evidence direkt aus einem CollectedArtifact ab."""
    return Evidence(
        source=artifact.source,
        check_id=artifact.artifact_type,
        title=artifact.name,
        value=artifact.value,
        raw_ref=artifact.raw_ref,
    )


class RemoteAccessHunt(BaseHunt):
    """Hunt Pack: Remote-Zugriffs-Muster aus kollektierten Artefakten erkennen.

    Prüft zwei Hypothesen anhand von CollectedArtifact-Objekten:
    1. RDP aktiv + Remote-Tool persistent im Autostart
    2. Remote-Tool haelt aktiven LISTEN-Socket auf Nicht-Loopback

    Jede Hypothese erzeugt ein eigenes Finding mit vollstaendiger Evidence-Kette.
    Keine Malware-Aussage — 'pruefenswert' ist der staerkste Ausdruck.
    """

    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        """Prueft Remote-Access-Hypothesen gegen die uebergebenen Artefakte.

        Args:
            artifacts: Vollstaendige Artefakt-Liste aus allen Adaptern.

        Returns:
            Liste von Finding-Objekten, leer wenn keine Hypothese zutrifft.
        """
        results: list[Finding] = []
        stacking = self._hunt_stacking(artifacts)
        if stacking:
            results.append(stacking)
        results.extend(self._hunt_listening(artifacts))
        return results

    def _hunt_stacking(self, artifacts: list[CollectedArtifact]) -> Finding | None:
        """Hypothese 1: RDP aktiv + Remote-Tool als Persistence-Eintrag."""
        rdp_artifact = next(
            (a for a in artifacts if _is_rdp_active(a)), None
        )
        tool_artifact = next(
            (a for a in artifacts if _is_persistence_remote_tool(a)), None
        )
        if rdp_artifact is None or tool_artifact is None:
            return None

        return Finding(
            finding_id="H-RAS-001",
            rule_id="hunt_remote_access_stacking",
            severity="warning",
            confidence="medium",
            category="remote_access",
            title="Gestapelter Fernzugriff: RDP aktiv und Remote-Tool persistent",
            summary=(
                f"Remote Desktop (RDP) ist aktiv und gleichzeitig ist "
                f"'{tool_artifact.name}' als Autostart-Eintrag registriert. "
                "Diese Kombination schafft zwei parallele Fernzugangswege. "
                "Bitte pruefen ob beide Zugaenge beabsichtigt sind."
            ),
            evidence=(_to_evidence(rdp_artifact), _to_evidence(tool_artifact)),
            recommendation=(
                "Pruefen ob RDP und das Remote-Tool gleichzeitig benoetigt werden. "
                "Nicht benoetigte Fernzugaenge deaktivieren."
            ),
        )

    def _hunt_listening(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        """Hypothese 2: Remote-Tool haelt LISTEN-Socket auf Nicht-Loopback-Adresse."""
        results: list[Finding] = []
        seen: set[str] = set()

        for artifact in artifacts:
            if not _is_listen_remote_tool(artifact):
                continue
            if _is_loopback(artifact):
                continue
            tool_key = artifact.name.lower()
            if tool_key in seen:
                continue
            seen.add(tool_key)

            idx = len(results) + 1
            results.append(Finding(
                finding_id=f"H-RAL-{idx:03d}",
                rule_id="hunt_remote_access_listening",
                severity="warning",
                confidence="high",
                category="remote_access",
                title=f"Remote-Zugriffsdienst lauscht auf Netzwerkport: {artifact.name}",
                summary=(
                    f"'{artifact.name}' haelt einen aktiven LISTEN-Socket. "
                    "Dieser Dienst ist ueber das Netzwerk erreichbar. "
                    "Bitte pruefen ob dieser Fernzugang beabsichtigt ist "
                    "und wer darüber Zugriff hat."
                ),
                evidence=(_to_evidence(artifact),),
                recommendation=(
                    f"Pruefen ob '{artifact.name}' aktiv benoetigt wird. "
                    "Falls nicht: Dienst beenden und Autostart deaktivieren. "
                    "Falls ja: Zugriff auf bekannte IP-Bereiche einschraenken."
                ),
            ))
        return results

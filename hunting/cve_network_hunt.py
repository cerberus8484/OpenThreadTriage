"""Hunt Engine H6 — SuspiciousCveNetworkHunt.

Erkennt CVE-betroffene Software mit aktiver Netzwerkkommunikation.

Hypothese: Ein Prozess, der zu einer CVE-betroffenen Software gehoert,
haelt eine aktive Netzwerkverbindung — das erhoecht das Risiko einer Ausnutzung.

Regel: hunt_cve_network_exposure
Trigger: CVE Artifact (confirmed/likely, CVSS >= 7.0)
         + passendes Network Artifact (ESTABLISHED oder LISTEN)

Severity/Confidence:
  confirmed + CVSS >= 7.0 → warning / high
  likely + CVSS >= 7.0    → warning / medium
  needs_review / filtered → ignoriert
  CVSS < 7.0              → ignoriert

Kein Malware-Claim — aktive Verbindung bedeutet erhoehtes Risiko, nicht Kompromittierung.
Parallel zu findings.py/unpatched_software_network_active — kein Ersatz, kein Refactor.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path

from collectors.base_collector import CollectedArtifact
from findings import Evidence, Finding
from hunting.base_hunt import BaseHunt

log = logging.getLogger(__name__)

_CONFIRMED = "confirmed"
_LIKELY    = "likely"
_MIN_CVSS  = 7.0
_MIN_LEN   = 4

# Alias-Tabelle: Teilstring in normalisierten Paketnamen → Prozessname-Schluessel.
# Reihenfolge beachten: spezifischere Pattern zuerst.
_PKG_ALIASES: dict[str, str] = {
    "microsoft edge":    "msedge",
    "google chrome":     "chrome",
    "mozilla firefox":   "firefox",
    "firefox":           "firefox",
    "nvidia container":  "nvcontainer",
    "discord":           "discord",
}

# Generische Herstellernamen — werden beim Token-Fallback uebersprungen.
_STOP_WORDS: frozenset[str] = frozenset({
    "microsoft", "google", "mozilla", "adobe", "nvidia",
    "corporation", "software", "inc", "llc", "ltd", "corp",
})


def _pkg_key(pkg_name: str) -> str:
    """Normalisiert Paketnamen zu einem eindeutigen Match-Schluessel.

    Reihenfolge:
    1. Alias-Tabelle (handles Edge→msedge, Chrome→chrome, usw.)
    2. Erste signifikante Token (nicht Stop-Word, Mindestlaenge _MIN_LEN)
    """
    name = pkg_name.lower().strip()
    for pattern, key in _PKG_ALIASES.items():
        if pattern in name:
            return key
    tokens = re.split(r"[\s\-_]+", name)
    for token in tokens:
        if len(token) >= _MIN_LEN and token not in _STOP_WORDS:
            return token
    return name


def _proc_key(proc_name: str) -> str:
    """Normalisiert Prozessname: Pfad entfernen, .exe entfernen, lowercase."""
    if not proc_name:
        return ""
    return Path(proc_name).stem.lower()


def _parse_cve_artifact(artifact: CollectedArtifact) -> tuple[str, str, float | None]:
    """Extrahiert (pkg_name, match_status, cvss_score) aus einem CVE-Artefakt.

    Erwartet das Format aus cve_results_to_artifacts():
      name:  "{pkg_name} — {cve_id}"
      value: "{match_status} | CVSS {score} | {severity} | {pkg_name} v{ver}"
    """
    name_parts = artifact.name.split(" — ", 1)
    pkg_name = name_parts[0].strip() if name_parts else artifact.name

    value_parts = [p.strip() for p in artifact.value.split("|")]
    match_status = value_parts[0] if value_parts else ""

    cvss: float | None = None
    for part in value_parts:
        if "CVSS" in part:
            try:
                cvss = float(part.replace("CVSS", "").strip())
            except ValueError:
                pass

    return pkg_name, match_status, cvss


def _is_relevant_cve(match_status: str, cvss: float | None) -> bool:
    if match_status not in (_CONFIRMED, _LIKELY):
        return False
    return cvss is not None and cvss >= _MIN_CVSS


def _is_active_connection(artifact: CollectedArtifact) -> bool:
    return (
        artifact.source == "network"
        and (
            "established" in artifact.artifact_type.lower()
            or "listen" in artifact.artifact_type.lower()
        )
    )


def _confidence(match_status: str) -> str:
    return "high" if match_status == _CONFIRMED else "medium"


class SuspiciousCveNetworkHunt(BaseHunt):
    """Hunt Pack H6: CVE-betroffene Software mit aktiver Netzwerkkommunikation.

    Prueft ob Prozesse, die zu CVE-betroffenen Paketen gehoeren,
    aktive Netzwerkverbindungen halten (ESTABLISHED oder LISTEN).

    Konservativ: max. warning, nie critical — Hunt Engine laeuft parallel,
    kein Ersatz fuer bestehende unpatched_software_network_active-Regel.
    """

    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        cve_arts = [
            a for a in artifacts
            if a.source == "cve" and a.artifact_type == "vulnerability"
        ]
        net_arts = [a for a in artifacts if _is_active_connection(a)]

        results: list[Finding] = []
        seen: set[str] = set()

        for cve_art in cve_arts:
            pkg_name, match_status, cvss = _parse_cve_artifact(cve_art)
            if not _is_relevant_cve(match_status, cvss):
                continue

            pkg_k = _pkg_key(pkg_name)
            if len(pkg_k) < _MIN_LEN:
                continue

            for net_art in net_arts:
                proc_k = _proc_key(net_art.name)
                if len(proc_k) < _MIN_LEN or proc_k != pkg_k:
                    continue

                dedup_key = f"{pkg_k}:{proc_k}"
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)

                cve_id = cve_art.raw_ref or "CVE-unbekannt"
                assert cvss is not None  # sicher durch _is_relevant_cve
                idx = len(results) + 1

                results.append(Finding(
                    finding_id=f"H-CNE-{idx:03d}",
                    rule_id="hunt_cve_network_exposure",
                    severity="warning",
                    confidence=_confidence(match_status),
                    category="vulnerability_exposure",
                    title=(
                        f"CVE-betroffene Software zeigt aktive Netzwerkkommunikation:"
                        f" {net_art.name}"
                    ),
                    summary=(
                        f"'{pkg_name}' ist von {cve_id} (CVSS {cvss:.1f}) betroffen "
                        f"und der Prozess '{net_art.name}' haelt eine aktive Netzwerkverbindung. "
                        "Bitte Prozess, Softwareversion und Zielverbindungen pruefen."
                    ),
                    evidence=(
                        Evidence(
                            source=cve_art.source,
                            check_id=cve_art.artifact_type,
                            title=cve_art.name,
                            value=cve_art.value,
                            raw_ref=cve_art.raw_ref,
                        ),
                        Evidence(
                            source=net_art.source,
                            check_id=net_art.artifact_type,
                            title=net_art.name,
                            value=net_art.value,
                            raw_ref=net_art.raw_ref,
                        ),
                    ),
                    recommendation=(
                        f"Pruefen ob '{pkg_name}' auf die aktuelle Version aktualisiert"
                        " werden kann. Netzwerkverbindungen des Prozesses auf verdaechtige"
                        " Ziele hin untersuchen. Update-Moeglichkeiten und Patch-Status pruefen."
                    ),
                ))

        return results

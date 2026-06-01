"""Hunt Engine H4 — HuntEngine Orchestrator.

Einzelner Einstiegspunkt fuer die neue Hunt Engine.
Koordiniert Artifact-Adapter und Hunt Packs zu einem einheitlichen run().

Architektur-Fluss:
  security_results + network_results + cve_results
        ↓ artifact_adapters
  CollectedArtifact[]
        ↓ HuntEngine.run_artifacts()
  Finding[]   (aus allen registrierten Hunt Packs)

Parallel zur bestehenden Findings Engine — kein Refactor, kein Ersatz.
Keine Integration in triage.py, keine GUI-Aenderung.
"""

from __future__ import annotations

import logging

from collectors.base_collector import CollectedArtifact
from findings import Finding
from hunting.artifact_adapters import (
    cve_results_to_artifacts,
    network_results_to_artifacts,
    security_results_to_artifacts,
)
from hunting.base_hunt import BaseHunt

log = logging.getLogger(__name__)


class HuntEngine:
    """Orchestriert Artifact-Adapter und Hunt Packs zu einem Einstiegspunkt.

    Verwendung:
        engine = HuntEngine(hunts=[RemoteAccessHunt()])
        findings = engine.run(security_results, network_results, cve_results)

    Fehlerbehandlung: crashende Hunt Packs werden isoliert — ein Fehler
    stoppt nicht die anderen Hunts. Findings erfolgreicher Hunts bleiben erhalten.
    """

    def __init__(self, hunts: list[BaseHunt] | None = None) -> None:
        self._hunts: list[BaseHunt] = hunts or []

    def run_artifacts(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        """Fuehrt alle Hunt Packs gegen die uebergebenen Artifacts aus.

        Args:
            artifacts: Vollstaendige Artifact-Liste aus beliebigen Adaptern.

        Returns:
            Kombinierte Finding-Liste aller Hunt Packs. Leer wenn keine
            Hunts registriert oder keine Hypothese zutrifft.
        """
        results: list[Finding] = []
        for hunt in self._hunts:
            try:
                results.extend(hunt.hunt(artifacts))
            except Exception:  # noqa: BLE001
                log.exception("Hunt %s hat eine Exception geworfen — wird ignoriert.",
                              type(hunt).__name__)
        return results

    def run(
        self,
        security_results: list[dict],
        network_results:  list[dict],
        cve_results:      list[dict],
        extra_artifacts:  list[CollectedArtifact] | None = None,
    ) -> list[Finding]:
        """Normalisiert Scan-Ergebnisse zu Artifacts und fuehrt alle Hunt Packs aus.

        Kombiniert die drei Standardquellen via Artifact Adapters und uebergibt
        die vollstaendige Artifact-Liste an run_artifacts().

        Args:
            security_results: Ergebnisse aus run_home_security_checks_safe()
            network_results:  Ergebnisse aus run_network_analysis()
            cve_results:      Ergebnisse aus scan_cves()
            extra_artifacts:  Optionale zusaetzliche Artefakte (z. B. ProcessContext)

        Returns:
            Kombinierte Finding-Liste aller Hunt Packs.
        """
        artifacts = (
            security_results_to_artifacts(security_results)
            + network_results_to_artifacts(network_results)
            + cve_results_to_artifacts(cve_results)
        )
        if extra_artifacts:
            artifacts.extend(extra_artifacts)
        return self.run_artifacts(artifacts)

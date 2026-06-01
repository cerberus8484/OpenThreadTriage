"""Hunt Engine — BaseHunt.

BaseHunt: abstrakte Basisklasse fuer alle Hunt Packs.

Ein Hunt Pack formuliert eine Threat-Hunting-Hypothese und prueft sie
gegen gesammelte Artefakte. Es gibt Finding-Objekte zurueck, die direkt
in den bestehenden Report-Workflow integrierbar sind.

Architekturprinzip:
  Collectors sammeln (Datenebene).
  Hunt Packs korrelieren (Hypothesen-Ebene).
  Findings Engine korreliert (Regel-Ebene).

Hunt Packs sind eine neue, hoehere Abstraktionsebene ueber der Findings Engine:
  Raw Data → Collectors → Artefakte → Hunt Packs → Findings → Report
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from collectors.base_collector import CollectedArtifact
from findings import Finding


class BaseHunt(ABC):
    """Abstrakte Basisklasse fuer alle Hunt Packs.

    Unterklassen implementieren hunt() fuer genau eine Hypothese.
    hunt() darf keine Exceptions nach aussen werfen — Fehler fuehren
    zu einer leeren Findings-Liste, nicht zu einem Crash.

    Jedes Hunt Pack ist zustandslos — kein Caching, kein Speichern
    von Zustand zwischen hunt()-Aufrufen.
    """

    @abstractmethod
    def hunt(self, artifacts: list[CollectedArtifact]) -> list[Finding]:
        """Prueft die Hunt-Hypothese gegen die uebergebenen Artefakte.

        Args:
            artifacts: Vollstaendige Liste aller gesammelten Artefakte.
                       Das Hunt Pack filtert selbst nach relevanten Typen.

        Returns:
            Liste von Finding-Objekten. Leer wenn die Hypothese nicht
            zutrifft oder keine passenden Artefakte vorhanden sind.
        """

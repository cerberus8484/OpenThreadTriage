"""Hunt Engine — Collectors.

Collectors sammeln rohe Systemartefakte als CollectedArtifact-Objekte.
Jeder Collector implementiert BaseCollector und ist fuer eine Datenquelle
zustaendig (Prozesse, Autostart, Netzwerk, ...).
"""

from .base_collector import BaseCollector, CollectedArtifact

__all__ = ["BaseCollector", "CollectedArtifact"]

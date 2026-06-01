"""Hunt Engine — Hunt Packs.

Hunt Packs implementieren BaseHunt und formulieren Hypothesen:
Gegeben eine Liste von CollectedArtifact-Objekten, welche Findings entstehen?

Hunt Packs sind unabhaengig voneinander aktivierbar (OCP).
Sie kennen nur BaseCollector-Artefakte, nicht die konkreten Collector-Klassen (DIP).
"""

from .base_hunt import BaseHunt

__all__ = ["BaseHunt"]

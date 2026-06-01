"""Hunt Engine — BaseCollector und CollectedArtifact.

CollectedArtifact: typisiertes, immutables Datentransferobjekt fuer
rohe Systemartefakte (Prozesse, Autostart-Eintraege, Netzwerkverbindungen).

BaseCollector: abstrakte Basisklasse — jede Datenquelle implementiert
collect() und gibt eine Liste von CollectedArtifact-Objekten zurueck.

Architekturprinzip: Collectors sammeln nur. Sie korrelieren nicht und
erstellen keine Findings. Trennung von Sammlung und Auswertung (SRP).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class CollectedArtifact:
    """Ein einzelnes, rückverfolgbares Systemartefakt aus einem Collector.

    Jedes Artefakt benennt seine Quelle und seinen Typ, damit Hunt Packs
    gezielt nach bestimmten Artefakttypen filtern koennen ohne Collector-
    Implementierungsdetails kennen zu muessen (DIP).

    source:        Collector-Kategorie  — "process" | "autostart" | "network"
    artifact_type: Feintyp              — "running_process" | "persistence_entry" | ...
    name:          Identifizierbarer Name des Artefakts (Prozessname, Eintrag, ...)
    value:         Konkreter Wert       — Pfad, IP:Port, Registry-Wert, ...
    raw_ref:       Optionale Originalreferenz (Registry-Key, Dateipfad, ...)
    timestamp:     Erfassungszeitpunkt als ISO-String
    """

    source:        str
    artifact_type: str
    name:          str
    value:         str
    raw_ref:       str | None
    timestamp:     str


class BaseCollector(ABC):
    """Abstrakte Basisklasse fuer alle Artefakt-Collectors.

    Unterklassen implementieren collect() fuer genau eine Datenquelle.
    collect() darf keine Exceptions nach aussen werfen — Fehler werden
    als leere Liste oder als Artefakt mit leerem Wert behandelt.
    """

    @abstractmethod
    def collect(self) -> list[CollectedArtifact]:
        """Sammelt Artefakte aus der zugehoerigen Datenquelle.

        Returns:
            Liste von CollectedArtifact-Objekten. Leer wenn keine
            Daten verfuegbar oder Datenquelle nicht unterstuetzt wird.
        """

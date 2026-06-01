"""Hunt Engine — Process Context Adapter.

Wandelt ProcessContext-Objekte in CollectedArtifact-Objekte um,
damit Hunt Packs auf einheitliche Prozess-Artefakte zugreifen koennen.

Erzeugt zwei Artefakt-Typen:
  - 'process_context': vollstaendiger Prozesskontext (pro Prozess)
  - 'unsigned_network_process': zusaetzliches Signal fuer unsignierte Prozesse

Das Value-Format ist pipe-separiert und wird von Hunt Packs geparst:
  'pid:1234 | signed:False | signer: | parent:cmd.exe | cmd:evil.exe --flag
   | user:Admin | path:C:\\...\\evil.exe | start:2026-... | connection:ESTABLISHED ...'

Architektur-Fluss:
  network_results → enrich_network_processes() → ProcessContext
  → process_context_to_artifacts() → CollectedArtifact → BaseHunt.hunt()
"""

from __future__ import annotations

from datetime import datetime

from collectors.base_collector import CollectedArtifact
from collectors.process_enrichment import ProcessContext


def _now() -> str:
    """Gibt den aktuellen Zeitpunkt als ISO-String zurueck."""
    return datetime.now().isoformat()


def _format_process_value(ctx: ProcessContext) -> str:
    """Formatiert einen ProcessContext als pipe-separiertes Value-String.

    Format fuer Hunt Pack Parsing:
      pid:<N> | signed:<bool> | signer:<name> | parent:<name>
      | cmd:<cmdline> | user:<user> | path:<exe_path>
      | start:<iso> | connection:<info>
    """
    return (
        f"pid:{ctx.pid}"
        f" | signed:{ctx.is_signed}"
        f" | signer:{ctx.signer}"
        f" | parent:{ctx.parent_name}"
        f" | cmd:{ctx.command_line}"
        f" | user:{ctx.user}"
        f" | path:{ctx.exe_path}"
        f" | start:{ctx.start_time}"
        f" | connection:{ctx.connection_info}"
        f" | io_read:{ctx.io_read_bytes}"
        f" | io_write:{ctx.io_write_bytes}"
    )


# ─────────────────────────────────────────────────────────────
# Hauptfunktion
# ─────────────────────────────────────────────────────────────

def process_context_to_artifacts(
    contexts: list[ProcessContext],
) -> list[CollectedArtifact]:
    """Wandelt ProcessContext-Objekte in CollectedArtifact-Objekte um.

    Fuer jeden ProcessContext wird ein 'process_context'-Artefakt erzeugt.
    Zusaetzlich wird fuer unsignierte Prozesse ein separates
    'unsigned_network_process'-Artefakt erstellt, das als eigenstaendiges
    Signal fuer Hunt Packs dient.

    Args:
        contexts: Liste von ProcessContext-Objekten aus
            enrich_network_processes().

    Returns:
        Eine CollectedArtifact-Liste. Leer wenn keine Kontexte uebergeben.
    """
    results: list[CollectedArtifact] = []
    ts = _now()

    for ctx in contexts:
        name = ctx.name or f"pid:{ctx.pid}"
        value = _format_process_value(ctx)

        # Haupt-Artefakt: vollstaendiger Prozesskontext
        results.append(CollectedArtifact(
            source        = "process",
            artifact_type = "process_context",
            name          = name,
            value         = value,
            raw_ref       = ctx.exe_path or None,
            timestamp     = ts,
        ))

        # Zusatz-Artefakt: unsignierter Netzwerkprozess
        if not ctx.is_signed:
            results.append(CollectedArtifact(
                source        = "process",
                artifact_type = "unsigned_network_process",
                name          = name,
                value         = value,
                raw_ref       = ctx.exe_path or None,
                timestamp     = ts,
            ))

    return results

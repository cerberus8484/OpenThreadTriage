"""False Positive Store — persistiert Analyst-Markierungen per rule_id.

Keying nach rule_id (nicht finding_id), weil:
  - rule_ids sind stabil über Scans hinweg
  - "hunt_remote_access_listening trifft immer mein VNC" gilt scan-übergreifend
  - Analyst markiert einmal → gilt für alle zukünftigen Scans

Speicherort: data/false_positives.json
Format:
  {
    "hunt_remote_access_listening": {
      "rule_id":   "hunt_remote_access_listening",
      "reason":    "TightVNC ist bekannt-gut auf diesem System",
      "marked_at": "2026-05-26T10:00:00+00:00"
    },
    ...
  }
"""

from __future__ import annotations

import json
import logging
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

log = logging.getLogger(__name__)

_DATA_DIR = Path(__file__).parent / "data"
_FP_FILE  = _DATA_DIR / "false_positives.json"


@dataclass(frozen=True)
class FalsePositive:
    rule_id:   str
    reason:    str       # Freitext-Begründung (darf leer sein)
    marked_at: str       # ISO-8601 Zeitstempel


def _load() -> dict[str, dict]:
    """Lädt FP-Markierungen aus JSON-Datei. Gibt {} bei Fehler zurück."""
    if not _FP_FILE.exists():
        return {}
    try:
        return json.loads(_FP_FILE.read_text(encoding="utf-8"))
    except Exception:
        log.exception("false_positive_store: Datei konnte nicht geladen werden")
        return {}


def _save(data: dict[str, dict]) -> None:
    """Speichert FP-Markierungen in JSON-Datei (crash-sicher)."""
    try:
        _DATA_DIR.mkdir(parents=True, exist_ok=True)
        _FP_FILE.write_text(
            json.dumps(data, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except Exception:
        log.exception("false_positive_store: Datei konnte nicht gespeichert werden")


# ─────────────────────────────────────────────────────────────
# Public API
# ─────────────────────────────────────────────────────────────

def mark_false_positive(rule_id: str, reason: str = "") -> FalsePositive:
    """Markiert eine rule_id als False Positive.

    Überschreibt eine bestehende Markierung für dieselbe rule_id.

    Args:
        rule_id: Stabile Hunt-Regel-ID (z.B. 'hunt_remote_access_listening').
        reason:  Optionale Begründung des Analysten.

    Returns:
        Neu erstellte FalsePositive-Markierung.
    """
    fp = FalsePositive(
        rule_id=rule_id,
        reason=reason.strip(),
        marked_at=datetime.now(tz=timezone.utc).isoformat(),
    )
    data = _load()
    data[rule_id] = asdict(fp)
    _save(data)
    return fp


def unmark_false_positive(rule_id: str) -> bool:
    """Entfernt eine False-Positive-Markierung.

    Args:
        rule_id: ID der zu entfernenden Markierung.

    Returns:
        True wenn die Markierung existierte und entfernt wurde, sonst False.
    """
    data = _load()
    if rule_id not in data:
        return False
    del data[rule_id]
    _save(data)
    return True


def is_false_positive(rule_id: str) -> bool:
    """Gibt True zurück wenn rule_id als False Positive markiert ist."""
    return rule_id in _load()


def get_false_positive(rule_id: str) -> FalsePositive | None:
    """Gibt die FP-Markierung für eine rule_id zurück, oder None."""
    data = _load()
    entry = data.get(rule_id)
    if entry is None:
        return None
    try:
        return FalsePositive(**entry)
    except (TypeError, KeyError):
        return None


def list_false_positives() -> list[FalsePositive]:
    """Gibt alle FP-Markierungen zurück, neueste zuerst."""
    data = _load()
    fps = []
    for entry in data.values():
        try:
            fps.append(FalsePositive(**entry))
        except (TypeError, KeyError):
            pass
    return sorted(fps, key=lambda f: f.marked_at, reverse=True)


def clear_all_false_positives() -> None:
    """Löscht alle FP-Markierungen (für Tests und Reset)."""
    _save({})

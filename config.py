"""Persisted configuration for the HuntingThreats web app.

Reads/writes data/config.json. Provides safe access with defaults.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

log = logging.getLogger(__name__)

_CONFIG_FILE = Path(__file__).parent / "data" / "config.json"

_DEFAULTS: dict = {
    "nvd_api_key": "",
    "max_packages": 0,
    "network_consent_default": False,
    "upload_enabled": False,
    "upload_api_key": "",
}


def load_config() -> dict:
    if not _CONFIG_FILE.exists():
        return dict(_DEFAULTS)
    try:
        data = json.loads(_CONFIG_FILE.read_text(encoding="utf-8"))
        cfg = dict(_DEFAULTS)
        cfg.update({k: v for k, v in data.items() if k in _DEFAULTS})
        return cfg
    except Exception:
        log.exception("Config konnte nicht geladen werden: %s", _CONFIG_FILE)
        return dict(_DEFAULTS)


def save_config(cfg: dict) -> None:
    safe = {k: cfg.get(k, _DEFAULTS[k]) for k in _DEFAULTS}
    try:
        _CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
        _CONFIG_FILE.write_text(
            json.dumps(safe, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except Exception:
        log.exception("Config konnte nicht gespeichert werden: %s", _CONFIG_FILE)


def get_cache_info() -> dict:
    cache_dir = Path.home() / ".huntingthreats" / "cache"
    if not cache_dir.exists():
        return {"exists": False, "file_count": 0, "size_kb": 0}
    files = list(cache_dir.glob("*.json"))
    size = sum(f.stat().st_size for f in files if f.exists())
    return {"exists": True, "file_count": len(files), "size_kb": round(size / 1024, 1)}


def clear_cache() -> int:
    cache_dir = Path.home() / ".huntingthreats" / "cache"
    if not cache_dir.exists():
        return 0
    deleted = 0
    for f in cache_dir.glob("*.json"):
        try:
            f.unlink()
            deleted += 1
        except Exception:
            log.exception("Cache-Datei konnte nicht geloescht werden: %s", f)
    return deleted

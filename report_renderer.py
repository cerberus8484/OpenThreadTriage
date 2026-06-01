#!/usr/bin/env python3
"""
HuntingThreats Report Renderer — Jinja2-basiertes Template-Rendering.

Commit 9: Paralleler Template-Renderer für HTML-Reports.
Nutzt get_report_data() als Input, rendert mit Jinja2-Templates zu HTML.
CSS wird inline eingebettet für Offline-Lesbarkeit.
"""

import logging
from pathlib import Path

try:
    from jinja2 import Environment, FileSystemLoader, select_autoescape
except ImportError:
    print("[!] 'jinja2' fehlt. Bitte installieren: pip install jinja2")
    raise

log = logging.getLogger(__name__)

# ─────────────────────────────────────────────────────────────
# TEMPLATE RENDERER
# ─────────────────────────────────────────────────────────────


def render_report_html(
    report_data: dict,
    show_back_link: bool = False,
    embedded: bool = False,
) -> str:
    """Rendert Report-Daten mit Jinja2-Template zu vollständigem HTML.

    Args:
        report_data: Dictionary aus triage.get_report_data().
        show_back_link: Link zum Dashboard im standalone-Report anzeigen.
        embedded: True → nur Body-Inhalt ohne HTML-Wrapper (fuer App-Shell).
            False (Standard) → vollständiges offline-faehiges HTML-Dokument.

    Returns:
        HTML-String. Im embedded-Modus ohne <!DOCTYPE>, <head> und <body>-Tags.

    Raises:
        FileNotFoundError: Wenn Template oder CSS nicht gefunden.
        jinja2.TemplateError: Bei Template-Rendering-Fehler.
    """
    module_dir = Path(__file__).parent
    template_dir = module_dir / "templates"
    css_file = module_dir / "static" / "style.css"

    if css_file.exists():
        css_content = css_file.read_text(encoding="utf-8")
    else:
        log.warning("style.css nicht gefunden unter %s, nutze Fallback", css_file)
        css_content = _get_fallback_css()

    env = Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=select_autoescape(
            enabled_extensions=("html", "xml"),
            default_for_string=True,
        ),
    )

    template = env.get_template("report.html")

    return template.render(
        data=report_data,
        css_content=css_content,
        show_back_link=show_back_link,
        embedded=embedded,
    )


def _get_fallback_css() -> str:
    """Minimal CSS als Fallback wenn style.css nicht gefunden."""
    return """
/* Minimal Fallback CSS — style.css nicht gefunden */
:root {
    --bg-primary: #080c14;
    --bg-card: #141824;
    --text-primary: #f5f7fb;
    --text-secondary: #aeb7c6;
    --accent-cyan: #00d4ff;
    --accent-green: #00ff88;
    --severity-critical: #ff5a36;
    --severity-warning: #00d4ff;
    --severity-info: #00ff88;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: system-ui, sans-serif; background: var(--bg-primary); color: var(--text-primary); line-height: 1.5; }
.header { padding: 30px; border-bottom: 1px solid #333; }
.section { padding: 20px; margin: 10px 0; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: 10px; text-align: left; border-bottom: 1px solid #333; }
.finding { padding: 15px; margin: 10px 0; border: 1px solid #333; border-radius: 4px; }
.severity-badge { display: inline-block; padding: 2px 8px; border-radius: 3px; font-size: 12px; margin-right: 5px; }
.severity--critical { background: var(--severity-critical); color: white; }
.severity--warning { background: var(--severity-warning); color: #000; }
.severity--info { background: var(--severity-info); color: #000; }
.confidence { display: inline-block; padding: 2px 6px; font-size: 11px; }
.confidence--high { opacity: 1.0; }
.confidence--medium { opacity: 0.72; }
.confidence--low { opacity: 0.5; }
"""

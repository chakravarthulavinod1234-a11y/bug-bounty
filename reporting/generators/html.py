"""HTML report renderer.

A single self-contained file: the stylesheet lives in the template, there is no
CDN, no external font and no JavaScript requirement, so the report opens and
prints identically on an air-gapped workstation.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

logger = logging.getLogger(__name__)

TEMPLATE_DIR = Path(__file__).resolve().parents[1] / "templates"
TEMPLATE_NAME = "report.html.j2"


def _environment() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(("html", "htm", "j2", "xml")),
        trim_blocks=True,
        lstrip_blocks=True,
        undefined=StrictUndefined,
        keep_trailing_newline=True,
    )
    env.filters["filesize"] = _filesize
    return env


def _filesize(value: Any) -> str:
    try:
        size = int(value or 0)
    except (TypeError, ValueError):
        return "-"
    units = ["B", "KB", "MB", "GB"]
    amount = float(size)
    for unit in units:
        if amount < 1024 or unit == units[-1]:
            return f"{amount:.0f} {unit}" if unit == "B" else f"{amount:.1f} {unit}"
        amount /= 1024
    return f"{amount:.1f} GB"


def render_html(context: dict[str, Any], path: Path) -> Path:
    """Render ``context`` into a standalone HTML file at ``path``."""
    template = _environment().get_template(TEMPLATE_NAME)
    html = template.render(**context)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(html, encoding="utf-8")
    logger.info("wrote HTML report %s (%d bytes)", path, path.stat().st_size)
    return path


def render_string(context: dict[str, Any]) -> str:
    """Render to a string (used by tests and previews)."""
    return _environment().get_template(TEMPLATE_NAME).render(**context)

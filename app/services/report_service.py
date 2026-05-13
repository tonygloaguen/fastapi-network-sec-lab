"""Report listing, rendering, and safe path helpers for the web interface."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

import markdown


REPORTS_DIR = Path("reports")


def list_markdown_reports() -> list[dict[str, Any]]:
    """List Markdown reports from the reports directory, newest first."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    reports = []
    for path in REPORTS_DIR.glob("*.md"):
        stat = path.stat()
        reports.append(
            {
                "name": path.name,
                "size": stat.st_size,
                "modified": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
                "scan_id": path.stem if path.stem.startswith("scan_") else "",
            }
        )
    return sorted(reports, key=lambda item: item["modified"], reverse=True)


def read_markdown_report(name: str) -> str:
    """Read a Markdown report by safe file name."""
    return resolve_report_path(name).read_text(encoding="utf-8")


def render_markdown_report(name: str) -> str:
    """Render a Markdown report as HTML."""
    content = read_markdown_report(name)
    return markdown.markdown(content, extensions=["tables"])


def resolve_report_path(name: str) -> Path:
    """Resolve a report name inside reports/ and reject path traversal."""
    if name != Path(name).name:
        raise ValueError("Nom de rapport invalide.")
    if not name.endswith(".md"):
        raise ValueError("Seuls les rapports Markdown peuvent être consultés.")

    reports_root = REPORTS_DIR.resolve()
    path = (REPORTS_DIR / name).resolve()
    if reports_root not in path.parents:
        raise ValueError("Chemin de rapport invalide.")
    if not path.exists():
        raise FileNotFoundError(name)
    return path


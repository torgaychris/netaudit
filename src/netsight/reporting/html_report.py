"""Standalone interactive HTML audit report generator."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from netsight.models.findings import AuditReport

_TEMPLATE_DIR = Path(__file__).parent / "templates"


def render_html(report: AuditReport) -> str:
    """Render AuditReport into a self-contained interactive HTML document."""
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "j2"]),
    )
    template = env.get_template("report.html.j2")
    return template.render(report=report)


def write_html_report(report: AuditReport, output_path: str | Path) -> Path:
    """Write standalone HTML report to disk."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(report), encoding="utf-8")
    return path

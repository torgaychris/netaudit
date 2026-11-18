"""JSON report exporter."""

from __future__ import annotations

from pathlib import Path

from netsight.models.findings import AuditReport


def render_json(report: AuditReport, indent: int = 2) -> str:
    """Serialize AuditReport to formatted JSON."""
    return report.model_dump_json(indent=indent)


def write_json_report(report: AuditReport, output_path: str | Path) -> Path:
    """Write AuditReport JSON to disk."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_json(report), encoding="utf-8")
    return path

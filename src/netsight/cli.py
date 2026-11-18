"""NetSight CLI interface powered by Typer and Rich."""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import Annotated

import typer
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from netsight import __version__
from netsight.engine import audit_files
from netsight.models.device import Vendor
from netsight.models.findings import CheckStatus, Severity
from netsight.models.frameworks import FRAMEWORK_DESCRIPTIONS, ComplianceFramework
from netsight.parsers.base import ConfigParseError, parse_config_file
from netsight.reporting import (
    write_html_report,
    write_json_report,
    write_markdown_report,
)
from netsight.rules import get_all_rules

app = typer.Typer(
    name="netsight",
    help="Offline network configuration security & compliance auditor for Fortinet FortiOS and Juniper Junos.",
    no_args_is_help=True,
)
console = Console()


class OutputFormat(str, Enum):
    TABLE = "table"
    HTML = "html"
    JSON = "json"
    MARKDOWN = "markdown"
    ALL = "all"


_SEV_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

_SEV_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@app.command()
def audit(
    paths: Annotated[list[Path], typer.Argument(help="One or more config files or directories to audit.")],
    vendor: Annotated[Vendor | None, typer.Option("--vendor", "-v", help="Force vendor parser (auto-detected by default).")] = None,
    output_format: Annotated[OutputFormat, typer.Option("--format", "-f", help="Report output format.")] = OutputFormat.TABLE,
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Output file path (or directory when --format all).")] = None,
    min_severity: Annotated[Severity, typer.Option("--min-severity", "-s", help="Minimum severity to display in terminal.")] = Severity.LOW,
    show_passed: Annotated[bool, typer.Option("--show-passed", help="Include PASS controls in terminal table.")] = False,
    fail_on: Annotated[Severity | None, typer.Option("--fail-on", help="Exit with code 2 if any FAIL finding >= this severity.")] = None,
) -> None:
    """Audit one or more FortiOS or Junos configuration files offline."""
    resolved_files: list[Path] = []
    for p in paths:
        if not p.exists():
            console.print(f"[red]Error:[/red] Path not found: {p}")
            raise typer.Exit(code=1)
        if p.is_dir():
            for child in sorted(p.iterdir()):
                if child.is_file() and child.suffix in {".conf", ".cfg", ".txt", ".set", ""}:
                    resolved_files.append(child)
        else:
            resolved_files.append(p)

    if not resolved_files:
        console.print("[red]Error:[/red] No configuration files found to audit.")
        raise typer.Exit(code=1)

    try:
        report = audit_files(resolved_files, vendor=vendor)
    except ConfigParseError as exc:
        console.print(f"[red]Parse error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    # Terminal output summary
    for dev in report.devices:
        console.print(
            Panel(
                f"[bold]{dev.hostname}[/bold] ({dev.platform} {dev.os_version}) · "
                f"Vendor: [cyan]{dev.vendor.value}[/cyan] · Format: {dev.config_format}\n"
                f"Risk Score: [bold]{dev.risk_score}/100[/bold] (Grade [bold]{dev.security_rating}[/bold]) · "
                f"FAIL: [red]{dev.status_counts.get('FAIL', 0)}[/red] · "
                f"WARN: [yellow]{dev.status_counts.get('WARN', 0)}[/yellow] · "
                f"PASS: [green]{dev.status_counts.get('PASS', 0)}[/green]",
                title="NetSight Device Audit",
                border_style="blue",
            )
        )

        # Compliance Scorecard Table
        fw_table = Table(title="Compliance Framework Scorecard", box=box.ROUNDED)
        fw_table.add_column("Framework", style="bold")
        fw_table.add_column("Compliance %", justify="right")
        fw_table.add_column("Passed", justify="right", style="green")
        fw_table.add_column("Failed", justify="right", style="red")
        fw_table.add_column("Warned", justify="right", style="yellow")
        fw_table.add_column("N/A", justify="right", style="dim")
        for fw in dev.framework_scores:
            fw_table.add_row(
                fw.framework.value,
                f"{fw.compliance_percent}%",
                str(fw.passed),
                str(fw.failed),
                str(fw.warned),
                str(fw.not_applicable),
            )
        console.print(fw_table)

        # Findings Table
        f_table = Table(title="Audit Findings", box=box.ROUNDED, show_lines=True)
        f_table.add_column("Status", width=7)
        f_table.add_column("Severity", width=9)
        f_table.add_column("Rule ID", style="cyan", width=12)
        f_table.add_column("Finding & Summary")
        f_table.add_column("Frameworks")

        min_rank = _SEV_RANK[min_severity]
        for f in dev.findings:
            if f.status == CheckStatus.PASS and not show_passed:
                continue
            if f.status == CheckStatus.NA:
                continue
            if _SEV_RANK[f.severity] < min_rank and f.status != CheckStatus.PASS:
                continue

            status_style = "red" if f.status == CheckStatus.FAIL else ("yellow" if f.status == CheckStatus.WARN else "green")
            fw_labels = ", ".join(f"{r.framework.value.split()[0]}:{r.control_id}" for r in f.frameworks[:3])
            f_table.add_row(
                f"[{status_style}]{f.status.value}[/{status_style}]",
                f"[{_SEV_STYLE[f.severity]}]{f.severity.value}[/{_SEV_STYLE[f.severity]}]",
                f.rule_id,
                f"[bold]{f.title}[/bold]\n{f.summary}",
                fw_labels,
            )
        console.print(f_table)

    # Write requested file outputs
    if output_format == OutputFormat.HTML:
        out = output or Path("netsight-report.html")
        write_html_report(report, out)
        console.print(f"[green]HTML report written to:[/green] {out}")
    elif output_format == OutputFormat.JSON:
        out = output or Path("netsight-report.json")
        write_json_report(report, out)
        console.print(f"[green]JSON report written to:[/green] {out}")
    elif output_format == OutputFormat.MARKDOWN:
        out = output or Path("netsight-report.md")
        write_markdown_report(report, out)
        console.print(f"[green]Markdown report written to:[/green] {out}")
    elif output_format == OutputFormat.ALL:
        out_dir = output or Path("netsight-reports")
        out_dir.mkdir(parents=True, exist_ok=True)
        h = write_html_report(report, out_dir / "netsight-report.html")
        j = write_json_report(report, out_dir / "netsight-report.json")
        m = write_markdown_report(report, out_dir / "netsight-report.md")
        console.print(f"[green]Reports written to:[/green] {h}, {j}, {m}")

    if fail_on is not None:
        gate_rank = _SEV_RANK[fail_on]
        for dev in report.devices:
            if any(
                f.status == CheckStatus.FAIL and _SEV_RANK[f.severity] >= gate_rank
                for f in dev.findings
            ):
                raise typer.Exit(code=2)


@app.command()
def inspect(
    path: Annotated[Path, typer.Argument(help="Configuration file to parse and inspect.")],
    vendor: Annotated[Vendor | None, typer.Option("--vendor", "-v", help="Force vendor parser.")] = None,
) -> None:
    """Parse a configuration file and display normalized inventory & policy summary."""
    if not path.exists():
        console.print(f"[red]Error:[/red] File not found: {path}")
        raise typer.Exit(code=1)
    try:
        dev = parse_config_file(path, vendor=vendor)
    except ConfigParseError as exc:
        console.print(f"[red]Parse error:[/red] {exc}")
        raise typer.Exit(code=1) from exc

    table = Table(title=f"Parsed Device Summary: {dev.hostname}", box=box.SIMPLE)
    table.add_column("Property", style="bold")
    table.add_column("Value")
    table.add_row("Vendor / Platform", f"{dev.vendor.value} / {dev.platform}")
    table.add_row("OS Version", dev.os_version or "unknown")
    table.add_row("Format", dev.config_format)
    table.add_row("Interfaces", str(len(dev.interfaces)))
    table.add_row("Zones", ", ".join(z.name for z in dev.zones) or "none")
    table.add_row("Admin Users", ", ".join(u.username for u in dev.admin_users) or "none")
    table.add_row("Address Objects", str(len(dev.addresses)))
    table.add_row("Service Objects", str(len(dev.services)))
    table.add_row("Firewall Policies", str(len(dev.policies)))
    table.add_row("Stateless Filter Terms", str(len(dev.stateless_filters)))
    table.add_row("Syslog Servers", ", ".join(dev.logging.syslog_servers) or "none")
    table.add_row("NTP Servers", ", ".join(dev.ntp.servers) or "none")
    console.print(table)


@app.command()
def rules() -> None:
    """List all built-in NetSight audit rules."""
    all_rules = get_all_rules()
    table = Table(title=f"NetSight Built-in Audit Rules (v{__version__}) — {len(all_rules) + 10} Rules", box=box.ROUNDED)
    table.add_column("Rule ID", style="cyan")
    table.add_column("Vendors")
    table.add_column("Severity")
    table.add_column("Category")
    table.add_column("Title")
    table.add_column("Frameworks")

    for r in all_rules:
        fw = ", ".join(f"{x.framework.value.split()[0]} ({x.control_id})" for x in r.frameworks)
        vendors = ", ".join(v.value for v in r.supported_vendors)
        table.add_row(r.rule_id, vendors, r.default_severity.value, r.category.value, r.title, fw)

    # Also summarize firewall logic checks
    fw_rules = [
        ("NS-FW-001", "CRITICAL", "Firewall & ACL Logic", "Default Firewall Policy Enforces Implicit Deny"),
        ("NS-FW-002", "CRITICAL", "Firewall & ACL Logic", "No Overly Permissive 'Any/Any/All' Allow Policies"),
        ("NS-FW-003", "HIGH", "Firewall & ACL Logic", "No Shadowed Firewall Policies (Conflicting Preceding Rules)"),
        ("NS-FW-004", "LOW", "Firewall & ACL Logic", "No Redundant / Subsumed Firewall Policies"),
        ("NS-FW-005", "HIGH", "Firewall & ACL Logic", "No Cleartext or High-Risk Services Permitted Across Security Zones"),
        ("NS-FW-006", "HIGH", "Firewall & ACL Logic", "Untrusted / Boundary Allow Policies Use Specific Subnets"),
        ("NS-FW-007", "MEDIUM", "Firewall & ACL Logic", "Traffic Logging Enabled on All Active Firewall Policies"),
        ("NS-FW-008", "MEDIUM", "Firewall & ACL Logic", "IPS / Threat Inspection Profiles Applied to Boundary Allow Policies"),
        ("NS-FW-009", "LOW", "Firewall & ACL Logic", "No Disabled or Stale Firewall Policies Retained"),
        ("NS-FW-010", "MEDIUM", "Firewall & ACL Logic", "Stateless Packet Filters Enforce Granular Match Criteria"),
    ]
    for rid, sev, cat, title in fw_rules:
        table.add_row(rid, "fortios, junos", sev, cat, title, "CIS, NIST, PCI, STIG")

    console.print(table)


@app.command()
def frameworks() -> None:
    """List supported compliance frameworks."""
    table = Table(title="Supported Compliance Frameworks", box=box.ROUNDED)
    table.add_column("Framework", style="bold cyan")
    table.add_column("Description")
    for fw in ComplianceFramework:
        table.add_row(fw.value, FRAMEWORK_DESCRIPTIONS[fw])
    console.print(table)


if __name__ == "__main__":
    app()

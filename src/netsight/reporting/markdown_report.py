"""Markdown security & compliance audit report exporter."""

from __future__ import annotations

from pathlib import Path

from netsight.models.findings import AuditReport, CheckStatus


def render_markdown(report: AuditReport) -> str:
    """Render AuditReport as a detailed Markdown document."""
    lines: list[str] = [
        f"# NetSight Security & Compliance Audit Report",
        "",
        f"- **Generated:** {report.generated_at}",
        f"- **Tool Version:** {report.tool_name} v{report.tool_version}",
        f"- **Devices Audited:** {len(report.devices)}",
        f"- **Average Risk Score:** {report.overall_risk_score} / 100",
        f"- **Total Failed/Warned Checks:** {report.total_findings_failed}",
        f"- **Total Passed Checks:** {report.total_findings_passed}",
        "",
        "---",
        "",
    ]

    for dev in report.devices:
        lines.extend(
            [
                f"## Device: `{dev.hostname}` ({dev.platform})",
                "",
                "| Attribute | Value |",
                "|---|---|",
                f"| Vendor / Format | `{dev.vendor.value}` (`{dev.config_format}`) |",
                f"| OS Version | `{dev.os_version or 'N/A'}` |",
                f"| Source File | `{dev.source_file}` |",
                f"| Risk Score / Rating | **{dev.risk_score} / 100** (Grade **{dev.security_rating}**) |",
                f"| Findings (Fail / Warn / Pass) | {dev.status_counts.get('FAIL', 0)} FAIL / {dev.status_counts.get('WARN', 0)} WARN / {dev.status_counts.get('PASS', 0)} PASS |",
                "",
                "### Severity Breakdown (Failures & Warnings)",
                "",
                "| CRITICAL | HIGH | MEDIUM | LOW | INFO |",
                "|:---:|:---:|:---:|:---:|:---:|",
                f"| {dev.severity_counts.get('CRITICAL', 0)} | {dev.severity_counts.get('HIGH', 0)} | {dev.severity_counts.get('MEDIUM', 0)} | {dev.severity_counts.get('LOW', 0)} | {dev.severity_counts.get('INFO', 0)} |",
                "",
                "### Compliance Framework Scorecards",
                "",
                "| Framework | Compliance % | Passed | Failed | Warned | N/A |",
                "|---|---:|---:|---:|---:|---:|",
            ]
        )

        for fw in dev.framework_scores:
            lines.append(
                f"| {fw.framework.value} | **{fw.compliance_percent}%** | {fw.passed} | {fw.failed} | {fw.warned} | {fw.not_applicable} |"
            )

        ps = dev.policy_summary
        if ps.total_policies > 0:
            lines.extend(
                [
                    "",
                    "### Firewall Policy Logic Summary",
                    "",
                    f"- **Total Policies:** {ps.total_policies} ({ps.enabled_policies} enabled, {ps.disabled_policies} disabled)",
                    f"- **Shadowed Policies:** {ps.shadowed_policies}",
                    f"- **Redundant Policies:** {ps.redundant_policies}",
                    f"- **Overly Permissive (any/any/ALL):** {ps.overly_permissive_policies}",
                    f"- **High-Risk / Cleartext Services Allowed:** {ps.insecure_service_policies}",
                    f"- **Unlogged Policies:** {ps.unlogged_policies}",
                    f"- **Missing IPS/UTM Profiles:** {ps.missing_inspection_policies}",
                ]
            )

        lines.extend(["", "### Findings & Remediation", ""])
        for f in dev.findings:
            if f.status in {CheckStatus.FAIL, CheckStatus.WARN}:
                lines.extend(
                    [
                        f"#### [{f.status.value}][{f.severity.value}] {f.rule_id} — {f.title}",
                        "",
                        f"- **Category:** {f.category.value}",
                        f"- **Summary:** {f.summary}",
                    ]
                )
                if f.impact:
                    lines.append(f"- **Impact:** {f.impact}")
                if f.frameworks:
                    fw_str = ", ".join(f"{r.framework.value} ({r.control_id})" for r in f.frameworks)
                    lines.append(f"- **Compliance Mapping:** {fw_str}")
                if f.evidence:
                    lines.append("- **Evidence:**")
                    for ev in f.evidence:
                        lines.append(f"  - `{ev}`")
                if f.remediation_cli:
                    lines.extend(
                        [
                            "- **Remediation CLI:**",
                            "```text",
                            f.remediation_cli,
                            "```",
                        ]
                    )
                lines.append("")

        passed = [f for f in dev.findings if f.status == CheckStatus.PASS]
        if passed:
            lines.extend(["### Passed Controls", ""])
            for f in passed:
                lines.append(f"- `{f.rule_id}` **{f.title}** — {f.summary}")
            lines.append("")

        lines.extend(["---", ""])

    return "\n".join(lines)


def write_markdown_report(report: AuditReport, output_path: str | Path) -> Path:
    """Write AuditReport Markdown to disk."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_markdown(report), encoding="utf-8")
    return path

"""Core NetSight audit orchestration engine."""

from __future__ import annotations

from pathlib import Path

from netsight import __version__
from netsight.models.device import DeviceConfig, Vendor
from netsight.models.findings import (
    AuditReport,
    CheckStatus,
    DeviceAuditResult,
    Finding,
    Severity,
)
from netsight.models.frameworks import ComplianceFramework
from netsight.parsers.base import parse_config, parse_config_file
from netsight.rules import get_all_rules
from netsight.rules.compliance import (
    build_framework_scores,
    calculate_risk_score,
    summarize_severities,
)
from netsight.rules.firewall import analyze_firewall_policies

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

_STATUS_ORDER = {
    CheckStatus.FAIL: 0,
    CheckStatus.WARN: 1,
    CheckStatus.PASS: 2,
    CheckStatus.NA: 3,
}


def audit_device(
    device: DeviceConfig,
    frameworks: list[ComplianceFramework] | None = None,
) -> DeviceAuditResult:
    """Audit a single parsed DeviceConfig against hardening, firewall, and compliance rules."""
    findings: list[Finding] = []

    for rule in get_all_rules():
        if device.vendor not in rule.supported_vendors:
            continue
        result = rule.evaluate(device)
        if isinstance(result, list):
            findings.extend(result)
        else:
            findings.append(result)

    fw_findings, policy_summary = analyze_firewall_policies(device)
    findings.extend(fw_findings)

    # Sort FAIL/WARN first, then by severity
    findings.sort(key=lambda f: (_STATUS_ORDER[f.status], _SEVERITY_ORDER[f.severity], f.rule_id))

    sev_counts, status_counts = summarize_severities(findings)
    risk_score, rating = calculate_risk_score(findings)
    fw_scores = build_framework_scores(findings, selected_frameworks=frameworks)

    return DeviceAuditResult(
        hostname=device.hostname,
        vendor=device.vendor,
        platform=device.platform,
        os_version=device.os_version,
        source_file=device.source_file,
        config_format=device.config_format,
        raw_line_count=device.raw_line_count,
        risk_score=risk_score,
        security_rating=rating,
        severity_counts=sev_counts,
        status_counts=status_counts,
        findings=findings,
        framework_scores=fw_scores,
        policy_summary=policy_summary,
        device_stats={
            "interfaces": len(device.interfaces),
            "zones": len(device.zones),
            "admin_users": len(device.admin_users),
            "address_objects": len(device.addresses),
            "service_objects": len(device.services),
            "firewall_policies": len(device.policies),
            "stateless_filter_terms": len(device.stateless_filters),
        },
    )


def audit_files(
    paths: list[Path],
    vendor: Vendor | None = None,
    frameworks: list[ComplianceFramework] | None = None,
) -> AuditReport:
    """Parse and audit one or more configuration files into a unified AuditReport."""
    results: list[DeviceAuditResult] = []
    for path in paths:
        device = parse_config_file(path, vendor=vendor)
        results.append(audit_device(device, frameworks=frameworks))

    return build_report(results)


def audit_text(
    text: str,
    source_file: str = "<memory>",
    vendor: Vendor | None = None,
    frameworks: list[ComplianceFramework] | None = None,
) -> AuditReport:
    """Parse and audit raw configuration text."""
    device = parse_config(text, source_file=source_file, vendor=vendor)
    return build_report([audit_device(device, frameworks=frameworks)])


def build_report(results: list[DeviceAuditResult]) -> AuditReport:
    """Assemble an AuditReport from one or more DeviceAuditResult entries."""
    overall_risk = (
        round(sum(r.risk_score for r in results) / len(results), 1) if results else 0.0
    )
    total_failed = sum(
        r.status_counts.get(CheckStatus.FAIL.value, 0) + r.status_counts.get(CheckStatus.WARN.value, 0)
        for r in results
    )
    total_passed = sum(r.status_counts.get(CheckStatus.PASS.value, 0) for r in results)

    return AuditReport(
        tool_version=__version__,
        devices=results,
        overall_risk_score=overall_risk,
        total_findings_failed=total_failed,
        total_findings_passed=total_passed,
    )

"""Audit findings, compliance scores, and report models."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from netsight.models.device import Vendor
from netsight.models.frameworks import ComplianceFramework, ControlReference


class Severity(str, Enum):
    """Finding severity rating aligned with Nipper-style risk triage."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def weight(self) -> int:
        """Numeric risk weight for prioritization and scoring."""
        return {
            Severity.CRITICAL: 10,
            Severity.HIGH: 7,
            Severity.MEDIUM: 4,
            Severity.LOW: 2,
            Severity.INFO: 0,
        }[self]


class CheckStatus(str, Enum):
    """Evaluation outcome for a rule against a device configuration."""

    PASS = "PASS"
    FAIL = "FAIL"
    WARN = "WARN"
    NA = "N/A"


class RuleCategory(str, Enum):
    """High-level audit domain categories."""

    MANAGEMENT_PLANE = "Management Plane"
    AUTHENTICATION = "Authentication & Access"
    CRYPTOGRAPHY = "Cryptography & Transport"
    FIREWALL_POLICY = "Firewall & ACL Logic"
    LOGGING_MONITORING = "Logging & Monitoring"
    ROUTING = "Routing Security"
    SYSTEM_HARDENING = "System Hardening"


class Finding(BaseModel):
    """A single evaluated audit control or policy anomaly on a device."""

    rule_id: str
    title: str
    category: RuleCategory
    severity: Severity
    status: CheckStatus
    summary: str
    evidence: list[str] = Field(default_factory=list)
    affected_objects: list[str] = Field(default_factory=list)
    impact: str = ""
    remediation_cli: str = ""
    remediation_notes: str = ""
    frameworks: list[ControlReference] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class FrameworkScore(BaseModel):
    """Compliance posture summary for a single regulatory/benchmark framework."""

    framework: ComplianceFramework
    total_controls: int = 0
    passed: int = 0
    failed: int = 0
    warned: int = 0
    not_applicable: int = 0
    compliance_percent: float = 100.0
    controls: list[dict[str, Any]] = Field(default_factory=list)


class PolicyAnomalySummary(BaseModel):
    """Summary metrics from deep firewall policy / ACL modeling."""

    total_policies: int = 0
    enabled_policies: int = 0
    disabled_policies: int = 0
    shadowed_policies: int = 0
    redundant_policies: int = 0
    overly_permissive_policies: int = 0
    unlogged_policies: int = 0
    missing_inspection_policies: int = 0
    insecure_service_policies: int = 0


class DeviceAuditResult(BaseModel):
    """Complete audit results for a single device configuration."""

    hostname: str
    vendor: Vendor
    platform: str
    os_version: str
    source_file: str
    config_format: str
    raw_line_count: int = 0
    risk_score: float = 0.0  # 0 (best) to 100 (worst)
    security_rating: str = "A"  # A, B, C, D, F
    severity_counts: dict[str, int] = Field(default_factory=dict)
    status_counts: dict[str, int] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    framework_scores: list[FrameworkScore] = Field(default_factory=list)
    policy_summary: PolicyAnomalySummary = Field(default_factory=PolicyAnomalySummary)
    device_stats: dict[str, int] = Field(default_factory=dict)


class AuditReport(BaseModel):
    """Top-level report spanning one or more audited network devices."""

    tool_name: str = "NetSight"
    tool_version: str = "0.1.0"
    generated_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    )
    devices: list[DeviceAuditResult] = Field(default_factory=list)
    overall_risk_score: float = 0.0
    total_findings_failed: int = 0
    total_findings_passed: int = 0

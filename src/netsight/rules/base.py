"""Base rule definitions and compliance mapping helpers."""

from __future__ import annotations

from abc import ABC, abstractmethod

from netsight.models.device import DeviceConfig, Vendor
from netsight.models.findings import CheckStatus, Finding, RuleCategory, Severity
from netsight.models.frameworks import ComplianceFramework, ControlReference


def ref(framework: ComplianceFramework, control_id: str, control_title: str) -> ControlReference:
    """Create a concise ControlReference."""
    return ControlReference(
        framework=framework,
        control_id=control_id,
        control_title=control_title,
    )


class AuditRule(ABC):
    """Abstract base class for a NetSight security or compliance rule."""

    rule_id: str
    title: str
    category: RuleCategory
    default_severity: Severity
    supported_vendors: tuple[Vendor, ...] = (Vendor.FORTIOS, Vendor.JUNOS)
    frameworks: list[ControlReference] = []

    @abstractmethod
    def evaluate(self, device: DeviceConfig) -> Finding | list[Finding]:
        """Evaluate this rule against a normalized DeviceConfig."""

    def make_finding(
        self,
        status: CheckStatus,
        summary: str,
        *,
        severity: Severity | None = None,
        evidence: list[str] | None = None,
        affected_objects: list[str] | None = None,
        impact: str = "",
        remediation_cli: str = "",
        remediation_notes: str = "",
        rule_id: str | None = None,
        title: str | None = None,
        metadata: dict | None = None,
    ) -> Finding:
        """Construct a standardized Finding from rule metadata."""
        return Finding(
            rule_id=rule_id or self.rule_id,
            title=title or self.title,
            category=self.category,
            severity=severity or self.default_severity,
            status=status,
            summary=summary,
            evidence=evidence or [],
            affected_objects=affected_objects or [],
            impact=impact,
            remediation_cli=remediation_cli.strip(),
            remediation_notes=remediation_notes.strip(),
            frameworks=list(self.frameworks),
            metadata=metadata or {},
        )

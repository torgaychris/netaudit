"""Compliance framework definitions and control metadata."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel


class ComplianceFramework(str, Enum):
    """Supported compliance and security benchmark frameworks."""

    CIS = "CIS Benchmark"
    NIST_800_53 = "NIST SP 800-53"
    PCI_DSS = "PCI DSS v4.0"
    DISA_STIG = "DISA STIG"


class ControlReference(BaseModel):
    """Mapping from an audit rule to a specific compliance framework control."""

    framework: ComplianceFramework
    control_id: str
    control_title: str


FRAMEWORK_DESCRIPTIONS: dict[ComplianceFramework, str] = {
    ComplianceFramework.CIS: "Center for Internet Security (CIS) FortiGate & Juniper Junos Benchmarks",
    ComplianceFramework.NIST_800_53: "NIST Special Publication 800-53 Rev. 5 Security and Privacy Controls",
    ComplianceFramework.PCI_DSS: "Payment Card Industry Data Security Standard (PCI DSS v4.0)",
    ComplianceFramework.DISA_STIG: "Defense Information Systems Agency (DISA) Network Infrastructure & Firewall STIGs",
}

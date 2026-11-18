"""Audit rules, firewall analyzer, and compliance scoring."""

from netsight.rules.base import AuditRule
from netsight.rules.compliance import (
    build_framework_scores,
    calculate_risk_score,
    summarize_severities,
)
from netsight.rules.firewall import analyze_firewall_policies
from netsight.rules.fortigate_cis import get_fortigate_cis_rules
from netsight.rules.hardening import get_hardening_rules


def get_all_rules() -> list[AuditRule]:
    """Return all baseline hardening and vendor-specific CIS benchmark rules."""
    return get_hardening_rules() + get_fortigate_cis_rules()


__all__ = [
    "AuditRule",
    "analyze_firewall_policies",
    "build_framework_scores",
    "calculate_risk_score",
    "get_all_rules",
    "get_fortigate_cis_rules",
    "get_hardening_rules",
    "summarize_severities",
]

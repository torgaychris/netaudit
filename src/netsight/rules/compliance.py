"""Compliance framework scoring and risk calculation."""

from __future__ import annotations

from netsight.models.findings import CheckStatus, Finding, FrameworkScore, Severity
from netsight.models.frameworks import ComplianceFramework


def build_framework_scores(
    findings: list[Finding],
    selected_frameworks: list[ComplianceFramework] | None = None,
) -> list[FrameworkScore]:
    """Aggregate evaluated findings into per-framework compliance scorecards."""
    frameworks = selected_frameworks or list(ComplianceFramework)
    scores: list[FrameworkScore] = []

    for fw in frameworks:
        passed = 0
        failed = 0
        warned = 0
        na = 0
        controls: list[dict] = []

        for f in findings:
            matching_refs = [r for r in f.frameworks if r.framework == fw]
            if not matching_refs:
                continue
            for ref in matching_refs:
                if f.status == CheckStatus.PASS:
                    passed += 1
                elif f.status == CheckStatus.FAIL:
                    failed += 1
                elif f.status == CheckStatus.WARN:
                    warned += 1
                else:
                    na += 1
                controls.append(
                    {
                        "control_id": ref.control_id,
                        "control_title": ref.control_title,
                        "rule_id": f.rule_id,
                        "rule_title": f.title,
                        "severity": f.severity.value,
                        "status": f.status.value,
                    }
                )

        applicable = passed + failed + warned
        pct = round((passed / applicable) * 100.0, 1) if applicable > 0 else 100.0
        scores.append(
            FrameworkScore(
                framework=fw,
                total_controls=len(controls),
                passed=passed,
                failed=failed,
                warned=warned,
                not_applicable=na,
                compliance_percent=pct,
                controls=controls,
            )
        )
    return scores


def calculate_risk_score(findings: list[Finding]) -> tuple[float, str]:
    """Calculate normalized 0-100 risk score and A-F security rating from findings."""
    applicable = [f for f in findings if f.status != CheckStatus.NA]
    if not applicable:
        return 0.0, "A"

    max_weight = sum(max(f.severity.weight, 1) for f in applicable)
    earned_risk = 0.0
    for f in applicable:
        w = max(f.severity.weight, 1)
        if f.status == CheckStatus.FAIL:
            earned_risk += w
        elif f.status == CheckStatus.WARN:
            earned_risk += w * 0.5

    score = round(min(100.0, (earned_risk / max_weight) * 100.0), 1)
    if score <= 10.0:
        rating = "A"
    elif score <= 25.0:
        rating = "B"
    elif score <= 45.0:
        rating = "C"
    elif score <= 70.0:
        rating = "D"
    else:
        rating = "F"
    return score, rating


def summarize_severities(findings: list[Finding]) -> tuple[dict[str, int], dict[str, int]]:
    """Count failed/warned findings by severity and all findings by status."""
    sev_counts = {s.value: 0 for s in Severity}
    status_counts = {st.value: 0 for st in CheckStatus}

    for f in findings:
        status_counts[f.status.value] = status_counts.get(f.status.value, 0) + 1
        if f.status in {CheckStatus.FAIL, CheckStatus.WARN}:
            sev_counts[f.severity.value] = sev_counts.get(f.severity.value, 0) + 1

    return sev_counts, status_counts

"""Tests for hardening rules, compliance scoring, and report generation."""

import json
from pathlib import Path

from netsight.engine import audit_files
from netsight.models.findings import CheckStatus
from netsight.reporting import render_html, render_json, render_markdown

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"


def test_full_multi_device_audit_and_reports(tmp_path: Path):
    report = audit_files(
        [
            SAMPLES_DIR / "fortigate_corp_fw.conf",
            SAMPLES_DIR / "juniper_srx_edge.conf",
            SAMPLES_DIR / "juniper_ex_switch.set",
        ]
    )
    assert len(report.devices) == 3

    fgt, srx, ex = report.devices
    # FortiGate & SRX have intentional flaws -> higher risk score than hardened EX switch
    assert fgt.risk_score > ex.risk_score
    assert srx.risk_score > ex.risk_score
    assert ex.security_rating in {"A", "B"}
    assert len(fgt.framework_scores) == 4

    # Verify CLI remediation is tailored to actual FortiGate interface names
    fgt_findings = {f.rule_id: f for f in fgt.findings}
    assert fgt_findings["NS-MGMT-003"].status == CheckStatus.FAIL
    assert "wan1" in fgt_findings["NS-MGMT-003"].remediation_cli

    # Verify JSON report is valid JSON
    json_str = render_json(report)
    parsed = json.loads(json_str)
    assert len(parsed["devices"]) == 3

    # Verify Markdown report
    md_str = render_markdown(report)
    assert "CORP-FGT-EDGE-01" in md_str
    assert "SRX-BRANCH-FW01" in md_str
    assert "EX4300-CORE-SW01" in md_str

    # Verify HTML report renders cleanly and includes interactive elements
    html_str = render_html(report)
    assert "<!DOCTYPE html>" in html_str
    assert "CORP-FGT-EDGE-01" in html_str
    assert "Compliance Framework Scorecards" in html_str
    assert "Copy CLI" in html_str

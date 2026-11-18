"""Tests for deep firewall policy and ACL logic analysis."""

from pathlib import Path

from netsight.models.device import (
    DeviceConfig,
    FirewallPolicy,
    PolicyAction,
    ServicePortRange,
    Vendor,
)
from netsight.models.findings import CheckStatus
from netsight.parsers.base import parse_config_file
from netsight.rules.firewall import analyze_firewall_policies

SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"


def test_fortigate_shadowing_and_any_any_detection():
    dev = parse_config_file(SAMPLES_DIR / "fortigate_corp_fw.conf")
    findings, summary = analyze_firewall_policies(dev)
    by_id = {f.rule_id: f for f in findings}

    # Policy 3 (deny 10.10.20.0/24 -> 172.16.50.10/32 HTTPS) is shadowed by Policy 2 (allow 10.10.0.0/16 -> 172.16.50.0/24 ALL)
    assert summary.shadowed_policies == 1
    assert by_id["NS-FW-003"].status == CheckStatus.FAIL
    assert "3" in by_id["NS-FW-003"].affected_objects

    # Policy 4 is any/any/ALL
    assert summary.overly_permissive_policies == 1
    assert by_id["NS-FW-002"].status == CheckStatus.FAIL

    # Policy 1 allows HTTP (high-risk cleartext)
    assert by_id["NS-FW-005"].status == CheckStatus.FAIL

    # Policy 2 has logtraffic disable
    assert by_id["NS-FW-007"].status == CheckStatus.FAIL

    # Policy 5 is disabled
    assert summary.disabled_policies == 1
    assert by_id["NS-FW-009"].status == CheckStatus.WARN


def test_redundant_policy_detection():
    dev = DeviceConfig(
        vendor=Vendor.JUNOS,
        hostname="fw-test",
        policies=[
            FirewallPolicy(
                id="1",
                name="allow-corp-https",
                order_index=0,
                src_zones=["trust"],
                dst_zones=["untrust"],
                src_addresses=["10.0.0.0/8"],
                dst_addresses=["any"],
                services=["https"],
                action=PolicyAction.ALLOW,
                log_enabled=True,
                utm_enabled=True,
                resolved_src_cidrs=["10.0.0.0/8"],
                resolved_dst_cidrs=["0.0.0.0/0"],
                resolved_ports=[ServicePortRange(protocol="tcp", start_port=443, end_port=443)],
            ),
            FirewallPolicy(
                id="2",
                name="allow-branch-https",
                order_index=1,
                src_zones=["trust"],
                dst_zones=["untrust"],
                src_addresses=["10.20.0.0/16"],
                dst_addresses=["198.51.100.0/24"],
                services=["https"],
                action=PolicyAction.ALLOW,
                log_enabled=True,
                utm_enabled=True,
                resolved_src_cidrs=["10.20.0.0/16"],
                resolved_dst_cidrs=["198.51.100.0/24"],
                resolved_ports=[ServicePortRange(protocol="tcp", start_port=443, end_port=443)],
            ),
        ],
    )
    findings, summary = analyze_firewall_policies(dev)
    by_id = {f.rule_id: f for f in findings}
    assert summary.redundant_policies == 1
    assert summary.shadowed_policies == 0
    assert by_id["NS-FW-004"].status == CheckStatus.WARN
    assert "2" in by_id["NS-FW-004"].affected_objects

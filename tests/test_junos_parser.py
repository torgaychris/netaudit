"""Tests for Juniper Junos configuration parser (hierarchical and set formats)."""

from pathlib import Path

from netsight.models.device import PolicyAction, Vendor
from netsight.parsers.base import detect_vendor, parse_config_file

SAMPLE_SRX = Path(__file__).resolve().parents[1] / "samples" / "juniper_srx_edge.conf"
SAMPLE_EX = Path(__file__).resolve().parents[1] / "samples" / "juniper_ex_switch.set"


def test_parse_junos_hierarchical_srx():
    text = SAMPLE_SRX.read_text(encoding="utf-8")
    assert detect_vendor(text) == Vendor.JUNOS

    dev = parse_config_file(SAMPLE_SRX)
    assert dev.vendor == Vendor.JUNOS
    assert dev.config_format == "junos-hierarchical"
    assert dev.platform == "Juniper SRX"
    assert dev.hostname == "SRX-BRANCH-FW01"
    assert dev.os_version == "22.4R3.15"

    assert dev.management.telnet_enabled is True
    assert dev.management.ftp_enabled is True
    assert dev.management.http_enabled is True
    assert dev.management.console_insecure is True
    assert dev.management.ssh_root_login == "allow"
    assert "v1" in dev.management.ssh_versions

    assert dev.default_policy_action == "permit-all"
    assert len(dev.policies) == 3
    assert dev.policies[0].name == "allow-broad-rdp"
    assert dev.policies[0].action == PolicyAction.ALLOW
    assert dev.policies[0].resolved_dst_cidrs == ["10.20.0.0/16"]

    assert dev.snmp.communities[0].name == "public-ro"
    assert dev.snmp.v3_users[0].security_level == "auth-no-priv"
    assert dev.routing.ospf_enabled is True
    assert "area-0.0.0.0/ge-0/0/1.0" in dev.routing.ospf_areas_unauthenticated


def test_parse_junos_set_format_switch():
    text = SAMPLE_EX.read_text(encoding="utf-8")
    assert detect_vendor(text) == Vendor.JUNOS

    dev = parse_config_file(SAMPLE_EX)
    assert dev.vendor == Vendor.JUNOS
    assert dev.config_format == "junos-set"
    assert dev.hostname == "EX4300-CORE-SW01"
    assert dev.os_version == "21.4R3-S5.4"
    assert dev.management.ssh_root_login == "deny"
    assert dev.management.admin_timeout_minutes == 10
    assert dev.management.pre_login_banner_enabled is True
    assert dev.password_policy.min_length == 14
    assert dev.password_policy.lockout_threshold == 3
    assert dev.logging.syslog_tls is True
    assert dev.ntp.authentication_enabled is True
    assert dev.snmp.v3_users[0].security_level == "auth-priv"
    assert len(dev.stateless_filters) == 2
    assert dev.routing.bgp_neighbors_unauthenticated == []

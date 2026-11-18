"""Tests for Fortinet FortiOS configuration parser."""

from pathlib import Path

from netsight.models.device import PolicyAction, Vendor
from netsight.parsers.base import detect_vendor, parse_config_file

SAMPLE_FGT = Path(__file__).resolve().parents[1] / "samples" / "fortigate_corp_fw.conf"


def test_detect_and_parse_fortigate_sample():
    text = SAMPLE_FGT.read_text(encoding="utf-8")
    assert detect_vendor(text) == Vendor.FORTIOS

    dev = parse_config_file(SAMPLE_FGT)
    assert dev.vendor == Vendor.FORTIOS
    assert dev.hostname == "CORP-FGT-EDGE-01"
    assert dev.platform == "FG200F"
    assert dev.os_version == "7.2.5"
    assert dev.management.telnet_enabled is True
    assert dev.management.http_enabled is True
    assert dev.management.admin_timeout_minutes == 60
    assert dev.management.pre_login_banner_enabled is True
    assert dev.management.usb_auto_install is True

    # Admin users
    admins = {u.username: u for u in dev.admin_users}
    assert "admin" in admins
    assert admins["admin"].trusted_hosts == []
    assert "netops" in admins
    assert admins["netops"].trusted_hosts == ["10.10.10.0/24"]
    assert admins["netops"].two_factor_enabled is True

    # Policies & CIDR resolution
    assert len(dev.policies) == 5
    p2 = dev.policies[1]
    assert p2.name == "Allow-Corp-Broad-Access"
    assert p2.action == PolicyAction.ALLOW
    assert p2.resolved_src_cidrs == ["10.10.0.0/16"]
    assert p2.resolved_dst_cidrs == ["172.16.50.0/24"]
    assert p2.log_enabled is False

    # Routing
    assert dev.routing.bgp_enabled is True
    assert dev.routing.bgp_neighbors_unauthenticated == ["203.0.113.1"]

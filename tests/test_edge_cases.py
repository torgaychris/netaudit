"""Targeted regression tests for multi-VDOM FortiOS, Junos edge cases, and firewall logic."""

from netsight.engine import audit_text
from netsight.models.device import (
    DeviceConfig,
    FirewallPolicy,
    PolicyAction,
    ServicePortRange,
    Vendor,
)
from netsight.models.findings import CheckStatus
from netsight.parsers.base import parse_config
from netsight.rules.firewall import _cidrs_cover, analyze_firewall_policies


def test_fortios_multi_vdom_parsing():
    cfg = """#config-version=FG200F-7.2.5-FW-build1517-230801:opmode=0:vdom=1
config global
    config system global
        set hostname "MULTI-VDOM-FW"
    end
    config system interface
        edit "port1"
            set ip 192.0.2.1 255.255.255.0
        next
        edit "port2"
            set ip 10.0.0.1 255.255.255.0
        next
    end
end
config vdom
    edit root
        config firewall address
            edit "CORP_NET"
                set subnet 10.10.0.0 255.255.0.0
            next
        end
        config firewall policy
            edit 1
                set name "Allow-Root"
                set srcintf "port2"
                set dstintf "port1"
                set srcaddr "CORP_NET"
                set dstaddr "all"
                set action accept
                set service "HTTPS"
                set logtraffic all
            next
        end
    next
    edit dmz
        config firewall policy
            edit 1
                set name "Allow-DMZ"
                set srcintf "port2"
                set dstintf "port1"
                set srcaddr "all"
                set dstaddr "all"
                set action accept
                set service "ALL"
            next
        end
    next
end
"""
    dev = parse_config(cfg, vendor=Vendor.FORTIOS)
    assert dev.hostname == "MULTI-VDOM-FW"
    assert len(dev.policies) == 2
    assert {p.id for p in dev.policies} == {"root:1", "dmz:1"}
    assert dev.policies[0].resolved_src_cidrs == ["10.10.0.0/16"]
    # Policies in separate VDOMs should not shadow each other even with same interface names
    _, summary = analyze_firewall_policies(dev)
    assert summary.shadowed_policies == 0
    assert summary.redundant_policies == 0
    assert summary.overly_permissive_policies == 1


def test_junos_set_format_with_braces_in_banner_and_deactivate():
    cfg = """
set system host-name SRX-SET-EDGE
set system login message "Authorized {only} - monitored"
set system services ssh protocol-version v2
set system services web-management https ciphers weak
set security zones security-zone trust interfaces ge-0/0/1.0
set security zones security-zone untrust interfaces ge-0/0/0.0
set security policies from-zone trust to-zone untrust policy p1 match source-address any destination-address any application junos-https
set security policies from-zone trust to-zone untrust policy p1 then permit
deactivate security policies from-zone trust to-zone untrust policy p1
"""
    dev = parse_config(cfg, vendor=Vendor.JUNOS)
    assert dev.config_format == "junos-set"
    assert dev.hostname == "SRX-SET-EDGE"
    assert len(dev.policies) == 1
    assert dev.policies[0].enabled is False
    assert "tls1.0" in dev.management.tls_versions

    report = audit_text(cfg, vendor=Vendor.JUNOS)
    by_id = {f.rule_id: f for f in report.devices[0].findings}
    assert by_id["NS-CRYPTO-001"].status == CheckStatus.FAIL


def test_junos_syslog_no_false_positive_on_hostname():
    cfg = """
system {
    host-name tls-router-01;
    syslog {
        host tls-log-collector.internal {
            any notice;
        }
        file messages {
            any notice;
        }
    }
}
"""
    dev = parse_config(cfg, vendor=Vendor.JUNOS)
    assert dev.logging.syslog_enabled is True
    assert dev.logging.syslog_tls is False
    assert dev.logging.log_user_commands is False


def test_junos_zone_scoped_address_book_collision():
    cfg = """
security {
    zones {
        security-zone trust {
            address-book {
                address web-srv 10.1.1.10/32;
            }
        }
        security-zone dmz {
            address-book {
                address web-srv 172.16.1.10/32;
            }
        }
    }
    policies {
        from-zone trust to-zone dmz {
            policy allow-web {
                match {
                    source-address web-srv;
                    destination-address web-srv;
                    application junos-https;
                }
                then {
                    permit;
                }
            }
        }
    }
}
"""
    dev = parse_config(cfg, vendor=Vendor.JUNOS)
    assert len(dev.policies) == 1
    assert dev.policies[0].resolved_src_cidrs == ["10.1.1.10/32"]
    assert dev.policies[0].resolved_dst_cidrs == ["172.16.1.10/32"]


def test_cidrs_cover_ipv4_ipv6_and_iprange():
    assert _cidrs_cover(["0.0.0.0/0"], ["10.0.0.0/8"]) is True
    assert _cidrs_cover(["0.0.0.0/0"], ["2001:db8::/32"]) is False
    assert _cidrs_cover(["::/0"], ["10.0.0.0/8"]) is False
    assert _cidrs_cover(["10.0.0.0/8"], ["10.0.0.1-10.0.0.10"]) is True
    assert _cidrs_cover(["10.0.0.0/24"], ["10.0.1.1-10.0.1.10"]) is False


def test_ephemeral_port_range_does_not_trigger_high_risk_ports():
    dev = DeviceConfig(
        vendor=Vendor.FORTIOS,
        hostname="fw-ephemeral",
        policies=[
            FirewallPolicy(
                id="1",
                name="allow-passive-ephemeral",
                src_zones=["trust"],
                dst_zones=["dmz"],
                src_addresses=["10.0.0.0/24"],
                dst_addresses=["172.16.0.10/32"],
                services=["EPHEMERAL_TCP"],
                action=PolicyAction.ALLOW,
                log_enabled=True,
                utm_enabled=True,
                resolved_src_cidrs=["10.0.0.0/24"],
                resolved_dst_cidrs=["172.16.0.10/32"],
                resolved_ports=[ServicePortRange(protocol="tcp", start_port=1024, end_port=65535)],
            ),
            FirewallPolicy(
                id="2",
                name="allow-http-udp-only",
                src_zones=["trust"],
                dst_zones=["dmz"],
                src_addresses=["10.0.0.0/24"],
                dst_addresses=["172.16.0.10/32"],
                services=["UDP_80"],
                action=PolicyAction.ALLOW,
                log_enabled=True,
                utm_enabled=True,
                resolved_src_cidrs=["10.0.0.0/24"],
                resolved_dst_cidrs=["172.16.0.10/32"],
                resolved_ports=[ServicePortRange(protocol="udp", start_port=80, end_port=80)],
            ),
        ],
    )
    findings, summary = analyze_firewall_policies(dev)
    by_id = {f.rule_id: f for f in findings}
    assert summary.insecure_service_policies == 0
    assert by_id["NS-FW-005"].status == CheckStatus.PASS

"""Tests for CIS Fortinet FortiGate Benchmark rules (Sections 1-7)."""

from pathlib import Path

from netsight.engine import audit_files, audit_text
from netsight.models.device import Vendor
from netsight.models.findings import CheckStatus

SAMPLE_FGT = Path(__file__).resolve().parents[1] / "samples" / "fortigate_corp_fw.conf"

HARDENED_FORTIGATE_CONF = """#config-version=FG200F-7.4.3-FW-build2573-240201:opmode=0:vdom=0:user=secadmin
config system global
    set hostname "CORP-EDGE-SEC-01"
    set admintimeout 10
    set admin-sport 8443
    set admin-ssh-port 2222
    set admin-https-redirect disable
    set admin-hsts-max-age 31536000
    set admin-https-ssl-versions tlsv1-2 tlsv1-3
    set strong-crypto enable
    set pre-login-banner enable
    set post-login-banner enable
    set admin-lockout-threshold 3
    set admin-lockout-duration 300
    set timezone 04
end
config system settings
    set strict-src-check enable
end
config system auto-install
    set auto-install-config disable
    set auto-install-image disable
end
config system dns
    set primary 10.10.10.53
    set secondary 10.10.10.54
    set dns-over-tls enforce
end
config system password-policy
    set status enable
    set minimum-length 14
    set min-upper-case-letter 1
    set min-lower-case-letter 1
    set min-number 1
    set min-non-alphanumeric 1
    set expire-status enable
    set expire-day 90
end
config system interface
    edit "wan1"
        set ip 203.0.113.2 255.255.255.252
        set role wan
    next
    edit "port1"
        set ip 10.10.10.1 255.255.255.0
        set allowaccess https ssh
        set role lan
    next
end
config system zone
    edit "untrust"
        set intrazone deny
        set interface "wan1"
    next
    edit "trust"
        set intrazone deny
        set interface "port1"
    next
end
config user tacacs+
    edit "CORP-TACACS"
        set server "10.10.10.40"
    next
end
config system admin
    edit "secadmin"
        set accprofile "super_admin"
        set trusthost1 10.10.10.0 255.255.255.0
        set two-factor fortitoken
        set password ENC SH2stronghash
    next
    edit "auditor"
        set accprofile "prof_admin"
        set trusthost1 10.10.10.0 255.255.255.0
        set two-factor fortitoken
        set password ENC SH2stronghash2
    next
end
config system ha
    set mode a-p
    set encryption enable
    set password ENC secret
    set hbdev "ha1" 50 "ha2" 50
    set monitor "wan1" "port1"
end
config ips global
    set fail-open disable
end
config system snmp sysinfo
    set status enable
end
config system snmp user
    edit "snmpv3-nms"
        set security-level auth-priv
        set auth-proto sha256
        set priv-proto aes
        config hosts
            edit 1
                set ip 10.10.10.50 255.255.255.255
            next
        end
    next
end
config system ntp
    set ntpsync enable
    set type custom
    config ntpserver
        edit 1
            set server "10.10.10.10"
            set authentication enable
        next
    end
end
config log disk setting
    set status enable
end
config log syslogd setting
    set status enable
    set server "10.10.10.50"
    set enc-algorithm high
end
config log fortianalyzer setting
    set status enable
    set server "10.10.10.60"
    set enc-algorithm high
end
config log eventfilter
    set event enable
    set system enable
    set user enable
    set vpn enable
end
config log setting
    set fwpolicy-implicit-log enable
    set local-in-allow enable
    set local-in-deny-unicast enable
end
config system autoupdate schedule
    set status enable
end
config system csf
    set status enable
    config trusted-list
        edit "FG200FTK00000001"
            set action accept
        next
    end
end
config firewall DoS-policy
    edit 1
        set interface "wan1"
    next
end
config firewall local-in-policy
    edit 1
        set intf "wan1"
    next
end
config antivirus profile
    edit "CIS-AV"
        set outbreak-prevention block
    next
end
config ips sensor
    edit "CIS-IPS"
        set scan-botnet-connections block
    next
end
config dnsfilter profile
    edit "CIS-DNS"
        set block-botnet enable
    next
end
config firewall address
    edit "CORP_NET"
        set subnet 10.10.10.0 255.255.255.0
    next
    edit "WEB_SERVERS"
        set subnet 198.51.100.10 255.255.255.255
    next
end
config firewall policy
    edit 1
        set name "Allow-Corp-To-Partner-HTTPS"
        set srcintf "trust"
        set dstintf "untrust"
        set srcaddr "CORP_NET"
        set dstaddr "WEB_SERVERS"
        set action accept
        set schedule "always"
        set service "HTTPS"
        set logtraffic all
        set utm-status enable
        set av-profile "CIS-AV"
        set ips-sensor "CIS-IPS"
        set webfilter-profile "default"
        set application-list "default"
        set ssl-ssh-profile "certificate-inspection"
    next
end
config vpn ssl settings
    set port 8443
    set ssl-min-proto-ver tls1-2
    set tlsv1-0 disable
    set tlsv1-1 disable
    set algorithm high
end
config vpn ipsec phase1-interface
    edit "CORP-VPN"
        set ike-version 2
        set proposal aes256gcm-prfsha384
        set dhgrp 19 14
    next
end
config vpn ipsec phase2-interface
    edit "CORP-VPN-P2"
        set pfs enable
        set proposal aes256gcm
    next
end
"""


def test_sample_fortigate_triggers_cis_findings():
    report = audit_files([SAMPLE_FGT])
    dev = report.devices[0]
    by_id = {f.rule_id: f for f in dev.findings}

    # Ensure >= 50 total rules evaluated for FortiGate
    assert len(dev.findings) >= 50

    assert by_id["NS-FGT-101"].status == CheckStatus.WARN  # Missing secondary DNS
    assert by_id["NS-FGT-102"].status == CheckStatus.FAIL  # Intrazone allow
    assert by_id["NS-FGT-103"].status == CheckStatus.FAIL  # strict-src-check unset
    assert by_id["NS-FGT-205"].status == CheckStatus.FAIL  # ips fail-open enable
    assert by_id["NS-FGT-208"].status == CheckStatus.FAIL  # default 'admin' exists
    assert by_id["NS-FGT-211"].status == CheckStatus.FAIL  # HA encryption disabled
    assert by_id["NS-FGT-301"].status == CheckStatus.FAIL  # No DoS policy
    assert by_id["NS-FGT-302"].status == CheckStatus.FAIL  # No local-in policy
    assert by_id["NS-FGT-402"].status == CheckStatus.FAIL  # AV outbreak-prevention disable
    assert by_id["NS-FGT-403"].status == CheckStatus.FAIL  # IPS botnet scan disable
    assert by_id["NS-FGT-601"].status == CheckStatus.FAIL  # SSL-VPN weak TLS/ciphers
    assert by_id["NS-FGT-602"].status == CheckStatus.FAIL  # IPsec IKEv1/3des/dh5/no pfs
    assert by_id["NS-FGT-703"].status == CheckStatus.FAIL  # FAZ enc-algorithm low
    assert by_id["NS-FGT-704"].status == CheckStatus.FAIL  # autoupdate disable


def test_hardened_fortigate_achieves_grade_a():
    report = audit_text(HARDENED_FORTIGATE_CONF, source_file="hardened.conf", vendor=Vendor.FORTIOS)
    dev = report.devices[0]
    failed = [f for f in dev.findings if f.status == CheckStatus.FAIL]

    assert failed == [], f"Unexpected failed controls: {[f.rule_id for f in failed]}"
    assert dev.security_rating == "A"
    assert dev.risk_score == 0.0
    cis_score = next(fw for fw in dev.framework_scores if "CIS" in fw.framework.value)
    assert cis_score.compliance_percent == 100.0
    assert cis_score.total_controls >= 45

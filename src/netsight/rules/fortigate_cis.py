"""CIS Fortinet FortiGate Benchmark rules (Sections 1 through 7)."""

from __future__ import annotations

from netsight.models.device import DeviceConfig, PolicyAction, Vendor
from netsight.models.findings import CheckStatus, Finding, RuleCategory, Severity
from netsight.models.frameworks import ComplianceFramework as CF
from netsight.parsers.utils import is_untrusted_zone_name
from netsight.rules.base import AuditRule, ref


class FgtDnsConfiguredRule(AuditRule):
    rule_id = "NS-FGT-101"
    title = "Trusted Primary & Secondary DNS Servers Configured"
    category = RuleCategory.SYSTEM_HARDENING
    default_severity = Severity.MEDIUM
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-1.1", "Ensure DNS server is configured"),
        ref(CF.NIST_800_53, "SC-20 / SC-21", "Secure Name/Address Resolution"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        f = device.fortios
        if not f.dns_primary or f.dns_primary == "0.0.0.0":
            return self.make_finding(
                CheckStatus.FAIL,
                "Primary/secondary trusted DNS servers are not explicitly configured.",
                evidence=[f"dns_primary={f.dns_primary or 'unset'}", f"dns_secondary={f.dns_secondary or 'unset'}"],
                impact="Unconfigured or default ISP DNS risks DNS hijacking and impairs FortiGuard/FQDN resolution.",
                remediation_cli="config system dns\n  set primary 10.10.10.53\n  set secondary 10.10.10.54\n  set dns-over-tls enforce\nend",
            )
        if not f.dns_secondary or f.dns_secondary == "0.0.0.0":
            return self.make_finding(
                CheckStatus.WARN,
                f"Primary DNS is configured ({f.dns_primary}), but secondary DNS is missing.",
                severity=Severity.LOW,
                evidence=[f"dns_primary={f.dns_primary}", "dns_secondary=unset"],
                impact="Single DNS server introduces a single point of failure for resolution and threat feeds.",
                remediation_cli="config system dns\n  set secondary <trusted-secondary-dns-ip>\nend",
            )
        return self.make_finding(
            CheckStatus.PASS,
            f"Primary ({f.dns_primary}) and secondary ({f.dns_secondary}) DNS servers configured.",
        )


class FgtIntraZoneDenyRule(AuditRule):
    rule_id = "NS-FGT-102"
    title = "Intra-Zone Traffic Denied by Default on Security Zones"
    category = RuleCategory.FIREWALL_POLICY
    default_severity = Severity.HIGH
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-1.2", "Ensure intra-zone traffic is not always allowed"),
        ref(CF.NIST_800_53, "SC-7 / AC-4", "Network Segmentation & Information Flow Control"),
        ref(CF.PCI_DSS, "Req 1.2.1", "Restrict traffic between network segments"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        iz = device.fortios.zone_intrazone
        if not iz:
            return self.make_finding(CheckStatus.NA, "No explicit FortiGate system zones configured.")
        permissive = [z for z, val in iz.items() if val != "deny"]
        if permissive:
            cli = "\n".join(
                f"config system zone\n  edit \"{z}\"\n    set intrazone deny\n  next\nend"
                for z in permissive
            )
            return self.make_finding(
                CheckStatus.FAIL,
                f"{len(permissive)} security zone(s) allow unrestricted intra-zone traffic.",
                evidence=[f"Zone '{z}' intrazone={iz[z]}" for z in permissive],
                affected_objects=permissive,
                impact="Interfaces within the same zone can communicate without explicit firewall policy inspection.",
                remediation_cli=cli,
            )
        return self.make_finding(CheckStatus.PASS, "All security zones enforce 'set intrazone deny'.")


class FgtStrictRpfRule(AuditRule):
    rule_id = "NS-FGT-103"
    title = "Strict Reverse Path Forwarding (Anti-Spoofing) Enabled"
    category = RuleCategory.ROUTING
    default_severity = Severity.MEDIUM
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-1.4", "Ensure strict Reverse Path Forwarding (strict-src-check) is enabled"),
        ref(CF.NIST_800_53, "SC-7", "Boundary Protection & Anti-Spoofing"),
        ref(CF.DISA_STIG, "NET-0310", "Enable strict unicast Reverse Path Forwarding"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        if device.fortios.strict_src_check is not True:
            return self.make_finding(
                CheckStatus.FAIL,
                "Strict source check (strict-src-check) is disabled or unset.",
                evidence=[f"strict-src-check = {device.fortios.strict_src_check}"],
                impact="Disabled strict RPF allows asymmetric or IP-spoofed packets to traverse interfaces.",
                remediation_cli="config system settings\n  set strict-src-check enable\nend",
            )
        return self.make_finding(CheckStatus.PASS, "Strict Reverse Path Forwarding (strict-src-check) is enabled.")


class FgtPostLoginBannerRule(AuditRule):
    rule_id = "NS-FGT-201"
    title = "Post-Login Security Banner Enabled"
    category = RuleCategory.MANAGEMENT_PLANE
    default_severity = Severity.LOW
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-2.1.2", "Ensure 'Post-Login-Banner' is set"),
        ref(CF.NIST_800_53, "AC-8", "System Use Notification"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        if not device.management.post_login_banner_enabled:
            return self.make_finding(
                CheckStatus.FAIL,
                "Post-login warning banner is not enabled.",
                evidence=["post-login-banner = disable/unset"],
                impact="Administrators are not presented with post-authentication legal/usage notice.",
                remediation_cli="config system global\n  set post-login-banner enable\nend",
            )
        return self.make_finding(CheckStatus.PASS, "Post-login warning banner is enabled.")


class FgtTimezoneRule(AuditRule):
    rule_id = "NS-FGT-202"
    title = "System Timezone Explicitly Configured"
    category = RuleCategory.SYSTEM_HARDENING
    default_severity = Severity.LOW
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-2.1.3", "Ensure timezone is properly configured"),
        ref(CF.NIST_800_53, "AU-8", "Time Stamps"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        tz = device.fortios.timezone
        if not tz:
            return self.make_finding(
                CheckStatus.FAIL,
                "System timezone is not explicitly set in 'config system global'.",
                evidence=["timezone = unset"],
                impact="Inconsistent timezone settings complicate cross-device SIEM correlation during incidents.",
                remediation_cli="config system global\n  set timezone 04\nend",
            )
        return self.make_finding(CheckStatus.PASS, f"System timezone configured (code {tz}).")


class FgtCustomHostnameRule(AuditRule):
    rule_id = "NS-FGT-203"
    title = "Device Hostname Customized (Not Factory Default)"
    category = RuleCategory.SYSTEM_HARDENING
    default_severity = Severity.LOW
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-2.1.5", "Ensure firewall hostname is uniquely configured"),
        ref(CF.NIST_800_53, "CM-8", "Information System Component Inventory"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        hn = device.hostname
        if not hn or hn == "fortigate-unknown" or hn.upper().startswith(("FG", "FORTIGATE")):
            return self.make_finding(
                CheckStatus.FAIL,
                f"Device hostname '{hn}' appears to be unset or a factory default serial/prefix.",
                evidence=[f"hostname = {hn}"],
                impact="Default hostnames hinder asset identification in logs, alerts, and incident response.",
                remediation_cli="config system global\n  set hostname \"EDGE-FW-01\"\nend",
            )
        return self.make_finding(CheckStatus.PASS, f"Custom hostname '{hn}' is configured.")


class FgtNonDefaultAdminPortsRule(AuditRule):
    rule_id = "NS-FGT-204"
    title = "Non-Default Administrative Ports & HSTS Hardening Configured"
    category = RuleCategory.MANAGEMENT_PLANE
    default_severity = Severity.LOW
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-2.1.7", "Change default HTTPS/SSH admin ports and enforce HSTS"),
        ref(CF.NIST_800_53, "CM-7 / SC-8", "Hardening Administrative Endpoints"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        issues: list[str] = []
        if device.management.https_port == 443:
            issues.append("admin-sport is set to default port 443")
        if device.management.ssh_port == 22:
            issues.append("admin-ssh-port is set to default port 22")
        if device.fortios.admin_https_redirect is True:
            issues.append("admin-https-redirect is enabled (exposes HTTP listener for redirect)")
        if device.fortios.admin_hsts_max_age is None or device.fortios.admin_hsts_max_age < 31536000:
            issues.append("admin-hsts-max-age is unset or < 31536000 seconds")

        if issues:
            return self.make_finding(
                CheckStatus.WARN,
                "; ".join(issues),
                evidence=issues,
                impact="Default admin ports attract automated scanners; missing HSTS allows initial HTTP downgrade attempts.",
                remediation_cli=(
                    "config system global\n"
                    "  set admin-sport 8443\n"
                    "  set admin-ssh-port 2222\n"
                    "  set admin-https-redirect disable\n"
                    "  set admin-hsts-max-age 31536000\n"
                    "end"
                ),
            )
        return self.make_finding(CheckStatus.PASS, "Non-default admin ports and HSTS hardening are configured.")


class FgtIpsFailOpenRule(AuditRule):
    rule_id = "NS-FGT-205"
    title = "Global IPS Fail-Open Disabled (Fail-Closed Protection)"
    category = RuleCategory.SYSTEM_HARDENING
    default_severity = Severity.MEDIUM
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-2.1.9", "Ensure IPS fail-open is disabled"),
        ref(CF.NIST_800_53, "SC-7 / SI-4", "Fail-Secure Boundary Inspection"),
        ref(CF.DISA_STIG, "NET-0650", "Ensure security inspection fails closed under resource exhaustion"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        if device.fortios.ips_fail_open != "disable":
            return self.make_finding(
                CheckStatus.FAIL,
                f"IPS global fail-open is '{device.fortios.ips_fail_open or 'enable (default)'}' instead of 'disable'.",
                evidence=[f"ips global fail-open = {device.fortios.ips_fail_open or 'unset/enable'}"],
                impact="Under IPS socket buffer exhaustion, traffic bypasses IPS inspection uninspected.",
                remediation_cli="config ips global\n  set fail-open disable\nend",
            )
        return self.make_finding(CheckStatus.PASS, "Global IPS fail-open is disabled.")


class FgtPasswordExpirationRule(AuditRule):
    rule_id = "NS-FGT-206"
    title = "Administrator Password Expiration Policy Enabled (<= 90 Days)"
    category = RuleCategory.AUTHENTICATION
    default_severity = Severity.MEDIUM
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-2.2.3", "Ensure password expiration is enabled in password-policy"),
        ref(CF.NIST_800_53, "IA-5(1)", "Password-Based Authentication Lifecycle"),
        ref(CF.PCI_DSS, "Req 8.3.9", "Enforce periodic password rotation where applicable"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        exp = device.password_policy.expire_days
        if exp is None or exp > 90 or exp <= 0:
            return self.make_finding(
                CheckStatus.FAIL,
                f"Password expiration is {'disabled/unset' if exp is None else f'{exp} days (> 90 days)'}.",
                evidence=[f"expire_days = {exp}"],
                impact="Stale administrative passwords remain valid indefinitely if silently compromised.",
                remediation_cli="config system password-policy\n  set status enable\n  set expire-status enable\n  set expire-day 90\nend",
            )
        return self.make_finding(CheckStatus.PASS, f"Password expiration is enabled ({exp} days).")


class FgtSnmpV3HostsRule(AuditRule):
    rule_id = "NS-FGT-207"
    title = "SNMPv3 Users Restricted to Trusted NMS Hosts"
    category = RuleCategory.LOGGING_MONITORING
    default_severity = Severity.MEDIUM
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-2.3.2", "Ensure SNMPv3 only allows trusted hosts"),
        ref(CF.NIST_800_53, "AC-3 / SC-7", "Restrict SNMP Management Access"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        if not device.snmp.v3_users:
            return self.make_finding(CheckStatus.NA, "No SNMPv3 users configured.")
        unrestricted = [
            u.name
            for u in device.snmp.v3_users
            if not device.fortios.snmp_v3_hosts_restricted.get(u.name, False)
        ]
        if unrestricted:
            cli = "\n".join(
                f"config system snmp user\n  edit \"{u}\"\n    config hosts\n      edit 1\n"
                f"        set ip 10.10.10.50 255.255.255.255\n      next\n    end\n  next\nend"
                for u in unrestricted
            )
            return self.make_finding(
                CheckStatus.FAIL,
                f"{len(unrestricted)} SNMPv3 user(s) lack specific trusted NMS host restrictions.",
                evidence=[f"Unrestricted SNMPv3 user: {u}" for u in unrestricted],
                affected_objects=unrestricted,
                impact="Any reachable host can attempt SNMPv3 queries or brute-force authentication.",
                remediation_cli=cli,
            )
        return self.make_finding(CheckStatus.PASS, "All SNMPv3 users restrict polling to trusted NMS hosts.")


class FgtDefaultAdminRenamedRule(AuditRule):
    rule_id = "NS-FGT-208"
    title = "Default 'admin' Account Renamed or Removed"
    category = RuleCategory.AUTHENTICATION
    default_severity = Severity.HIGH
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-2.4.1", "Ensure default 'admin' user is renamed or disabled"),
        ref(CF.NIST_800_53, "IA-2 / AC-6", "Unique Identification & Least Privilege"),
        ref(CF.PCI_DSS, "Req 2.2.2", "Remove or rename vendor-default accounts"),
        ref(CF.DISA_STIG, "NET-0530", "Eliminate default vendor administrative account names"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        has_default_admin = any(u.username.lower() == "admin" for u in device.admin_users)
        if has_default_admin:
            return self.make_finding(
                CheckStatus.FAIL,
                "Factory-default 'admin' super-user account is present in configuration.",
                evidence=["config system admin contains edit \"admin\""],
                affected_objects=["admin"],
                impact="Attackers and automated credential-stuffing bots always target the default 'admin' username.",
                remediation_cli=(
                    "config system admin\n"
                    "  edit \"fw-secadmin\"\n"
                    "    set accprofile \"super_admin\"\n"
                    "    set trusthost1 10.10.10.0 255.255.255.0\n"
                    "    set two-factor fortitoken\n"
                    "    set password <strong-password>\n"
                    "  next\n"
                    "  delete \"admin\"\n"
                    "end"
                ),
            )
        return self.make_finding(CheckStatus.PASS, "Default 'admin' account is not present.")


class FgtLeastPrivilegeAdminRule(AuditRule):
    rule_id = "NS-FGT-209"
    title = "Least-Privilege Admin Profiles Enforced (Minimize super_admin)"
    category = RuleCategory.AUTHENTICATION
    default_severity = Severity.MEDIUM
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-2.4.3", "Assign least-privilege admin profiles rather than super_admin"),
        ref(CF.NIST_800_53, "AC-6", "Least Privilege"),
        ref(CF.PCI_DSS, "Req 7.2.1", "Restrict access privileges to least privilege needed"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        super_admins = [u.username for u in device.admin_users if u.role == "super_admin"]
        if len(super_admins) > 1:
            return self.make_finding(
                CheckStatus.FAIL,
                f"{len(super_admins)} accounts hold 'super_admin' privileges ({', '.join(super_admins)}).",
                evidence=[f"super_admin user: {u}" for u in super_admins],
                affected_objects=super_admins,
                impact="Excessive super_admin accounts violate separation of duties and expand blast radius if compromised.",
                remediation_cli=(
                    "config system admin\n"
                    f"  edit \"{super_admins[-1]}\"\n"
                    "    set accprofile \"prof_admin\"\n"
                    "  next\nend"
                ),
            )
        return self.make_finding(CheckStatus.PASS, "Least-privilege admin profile allocation verified.")


class FgtCentralizedAaaRule(AuditRule):
    rule_id = "NS-FGT-210"
    title = "Centralized Remote Authentication (RADIUS / LDAP / TACACS+) Configured"
    category = RuleCategory.AUTHENTICATION
    default_severity = Severity.MEDIUM
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-2.4.5", "Configure centralized authentication servers for administrative access"),
        ref(CF.NIST_800_53, "IA-2 / AC-2", "Centralized Account & Authentication Management"),
        ref(CF.PCI_DSS, "Req 8.2", "Centralize user authentication and revocation"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        if not device.fortios.remote_aaa_servers:
            return self.make_finding(
                CheckStatus.FAIL,
                "No remote RADIUS, LDAP, or TACACS+ authentication servers configured.",
                evidence=["user radius / user ldap / user tacacs+ = empty"],
                impact="Relying only on local accounts prevents centralized offboarding, MFA policy enforcement, and auditability.",
                remediation_cli=(
                    "config user tacacs+\n"
                    "  edit \"CORP-ISE-TACACS\"\n"
                    "    set server \"10.10.10.40\"\n"
                    "    set key <shared-secret>\n"
                    "    set authen-type chap\n"
                    "  next\nend"
                ),
            )
        return self.make_finding(
            CheckStatus.PASS,
            f"Centralized AAA configured ({', '.join(device.fortios.remote_aaa_servers)}).",
        )


class FgtHaSecurityRule(AuditRule):
    rule_id = "NS-FGT-211"
    title = "High Availability (HA) Cluster Heartbeat Encrypted & Monitored"
    category = RuleCategory.SYSTEM_HARDENING
    default_severity = Severity.HIGH
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-2.5.1", "Secure HA cluster communications with encryption, password, and interface monitoring"),
        ref(CF.NIST_800_53, "SC-8 / CP-10", "Protect Cluster Sync Traffic & Availability"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        f = device.fortios
        if not device.ha_enabled or f.ha_mode == "standalone":
            return self.make_finding(CheckStatus.NA, "Device is operating in standalone mode (HA not enabled).")
        issues: list[str] = []
        if not f.ha_encryption:
            issues.append("HA heartbeat encryption is disabled")
        if not f.ha_password_set:
            issues.append("HA cluster group password is not configured")
        if len(f.ha_hbdev) < 2:
            issues.append("Fewer than 2 redundant HA heartbeat interfaces configured")
        if not f.ha_monitor:
            issues.append("No monitored traffic interfaces configured for HA failover")

        if issues:
            return self.make_finding(
                CheckStatus.FAIL,
                "; ".join(issues),
                evidence=issues,
                impact="Unencrypted HA heartbeat leaks session/sync state; missing interface monitoring prevents failover.",
                remediation_cli=(
                    "config system ha\n"
                    "  set encryption enable\n"
                    "  set password <strong-ha-secret>\n"
                    "  set hbdev \"ha1\" 50 \"ha2\" 50\n"
                    "  set monitor \"wan1\" \"port1\"\n"
                    "end"
                ),
            )
        return self.make_finding(CheckStatus.PASS, "HA cluster enforces heartbeat encryption, password, and monitoring.")


class FgtDosPolicyRule(AuditRule):
    rule_id = "NS-FGT-301"
    title = "DoS / Anomaly Protection Policies Configured"
    category = RuleCategory.FIREWALL_POLICY
    default_severity = Severity.MEDIUM
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-3.3", "Configure DoS policies for external/untrusted interfaces"),
        ref(CF.NIST_800_53, "SC-5", "Denial-of-Service Protection"),
        ref(CF.DISA_STIG, "NET-1040", "Enable flood/anomaly protection at perimeter"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        if device.fortios.dos_policies_count == 0:
            return self.make_finding(
                CheckStatus.FAIL,
                "No firewall DoS/anomaly policies are configured.",
                evidence=["config firewall DoS-policy = 0 entries"],
                impact="Perimeter interfaces lack SYN flood, port scan, and session flood rate-limiting.",
                remediation_cli=(
                    "config firewall DoS-policy\n"
                    "  edit 1\n"
                    "    set interface \"wan1\"\n"
                    "    set srcaddr \"all\"\n"
                    "    set dstaddr \"all\"\n"
                    "    set service \"ALL\"\n"
                    "    config anomaly\n"
                    "      edit \"tcp_syn_flood\"\n        set status enable\n        set action block\n      next\n"
                    "    end\n"
                    "  next\nend"
                ),
            )
        return self.make_finding(
            CheckStatus.PASS,
            f"{device.fortios.dos_policies_count} DoS/anomaly policy(ies) configured.",
        )


class FgtLocalInPolicyRule(AuditRule):
    rule_id = "NS-FGT-302"
    title = "Local-In Policies Configured to Harden Device Control Plane"
    category = RuleCategory.MANAGEMENT_PLANE
    default_severity = Severity.MEDIUM
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-3.4", "Configure local-in policies to restrict traffic destined to the FortiGate"),
        ref(CF.NIST_800_53, "SC-7 / AC-4", "Control Plane Boundary Filtering"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        if device.fortios.local_in_policies_count == 0:
            return self.make_finding(
                CheckStatus.FAIL,
                "No explicit 'config firewall local-in-policy' rules configured.",
                evidence=["config firewall local-in-policy = 0 entries"],
                impact="Management/control-plane traffic (IKE, BGP, SSL-VPN, GUI) lacks granular local-in ACL filtering.",
                remediation_cli=(
                    "config firewall local-in-policy\n"
                    "  edit 1\n"
                    "    set intf \"wan1\"\n"
                    "    set srcaddr \"TRUSTED_MGMT_NETS\"\n"
                    "    set dstaddr \"all\"\n"
                    "    set action accept\n"
                    "    set service \"HTTPS\" \"SSH\"\n"
                    "    set schedule \"always\"\n"
                    "  next\n"
                    "  edit 2\n"
                    "    set intf \"wan1\"\n"
                    "    set srcaddr \"all\"\n"
                    "    set dstaddr \"all\"\n"
                    "    set action deny\n"
                    "    set service \"ALL\"\n"
                    "    set schedule \"always\"\n"
                    "  next\nend"
                ),
            )
        return self.make_finding(
            CheckStatus.PASS,
            f"{device.fortios.local_in_policies_count} local-in policy(ies) configured.",
        )


class FgtNoAllServiceAllowRule(AuditRule):
    rule_id = "NS-FGT-303"
    title = "Firewall Allow Policies Restrict Services (Avoid 'ALL' Service)"
    category = RuleCategory.FIREWALL_POLICY
    default_severity = Severity.HIGH
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-3.5", "Ensure firewall policies do not permit 'ALL' services"),
        ref(CF.NIST_800_53, "CM-7 / SC-7", "Least Functionality & Port/Protocol Restriction"),
        ref(CF.PCI_DSS, "Req 1.3.1", "Restrict permitted ports and protocols to explicit business requirements"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        bad = [
            p
            for p in device.policies
            if p.enabled and p.action == PolicyAction.ALLOW and any(s.upper() == "ALL" for s in p.services)
        ]
        if bad:
            cli = "\n".join(
                f"config firewall policy\n  edit {p.id}\n    set service \"HTTPS\" \"DNS\"  # Replace ALL with required services\n  next\nend"
                for p in bad
            )
            return self.make_finding(
                CheckStatus.FAIL,
                f"{len(bad)} enabled allow policy(ies) specify 'service ALL'.",
                evidence=[f"Policy {p.id} ({p.name}): {p.src_zones}->{p.dst_zones} uses service ALL" for p in bad],
                affected_objects=[p.id for p in bad],
                impact="Permitting all TCP/UDP/ICMP ports enables lateral movement, tunneling, and unauthorized services.",
                remediation_cli=cli,
            )
        return self.make_finding(CheckStatus.PASS, "No enabled allow policies permit 'service ALL'.")


class FgtAntivirusProfileRule(AuditRule):
    rule_id = "NS-FGT-401"
    title = "Antivirus Security Profile Configured & Applied to Boundary Policies"
    category = RuleCategory.FIREWALL_POLICY
    default_severity = Severity.HIGH
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-4.1.1", "Configure and apply Antivirus profile to firewall policies"),
        ref(CF.NIST_800_53, "SI-3", "Malicious Code Protection"),
        ref(CF.PCI_DSS, "Req 5.2", "Prevent or detect and protect against malware"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        missing = [
            p
            for p in device.policies
            if p.enabled
            and p.action == PolicyAction.ALLOW
            and any(is_untrusted_zone_name(z) for z in p.src_zones + p.dst_zones)
            and "av-profile" not in p.security_profiles
        ]
        if missing:
            cli = "\n".join(
                f"config firewall policy\n  edit {p.id}\n    set utm-status enable\n"
                f"    set av-profile \"default\"\n  next\nend"
                for p in missing
            )
            return self.make_finding(
                CheckStatus.FAIL,
                f"{len(missing)} boundary allow policy(ies) lack an Antivirus profile.",
                evidence=[f"Policy {p.id} ({p.name}) missing av-profile" for p in missing],
                affected_objects=[p.id for p in missing],
                impact="Malicious payloads downloaded or uploaded across perimeter policies are not scanned.",
                remediation_cli=cli,
            )
        return self.make_finding(CheckStatus.PASS, "Antivirus profiles are applied to all boundary allow policies.")


class FgtAvOutbreakPreventionRule(AuditRule):
    rule_id = "NS-FGT-402"
    title = "Antivirus Outbreak Prevention & External Malware Blocklist Enabled"
    category = RuleCategory.SYSTEM_HARDENING
    default_severity = Severity.MEDIUM
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-4.1.2", "Enable Antivirus Outbreak Prevention and grayware/heuristic detection"),
        ref(CF.NIST_800_53, "SI-3", "Malicious Code Protection (Heuristic & Threat Intel)"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        profs = device.fortios.av_profiles
        if not profs:
            return self.make_finding(
                CheckStatus.FAIL,
                "No custom Antivirus profiles configured with outbreak-prevention / external-blocklist.",
                evidence=["config antivirus profile = empty"],
                impact="Without outbreak prevention and heuristics, zero-day malware waves may evade static signatures.",
                remediation_cli=(
                    "config antivirus profile\n"
                    "  edit \"CIS-AV-PROFILE\"\n"
                    "    set feature-set proxy\n"
                    "    set outbreak-prevention block\n"
                    "    set external-blocklist enable\n"
                    "  next\nend"
                ),
            )
        weak = [
            name
            for name, pdata in profs.items()
            if str(pdata.get("outbreak-prevention", "")).lower() not in {"block", "enable"}
        ]
        if weak:
            return self.make_finding(
                CheckStatus.FAIL,
                f"{len(weak)} Antivirus profile(s) do not enable outbreak-prevention blocking.",
                evidence=[f"AV profile '{n}' outbreak-prevention={profs[n].get('outbreak-prevention', 'disable')}" for n in weak],
                affected_objects=weak,
                impact="Relies solely on local signatures without real-time FortiGuard outbreak intelligence.",
                remediation_cli="\n".join(
                    f"config antivirus profile\n  edit \"{n}\"\n    set outbreak-prevention block\n  next\nend"
                    for n in weak
                ),
            )
        return self.make_finding(CheckStatus.PASS, "All Antivirus profiles enable outbreak prevention.")


class FgtIpsSensorRule(AuditRule):
    rule_id = "NS-FGT-403"
    title = "IPS Sensor Configured with Botnet C&C Blocking & Applied"
    category = RuleCategory.FIREWALL_POLICY
    default_severity = Severity.HIGH
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-4.2.1", "Configure IPS sensor with botnet C&C blocking and apply to policies"),
        ref(CF.NIST_800_53, "SI-4", "System Monitoring & Intrusion Prevention"),
        ref(CF.PCI_DSS, "Req 11.4", "Intrusion Detection and Prevention"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        sensors = device.fortios.ips_sensors
        issues: list[str] = []
        if not sensors:
            issues.append("No IPS sensors defined in 'config ips sensor'")
        else:
            for sname, sdata in sensors.items():
                if str(sdata.get("scan-botnet-connections", "disable")).lower() != "block":
                    issues.append(f"IPS sensor '{sname}' does not block botnet C&C connections")

        missing_pol = [
            p.id
            for p in device.policies
            if p.enabled
            and p.action == PolicyAction.ALLOW
            and any(is_untrusted_zone_name(z) for z in p.src_zones + p.dst_zones)
            and "ips-sensor" not in p.security_profiles
        ]
        if missing_pol:
            issues.append(f"{len(missing_pol)} boundary allow policy(ies) missing ips-sensor ({', '.join(missing_pol)})")

        if issues:
            return self.make_finding(
                CheckStatus.FAIL,
                "; ".join(issues),
                evidence=issues,
                affected_objects=missing_pol or list(sensors.keys()),
                impact="Exploit attempts and botnet command-and-control callbacks are not blocked.",
                remediation_cli=(
                    "config ips sensor\n"
                    "  edit \"CIS-IPS-SENSOR\"\n"
                    "    set scan-botnet-connections block\n"
                    "  next\nend"
                ),
            )
        return self.make_finding(CheckStatus.PASS, "IPS sensors block botnet C&C connections and are applied to boundary policies.")


class FgtWebFilterRule(AuditRule):
    rule_id = "NS-FGT-404"
    title = "Web Filter Profile Applied to Outbound Internet Policies"
    category = RuleCategory.FIREWALL_POLICY
    default_severity = Severity.MEDIUM
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-4.3.1", "Configure and apply Web Filter profile to outbound internet policies"),
        ref(CF.NIST_800_53, "SC-7 / SI-3", "Egress Web Filtering & Phishing Protection"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        outbound = [
            p
            for p in device.policies
            if p.enabled
            and p.action == PolicyAction.ALLOW
            and any(is_untrusted_zone_name(z) for z in p.dst_zones)
        ]
        if not outbound:
            return self.make_finding(CheckStatus.NA, "No outbound policies targeting untrusted/WAN zones found.")
        missing = [p for p in outbound if "webfilter-profile" not in p.security_profiles]
        if missing:
            return self.make_finding(
                CheckStatus.FAIL,
                f"{len(missing)} outbound policy(ies) lack a Web Filter profile.",
                evidence=[f"Outbound policy {p.id} ({p.name}) missing webfilter-profile" for p in missing],
                affected_objects=[p.id for p in missing],
                impact="Users can reach phishing, malware distribution, and command-and-control URLs uninspected.",
                remediation_cli="\n".join(
                    f"config firewall policy\n  edit {p.id}\n    set utm-status enable\n    set webfilter-profile \"default\"\n  next\nend"
                    for p in missing
                ),
            )
        return self.make_finding(CheckStatus.PASS, "Web Filter profiles applied to all outbound policies.")


class FgtDnsFilterRule(AuditRule):
    rule_id = "NS-FGT-405"
    title = "DNS Filter Profile with Botnet C&C Blocking Configured & Applied"
    category = RuleCategory.FIREWALL_POLICY
    default_severity = Severity.MEDIUM
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-4.4.1", "Configure DNS Filter profile with botnet C&C domain blocking"),
        ref(CF.NIST_800_53, "SC-20 / SI-4", "Protective DNS Filtering"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        profs = device.fortios.dnsfilter_profiles
        if not profs:
            return self.make_finding(
                CheckStatus.FAIL,
                "No DNS Filter profiles configured.",
                evidence=["config dnsfilter profile = empty"],
                impact="DNS tunneling, DGA malware domains, and phishing lookups are not blocked at the DNS layer.",
                remediation_cli=(
                    "config dnsfilter profile\n"
                    "  edit \"CIS-DNS-FILTER\"\n"
                    "    set block-botnet enable\n"
                    "  next\nend"
                ),
            )
        weak = [n for n, d in profs.items() if str(d.get("block-botnet", "disable")).lower() != "enable"]
        if weak:
            return self.make_finding(
                CheckStatus.FAIL,
                f"{len(weak)} DNS Filter profile(s) do not enable 'block-botnet'.",
                evidence=[f"DNS Filter '{n}' block-botnet={profs[n].get('block-botnet', 'disable')}" for n in weak],
                affected_objects=weak,
                impact="Known botnet C&C DNS queries are allowed to resolve.",
                remediation_cli="\n".join(
                    f"config dnsfilter profile\n  edit \"{n}\"\n    set block-botnet enable\n  next\nend"
                    for n in weak
                ),
            )
        return self.make_finding(CheckStatus.PASS, "DNS Filter profiles enforce botnet C&C domain blocking.")


class FgtAppControlRule(AuditRule):
    rule_id = "NS-FGT-406"
    title = "Application Control Profile Applied to Boundary Policies"
    category = RuleCategory.FIREWALL_POLICY
    default_severity = Severity.MEDIUM
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-4.5.1", "Configure and apply Application Control profile"),
        ref(CF.NIST_800_53, "CM-7 / AC-4", "Application Layer Control"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        boundary = [
            p
            for p in device.policies
            if p.enabled
            and p.action == PolicyAction.ALLOW
            and any(is_untrusted_zone_name(z) for z in p.src_zones + p.dst_zones)
        ]
        if not boundary:
            return self.make_finding(CheckStatus.NA, "No boundary allow policies found.")
        missing = [p for p in boundary if "application-list" not in p.security_profiles]
        if missing:
            return self.make_finding(
                CheckStatus.FAIL,
                f"{len(missing)} boundary allow policy(ies) lack an Application Control profile.",
                evidence=[f"Policy {p.id} ({p.name}) missing application-list" for p in missing],
                affected_objects=[p.id for p in missing],
                impact="Evasive tunnels, anonymizer proxies, and unauthorized SaaS apps can traverse allowed ports.",
                remediation_cli="\n".join(
                    f"config firewall policy\n  edit {p.id}\n    set utm-status enable\n    set application-list \"default\"\n  next\nend"
                    for p in missing
                ),
            )
        return self.make_finding(CheckStatus.PASS, "Application Control profiles are applied to all boundary policies.")


class FgtSslInspectionRule(AuditRule):
    rule_id = "NS-FGT-407"
    title = "SSL/SSH Inspection Profile Applied to UTM Firewall Policies"
    category = RuleCategory.CRYPTOGRAPHY
    default_severity = Severity.MEDIUM
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-4.6.1", "Apply SSL/SSH inspection profile to policies using UTM profiles"),
        ref(CF.NIST_800_53, "SC-7 / SI-4", "Encrypted Traffic Visibility & Inspection"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        utm_policies = [p for p in device.policies if p.enabled and p.utm_enabled]
        if not utm_policies:
            boundary = [
                p
                for p in device.policies
                if p.enabled and p.action == PolicyAction.ALLOW and any(is_untrusted_zone_name(z) for z in p.src_zones + p.dst_zones)
            ]
            if not boundary:
                return self.make_finding(CheckStatus.NA, "No UTM or boundary allow policies present.")
            return self.make_finding(
                CheckStatus.FAIL,
                "No boundary policies enforce UTM with SSL/SSH inspection.",
                evidence=[f"Policy {p.id} ({p.name}) lacks UTM and ssl-ssh-profile" for p in boundary],
                impact="TLS-encrypted malware and C2 channels pass without certificate or payload inspection.",
                remediation_cli="config firewall policy\n  edit <policy-id>\n    set ssl-ssh-profile \"certificate-inspection\"\n  next\nend",
            )
        missing = [p for p in utm_policies if "ssl-ssh-profile" not in p.security_profiles]
        if missing:
            return self.make_finding(
                CheckStatus.FAIL,
                f"{len(missing)} UTM policy(ies) lack an 'ssl-ssh-profile'.",
                evidence=[f"Policy {p.id} ({p.name}) missing ssl-ssh-profile" for p in missing],
                affected_objects=[p.id for p in missing],
                impact="UTM inspection is blind to encrypted HTTPS/SSH payloads without an SSL/SSH inspection profile.",
                remediation_cli="\n".join(
                    f"config firewall policy\n  edit {p.id}\n    set ssl-ssh-profile \"certificate-inspection\"\n  next\nend"
                    for p in missing
                ),
            )
        return self.make_finding(CheckStatus.PASS, "All UTM policies include an SSL/SSH inspection profile.")


class FgtSecurityFabricRule(AuditRule):
    rule_id = "NS-FGT-501"
    title = "Security Fabric Downstream Authorization & Automation Stitches"
    category = RuleCategory.SYSTEM_HARDENING
    default_severity = Severity.LOW
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-5.1", "Restrict Security Fabric device authorization and configure automation stitches"),
        ref(CF.NIST_800_53, "CM-7 / IR-4", "Fabric Device Trust & Automated Incident Response"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        f = device.fortios
        if f.csf_status != "enable":
            return self.make_finding(CheckStatus.NA, "Fortinet Security Fabric (CSF) is not enabled.")
        if f.csf_trusted_list_count == 0:
            return self.make_finding(
                CheckStatus.FAIL,
                "Security Fabric is enabled without an explicit 'trusted-list' of authorized fabric devices.",
                evidence=["system csf status=enable", "trusted-list=0 entries"],
                impact="Unauthorized downstream devices could attempt to join the Security Fabric.",
                remediation_cli="config system csf\n  config trusted-list\n    edit \"<serial>\"\n      set action accept\n    next\n  end\nend",
            )
        return self.make_finding(
            CheckStatus.PASS,
            f"Security Fabric restricts membership ({f.csf_trusted_list_count} trusted device(s)).",
        )


class FgtSslVpnHardeningRule(AuditRule):
    rule_id = "NS-FGT-601"
    title = "SSL-VPN Enforces TLS 1.2+, High Ciphers, & Source Restrictions"
    category = RuleCategory.CRYPTOGRAPHY
    default_severity = Severity.CRITICAL
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-6.1.1", "Harden SSL-VPN TLS versions, cipher suites, and source restrictions"),
        ref(CF.NIST_800_53, "SC-8 / SC-13", "VPN Cryptographic Protection"),
        ref(CF.PCI_DSS, "Req 4.2.1", "Enforce TLS 1.2+ with strong cipher suites for remote VPN"),
        ref(CF.DISA_STIG, "NET-0620", "Disable SSLv3/TLS 1.0/1.1 and weak ciphers on SSL-VPN"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        f = device.fortios
        if not f.ssl_vpn_enabled:
            return self.make_finding(CheckStatus.NA, "SSL-VPN portal/listener is not configured.")
        issues: list[str] = []
        if f.ssl_vpn_min_proto not in {"tls1-2", "tls1-3"}:
            issues.append(f"ssl-min-proto-ver is '{f.ssl_vpn_min_proto or 'unset'}' (must be tls1-2 or tls1-3)")
        if not f.ssl_vpn_tls10_disabled or not f.ssl_vpn_tls11_disabled:
            issues.append("Legacy TLS 1.0 or TLS 1.1 not explicitly disabled on SSL-VPN")
        if f.ssl_vpn_algorithm != "high":
            issues.append(f"SSL-VPN cipher algorithm is '{f.ssl_vpn_algorithm or 'default'}' instead of 'high'")

        if issues:
            return self.make_finding(
                CheckStatus.FAIL,
                "; ".join(issues),
                evidence=issues,
                impact="Weak TLS protocols or ciphers on SSL-VPN expose remote access sessions to downgrade/BEAST/Sweet32 attacks.",
                remediation_cli=(
                    "config vpn ssl settings\n"
                    "  set ssl-min-proto-ver tls1-2\n"
                    "  set tlsv1-0 disable\n"
                    "  set tlsv1-1 disable\n"
                    "  set algorithm high\n"
                    "end"
                ),
            )
        return self.make_finding(CheckStatus.PASS, "SSL-VPN enforces TLS 1.2+ and high cipher suites.")


class FgtIpsecCryptoRule(AuditRule):
    rule_id = "NS-FGT-602"
    title = "IPsec VPN Enforces IKEv2, Strong Crypto, DH >= 14, & PFS"
    category = RuleCategory.CRYPTOGRAPHY
    default_severity = Severity.HIGH
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-6.2.1", "Enforce strong IKEv2/AES-256/SHA-256+/DH>=14/PFS on IPsec tunnels"),
        ref(CF.NIST_800_53, "SC-8 / SC-13", "Cryptographic Protection for IPsec VPN"),
        ref(CF.DISA_STIG, "NET-0630", "Use NSA/FIPS-compliant IPsec proposals and PFS"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        f = device.fortios
        if not f.ipsec_phase1 and not f.ipsec_phase2:
            return self.make_finding(CheckStatus.NA, "No IPsec VPN phase1/phase2 tunnels configured.")

        issues: list[str] = []
        weak_ciphers = ("des", "3des", "md5", "sha1", "null")
        for p1 in f.ipsec_phase1:
            if p1["ike_version"] != "2":
                issues.append(f"Phase1 '{p1['name']}' uses IKEv{p1['ike_version']} (prefer IKEv2)")
            for prop in p1["proposal"]:
                if any(w in prop.lower() for w in weak_ciphers):
                    issues.append(f"Phase1 '{p1['name']}' uses weak proposal '{prop}'")
            for grp in p1["dhgrp"]:
                if grp.isdigit() and int(grp) < 14:
                    issues.append(f"Phase1 '{p1['name']}' uses weak DH group {grp} (< 14)")

        for p2 in f.ipsec_phase2:
            if p2["pfs"] != "enable":
                issues.append(f"Phase2 '{p2['name']}' has Perfect Forward Secrecy (PFS) disabled")
            for prop in p2["proposal"]:
                if any(w in prop.lower() for w in weak_ciphers):
                    issues.append(f"Phase2 '{p2['name']}' uses weak proposal '{prop}'")

        if issues:
            return self.make_finding(
                CheckStatus.FAIL,
                f"{len(issues)} weak IPsec VPN cryptographic setting(s) detected.",
                evidence=issues,
                impact="Weak DES/3DES/MD5/SHA1/DH<14 or disabled PFS compromises IPsec tunnel confidentiality.",
                remediation_cli=(
                    "config vpn ipsec phase1-interface\n"
                    "  edit \"<tunnel-name>\"\n"
                    "    set ike-version 2\n"
                    "    set proposal aes256gcm-prfsha384 aes256-sha256\n"
                    "    set dhgrp 19 14\n"
                    "  next\nend\n"
                    "config vpn ipsec phase2-interface\n"
                    "  edit \"<tunnel-p2>\"\n"
                    "    set pfs enable\n"
                    "    set dhgrp 19 14\n"
                    "    set proposal aes256gcm aes256-sha256\n"
                    "  next\nend"
                ),
            )
        return self.make_finding(CheckStatus.PASS, "All IPsec VPN tunnels enforce IKEv2, strong proposals, DH >= 14, and PFS.")


class FgtEventLoggingRule(AuditRule):
    rule_id = "NS-FGT-701"
    title = "Security Event Filter & Local-In/Implicit Policy Logging Enabled"
    category = RuleCategory.LOGGING_MONITORING
    default_severity = Severity.MEDIUM
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-7.1.1", "Enable comprehensive event logging and implicit/local-in logging"),
        ref(CF.NIST_800_53, "AU-2 / AU-3 / AU-12", "Audit Event Generation"),
        ref(CF.PCI_DSS, "Req 10.2", "Log all security events and administrative activity"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        ef = device.fortios.log_eventfilter
        ls = device.fortios.log_setting
        issues: list[str] = []
        for req_key in ("event", "system", "user", "vpn"):
            if ef.get(req_key) != "enable":
                issues.append(f"log eventfilter '{req_key}' is not explicitly enabled")
        if ls.get("fwpolicy-implicit-log") != "enable":
            issues.append("log setting 'fwpolicy-implicit-log' is not enabled")
        if ls.get("local-in-allow") != "enable" or ls.get("local-in-deny-unicast") != "enable":
            issues.append("log setting 'local-in-allow' / 'local-in-deny-unicast' not enabled")

        if issues:
            return self.make_finding(
                CheckStatus.FAIL,
                "; ".join(issues),
                evidence=issues,
                impact="Implicit deny drops, local-in probes, and system/user events may go unrecorded.",
                remediation_cli=(
                    "config log eventfilter\n"
                    "  set event enable\n  set system enable\n  set user enable\n  set vpn enable\n"
                    "end\n"
                    "config log setting\n"
                    "  set fwpolicy-implicit-log enable\n"
                    "  set local-in-allow enable\n"
                    "  set local-in-deny-unicast enable\n"
                    "  set local-in-deny-broadcast enable\n"
                    "end"
                ),
            )
        return self.make_finding(CheckStatus.PASS, "Security event filter and implicit/local-in logging are enabled.")


class FgtPolicyLogAllRule(AuditRule):
    rule_id = "NS-FGT-702"
    title = "Firewall Policies Log All Traffic ('logtraffic all')"
    category = RuleCategory.LOGGING_MONITORING
    default_severity = Severity.MEDIUM
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-7.1.2", "Ensure all firewall policies set logtraffic to all"),
        ref(CF.NIST_800_53, "AU-2 / AU-12", "Complete Network Flow Logging"),
        ref(CF.PCI_DSS, "Req 10.2.1", "Log all traffic through perimeter policies"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        active = [p for p in device.policies if p.enabled]
        if not active:
            return self.make_finding(CheckStatus.NA, "No active firewall policies present.")
        not_all = [p for p in active if p.log_mode != "all"]
        if not_all:
            return self.make_finding(
                CheckStatus.FAIL,
                f"{len(not_all)} active policy(ies) do not enforce 'logtraffic all' (found utm/disable).",
                evidence=[f"Policy {p.id} ({p.name}) logtraffic={p.log_mode}" for p in not_all],
                affected_objects=[p.id for p in not_all],
                impact="Policies set to 'utm' or 'disable' omit allowed session logs needed for forensics.",
                remediation_cli="\n".join(
                    f"config firewall policy\n  edit {p.id}\n    set logtraffic all\n  next\nend"
                    for p in not_all
                ),
            )
        return self.make_finding(CheckStatus.PASS, "All active firewall policies enforce 'logtraffic all'.")


class FgtFortiAnalyzerEncryptionRule(AuditRule):
    rule_id = "NS-FGT-703"
    title = "FortiAnalyzer Log Transmission Encrypted (enc-algorithm high)"
    category = RuleCategory.LOGGING_MONITORING
    default_severity = Severity.MEDIUM
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-7.2.1", "Encrypt FortiAnalyzer log forwarding using high encryption"),
        ref(CF.NIST_800_53, "AU-9 / SC-8", "Protect Audit Logs in Transit"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        f = device.fortios
        if not f.fortianalyzer_enabled:
            return self.make_finding(CheckStatus.NA, "FortiAnalyzer logging is not enabled.")
        if f.fortianalyzer_enc != "high":
            return self.make_finding(
                CheckStatus.FAIL,
                f"FortiAnalyzer enc-algorithm is '{f.fortianalyzer_enc or 'default'}' instead of 'high'.",
                evidence=[f"fortianalyzer enc-algorithm = {f.fortianalyzer_enc or 'unset'}"],
                impact="Weak or disabled encryption exposes sensitive firewall telemetry in transit.",
                remediation_cli="config log fortianalyzer setting\n  set enc-algorithm high\n  set reliable enable\nend",
            )
        return self.make_finding(CheckStatus.PASS, "FortiAnalyzer log transport uses high encryption.")


class FgtAutoUpdateRule(AuditRule):
    rule_id = "NS-FGT-704"
    title = "FortiGuard Scheduled Signature & Engine Updates Enabled"
    category = RuleCategory.SYSTEM_HARDENING
    default_severity = Severity.HIGH
    supported_vendors = (Vendor.FORTIOS,)
    frameworks = [
        ref(CF.CIS, "CIS-7.3.1", "Ensure scheduled FortiGuard AV/IPS signature updates are enabled"),
        ref(CF.NIST_800_53, "SI-2 / SI-3", "Flaw Remediation & Signature Currency"),
        ref(CF.PCI_DSS, "Req 5.3.1", "Keep anti-malware signatures current"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        if device.fortios.autoupdate_enabled is False:
            return self.make_finding(
                CheckStatus.FAIL,
                "FortiGuard automatic scheduled updates are explicitly disabled.",
                evidence=["system autoupdate schedule status = disable"],
                impact="AV/IPS/WebFilter signatures become stale, leaving the firewall blind to new threats.",
                remediation_cli="config system autoupdate schedule\n  set status enable\n  set frequency automatic\nend",
            )
        if device.fortios.autoupdate_enabled is None:
            return self.make_finding(
                CheckStatus.WARN,
                "FortiGuard 'system autoupdate schedule' is not explicitly configured in backup.",
                severity=Severity.LOW,
                evidence=["system autoupdate schedule not explicitly present (verify default automatic)"],
                remediation_cli="config system autoupdate schedule\n  set status enable\n  set frequency automatic\nend",
            )
        return self.make_finding(CheckStatus.PASS, "FortiGuard scheduled signature updates are enabled.")


def get_fortigate_cis_rules() -> list[AuditRule]:
    """Return all CIS Fortinet FortiGate Benchmark rules."""
    return [
        FgtDnsConfiguredRule(),
        FgtIntraZoneDenyRule(),
        FgtStrictRpfRule(),
        FgtPostLoginBannerRule(),
        FgtTimezoneRule(),
        FgtCustomHostnameRule(),
        FgtNonDefaultAdminPortsRule(),
        FgtIpsFailOpenRule(),
        FgtPasswordExpirationRule(),
        FgtSnmpV3HostsRule(),
        FgtDefaultAdminRenamedRule(),
        FgtLeastPrivilegeAdminRule(),
        FgtCentralizedAaaRule(),
        FgtHaSecurityRule(),
        FgtDosPolicyRule(),
        FgtLocalInPolicyRule(),
        FgtNoAllServiceAllowRule(),
        FgtAntivirusProfileRule(),
        FgtAvOutbreakPreventionRule(),
        FgtIpsSensorRule(),
        FgtWebFilterRule(),
        FgtDnsFilterRule(),
        FgtAppControlRule(),
        FgtSslInspectionRule(),
        FgtSecurityFabricRule(),
        FgtSslVpnHardeningRule(),
        FgtIpsecCryptoRule(),
        FgtEventLoggingRule(),
        FgtPolicyLogAllRule(),
        FgtFortiAnalyzerEncryptionRule(),
        FgtAutoUpdateRule(),
    ]

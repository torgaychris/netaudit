"""Device hardening and baseline security checks for FortiOS and Junos."""

from __future__ import annotations

from netsight.models.device import DeviceConfig, Vendor
from netsight.models.findings import CheckStatus, Finding, RuleCategory, Severity
from netsight.models.frameworks import ComplianceFramework as CF
from netsight.parsers.utils import is_untrusted_zone_name
from netsight.rules.base import AuditRule, ref


def _remediate(device: DeviceConfig, fortios_cmd: str, junos_cmd: str) -> str:
    return fortios_cmd if device.vendor == Vendor.FORTIOS else junos_cmd


class TelnetDisabledRule(AuditRule):
    rule_id = "NS-MGMT-001"
    title = "Insecure Telnet Management Protocol Disabled"
    category = RuleCategory.MANAGEMENT_PLANE
    default_severity = Severity.CRITICAL
    frameworks = [
        ref(CF.CIS, "CIS-2.1.1", "Disable Telnet management access"),
        ref(CF.NIST_800_53, "IA-5 / SC-8", "Transmission Confidentiality and Integrity"),
        ref(CF.PCI_DSS, "Req 2.2.7", "Encrypt all non-console administrative access"),
        ref(CF.DISA_STIG, "NET-0400", "Prohibit unencrypted remote administration"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        bad_ifaces = [i.name for i in device.interfaces if "telnet" in i.allowaccess]
        if device.management.telnet_enabled or bad_ifaces:
            ifaces_str = ", ".join(bad_ifaces) if bad_ifaces else "system services"
            if device.vendor == Vendor.FORTIOS:
                blocks = [
                    f"config system interface\n  edit \"{iface}\"\n    unset allowaccess\n"
                    f"    set allowaccess https ssh ping\n  next\nend"
                    for iface in (bad_ifaces or ["<interface>"])
                ]
                cli = "\n".join(blocks)
            else:
                cli = "delete system services telnet\n" + "\n".join(
                    f"delete security zones security-zone {z.name} host-inbound-traffic system-services telnet"
                    for z in device.zones
                    if "telnet" in z.host_inbound_services
                )
            return self.make_finding(
                CheckStatus.FAIL,
                f"Telnet management access is enabled ({ifaces_str}).",
                evidence=[f"Telnet enabled on: {ifaces_str}"],
                affected_objects=bad_ifaces or ["system.services.telnet"],
                impact="Telnet transmits administrative credentials and session traffic in cleartext, allowing credential interception.",
                remediation_cli=cli,
            )
        return self.make_finding(CheckStatus.PASS, "Telnet management service is disabled.")


class HttpManagementDisabledRule(AuditRule):
    rule_id = "NS-MGMT-002"
    title = "Cleartext HTTP Web Management Disabled"
    category = RuleCategory.MANAGEMENT_PLANE
    default_severity = Severity.HIGH
    frameworks = [
        ref(CF.CIS, "CIS-2.1.2", "Disable HTTP administrative GUI access"),
        ref(CF.NIST_800_53, "SC-8", "Transmission Confidentiality and Integrity"),
        ref(CF.PCI_DSS, "Req 2.2.7", "Encrypt all non-console administrative access"),
        ref(CF.DISA_STIG, "NET-0410", "Disable unencrypted HTTP management"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        bad_ifaces = [i.name for i in device.interfaces if "http" in i.allowaccess]
        if device.management.http_enabled or bad_ifaces:
            if device.vendor == Vendor.FORTIOS:
                cli = "\n".join(
                    f"config system interface\n  edit \"{iface}\"\n    # Remove 'http' from allowaccess\n"
                    f"    set allowaccess {' '.join(p for p in (next((i.allowaccess for i in device.interfaces if i.name == iface), []) ) if p != 'http') or 'https ssh'}\n"
                    f"  next\nend"
                    for iface in (bad_ifaces or ["<interface>"])
                )
            else:
                cli = "delete system services web-management http\nset system services web-management https system-generated-certificate"
            return self.make_finding(
                CheckStatus.FAIL,
                f"Cleartext HTTP web management is enabled ({', '.join(bad_ifaces) or 'web-management http'}).",
                evidence=[f"HTTP enabled on: {', '.join(bad_ifaces) or 'system services web-management'}"],
                affected_objects=bad_ifaces or ["web-management.http"],
                impact="Administrative sessions and passwords over HTTP can be sniffed or hijacked via MitM attacks.",
                remediation_cli=cli,
            )
        return self.make_finding(CheckStatus.PASS, "Cleartext HTTP web management is disabled.")


class UntrustedInterfaceManagementRule(AuditRule):
    rule_id = "NS-MGMT-003"
    title = "Management Services Restricted from Untrusted/WAN Interfaces"
    category = RuleCategory.MANAGEMENT_PLANE
    default_severity = Severity.CRITICAL
    frameworks = [
        ref(CF.CIS, "CIS-2.1.3", "Disable management access on external/untrusted interfaces"),
        ref(CF.NIST_800_53, "AC-3 / SC-7", "Boundary Protection & Access Enforcement"),
        ref(CF.PCI_DSS, "Req 1.3.1", "Restrict inbound access to administrative interfaces"),
        ref(CF.DISA_STIG, "NET-0420", "Restrict management plane to dedicated management network"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        risky_protos = {"https", "http", "ssh", "telnet", "snmp", "fgfm", "netconf"}
        exposed: list[str] = []
        affected: list[str] = []

        zone_untrusted = {z.name: z.is_untrusted for z in device.zones}
        for iface in device.interfaces:
            is_untrusted = (
                iface.role == "wan"
                or is_untrusted_zone_name(iface.name)
                or zone_untrusted.get(iface.zone, False)
            )
            if is_untrusted:
                hits = [p for p in iface.allowaccess if p in risky_protos]
                if hits:
                    exposed.append(f"{iface.name} (zone={iface.zone or 'n/a'}): allowaccess={','.join(hits)}")
                    affected.append(iface.name)

        if exposed:
            if device.vendor == Vendor.FORTIOS:
                cli = "\n".join(
                    f"config system interface\n  edit \"{name}\"\n    unset allowaccess\n  next\nend"
                    for name in affected
                )
            else:
                bad_zones = [
                    z.name
                    for z in device.zones
                    if z.is_untrusted and any(s in risky_protos for s in z.host_inbound_services)
                ]
                cli = "\n".join(
                    f"delete security zones security-zone {zn} host-inbound-traffic system-services all\n"
                    f"delete security zones security-zone {zn} host-inbound-traffic system-services ssh\n"
                    f"delete security zones security-zone {zn} host-inbound-traffic system-services https"
                    for zn in (bad_zones or ["untrust"])
                )
            return self.make_finding(
                CheckStatus.FAIL,
                f"Administrative management services exposed on {len(exposed)} untrusted/WAN interface(s).",
                evidence=exposed,
                affected_objects=affected,
                impact="Exposing SSH/HTTPS/SNMP on WAN or untrusted zones increases attack surface for brute-force and zero-day exploits.",
                remediation_cli=cli,
            )
        return self.make_finding(CheckStatus.PASS, "No management protocols exposed on untrusted/WAN interfaces.")


class AdminIdleTimeoutRule(AuditRule):
    rule_id = "NS-MGMT-004"
    title = "Administrative Session Idle Timeout <= 15 Minutes"
    category = RuleCategory.MANAGEMENT_PLANE
    default_severity = Severity.MEDIUM
    frameworks = [
        ref(CF.CIS, "CIS-2.2.1", "Set administrative idle timeout to 15 minutes or less"),
        ref(CF.NIST_800_53, "AC-11 / AC-12", "Session Lock and Session Termination"),
        ref(CF.PCI_DSS, "Req 8.2.8", "Idle session timeout <= 15 minutes"),
        ref(CF.DISA_STIG, "NET-0430", "Terminate idle administrative sessions within 10-15 minutes"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        timeout = device.management.admin_timeout_minutes
        if timeout is None or timeout > 15 or timeout <= 0:
            desc = f"Current idle timeout is {timeout} minutes" if timeout is not None else "Idle timeout is not explicitly configured"
            cli = _remediate(
                device,
                "config system global\n  set admintimeout 10\nend",
                "set system login idle-timeout 10",
            )
            return self.make_finding(
                CheckStatus.FAIL,
                f"{desc} (exceeds 15-minute maximum).",
                evidence=[desc],
                impact="Unattended authenticated sessions remain open, risking unauthorized local or remote access.",
                remediation_cli=cli,
            )
        return self.make_finding(
            CheckStatus.PASS,
            f"Administrative idle timeout is configured to {timeout} minutes.",
            evidence=[f"admintimeout/idle-timeout = {timeout} min"],
        )


class LoginBannerRule(AuditRule):
    rule_id = "NS-MGMT-005"
    title = "Pre-Login Security Warning Banner Configured"
    category = RuleCategory.MANAGEMENT_PLANE
    default_severity = Severity.LOW
    frameworks = [
        ref(CF.CIS, "CIS-2.2.2", "Configure pre-login legal warning banner"),
        ref(CF.NIST_800_53, "AC-8", "System Use Notification"),
        ref(CF.DISA_STIG, "NET-0440", "Display standard DoD/corporate warning banner prior to login"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        if not device.management.pre_login_banner_enabled:
            cli = _remediate(
                device,
                "config system global\n  set pre-login-banner enable\nend",
                'set system login message "Authorized access only. All activity is monitored and logged."',
            )
            return self.make_finding(
                CheckStatus.FAIL,
                "Pre-login security notification banner is not enabled.",
                evidence=["pre-login-banner / login message not configured"],
                impact="Lack of a legal warning banner may weaken prosecution or compliance posture for unauthorized access.",
                remediation_cli=cli,
            )
        return self.make_finding(CheckStatus.PASS, "Pre-login warning banner is enabled.")


class InsecureAuxiliaryServicesRule(AuditRule):
    rule_id = "NS-MGMT-006"
    title = "Insecure Auxiliary Services (FTP / USB Auto-Install) Disabled"
    category = RuleCategory.SYSTEM_HARDENING
    default_severity = Severity.HIGH
    frameworks = [
        ref(CF.CIS, "CIS-2.3.1", "Disable FTP and automatic USB configuration/image loading"),
        ref(CF.NIST_800_53, "CM-7", "Least Functionality"),
        ref(CF.DISA_STIG, "NET-0450", "Disable unnecessary and insecure services"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        issues: list[str] = []
        cmds: list[str] = []
        if device.management.ftp_enabled:
            issues.append("FTP daemon is enabled (cleartext file transfer)")
            cmds.append("delete system services ftp")
        if device.management.usb_auto_install is True:
            issues.append("USB auto-install-config / auto-install-image is enabled")
            cmds.append("config system auto-install\n  set auto-install-config disable\n  set auto-install-image disable\nend")
        if device.management.console_insecure:
            issues.append("System console port is configured as insecure (unauthenticated access)")
            cmds.append("delete system ports console insecure")

        if issues:
            return self.make_finding(
                CheckStatus.FAIL,
                "; ".join(issues),
                evidence=issues,
                impact="Cleartext file transfer or unauthenticated USB/console loading enables config tampering or credential theft.",
                remediation_cli="\n".join(cmds),
            )
        return self.make_finding(CheckStatus.PASS, "Insecure auxiliary services (FTP, USB auto-install, insecure console) are disabled.")


class PasswordPolicyRule(AuditRule):
    rule_id = "NS-AUTH-001"
    title = "Strong Administrator Password Complexity & Length Policy"
    category = RuleCategory.AUTHENTICATION
    default_severity = Severity.HIGH
    frameworks = [
        ref(CF.CIS, "CIS-2.4.1", "Enforce strong password policy (>= 12 chars, complexity)"),
        ref(CF.NIST_800_53, "IA-5", "Authenticator Management"),
        ref(CF.PCI_DSS, "Req 8.3.6", "Minimum password length of 12 characters with complexity"),
        ref(CF.DISA_STIG, "NET-0500", "Enforce password complexity and minimum length"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        pp = device.password_policy
        failures: list[str] = []
        if not pp.enabled:
            failures.append("Password complexity policy is disabled or not configured")
        if pp.min_length is None or pp.min_length < 12:
            failures.append(f"Minimum password length is {pp.min_length or 'unset'} (recommended >= 12)")
        if device.vendor == Vendor.FORTIOS:
            if not (pp.require_uppercase and pp.require_lowercase and pp.require_numbers and pp.require_symbols):
                failures.append("Not all character classes (upper, lower, number, symbol) are required")

        if failures:
            cli = _remediate(
                device,
                "config system password-policy\n"
                "  set status enable\n"
                "  set apply-to admin-password ipsec-preshared-key\n"
                "  set minimum-length 14\n"
                "  set min-upper-case-letter 1\n"
                "  set min-lower-case-letter 1\n"
                "  set min-number 1\n"
                "  set min-non-alphanumeric 1\n"
                "  set expire-status enable\n"
                "  set expire-day 90\n"
                "end",
                "set system login password minimum-length 14\n"
                "set system login password format sha512\n"
                "set system login password minimum-changes 1",
            )
            return self.make_finding(
                CheckStatus.FAIL,
                "Password policy does not meet complexity and length requirements.",
                evidence=failures,
                impact="Weak administrator passwords are susceptible to brute-force and dictionary attacks.",
                remediation_cli=cli,
            )
        return self.make_finding(
            CheckStatus.PASS,
            f"Password policy enforced (minimum length: {pp.min_length}).",
        )


class LoginLockoutRule(AuditRule):
    rule_id = "NS-AUTH-002"
    title = "Administrative Account Brute-Force Lockout Configured"
    category = RuleCategory.AUTHENTICATION
    default_severity = Severity.MEDIUM
    frameworks = [
        ref(CF.CIS, "CIS-2.4.2", "Configure admin lockout threshold and duration"),
        ref(CF.NIST_800_53, "AC-7", "Unsuccessful Logon Attempts"),
        ref(CF.PCI_DSS, "Req 8.3.4", "Lock out accounts after at most 10 invalid attempts"),
        ref(CF.DISA_STIG, "NET-0510", "Enforce unsuccessful login attempt limits"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        thresh = device.password_policy.lockout_threshold
        if thresh is None or thresh > 5 or thresh <= 0:
            cli = _remediate(
                device,
                "config system global\n  set admin-lockout-threshold 3\n  set admin-lockout-duration 300\nend",
                "set system login retry-options tries-before-disconnect 3\n"
                "set system login retry-options backoff-threshold 3\n"
                "set system login retry-options lockout-period 5",
            )
            return self.make_finding(
                CheckStatus.FAIL,
                f"Login lockout threshold is {'unset' if thresh is None else thresh} (recommended <= 5 attempts).",
                evidence=[f"lockout_threshold = {thresh}"],
                impact="Attackers can perform unlimited online password guessing against administrative accounts.",
                remediation_cli=cli,
            )
        return self.make_finding(
            CheckStatus.PASS,
            f"Account lockout is configured at {thresh} failed attempts.",
        )


class AdminTrusthostAndRootRule(AuditRule):
    rule_id = "NS-AUTH-003"
    title = "Administrative Access Restricted by Trusted Hosts / Root Login Denied"
    category = RuleCategory.AUTHENTICATION
    default_severity = Severity.HIGH
    frameworks = [
        ref(CF.CIS, "CIS-2.4.3", "Restrict admin accounts to trusted management subnets and deny root SSH"),
        ref(CF.NIST_800_53, "AC-6 / AC-17", "Least Privilege and Remote Access"),
        ref(CF.PCI_DSS, "Req 8.2.2", "Restrict administrative privileges and root remote login"),
        ref(CF.DISA_STIG, "NET-0520", "Disable direct root SSH login and restrict source management IPs"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        if device.vendor == Vendor.FORTIOS:
            unrestricted = [
                u.username
                for u in device.admin_users
                if not u.trusted_hosts or any(th == "0.0.0.0/0" for th in u.trusted_hosts)
            ]
            if unrestricted:
                cli = "\n".join(
                    f"config system admin\n  edit \"{u}\"\n    set trusthost1 10.10.0.0 255.255.255.0\n  next\nend"
                    for u in unrestricted
                )
                return self.make_finding(
                    CheckStatus.FAIL,
                    f"{len(unrestricted)} FortiGate admin account(s) lack trusted host IP restrictions.",
                    evidence=[f"Unrestricted admin user: {u}" for u in unrestricted],
                    affected_objects=unrestricted,
                    impact="Anyone who obtains credentials or reaches a management interface can attempt admin login from any IP.",
                    remediation_cli=cli,
                )
            return self.make_finding(CheckStatus.PASS, "All FortiGate admin accounts restrict access via trusted hosts.")

        # Junos: verify SSH root-login deny
        root_login = device.management.ssh_root_login.lower()
        if device.management.ssh_enabled and root_login not in {"deny", "deny-password"}:
            return self.make_finding(
                CheckStatus.FAIL,
                f"SSH root-login is '{root_login or 'not explicitly denied (default allow/insecure)'}'.",
                evidence=[f"system services ssh root-login = {root_login or 'unset'}"],
                affected_objects=["system.services.ssh.root-login"],
                impact="Direct root login bypasses individual accountability and provides a known target username for attackers.",
                remediation_cli="set system services ssh root-login deny",
            )
        return self.make_finding(CheckStatus.PASS, "Direct SSH root login is denied.")


class AdminMfaOrKeyRule(AuditRule):
    rule_id = "NS-AUTH-004"
    title = "Multi-Factor Authentication (2FA) or SSH Key Authentication for Admins"
    category = RuleCategory.AUTHENTICATION
    default_severity = Severity.MEDIUM
    frameworks = [
        ref(CF.CIS, "CIS-2.4.4", "Require MFA or key-based authentication for administrative accounts"),
        ref(CF.NIST_800_53, "IA-2(1)", "Multi-Factor Authentication for Privileged Accounts"),
        ref(CF.PCI_DSS, "Req 8.4.2", "MFA for all administrative access"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        if not device.admin_users:
            return self.make_finding(CheckStatus.NA, "No local admin accounts defined in configuration.")
        weak_users = [
            u.username
            for u in device.admin_users
            if not u.two_factor_enabled and not u.has_ssh_key
        ]
        if weak_users:
            cli = _remediate(
                device,
                "\n".join(
                    f"config system admin\n  edit \"{u}\"\n    set two-factor fortitoken\n  next\nend"
                    for u in weak_users
                ),
                "\n".join(
                    f'set system login user {u} authentication ssh-ed25519 "<public-key>"'
                    for u in weak_users
                ),
            )
            return self.make_finding(
                CheckStatus.FAIL,
                f"{len(weak_users)} admin account(s) rely solely on static passwords without 2FA or SSH keys.",
                evidence=[f"Password-only admin: {u}" for u in weak_users],
                affected_objects=weak_users,
                impact="Compromise of a single static password grants full administrative control.",
                remediation_cli=cli,
            )
        return self.make_finding(CheckStatus.PASS, "All local admin accounts enforce 2FA or SSH key authentication.")


class WeakTlsCryptoRule(AuditRule):
    rule_id = "NS-CRYPTO-001"
    title = "Strong Cryptography & Modern TLS Versions Enforced"
    category = RuleCategory.CRYPTOGRAPHY
    default_severity = Severity.HIGH
    frameworks = [
        ref(CF.CIS, "CIS-2.5.1", "Enforce TLS 1.2/1.3 and strong-crypto"),
        ref(CF.NIST_800_53, "SC-13", "Cryptographic Protection"),
        ref(CF.PCI_DSS, "Req 4.2.1", "Strong cryptography (TLS 1.2+ only)"),
        ref(CF.DISA_STIG, "NET-0600", "Disable SSLv3, TLS 1.0, TLS 1.1 and weak ciphers"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        issues: list[str] = []
        weak_tls = {"sslv3", "tlsv1-0", "tlsv1-1", "tls1.0", "tls1.1"}
        configured_tls = {v.lower() for v in device.management.tls_versions}
        bad_tls = configured_tls & weak_tls
        if bad_tls:
            issues.append(f"Weak TLS versions permitted: {', '.join(sorted(bad_tls))}")

        if device.vendor == Vendor.FORTIOS and device.management.strong_crypto_enabled is not True:
            issues.append("Global 'strong-crypto' is disabled or unset")

        if issues:
            cli = _remediate(
                device,
                "config system global\n"
                "  set strong-crypto enable\n"
                "  set admin-https-ssl-versions tlsv1-2 tlsv1-3\n"
                "end",
                "set system services web-management https ciphers tls12\n"
                "set system services ssh ciphers aes256-gcm@openssh.com aes128-gcm@openssh.com",
            )
            return self.make_finding(
                CheckStatus.FAIL,
                "; ".join(issues),
                evidence=issues,
                impact="Deprecated TLS protocols and weak cipher suites expose management traffic to downgrade and decryption attacks.",
                remediation_cli=cli,
            )
        if device.vendor == Vendor.JUNOS and not device.management.https_enabled and not device.management.tls_versions:
            return self.make_finding(CheckStatus.PASS, "HTTPS web-management is not enabled; no weak TLS detected.")
        return self.make_finding(CheckStatus.PASS, "Strong cryptography and modern TLS versions are enforced.")


class SshHardeningRule(AuditRule):
    rule_id = "NS-CRYPTO-002"
    title = "SSHv2 & Strong SSH Ciphers / MACs Configured"
    category = RuleCategory.CRYPTOGRAPHY
    default_severity = Severity.HIGH
    frameworks = [
        ref(CF.CIS, "CIS-2.5.2", "Use SSHv2 with FIPS/strong ciphers and MACs"),
        ref(CF.NIST_800_53, "SC-8 / SC-13", "Cryptographic Protection for SSH"),
        ref(CF.PCI_DSS, "Req 2.2.7", "Strong cryptography for administrative CLI access"),
        ref(CF.DISA_STIG, "NET-0610", "Disable SSHv1 and weak CBC/RC4/MD5/SHA1 algorithms"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        if not device.management.ssh_enabled:
            return self.make_finding(CheckStatus.NA, "SSH management service is disabled.")

        issues: list[str] = []
        versions = [v.lower() for v in device.management.ssh_versions]
        if any(v in {"1", "v1"} for v in versions):
            issues.append("SSH protocol v1 is enabled")

        weak_algos = ("cbc", "3des", "arcfour", "md5", "hmac-sha1")
        for c in device.management.ssh_ciphers + device.management.ssh_macs:
            if any(w in c.lower() for w in weak_algos):
                issues.append(f"Weak SSH algorithm configured: {c}")

        if device.vendor == Vendor.JUNOS and not device.management.ssh_ciphers:
            issues.append("SSH ciphers are not explicitly restricted to strong AEAD/CTR algorithms")

        if issues:
            cli = _remediate(
                device,
                "config system global\n  set strong-crypto enable\n  set admin-ssh-grace-time 60\nend",
                "set system services ssh protocol-version v2\n"
                "set system services ssh ciphers aes256-gcm@openssh.com aes128-gcm@openssh.com aes256-ctr\n"
                "set system services ssh macs hmac-sha2-512 hmac-sha2-256",
            )
            return self.make_finding(
                CheckStatus.FAIL,
                "; ".join(issues),
                evidence=issues,
                impact="Weak SSH versions or CBC/MD5/SHA1 algorithms weaken confidentiality and integrity of CLI sessions.",
                remediation_cli=cli,
            )
        return self.make_finding(CheckStatus.PASS, "SSHv2 with strong cryptographic settings is configured.")


class RemoteSyslogRule(AuditRule):
    rule_id = "NS-LOG-001"
    title = "Remote Syslog Server Configured for Centralized Auditing"
    category = RuleCategory.LOGGING_MONITORING
    default_severity = Severity.HIGH
    frameworks = [
        ref(CF.CIS, "CIS-3.1.1", "Configure remote syslog logging"),
        ref(CF.NIST_800_53, "AU-4 / AU-9", "Centralized Audit Storage & Protection"),
        ref(CF.PCI_DSS, "Req 10.5.1", "Forward audit logs to a centralized log server"),
        ref(CF.DISA_STIG, "NET-0700", "Offload audit records to an external syslog server"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        if not device.logging.syslog_enabled or not device.logging.syslog_servers:
            cli = _remediate(
                device,
                "config log syslogd setting\n"
                "  set status enable\n"
                "  set server \"10.20.0.50\"\n"
                "  set enc-algorithm high\n"
                "end",
                "set system syslog host 10.20.0.50 any notice\n"
                "set system syslog host 10.20.0.50 authorization info\n"
                "set system syslog host 10.20.0.50 interactive-commands any",
            )
            return self.make_finding(
                CheckStatus.FAIL,
                "Remote syslog forwarding is not configured.",
                evidence=["syslog_enabled = False"],
                impact="Local logs can be lost on reboot or tampered with by an attacker; SIEM correlation is blind.",
                remediation_cli=cli,
            )
        return self.make_finding(
            CheckStatus.PASS,
            f"Remote syslog configured to: {', '.join(device.logging.syslog_servers)}.",
            evidence=[f"Syslog servers: {', '.join(device.logging.syslog_servers)}"],
        )


class SyslogEncryptionRule(AuditRule):
    rule_id = "NS-LOG-002"
    title = "Syslog Log Transport Encrypted with TLS"
    category = RuleCategory.LOGGING_MONITORING
    default_severity = Severity.MEDIUM
    frameworks = [
        ref(CF.CIS, "CIS-3.1.2", "Encrypt syslog traffic using TLS"),
        ref(CF.NIST_800_53, "AU-9 / SC-8", "Protect Audit Information in Transit"),
        ref(CF.PCI_DSS, "Req 10.5", "Protect audit logs against unauthorized viewing or modification"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        if not device.logging.syslog_enabled:
            return self.make_finding(CheckStatus.NA, "Remote syslog is not configured.")
        if not device.logging.syslog_tls:
            cli = _remediate(
                device,
                "config log syslogd setting\n  set mode reliable\n  set enc-algorithm high\nend",
                "set system syslog host <syslog-ip> transport tls tls-profile <profile-name>",
            )
            return self.make_finding(
                CheckStatus.FAIL,
                "Remote syslog is transmitted over unencrypted UDP/TCP without TLS.",
                evidence=[f"Syslog servers without TLS: {', '.join(device.logging.syslog_servers)}"],
                impact="Audit logs often contain usernames, IPs, and policy activity and can be sniffed in transit.",
                remediation_cli=cli,
            )
        return self.make_finding(CheckStatus.PASS, "Syslog transport encryption (TLS) is enabled.")


class LocalAndCommandLoggingRule(AuditRule):
    rule_id = "NS-LOG-003"
    title = "Local Logging & Interactive Command Auditing Enabled"
    category = RuleCategory.LOGGING_MONITORING
    default_severity = Severity.MEDIUM
    frameworks = [
        ref(CF.CIS, "CIS-3.1.3", "Enable local audit logging and command accounting"),
        ref(CF.NIST_800_53, "AU-2 / AU-3 / AU-12", "Event Logging and Audit Record Generation"),
        ref(CF.PCI_DSS, "Req 10.2.2", "Log all actions taken by administrative users"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        if not device.logging.local_logging_enabled or not device.logging.log_user_commands:
            cli = _remediate(
                device,
                "config log memory setting\n  set status enable\nend\n"
                "config log setting\n  set local-in-allow enable\n  set fwpolicy-implicit-log enable\nend",
                "set system syslog file interactive-commands interactive-commands any\n"
                "set system syslog file messages any notice\n"
                "set system syslog file messages authorization info",
            )
            return self.make_finding(
                CheckStatus.FAIL,
                "Local audit logging or interactive CLI command auditing is incomplete.",
                evidence=[
                    f"local_logging_enabled={device.logging.local_logging_enabled}",
                    f"log_user_commands={device.logging.log_user_commands}",
                ],
                impact="Missing local or command-level audit trails hampers incident investigation if syslog is unreachable.",
                remediation_cli=cli,
            )
        return self.make_finding(CheckStatus.PASS, "Local logging and command auditing are enabled.")


class SnmpLegacySecurityRule(AuditRule):
    rule_id = "NS-MON-001"
    title = "Insecure SNMPv1/v2c Communities Disabled or Strictly Restricted"
    category = RuleCategory.LOGGING_MONITORING
    default_severity = Severity.HIGH
    frameworks = [
        ref(CF.CIS, "CIS-3.2.1", "Disable SNMPv1/v2c or remove default communities and restrict hosts"),
        ref(CF.NIST_800_53, "IA-5 / SC-8", "Migrate away from cleartext community strings"),
        ref(CF.PCI_DSS, "Req 2.2.2", "Remove vendor defaults and insecure SNMPv1/v2c"),
        ref(CF.DISA_STIG, "NET-0720", "Use SNMPv3 only; disable SNMPv1/v2c"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        active_comms = [c for c in device.snmp.communities if c.status != "disable"]
        if not active_comms:
            return self.make_finding(CheckStatus.PASS, "No active SNMPv1/v2c communities configured.")

        issues: list[str] = []
        sev = Severity.HIGH
        for c in active_comms:
            if c.name.lower() in {"public", "private"}:
                issues.append(f"Default SNMP community string '{c.name}' is active")
                sev = Severity.CRITICAL
            elif c.access == "read-write":
                issues.append(f"SNMP community '{c.name}' has read-write privileges")
                sev = Severity.CRITICAL
            elif not c.hosts_restricted:
                issues.append(f"SNMPv1/v2c community '{c.name}' has no trusted client IP restriction")
            else:
                issues.append(f"Cleartext SNMPv1/v2c community '{c.name}' enabled (prefer SNMPv3)")

        cli = _remediate(
            device,
            "config system snmp community\n  purge\nend\n"
            "config system snmp user\n  edit \"snmpv3-monitor\"\n"
            "    set security-level auth-priv\n"
            "    set auth-proto sha256\n"
            "    set priv-proto aes\n  next\nend",
            "delete snmp community\n"
            "set snmp v3 usm local-engine user snmpv3-monitor authentication-sha256 authentication-password <secret>\n"
            "set snmp v3 usm local-engine user snmpv3-monitor privacy-aes128 privacy-password <secret>",
        )
        return self.make_finding(
            CheckStatus.FAIL,
            f"{len(active_comms)} active SNMPv1/v2c community(ies) detected.",
            severity=sev,
            evidence=issues,
            affected_objects=[c.name for c in active_comms],
            impact="SNMPv1/v2c transmits community strings in cleartext, allowing device enumeration or config modification.",
            remediation_cli=cli,
        )


class SnmpV3AuthPrivRule(AuditRule):
    rule_id = "NS-MON-002"
    title = "SNMPv3 Configured with Authentication & Encryption (authPriv)"
    category = RuleCategory.LOGGING_MONITORING
    default_severity = Severity.HIGH
    frameworks = [
        ref(CF.CIS, "CIS-3.2.2", "Enforce SNMPv3 authPriv with SHA-256 and AES"),
        ref(CF.NIST_800_53, "SC-8 / SC-13", "Cryptographic Authentication & Encryption for SNMPv3"),
        ref(CF.DISA_STIG, "NET-0725", "Require SNMPv3 authPriv"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        if not device.snmp.v3_users:
            return self.make_finding(CheckStatus.NA, "No SNMPv3 users configured.")

        weak = [u for u in device.snmp.v3_users if u.security_level != "auth-priv"]
        if weak:
            cli = _remediate(
                device,
                "\n".join(
                    f"config system snmp user\n  edit \"{u.name}\"\n    set security-level auth-priv\n"
                    f"    set auth-proto sha256\n    set priv-proto aes\n  next\nend"
                    for u in weak
                ),
                "\n".join(
                    f"set snmp v3 usm local-engine user {u.name} authentication-sha256 authentication-password <secret>\n"
                    f"set snmp v3 usm local-engine user {u.name} privacy-aes128 privacy-password <secret>"
                    for u in weak
                ),
            )
            return self.make_finding(
                CheckStatus.FAIL,
                f"{len(weak)} SNMPv3 user(s) do not enforce 'auth-priv'.",
                evidence=[f"User '{u.name}' security-level={u.security_level}" for u in weak],
                affected_objects=[u.name for u in weak],
                impact="SNMPv3 without authPriv exposes management polling data or allows spoofed SNMP queries.",
                remediation_cli=cli,
            )
        return self.make_finding(CheckStatus.PASS, "All SNMPv3 users enforce auth-priv security level.")


class NtpConfiguredRule(AuditRule):
    rule_id = "NS-SYS-001"
    title = "NTP Time Synchronization Configured & Authenticated"
    category = RuleCategory.SYSTEM_HARDENING
    default_severity = Severity.MEDIUM
    frameworks = [
        ref(CF.CIS, "CIS-1.2.1", "Configure authenticated NTP synchronization"),
        ref(CF.NIST_800_53, "AU-8", "Time Stamps"),
        ref(CF.PCI_DSS, "Req 10.6.1", "Synchronize critical system clocks using time-synchronization technology"),
        ref(CF.DISA_STIG, "NET-0800", "Configure authenticated NTP sources"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        if not device.ntp.enabled or not device.ntp.servers:
            cli = _remediate(
                device,
                "config system ntp\n  set ntpsync enable\n  set type custom\n"
                "  config ntpserver\n    edit 1\n      set server \"10.20.0.10\"\n      set authentication enable\n    next\n  end\nend",
                "set system ntp server 10.20.0.10 key 1\nset system ntp trusted-key 1",
            )
            return self.make_finding(
                CheckStatus.FAIL,
                "NTP time synchronization is not configured.",
                evidence=["ntp.enabled = False"],
                impact="Inaccurate timestamps break log correlation, certificate validation, and forensic timelines.",
                remediation_cli=cli,
            )
        if not device.ntp.authentication_enabled:
            cli = _remediate(
                device,
                "config system ntp\n  config ntpserver\n    edit 1\n      set authentication enable\n      set key <shared-key>\n    next\n  end\nend",
                "set system ntp authentication-key 1 type sha256 value <secret>\nset system ntp trusted-key 1",
            )
            return self.make_finding(
                CheckStatus.WARN,
                f"NTP is configured ({', '.join(device.ntp.servers)}), but cryptographic NTP authentication is disabled.",
                severity=Severity.LOW,
                evidence=[f"NTP servers: {', '.join(device.ntp.servers)} (authentication=False)"],
                impact="Unauthenticated NTP responses can be spoofed to skew system clocks and invalidate certificates or logs.",
                remediation_cli=cli,
            )
        return self.make_finding(
            CheckStatus.PASS,
            f"Authenticated NTP configured ({', '.join(device.ntp.servers)}).",
        )


class RoutingAuthRule(AuditRule):
    rule_id = "NS-RTE-001"
    title = "Dynamic Routing Protocol Authentication (BGP / OSPF)"
    category = RuleCategory.ROUTING
    default_severity = Severity.HIGH
    frameworks = [
        ref(CF.CIS, "CIS-4.1.1", "Authenticate BGP and OSPF routing peers"),
        ref(CF.NIST_800_53, "SC-8 / SC-23", "Routing Protocol Integrity"),
        ref(CF.DISA_STIG, "NET-0900", "Configure cryptographic authentication on all routing neighbors"),
    ]

    def evaluate(self, device: DeviceConfig) -> Finding:
        r = device.routing
        if not r.bgp_enabled and not r.ospf_enabled:
            return self.make_finding(CheckStatus.NA, "Neither BGP nor OSPF dynamic routing is configured.")

        unauth: list[str] = []
        if r.bgp_neighbors_unauthenticated:
            unauth.extend([f"BGP neighbor {n}" for n in r.bgp_neighbors_unauthenticated])
        if r.ospf_areas_unauthenticated:
            unauth.extend([f"OSPF {a}" for a in r.ospf_areas_unauthenticated])

        if unauth:
            cli = _remediate(
                device,
                "config router bgp\n  config neighbor\n    edit \"<neighbor-ip>\"\n      set password <strong-secret>\n    next\n  end\nend",
                "set protocols bgp group <group> neighbor <ip> authentication-key <strong-secret>\n"
                "set protocols ospf area 0.0.0.0 interface <iface> authentication md5 1 key <strong-secret>",
            )
            return self.make_finding(
                CheckStatus.FAIL,
                f"{len(unauth)} dynamic routing neighbor/interface(s) lack authentication.",
                evidence=unauth,
                affected_objects=unauth,
                impact="Unauthenticated routing sessions allow route injection, traffic hijacking, or DoS via spoofed packets.",
                remediation_cli=cli,
            )
        return self.make_finding(CheckStatus.PASS, "All configured BGP/OSPF peers enforce authentication.")


def get_hardening_rules() -> list[AuditRule]:
    """Return all registered device hardening and baseline rules."""
    return [
        TelnetDisabledRule(),
        HttpManagementDisabledRule(),
        UntrustedInterfaceManagementRule(),
        AdminIdleTimeoutRule(),
        LoginBannerRule(),
        InsecureAuxiliaryServicesRule(),
        PasswordPolicyRule(),
        LoginLockoutRule(),
        AdminTrusthostAndRootRule(),
        AdminMfaOrKeyRule(),
        WeakTlsCryptoRule(),
        SshHardeningRule(),
        RemoteSyslogRule(),
        SyslogEncryptionRule(),
        LocalAndCommandLoggingRule(),
        SnmpLegacySecurityRule(),
        SnmpV3AuthPrivRule(),
        NtpConfiguredRule(),
        RoutingAuthRule(),
    ]

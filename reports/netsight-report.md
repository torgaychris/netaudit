# NetSight Security & Compliance Audit Report

- **Generated:** 2026-11-18 16:21:03 UTC
- **Tool Version:** NetSight v0.1.0
- **Devices Audited:** 3
- **Average Risk Score:** 58.5 / 100
- **Total Failed/Warned Checks:** 70
- **Total Passed Checks:** 32

---

## Device: `CORP-FGT-EDGE-01` (FG200F)

| Attribute | Value |
|---|---|
| Vendor / Format | `fortios` (`fortios`) |
| OS Version | `7.2.5` |
| Source File | `samples/fortigate_corp_fw.conf` |
| Risk Score / Rating | **85.3 / 100** (Grade **F**) |
| Findings (Fail / Warn / Pass) | 43 FAIL / 4 WARN / 9 PASS |

### Severity Breakdown (Failures & Warnings)

| CRITICAL | HIGH | MEDIUM | LOW | INFO |
|:---:|:---:|:---:|:---:|:---:|
| 5 | 17 | 20 | 5 | 0 |

### Compliance Framework Scorecards

| Framework | Compliance % | Passed | Failed | Warned | N/A |
|---|---:|---:|---:|---:|---:|
| CIS Benchmark | **15.1%** | 8 | 42 | 3 | 3 |
| NIST SP 800-53 | **14.8%** | 8 | 43 | 3 | 3 |
| PCI DSS v4.0 | **16.7%** | 6 | 28 | 2 | 0 |
| DISA STIG | **13.0%** | 3 | 19 | 1 | 1 |

### Firewall Policy Logic Summary

- **Total Policies:** 5 (4 enabled, 1 disabled)
- **Shadowed Policies:** 1
- **Redundant Policies:** 0
- **Overly Permissive (any/any/ALL):** 1
- **High-Risk / Cleartext Services Allowed:** 1
- **Unlogged Policies:** 1
- **Missing IPS/UTM Profiles:** 3

### Findings & Remediation

#### [FAIL][CRITICAL] NS-FGT-601 — SSL-VPN Enforces TLS 1.2+, High Ciphers, & Source Restrictions

- **Category:** Cryptography & Transport
- **Summary:** ssl-min-proto-ver is 'tls1-1' (must be tls1-2 or tls1-3); Legacy TLS 1.0 or TLS 1.1 not explicitly disabled on SSL-VPN; SSL-VPN cipher algorithm is 'medium' instead of 'high'
- **Impact:** Weak TLS protocols or ciphers on SSL-VPN expose remote access sessions to downgrade/BEAST/Sweet32 attacks.
- **Compliance Mapping:** CIS Benchmark (CIS-6.1.1), NIST SP 800-53 (SC-8 / SC-13), PCI DSS v4.0 (Req 4.2.1), DISA STIG (NET-0620)
- **Evidence:**
  - `ssl-min-proto-ver is 'tls1-1' (must be tls1-2 or tls1-3)`
  - `Legacy TLS 1.0 or TLS 1.1 not explicitly disabled on SSL-VPN`
  - `SSL-VPN cipher algorithm is 'medium' instead of 'high'`
- **Remediation CLI:**
```text
config vpn ssl settings
  set ssl-min-proto-ver tls1-2
  set tlsv1-0 disable
  set tlsv1-1 disable
  set algorithm high
end
```

#### [FAIL][CRITICAL] NS-FW-002 — No Overly Permissive 'Any-Source / Any-Destination / All-Services' Allow Policies

- **Category:** Firewall & ACL Logic
- **Summary:** 1 enabled allow policy(ies) permit ANY source to ANY destination on ALL services.
- **Impact:** Completely bypasses firewall segmentation and allows unrestricted lateral movement or internet exposure.
- **Compliance Mapping:** CIS Benchmark (CIS-5.1.2), NIST SP 800-53 (AC-4 / SC-7), PCI DSS v4.0 (Req 1.3.1), DISA STIG (NET-1010)
- **Evidence:**
  - `Policy 4 (Temp-Any-Any-Allow): ['trust'] -> ['untrust'] | src=['all'] dst=['all'] svc=['ALL']`
- **Remediation CLI:**
```text
config firewall policy
  edit 4
    # Restrict srcaddr, dstaddr, and service to least-privilege objects, or disable:
    set status disable
  next
end
```

#### [FAIL][CRITICAL] NS-MGMT-001 — Insecure Telnet Management Protocol Disabled

- **Category:** Management Plane
- **Summary:** Telnet management access is enabled (wan1).
- **Impact:** Telnet transmits administrative credentials and session traffic in cleartext, allowing credential interception.
- **Compliance Mapping:** CIS Benchmark (CIS-2.1.1), NIST SP 800-53 (IA-5 / SC-8), PCI DSS v4.0 (Req 2.2.7), DISA STIG (NET-0400)
- **Evidence:**
  - `Telnet enabled on: wan1`
- **Remediation CLI:**
```text
config system interface
  edit "wan1"
    unset allowaccess
    set allowaccess https ssh ping
  next
end
```

#### [FAIL][CRITICAL] NS-MGMT-003 — Management Services Restricted from Untrusted/WAN Interfaces

- **Category:** Management Plane
- **Summary:** Administrative management services exposed on 1 untrusted/WAN interface(s).
- **Impact:** Exposing SSH/HTTPS/SNMP on WAN or untrusted zones increases attack surface for brute-force and zero-day exploits.
- **Compliance Mapping:** CIS Benchmark (CIS-2.1.3), NIST SP 800-53 (AC-3 / SC-7), PCI DSS v4.0 (Req 1.3.1), DISA STIG (NET-0420)
- **Evidence:**
  - `wan1 (zone=untrust): allowaccess=https,http,ssh,telnet`
- **Remediation CLI:**
```text
config system interface
  edit "wan1"
    unset allowaccess
  next
end
```

#### [FAIL][CRITICAL] NS-MON-001 — Insecure SNMPv1/v2c Communities Disabled or Strictly Restricted

- **Category:** Logging & Monitoring
- **Summary:** 1 active SNMPv1/v2c community(ies) detected.
- **Impact:** SNMPv1/v2c transmits community strings in cleartext, allowing device enumeration or config modification.
- **Compliance Mapping:** CIS Benchmark (CIS-3.2.1), NIST SP 800-53 (IA-5 / SC-8), PCI DSS v4.0 (Req 2.2.2), DISA STIG (NET-0720)
- **Evidence:**
  - `Default SNMP community string 'public' is active`
- **Remediation CLI:**
```text
config system snmp community
  purge
end
config system snmp user
  edit "snmpv3-monitor"
    set security-level auth-priv
    set auth-proto sha256
    set priv-proto aes
  next
end
```

#### [FAIL][HIGH] NS-AUTH-001 — Strong Administrator Password Complexity & Length Policy

- **Category:** Authentication & Access
- **Summary:** Password policy does not meet complexity and length requirements.
- **Impact:** Weak administrator passwords are susceptible to brute-force and dictionary attacks.
- **Compliance Mapping:** CIS Benchmark (CIS-2.4.1), NIST SP 800-53 (IA-5), PCI DSS v4.0 (Req 8.3.6), DISA STIG (NET-0500)
- **Evidence:**
  - `Password complexity policy is disabled or not configured`
  - `Minimum password length is 8 (recommended >= 12)`
  - `Not all character classes (upper, lower, number, symbol) are required`
- **Remediation CLI:**
```text
config system password-policy
  set status enable
  set apply-to admin-password ipsec-preshared-key
  set minimum-length 14
  set min-upper-case-letter 1
  set min-lower-case-letter 1
  set min-number 1
  set min-non-alphanumeric 1
  set expire-status enable
  set expire-day 90
end
```

#### [FAIL][HIGH] NS-AUTH-003 — Administrative Access Restricted by Trusted Hosts / Root Login Denied

- **Category:** Authentication & Access
- **Summary:** 1 FortiGate admin account(s) lack trusted host IP restrictions.
- **Impact:** Anyone who obtains credentials or reaches a management interface can attempt admin login from any IP.
- **Compliance Mapping:** CIS Benchmark (CIS-2.4.3), NIST SP 800-53 (AC-6 / AC-17), PCI DSS v4.0 (Req 8.2.2), DISA STIG (NET-0520)
- **Evidence:**
  - `Unrestricted admin user: admin`
- **Remediation CLI:**
```text
config system admin
  edit "admin"
    set trusthost1 10.10.0.0 255.255.255.0
  next
end
```

#### [FAIL][HIGH] NS-CRYPTO-001 — Strong Cryptography & Modern TLS Versions Enforced

- **Category:** Cryptography & Transport
- **Summary:** Weak TLS versions permitted: tlsv1-0, tlsv1-1; Global 'strong-crypto' is disabled or unset
- **Impact:** Deprecated TLS protocols and weak cipher suites expose management traffic to downgrade and decryption attacks.
- **Compliance Mapping:** CIS Benchmark (CIS-2.5.1), NIST SP 800-53 (SC-13), PCI DSS v4.0 (Req 4.2.1), DISA STIG (NET-0600)
- **Evidence:**
  - `Weak TLS versions permitted: tlsv1-0, tlsv1-1`
  - `Global 'strong-crypto' is disabled or unset`
- **Remediation CLI:**
```text
config system global
  set strong-crypto enable
  set admin-https-ssl-versions tlsv1-2 tlsv1-3
end
```

#### [FAIL][HIGH] NS-FGT-102 — Intra-Zone Traffic Denied by Default on Security Zones

- **Category:** Firewall & ACL Logic
- **Summary:** 3 security zone(s) allow unrestricted intra-zone traffic.
- **Impact:** Interfaces within the same zone can communicate without explicit firewall policy inspection.
- **Compliance Mapping:** CIS Benchmark (CIS-1.2), NIST SP 800-53 (SC-7 / AC-4), PCI DSS v4.0 (Req 1.2.1)
- **Evidence:**
  - `Zone 'untrust' intrazone=allow`
  - `Zone 'trust' intrazone=allow`
  - `Zone 'dmz' intrazone=allow`
- **Remediation CLI:**
```text
config system zone
  edit "untrust"
    set intrazone deny
  next
end
config system zone
  edit "trust"
    set intrazone deny
  next
end
config system zone
  edit "dmz"
    set intrazone deny
  next
end
```

#### [FAIL][HIGH] NS-FGT-208 — Default 'admin' Account Renamed or Removed

- **Category:** Authentication & Access
- **Summary:** Factory-default 'admin' super-user account is present in configuration.
- **Impact:** Attackers and automated credential-stuffing bots always target the default 'admin' username.
- **Compliance Mapping:** CIS Benchmark (CIS-2.4.1), NIST SP 800-53 (IA-2 / AC-6), PCI DSS v4.0 (Req 2.2.2), DISA STIG (NET-0530)
- **Evidence:**
  - `config system admin contains edit "admin"`
- **Remediation CLI:**
```text
config system admin
  edit "fw-secadmin"
    set accprofile "super_admin"
    set trusthost1 10.10.10.0 255.255.255.0
    set two-factor fortitoken
    set password <strong-password>
  next
  delete "admin"
end
```

#### [FAIL][HIGH] NS-FGT-211 — High Availability (HA) Cluster Heartbeat Encrypted & Monitored

- **Category:** System Hardening
- **Summary:** HA heartbeat encryption is disabled; HA cluster group password is not configured; No monitored traffic interfaces configured for HA failover
- **Impact:** Unencrypted HA heartbeat leaks session/sync state; missing interface monitoring prevents failover.
- **Compliance Mapping:** CIS Benchmark (CIS-2.5.1), NIST SP 800-53 (SC-8 / CP-10)
- **Evidence:**
  - `HA heartbeat encryption is disabled`
  - `HA cluster group password is not configured`
  - `No monitored traffic interfaces configured for HA failover`
- **Remediation CLI:**
```text
config system ha
  set encryption enable
  set password <strong-ha-secret>
  set hbdev "ha1" 50 "ha2" 50
  set monitor "wan1" "port1"
end
```

#### [FAIL][HIGH] NS-FGT-303 — Firewall Allow Policies Restrict Services (Avoid 'ALL' Service)

- **Category:** Firewall & ACL Logic
- **Summary:** 2 enabled allow policy(ies) specify 'service ALL'.
- **Impact:** Permitting all TCP/UDP/ICMP ports enables lateral movement, tunneling, and unauthorized services.
- **Compliance Mapping:** CIS Benchmark (CIS-3.5), NIST SP 800-53 (CM-7 / SC-7), PCI DSS v4.0 (Req 1.3.1)
- **Evidence:**
  - `Policy 2 (Allow-Corp-Broad-Access): ['trust']->['dmz'] uses service ALL`
  - `Policy 4 (Temp-Any-Any-Allow): ['trust']->['untrust'] uses service ALL`
- **Remediation CLI:**
```text
config firewall policy
  edit 2
    set service "HTTPS" "DNS"  # Replace ALL with required services
  next
end
config firewall policy
  edit 4
    set service "HTTPS" "DNS"  # Replace ALL with required services
  next
end
```

#### [FAIL][HIGH] NS-FGT-401 — Antivirus Security Profile Configured & Applied to Boundary Policies

- **Category:** Firewall & ACL Logic
- **Summary:** 3 boundary allow policy(ies) lack an Antivirus profile.
- **Impact:** Malicious payloads downloaded or uploaded across perimeter policies are not scanned.
- **Compliance Mapping:** CIS Benchmark (CIS-4.1.1), NIST SP 800-53 (SI-3), PCI DSS v4.0 (Req 5.2)
- **Evidence:**
  - `Policy 1 (Allow-DMZ-Web-HTTPS) missing av-profile`
  - `Policy 2 (Allow-Corp-Broad-Access) missing av-profile`
  - `Policy 4 (Temp-Any-Any-Allow) missing av-profile`
- **Remediation CLI:**
```text
config firewall policy
  edit 1
    set utm-status enable
    set av-profile "default"
  next
end
config firewall policy
  edit 2
    set utm-status enable
    set av-profile "default"
  next
end
config firewall policy
  edit 4
    set utm-status enable
    set av-profile "default"
  next
end
```

#### [FAIL][HIGH] NS-FGT-403 — IPS Sensor Configured with Botnet C&C Blocking & Applied

- **Category:** Firewall & ACL Logic
- **Summary:** IPS sensor 'CORP-IPS' does not block botnet C&C connections; 3 boundary allow policy(ies) missing ips-sensor (1, 2, 4)
- **Impact:** Exploit attempts and botnet command-and-control callbacks are not blocked.
- **Compliance Mapping:** CIS Benchmark (CIS-4.2.1), NIST SP 800-53 (SI-4), PCI DSS v4.0 (Req 11.4)
- **Evidence:**
  - `IPS sensor 'CORP-IPS' does not block botnet C&C connections`
  - `3 boundary allow policy(ies) missing ips-sensor (1, 2, 4)`
- **Remediation CLI:**
```text
config ips sensor
  edit "CIS-IPS-SENSOR"
    set scan-botnet-connections block
  next
end
```

#### [FAIL][HIGH] NS-FGT-602 — IPsec VPN Enforces IKEv2, Strong Crypto, DH >= 14, & PFS

- **Category:** Cryptography & Transport
- **Summary:** 6 weak IPsec VPN cryptographic setting(s) detected.
- **Impact:** Weak DES/3DES/MD5/SHA1/DH<14 or disabled PFS compromises IPsec tunnel confidentiality.
- **Compliance Mapping:** CIS Benchmark (CIS-6.2.1), NIST SP 800-53 (SC-8 / SC-13), DISA STIG (NET-0630)
- **Evidence:**
  - `Phase1 'PARTNER-TUNNEL' uses IKEv1 (prefer IKEv2)`
  - `Phase1 'PARTNER-TUNNEL' uses weak proposal '3des-sha1'`
  - `Phase1 'PARTNER-TUNNEL' uses weak proposal 'aes128-sha1'`
  - `Phase1 'PARTNER-TUNNEL' uses weak DH group 5 (< 14)`
  - `Phase2 'PARTNER-TUNNEL-P2' has Perfect Forward Secrecy (PFS) disabled`
  - `Phase2 'PARTNER-TUNNEL-P2' uses weak proposal '3des-sha1'`
- **Remediation CLI:**
```text
config vpn ipsec phase1-interface
  edit "<tunnel-name>"
    set ike-version 2
    set proposal aes256gcm-prfsha384 aes256-sha256
    set dhgrp 19 14
  next
end
config vpn ipsec phase2-interface
  edit "<tunnel-p2>"
    set pfs enable
    set dhgrp 19 14
    set proposal aes256gcm aes256-sha256
  next
end
```

#### [FAIL][HIGH] NS-FGT-704 — FortiGuard Scheduled Signature & Engine Updates Enabled

- **Category:** System Hardening
- **Summary:** FortiGuard automatic scheduled updates are explicitly disabled.
- **Impact:** AV/IPS/WebFilter signatures become stale, leaving the firewall blind to new threats.
- **Compliance Mapping:** CIS Benchmark (CIS-7.3.1), NIST SP 800-53 (SI-2 / SI-3), PCI DSS v4.0 (Req 5.3.1)
- **Evidence:**
  - `system autoupdate schedule status = disable`
- **Remediation CLI:**
```text
config system autoupdate schedule
  set status enable
  set frequency automatic
end
```

#### [FAIL][HIGH] NS-FW-003 — No Shadowed Firewall Policies (Conflicting Preceding Rules)

- **Category:** Firewall & ACL Logic
- **Summary:** 1 firewall policy(ies) are completely shadowed by earlier policies with a conflicting action.
- **Impact:** Shadowed deny rules never execute (allowing unintended traffic), while shadowed allow rules cause unexpected outages.
- **Compliance Mapping:** CIS Benchmark (CIS-5.2.1), NIST SP 800-53 (CA-7 / SC-7), PCI DSS v4.0 (Req 1.1.2)
- **Evidence:**
  - `Policy 3 (Block-Workstations-To-DMZ-Web, action=deny) is shadowed by earlier policy 2 (Allow-Corp-Broad-Access, action=allow)`
- **Remediation CLI:**
```text
# Reorder policy 3 above 2 or remove dead policy 3
config firewall policy
  edit 3
    # Restrict srcaddr, dstaddr, and service to least-privilege objects, or disable:
    set status disable
  next
end
```

#### [FAIL][HIGH] NS-FW-005 — No Cleartext or High-Risk Services Permitted Across Security Zones

- **Category:** Firewall & ACL Logic
- **Summary:** 1 allow policy(ies) permit high-risk or cleartext services (e.g., Telnet, FTP, HTTP, SMB, RDP, DB ports).
- **Impact:** Permitting cleartext or direct administrative/database ports across zones enables sniffing, brute-force, and ransomware propagation.
- **Compliance Mapping:** CIS Benchmark (CIS-5.1.3), NIST SP 800-53 (CM-7 / SC-8), PCI DSS v4.0 (Req 1.3 / 2.2.7), DISA STIG (NET-1020)
- **Evidence:**
  - `Policy 1 (Allow-DMZ-Web-HTTPS, ['untrust']->['dmz']): HTTP (port 80): Unencrypted web traffic`
- **Remediation CLI:**
```text
config firewall policy
  edit 1
    # Restrict srcaddr, dstaddr, and service to least-privilege objects, or disable:
    set status disable
  next
end
```

#### [FAIL][HIGH] NS-FW-006 — Untrusted / Boundary Allow Policies Use Specific Source & Destination Subnets

- **Category:** Firewall & ACL Logic
- **Summary:** 1 boundary policy(ies) touching untrusted zones use 'all'/'any' source or destination.
- **Impact:** Overly broad address objects on perimeter rules violate least-privilege segmentation.
- **Compliance Mapping:** NIST SP 800-53 (SC-7), PCI DSS v4.0 (Req 1.3.1)
- **Evidence:**
  - `Policy 1 (Allow-DMZ-Web-HTTPS): ['untrust']->['dmz'] src=['all'] dst=['DMZ_WEB_SRV'] svc=['HTTPS', 'HTTP']`
- **Remediation CLI:**
```text
config firewall policy
  edit 1
    # Restrict srcaddr, dstaddr, and service to least-privilege objects, or disable:
    set status disable
  next
end
```

#### [FAIL][HIGH] NS-MGMT-002 — Cleartext HTTP Web Management Disabled

- **Category:** Management Plane
- **Summary:** Cleartext HTTP web management is enabled (wan1).
- **Impact:** Administrative sessions and passwords over HTTP can be sniffed or hijacked via MitM attacks.
- **Compliance Mapping:** CIS Benchmark (CIS-2.1.2), NIST SP 800-53 (SC-8), PCI DSS v4.0 (Req 2.2.7), DISA STIG (NET-0410)
- **Evidence:**
  - `HTTP enabled on: wan1`
- **Remediation CLI:**
```text
config system interface
  edit "wan1"
    # Remove 'http' from allowaccess
    set allowaccess ping https ssh telnet
  next
end
```

#### [FAIL][HIGH] NS-MGMT-006 — Insecure Auxiliary Services (FTP / USB Auto-Install) Disabled

- **Category:** System Hardening
- **Summary:** USB auto-install-config / auto-install-image is enabled
- **Impact:** Cleartext file transfer or unauthenticated USB/console loading enables config tampering or credential theft.
- **Compliance Mapping:** CIS Benchmark (CIS-2.3.1), NIST SP 800-53 (CM-7), DISA STIG (NET-0450)
- **Evidence:**
  - `USB auto-install-config / auto-install-image is enabled`
- **Remediation CLI:**
```text
config system auto-install
  set auto-install-config disable
  set auto-install-image disable
end
```

#### [FAIL][HIGH] NS-RTE-001 — Dynamic Routing Protocol Authentication (BGP / OSPF)

- **Category:** Routing Security
- **Summary:** 1 dynamic routing neighbor/interface(s) lack authentication.
- **Impact:** Unauthenticated routing sessions allow route injection, traffic hijacking, or DoS via spoofed packets.
- **Compliance Mapping:** CIS Benchmark (CIS-4.1.1), NIST SP 800-53 (SC-8 / SC-23), DISA STIG (NET-0900)
- **Evidence:**
  - `BGP neighbor 203.0.113.1`
- **Remediation CLI:**
```text
config router bgp
  config neighbor
    edit "<neighbor-ip>"
      set password <strong-secret>
    next
  end
end
```

#### [FAIL][MEDIUM] NS-AUTH-002 — Administrative Account Brute-Force Lockout Configured

- **Category:** Authentication & Access
- **Summary:** Login lockout threshold is unset (recommended <= 5 attempts).
- **Impact:** Attackers can perform unlimited online password guessing against administrative accounts.
- **Compliance Mapping:** CIS Benchmark (CIS-2.4.2), NIST SP 800-53 (AC-7), PCI DSS v4.0 (Req 8.3.4), DISA STIG (NET-0510)
- **Evidence:**
  - `lockout_threshold = None`
- **Remediation CLI:**
```text
config system global
  set admin-lockout-threshold 3
  set admin-lockout-duration 300
end
```

#### [FAIL][MEDIUM] NS-AUTH-004 — Multi-Factor Authentication (2FA) or SSH Key Authentication for Admins

- **Category:** Authentication & Access
- **Summary:** 1 admin account(s) rely solely on static passwords without 2FA or SSH keys.
- **Impact:** Compromise of a single static password grants full administrative control.
- **Compliance Mapping:** CIS Benchmark (CIS-2.4.4), NIST SP 800-53 (IA-2(1)), PCI DSS v4.0 (Req 8.4.2)
- **Evidence:**
  - `Password-only admin: admin`
- **Remediation CLI:**
```text
config system admin
  edit "admin"
    set two-factor fortitoken
  next
end
```

#### [FAIL][MEDIUM] NS-FGT-103 — Strict Reverse Path Forwarding (Anti-Spoofing) Enabled

- **Category:** Routing Security
- **Summary:** Strict source check (strict-src-check) is disabled or unset.
- **Impact:** Disabled strict RPF allows asymmetric or IP-spoofed packets to traverse interfaces.
- **Compliance Mapping:** CIS Benchmark (CIS-1.4), NIST SP 800-53 (SC-7), DISA STIG (NET-0310)
- **Evidence:**
  - `strict-src-check = None`
- **Remediation CLI:**
```text
config system settings
  set strict-src-check enable
end
```

#### [FAIL][MEDIUM] NS-FGT-205 — Global IPS Fail-Open Disabled (Fail-Closed Protection)

- **Category:** System Hardening
- **Summary:** IPS global fail-open is 'enable' instead of 'disable'.
- **Impact:** Under IPS socket buffer exhaustion, traffic bypasses IPS inspection uninspected.
- **Compliance Mapping:** CIS Benchmark (CIS-2.1.9), NIST SP 800-53 (SC-7 / SI-4), DISA STIG (NET-0650)
- **Evidence:**
  - `ips global fail-open = enable`
- **Remediation CLI:**
```text
config ips global
  set fail-open disable
end
```

#### [FAIL][MEDIUM] NS-FGT-206 — Administrator Password Expiration Policy Enabled (<= 90 Days)

- **Category:** Authentication & Access
- **Summary:** Password expiration is disabled/unset.
- **Impact:** Stale administrative passwords remain valid indefinitely if silently compromised.
- **Compliance Mapping:** CIS Benchmark (CIS-2.2.3), NIST SP 800-53 (IA-5(1)), PCI DSS v4.0 (Req 8.3.9)
- **Evidence:**
  - `expire_days = None`
- **Remediation CLI:**
```text
config system password-policy
  set status enable
  set expire-status enable
  set expire-day 90
end
```

#### [FAIL][MEDIUM] NS-FGT-210 — Centralized Remote Authentication (RADIUS / LDAP / TACACS+) Configured

- **Category:** Authentication & Access
- **Summary:** No remote RADIUS, LDAP, or TACACS+ authentication servers configured.
- **Impact:** Relying only on local accounts prevents centralized offboarding, MFA policy enforcement, and auditability.
- **Compliance Mapping:** CIS Benchmark (CIS-2.4.5), NIST SP 800-53 (IA-2 / AC-2), PCI DSS v4.0 (Req 8.2)
- **Evidence:**
  - `user radius / user ldap / user tacacs+ = empty`
- **Remediation CLI:**
```text
config user tacacs+
  edit "CORP-ISE-TACACS"
    set server "10.10.10.40"
    set key <shared-secret>
    set authen-type chap
  next
end
```

#### [FAIL][MEDIUM] NS-FGT-301 — DoS / Anomaly Protection Policies Configured

- **Category:** Firewall & ACL Logic
- **Summary:** No firewall DoS/anomaly policies are configured.
- **Impact:** Perimeter interfaces lack SYN flood, port scan, and session flood rate-limiting.
- **Compliance Mapping:** CIS Benchmark (CIS-3.3), NIST SP 800-53 (SC-5), DISA STIG (NET-1040)
- **Evidence:**
  - `config firewall DoS-policy = 0 entries`
- **Remediation CLI:**
```text
config firewall DoS-policy
  edit 1
    set interface "wan1"
    set srcaddr "all"
    set dstaddr "all"
    set service "ALL"
    config anomaly
      edit "tcp_syn_flood"
        set status enable
        set action block
      next
    end
  next
end
```

#### [FAIL][MEDIUM] NS-FGT-302 — Local-In Policies Configured to Harden Device Control Plane

- **Category:** Management Plane
- **Summary:** No explicit 'config firewall local-in-policy' rules configured.
- **Impact:** Management/control-plane traffic (IKE, BGP, SSL-VPN, GUI) lacks granular local-in ACL filtering.
- **Compliance Mapping:** CIS Benchmark (CIS-3.4), NIST SP 800-53 (SC-7 / AC-4)
- **Evidence:**
  - `config firewall local-in-policy = 0 entries`
- **Remediation CLI:**
```text
config firewall local-in-policy
  edit 1
    set intf "wan1"
    set srcaddr "TRUSTED_MGMT_NETS"
    set dstaddr "all"
    set action accept
    set service "HTTPS" "SSH"
    set schedule "always"
  next
  edit 2
    set intf "wan1"
    set srcaddr "all"
    set dstaddr "all"
    set action deny
    set service "ALL"
    set schedule "always"
  next
end
```

#### [FAIL][MEDIUM] NS-FGT-402 — Antivirus Outbreak Prevention & External Malware Blocklist Enabled

- **Category:** System Hardening
- **Summary:** 1 Antivirus profile(s) do not enable outbreak-prevention blocking.
- **Impact:** Relies solely on local signatures without real-time FortiGuard outbreak intelligence.
- **Compliance Mapping:** CIS Benchmark (CIS-4.1.2), NIST SP 800-53 (SI-3)
- **Evidence:**
  - `AV profile 'CORP-AV' outbreak-prevention=disable`
- **Remediation CLI:**
```text
config antivirus profile
  edit "CORP-AV"
    set outbreak-prevention block
  next
end
```

#### [FAIL][MEDIUM] NS-FGT-404 — Web Filter Profile Applied to Outbound Internet Policies

- **Category:** Firewall & ACL Logic
- **Summary:** 3 outbound policy(ies) lack a Web Filter profile.
- **Impact:** Users can reach phishing, malware distribution, and command-and-control URLs uninspected.
- **Compliance Mapping:** CIS Benchmark (CIS-4.3.1), NIST SP 800-53 (SC-7 / SI-3)
- **Evidence:**
  - `Outbound policy 1 (Allow-DMZ-Web-HTTPS) missing webfilter-profile`
  - `Outbound policy 2 (Allow-Corp-Broad-Access) missing webfilter-profile`
  - `Outbound policy 4 (Temp-Any-Any-Allow) missing webfilter-profile`
- **Remediation CLI:**
```text
config firewall policy
  edit 1
    set utm-status enable
    set webfilter-profile "default"
  next
end
config firewall policy
  edit 2
    set utm-status enable
    set webfilter-profile "default"
  next
end
config firewall policy
  edit 4
    set utm-status enable
    set webfilter-profile "default"
  next
end
```

#### [FAIL][MEDIUM] NS-FGT-405 — DNS Filter Profile with Botnet C&C Blocking Configured & Applied

- **Category:** Firewall & ACL Logic
- **Summary:** No DNS Filter profiles configured.
- **Impact:** DNS tunneling, DGA malware domains, and phishing lookups are not blocked at the DNS layer.
- **Compliance Mapping:** CIS Benchmark (CIS-4.4.1), NIST SP 800-53 (SC-20 / SI-4)
- **Evidence:**
  - `config dnsfilter profile = empty`
- **Remediation CLI:**
```text
config dnsfilter profile
  edit "CIS-DNS-FILTER"
    set block-botnet enable
  next
end
```

#### [FAIL][MEDIUM] NS-FGT-406 — Application Control Profile Applied to Boundary Policies

- **Category:** Firewall & ACL Logic
- **Summary:** 3 boundary allow policy(ies) lack an Application Control profile.
- **Impact:** Evasive tunnels, anonymizer proxies, and unauthorized SaaS apps can traverse allowed ports.
- **Compliance Mapping:** CIS Benchmark (CIS-4.5.1), NIST SP 800-53 (CM-7 / AC-4)
- **Evidence:**
  - `Policy 1 (Allow-DMZ-Web-HTTPS) missing application-list`
  - `Policy 2 (Allow-Corp-Broad-Access) missing application-list`
  - `Policy 4 (Temp-Any-Any-Allow) missing application-list`
- **Remediation CLI:**
```text
config firewall policy
  edit 1
    set utm-status enable
    set application-list "default"
  next
end
config firewall policy
  edit 2
    set utm-status enable
    set application-list "default"
  next
end
config firewall policy
  edit 4
    set utm-status enable
    set application-list "default"
  next
end
```

#### [FAIL][MEDIUM] NS-FGT-407 — SSL/SSH Inspection Profile Applied to UTM Firewall Policies

- **Category:** Cryptography & Transport
- **Summary:** No boundary policies enforce UTM with SSL/SSH inspection.
- **Impact:** TLS-encrypted malware and C2 channels pass without certificate or payload inspection.
- **Compliance Mapping:** CIS Benchmark (CIS-4.6.1), NIST SP 800-53 (SC-7 / SI-4)
- **Evidence:**
  - `Policy 1 (Allow-DMZ-Web-HTTPS) lacks UTM and ssl-ssh-profile`
  - `Policy 2 (Allow-Corp-Broad-Access) lacks UTM and ssl-ssh-profile`
  - `Policy 4 (Temp-Any-Any-Allow) lacks UTM and ssl-ssh-profile`
- **Remediation CLI:**
```text
config firewall policy
  edit <policy-id>
    set ssl-ssh-profile "certificate-inspection"
  next
end
```

#### [FAIL][MEDIUM] NS-FGT-701 — Security Event Filter & Local-In/Implicit Policy Logging Enabled

- **Category:** Logging & Monitoring
- **Summary:** log eventfilter 'system' is not explicitly enabled; log eventfilter 'user' is not explicitly enabled; log eventfilter 'vpn' is not explicitly enabled; log setting 'fwpolicy-implicit-log' is not enabled; log setting 'local-in-allow' / 'local-in-deny-unicast' not enabled
- **Impact:** Implicit deny drops, local-in probes, and system/user events may go unrecorded.
- **Compliance Mapping:** CIS Benchmark (CIS-7.1.1), NIST SP 800-53 (AU-2 / AU-3 / AU-12), PCI DSS v4.0 (Req 10.2)
- **Evidence:**
  - `log eventfilter 'system' is not explicitly enabled`
  - `log eventfilter 'user' is not explicitly enabled`
  - `log eventfilter 'vpn' is not explicitly enabled`
  - `log setting 'fwpolicy-implicit-log' is not enabled`
  - `log setting 'local-in-allow' / 'local-in-deny-unicast' not enabled`
- **Remediation CLI:**
```text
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
  set local-in-deny-broadcast enable
end
```

#### [FAIL][MEDIUM] NS-FGT-702 — Firewall Policies Log All Traffic ('logtraffic all')

- **Category:** Logging & Monitoring
- **Summary:** 1 active policy(ies) do not enforce 'logtraffic all' (found utm/disable).
- **Impact:** Policies set to 'utm' or 'disable' omit allowed session logs needed for forensics.
- **Compliance Mapping:** CIS Benchmark (CIS-7.1.2), NIST SP 800-53 (AU-2 / AU-12), PCI DSS v4.0 (Req 10.2.1)
- **Evidence:**
  - `Policy 2 (Allow-Corp-Broad-Access) logtraffic=disable`
- **Remediation CLI:**
```text
config firewall policy
  edit 2
    set logtraffic all
  next
end
```

#### [FAIL][MEDIUM] NS-FGT-703 — FortiAnalyzer Log Transmission Encrypted (enc-algorithm high)

- **Category:** Logging & Monitoring
- **Summary:** FortiAnalyzer enc-algorithm is 'low' instead of 'high'.
- **Impact:** Weak or disabled encryption exposes sensitive firewall telemetry in transit.
- **Compliance Mapping:** CIS Benchmark (CIS-7.2.1), NIST SP 800-53 (AU-9 / SC-8)
- **Evidence:**
  - `fortianalyzer enc-algorithm = low`
- **Remediation CLI:**
```text
config log fortianalyzer setting
  set enc-algorithm high
  set reliable enable
end
```

#### [FAIL][MEDIUM] NS-FW-007 — Traffic Logging Enabled on All Active Firewall Policies

- **Category:** Firewall & ACL Logic
- **Summary:** 1 active firewall policy(ies) do not have traffic logging enabled.
- **Impact:** Without policy logging, security teams cannot investigate traffic flows or detect unauthorized access.
- **Compliance Mapping:** CIS Benchmark (CIS-5.3.1), NIST SP 800-53 (AU-2 / AU-12), PCI DSS v4.0 (Req 10.2.1)
- **Evidence:**
  - `Unlogged policy: 2 (Allow-Corp-Broad-Access, action=allow)`
- **Remediation CLI:**
```text
config firewall policy
  edit 2
    set logtraffic all
  next
end
```

#### [FAIL][MEDIUM] NS-FW-008 — IPS / Threat Inspection Profiles Applied to Boundary Allow Policies

- **Category:** Firewall & ACL Logic
- **Summary:** 3 allow policy(ies) crossing untrusted zones lack IPS/AV/UTM inspection profiles.
- **Impact:** L4-only allow rules without IPS/AV cannot detect exploit payloads, C2 traffic, or malware over allowed ports.
- **Compliance Mapping:** CIS Benchmark (CIS-5.4.1), NIST SP 800-53 (SI-3 / SI-4), PCI DSS v4.0 (Req 11.4 / 5.2)
- **Evidence:**
  - `No UTM/IDP on policy: 1 (Allow-DMZ-Web-HTTPS: ['untrust']->['dmz'])`
  - `No UTM/IDP on policy: 2 (Allow-Corp-Broad-Access: ['trust']->['dmz'])`
  - `No UTM/IDP on policy: 4 (Temp-Any-Any-Allow: ['trust']->['untrust'])`
- **Remediation CLI:**
```text
config firewall policy
  edit 1
    set utm-status enable
    set ips-sensor "default"
    set av-profile "default"
    set ssl-ssh-profile "certificate-inspection"
  next
end
config firewall policy
  edit 2
    set utm-status enable
    set ips-sensor "default"
    set av-profile "default"
    set ssl-ssh-profile "certificate-inspection"
  next
end
config firewall policy
  edit 4
    set utm-status enable
    set ips-sensor "default"
    set av-profile "default"
    set ssl-ssh-profile "certificate-inspection"
  next
end
```

#### [FAIL][MEDIUM] NS-LOG-002 — Syslog Log Transport Encrypted with TLS

- **Category:** Logging & Monitoring
- **Summary:** Remote syslog is transmitted over unencrypted UDP/TCP without TLS.
- **Impact:** Audit logs often contain usernames, IPs, and policy activity and can be sniffed in transit.
- **Compliance Mapping:** CIS Benchmark (CIS-3.1.2), NIST SP 800-53 (AU-9 / SC-8), PCI DSS v4.0 (Req 10.5)
- **Evidence:**
  - `Syslog servers without TLS: 10.10.10.50`
- **Remediation CLI:**
```text
config log syslogd setting
  set mode reliable
  set enc-algorithm high
end
```

#### [FAIL][MEDIUM] NS-MGMT-004 — Administrative Session Idle Timeout <= 15 Minutes

- **Category:** Management Plane
- **Summary:** Current idle timeout is 60 minutes (exceeds 15-minute maximum).
- **Impact:** Unattended authenticated sessions remain open, risking unauthorized local or remote access.
- **Compliance Mapping:** CIS Benchmark (CIS-2.2.1), NIST SP 800-53 (AC-11 / AC-12), PCI DSS v4.0 (Req 8.2.8), DISA STIG (NET-0430)
- **Evidence:**
  - `Current idle timeout is 60 minutes`
- **Remediation CLI:**
```text
config system global
  set admintimeout 10
end
```

#### [FAIL][LOW] NS-FGT-201 — Post-Login Security Banner Enabled

- **Category:** Management Plane
- **Summary:** Post-login warning banner is not enabled.
- **Impact:** Administrators are not presented with post-authentication legal/usage notice.
- **Compliance Mapping:** CIS Benchmark (CIS-2.1.2), NIST SP 800-53 (AC-8)
- **Evidence:**
  - `post-login-banner = disable/unset`
- **Remediation CLI:**
```text
config system global
  set post-login-banner enable
end
```

#### [WARN][LOW] NS-FGT-101 — Trusted Primary & Secondary DNS Servers Configured

- **Category:** System Hardening
- **Summary:** Primary DNS is configured (8.8.8.8), but secondary DNS is missing.
- **Impact:** Single DNS server introduces a single point of failure for resolution and threat feeds.
- **Compliance Mapping:** CIS Benchmark (CIS-1.1), NIST SP 800-53 (SC-20 / SC-21)
- **Evidence:**
  - `dns_primary=8.8.8.8`
  - `dns_secondary=unset`
- **Remediation CLI:**
```text
config system dns
  set secondary <trusted-secondary-dns-ip>
end
```

#### [WARN][LOW] NS-FGT-204 — Non-Default Administrative Ports & HSTS Hardening Configured

- **Category:** Management Plane
- **Summary:** admin-sport is set to default port 443; admin-ssh-port is set to default port 22; admin-hsts-max-age is unset or < 31536000 seconds
- **Impact:** Default admin ports attract automated scanners; missing HSTS allows initial HTTP downgrade attempts.
- **Compliance Mapping:** CIS Benchmark (CIS-2.1.7), NIST SP 800-53 (CM-7 / SC-8)
- **Evidence:**
  - `admin-sport is set to default port 443`
  - `admin-ssh-port is set to default port 22`
  - `admin-hsts-max-age is unset or < 31536000 seconds`
- **Remediation CLI:**
```text
config system global
  set admin-sport 8443
  set admin-ssh-port 2222
  set admin-https-redirect disable
  set admin-hsts-max-age 31536000
end
```

#### [WARN][LOW] NS-FW-009 — No Disabled or Stale Firewall Policies Retained

- **Category:** Firewall & ACL Logic
- **Summary:** 1 disabled/inactive firewall policy(ies) remain in configuration.
- **Impact:** Unused disabled rules obscure rulebase intent and risk accidental re-enablement.
- **Compliance Mapping:** PCI DSS v4.0 (Req 1.1.2)
- **Evidence:**
  - `Disabled policy: 5 (Legacy-Disabled-RDP)`
- **Remediation CLI:**
```text
config firewall policy
  delete 5
end
```

#### [WARN][LOW] NS-SYS-001 — NTP Time Synchronization Configured & Authenticated

- **Category:** System Hardening
- **Summary:** NTP is configured (10.10.10.10), but cryptographic NTP authentication is disabled.
- **Impact:** Unauthenticated NTP responses can be spoofed to skew system clocks and invalidate certificates or logs.
- **Compliance Mapping:** CIS Benchmark (CIS-1.2.1), NIST SP 800-53 (AU-8), PCI DSS v4.0 (Req 10.6.1), DISA STIG (NET-0800)
- **Evidence:**
  - `NTP servers: 10.10.10.10 (authentication=False)`
- **Remediation CLI:**
```text
config system ntp
  config ntpserver
    edit 1
      set authentication enable
      set key <shared-key>
    next
  end
end
```

### Passed Controls

- `NS-FW-001` **Default Firewall Policy Enforces Implicit Deny** — Default firewall policy action is 'deny'.
- `NS-CRYPTO-002` **SSHv2 & Strong SSH Ciphers / MACs Configured** — SSHv2 with strong cryptographic settings is configured.
- `NS-LOG-001` **Remote Syslog Server Configured for Centralized Auditing** — Remote syslog configured to: 10.10.10.50.
- `NS-FGT-209` **Least-Privilege Admin Profiles Enforced (Minimize super_admin)** — Least-privilege admin profile allocation verified.
- `NS-LOG-003` **Local Logging & Interactive Command Auditing Enabled** — Local logging and command auditing are enabled.
- `NS-FGT-202` **System Timezone Explicitly Configured** — System timezone configured (code 04).
- `NS-FGT-203` **Device Hostname Customized (Not Factory Default)** — Custom hostname 'CORP-FGT-EDGE-01' is configured.
- `NS-FW-004` **No Redundant / Subsumed Firewall Policies** — No redundant/subsumed firewall policies detected.
- `NS-MGMT-005` **Pre-Login Security Warning Banner Configured** — Pre-login warning banner is enabled.

---

## Device: `EX4300-CORE-SW01` (Juniper Junos)

| Attribute | Value |
|---|---|
| Vendor / Format | `junos` (`junos-set`) |
| OS Version | `21.4R3-S5.4` |
| Source File | `samples/juniper_ex_switch.set` |
| Risk Score / Rating | **0.0 / 100** (Grade **A**) |
| Findings (Fail / Warn / Pass) | 0 FAIL / 0 WARN / 20 PASS |

### Severity Breakdown (Failures & Warnings)

| CRITICAL | HIGH | MEDIUM | LOW | INFO |
|:---:|:---:|:---:|:---:|:---:|
| 0 | 0 | 0 | 0 | 0 |

### Compliance Framework Scorecards

| Framework | Compliance % | Passed | Failed | Warned | N/A |
|---|---:|---:|---:|---:|---:|
| CIS Benchmark | **100.0%** | 20 | 0 | 0 | 0 |
| NIST SP 800-53 | **100.0%** | 19 | 0 | 0 | 0 |
| PCI DSS v4.0 | **100.0%** | 15 | 0 | 0 | 0 |
| DISA STIG | **100.0%** | 16 | 0 | 0 | 0 |

### Findings & Remediation

### Passed Controls

- `NS-MGMT-001` **Insecure Telnet Management Protocol Disabled** — Telnet management service is disabled.
- `NS-MGMT-003` **Management Services Restricted from Untrusted/WAN Interfaces** — No management protocols exposed on untrusted/WAN interfaces.
- `NS-AUTH-001` **Strong Administrator Password Complexity & Length Policy** — Password policy enforced (minimum length: 14).
- `NS-AUTH-003` **Administrative Access Restricted by Trusted Hosts / Root Login Denied** — Direct SSH root login is denied.
- `NS-CRYPTO-001` **Strong Cryptography & Modern TLS Versions Enforced** — HTTPS web-management is not enabled; no weak TLS detected.
- `NS-CRYPTO-002` **SSHv2 & Strong SSH Ciphers / MACs Configured** — SSHv2 with strong cryptographic settings is configured.
- `NS-LOG-001` **Remote Syslog Server Configured for Centralized Auditing** — Remote syslog configured to: 10.10.10.50.
- `NS-MGMT-002` **Cleartext HTTP Web Management Disabled** — Cleartext HTTP web management is disabled.
- `NS-MGMT-006` **Insecure Auxiliary Services (FTP / USB Auto-Install) Disabled** — Insecure auxiliary services (FTP, USB auto-install, insecure console) are disabled.
- `NS-MON-001` **Insecure SNMPv1/v2c Communities Disabled or Strictly Restricted** — No active SNMPv1/v2c communities configured.
- `NS-MON-002` **SNMPv3 Configured with Authentication & Encryption (authPriv)** — All SNMPv3 users enforce auth-priv security level.
- `NS-RTE-001` **Dynamic Routing Protocol Authentication (BGP / OSPF)** — All configured BGP/OSPF peers enforce authentication.
- `NS-AUTH-002` **Administrative Account Brute-Force Lockout Configured** — Account lockout is configured at 3 failed attempts.
- `NS-AUTH-004` **Multi-Factor Authentication (2FA) or SSH Key Authentication for Admins** — All local admin accounts enforce 2FA or SSH key authentication.
- `NS-FW-010` **Stateless Packet Filters Enforce Granular Match Criteria** — All stateless packet filter terms specify granular match criteria.
- `NS-LOG-002` **Syslog Log Transport Encrypted with TLS** — Syslog transport encryption (TLS) is enabled.
- `NS-LOG-003` **Local Logging & Interactive Command Auditing Enabled** — Local logging and command auditing are enabled.
- `NS-MGMT-004` **Administrative Session Idle Timeout <= 15 Minutes** — Administrative idle timeout is configured to 10 minutes.
- `NS-SYS-001` **NTP Time Synchronization Configured & Authenticated** — Authenticated NTP configured (10.10.10.10).
- `NS-MGMT-005` **Pre-Login Security Warning Banner Configured** — Pre-login warning banner is enabled.

---

## Device: `SRX-BRANCH-FW01` (Juniper SRX)

| Attribute | Value |
|---|---|
| Vendor / Format | `junos` (`junos-hierarchical`) |
| OS Version | `22.4R3.15` |
| Source File | `samples/juniper_srx_edge.conf` |
| Risk Score / Rating | **90.2 / 100** (Grade **F**) |
| Findings (Fail / Warn / Pass) | 23 FAIL / 0 WARN / 3 PASS |

### Severity Breakdown (Failures & Warnings)

| CRITICAL | HIGH | MEDIUM | LOW | INFO |
|:---:|:---:|:---:|:---:|:---:|
| 4 | 11 | 7 | 1 | 0 |

### Compliance Framework Scorecards

| Framework | Compliance % | Passed | Failed | Warned | N/A |
|---|---:|---:|---:|---:|---:|
| CIS Benchmark | **8.3%** | 2 | 22 | 0 | 1 |
| NIST SP 800-53 | **8.0%** | 2 | 23 | 0 | 1 |
| PCI DSS v4.0 | **13.6%** | 3 | 19 | 0 | 1 |
| DISA STIG | **5.3%** | 1 | 18 | 0 | 0 |

### Firewall Policy Logic Summary

- **Total Policies:** 3 (3 enabled, 0 disabled)
- **Shadowed Policies:** 0
- **Redundant Policies:** 0
- **Overly Permissive (any/any/ALL):** 1
- **High-Risk / Cleartext Services Allowed:** 1
- **Unlogged Policies:** 1
- **Missing IPS/UTM Profiles:** 2

### Findings & Remediation

#### [FAIL][CRITICAL] NS-FW-001 — Default Firewall Policy Enforces Implicit Deny

- **Category:** Firewall & ACL Logic
- **Summary:** Firewall default-policy is set to 'permit-all', failing open for unmatched inter-zone traffic.
- **Impact:** Any traffic not matched by an explicit policy is permitted across all zones.
- **Compliance Mapping:** CIS Benchmark (CIS-5.1.1), NIST SP 800-53 (SC-7), PCI DSS v4.0 (Req 1.2.1), DISA STIG (NET-1000)
- **Evidence:**
  - `security policies default-policy permit-all`
- **Remediation CLI:**
```text
set security policies default-policy deny-all
```

#### [FAIL][CRITICAL] NS-FW-002 — No Overly Permissive 'Any-Source / Any-Destination / All-Services' Allow Policies

- **Category:** Firewall & ACL Logic
- **Summary:** 1 enabled allow policy(ies) permit ANY source to ANY destination on ALL services.
- **Impact:** Completely bypasses firewall segmentation and allows unrestricted lateral movement or internet exposure.
- **Compliance Mapping:** CIS Benchmark (CIS-5.1.2), NIST SP 800-53 (AC-4 / SC-7), PCI DSS v4.0 (Req 1.3.1), DISA STIG (NET-1010)
- **Evidence:**
  - `Policy trust->untrust:allow-outbound-all (allow-outbound-all): ['trust'] -> ['untrust'] | src=['any'] dst=['any'] svc=['any']`
- **Remediation CLI:**
```text
# Restrict source/destination/application or deactivate policy:
deactivate security policies from-zone trust to-zone untrust policy allow-outbound-all
```

#### [FAIL][CRITICAL] NS-MGMT-001 — Insecure Telnet Management Protocol Disabled

- **Category:** Management Plane
- **Summary:** Telnet management access is enabled (system services).
- **Impact:** Telnet transmits administrative credentials and session traffic in cleartext, allowing credential interception.
- **Compliance Mapping:** CIS Benchmark (CIS-2.1.1), NIST SP 800-53 (IA-5 / SC-8), PCI DSS v4.0 (Req 2.2.7), DISA STIG (NET-0400)
- **Evidence:**
  - `Telnet enabled on: system services`
- **Remediation CLI:**
```text
delete system services telnet
```

#### [FAIL][CRITICAL] NS-MGMT-003 — Management Services Restricted from Untrusted/WAN Interfaces

- **Category:** Management Plane
- **Summary:** Administrative management services exposed on 1 untrusted/WAN interface(s).
- **Impact:** Exposing SSH/HTTPS/SNMP on WAN or untrusted zones increases attack surface for brute-force and zero-day exploits.
- **Compliance Mapping:** CIS Benchmark (CIS-2.1.3), NIST SP 800-53 (AC-3 / SC-7), PCI DSS v4.0 (Req 1.3.1), DISA STIG (NET-0420)
- **Evidence:**
  - `ge-0/0/0.0 (zone=untrust): allowaccess=ssh,http`
- **Remediation CLI:**
```text
delete security zones security-zone untrust host-inbound-traffic system-services all
delete security zones security-zone untrust host-inbound-traffic system-services ssh
delete security zones security-zone untrust host-inbound-traffic system-services https
```

#### [FAIL][HIGH] NS-AUTH-001 — Strong Administrator Password Complexity & Length Policy

- **Category:** Authentication & Access
- **Summary:** Password policy does not meet complexity and length requirements.
- **Impact:** Weak administrator passwords are susceptible to brute-force and dictionary attacks.
- **Compliance Mapping:** CIS Benchmark (CIS-2.4.1), NIST SP 800-53 (IA-5), PCI DSS v4.0 (Req 8.3.6), DISA STIG (NET-0500)
- **Evidence:**
  - `Password complexity policy is disabled or not configured`
  - `Minimum password length is unset (recommended >= 12)`
- **Remediation CLI:**
```text
set system login password minimum-length 14
set system login password format sha512
set system login password minimum-changes 1
```

#### [FAIL][HIGH] NS-AUTH-003 — Administrative Access Restricted by Trusted Hosts / Root Login Denied

- **Category:** Authentication & Access
- **Summary:** SSH root-login is 'allow'.
- **Impact:** Direct root login bypasses individual accountability and provides a known target username for attackers.
- **Compliance Mapping:** CIS Benchmark (CIS-2.4.3), NIST SP 800-53 (AC-6 / AC-17), PCI DSS v4.0 (Req 8.2.2), DISA STIG (NET-0520)
- **Evidence:**
  - `system services ssh root-login = allow`
- **Remediation CLI:**
```text
set system services ssh root-login deny
```

#### [FAIL][HIGH] NS-CRYPTO-002 — SSHv2 & Strong SSH Ciphers / MACs Configured

- **Category:** Cryptography & Transport
- **Summary:** SSH protocol v1 is enabled; Weak SSH algorithm configured: aes128-cbc; Weak SSH algorithm configured: 3des-cbc
- **Impact:** Weak SSH versions or CBC/MD5/SHA1 algorithms weaken confidentiality and integrity of CLI sessions.
- **Compliance Mapping:** CIS Benchmark (CIS-2.5.2), NIST SP 800-53 (SC-8 / SC-13), PCI DSS v4.0 (Req 2.2.7), DISA STIG (NET-0610)
- **Evidence:**
  - `SSH protocol v1 is enabled`
  - `Weak SSH algorithm configured: aes128-cbc`
  - `Weak SSH algorithm configured: 3des-cbc`
- **Remediation CLI:**
```text
set system services ssh protocol-version v2
set system services ssh ciphers aes256-gcm@openssh.com aes128-gcm@openssh.com aes256-ctr
set system services ssh macs hmac-sha2-512 hmac-sha2-256
```

#### [FAIL][HIGH] NS-FW-005 — No Cleartext or High-Risk Services Permitted Across Security Zones

- **Category:** Firewall & ACL Logic
- **Summary:** 1 allow policy(ies) permit high-risk or cleartext services (e.g., Telnet, FTP, HTTP, SMB, RDP, DB ports).
- **Impact:** Permitting cleartext or direct administrative/database ports across zones enables sniffing, brute-force, and ransomware propagation.
- **Compliance Mapping:** CIS Benchmark (CIS-5.1.3), NIST SP 800-53 (CM-7 / SC-8), PCI DSS v4.0 (Req 1.3 / 2.2.7), DISA STIG (NET-1020)
- **Evidence:**
  - `Policy untrust->trust:allow-broad-rdp (allow-broad-rdp, ['untrust']->['trust']): RDP (port 3389): Remote Desktop exposed across security boundary; SMB (port 445): File sharing protocol targeted by ransomware/lateral movement`
- **Remediation CLI:**
```text
# Restrict source/destination/application or deactivate policy:
deactivate security policies from-zone untrust to-zone trust policy allow-broad-rdp
```

#### [FAIL][HIGH] NS-FW-006 — Untrusted / Boundary Allow Policies Use Specific Source & Destination Subnets

- **Category:** Firewall & ACL Logic
- **Summary:** 1 boundary policy(ies) touching untrusted zones use 'all'/'any' source or destination.
- **Impact:** Overly broad address objects on perimeter rules violate least-privilege segmentation.
- **Compliance Mapping:** NIST SP 800-53 (SC-7), PCI DSS v4.0 (Req 1.3.1)
- **Evidence:**
  - `Policy untrust->trust:allow-broad-rdp (allow-broad-rdp): ['untrust']->['trust'] src=['any'] dst=['corp-lan'] svc=['junos-ms-rdp', 'junos-smb']`
- **Remediation CLI:**
```text
# Restrict source/destination/application or deactivate policy:
deactivate security policies from-zone untrust to-zone trust policy allow-broad-rdp
```

#### [FAIL][HIGH] NS-LOG-001 — Remote Syslog Server Configured for Centralized Auditing

- **Category:** Logging & Monitoring
- **Summary:** Remote syslog forwarding is not configured.
- **Impact:** Local logs can be lost on reboot or tampered with by an attacker; SIEM correlation is blind.
- **Compliance Mapping:** CIS Benchmark (CIS-3.1.1), NIST SP 800-53 (AU-4 / AU-9), PCI DSS v4.0 (Req 10.5.1), DISA STIG (NET-0700)
- **Evidence:**
  - `syslog_enabled = False`
- **Remediation CLI:**
```text
set system syslog host 10.20.0.50 any notice
set system syslog host 10.20.0.50 authorization info
set system syslog host 10.20.0.50 interactive-commands any
```

#### [FAIL][HIGH] NS-MGMT-002 — Cleartext HTTP Web Management Disabled

- **Category:** Management Plane
- **Summary:** Cleartext HTTP web management is enabled (ge-0/0/0.0).
- **Impact:** Administrative sessions and passwords over HTTP can be sniffed or hijacked via MitM attacks.
- **Compliance Mapping:** CIS Benchmark (CIS-2.1.2), NIST SP 800-53 (SC-8), PCI DSS v4.0 (Req 2.2.7), DISA STIG (NET-0410)
- **Evidence:**
  - `HTTP enabled on: ge-0/0/0.0`
- **Remediation CLI:**
```text
delete system services web-management http
set system services web-management https system-generated-certificate
```

#### [FAIL][HIGH] NS-MGMT-006 — Insecure Auxiliary Services (FTP / USB Auto-Install) Disabled

- **Category:** System Hardening
- **Summary:** FTP daemon is enabled (cleartext file transfer); System console port is configured as insecure (unauthenticated access)
- **Impact:** Cleartext file transfer or unauthenticated USB/console loading enables config tampering or credential theft.
- **Compliance Mapping:** CIS Benchmark (CIS-2.3.1), NIST SP 800-53 (CM-7), DISA STIG (NET-0450)
- **Evidence:**
  - `FTP daemon is enabled (cleartext file transfer)`
  - `System console port is configured as insecure (unauthenticated access)`
- **Remediation CLI:**
```text
delete system services ftp
delete system ports console insecure
```

#### [FAIL][HIGH] NS-MON-001 — Insecure SNMPv1/v2c Communities Disabled or Strictly Restricted

- **Category:** Logging & Monitoring
- **Summary:** 1 active SNMPv1/v2c community(ies) detected.
- **Impact:** SNMPv1/v2c transmits community strings in cleartext, allowing device enumeration or config modification.
- **Compliance Mapping:** CIS Benchmark (CIS-3.2.1), NIST SP 800-53 (IA-5 / SC-8), PCI DSS v4.0 (Req 2.2.2), DISA STIG (NET-0720)
- **Evidence:**
  - `SNMPv1/v2c community 'public-ro' has no trusted client IP restriction`
- **Remediation CLI:**
```text
delete snmp community
set snmp v3 usm local-engine user snmpv3-monitor authentication-sha256 authentication-password <secret>
set snmp v3 usm local-engine user snmpv3-monitor privacy-aes128 privacy-password <secret>
```

#### [FAIL][HIGH] NS-MON-002 — SNMPv3 Configured with Authentication & Encryption (authPriv)

- **Category:** Logging & Monitoring
- **Summary:** 1 SNMPv3 user(s) do not enforce 'auth-priv'.
- **Impact:** SNMPv3 without authPriv exposes management polling data or allows spoofed SNMP queries.
- **Compliance Mapping:** CIS Benchmark (CIS-3.2.2), NIST SP 800-53 (SC-8 / SC-13), DISA STIG (NET-0725)
- **Evidence:**
  - `User 'snmp-user' security-level=auth-no-priv`
- **Remediation CLI:**
```text
set snmp v3 usm local-engine user snmp-user authentication-sha256 authentication-password <secret>
set snmp v3 usm local-engine user snmp-user privacy-aes128 privacy-password <secret>
```

#### [FAIL][HIGH] NS-RTE-001 — Dynamic Routing Protocol Authentication (BGP / OSPF)

- **Category:** Routing Security
- **Summary:** 1 dynamic routing neighbor/interface(s) lack authentication.
- **Impact:** Unauthenticated routing sessions allow route injection, traffic hijacking, or DoS via spoofed packets.
- **Compliance Mapping:** CIS Benchmark (CIS-4.1.1), NIST SP 800-53 (SC-8 / SC-23), DISA STIG (NET-0900)
- **Evidence:**
  - `OSPF area-0.0.0.0/ge-0/0/1.0`
- **Remediation CLI:**
```text
set protocols bgp group <group> neighbor <ip> authentication-key <strong-secret>
set protocols ospf area 0.0.0.0 interface <iface> authentication md5 1 key <strong-secret>
```

#### [FAIL][MEDIUM] NS-AUTH-002 — Administrative Account Brute-Force Lockout Configured

- **Category:** Authentication & Access
- **Summary:** Login lockout threshold is unset (recommended <= 5 attempts).
- **Impact:** Attackers can perform unlimited online password guessing against administrative accounts.
- **Compliance Mapping:** CIS Benchmark (CIS-2.4.2), NIST SP 800-53 (AC-7), PCI DSS v4.0 (Req 8.3.4), DISA STIG (NET-0510)
- **Evidence:**
  - `lockout_threshold = None`
- **Remediation CLI:**
```text
set system login retry-options tries-before-disconnect 3
set system login retry-options backoff-threshold 3
set system login retry-options lockout-period 5
```

#### [FAIL][MEDIUM] NS-AUTH-004 — Multi-Factor Authentication (2FA) or SSH Key Authentication for Admins

- **Category:** Authentication & Access
- **Summary:** 1 admin account(s) rely solely on static passwords without 2FA or SSH keys.
- **Impact:** Compromise of a single static password grants full administrative control.
- **Compliance Mapping:** CIS Benchmark (CIS-2.4.4), NIST SP 800-53 (IA-2(1)), PCI DSS v4.0 (Req 8.4.2)
- **Evidence:**
  - `Password-only admin: netadmin`
- **Remediation CLI:**
```text
set system login user netadmin authentication ssh-ed25519 "<public-key>"
```

#### [FAIL][MEDIUM] NS-FW-007 — Traffic Logging Enabled on All Active Firewall Policies

- **Category:** Firewall & ACL Logic
- **Summary:** 1 active firewall policy(ies) do not have traffic logging enabled.
- **Impact:** Without policy logging, security teams cannot investigate traffic flows or detect unauthorized access.
- **Compliance Mapping:** CIS Benchmark (CIS-5.3.1), NIST SP 800-53 (AU-2 / AU-12), PCI DSS v4.0 (Req 10.2.1)
- **Evidence:**
  - `Unlogged policy: untrust->trust:allow-broad-rdp (allow-broad-rdp, action=allow)`
- **Remediation CLI:**
```text
set security policies from-zone untrust to-zone trust policy allow-broad-rdp then log session-init session-close
```

#### [FAIL][MEDIUM] NS-FW-008 — IPS / Threat Inspection Profiles Applied to Boundary Allow Policies

- **Category:** Firewall & ACL Logic
- **Summary:** 2 allow policy(ies) crossing untrusted zones lack IPS/AV/UTM inspection profiles.
- **Impact:** L4-only allow rules without IPS/AV cannot detect exploit payloads, C2 traffic, or malware over allowed ports.
- **Compliance Mapping:** CIS Benchmark (CIS-5.4.1), NIST SP 800-53 (SI-3 / SI-4), PCI DSS v4.0 (Req 11.4 / 5.2)
- **Evidence:**
  - `No UTM/IDP on policy: untrust->trust:allow-broad-rdp (allow-broad-rdp: ['untrust']->['trust'])`
  - `No UTM/IDP on policy: trust->untrust:allow-outbound-all (allow-outbound-all: ['trust']->['untrust'])`
- **Remediation CLI:**
```text
set security policies from-zone untrust to-zone trust policy allow-broad-rdp then permit application-services idp
set security policies from-zone trust to-zone untrust policy allow-outbound-all then permit application-services idp
```

#### [FAIL][MEDIUM] NS-LOG-003 — Local Logging & Interactive Command Auditing Enabled

- **Category:** Logging & Monitoring
- **Summary:** Local audit logging or interactive CLI command auditing is incomplete.
- **Impact:** Missing local or command-level audit trails hampers incident investigation if syslog is unreachable.
- **Compliance Mapping:** CIS Benchmark (CIS-3.1.3), NIST SP 800-53 (AU-2 / AU-3 / AU-12), PCI DSS v4.0 (Req 10.2.2)
- **Evidence:**
  - `local_logging_enabled=True`
  - `log_user_commands=False`
- **Remediation CLI:**
```text
set system syslog file interactive-commands interactive-commands any
set system syslog file messages any notice
set system syslog file messages authorization info
```

#### [FAIL][MEDIUM] NS-MGMT-004 — Administrative Session Idle Timeout <= 15 Minutes

- **Category:** Management Plane
- **Summary:** Current idle timeout is 30 minutes (exceeds 15-minute maximum).
- **Impact:** Unattended authenticated sessions remain open, risking unauthorized local or remote access.
- **Compliance Mapping:** CIS Benchmark (CIS-2.2.1), NIST SP 800-53 (AC-11 / AC-12), PCI DSS v4.0 (Req 8.2.8), DISA STIG (NET-0430)
- **Evidence:**
  - `Current idle timeout is 30 minutes`
- **Remediation CLI:**
```text
set system login idle-timeout 10
```

#### [FAIL][MEDIUM] NS-SYS-001 — NTP Time Synchronization Configured & Authenticated

- **Category:** System Hardening
- **Summary:** NTP time synchronization is not configured.
- **Impact:** Inaccurate timestamps break log correlation, certificate validation, and forensic timelines.
- **Compliance Mapping:** CIS Benchmark (CIS-1.2.1), NIST SP 800-53 (AU-8), PCI DSS v4.0 (Req 10.6.1), DISA STIG (NET-0800)
- **Evidence:**
  - `ntp.enabled = False`
- **Remediation CLI:**
```text
set system ntp server 10.20.0.10 key 1
set system ntp trusted-key 1
```

#### [FAIL][LOW] NS-MGMT-005 — Pre-Login Security Warning Banner Configured

- **Category:** Management Plane
- **Summary:** Pre-login security notification banner is not enabled.
- **Impact:** Lack of a legal warning banner may weaken prosecution or compliance posture for unauthorized access.
- **Compliance Mapping:** CIS Benchmark (CIS-2.2.2), NIST SP 800-53 (AC-8), DISA STIG (NET-0440)
- **Evidence:**
  - `pre-login-banner / login message not configured`
- **Remediation CLI:**
```text
set system login message "Authorized access only. All activity is monitored and logged."
```

### Passed Controls

- `NS-CRYPTO-001` **Strong Cryptography & Modern TLS Versions Enforced** — Strong cryptography and modern TLS versions are enforced.
- `NS-FW-003` **No Shadowed Firewall Policies (Conflicting Preceding Rules)** — No conflicting shadowed firewall policies detected.
- `NS-FW-004` **No Redundant / Subsumed Firewall Policies** — No redundant/subsumed firewall policies detected.

---

# NetSight

**NetSight** is an offline, configuration-led network security and compliance auditor inspired by Titania Nipper InfraSight, built for **Fortinet FortiOS** and **Juniper Junos** (SRX firewalls, EX/QFX switches, MX routers).

## Key Capabilities

- **100% Offline Configuration Analysis:** Audits exported device backups without requiring live network access, credentials, or active probing.
- **Multi-Vendor Parsing & Normalization:**
  - **Fortinet FortiOS:** `config / edit / set / next / end` parser with `#config-version` metadata, address/group CIDR resolution, service/port resolution, interfaces, zones, admin accounts, SNMP, NTP, syslog, BGP/OSPF, and firewall policies.
  - **Juniper Junos:** Supports both **hierarchical (`{ ... ; }`)** and **flat (`set ...`)** formats across SRX security policies, address-books, zones, applications, stateless `firewall family inet filter` ACLs, system hardening, SNMP, syslog, NTP, and BGP/OSPF.
- **Hardening & Baseline Checks with Device-Specific CLI Remediation:**
  - 19 hardening & infrastructure rules across management plane, authentication, cryptography, syslog/SNMP monitoring, NTP, and routing authentication.
  - Generates tailored FortiOS or Junos CLI remediation commands referencing actual interface names, admin accounts, zones, and policy IDs.
- **Deep Firewall & ACL Logic Modeling:**
  - CIDR & L4 port-range subsumption analysis to detect **shadowed policies** (conflicting actions) and **redundant policies**.
  - Detects overly permissive `any/any/ALL` rules, broad untrusted boundary rules, cleartext/high-risk ports (Telnet, FTP, HTTP, SMB, RDP, DBs), unlogged policies, missing IPS/UTM profiles, disabled stale rules, and `default-policy permit-all`.
- **Compliance Framework Mapping & Scorecards:**
  - Maps findings to **CIS Benchmarks**, **NIST SP 800-53**, **PCI DSS v4.0**, and **DISA STIG** with pass/fail/warn/NA counts and compliance percentages.
- **Interactive & Exportable Reporting:**
  - Terminal summary tables (Rich), standalone self-contained **HTML dashboard** (with search, severity/status filters, compliance progress bars, and copyable CLI remediation), **JSON**, and **Markdown** reports.

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Quick Start

Audit one or more configuration files (vendor is auto-detected):

```bash
netsight audit samples/fortigate_corp_fw.conf samples/juniper_srx_edge.conf
```

Generate standalone interactive HTML, JSON, and Markdown reports:

```bash
netsight audit samples/ --format all --output reports/
```

Use as a CI/CD quality gate (exits with code `2` if any `FAIL` finding is `HIGH` or `CRITICAL`):

```bash
netsight audit samples/juniper_ex_switch.set --fail-on HIGH
```

Other helpful commands:

```bash
netsight inspect samples/fortigate_corp_fw.conf
netsight rules
netsight frameworks
```

## Running Tests

```bash
pytest -v
```

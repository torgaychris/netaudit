"""Deep firewall policy and ACL logic analyzer (shadowing, redundancy, exposure, logging)."""

from __future__ import annotations

import ipaddress

from netsight.models.device import (
    DeviceConfig,
    FirewallPolicy,
    PolicyAction,
    ServicePortRange,
    Vendor,
)
from netsight.models.findings import (
    CheckStatus,
    Finding,
    PolicyAnomalySummary,
    RuleCategory,
    Severity,
)
from netsight.models.frameworks import ComplianceFramework as CF
from netsight.parsers.utils import is_untrusted_zone_name
from netsight.rules.base import AuditRule, ref

HIGH_RISK_PORTS: dict[int, tuple[str, str, set[str]]] = {
    21: ("FTP", "Cleartext file transfer protocol", {"tcp"}),
    23: ("Telnet", "Cleartext remote terminal protocol", {"tcp"}),
    69: ("TFTP", "Unauthenticated cleartext file transfer", {"udp"}),
    80: ("HTTP", "Unencrypted web traffic", {"tcp"}),
    135: ("MS-RPC", "Windows RPC endpoint mapper", {"tcp", "udp"}),
    137: ("NetBIOS-NS", "Legacy Windows name service", {"udp", "tcp"}),
    139: ("NetBIOS-SSN", "Legacy SMB/NetBIOS session service", {"tcp"}),
    161: ("SNMP", "Network management protocol (cleartext in v1/v2c)", {"udp", "tcp"}),
    445: ("SMB", "File sharing protocol targeted by ransomware/lateral movement", {"tcp"}),
    1433: ("MSSQL", "Direct database exposure", {"tcp"}),
    1521: ("Oracle SQL*Net", "Direct database exposure", {"tcp"}),
    3306: ("MySQL", "Direct database exposure", {"tcp"}),
    3389: ("RDP", "Remote Desktop exposed across security boundary", {"tcp", "udp"}),
}

FIREWALL_RULE_METADATA: list[tuple[str, str, str, str]] = [
    ("NS-FW-001", "CRITICAL", "Firewall & ACL Logic", "Default Firewall Policy Enforces Implicit Deny"),
    ("NS-FW-002", "CRITICAL", "Firewall & ACL Logic", "No Overly Permissive 'Any/Any/All' Allow Policies"),
    ("NS-FW-003", "HIGH", "Firewall & ACL Logic", "No Shadowed Firewall Policies (Conflicting Preceding Rules)"),
    ("NS-FW-004", "LOW", "Firewall & ACL Logic", "No Redundant / Subsumed Firewall Policies"),
    ("NS-FW-005", "HIGH", "Firewall & ACL Logic", "No Cleartext or High-Risk Services Permitted Across Security Zones"),
    ("NS-FW-006", "HIGH", "Firewall & ACL Logic", "Untrusted / Boundary Allow Policies Use Specific Subnets"),
    ("NS-FW-007", "MEDIUM", "Firewall & ACL Logic", "Traffic Logging Enabled on All Active Firewall Policies"),
    ("NS-FW-008", "MEDIUM", "Firewall & ACL Logic", "IPS / Threat Inspection Profiles Applied to Boundary Allow Policies"),
    ("NS-FW-009", "LOW", "Firewall & ACL Logic", "No Disabled or Stale Firewall Policies Retained"),
    ("NS-FW-010", "MEDIUM", "Firewall & ACL Logic", "Stateless Packet Filters Enforce Granular Match Criteria"),
]


def _parse_nets(cidrs: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for c in cidrs:
        try:
            nets.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            continue
    return nets


def _zones_cover(sup_zones: list[str], sub_zones: list[str]) -> bool:
    sup_low = {z.lower() for z in sup_zones}
    if "any" in sup_low or "global" in sup_low:
        return True
    sub_low = {z.lower() for z in sub_zones}
    return bool(sub_low) and sub_low.issubset(sup_low)


def _cidrs_cover(sup_cidrs: list[str], sub_cidrs: list[str]) -> bool:
    if not sup_cidrs or not sub_cidrs:
        return False
    sup_nets = _parse_nets(sup_cidrs)
    sup_raw = set(sup_cidrs)

    for sub in sub_cidrs:
        if sub in sup_raw:
            continue
        # Handle IP range strings like "10.0.0.1-10.0.0.10"
        if "-" in sub and "/" not in sub:
            start_s, end_s = sub.split("-", 1)
            try:
                start_ip = ipaddress.ip_address(start_s.strip())
                end_ip = ipaddress.ip_address(end_s.strip())
            except ValueError:
                return False
            if not any(
                start_ip.version == pn.version and end_ip.version == pn.version and start_ip in pn and end_ip in pn
                for pn in sup_nets
            ):
                return False
            continue

        try:
            sn = ipaddress.ip_network(sub, strict=False)
        except ValueError:
            # Non-IP (e.g. FQDN) only covered by exact match or IPv4 wildcard
            if "0.0.0.0/0" not in sup_raw:
                return False
            continue

        if not any(
            sn.version == pn.version and sn.subnet_of(pn)  # type: ignore[arg-type]
            for pn in sup_nets
        ):
            return False
    return True


def _ports_cover(sup_ports: list[ServicePortRange], sub_ports: list[ServicePortRange]) -> bool:
    if not sup_ports or not sub_ports:
        return False
    for sub in sub_ports:
        covered = False
        for sup in sup_ports:
            proto_ok = sup.protocol in {"any", "ip"} or sup.protocol == sub.protocol
            if proto_ok and sup.start_port <= sub.start_port and sup.end_port >= sub.end_port:
                covered = True
                break
        if not covered:
            return False
    return True


def _policy_covers(sup: FirewallPolicy, sub: FirewallPolicy) -> bool:
    return (
        _zones_cover(sup.src_zones, sub.src_zones)
        and _zones_cover(sup.dst_zones, sub.dst_zones)
        and _cidrs_cover(sup.resolved_src_cidrs, sub.resolved_src_cidrs)
        and _cidrs_cover(sup.resolved_dst_cidrs, sub.resolved_dst_cidrs)
        and _ports_cover(sup.resolved_ports, sub.resolved_ports)
    )


def _is_any_cidr(cidrs: list[str], names: list[str]) -> bool:
    if any(c in {"0.0.0.0/0", "::/0"} for c in cidrs):
        return True
    return any(n.lower() in {"all", "any", "any-ipv4"} for n in names)


def _is_any_service(ports: list[ServicePortRange], names: list[str]) -> bool:
    if any(p.protocol in {"any", "ip"} and p.start_port == 0 and p.end_port == 65535 for p in ports):
        return True
    return any(n.lower() in {"all", "any"} for n in names)


def _policy_remediation_disable_or_restrict(device: DeviceConfig, policy: FirewallPolicy) -> str:
    if device.vendor == Vendor.FORTIOS:
        return (
            f"config firewall policy\n"
            f"  edit {policy.id}\n"
            f"    # Restrict srcaddr, dstaddr, and service to least-privilege objects, or disable:\n"
            f"    set status disable\n"
            f"  next\n"
            f"end"
        )
    src_z = policy.src_zones[0] if policy.src_zones else "<from-zone>"
    dst_z = policy.dst_zones[0] if policy.dst_zones else "<to-zone>"
    return (
        f"# Restrict source/destination/application or deactivate policy:\n"
        f"deactivate security policies from-zone {src_z} to-zone {dst_z} policy {policy.name}"
    )


def analyze_firewall_policies(device: DeviceConfig) -> tuple[list[Finding], PolicyAnomalySummary]:
    """Run deep stateful and stateless firewall policy analysis against a DeviceConfig."""
    findings: list[Finding] = []
    policies = device.policies
    summary = PolicyAnomalySummary(
        total_policies=len(policies),
        enabled_policies=sum(1 for p in policies if p.enabled),
        disabled_policies=sum(1 for p in policies if not p.enabled),
    )

    if not policies and not device.stateless_filters:
        return findings, summary

    untrusted_zones = {z.name for z in device.zones if z.is_untrusted}

    # 1. Default policy check (NS-FW-001)
    if device.default_policy_action == "permit-all":
        findings.append(
            Finding(
                rule_id="NS-FW-001",
                title="Default Firewall Policy Enforces Implicit Deny",
                category=RuleCategory.FIREWALL_POLICY,
                severity=Severity.CRITICAL,
                status=CheckStatus.FAIL,
                summary="Firewall default-policy is set to 'permit-all', failing open for unmatched inter-zone traffic.",
                evidence=["security policies default-policy permit-all"],
                affected_objects=["security.policies.default-policy"],
                impact="Any traffic not matched by an explicit policy is permitted across all zones.",
                remediation_cli="set security policies default-policy deny-all",
                frameworks=[
                    ref(CF.CIS, "CIS-5.1.1", "Enforce default-deny firewall policy"),
                    ref(CF.NIST_800_53, "SC-7", "Boundary Protection (Default Deny)"),
                    ref(CF.PCI_DSS, "Req 1.2.1", "Default deny-all for inbound and outbound traffic"),
                    ref(CF.DISA_STIG, "NET-1000", "Configure firewall default policy to deny-all"),
                ],
            )
        )
    elif policies:
        findings.append(
            Finding(
                rule_id="NS-FW-001",
                title="Default Firewall Policy Enforces Implicit Deny",
                category=RuleCategory.FIREWALL_POLICY,
                severity=Severity.CRITICAL,
                status=CheckStatus.PASS,
                summary=f"Default firewall policy action is '{device.default_policy_action or 'deny'}'.",
                frameworks=[
                    ref(CF.CIS, "CIS-5.1.1", "Enforce default-deny firewall policy"),
                    ref(CF.NIST_800_53, "SC-7", "Boundary Protection (Default Deny)"),
                    ref(CF.PCI_DSS, "Req 1.2.1", "Default deny-all for inbound and outbound traffic"),
                ],
            )
        )

    if policies:
        # 2. Overly permissive any/any/any allow rules (NS-FW-002)
        any_any_all: list[FirewallPolicy] = []
        broad_untrusted: list[FirewallPolicy] = []
        high_risk_hits: list[tuple[FirewallPolicy, list[str]]] = []
        unlogged: list[FirewallPolicy] = []
        missing_utm: list[FirewallPolicy] = []
        disabled_list: list[FirewallPolicy] = [p for p in policies if not p.enabled]
        shadowed_pairs: list[tuple[FirewallPolicy, FirewallPolicy]] = []
        redundant_pairs: list[tuple[FirewallPolicy, FirewallPolicy]] = []

        enabled_policies = [p for p in policies if p.enabled]

        # Pairwise shadowing and redundancy check
        for idx, sub in enumerate(enabled_policies):
            for sup in enabled_policies[:idx]:
                if _policy_covers(sup, sub):
                    if sup.action != sub.action:
                        shadowed_pairs.append((sup, sub))
                    else:
                        redundant_pairs.append((sup, sub))
                    break  # First covering rule is the primary cause

        for pol in enabled_policies:
            src_any = _is_any_cidr(pol.resolved_src_cidrs, pol.src_addresses)
            dst_any = _is_any_cidr(pol.resolved_dst_cidrs, pol.dst_addresses)
            svc_any = _is_any_service(pol.resolved_ports, pol.services)

            if pol.action == PolicyAction.ALLOW:
                if src_any and dst_any and svc_any:
                    any_any_all.append(pol)
                elif (src_any or dst_any) and (
                    any(z in untrusted_zones or is_untrusted_zone_name(z) for z in pol.src_zones + pol.dst_zones)
                ):
                    broad_untrusted.append(pol)

                # Check high-risk ports allowed
                matched_risks: list[str] = []
                for pr in pol.resolved_ports:
                    if pr.protocol == "any" and pr.start_port == 0 and pr.end_port == 65535:
                        continue  # Already captured by any/any/ALL or broad rules
                    if pr.end_port - pr.start_port > 1000:
                        continue  # Avoid false positives on broad ephemeral/dynamic ranges (e.g. 1024-65535)
                    for port, (svc_name, desc, protos) in HIGH_RISK_PORTS.items():
                        proto_match = pr.protocol in {"any", "ip"} or pr.protocol in protos
                        if proto_match and pr.start_port <= port <= pr.end_port:
                            matched_risks.append(f"{svc_name} (port {port}): {desc}")
                if matched_risks:
                    high_risk_hits.append((pol, sorted(set(matched_risks))))

                # Check UTM/IPS inspection on policies crossing untrusted boundaries
                touches_untrusted = any(
                    z in untrusted_zones or is_untrusted_zone_name(z)
                    for z in pol.src_zones + pol.dst_zones
                )
                if touches_untrusted and not pol.utm_enabled:
                    missing_utm.append(pol)

            if not pol.log_enabled:
                unlogged.append(pol)

        summary.overly_permissive_policies = len(any_any_all)
        summary.shadowed_policies = len(shadowed_pairs)
        summary.redundant_policies = len(redundant_pairs)
        summary.insecure_service_policies = len(high_risk_hits)
        summary.unlogged_policies = len(unlogged)
        summary.missing_inspection_policies = len(missing_utm)

        # Emit NS-FW-002: any/any/ALL
        fw_frameworks = [
            ref(CF.CIS, "CIS-5.1.2", "Prohibit overly permissive any/any/any allow rules"),
            ref(CF.NIST_800_53, "AC-4 / SC-7", "Information Flow Enforcement & Least Privilege"),
            ref(CF.PCI_DSS, "Req 1.3.1", "Restrict inbound and outbound traffic to necessary flows"),
            ref(CF.DISA_STIG, "NET-1010", "Prohibit permit any-any rules"),
        ]
        if any_any_all:
            findings.append(
                Finding(
                    rule_id="NS-FW-002",
                    title="No Overly Permissive 'Any-Source / Any-Destination / All-Services' Allow Policies",
                    category=RuleCategory.FIREWALL_POLICY,
                    severity=Severity.CRITICAL,
                    status=CheckStatus.FAIL,
                    summary=f"{len(any_any_all)} enabled allow policy(ies) permit ANY source to ANY destination on ALL services.",
                    evidence=[
                        f"Policy {p.id} ({p.name}): {p.src_zones} -> {p.dst_zones} | src={p.src_addresses} dst={p.dst_addresses} svc={p.services}"
                        for p in any_any_all
                    ],
                    affected_objects=[p.id for p in any_any_all],
                    impact="Completely bypasses firewall segmentation and allows unrestricted lateral movement or internet exposure.",
                    remediation_cli="\n\n".join(_policy_remediation_disable_or_restrict(device, p) for p in any_any_all),
                    frameworks=fw_frameworks,
                )
            )
        else:
            findings.append(
                Finding(
                    rule_id="NS-FW-002",
                    title="No Overly Permissive 'Any-Source / Any-Destination / All-Services' Allow Policies",
                    category=RuleCategory.FIREWALL_POLICY,
                    severity=Severity.CRITICAL,
                    status=CheckStatus.PASS,
                    summary="No enabled any/any/ALL allow policies detected.",
                    frameworks=fw_frameworks,
                )
            )

        # Emit NS-FW-003: Shadowed policies
        shadow_fw = [
            ref(CF.CIS, "CIS-5.2.1", "Eliminate shadowed firewall rules that contradict earlier rules"),
            ref(CF.NIST_800_53, "CA-7 / SC-7", "Continuous Monitoring & Policy Verification"),
            ref(CF.PCI_DSS, "Req 1.1.2", "Review firewall rulesets for conflicts and dead rules"),
        ]
        if shadowed_pairs:
            findings.append(
                Finding(
                    rule_id="NS-FW-003",
                    title="No Shadowed Firewall Policies (Conflicting Preceding Rules)",
                    category=RuleCategory.FIREWALL_POLICY,
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    summary=f"{len(shadowed_pairs)} firewall policy(ies) are completely shadowed by earlier policies with a conflicting action.",
                    evidence=[
                        f"Policy {sub.id} ({sub.name}, action={sub.action.value}) is shadowed by earlier policy {sup.id} ({sup.name}, action={sup.action.value})"
                        for sup, sub in shadowed_pairs
                    ],
                    affected_objects=[sub.id for _, sub in shadowed_pairs],
                    impact="Shadowed deny rules never execute (allowing unintended traffic), while shadowed allow rules cause unexpected outages.",
                    remediation_cli="\n\n".join(
                        f"# Reorder policy {sub.id} above {sup.id} or remove dead policy {sub.id}\n"
                        + _policy_remediation_disable_or_restrict(device, sub)
                        for sup, sub in shadowed_pairs
                    ),
                    frameworks=shadow_fw,
                )
            )
        else:
            findings.append(
                Finding(
                    rule_id="NS-FW-003",
                    title="No Shadowed Firewall Policies (Conflicting Preceding Rules)",
                    category=RuleCategory.FIREWALL_POLICY,
                    severity=Severity.HIGH,
                    status=CheckStatus.PASS,
                    summary="No conflicting shadowed firewall policies detected.",
                    frameworks=shadow_fw,
                )
            )

        # Emit NS-FW-004: Redundant policies
        if redundant_pairs:
            findings.append(
                Finding(
                    rule_id="NS-FW-004",
                    title="No Redundant / Subsumed Firewall Policies",
                    category=RuleCategory.FIREWALL_POLICY,
                    severity=Severity.LOW,
                    status=CheckStatus.WARN,
                    summary=f"{len(redundant_pairs)} firewall policy(ies) are fully subsumed by an earlier rule with the same action.",
                    evidence=[
                        f"Policy {sub.id} ({sub.name}) is covered by earlier policy {sup.id} ({sup.name})"
                        for sup, sub in redundant_pairs
                    ],
                    affected_objects=[sub.id for _, sub in redundant_pairs],
                    impact="Redundant rules increase rulebase complexity, audit overhead, and risk of future policy drift.",
                    remediation_cli="\n\n".join(_policy_remediation_disable_or_restrict(device, sub) for _, sub in redundant_pairs),
                    frameworks=[ref(CF.PCI_DSS, "Req 1.1.2", "Remove redundant and outdated firewall rules")],
                )
            )
        else:
            findings.append(
                Finding(
                    rule_id="NS-FW-004",
                    title="No Redundant / Subsumed Firewall Policies",
                    category=RuleCategory.FIREWALL_POLICY,
                    severity=Severity.LOW,
                    status=CheckStatus.PASS,
                    summary="No redundant/subsumed firewall policies detected.",
                    frameworks=[ref(CF.PCI_DSS, "Req 1.1.2", "Remove redundant and outdated firewall rules")],
                )
            )

        # Emit NS-FW-005: High-risk services allowed
        risk_fw = [
            ref(CF.CIS, "CIS-5.1.3", "Block cleartext and high-risk protocols across firewall boundaries"),
            ref(CF.NIST_800_53, "CM-7 / SC-8", "Least Functionality & Transmission Confidentiality"),
            ref(CF.PCI_DSS, "Req 1.3 / 2.2.7", "Prohibit insecure cleartext protocols across untrusted boundaries"),
            ref(CF.DISA_STIG, "NET-1020", "Disallow cleartext and high-risk remote management services"),
        ]
        if high_risk_hits:
            findings.append(
                Finding(
                    rule_id="NS-FW-005",
                    title="No Cleartext or High-Risk Services Permitted Across Security Zones",
                    category=RuleCategory.FIREWALL_POLICY,
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    summary=f"{len(high_risk_hits)} allow policy(ies) permit high-risk or cleartext services (e.g., Telnet, FTP, HTTP, SMB, RDP, DB ports).",
                    evidence=[
                        f"Policy {p.id} ({p.name}, {p.src_zones}->{p.dst_zones}): {'; '.join(risks)}"
                        for p, risks in high_risk_hits
                    ],
                    affected_objects=[p.id for p, _ in high_risk_hits],
                    impact="Permitting cleartext or direct administrative/database ports across zones enables sniffing, brute-force, and ransomware propagation.",
                    remediation_cli="\n\n".join(_policy_remediation_disable_or_restrict(device, p) for p, _ in high_risk_hits),
                    frameworks=risk_fw,
                )
            )
        else:
            findings.append(
                Finding(
                    rule_id="NS-FW-005",
                    title="No Cleartext or High-Risk Services Permitted Across Security Zones",
                    category=RuleCategory.FIREWALL_POLICY,
                    severity=Severity.HIGH,
                    status=CheckStatus.PASS,
                    summary="No policies explicitly permit high-risk cleartext or direct DB/SMB/RDP services.",
                    frameworks=risk_fw,
                )
            )

        # Emit NS-FW-006: Broad untrusted policies
        if broad_untrusted:
            findings.append(
                Finding(
                    rule_id="NS-FW-006",
                    title="Untrusted / Boundary Allow Policies Use Specific Source & Destination Subnets",
                    category=RuleCategory.FIREWALL_POLICY,
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    summary=f"{len(broad_untrusted)} boundary policy(ies) touching untrusted zones use 'all'/'any' source or destination.",
                    evidence=[
                        f"Policy {p.id} ({p.name}): {p.src_zones}->{p.dst_zones} src={p.src_addresses} dst={p.dst_addresses} svc={p.services}"
                        for p in broad_untrusted
                    ],
                    affected_objects=[p.id for p in broad_untrusted],
                    impact="Overly broad address objects on perimeter rules violate least-privilege segmentation.",
                    remediation_cli="\n\n".join(_policy_remediation_disable_or_restrict(device, p) for p in broad_untrusted),
                    frameworks=[
                        ref(CF.NIST_800_53, "SC-7", "Boundary Protection"),
                        ref(CF.PCI_DSS, "Req 1.3.1", "Restrict inbound/outbound addresses to specific ranges"),
                    ],
                )
            )
        else:
            findings.append(
                Finding(
                    rule_id="NS-FW-006",
                    title="Untrusted / Boundary Allow Policies Use Specific Source & Destination Subnets",
                    category=RuleCategory.FIREWALL_POLICY,
                    severity=Severity.HIGH,
                    status=CheckStatus.PASS,
                    summary="All boundary allow policies specify constrained source and destination addresses.",
                    frameworks=[
                        ref(CF.NIST_800_53, "SC-7", "Boundary Protection"),
                        ref(CF.PCI_DSS, "Req 1.3.1", "Restrict inbound/outbound addresses to specific ranges"),
                    ],
                )
            )

        # Emit NS-FW-007: Logging on all policies
        log_fw = [
            ref(CF.CIS, "CIS-5.3.1", "Enable traffic logging on all firewall policies"),
            ref(CF.NIST_800_53, "AU-2 / AU-12", "Audit Event Generation for Firewall Traffic"),
            ref(CF.PCI_DSS, "Req 10.2.1", "Log all allowed and denied network boundary events"),
        ]
        if unlogged:
            if device.vendor == Vendor.FORTIOS:
                cli = "\n".join(
                    f"config firewall policy\n  edit {p.id}\n    set logtraffic all\n  next\nend"
                    for p in unlogged
                )
            else:
                cli = "\n".join(
                    f"set security policies from-zone {p.src_zones[0]} to-zone {p.dst_zones[0]} policy {p.name} then log session-init session-close"
                    for p in unlogged
                    if p.src_zones and p.dst_zones
                )
            findings.append(
                Finding(
                    rule_id="NS-FW-007",
                    title="Traffic Logging Enabled on All Active Firewall Policies",
                    category=RuleCategory.FIREWALL_POLICY,
                    severity=Severity.MEDIUM,
                    status=CheckStatus.FAIL,
                    summary=f"{len(unlogged)} active firewall policy(ies) do not have traffic logging enabled.",
                    evidence=[f"Unlogged policy: {p.id} ({p.name}, action={p.action.value})" for p in unlogged],
                    affected_objects=[p.id for p in unlogged],
                    impact="Without policy logging, security teams cannot investigate traffic flows or detect unauthorized access.",
                    remediation_cli=cli,
                    frameworks=log_fw,
                )
            )
        else:
            findings.append(
                Finding(
                    rule_id="NS-FW-007",
                    title="Traffic Logging Enabled on All Active Firewall Policies",
                    category=RuleCategory.FIREWALL_POLICY,
                    severity=Severity.MEDIUM,
                    status=CheckStatus.PASS,
                    summary="All active firewall policies have traffic logging enabled.",
                    frameworks=log_fw,
                )
            )

        # Emit NS-FW-008: UTM / IPS Inspection on untrusted allow policies
        utm_fw = [
            ref(CF.CIS, "CIS-5.4.1", "Apply IPS/UTM security profiles to untrusted boundary policies"),
            ref(CF.NIST_800_53, "SI-3 / SI-4", "Malicious Code Protection & System Monitoring"),
            ref(CF.PCI_DSS, "Req 11.4 / 5.2", "Intrusion Detection/Prevention on perimeter traffic"),
        ]
        if missing_utm:
            if device.vendor == Vendor.FORTIOS:
                cli = "\n".join(
                    f"config firewall policy\n  edit {p.id}\n    set utm-status enable\n"
                    f"    set ips-sensor \"default\"\n    set av-profile \"default\"\n"
                    f"    set ssl-ssh-profile \"certificate-inspection\"\n  next\nend"
                    for p in missing_utm
                )
            else:
                cli = "\n".join(
                    f"set security policies from-zone {p.src_zones[0]} to-zone {p.dst_zones[0]} policy {p.name} then permit application-services idp"
                    for p in missing_utm
                    if p.src_zones and p.dst_zones
                )
            findings.append(
                Finding(
                    rule_id="NS-FW-008",
                    title="IPS / Threat Inspection Profiles Applied to Boundary Allow Policies",
                    category=RuleCategory.FIREWALL_POLICY,
                    severity=Severity.MEDIUM,
                    status=CheckStatus.FAIL,
                    summary=f"{len(missing_utm)} allow policy(ies) crossing untrusted zones lack IPS/AV/UTM inspection profiles.",
                    evidence=[f"No UTM/IDP on policy: {p.id} ({p.name}: {p.src_zones}->{p.dst_zones})" for p in missing_utm],
                    affected_objects=[p.id for p in missing_utm],
                    impact="L4-only allow rules without IPS/AV cannot detect exploit payloads, C2 traffic, or malware over allowed ports.",
                    remediation_cli=cli,
                    frameworks=utm_fw,
                )
            )
        else:
            findings.append(
                Finding(
                    rule_id="NS-FW-008",
                    title="IPS / Threat Inspection Profiles Applied to Boundary Allow Policies",
                    category=RuleCategory.FIREWALL_POLICY,
                    severity=Severity.MEDIUM,
                    status=CheckStatus.PASS,
                    summary="All untrusted boundary allow policies enforce threat inspection profiles.",
                    frameworks=utm_fw,
                )
            )

        # Emit NS-FW-009: Disabled / stale policies
        if disabled_list:
            if device.vendor == Vendor.FORTIOS:
                cli = "\n".join(f"config firewall policy\n  delete {p.id}\nend" for p in disabled_list)
            else:
                cli = "\n".join(
                    f"delete security policies from-zone {p.src_zones[0]} to-zone {p.dst_zones[0]} policy {p.name}"
                    for p in disabled_list
                    if p.src_zones and p.dst_zones
                )
            findings.append(
                Finding(
                    rule_id="NS-FW-009",
                    title="No Disabled or Stale Firewall Policies Retained",
                    category=RuleCategory.FIREWALL_POLICY,
                    severity=Severity.LOW,
                    status=CheckStatus.WARN,
                    summary=f"{len(disabled_list)} disabled/inactive firewall policy(ies) remain in configuration.",
                    evidence=[f"Disabled policy: {p.id} ({p.name})" for p in disabled_list],
                    affected_objects=[p.id for p in disabled_list],
                    impact="Unused disabled rules obscure rulebase intent and risk accidental re-enablement.",
                    remediation_cli=cli,
                    frameworks=[ref(CF.PCI_DSS, "Req 1.1.2", "Clean up unused or obsolete firewall rules")],
                )
            )

    # Stateless filter check (e.g. Junos routers/switches)
    if device.stateless_filters:
        broad_terms = [
            f"{t.filter_name}:{t.term_name}"
            for t in device.stateless_filters
            if t.action == PolicyAction.ALLOW and not t.src_prefixes and not t.dst_ports
        ]
        if broad_terms:
            findings.append(
                Finding(
                    rule_id="NS-FW-010",
                    title="Stateless Packet Filters Enforce Granular Match Criteria",
                    category=RuleCategory.FIREWALL_POLICY,
                    severity=Severity.MEDIUM,
                    status=CheckStatus.FAIL,
                    summary=f"{len(broad_terms)} stateless ACL filter term(s) accept traffic without source or port constraints.",
                    evidence=[f"Broad filter term: {bt}" for bt in broad_terms],
                    affected_objects=broad_terms,
                    impact="Permissive stateless filter terms can bypass control-plane or transit protection.",
                    remediation_cli="set firewall family inet filter <filter-name> term <term> from source-prefix-list <trusted-prefixes>",
                    frameworks=[
                        ref(CF.CIS, "CIS-5.5.1", "Harden loopback/interface stateless firewall filters"),
                        ref(CF.NIST_800_53, "AC-4 / SC-7", "Stateless Packet Filtering"),
                    ],
                )
            )
        else:
            findings.append(
                Finding(
                    rule_id="NS-FW-010",
                    title="Stateless Packet Filters Enforce Granular Match Criteria",
                    category=RuleCategory.FIREWALL_POLICY,
                    severity=Severity.MEDIUM,
                    status=CheckStatus.PASS,
                    summary="All stateless packet filter terms specify granular match criteria.",
                    frameworks=[ref(CF.CIS, "CIS-5.5.1", "Harden loopback/interface stateless firewall filters")],
                )
            )

    return findings, summary

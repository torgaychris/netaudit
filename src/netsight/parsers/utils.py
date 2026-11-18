"""Shared helpers for IP network, port range, and zone classification."""

from __future__ import annotations

import ipaddress

from netsight.models.device import ServicePortRange

UNTRUSTED_ZONE_KEYWORDS = (
    "wan",
    "untrust",
    "outside",
    "external",
    "internet",
    "ext",
    "isp",
    "public",
    "dmz",
)


def is_untrusted_zone_name(name: str) -> bool:
    """Return True if a zone or interface name suggests an untrusted/external boundary."""
    lower = name.lower()
    return any(kw in lower for kw in UNTRUSTED_ZONE_KEYWORDS)


def mask_to_cidr(ip_str: str, mask_str: str) -> str:
    """Convert an IPv4 address + subnet mask pair into canonical CIDR notation."""
    try:
        net = ipaddress.IPv4Network(f"{ip_str}/{mask_str}", strict=False)
        return str(net)
    except ValueError:
        return f"{ip_str}/{mask_str}"


def ip_pair_to_cidr(ip_str: str, mask_str: str) -> str:
    """Convert an interface IP + netmask into interface IP/prefixlen string (e.g. 10.0.0.1/24)."""
    try:
        iface = ipaddress.IPv4Interface(f"{ip_str}/{mask_str}")
        return str(iface)
    except ValueError:
        return f"{ip_str}/{mask_str}"


def normalize_cidr(value: str) -> str | None:
    """Normalize a CIDR or single IP string, returning None if not a valid IP/network."""
    cleaned = value.strip().strip('"').strip("'")
    if not cleaned:
        return None
    if cleaned.lower() in {"all", "any", "any-ipv4", "0.0.0.0/0"}:
        return "0.0.0.0/0"
    if cleaned.lower() in {"any-ipv6", "::/0"}:
        return "::/0"
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
        return str(net)
    except ValueError:
        return None


def parse_port_spec(protocol: str, spec: str) -> list[ServicePortRange]:
    """Parse port specs like '80', '80-90', or FortiOS '8080:1024-65535'."""
    results: list[ServicePortRange] = []
    for token in spec.split():
        # FortiOS format: dst_port[:src_port]
        dst_part = token.split(":", 1)[0].strip()
        if not dst_part:
            continue
        if "-" in dst_part:
            start_s, end_s = dst_part.split("-", 1)
            try:
                results.append(
                    ServicePortRange(
                        protocol=protocol.lower(),
                        start_port=int(start_s),
                        end_port=int(end_s),
                    )
                )
            except ValueError:
                continue
        else:
            try:
                port = int(dst_part)
                results.append(
                    ServicePortRange(
                        protocol=protocol.lower(),
                        start_port=port,
                        end_port=port,
                    )
                )
            except ValueError:
                continue
    return results


BUILTIN_SERVICES: dict[str, list[ServicePortRange]] = {
    "all": [ServicePortRange(protocol="any", start_port=0, end_port=65535)],
    "any": [ServicePortRange(protocol="any", start_port=0, end_port=65535)],
    "all_tcp": [ServicePortRange(protocol="tcp", start_port=0, end_port=65535)],
    "all_udp": [ServicePortRange(protocol="udp", start_port=0, end_port=65535)],
    "all_icmp": [ServicePortRange(protocol="icmp", start_port=0, end_port=0)],
    "ping": [ServicePortRange(protocol="icmp", start_port=0, end_port=0)],
    "junos-ping": [ServicePortRange(protocol="icmp", start_port=0, end_port=0)],
    "junos-icmp-all": [ServicePortRange(protocol="icmp", start_port=0, end_port=0)],
    "http": [ServicePortRange(protocol="tcp", start_port=80, end_port=80)],
    "junos-http": [ServicePortRange(protocol="tcp", start_port=80, end_port=80)],
    "https": [ServicePortRange(protocol="tcp", start_port=443, end_port=443)],
    "junos-https": [ServicePortRange(protocol="tcp", start_port=443, end_port=443)],
    "ssh": [ServicePortRange(protocol="tcp", start_port=22, end_port=22)],
    "junos-ssh": [ServicePortRange(protocol="tcp", start_port=22, end_port=22)],
    "telnet": [ServicePortRange(protocol="tcp", start_port=23, end_port=23)],
    "junos-telnet": [ServicePortRange(protocol="tcp", start_port=23, end_port=23)],
    "ftp": [ServicePortRange(protocol="tcp", start_port=21, end_port=21)],
    "junos-ftp": [ServicePortRange(protocol="tcp", start_port=21, end_port=21)],
    "tftp": [ServicePortRange(protocol="udp", start_port=69, end_port=69)],
    "junos-tftp": [ServicePortRange(protocol="udp", start_port=69, end_port=69)],
    "dns": [
        ServicePortRange(protocol="udp", start_port=53, end_port=53),
        ServicePortRange(protocol="tcp", start_port=53, end_port=53),
    ],
    "junos-dns-udp": [ServicePortRange(protocol="udp", start_port=53, end_port=53)],
    "junos-dns-tcp": [ServicePortRange(protocol="tcp", start_port=53, end_port=53)],
    "smtp": [ServicePortRange(protocol="tcp", start_port=25, end_port=25)],
    "junos-smtp": [ServicePortRange(protocol="tcp", start_port=25, end_port=25)],
    "snmp": [
        ServicePortRange(protocol="udp", start_port=161, end_port=162),
        ServicePortRange(protocol="tcp", start_port=161, end_port=162),
    ],
    "junos-snmp-agentx": [ServicePortRange(protocol="tcp", start_port=705, end_port=705)],
    "ntp": [ServicePortRange(protocol="udp", start_port=123, end_port=123)],
    "junos-ntp": [ServicePortRange(protocol="udp", start_port=123, end_port=123)],
    "rdp": [ServicePortRange(protocol="tcp", start_port=3389, end_port=3389)],
    "junos-ms-rdp": [ServicePortRange(protocol="tcp", start_port=3389, end_port=3389)],
    "smb": [ServicePortRange(protocol="tcp", start_port=445, end_port=445)],
    "junos-smb": [ServicePortRange(protocol="tcp", start_port=445, end_port=445)],
    "ldap": [ServicePortRange(protocol="tcp", start_port=389, end_port=389)],
    "junos-ldap": [ServicePortRange(protocol="tcp", start_port=389, end_port=389)],
    "ldaps": [ServicePortRange(protocol="tcp", start_port=636, end_port=636)],
    "mysql": [ServicePortRange(protocol="tcp", start_port=3306, end_port=3306)],
    "junos-mysql": [ServicePortRange(protocol="tcp", start_port=3306, end_port=3306)],
    "ms_sql": [ServicePortRange(protocol="tcp", start_port=1433, end_port=1433)],
    "junos-sqlnet-v2": [ServicePortRange(protocol="tcp", start_port=1521, end_port=1521)],
    "syslog": [ServicePortRange(protocol="udp", start_port=514, end_port=514)],
    "junos-syslog": [ServicePortRange(protocol="udp", start_port=514, end_port=514)],
}

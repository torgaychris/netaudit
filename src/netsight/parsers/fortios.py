"""Fortinet FortiOS configuration parser."""

from __future__ import annotations

import re
import shlex
from typing import Any

from netsight.models.device import (
    AddressObject,
    AdminUser,
    DeviceConfig,
    FirewallPolicy,
    FortiOSSettings,
    InterfaceConfig,
    LoggingConfig,
    ManagementSettings,
    NtpConfig,
    PasswordPolicy,
    PolicyAction,
    RoutingProtocolConfig,
    ServiceObject,
    ServicePortRange,
    SnmpCommunity,
    SnmpConfig,
    SnmpUser,
    Vendor,
    ZoneConfig,
)
from netsight.parsers.base import BaseParser
from netsight.parsers.utils import (
    BUILTIN_SERVICES,
    ip_pair_to_cidr,
    is_untrusted_zone_name,
    mask_to_cidr,
    normalize_cidr,
    parse_port_spec,
)


def _tokenize_line(line: str) -> list[str]:
    """Tokenize a FortiOS config line safely, preserving quoted strings."""
    try:
        return shlex.split(line, posix=True)
    except ValueError:
        return [tok.strip('"').strip("'") for tok in line.split()]


def _parse_fortios_tree(text: str) -> tuple[dict[str, Any], dict[str, str]]:
    """Parse FortiOS `config/edit/set/next/end` syntax into a nested dictionary."""
    root: dict[str, Any] = {}
    meta: dict[str, str] = {}
    stack: list[tuple[dict[str, Any], str]] = []
    current: dict[str, Any] = root

    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw_line = lines[i]
        stripped = raw_line.strip()
        i += 1

        if not stripped:
            continue

        if stripped.startswith("#"):
            # Example: #config-version=FG200F-7.2.5-FW-build1517-230801:opmode=0:vdom=0:user=admin
            m = re.match(r"#config-version=([A-Za-z0-9_]+)-([0-9]+\.[0-9]+\.[0-9]+)", stripped)
            if m:
                meta["platform"] = m.group(1)
                meta["os_version"] = m.group(2)
            continue

        # Handle multi-line quoted values (e.g. banners or certificates)
        quote_count = stripped.count('"') - stripped.count('\\"')
        while quote_count % 2 == 1 and i < len(lines):
            stripped += "\n" + lines[i]
            quote_count = stripped.count('"') - stripped.count('\\"')
            i += 1

        tokens = _tokenize_line(stripped)
        if not tokens:
            continue

        cmd = tokens[0].lower()

        if cmd == "config" and len(tokens) >= 2:
            section_name = " ".join(tokens[1:])
            node = current.setdefault(section_name, {})
            if not isinstance(node, dict):
                node = {}
                current[section_name] = node
            stack.append((current, "config"))
            current = node

        elif cmd == "edit" and len(tokens) >= 2:
            entry_key = tokens[1]
            entries = current.setdefault("_entries", {})
            entry_node = entries.setdefault(entry_key, {})
            stack.append((current, "edit"))
            current = entry_node

        elif cmd == "set" and len(tokens) >= 3:
            key = tokens[1]
            vals = tokens[2:]
            current[key] = vals[0] if len(vals) == 1 else vals

        elif cmd == "append" and len(tokens) >= 3:
            key = tokens[1]
            vals = tokens[2:]
            existing = current.get(key, [])
            if isinstance(existing, str):
                existing = [existing]
            current[key] = list(existing) + vals

        elif cmd == "unset" and len(tokens) >= 2:
            current.pop(tokens[1], None)

        elif cmd in {"next", "end"}:
            if stack:
                current, _ = stack.pop()

    return root, meta


def _as_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, list):
        return [str(v) for v in val]
    return [str(val)]


def _as_str(val: Any, default: str = "") -> str:
    if val is None:
        return default
    if isinstance(val, list):
        return " ".join(str(v) for v in val)
    return str(val)


class FortiOSParser(BaseParser):
    """Parser for Fortinet FortiGate / FortiOS configuration backups."""

    vendor = Vendor.FORTIOS

    def can_parse(self, text: str) -> bool:
        """Identify FortiOS configuration files."""
        sample = text[:8000]
        if "#config-version=FG" in sample or "#config-version=FT" in sample:
            return True
        has_config_sys = bool(re.search(r"(?m)^\s*config\s+system\s+global\b", sample))
        has_config_fw = bool(re.search(r"(?m)^\s*config\s+firewall\s+", sample))
        has_end = bool(re.search(r"(?m)^\s*end\s*$", sample))
        return (has_config_sys or has_config_fw) and has_end

    def parse(self, text: str, source_file: str = "") -> DeviceConfig:
        """Parse FortiOS configuration into DeviceConfig."""
        tree, meta = _parse_fortios_tree(text)

        # Handle VDOM-wrapped configs by merging root, global, and per-VDOM trees
        global_tree = tree.get("global", {}) if "global" in tree and "system global" not in tree else tree
        vdom_trees: dict[str, dict[str, Any]] = {
            k: v
            for k, v in tree.get("vdom", {}).get("_entries", {}).items()
            if isinstance(v, dict)
        }

        sys_global = global_tree.get("system global", {})
        hostname = _as_str(sys_global.get("hostname"), "fortigate-unknown")
        platform = meta.get("platform", "FortiGate")
        os_version = meta.get("os_version", "")

        management = self._parse_management(global_tree, sys_global)
        password_policy = self._parse_password_policy(global_tree, sys_global)
        admin_users = self._parse_admin_users(global_tree)
        interfaces = self._parse_interfaces(global_tree, tree, vdom_trees)
        zones = self._parse_zones(global_tree, tree, interfaces, vdom_trees)
        addresses = self._parse_addresses(tree, global_tree, vdom_trees)
        services = self._parse_services(tree, global_tree, vdom_trees)
        policies = self._parse_policies(tree, global_tree, addresses, services, vdom_trees)
        snmp = self._parse_snmp(global_tree)
        logging = self._parse_logging(global_tree, tree, vdom_trees)
        ntp = self._parse_ntp(global_tree)
        routing = self._parse_routing(tree, global_tree, vdom_trees)

        ha_cfg = global_tree.get("system ha", {})
        ha_mode = _as_str(ha_cfg.get("mode"), "standalone").lower()
        ha_enabled = ha_mode not in {"", "standalone"}
        fortios_settings = self._parse_fortios_settings(tree, global_tree, sys_global, vdom_trees)

        return DeviceConfig(
            source_file=source_file,
            vendor=Vendor.FORTIOS,
            platform=platform,
            hostname=hostname,
            os_version=os_version,
            config_format="fortios",
            raw_line_count=len(text.splitlines()),
            management=management,
            password_policy=password_policy,
            admin_users=admin_users,
            interfaces=interfaces,
            zones=zones,
            addresses=addresses,
            services=services,
            policies=policies,
            default_policy_action="deny",  # FortiOS implicit policy 0 is deny
            snmp=snmp,
            logging=logging,
            ntp=ntp,
            routing=routing,
            ha_enabled=ha_enabled,
            fortios=fortios_settings,
            metadata=meta,
        )

    def _parse_management(self, global_tree: dict[str, Any], sys_global: dict[str, Any]) -> ManagementSettings:
        admin_timeout_raw = _as_str(sys_global.get("admintimeout"), "")
        admin_timeout = int(admin_timeout_raw) if admin_timeout_raw.isdigit() else None

        https_port_raw = _as_str(sys_global.get("admin-sport"), "")
        https_port = int(https_port_raw) if https_port_raw.isdigit() else 443

        ssh_port_raw = _as_str(sys_global.get("admin-ssh-port"), "")
        ssh_port = int(ssh_port_raw) if ssh_port_raw.isdigit() else 22

        ssl_versions = _as_list(sys_global.get("admin-https-ssl-versions"))
        strong_crypto_val = _as_str(sys_global.get("strong-crypto"), "").lower()
        strong_crypto = strong_crypto_val == "enable" if strong_crypto_val else None

        pre_banner = _as_str(sys_global.get("pre-login-banner"), "").lower() == "enable"
        post_banner = _as_str(sys_global.get("post-login-banner"), "").lower() == "enable"

        auto_install = global_tree.get("system auto-install", {})
        usb_auto = None
        if auto_install:
            auto_cfg = _as_str(auto_install.get("auto-install-config"), "").lower()
            auto_img = _as_str(auto_install.get("auto-install-image"), "").lower()
            usb_auto = (auto_cfg == "enable") or (auto_img == "enable")

        # Aggregate interface allowaccess to detect management protocols enabled
        iface_entries = global_tree.get("system interface", {}).get("_entries", {})
        all_access: set[str] = set()
        for iface_data in iface_entries.values():
            for proto in _as_list(iface_data.get("allowaccess")):
                all_access.add(proto.lower())

        ssh_ciphers: list[str] = []
        if strong_crypto is True:
            ssh_ciphers.append("strong-crypto-enabled")

        return ManagementSettings(
            ssh_enabled="ssh" in all_access,
            ssh_versions=["2"],
            ssh_port=ssh_port,
            ssh_ciphers=ssh_ciphers,
            telnet_enabled="telnet" in all_access,
            http_enabled="http" in all_access,
            https_enabled="https" in all_access,
            https_port=https_port,
            tls_versions=ssl_versions,
            strong_crypto_enabled=strong_crypto,
            admin_timeout_minutes=admin_timeout,
            pre_login_banner_enabled=pre_banner,
            post_login_banner_enabled=post_banner,
            usb_auto_install=usb_auto,
        )

    def _parse_password_policy(self, global_tree: dict[str, Any], sys_global: dict[str, Any]) -> PasswordPolicy:
        pp = global_tree.get("system password-policy", {})
        enabled = _as_str(pp.get("status"), "disable").lower() == "enable"
        min_len_raw = _as_str(pp.get("minimum-length"), "")
        min_len = int(min_len_raw) if min_len_raw.isdigit() else None

        expire_status = _as_str(pp.get("expire-status"), "disable").lower() == "enable"
        expire_day_raw = _as_str(pp.get("expire-day"), "")
        expire_days = int(expire_day_raw) if (expire_status and expire_day_raw.isdigit()) else None

        lockout_thresh_raw = _as_str(sys_global.get("admin-lockout-threshold"), "")
        lockout_dur_raw = _as_str(sys_global.get("admin-lockout-duration"), "")

        return PasswordPolicy(
            enabled=enabled,
            min_length=min_len,
            require_uppercase=int(_as_str(pp.get("min-upper-case-letter"), "0") or 0) > 0,
            require_lowercase=int(_as_str(pp.get("min-lower-case-letter"), "0") or 0) > 0,
            require_numbers=int(_as_str(pp.get("min-number"), "0") or 0) > 0,
            require_symbols=int(_as_str(pp.get("min-non-alphanumeric"), "0") or 0) > 0,
            expire_days=expire_days,
            lockout_threshold=int(lockout_thresh_raw) if lockout_thresh_raw.isdigit() else None,
            lockout_duration_seconds=int(lockout_dur_raw) if lockout_dur_raw.isdigit() else None,
        )

    def _parse_admin_users(self, global_tree: dict[str, Any]) -> list[AdminUser]:
        entries = global_tree.get("system admin", {}).get("_entries", {})
        users: list[AdminUser] = []
        for username, data in entries.items():
            trusthosts: list[str] = []
            for idx in range(1, 11):
                th = data.get(f"trusthost{idx}")
                if th:
                    parts = _as_list(th)
                    if len(parts) == 2:
                        trusthosts.append(mask_to_cidr(parts[0], parts[1]))
                    elif parts:
                        trusthosts.append(parts[0])
            two_factor = _as_str(data.get("two-factor"), "disable").lower() not in {"", "disable"}
            ssh_key = bool(data.get("ssh-public-key1") or data.get("ssh-public-key2"))
            pw = _as_str(data.get("password"), "")
            pw_hash = "fortios-pbkdf2/sha256" if pw.startswith("ENC ") else ("plain/unknown" if pw else "")
            users.append(
                AdminUser(
                    username=username,
                    role=_as_str(data.get("accprofile"), ""),
                    trusted_hosts=trusthosts,
                    two_factor_enabled=two_factor,
                    has_ssh_key=ssh_key,
                    password_hash_type=pw_hash,
                    raw=data,
                )
            )
        return users

    def _parse_interfaces(
        self,
        global_tree: dict[str, Any],
        tree: dict[str, Any],
        vdom_trees: dict[str, dict[str, Any]] | None = None,
    ) -> list[InterfaceConfig]:
        entries: dict[str, Any] = {}
        entries.update(global_tree.get("system interface", {}).get("_entries", {}))
        if not entries and "system interface" in tree:
            entries.update(tree["system interface"].get("_entries", {}))
        for vtree in (vdom_trees or {}).values():
            for name, data in vtree.get("system interface", {}).get("_entries", {}).items():
                entries.setdefault(name, data)

        interfaces: list[InterfaceConfig] = []
        for name, data in entries.items():
            ip_parts = _as_list(data.get("ip"))
            ip_cidr = ip_pair_to_cidr(ip_parts[0], ip_parts[1]) if len(ip_parts) == 2 else _as_str(data.get("ip"))
            allowaccess = [a.lower() for a in _as_list(data.get("allowaccess"))]
            role = _as_str(data.get("role"), "").lower()
            status = _as_str(data.get("status"), "up").lower()
            desc = _as_str(data.get("alias") or data.get("description"), "")
            interfaces.append(
                InterfaceConfig(
                    name=name,
                    ip_address=ip_cidr,
                    allowaccess=allowaccess,
                    role=role,
                    status=status,
                    description=desc,
                )
            )
        return interfaces

    def _parse_zones(
        self,
        global_tree: dict[str, Any],
        tree: dict[str, Any],
        interfaces: list[InterfaceConfig],
        vdom_trees: dict[str, dict[str, Any]] | None = None,
    ) -> list[ZoneConfig]:
        zone_entries: dict[str, Any] = {}
        zone_entries.update(tree.get("system zone", {}).get("_entries", {}))
        zone_entries.update(global_tree.get("system zone", {}).get("_entries", {}))
        for vtree in (vdom_trees or {}).values():
            zone_entries.update(vtree.get("system zone", {}).get("_entries", {}))

        iface_by_name = {i.name: i for i in interfaces}
        zones: list[ZoneConfig] = []
        mapped_ifaces: set[str] = set()

        for zname, data in zone_entries.items():
            members = _as_list(data.get("interface"))
            mapped_ifaces.update(members)
            untrusted = is_untrusted_zone_name(zname) or any(
                iface_by_name.get(m, InterfaceConfig(name=m)).role == "wan" or is_untrusted_zone_name(m)
                for m in members
            )
            zones.append(ZoneConfig(name=zname, interfaces=members, is_untrusted=untrusted))
            for m in members:
                if m in iface_by_name:
                    iface_by_name[m].zone = zname

        # Create implicit interface-zones for ungrouped interfaces
        for iface in interfaces:
            if iface.name not in mapped_ifaces:
                untrusted = iface.role == "wan" or is_untrusted_zone_name(iface.name)
                zones.append(
                    ZoneConfig(
                        name=iface.name,
                        interfaces=[iface.name],
                        host_inbound_services=iface.allowaccess,
                        is_untrusted=untrusted,
                    )
                )
        return zones

    def _parse_addresses(
        self,
        tree: dict[str, Any],
        global_tree: dict[str, Any],
        vdom_trees: dict[str, dict[str, Any]] | None = None,
    ) -> dict[str, AddressObject]:
        addrs: dict[str, AddressObject] = {
            "all": AddressObject(name="all", kind="any", values=["0.0.0.0/0"]),
            "any": AddressObject(name="any", kind="any", values=["0.0.0.0/0"]),
        }

        addr_entries: dict[str, Any] = {}
        addr_entries.update(global_tree.get("firewall address", {}).get("_entries", {}))
        addr_entries.update(tree.get("firewall address", {}).get("_entries", {}))
        for vtree in (vdom_trees or {}).values():
            addr_entries.update(vtree.get("firewall address", {}).get("_entries", {}))

        for name, data in addr_entries.items():
            addr_type = _as_str(data.get("type"), "ipmask").lower()
            if addr_type in {"ipmask", ""}:
                sub = _as_list(data.get("subnet"))
                if len(sub) == 2:
                    cidr = mask_to_cidr(sub[0], sub[1])
                    kind = "any" if cidr == "0.0.0.0/0" else "subnet"
                    addrs[name] = AddressObject(name=name, kind=kind, values=[cidr])
                elif sub:
                    cidr = normalize_cidr(sub[0]) or sub[0]
                    addrs[name] = AddressObject(name=name, kind="subnet", values=[cidr])
                else:
                    addrs[name] = AddressObject(name=name, kind="any", values=["0.0.0.0/0"])
            elif addr_type == "iprange":
                start_ip = _as_str(data.get("start-ip"))
                end_ip = _as_str(data.get("end-ip"))
                addrs[name] = AddressObject(name=name, kind="range", values=[f"{start_ip}-{end_ip}"])
            elif addr_type == "fqdn":
                fqdn = _as_str(data.get("fqdn"))
                addrs[name] = AddressObject(name=name, kind="fqdn", values=[fqdn])
            else:
                addrs[name] = AddressObject(name=name, kind=addr_type, values=[])

        grp_entries: dict[str, Any] = {}
        grp_entries.update(global_tree.get("firewall addrgrp", {}).get("_entries", {}))
        grp_entries.update(tree.get("firewall addrgrp", {}).get("_entries", {}))
        for vtree in (vdom_trees or {}).values():
            grp_entries.update(vtree.get("firewall addrgrp", {}).get("_entries", {}))

        for name, data in grp_entries.items():
            members = _as_list(data.get("member"))
            addrs[name] = AddressObject(name=name, kind="group", members=members)

        return addrs

    def _resolve_address_cidrs(
        self,
        names: list[str],
        addresses: dict[str, AddressObject],
        seen: set[str] | None = None,
    ) -> list[str]:
        if seen is None:
            seen = set()
        cidrs: list[str] = []
        for name in names:
            if name in seen:
                continue
            seen.add(name)
            low = name.lower()
            if low in {"all", "any"}:
                cidrs.append("0.0.0.0/0")
                continue
            obj = addresses.get(name)
            if obj is None:
                norm = normalize_cidr(name)
                if norm:
                    cidrs.append(norm)
                continue
            if obj.kind == "group":
                cidrs.extend(self._resolve_address_cidrs(obj.members, addresses, seen))
            elif obj.kind in {"subnet", "any"}:
                cidrs.extend(obj.values)
            else:
                cidrs.extend(obj.values)
        return list(dict.fromkeys(cidrs))

    def _parse_services(
        self,
        tree: dict[str, Any],
        global_tree: dict[str, Any],
        vdom_trees: dict[str, dict[str, Any]] | None = None,
    ) -> dict[str, ServiceObject]:
        services: dict[str, ServiceObject] = {}
        for k, ports in BUILTIN_SERVICES.items():
            services[k.upper()] = ServiceObject(
                name=k.upper(),
                ports=ports,
                is_any=(k in {"all", "any"}),
            )

        svc_entries: dict[str, Any] = {}
        svc_entries.update(global_tree.get("firewall service custom", {}).get("_entries", {}))
        svc_entries.update(tree.get("firewall service custom", {}).get("_entries", {}))
        for vtree in (vdom_trees or {}).values():
            svc_entries.update(vtree.get("firewall service custom", {}).get("_entries", {}))

        for name, data in svc_entries.items():
            ports: list[ServicePortRange] = []
            proto = _as_str(data.get("protocol"), "TCP/UDP/SCTP").upper()
            if proto == "ICMP":
                ports.append(ServicePortRange(protocol="icmp", start_port=0, end_port=0))
            elif proto == "ALL" or name.upper() == "ALL":
                ports.append(ServicePortRange(protocol="any", start_port=0, end_port=65535))
            if data.get("tcp-portrange"):
                ports.extend(parse_port_spec("tcp", _as_str(data["tcp-portrange"])))
            if data.get("udp-portrange"):
                ports.extend(parse_port_spec("udp", _as_str(data["udp-portrange"])))
            is_any = any(p.protocol == "any" and p.start_port == 0 and p.end_port == 65535 for p in ports)
            services[name] = ServiceObject(name=name, ports=ports, is_any=is_any)

        grp_entries: dict[str, Any] = {}
        grp_entries.update(global_tree.get("firewall service group", {}).get("_entries", {}))
        grp_entries.update(tree.get("firewall service group", {}).get("_entries", {}))
        for vtree in (vdom_trees or {}).values():
            grp_entries.update(vtree.get("firewall service group", {}).get("_entries", {}))

        for name, data in grp_entries.items():
            members = _as_list(data.get("member"))
            services[name] = ServiceObject(name=name, members=members)

        return services

    def _resolve_service_ports(
        self,
        names: list[str],
        services: dict[str, ServiceObject],
        seen: set[str] | None = None,
    ) -> list[ServicePortRange]:
        if seen is None:
            seen = set()
        ports: list[ServicePortRange] = []
        for name in names:
            if name in seen:
                continue
            seen.add(name)
            obj = services.get(name) or services.get(name.upper()) or BUILTIN_SERVICES.get(name.lower())
            if isinstance(obj, list):
                ports.extend(obj)
            elif isinstance(obj, ServiceObject):
                if obj.members:
                    ports.extend(self._resolve_service_ports(obj.members, services, seen))
                ports.extend(obj.ports)
            elif name.lower() in BUILTIN_SERVICES:
                ports.extend(BUILTIN_SERVICES[name.lower()])
        return ports

    def _parse_policies(
        self,
        tree: dict[str, Any],
        global_tree: dict[str, Any],
        addresses: dict[str, AddressObject],
        services: dict[str, ServiceObject],
        vdom_trees: dict[str, dict[str, Any]] | None = None,
    ) -> list[FirewallPolicy]:
        pol_sources: list[tuple[str | None, dict[str, Any]]] = []
        root_pols = (
            tree.get("firewall policy", {}).get("_entries", {})
            or global_tree.get("firewall policy", {}).get("_entries", {})
        )
        if root_pols:
            pol_sources.append((None, root_pols))
        multi_vdom = len(vdom_trees or {}) > 1
        for vdom_name, vtree in (vdom_trees or {}).items():
            v_pols = vtree.get("firewall policy", {}).get("_entries", {})
            if v_pols:
                pol_sources.append((vdom_name, v_pols))

        policies: list[FirewallPolicy] = []
        order_idx = 0
        for vdom_name, pol_entries in pol_sources:
            for pid, data in pol_entries.items():
                action_raw = _as_str(data.get("action"), "deny").lower()
                action_map = {
                    "accept": PolicyAction.ALLOW,
                    "allow": PolicyAction.ALLOW,
                    "deny": PolicyAction.DENY,
                    "ipsec": PolicyAction.IPSEC,
                }
                action = action_map.get(action_raw, PolicyAction.UNKNOWN)
                enabled = _as_str(data.get("status"), "enable").lower() != "disable"

                logtraffic = _as_str(data.get("logtraffic"), "utm").lower()
                log_enabled = logtraffic in {"all", "utm"}

                profiles: dict[str, str] = {}
                for pkey in (
                    "ips-sensor",
                    "av-profile",
                    "webfilter-profile",
                    "dnsfilter-profile",
                    "application-list",
                    "ssl-ssh-profile",
                ):
                    if data.get(pkey):
                        profiles[pkey] = _as_str(data[pkey])

                utm_enabled = _as_str(data.get("utm-status"), "disable").lower() == "enable" or bool(
                    {k: v for k, v in profiles.items() if k != "ssl-ssh-profile"}
                )

                src_addrs = _as_list(data.get("srcaddr"))
                dst_addrs = _as_list(data.get("dstaddr"))
                svcs = _as_list(data.get("service"))
                src_zones = _as_list(data.get("srcintf"))
                dst_zones = _as_list(data.get("dstintf"))
                if multi_vdom and vdom_name:
                    src_zones = [f"{vdom_name}:{z}" for z in src_zones]
                    dst_zones = [f"{vdom_name}:{z}" for z in dst_zones]
                    full_pid = f"{vdom_name}:{pid}"
                else:
                    full_pid = str(pid)

                policies.append(
                    FirewallPolicy(
                        id=full_pid,
                        name=_as_str(data.get("name"), f"policy-{pid}"),
                        order_index=order_idx,
                        enabled=enabled,
                        src_zones=src_zones,
                        dst_zones=dst_zones,
                        src_addresses=src_addrs,
                        dst_addresses=dst_addrs,
                        services=svcs,
                        action=action,
                        log_enabled=log_enabled,
                        log_mode=logtraffic,
                        utm_enabled=utm_enabled,
                        security_profiles=profiles,
                        nat_enabled=_as_str(data.get("nat"), "disable").lower() == "enable",
                        comments=_as_str(data.get("comments"), ""),
                        resolved_src_cidrs=self._resolve_address_cidrs(src_addrs, addresses),
                        resolved_dst_cidrs=self._resolve_address_cidrs(dst_addrs, addresses),
                        resolved_ports=self._resolve_service_ports(svcs, services),
                    )
                )
                order_idx += 1
        return policies

    def _parse_snmp(self, global_tree: dict[str, Any]) -> SnmpConfig:
        sysinfo = global_tree.get("system snmp sysinfo", {})
        enabled = _as_str(sysinfo.get("status"), "disable").lower() == "enable"

        communities: list[SnmpCommunity] = []
        comm_entries = global_tree.get("system snmp community", {}).get("_entries", {})
        for _, data in comm_entries.items():
            cname = _as_str(data.get("name"), "unknown")
            status = _as_str(data.get("status"), "enable").lower()
            v1 = _as_str(data.get("query-v1-status"), "enable").lower() == "enable"
            v2c = _as_str(data.get("query-v2c-status"), "enable").lower() == "enable"
            hosts = data.get("hosts", {}).get("_entries", {})
            clients = [_as_str(h.get("ip")) for h in hosts.values() if h.get("ip")]
            has_wildcard = any("0.0.0.0 0.0.0.0" in c or c == "0.0.0.0/0" for c in clients)
            restricted = bool(clients) and not has_wildcard
            rw = _as_str(data.get("events"), "")
            communities.append(
                SnmpCommunity(
                    name=cname,
                    access="read-write" if "write" in rw.lower() else "read-only",
                    v1_enabled=v1,
                    v2c_enabled=v2c,
                    hosts_restricted=restricted,
                    clients=clients,
                    status=status,
                )
            )

        v3_users: list[SnmpUser] = []
        user_entries = global_tree.get("system snmp user", {}).get("_entries", {})
        for uname, data in user_entries.items():
            sec_level = _as_str(data.get("security-level"), "no-auth-no-priv")
            v3_users.append(
                SnmpUser(
                    name=uname,
                    security_level=sec_level,
                    auth_proto=_as_str(data.get("auth-proto"), ""),
                    priv_proto=_as_str(data.get("priv-proto"), ""),
                )
            )

        return SnmpConfig(enabled=enabled, communities=communities, v3_users=v3_users)

    def _parse_logging(
        self,
        global_tree: dict[str, Any],
        tree: dict[str, Any],
        vdom_trees: dict[str, dict[str, Any]] | None = None,
    ) -> LoggingConfig:
        syslog_servers: list[str] = []
        syslog_enabled = False
        syslog_tls = False

        trees = [global_tree, tree, *(vdom_trees or {}).values()]
        for scope in trees:
            for key in ("log syslogd setting", "log syslogd2 setting", "log syslogd3 setting", "log syslogd4 setting"):
                sec = scope.get(key) or {}
                if _as_str(sec.get("status"), "disable").lower() == "enable":
                    syslog_enabled = True
                    srv = _as_str(sec.get("server"))
                    if srv and srv not in syslog_servers:
                        syslog_servers.append(srv)
                    enc = _as_str(sec.get("enc-algorithm"), "").lower()
                    if enc and enc != "disable":
                        syslog_tls = True

        local_enabled = False
        severity = ""
        for scope in trees:
            disk_sec = scope.get("log disk setting") or {}
            mem_sec = scope.get("log memory setting") or {}
            if (
                _as_str(disk_sec.get("status"), "disable").lower() == "enable"
                or _as_str(mem_sec.get("status"), "disable").lower() == "enable"
            ):
                local_enabled = True
            if not severity:
                filter_sec = scope.get("log syslogd filter") or {}
                severity = _as_str(filter_sec.get("severity"), "")

        return LoggingConfig(
            syslog_enabled=syslog_enabled,
            syslog_servers=syslog_servers,
            syslog_tls=syslog_tls,
            local_logging_enabled=local_enabled,
            log_severity=severity,
            log_user_commands=syslog_enabled or local_enabled,
        )

    def _parse_ntp(self, global_tree: dict[str, Any]) -> NtpConfig:
        ntp_sec = global_tree.get("system ntp", {})
        ntpsync = _as_str(ntp_sec.get("ntpsync"), "enable").lower() == "enable"
        ntp_type = _as_str(ntp_sec.get("type"), "fortiguard").lower()
        srv_entries = ntp_sec.get("ntpserver", {}).get("_entries", {})
        servers: list[str] = []
        auth_enabled = False
        for _, data in srv_entries.items():
            srv = _as_str(data.get("server"))
            if srv:
                servers.append(srv)
            if _as_str(data.get("authentication"), "disable").lower() == "enable":
                auth_enabled = True
        if ntp_type == "fortiguard" and not servers:
            servers.append("fortiguard-ntp")
        return NtpConfig(enabled=ntpsync and bool(servers), servers=servers, authentication_enabled=auth_enabled)

    def _parse_routing(
        self,
        tree: dict[str, Any],
        global_tree: dict[str, Any],
        vdom_trees: dict[str, dict[str, Any]] | None = None,
    ) -> RoutingProtocolConfig:
        trees = [tree, global_tree, *(vdom_trees or {}).values()]
        bgp_enabled = False
        bgp_total = 0
        bgp_unauth: list[str] = []
        ospf_enabled = False
        ospf_unauth: list[str] = []

        seen_bgp: set[str] = set()
        for scope in trees:
            bgp_sec = scope.get("router bgp") or {}
            bgp_neighbors = bgp_sec.get("neighbor", {}).get("_entries", {})
            if bgp_neighbors or bgp_sec.get("as"):
                bgp_enabled = True
            for nbr_ip, data in bgp_neighbors.items():
                if nbr_ip in seen_bgp:
                    continue
                seen_bgp.add(nbr_ip)
                bgp_total += 1
                if not data.get("password"):
                    bgp_unauth.append(nbr_ip)

            ospf_sec = scope.get("router ospf") or {}
            ospf_ifaces = ospf_sec.get("ospf-interface", {}).get("_entries", {})
            ospf_areas = ospf_sec.get("area", {}).get("_entries", {})
            if ospf_ifaces or ospf_areas or ospf_sec.get("router-id"):
                ospf_enabled = True
            for area_id, data in ospf_areas.items():
                if _as_str(data.get("authentication"), "none").lower() in {"none", ""}:
                    if not any(
                        _as_str(iface.get("authentication"), "none").lower() in {"md5", "message-digest"}
                        for iface in ospf_ifaces.values()
                    ):
                        label = f"area-{area_id}"
                        if label not in ospf_unauth:
                            ospf_unauth.append(label)

        return RoutingProtocolConfig(
            bgp_enabled=bgp_enabled,
            bgp_neighbors_total=bgp_total,
            bgp_neighbors_unauthenticated=bgp_unauth,
            ospf_enabled=ospf_enabled,
            ospf_areas_unauthenticated=ospf_unauth,
        )

    def _parse_fortios_settings(
        self,
        tree: dict[str, Any],
        global_tree: dict[str, Any],
        sys_global: dict[str, Any],
        vdom_trees: dict[str, dict[str, Any]] | None = None,
    ) -> FortiOSSettings:
        def sec(name: str) -> dict[str, Any]:
            if name in tree and tree[name]:
                return tree[name]
            if name in global_tree and global_tree[name]:
                return global_tree[name]
            for vtree in (vdom_trees or {}).values():
                if name in vtree and vtree[name]:
                    return vtree[name]
            return {}

        dns_sec = sec("system dns")
        sys_settings = sec("system settings")
        strict_src = None
        if "strict-src-check" in sys_settings:
            strict_src = _as_str(sys_settings.get("strict-src-check")).lower() == "enable"

        https_redir = None
        if "admin-https-redirect" in sys_global:
            https_redir = _as_str(sys_global.get("admin-https-redirect")).lower() == "enable"

        hsts_raw = _as_str(sys_global.get("admin-hsts-max-age"), "")
        hsts_age = int(hsts_raw) if hsts_raw.isdigit() else None

        zone_intrazone: dict[str, str] = {}
        for zname, zdata in sec("system zone").get("_entries", {}).items():
            zone_intrazone[zname] = _as_str(zdata.get("intrazone"), "allow").lower()

        ha_sec = global_tree.get("system ha", {})
        ha_mode = _as_str(ha_sec.get("mode"), "standalone").lower()
        ha_enc = _as_str(ha_sec.get("encryption"), "disable").lower() == "enable"
        ha_pw = bool(ha_sec.get("password"))
        ha_hbdev = _as_list(ha_sec.get("hbdev"))
        ha_mon = _as_list(ha_sec.get("monitor"))

        ips_global = sec("ips global")
        ips_fail_open = _as_str(ips_global.get("fail-open"), "").lower()

        dos_count = len(sec("firewall DoS-policy").get("_entries", {})) + len(
            sec("firewall DoS-policy6").get("_entries", {})
        )
        local_in_count = len(sec("firewall local-in-policy").get("_entries", {}))

        av_profiles = sec("antivirus profile").get("_entries", {})
        ips_sensors = sec("ips sensor").get("_entries", {})
        webfilter_profiles = sec("webfilter profile").get("_entries", {})
        dnsfilter_profiles = sec("dnsfilter profile").get("_entries", {})
        app_control_profiles = sec("application list").get("_entries", {})
        ssl_ssh_profiles = list(sec("firewall ssl-ssh-profile").get("_entries", {}).keys())

        csf_sec = sec("system csf")
        csf_status = _as_str(csf_sec.get("status"), "").lower()
        csf_trusted = len(csf_sec.get("trusted-list", {}).get("_entries", {}))
        auto_stitches = len(sec("system automation-stitch").get("_entries", {}))

        ssl_vpn = sec("vpn ssl settings")
        ssl_port = _as_str(ssl_vpn.get("port"), "")
        ssl_src_iface = _as_list(ssl_vpn.get("source-interface"))
        ssl_src_addr = _as_list(ssl_vpn.get("source-address"))
        ssl_vpn_enabled = bool(ssl_vpn) and (bool(ssl_port) or bool(ssl_src_iface))
        ssl_src_restricted = bool(ssl_src_iface) and (
            bool(ssl_src_addr) and not any(a.lower() == "all" for a in ssl_src_addr)
        )

        p1_list: list[dict[str, Any]] = []
        for pname, pdata in sec("vpn ipsec phase1-interface").get("_entries", {}).items():
            p1_list.append(
                {
                    "name": pname,
                    "ike_version": _as_str(pdata.get("ike-version"), "1"),
                    "proposal": _as_list(pdata.get("proposal")),
                    "dhgrp": _as_list(pdata.get("dhgrp")),
                    "authmethod": _as_str(pdata.get("authmethod"), "psk"),
                }
            )

        p2_list: list[dict[str, Any]] = []
        for pname, pdata in sec("vpn ipsec phase2-interface").get("_entries", {}).items():
            p2_list.append(
                {
                    "name": pname,
                    "proposal": _as_list(pdata.get("proposal")),
                    "pfs": _as_str(pdata.get("pfs"), "enable").lower(),
                    "dhgrp": _as_list(pdata.get("dhgrp")),
                }
            )

        faz = sec("log fortianalyzer setting")
        faz_enabled = _as_str(faz.get("status"), "disable").lower() == "enable"
        faz_enc = _as_str(faz.get("enc-algorithm"), "").lower()

        eventfilter = {k: _as_str(v).lower() for k, v in sec("log eventfilter").items() if not k.startswith("_")}
        log_setting = {k: _as_str(v).lower() for k, v in sec("log setting").items() if not k.startswith("_")}

        autoupdate = sec("system autoupdate schedule")
        autoupdate_enabled = None
        if autoupdate:
            autoupdate_enabled = _as_str(autoupdate.get("status"), "enable").lower() == "enable"

        remote_aaa: list[str] = []
        for aaa_sec_name in ("user radius", "user ldap", "user tacacs+"):
            for srv_name in sec(aaa_sec_name).get("_entries", {}).keys():
                remote_aaa.append(f"{aaa_sec_name}:{srv_name}")

        snmp_v3_restricted: dict[str, bool] = {}
        for uname, udata in global_tree.get("system snmp user", {}).get("_entries", {}).items():
            hosts = udata.get("hosts", {}).get("_entries", {})
            clients = [_as_str(h.get("ip")) for h in hosts.values() if h.get("ip")]
            has_wildcard = any("0.0.0.0 0.0.0.0" in c or c == "0.0.0.0/0" for c in clients)
            snmp_v3_restricted[uname] = bool(clients) and not has_wildcard

        return FortiOSSettings(
            dns_primary=_as_str(dns_sec.get("primary"), ""),
            dns_secondary=_as_str(dns_sec.get("secondary"), ""),
            dns_over_tls=_as_str(dns_sec.get("dns-over-tls"), "").lower(),
            timezone=_as_str(sys_global.get("timezone"), ""),
            strict_src_check=strict_src,
            admin_https_redirect=https_redir,
            admin_hsts_max_age=hsts_age,
            zone_intrazone=zone_intrazone,
            ha_mode=ha_mode,
            ha_encryption=ha_enc,
            ha_password_set=ha_pw,
            ha_hbdev=ha_hbdev,
            ha_monitor=ha_mon,
            ips_fail_open=ips_fail_open,
            dos_policies_count=dos_count,
            local_in_policies_count=local_in_count,
            av_profiles=av_profiles,
            ips_sensors=ips_sensors,
            webfilter_profiles=webfilter_profiles,
            dnsfilter_profiles=dnsfilter_profiles,
            app_control_profiles=app_control_profiles,
            ssl_ssh_profiles=ssl_ssh_profiles,
            csf_status=csf_status,
            csf_group_name=_as_str(csf_sec.get("group-name"), ""),
            csf_trusted_list_count=csf_trusted,
            automation_stitches_count=auto_stitches,
            ssl_vpn_enabled=ssl_vpn_enabled,
            ssl_vpn_min_proto=_as_str(ssl_vpn.get("ssl-min-proto-ver"), "").lower(),
            ssl_vpn_algorithm=_as_str(ssl_vpn.get("algorithm"), "").lower(),
            ssl_vpn_tls10_disabled=_as_str(ssl_vpn.get("tlsv1-0"), "enable").lower() == "disable",
            ssl_vpn_tls11_disabled=_as_str(ssl_vpn.get("tlsv1-1"), "enable").lower() == "disable",
            ssl_vpn_source_restricted=ssl_src_restricted,
            ipsec_phase1=p1_list,
            ipsec_phase2=p2_list,
            fortianalyzer_enabled=faz_enabled,
            fortianalyzer_enc=faz_enc,
            log_eventfilter=eventfilter,
            log_setting=log_setting,
            autoupdate_enabled=autoupdate_enabled,
            remote_aaa_servers=remote_aaa,
            snmp_v3_hosts_restricted=snmp_v3_restricted,
        )

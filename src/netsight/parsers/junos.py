"""Juniper Junos configuration parser (supports both hierarchical `{}` and `set` formats)."""

from __future__ import annotations

import re
import shlex
from typing import Any

from netsight.models.device import (
    AddressObject,
    AdminUser,
    DeviceConfig,
    FirewallPolicy,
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
    StatelessFilterTerm,
    Vendor,
    ZoneConfig,
)
from netsight.parsers.base import BaseParser
from netsight.parsers.utils import (
    BUILTIN_SERVICES,
    is_untrusted_zone_name,
    normalize_cidr,
    parse_port_spec,
)


def _strip_junos_comments(text: str) -> str:
    """Remove C-style /* ... */ block comments and # line comments outside quotes."""
    # Remove /* ... */ comments
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    cleaned_lines: list[str] = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("#") or s.startswith("/*"):
            continue
        cleaned_lines.append(line)
    return "\n".join(cleaned_lines)


def _parse_set_tree(text: str) -> dict[str, Any]:
    """Parse Junos `set ...` and `deactivate ...` commands into a nested dict tree."""
    root: dict[str, Any] = {}
    inactive_paths: list[list[str]] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        is_deactivate = False
        if line.startswith("set "):
            body = line[4:]
        elif line.startswith("deactivate "):
            body = line[11:]
            is_deactivate = True
        else:
            continue

        try:
            tokens = shlex.split(body, posix=True)
        except ValueError:
            tokens = [t.strip('"').strip("'") for t in body.split()]
        if not tokens:
            continue

        if is_deactivate:
            inactive_paths.append(tokens)
            continue

        cur: Any = root
        for tok in tokens[:-1]:
            if not isinstance(cur, dict):
                break
            nxt = cur.get(tok)
            if nxt is None or not isinstance(nxt, dict):
                cur[tok] = {}
            cur = cur[tok]
        last = tokens[-1]
        if isinstance(cur, dict):
            # Keep last token as a marker key or list leaf
            if last not in cur:
                cur[last] = {}

    for path in inactive_paths:
        cur: Any = root
        for tok in path:
            if not isinstance(cur, dict) or tok not in cur:
                cur = None
                break
            cur = cur[tok]
        if isinstance(cur, dict):
            cur["_inactive"] = True

    return root


def _tokenize_junos_hierarchical(text: str) -> list[str]:
    """Tokenize Junos hierarchical configuration into braces, semicolons, brackets, and words."""
    tokens: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch in "{};[]":
            tokens.append(ch)
            i += 1
            continue
        if ch == '"':
            j = i + 1
            buf: list[str] = []
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j + 1])
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                buf.append(text[j])
                j += 1
            tokens.append("".join(buf))
            i = j
            continue
        j = i
        while j < n and not text[j].isspace() and text[j] not in "{};[]\"":
            j += 1
        tokens.append(text[i:j])
        i = j
    return tokens


def _parse_hierarchical_tree(text: str) -> dict[str, Any]:
    """Parse Junos `{ ... ; }` configuration into a nested ordered dict."""
    tokens = _tokenize_junos_hierarchical(text)
    root: dict[str, Any] = {}

    def parse_block(idx: int, target: dict[str, Any]) -> int:
        stmt: list[str] = []
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "}":
                return idx + 1
            if tok == ";":
                _insert_statement(target, stmt)
                stmt = []
                idx += 1
                continue
            if tok == "{":
                inactive = False
                if stmt and stmt[0] == "inactive:":
                    inactive = True
                    stmt = stmt[1:]
                cur = target
                for key in stmt:
                    nxt = cur.get(key)
                    if not isinstance(nxt, dict):
                        nxt = {}
                        cur[key] = nxt
                    cur = nxt
                if inactive:
                    cur["_inactive"] = True
                stmt = []
                idx = parse_block(idx + 1, cur)
                continue
            if tok == "[":
                # Collect bracketed list items up to ']'
                items: list[str] = []
                idx += 1
                while idx < len(tokens) and tokens[idx] != "]":
                    items.append(tokens[idx])
                    idx += 1
                idx += 1  # skip ']'
                # Store list under statement path when ';' follows
                if idx < len(tokens) and tokens[idx] == ";":
                    idx += 1
                _insert_list_statement(target, stmt, items)
                stmt = []
                continue
            stmt.append(tok)
            idx += 1
        return idx

    parse_block(0, root)
    return root


def _insert_statement(target: dict[str, Any], stmt: list[str]) -> None:
    if not stmt:
        return
    if stmt[0] == "inactive:":
        # Skip inactive leaf statements so disabled features don't look active
        return
    cur = target
    for key in stmt[:-1]:
        nxt = cur.get(key)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[key] = nxt
        cur = nxt
    leaf = stmt[-1]
    if leaf not in cur:
        cur[leaf] = {}


def _insert_list_statement(target: dict[str, Any], stmt: list[str], items: list[str]) -> None:
    if not stmt:
        return
    if stmt[0] == "inactive:":
        return
    cur = target
    for key in stmt:
        nxt = cur.get(key)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[key] = nxt
        cur = nxt
    for item in items:
        cur.setdefault(item, {})


def _get_in(tree: dict[str, Any], *path: str) -> dict[str, Any]:
    cur: Any = tree
    for p in path:
        if not isinstance(cur, dict) or p not in cur:
            return {}
        cur = cur[p]
    return cur if isinstance(cur, dict) else {}


def _first_key(node: dict[str, Any], default: str = "") -> str:
    for k in node:
        if not k.startswith("_"):
            return k
    return default


def _keys(node: dict[str, Any]) -> list[str]:
    return [k for k in node if not k.startswith("_")]


class JunosParser(BaseParser):
    """Parser for Juniper Junos OS (SRX firewalls, EX/QFX switches, MX routers)."""

    vendor = Vendor.JUNOS

    def can_parse(self, text: str) -> bool:
        """Identify Junos hierarchical or set-format configurations."""
        sample = text[:8000]
        set_matches = len(
            re.findall(
                r"(?m)^\s*set\s+(?:system|security|interfaces|protocols|firewall|snmp|chassis|routing-options)\b",
                sample,
            )
        )
        if set_matches >= 2:
            return True

        has_sys = bool(re.search(r"(?m)^\s*system\s*\{", sample))
        has_junos_blocks = bool(
            re.search(r"(?m)^\s*(?:security|interfaces|protocols|firewall|snmp|chassis)\s*\{", sample)
        )
        has_version_semi = bool(re.search(r"(?m)^\s*version\s+[0-9]+\.[0-9]+", sample))
        return has_sys and (has_junos_blocks or has_version_semi)

    def parse(self, text: str, source_file: str = "") -> DeviceConfig:
        """Parse Junos configuration into canonical DeviceConfig."""
        cleaned = _strip_junos_comments(text)
        set_lines = [ln for ln in cleaned.splitlines() if ln.strip().startswith(("set ", "deactivate "))]
        has_block_braces = bool(re.search(r"(?m)^\s*[A-Za-z0-9_.-]+(?:\s+[^\s{]+)*\s*\{\s*$", cleaned))
        is_set_format = len(set_lines) >= 2 and not has_block_braces

        if is_set_format:
            tree = _parse_set_tree(cleaned)
            cfg_format = "junos-set"
        else:
            tree = _parse_hierarchical_tree(cleaned)
            cfg_format = "junos-hierarchical"

        sys_node = _get_in(tree, "system")
        hostname = _first_key(_get_in(sys_node, "host-name"), "junos-unknown")
        os_version = _first_key(_get_in(tree, "version"), "")
        is_srx = "security" in tree
        platform = "Juniper SRX" if is_srx else "Juniper Junos"

        management = self._parse_management(sys_node)
        password_policy = self._parse_password_policy(sys_node)
        admin_users = self._parse_admin_users(sys_node)
        interfaces = self._parse_interfaces(tree)
        zones = self._parse_zones(tree, interfaces)
        addresses, zone_addresses = self._parse_addresses_with_zones(tree)
        services = self._parse_services(tree)
        policies, default_pol = self._parse_policies(tree, addresses, services, zone_addresses=zone_addresses)
        stateless_filters = self._parse_stateless_filters(tree)
        snmp = self._parse_snmp(tree)
        logging = self._parse_logging(sys_node)
        ntp = self._parse_ntp(sys_node)
        routing = self._parse_routing(tree)
        ha_enabled = bool(_get_in(tree, "chassis", "cluster") or _get_in(tree, "chassis", "redundancy"))

        return DeviceConfig(
            source_file=source_file,
            vendor=Vendor.JUNOS,
            platform=platform,
            hostname=hostname,
            os_version=os_version,
            config_format=cfg_format,
            raw_line_count=len(text.splitlines()),
            management=management,
            password_policy=password_policy,
            admin_users=admin_users,
            interfaces=interfaces,
            zones=zones,
            addresses=addresses,
            services=services,
            policies=policies,
            stateless_filters=stateless_filters,
            default_policy_action=default_pol,
            snmp=snmp,
            logging=logging,
            ntp=ntp,
            routing=routing,
            ha_enabled=ha_enabled,
        )

    def _parse_management(self, sys_node: dict[str, Any]) -> ManagementSettings:
        services_node = _get_in(sys_node, "services")
        ssh_node = _get_in(services_node, "ssh")
        ssh_enabled = bool(ssh_node) and not ssh_node.get("_inactive", False)

        ssh_versions = _keys(_get_in(ssh_node, "protocol-version"))
        if ssh_enabled and not ssh_versions:
            ssh_versions = ["v2"]

        ssh_root = _first_key(_get_in(ssh_node, "root-login"), "")
        ssh_ciphers = _keys(_get_in(ssh_node, "ciphers"))
        ssh_macs = _keys(_get_in(ssh_node, "macs"))
        ssh_kex = _keys(_get_in(ssh_node, "key-exchange"))

        telnet_node = _get_in(services_node, "telnet")
        telnet_enabled = bool("telnet" in services_node and not telnet_node.get("_inactive", False))

        ftp_node = _get_in(services_node, "ftp")
        ftp_enabled = bool("ftp" in services_node and not ftp_node.get("_inactive", False))

        web_node = _get_in(services_node, "web-management")
        http_enabled = "http" in web_node and not _get_in(web_node, "http").get("_inactive", False)
        https_node = _get_in(web_node, "https")
        https_enabled = "https" in web_node and not https_node.get("_inactive", False)

        tls_versions: list[str] = []
        if https_enabled:
            tls_versions.extend(_keys(_get_in(https_node, "ssl-protocol")))
            tls_versions.extend(_keys(_get_in(https_node, "tls-version")))
            for cipher in _keys(_get_in(https_node, "ciphers")):
                low = cipher.lower()
                if low in {"weak", "tls1", "tls10", "tls1.0", "sslv3"}:
                    tls_versions.append("tls1.0" if low in {"weak", "tls1", "tls10"} else low)
                else:
                    tls_versions.append(cipher)
            tls_versions = list(dict.fromkeys(tls_versions))

        login_node = _get_in(sys_node, "login")
        idle_str = _first_key(_get_in(login_node, "idle-timeout"), "")
        idle_min = int(idle_str) if idle_str.isdigit() else None

        pre_banner_text = _first_key(_get_in(login_node, "message"), "")
        post_banner_text = _first_key(_get_in(login_node, "announcement"), "")

        ports_node = _get_in(sys_node, "ports")
        console_insecure = "insecure" in _get_in(ports_node, "console")

        return ManagementSettings(
            ssh_enabled=ssh_enabled,
            ssh_versions=ssh_versions,
            ssh_root_login=ssh_root,
            ssh_ciphers=ssh_ciphers,
            ssh_macs=ssh_macs,
            ssh_kex=ssh_kex,
            ssh_port=22 if ssh_enabled else None,
            telnet_enabled=telnet_enabled,
            http_enabled=http_enabled,
            https_enabled=https_enabled,
            ftp_enabled=ftp_enabled,
            tls_versions=tls_versions,
            admin_timeout_minutes=idle_min,
            pre_login_banner_enabled=bool(pre_banner_text),
            pre_login_banner_text=pre_banner_text,
            post_login_banner_enabled=bool(post_banner_text),
            console_insecure=console_insecure,
        )

    def _parse_password_policy(self, sys_node: dict[str, Any]) -> PasswordPolicy:
        login_node = _get_in(sys_node, "login")
        pw_node = _get_in(login_node, "password")
        retry_node = _get_in(login_node, "retry-options")

        min_len_str = _first_key(_get_in(pw_node, "minimum-length"), "")
        min_len = int(min_len_str) if min_len_str.isdigit() else None

        thresh_str = _first_key(_get_in(retry_node, "tries-before-disconnect"), "")
        lockout_str = _first_key(_get_in(retry_node, "lockout-period"), "")

        fmt = _first_key(_get_in(pw_node, "format"), "")
        enabled = bool(pw_node) or bool(retry_node)

        return PasswordPolicy(
            enabled=enabled,
            min_length=min_len,
            require_uppercase="character-sets" in pw_node or bool(fmt),
            require_lowercase="character-sets" in pw_node or bool(fmt),
            require_numbers="character-sets" in pw_node or bool(fmt),
            require_symbols="character-sets" in pw_node or bool(fmt),
            lockout_threshold=int(thresh_str) if thresh_str.isdigit() else None,
            lockout_duration_seconds=(int(lockout_str) * 60) if lockout_str.isdigit() else None,
        )

    def _parse_admin_users(self, sys_node: dict[str, Any]) -> list[AdminUser]:
        users_node = _get_in(sys_node, "login", "user")
        users: list[AdminUser] = []
        for uname in _keys(users_node):
            udata = _get_in(users_node, uname)
            uclass = _first_key(_get_in(udata, "class"), "")
            auth = _get_in(udata, "authentication")
            has_ssh = any(k.startswith("ssh-") for k in _keys(auth))
            pw_type = ""
            if "encrypted-password" in auth:
                pw_type = "junos-encrypted"
            elif "plain-text-password" in auth:
                pw_type = "plain-text"
            users.append(
                AdminUser(
                    username=uname,
                    role=uclass,
                    has_ssh_key=has_ssh,
                    password_hash_type=pw_type,
                    raw=udata,
                )
            )
        return users

    def _parse_interfaces(self, tree: dict[str, Any]) -> list[InterfaceConfig]:
        ifaces_node = _get_in(tree, "interfaces")
        interfaces: list[InterfaceConfig] = []
        for ifname in _keys(ifaces_node):
            idata = _get_in(ifaces_node, ifname)
            desc = _first_key(_get_in(idata, "description"), "")
            status = "down" if "disable" in idata else "up"
            units = _get_in(idata, "unit")
            if not units:
                interfaces.append(InterfaceConfig(name=ifname, description=desc, status=status))
                continue
            for unit_id in _keys(units):
                udata = _get_in(units, unit_id)
                inet = _get_in(udata, "family", "inet")
                addr = _first_key(_get_in(inet, "address"), "")
                filt_in = _first_key(_get_in(inet, "filter", "input"), "")
                filt_out = _first_key(_get_in(inet, "filter", "output"), "")
                full_name = f"{ifname}.{unit_id}" if unit_id != "0" else f"{ifname}.0"
                interfaces.append(
                    InterfaceConfig(
                        name=full_name,
                        ip_address=addr,
                        description=desc,
                        status=status,
                        ingress_filter=filt_in,
                        egress_filter=filt_out,
                    )
                )
        return interfaces

    def _parse_zones(self, tree: dict[str, Any], interfaces: list[InterfaceConfig]) -> list[ZoneConfig]:
        zones_node = _get_in(tree, "security", "zones", "security-zone")
        iface_map = {i.name: i for i in interfaces}
        zones: list[ZoneConfig] = []
        for zname in _keys(zones_node):
            zdata = _get_in(zones_node, zname)
            ifaces = _keys(_get_in(zdata, "interfaces"))
            host_inbound = _get_in(zdata, "host-inbound-traffic")
            sys_svcs = _keys(_get_in(host_inbound, "system-services"))
            protos = _keys(_get_in(host_inbound, "protocols"))

            # Also check interface-level host-inbound-traffic overrides
            for ifn in ifaces:
                if_hi = _get_in(zdata, "interfaces", ifn, "host-inbound-traffic")
                sys_svcs.extend(_keys(_get_in(if_hi, "system-services")))
                protos.extend(_keys(_get_in(if_hi, "protocols")))

            sys_svcs = list(dict.fromkeys(sys_svcs))
            protos = list(dict.fromkeys(protos))
            untrusted = is_untrusted_zone_name(zname)

            zones.append(
                ZoneConfig(
                    name=zname,
                    interfaces=ifaces,
                    host_inbound_services=sys_svcs,
                    host_inbound_protocols=protos,
                    is_untrusted=untrusted,
                )
            )
            for ifn in ifaces:
                if ifn in iface_map:
                    iface_map[ifn].zone = zname
                    iface_map[ifn].allowaccess = list(dict.fromkeys(iface_map[ifn].allowaccess + sys_svcs))
        return zones

    def _parse_addresses(self, tree: dict[str, Any]) -> dict[str, AddressObject]:
        addrs, _ = self._parse_addresses_with_zones(tree)
        return addrs

    def _parse_addresses_with_zones(
        self, tree: dict[str, Any]
    ) -> tuple[dict[str, AddressObject], dict[str, dict[str, AddressObject]]]:
        addrs: dict[str, AddressObject] = {
            "any": AddressObject(name="any", kind="any", values=["0.0.0.0/0"]),
            "any-ipv4": AddressObject(name="any-ipv4", kind="any", values=["0.0.0.0/0"]),
            "all": AddressObject(name="all", kind="any", values=["0.0.0.0/0"]),
        }
        zone_addrs: dict[str, dict[str, AddressObject]] = {}

        def extract_book(book_node: dict[str, Any], target: dict[str, AddressObject]) -> None:
            for aname in _keys(_get_in(book_node, "address")):
                adata = _get_in(book_node, "address", aname)
                # Junos address can be `address <name> 10.0.0.0/8;` or `address <name> { 10.0.0.0/8; }` or `dns-name`
                cidr_candidate = _first_key(adata, "")
                if cidr_candidate == "dns-name":
                    fqdn = _first_key(_get_in(adata, "dns-name"), "")
                    target[aname] = AddressObject(name=aname, kind="fqdn", values=[fqdn])
                elif cidr_candidate:
                    norm = normalize_cidr(cidr_candidate) or cidr_candidate
                    target[aname] = AddressObject(name=aname, kind="subnet", values=[norm])

            for sname in _keys(_get_in(book_node, "address-set")):
                sdata = _get_in(book_node, "address-set", sname)
                members = _keys(_get_in(sdata, "address")) + _keys(_get_in(sdata, "address-set"))
                target[sname] = AddressObject(name=sname, kind="group", members=members)

        # Global address book
        extract_book(_get_in(tree, "security", "address-book", "global"), addrs)
        # Zone-level address books
        zones_node = _get_in(tree, "security", "zones", "security-zone")
        for zname in _keys(zones_node):
            zbook: dict[str, AddressObject] = {}
            extract_book(_get_in(zones_node, zname, "address-book"), zbook)
            if zbook:
                zone_addrs[zname] = zbook
                addrs.update(zbook)

        return addrs, zone_addrs

    def _resolve_address_cidrs(
        self,
        names: list[str],
        addresses: dict[str, AddressObject],
        seen: set[str] | None = None,
        zone_book: dict[str, AddressObject] | None = None,
    ) -> list[str]:
        if seen is None:
            seen = set()
        cidrs: list[str] = []
        for name in names:
            if name in seen:
                continue
            seen.add(name)
            if name.lower() in {"any", "any-ipv4", "all"}:
                cidrs.append("0.0.0.0/0")
                continue
            obj = (zone_book or {}).get(name) or addresses.get(name)
            if obj is None:
                norm = normalize_cidr(name)
                if norm:
                    cidrs.append(norm)
                continue
            if obj.kind == "group":
                cidrs.extend(self._resolve_address_cidrs(obj.members, addresses, seen, zone_book=zone_book))
            else:
                cidrs.extend(obj.values)
        return list(dict.fromkeys(cidrs))

    def _parse_services(self, tree: dict[str, Any]) -> dict[str, ServiceObject]:
        services: dict[str, ServiceObject] = {}
        for k, ports in BUILTIN_SERVICES.items():
            services[k] = ServiceObject(name=k, ports=ports, is_any=(k in {"any", "all"}))

        apps_node = _get_in(tree, "applications")
        for aname in _keys(_get_in(apps_node, "application")):
            adata = _get_in(apps_node, "application", aname)
            ports: list[ServicePortRange] = []
            proto = _first_key(_get_in(adata, "protocol"), "tcp").lower()
            dport = _first_key(_get_in(adata, "destination-port"), "")
            if dport:
                ports.extend(parse_port_spec(proto, dport))
            elif "term" in adata:
                for tname in _keys(_get_in(adata, "term")):
                    tdata = _get_in(adata, "term", tname)
                    tproto = _first_key(_get_in(tdata, "protocol"), "tcp").lower()
                    tdport = _first_key(_get_in(tdata, "destination-port"), "")
                    if tdport:
                        ports.extend(parse_port_spec(tproto, tdport))
            elif proto:
                ports.append(ServicePortRange(protocol=proto, start_port=0, end_port=65535))
            services[aname] = ServiceObject(name=aname, ports=ports)

        for sname in _keys(_get_in(apps_node, "application-set")):
            sdata = _get_in(apps_node, "application-set", sname)
            members = _keys(_get_in(sdata, "application")) + _keys(_get_in(sdata, "application-set"))
            services[sname] = ServiceObject(name=sname, members=members)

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
            obj = services.get(name) or services.get(name.lower())
            if obj is None:
                continue
            if obj.members:
                ports.extend(self._resolve_service_ports(obj.members, services, seen))
            ports.extend(obj.ports)
        return ports

    def _parse_policies(
        self,
        tree: dict[str, Any],
        addresses: dict[str, AddressObject],
        services: dict[str, ServiceObject],
        zone_addresses: dict[str, dict[str, AddressObject]] | None = None,
    ) -> tuple[list[FirewallPolicy], str]:
        policies_root = _get_in(tree, "security", "policies")
        policies: list[FirewallPolicy] = []
        order_idx = 0
        zbooks = zone_addresses or {}

        def extract_policy_block(src_zone: str, dst_zone: str, pol_container: dict[str, Any]) -> None:
            nonlocal order_idx
            for pname in _keys(_get_in(pol_container, "policy")):
                pdata = _get_in(pol_container, "policy", pname)
                enabled = not bool(pdata.get("_inactive", False))
                match = _get_in(pdata, "match")
                src_addrs = _keys(_get_in(match, "source-address"))
                dst_addrs = _keys(_get_in(match, "destination-address"))
                apps = _keys(_get_in(match, "application"))

                then_node = _get_in(pdata, "then")
                if "permit" in then_node:
                    action = PolicyAction.ALLOW
                elif "deny" in then_node:
                    action = PolicyAction.DENY
                elif "reject" in then_node:
                    action = PolicyAction.REJECT
                else:
                    action = PolicyAction.UNKNOWN

                log_node = _get_in(then_node, "log")
                log_enabled = bool(log_node)
                log_mode = ",".join(_keys(log_node)) if log_node else ""

                app_svcs = _get_in(then_node, "permit", "application-services")
                profiles: dict[str, str] = {}
                for k in _keys(app_svcs):
                    profiles[k] = _first_key(_get_in(app_svcs, k), "enabled")
                utm_enabled = bool(profiles)

                policies.append(
                    FirewallPolicy(
                        id=f"{src_zone}->{dst_zone}:{pname}",
                        name=pname,
                        order_index=order_idx,
                        enabled=enabled,
                        src_zones=[src_zone],
                        dst_zones=[dst_zone],
                        src_addresses=src_addrs,
                        dst_addresses=dst_addrs,
                        services=apps,
                        action=action,
                        log_enabled=log_enabled,
                        log_mode=log_mode,
                        utm_enabled=utm_enabled,
                        security_profiles=profiles,
                        resolved_src_cidrs=self._resolve_address_cidrs(
                            src_addrs, addresses, zone_book=zbooks.get(src_zone)
                        ),
                        resolved_dst_cidrs=self._resolve_address_cidrs(
                            dst_addrs, addresses, zone_book=zbooks.get(dst_zone)
                        ),
                        resolved_ports=self._resolve_service_ports(apps, services),
                    )
                )
                order_idx += 1

        # Zone-to-zone policies: from-zone X to-zone Y policy Z
        for key in _keys(policies_root):
            if key == "from-zone":
                fz_node = _get_in(policies_root, "from-zone")
                for src_z in _keys(fz_node):
                    tz_node = _get_in(fz_node, src_z, "to-zone")
                    for dst_z in _keys(tz_node):
                        extract_policy_block(src_z, dst_z, _get_in(tz_node, dst_z))
            elif key == "global":
                extract_policy_block("global", "global", _get_in(policies_root, "global"))

        default_pol = "deny"
        def_node = _get_in(policies_root, "default-policy")
        if "permit-all" in def_node:
            default_pol = "permit-all"
        elif "deny-all" in def_node:
            default_pol = "deny-all"

        return policies, default_pol

    def _parse_stateless_filters(self, tree: dict[str, Any]) -> list[StatelessFilterTerm]:
        filters_node = _get_in(tree, "firewall", "family", "inet", "filter")
        terms: list[StatelessFilterTerm] = []
        for fname in _keys(filters_node):
            fdata = _get_in(filters_node, fname, "term")
            for idx, tname in enumerate(_keys(fdata)):
                tdata = _get_in(fdata, tname)
                from_node = _get_in(tdata, "from")
                then_node = _get_in(tdata, "then")
                if "accept" in then_node:
                    action = PolicyAction.ALLOW
                elif "discard" in then_node or "reject" in then_node:
                    action = PolicyAction.DENY
                else:
                    action = PolicyAction.UNKNOWN
                terms.append(
                    StatelessFilterTerm(
                        filter_name=fname,
                        term_name=tname,
                        order_index=idx,
                        src_prefixes=_keys(_get_in(from_node, "source-address"))
                        or _keys(_get_in(from_node, "source-prefix-list")),
                        dst_prefixes=_keys(_get_in(from_node, "destination-address")),
                        protocols=_keys(_get_in(from_node, "protocol")),
                        dst_ports=_keys(_get_in(from_node, "destination-port")),
                        action=action,
                        logged=("log" in then_node or "syslog" in then_node),
                    )
                )
        return terms

    def _parse_snmp(self, tree: dict[str, Any]) -> SnmpConfig:
        snmp_node = _get_in(tree, "snmp")
        if not snmp_node:
            return SnmpConfig(enabled=False)

        communities: list[SnmpCommunity] = []
        comm_node = _get_in(snmp_node, "community")
        for cname in _keys(comm_node):
            cdata = _get_in(comm_node, cname)
            authz = _first_key(_get_in(cdata, "authorization"), "read-only")
            clients = _keys(_get_in(cdata, "clients")) + _keys(_get_in(cdata, "client-list-name"))
            has_wildcard = any(c in {"0.0.0.0/0", "default"} for c in clients)
            communities.append(
                SnmpCommunity(
                    name=cname,
                    access=authz,
                    v1_enabled=True,
                    v2c_enabled=True,
                    hosts_restricted=bool(clients) and not has_wildcard,
                    clients=clients,
                )
            )

        v3_users: list[SnmpUser] = []
        usm_users = _get_in(snmp_node, "v3", "usm", "local-engine", "user")
        for uname in _keys(usm_users):
            udata = _get_in(usm_users, uname)
            auth_proto = _first_key(
                {k: v for k, v in udata.items() if k.startswith("authentication-")}, ""
            )
            priv_proto = _first_key(
                {k: v for k, v in udata.items() if k.startswith("privacy-")}, ""
            )
            if auth_proto and priv_proto:
                sec_level = "auth-priv"
            elif auth_proto:
                sec_level = "auth-no-priv"
            else:
                sec_level = "no-auth-no-priv"
            v3_users.append(
                SnmpUser(
                    name=uname,
                    security_level=sec_level,
                    auth_proto=auth_proto,
                    priv_proto=priv_proto,
                )
            )

        return SnmpConfig(
            enabled=bool(communities or v3_users or snmp_node),
            communities=communities,
            v3_users=v3_users,
        )

    def _parse_logging(self, sys_node: dict[str, Any]) -> LoggingConfig:
        syslog_node = _get_in(sys_node, "syslog")
        hosts_node = _get_in(syslog_node, "host")
        files_node = _get_in(syslog_node, "file")
        hosts = _keys(hosts_node)
        files = _keys(files_node)

        user_cmds = "interactive-commands" in syslog_node
        if not user_cmds:
            for f in files:
                if "interactive-commands" in _get_in(files_node, f):
                    user_cmds = True
                    break
        if not user_cmds:
            for h in hosts:
                if "interactive-commands" in _get_in(hosts_node, h):
                    user_cmds = True
                    break

        syslog_tls = False
        for h in hosts:
            hdata = _get_in(hosts_node, h)
            transport = _get_in(hdata, "transport")
            if "tls" in transport or "tls-profile" in hdata:
                syslog_tls = True
                break

        return LoggingConfig(
            syslog_enabled=bool(hosts),
            syslog_servers=hosts,
            syslog_tls=syslog_tls,
            local_logging_enabled=bool(files),
            log_user_commands=user_cmds,
        )

    def _parse_ntp(self, sys_node: dict[str, Any]) -> NtpConfig:
        ntp_node = _get_in(sys_node, "ntp")
        servers = _keys(_get_in(ntp_node, "server"))
        auth = "authentication-key" in ntp_node or "trusted-key" in ntp_node
        return NtpConfig(enabled=bool(servers), servers=servers, authentication_enabled=auth)

    def _parse_routing(self, tree: dict[str, Any]) -> RoutingProtocolConfig:
        protos = _get_in(tree, "protocols")
        bgp = _get_in(protos, "bgp")
        bgp_unauth: list[str] = []
        bgp_total = 0
        for gname in _keys(_get_in(bgp, "group")):
            gdata = _get_in(bgp, "group", gname)
            group_auth = bool(gdata.get("authentication-key") or gdata.get("authentication-algorithm"))
            neighbors = _get_in(gdata, "neighbor")
            for nbr in _keys(neighbors):
                bgp_total += 1
                ndata = _get_in(neighbors, nbr)
                if not (group_auth or ndata.get("authentication-key") or ndata.get("authentication-algorithm")):
                    bgp_unauth.append(f"{gname}/{nbr}")

        ospf = _get_in(protos, "ospf")
        ospf_areas = _get_in(ospf, "area")
        ospf_unauth: list[str] = []
        for area in _keys(ospf_areas):
            ifaces = _get_in(ospf_areas, area, "interface")
            for ifn in _keys(ifaces):
                ifdata = _get_in(ifaces, ifn)
                if "authentication" not in ifdata:
                    ospf_unauth.append(f"area-{area}/{ifn}")

        return RoutingProtocolConfig(
            bgp_enabled=bool(bgp),
            bgp_neighbors_total=bgp_total,
            bgp_neighbors_unauthenticated=bgp_unauth,
            ospf_enabled=bool(ospf),
            ospf_areas_unauthenticated=ospf_unauth,
        )

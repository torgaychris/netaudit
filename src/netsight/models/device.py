"""Canonical vendor-agnostic device configuration models."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Vendor(str, Enum):
    """Supported network device operating systems."""

    FORTIOS = "fortios"
    JUNOS = "junos"


class PolicyAction(str, Enum):
    """Normalized firewall / ACL rule action."""

    ALLOW = "allow"
    DENY = "deny"
    REJECT = "reject"
    IPSEC = "ipsec"
    UNKNOWN = "unknown"


class AdminUser(BaseModel):
    """Local administrative account configuration."""

    username: str
    role: str = ""
    trusted_hosts: list[str] = Field(default_factory=list)
    two_factor_enabled: bool = False
    has_ssh_key: bool = False
    password_hash_type: str = ""
    raw: dict[str, Any] = Field(default_factory=dict)


class InterfaceConfig(BaseModel):
    """Network interface and its exposed management services."""

    name: str
    zone: str = ""
    ip_address: str = ""
    allowaccess: list[str] = Field(default_factory=list)
    description: str = ""
    role: str = ""
    status: str = "up"
    ingress_filter: str = ""
    egress_filter: str = ""


class ZoneConfig(BaseModel):
    """Security zone mapping interfaces and host-inbound services."""

    name: str
    interfaces: list[str] = Field(default_factory=list)
    host_inbound_services: list[str] = Field(default_factory=list)
    host_inbound_protocols: list[str] = Field(default_factory=list)
    is_untrusted: bool = False


class AddressObject(BaseModel):
    """Firewall address or address-group object."""

    name: str
    kind: str = "subnet"  # subnet, range, fqdn, group, any
    values: list[str] = Field(default_factory=list)  # CIDRs or member names for groups
    members: list[str] = Field(default_factory=list)


class ServicePortRange(BaseModel):
    """Normalized protocol + L4 port range."""

    protocol: str  # tcp, udp, icmp, any, ip
    start_port: int = 0
    end_port: int = 65535


class ServiceObject(BaseModel):
    """Firewall service or application object."""

    name: str
    ports: list[ServicePortRange] = Field(default_factory=list)
    members: list[str] = Field(default_factory=list)
    is_any: bool = False


class FirewallPolicy(BaseModel):
    """Normalized stateful firewall policy or stateless ACL term."""

    id: str
    name: str = ""
    order_index: int = 0
    enabled: bool = True
    src_zones: list[str] = Field(default_factory=list)
    dst_zones: list[str] = Field(default_factory=list)
    src_addresses: list[str] = Field(default_factory=list)
    dst_addresses: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    action: PolicyAction = PolicyAction.UNKNOWN
    log_enabled: bool = False
    log_mode: str = ""
    utm_enabled: bool = False
    security_profiles: dict[str, str] = Field(default_factory=dict)
    nat_enabled: bool = False
    comments: str = ""
    # Resolved canonical representations populated by parser/normalizer
    resolved_src_cidrs: list[str] = Field(default_factory=list)
    resolved_dst_cidrs: list[str] = Field(default_factory=list)
    resolved_ports: list[ServicePortRange] = Field(default_factory=list)


class StatelessFilterTerm(BaseModel):
    """Stateless packet filter / ACL term (e.g., Junos firewall filter)."""

    filter_name: str
    family: str = "inet"
    term_name: str
    order_index: int = 0
    src_prefixes: list[str] = Field(default_factory=list)
    dst_prefixes: list[str] = Field(default_factory=list)
    protocols: list[str] = Field(default_factory=list)
    dst_ports: list[str] = Field(default_factory=list)
    action: PolicyAction = PolicyAction.UNKNOWN
    logged: bool = False


class ManagementSettings(BaseModel):
    """System-wide management plane & cryptographic hardening settings."""

    ssh_enabled: bool = False
    ssh_versions: list[str] = Field(default_factory=list)
    ssh_root_login: str = ""  # e.g., deny, allow, deny-password
    ssh_ciphers: list[str] = Field(default_factory=list)
    ssh_macs: list[str] = Field(default_factory=list)
    ssh_kex: list[str] = Field(default_factory=list)
    ssh_port: int | None = None
    telnet_enabled: bool = False
    http_enabled: bool = False
    https_enabled: bool = False
    https_port: int | None = None
    ftp_enabled: bool = False
    tls_versions: list[str] = Field(default_factory=list)
    strong_crypto_enabled: bool | None = None
    admin_timeout_minutes: int | None = None
    pre_login_banner_enabled: bool = False
    pre_login_banner_text: str = ""
    post_login_banner_enabled: bool = False
    console_insecure: bool = False
    usb_auto_install: bool | None = None


class PasswordPolicy(BaseModel):
    """Password complexity & lockout controls."""

    enabled: bool = False
    min_length: int | None = None
    require_uppercase: bool = False
    require_lowercase: bool = False
    require_numbers: bool = False
    require_symbols: bool = False
    expire_days: int | None = None
    lockout_threshold: int | None = None
    lockout_duration_seconds: int | None = None


class SnmpCommunity(BaseModel):
    """SNMP v1/v2c community entry."""

    name: str
    access: str = "read-only"  # read-only / read-write
    v1_enabled: bool = True
    v2c_enabled: bool = True
    hosts_restricted: bool = False
    clients: list[str] = Field(default_factory=list)
    status: str = "enable"


class SnmpUser(BaseModel):
    """SNMPv3 USM user entry."""

    name: str
    security_level: str = ""  # no-auth-no-priv, auth-no-priv, auth-priv
    auth_proto: str = ""
    priv_proto: str = ""


class SnmpConfig(BaseModel):
    """SNMP daemon configuration."""

    enabled: bool = False
    communities: list[SnmpCommunity] = Field(default_factory=list)
    v3_users: list[SnmpUser] = Field(default_factory=list)


class LoggingConfig(BaseModel):
    """Syslog and local audit logging settings."""

    syslog_enabled: bool = False
    syslog_servers: list[str] = Field(default_factory=list)
    syslog_tls: bool = False
    local_logging_enabled: bool = False
    log_severity: str = ""
    log_user_commands: bool = False


class NtpConfig(BaseModel):
    """NTP time synchronization configuration."""

    enabled: bool = False
    servers: list[str] = Field(default_factory=list)
    authentication_enabled: bool = False


class RoutingProtocolConfig(BaseModel):
    """Dynamic routing protocol authentication settings."""

    bgp_enabled: bool = False
    bgp_neighbors_total: int = 0
    bgp_neighbors_unauthenticated: list[str] = Field(default_factory=list)
    ospf_enabled: bool = False
    ospf_areas_unauthenticated: list[str] = Field(default_factory=list)


class FortiOSSettings(BaseModel):
    """FortiOS-specific telemetry for CIS Fortinet FortiGate Benchmark checks."""

    dns_primary: str = ""
    dns_secondary: str = ""
    dns_over_tls: str = ""
    timezone: str = ""
    strict_src_check: bool | None = None
    admin_https_redirect: bool | None = None
    admin_hsts_max_age: int | None = None
    zone_intrazone: dict[str, str] = Field(default_factory=dict)  # zone -> allow|deny
    ha_mode: str = "standalone"
    ha_encryption: bool = False
    ha_password_set: bool = False
    ha_hbdev: list[str] = Field(default_factory=list)
    ha_monitor: list[str] = Field(default_factory=list)
    ips_fail_open: str = ""  # enable | disable
    dos_policies_count: int = 0
    local_in_policies_count: int = 0
    av_profiles: dict[str, dict[str, Any]] = Field(default_factory=dict)
    ips_sensors: dict[str, dict[str, Any]] = Field(default_factory=dict)
    webfilter_profiles: dict[str, dict[str, Any]] = Field(default_factory=dict)
    dnsfilter_profiles: dict[str, dict[str, Any]] = Field(default_factory=dict)
    app_control_profiles: dict[str, dict[str, Any]] = Field(default_factory=dict)
    ssl_ssh_profiles: list[str] = Field(default_factory=list)
    csf_status: str = ""
    csf_group_name: str = ""
    csf_trusted_list_count: int = 0
    automation_stitches_count: int = 0
    ssl_vpn_enabled: bool = False
    ssl_vpn_min_proto: str = ""
    ssl_vpn_algorithm: str = ""
    ssl_vpn_tls10_disabled: bool = False
    ssl_vpn_tls11_disabled: bool = False
    ssl_vpn_source_restricted: bool = False
    ipsec_phase1: list[dict[str, Any]] = Field(default_factory=list)
    ipsec_phase2: list[dict[str, Any]] = Field(default_factory=list)
    fortianalyzer_enabled: bool = False
    fortianalyzer_enc: str = ""
    log_eventfilter: dict[str, str] = Field(default_factory=dict)
    log_setting: dict[str, str] = Field(default_factory=dict)
    autoupdate_enabled: bool | None = None
    remote_aaa_servers: list[str] = Field(default_factory=list)
    snmp_v3_hosts_restricted: dict[str, bool] = Field(default_factory=dict)


class DeviceConfig(BaseModel):
    """Normalized, vendor-agnostic configuration model for security auditing."""

    source_file: str = ""
    vendor: Vendor
    platform: str = ""
    hostname: str = "unknown"
    os_version: str = ""
    config_format: str = ""  # e.g., fortios, junos-hierarchical, junos-set
    raw_line_count: int = 0

    management: ManagementSettings = Field(default_factory=ManagementSettings)
    password_policy: PasswordPolicy = Field(default_factory=PasswordPolicy)
    admin_users: list[AdminUser] = Field(default_factory=list)
    interfaces: list[InterfaceConfig] = Field(default_factory=list)
    zones: list[ZoneConfig] = Field(default_factory=list)
    addresses: dict[str, AddressObject] = Field(default_factory=dict)
    services: dict[str, ServiceObject] = Field(default_factory=dict)
    policies: list[FirewallPolicy] = Field(default_factory=list)
    stateless_filters: list[StatelessFilterTerm] = Field(default_factory=list)
    default_policy_action: str = ""
    snmp: SnmpConfig = Field(default_factory=SnmpConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    ntp: NtpConfig = Field(default_factory=NtpConfig)
    routing: RoutingProtocolConfig = Field(default_factory=RoutingProtocolConfig)
    ha_enabled: bool = False
    fortios: FortiOSSettings = Field(default_factory=FortiOSSettings)
    metadata: dict[str, Any] = Field(default_factory=dict)

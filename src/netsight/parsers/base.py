"""Base parser interface and vendor auto-detection."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from netsight.models.device import DeviceConfig, Vendor


class ConfigParseError(ValueError):
    """Raised when a configuration file cannot be parsed or recognized."""


class BaseParser(ABC):
    """Abstract base class for vendor-specific configuration parsers."""

    vendor: Vendor

    @abstractmethod
    def can_parse(self, text: str) -> bool:
        """Return True if the config text appears to match this parser's vendor."""

    @abstractmethod
    def parse(self, text: str, source_file: str = "") -> DeviceConfig:
        """Parse raw configuration text into a canonical DeviceConfig."""


def get_parsers() -> list[BaseParser]:
    """Return all registered vendor configuration parsers."""
    from netsight.parsers.fortios import FortiOSParser
    from netsight.parsers.junos import JunosParser

    return [FortiOSParser(), JunosParser()]


def detect_vendor(text: str) -> Vendor:
    """Detect the vendor of a raw configuration string."""
    for parser in get_parsers():
        if parser.can_parse(text):
            return parser.vendor
    raise ConfigParseError(
        "Unable to auto-detect device vendor. Supported formats: Fortinet FortiOS, Juniper Junos (hierarchical or set)."
    )


def parse_config(
    text: str,
    source_file: str = "",
    vendor: Vendor | None = None,
) -> DeviceConfig:
    """Parse raw configuration text using either a specified vendor or auto-detection."""
    parsers = get_parsers()
    if vendor is not None:
        for parser in parsers:
            if parser.vendor == vendor:
                return parser.parse(text, source_file=source_file)
        raise ConfigParseError(f"Unsupported vendor: {vendor}")

    for parser in parsers:
        if parser.can_parse(text):
            return parser.parse(text, source_file=source_file)

    raise ConfigParseError(
        f"Unrecognized configuration format in '{source_file or '<memory>'}'. "
        "Supported vendors: fortios, junos."
    )


def parse_config_file(path: str | Path, vendor: Vendor | None = None) -> DeviceConfig:
    """Read and parse a configuration file from disk."""
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8", errors="replace")
    return parse_config(text, source_file=str(file_path), vendor=vendor)

"""Parsers that read Tenable plugin output into stored observations (req-tenable-parsers).

One module per plugin, ``plugin_<id>.py``, registered by name in ``REGISTERED``; a test fails when a
module and the registry disagree (req-tenable-parsers-1). A parser is a pure function
``parse(finding) -> list`` of observations, with no I/O. It receives the finding's fields with the plugin
output's ``<plugin_output>`` wrapper removed (the stored text keeps it) and the plugin's ``cpe``, and
raises ``ParseError`` when the output does not match.

Every finding gets exactly one parse state (req-tenable-parsers-2): ``parsed`` (its parser ran; an empty
list is an observed result), ``no_parser`` (never "no package"), ``parser_failed`` (counted; the raw text
is kept; nothing raises past the finding), or ``not_applicable`` (the registry says the plugin carries no
package information). Parsing edits no stored Tenable field. The parser's id is its plugin's id, which
the finding already holds; its version is stored beside the state.

The shared ``cm:`` parser for compliance results (``compliance.py``) reads every compliance plugin and is
not per plugin, so it is not in this registry.
"""

from __future__ import annotations

import importlib
import re
from dataclasses import asdict, dataclass
from functools import cache
from types import ModuleType
from typing import Any

#: Every per-plugin parser module, by module name.
REGISTERED = ("plugin_22964",)

#: Plugins known to carry no package information, each with why (documented, not observed).
NOT_APPLICABLE = {
    "19506": "Nessus Scan Information: the scan's own settings and timing",
}

PARSED, NO_PARSER, PARSER_FAILED, NOT_APPLICABLE_STATE = "parsed", "no_parser", "parser_failed", "not_applicable"
_WRAPPER = re.compile(r"\A\s*<plugin_output>(.*)</plugin_output>\s*\Z", re.DOTALL)


class ParseError(Exception):
    """The plugin output did not match what the parser reads."""


@dataclass(frozen=True)
class PackageObservation:
    """A package the output names. ``mapping_unambiguous`` is set only when ecosystem, name and version identify one package."""

    ecosystem: str | None
    product: str | None
    name: str | None
    version: str | None
    installed_path: str | None
    fixed_version: str | None
    evidence: str | None
    mapping_unambiguous: bool = False

    def package_key(self) -> dict[str, str] | None:
        """The computing_core package key, only when the parser vouches for it and supplies all three parts (req-tenable-package-link-1)."""
        if self.mapping_unambiguous and self.ecosystem and self.name and self.version:
            return {"ecosystem": self.ecosystem, "name": self.name, "version": self.version}
        return None


@dataclass(frozen=True)
class ServiceObservation:
    """A service the output says is listening on the result's port (req-tenable-observed-program)."""

    service_name: str
    evidence: str


@dataclass(frozen=True)
class Parsed:
    state: str
    packages: list[PackageObservation] | None
    services: list[ServiceObservation]
    version: str | None

    def stored(self) -> list[dict[str, Any]] | None:
        """``package_observations`` as stored: a list when a parser ran, ``None`` otherwise."""
        return None if self.packages is None else [asdict(p) for p in self.packages]


@cache
def registry() -> dict[str, ModuleType]:
    """Parser modules by the plugin id each declares."""
    out = {}
    for name in REGISTERED:
        module = importlib.import_module(f"{__name__}.{name}")
        out[module.PLUGIN_ID] = module
    return out


def unwrap(text: str | None) -> str:
    match = _WRAPPER.match(text or "")
    return match.group(1) if match else (text or "")


def parse(fields: dict[str, Any], cpe: str | None) -> Parsed:
    """One finding's parse result; never raises."""
    plugin_id = fields["plugin_id"]
    if plugin_id in NOT_APPLICABLE:
        return Parsed(NOT_APPLICABLE_STATE, None, [], None)
    module = registry().get(plugin_id)
    if module is None:
        return Parsed(NO_PARSER, None, [], None)
    finding = {"plugin_id": plugin_id, "plugin_text": unwrap(fields.get("plugin_text")), "cpe": cpe, "port": fields.get("port"), "protocol": fields.get("protocol")}
    try:
        found = module.parse(finding)
    except Exception:  # a parser that does not match, or breaks, fails this finding only (req-tenable-parsers-7)
        return Parsed(PARSER_FAILED, None, [], module.PARSER_VERSION)
    packages = [o for o in found if isinstance(o, PackageObservation)]
    services = [o for o in found if isinstance(o, ServiceObservation)]
    return Parsed(PARSED, packages, services, module.PARSER_VERSION)

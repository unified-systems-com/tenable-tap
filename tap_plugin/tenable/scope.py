"""The envelope's scope as analysis filters, with what each filter lets resolution conclude (req-tenable-scope).

A filter changes what "read" means, so it can never turn "filtered out" into "fixed". Each option
has a kind:

- **scope**: names a component of a finding's key (repository, plugin, port, protocol). A stored
  finding can be tested against it, so a run with scope filters alone may still resolve, but only
  the findings whose stored key satisfies every scope filter (req-tenable-scope-4).
- **non-resolving**: names a fact the finding does not store, or a mutable attribute. The run adds
  and updates findings but resolves none by absence.
- **window**: excludes findings that are still open. Same consequence as non-resolving.
- **safety**: a ceiling, not a filter; reaching it marks the repository possibly truncated.

Fail closed: an option this table does not know is refused before any read (req-tenable-scope-5);
the envelope schema already refuses unknown keys, so that path is a second guard.

The filter names and value formats are documented, not observed. ``evidence`` says which: an
``assumed`` format is this plugin's best reading of the documentation, and the observation command
reports whether Security Center accepted it.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from tap_plugin.tenable.analysis import flt

SCOPE, NON_RESOLVING, WINDOW, SAFETY = "scope", "non-resolving", "window", "safety"
DOCUMENTED, ASSUMED = "documented", "assumed"

#: Security Center's protocol filter takes the IP protocol number; the envelope may name the common ones.
PROTOCOL_NUMBERS = {"icmp": "1", "tcp": "6", "udp": "17"}


class ScopeError(Exception):
    """The scope cannot be applied as written; the run must not start (req-tenable-scope-5)."""


def _ids(values: list[str]) -> str:
    return ",".join(values)


def _severity_from(minimum: int) -> str:
    return ",".join(str(level) for level in range(minimum, 5))


def _protocols(values: list[str]) -> str:
    out = []
    for value in values:
        number = value if value.isdigit() else PROTOCOL_NUMBERS.get(value.lower())
        if number is None:
            # The value itself is not echoed: errors name the option, never what the envelope holds.
            raise ScopeError(f"scope.protocols: an entry is neither a protocol number nor one of {', '.join(sorted(PROTOCOL_NUMBERS))}")
        out.append(number)
    return ",".join(out)


def _single_asset(values: list[str]) -> dict[str, str]:
    if len(values) != 1:
        raise ScopeError("scope.asset_ids: one asset list per run; Security Center's asset filter takes a single list")
    return {"id": values[0]}


def _has_cve(value: bool) -> str:
    if not value:
        raise ScopeError("scope.has_cve: only true is supported (findings that name a CVE); omit the option to read all")
    return "*"


@dataclass(frozen=True)
class Option:
    """One scope option: where it goes, what it lets resolution conclude, and how sure we are of its form."""

    name: str
    kind: str
    filter_name: str | None
    encode: Callable[[Any], Any] | None
    operator: str = "="
    evidence: str = DOCUMENTED
    key_field: str | None = None  # the stored finding field a scope filter is tested against


OPTIONS: tuple[Option, ...] = (
    Option("repository_ids", SCOPE, "repositoryIDs", _ids, key_field="repository_id"),
    Option("plugin_ids", SCOPE, "pluginID", _ids, key_field="plugin_id"),
    Option("ports", SCOPE, "port", _ids, key_field="port"),
    Option("protocols", SCOPE, "protocol", _protocols, key_field="protocol"),
    # Exclusion is not documented server-side, so it is applied to records after the read; it still
    # names a key component, so a run that uses it can test a stored finding against it.
    Option("exclude_plugin_ids", SCOPE, None, None, key_field="plugin_id"),
    Option("asset_ids", NON_RESOLVING, "asset", _single_asset, operator="~", evidence=ASSUMED),
    Option("min_severity", NON_RESOLVING, "severity", _severity_from),
    Option("plugin_families", NON_RESOLVING, "familyID", _ids),
    Option("exploit_available", NON_RESOLVING, "exploitAvailable", lambda v: "true" if v else "false"),
    Option("has_cve", NON_RESOLVING, "cveID", _has_cve, evidence=ASSUMED),
    Option("recast_risk_status", NON_RESOLVING, "recastRiskStatus", str),
    Option("last_seen_within", WINDOW, "lastSeen", lambda days: f"0:{days}"),
    Option("max_records", SAFETY, None, None),
)
BY_NAME = {option.name: option for option in OPTIONS}


@dataclass(frozen=True)
class Scope:
    """The envelope's scope, applied: the filters sent, what stays client-side, and what resolution may do."""

    options: dict[str, Any]
    filters: list[dict[str, Any]] = field(default_factory=list)
    exclude_plugin_ids: frozenset[str] = frozenset()
    max_records: int | None = None
    incremental_because: tuple[str, ...] = ()

    @property
    def incremental(self) -> bool:
        """True when a non-resolving or window filter is set: nothing resolves by absence (req-tenable-scope-3)."""
        return bool(self.incremental_because)

    @property
    def assumed(self) -> tuple[str, ...]:
        """Options set whose value format is this plugin's reading of the documentation, not yet observed."""
        return tuple(name for name in self.options if BY_NAME[name].evidence == ASSUMED)

    def covers(self, finding: dict[str, Any]) -> bool:
        """Whether a stored finding's key satisfies every scope filter, so absence from this read may count.

        Only scope-kind options are tested; they name key components, which cannot change without
        the finding being a different one (req-tenable-scope-4).
        """
        for name, value in self.options.items():
            option = BY_NAME[name]
            if option.kind != SCOPE:
                continue
            stored = finding.get(option.key_field or "")
            if stored is None:
                return False
            stored = str(stored)
            if name == "exclude_plugin_ids":
                if stored in set(value):
                    return False
            elif name == "protocols":
                if stored.lower() not in {v.lower() for v in value} and stored not in {PROTOCOL_NUMBERS.get(v.lower(), v) for v in value}:
                    return False
            elif stored not in {str(v) for v in value}:
                return False
        return True

    def record(self) -> dict[str, Any]:
        """The canonical filter as applied, for the scan run (req-tenable-scope-2)."""
        return {
            "options": {name: self.options[name] for name in sorted(self.options)},
            "filters": self.filters,
            "client_side": {"exclude_plugin_ids": sorted(self.exclude_plugin_ids)} if self.exclude_plugin_ids else {},
            "max_records": self.max_records,
            "incremental": self.incremental,
            "incremental_because": list(self.incremental_because),
            "assumed_formats": list(self.assumed),
        }


def build(options: dict[str, Any] | None) -> Scope:
    """Apply an envelope's ``scope`` object. Raises ScopeError before any read when it cannot be applied."""
    options = dict(options or {})
    unknown = sorted(set(options) - set(BY_NAME))
    if unknown:
        raise ScopeError(f"scope options not supported: {', '.join(unknown)}")
    filters: list[dict[str, Any]] = []
    because: list[str] = []
    for option in OPTIONS:
        if option.name not in options:
            continue
        value = options[option.name]
        if option.kind in (NON_RESOLVING, WINDOW):
            because.append(option.name)
        if option.filter_name is not None and option.encode is not None:
            filters.append(flt(option.filter_name, option.encode(value), option.operator))
    return Scope(
        options=options,
        filters=filters,
        exclude_plugin_ids=frozenset(options.get("exclude_plugin_ids", ())),
        max_records=options.get("max_records"),
        incremental_because=tuple(because),
    )

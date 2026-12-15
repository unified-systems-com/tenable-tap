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

``hosts`` is a host selector applied to each record after the read (req-tenable-scope-8): rules over the
host fields every result carries. It is a scope filter for a stored finding only where every field it
selects on is part of that finding's host key; elsewhere the finding was not tested, so it keeps what it had
(req-tenable-scope-9). ``exclude_hosts`` takes the same rules and leaves out a host that satisfies any one
of them, under the same host-key test (req-tenable-scope-11). Which rule left each host out is counted for
the run report (req-tenable-scope-13). A rule may instead name computing_core host groups (``field``
``host_group``): the collector resolves it at run start to the observed hosts that track a group member, by the EC2
instance id a 90191 or 90427 result in this read proves, and it then matches on ``host_key`` itself, so it is a scope filter for every stored
finding (req-tenable-scope-12).

An ``ip`` rule declares ``server_side`` (req-tenable-scope-10; owner ruling 155a, 2026-12-15): when true, its values are
also sent as Security Center's ``ip`` filter (``=`` from ``hosts``, ``!=`` from ``exclude_hosts``), so the read itself is
narrowed. The client-side test stays the authority for what is written and resolved (tenable Q93). One ``ip`` filter
goes in a query, because Security Center does not document how two combine: the first declared ``hosts`` rule, else
the first declared ``exclude_hosts`` rule. Every other host rule stays client-side, and ``server_side`` on the scope says
why for each one.

Fail closed: an option this table does not know is refused before any read (req-tenable-scope-5);
the envelope schema already refuses unknown keys, so that path is a second guard.

The filter names and value formats are documented, not observed. ``evidence`` says which: an
``assumed`` format is this plugin's best reading of the documentation, and the observation command
reports whether Security Center accepted it.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from tap_plugin.tenable.analysis import flt
from tap_plugin.tenable.identity import HOST_UNIQUENESS_COLUMNS
from tap_plugin.tenable.parsers import aws_instance_metadata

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


#: Host fields a selector may name, as the finding and observed host store them, and the matches each takes.
HOST_SELECTOR_FIELDS: dict[str, tuple[str, ...]] = {
    "ip": ("exact", "cidr", "range"),
    "dns_name": ("exact", "wildcard"),
    "netbios_name": ("exact", "wildcard"),
    "mac_address": ("exact", "wildcard"),
    "host_uuid": ("exact",),
    "agent_uuid": ("exact",),
    "operating_system": ("exact", "wildcard"),
}
#: A rule naming a computing_core host group (req-tenable-scope-12): its field and match, and the plugins whose output
#: proves the EC2 instance id that links an observed host to a group member (req-tenable-observed-host-2).
GROUP_FIELD, GROUP_MATCH = "host_group", "member"
INSTANCE_PLUGIN_IDS = frozenset(aws_instance_metadata.PLUGIN_IDS)
#: The stored host-key column each hostUniqueness name stands for, from the one table host keys are built from.
_UNIQUENESS_FIELD = {name: column for name, column in HOST_UNIQUENESS_COLUMNS.items() if column in HOST_SELECTOR_FIELDS}

Address = ipaddress.IPv4Address | ipaddress.IPv6Address


def _wildcard(pattern: str) -> re.Pattern[str]:
    """A wildcard as documented: ``*`` any run of characters, ``?`` one character, everything else literal.

    fnmatch would also read ``[...]`` as a character class, so ``db[1]`` would select ``db1``; brackets are
    literal here (AI review on #45).
    """
    body = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern.casefold())
    return re.compile(body, re.DOTALL)


def _address(text: Any) -> Address | None:
    try:
        return ipaddress.ip_address(str(text).strip())
    except ValueError:
        return None


@dataclass(frozen=True)
class HostRule:
    """One rule of a host selector: the field, how it matches, and the values, any of which matches.

    A group rule (``field`` ``host_group``) names computing_core host groups in ``groups`` instead of values. It matches
    by host identity: ``members`` is the set of observed-host keys the collector resolved from the grid at run start
    (req-tenable-scope-12), and is None until then, when testing a host is a defect, never a guess.
    """

    field: str
    match: str
    values: tuple[str, ...]
    groups: tuple[tuple[str, str], ...] = ()
    members: frozenset[str] | None = None
    #: For an ``exclude_hosts`` group rule with a member no host in the read is linked to: the only host keys whose stored
    #: findings may resolve by absence, those this read proves to be some instance. Any other host could be that member,
    #: so its findings keep what they had (req-tenable-scope-12). None: no such restriction.
    resolvable: frozenset[str] | None = None
    #: For an ``ip`` rule, the operator's declaration that its values also go to Security Center as the ``ip`` filter
    #: (req-tenable-scope-10); None for every other field, which has no server-side form.
    server_side: bool | None = None

    @property
    def is_group(self) -> bool:
        return self.field == GROUP_FIELD

    def holds(self, host: Mapping[str, Any]) -> bool:
        """Whether a host (an observed host's or a finding's stored fields) satisfies the rule."""
        if not self.is_group:
            return self.matches(host.get(self.field))
        if self.members is None:
            raise ScopeError(f"a {GROUP_FIELD} rule was tested before its groups were resolved")
        return host.get("host_key") in self.members

    def matches(self, value: Any) -> bool:
        """Whether a host's value of this field satisfies the rule. A host without the field never does."""
        if value is None or value == "":
            return False
        text = str(value)
        if self.match == "exact":
            if self.field == "ip":
                address = _address(text)
                return address is not None and any(_address(v) == address for v in self.values)
            return text.casefold() in {v.casefold() for v in self.values}
        if self.match == "wildcard":
            return any(_wildcard(v).fullmatch(text.casefold()) for v in self.values)
        address = _address(text)
        if address is None:
            return False
        if self.match == "cidr":
            # Containment across families is False, not an error, so a v6 host never matches a v4 network.
            return any(address in ipaddress.ip_network(v, strict=False) for v in self.values)
        for bounds in self.values:
            low, high = (_address(part) for part in bounds.split("-", 1))
            if low is not None and high is not None and low.version == address.version and low <= address <= high:
                return True
        return False

    def record(self) -> dict[str, Any]:
        if self.is_group:
            return {"field": self.field, "match": self.match, "groups": [{"host_group_type": kind, "stable_id": ident} for kind, ident in self.groups]}
        out: dict[str, Any] = {"field": self.field, "match": self.match, "values": list(self.values)}
        if self.server_side is not None:
            out["server_side"] = self.server_side
        return out


def _host_rules(rules: list[dict[str, Any]], option: str = "hosts") -> tuple[HostRule, ...]:
    """The selector's rules, checked; a value that cannot be applied refuses the run before any read (req-tenable-scope-5).

    Errors name the option, the rule's position and field, never a value.
    """
    if not isinstance(rules, list) or not rules:
        raise ScopeError(f"scope.{option}: a non-empty list of rules")
    out = []
    for number, rule in enumerate(rules, 1):
        if not isinstance(rule, dict):
            raise ScopeError(f"scope.{option} rule {number}: a rule is an object of field, match and values")
        name, match, values = rule.get("field"), rule.get("match"), rule.get("values")
        if name == GROUP_FIELD:
            out.append(_group_rule(rule, option, number))
            continue
        if name not in HOST_SELECTOR_FIELDS:
            raise ScopeError(f"scope.{option} rule {number}: field must be one of {GROUP_FIELD}, {', '.join(HOST_SELECTOR_FIELDS)}")
        declared = rule.get("server_side")
        if name == "ip" and not isinstance(declared, bool):
            # Explicit, never inferred (owner ruling 155a): an ip rule says whether it narrows the read itself.
            raise ScopeError(f"scope.{option} rule {number}: an ip rule must declare server_side as true or false")
        if name != "ip" and "server_side" in rule:
            raise ScopeError(f"scope.{option} rule {number}: only an ip rule takes server_side; {name} has no server-side filter")
        if match not in HOST_SELECTOR_FIELDS[name]:
            raise ScopeError(f"scope.{option} rule {number}: {name} takes match {', '.join(HOST_SELECTOR_FIELDS[name])}")
        # A value is checked as it will be applied, stripped, so whitespace alone is refused (AI review on #45).
        if not isinstance(values, list) or not values or not all(isinstance(v, str) and v.strip() for v in values):
            raise ScopeError(f"scope.{option} rule {number}: values must be a non-empty list of non-empty strings")
        for value in values:
            if name == "ip" and match == "exact" and _address(value) is None:
                raise ScopeError(f"scope.{option} rule {number}: an exact ip value is not an IP address")
            if match == "cidr":
                try:
                    ipaddress.ip_network(value.strip(), strict=False)
                except ValueError:
                    raise ScopeError(f"scope.{option} rule {number}: a cidr value is not a network") from None
            if match == "range":
                parts = value.split("-", 1)
                ends = [_address(part) for part in parts] if len(parts) == 2 else [None]
                if None in ends or ends[0].version != ends[1].version or ends[0] > ends[1]:  # type: ignore[union-attr]
                    raise ScopeError(f"scope.{option} rule {number}: a range value is not low-high addresses of one version")
        out.append(HostRule(name, match, tuple(v.strip() for v in values), server_side=declared if name == "ip" else None))
    return tuple(out)


#: Why a host rule did or did not go to Security Center (req-tenable-scope-10), as the scan run records it.
SENT, NOT_DECLARED, NO_SERVER_FORM, ONE_IP_FILTER = "sent", "server_side false", "no server-side filter for this field", "one ip filter per query"


def _ip_filter(host_rules: tuple[HostRule, ...], exclude_rules: tuple[HostRule, ...]) -> tuple[dict[str, Any] | None, tuple[dict[str, Any], ...]]:
    """The one ``ip`` filter the declared rules send, and every host rule's disposition (req-tenable-scope-10).

    ``hosts`` rules must all hold, so sending one of them narrows the read to a superset of what is kept; an
    ``exclude_hosts`` rule leaves out a host that satisfies it, so sending it as ``!=`` reads a superset as well. Either
    way the client-side test still decides every record.
    """
    sent: dict[str, Any] | None = None
    dispositions = []
    for option, operator, rules in (("hosts", "=", host_rules), ("exclude_hosts", "!=", exclude_rules)):
        for number, rule in enumerate(rules, 1):
            if rule.server_side is None:
                why = NO_SERVER_FORM
            elif not rule.server_side:
                why = NOT_DECLARED
            elif sent is not None:
                why = ONE_IP_FILTER
            else:
                sent = flt("ip", ",".join(rule.values), operator)
                why = SENT
            dispositions.append({"option": option, "rule": number, "field": rule.field, "sent": why == SENT, "reason": why})
    return sent, tuple(dispositions)


def _group_rule(rule: dict[str, Any], option: str, number: int) -> HostRule:
    """A host-group rule, checked like any other before the read; errors name no value (req-tenable-scope-12)."""
    if rule.get("match") != GROUP_MATCH:
        raise ScopeError(f"scope.{option} rule {number}: {GROUP_FIELD} takes match {GROUP_MATCH}")
    if "values" in rule:
        raise ScopeError(f"scope.{option} rule {number}: a {GROUP_FIELD} rule names groups, not values")
    groups = rule.get("groups")
    if not isinstance(groups, list) or not groups:
        raise ScopeError(f"scope.{option} rule {number}: groups must be a non-empty list of host groups")
    named: list[tuple[str, str]] = []
    for group in groups:
        if not isinstance(group, dict) or set(group) != {"host_group_type", "stable_id"}:
            raise ScopeError(f"scope.{option} rule {number}: a group is an object of host_group_type and stable_id")
        kind, ident = group["host_group_type"], group["stable_id"]
        if not (isinstance(kind, str) and kind.strip() and isinstance(ident, str) and ident.strip()):
            raise ScopeError(f"scope.{option} rule {number}: host_group_type and stable_id must be non-empty strings")
        # Kept exactly as written: a group's key is the operator's copy of the grid's, and a stripped copy would name
        # another group (unlike an address, nothing canonicalises it).
        if (kind, ident) not in named:
            named.append((kind, ident))
    return HostRule(GROUP_FIELD, GROUP_MATCH, (), tuple(named))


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
    # Applied to records after the read (req-tenable-scope-8); a scope filter only where it selects on host-key fields.
    Option("hosts", SCOPE, None, None),
    # The same rules, leaving out a host that satisfies any one (req-tenable-scope-11); the same host-key test.
    Option("exclude_hosts", SCOPE, None, None),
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
    host_rules: tuple[HostRule, ...] = ()
    exclude_rules: tuple[HostRule, ...] = ()
    max_records: int | None = None
    incremental_because: tuple[str, ...] = ()
    #: Each host rule's server-side disposition, in order with ``hosts`` first (req-tenable-scope-10).
    server_side: tuple[dict[str, Any], ...] = ()

    def declared_not_sent(self) -> list[dict[str, Any]]:
        """The ip rules declared server_side that could not go to Security Center; the run warns about each."""
        return [d for d in self.server_side if d["reason"] == ONE_IP_FILTER]

    @property
    def incremental(self) -> bool:
        """True when a non-resolving or window filter is set: nothing resolves by absence (req-tenable-scope-3)."""
        return bool(self.incremental_because)

    @property
    def assumed(self) -> tuple[str, ...]:
        """Options set whose value format is this plugin's reading of the documentation, not yet observed."""
        return tuple(name for name in self.options if BY_NAME[name].evidence == ASSUMED)

    def selects(self, host: Mapping[str, Any]) -> bool:
        """Whether the scope keeps a host: it satisfies every ``hosts`` rule and no ``exclude_hosts`` rule (req-tenable-scope-8, -11)."""
        return self.dropped_by(host) is None

    def dropped_by(self, host: Mapping[str, Any]) -> tuple[str, int] | None:
        """Which rule leaves a host out, as (option, 1-based rule number); None when the scope keeps it.

        One rule per host, so a count never adds a host twice: the first ``hosts`` rule it fails, else the first
        ``exclude_hosts`` rule it satisfies (req-tenable-scope-13).
        """
        for number, rule in enumerate(self.host_rules, 1):
            if not rule.holds(host):
                return ("hosts", number)
        for number, rule in enumerate(self.exclude_rules, 1):
            if rule.holds(host):
                return ("exclude_hosts", number)
        return None

    def group_rules(self) -> list[tuple[str, int, HostRule]]:
        """Every host-group rule, as (option, 1-based rule number, rule)."""
        return [(option, number, rule) for option, rules in (("hosts", self.host_rules), ("exclude_hosts", self.exclude_rules)) for number, rule in enumerate(rules, 1) if rule.is_group]

    def with_members(self, members: Mapping[tuple[str, int], frozenset[str]], resolvable: Mapping[tuple[str, int], frozenset[str]] | None = None) -> Scope:
        """This scope with each group rule's resolved observed-host keys, by (option, rule number), and for an exclusion
        with an unlinked member the host keys whose findings may still resolve by absence."""
        limits = resolvable or {}

        def resolved(option: str, rules: tuple[HostRule, ...]) -> tuple[HostRule, ...]:
            return tuple(
                replace(rule, members=members[(option, number)], resolvable=limits.get((option, number))) if rule.is_group else rule
                for number, rule in enumerate(rules, 1)
            )

        return replace(self, host_rules=resolved("hosts", self.host_rules), exclude_rules=resolved("exclude_hosts", self.exclude_rules))

    def covers(self, finding: dict[str, Any]) -> bool:
        """Whether a stored finding's key satisfies every scope filter, so absence from this read may count.

        Only scope-kind options are tested; they name key components, which cannot change without
        the finding being a different one (req-tenable-scope-4).
        """
        for name, value in self.options.items():
            option = BY_NAME[name]
            if option.kind != SCOPE:
                continue
            if name in ("hosts", "exclude_hosts"):
                # A selected field outside the stored host key can change while the finding keeps its key, so the
                # finding was not tested by this read and keeps what it had (req-tenable-scope-9). An exclusion is
                # tested the same way: a host it leaves out was not written, so its findings keep what they had (-11).
                rules = self.host_rules if name == "hosts" else self.exclude_rules
                # A group rule matches on host_key itself, which is always the finding's key (-12).
                keyed = {_UNIQUENESS_FIELD[n] for n in str(finding.get("host_uniqueness") or "").replace(" ", "").split(",") if n in _UNIQUENESS_FIELD}
                if any(not rule.is_group and rule.field not in keyed for rule in rules) or not self.selects(finding):
                    return False
                # An exclusion with an unlinked member: a host this read does not prove could be that member, so its
                # stored findings were not tested and keep what they had (-12).
                if any(rule.resolvable is not None and finding.get("host_key") not in rule.resolvable for rule in rules):
                    return False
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
            "client_side": {
                **({"exclude_plugin_ids": sorted(self.exclude_plugin_ids)} if self.exclude_plugin_ids else {}),
                **({"hosts": [rule.record() for rule in self.host_rules]} if self.host_rules else {}),
                **({"exclude_hosts": [rule.record() for rule in self.exclude_rules]} if self.exclude_rules else {}),
            },
            "server_side": [dict(d) for d in self.server_side],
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
    host_rules = _host_rules(options["hosts"]) if "hosts" in options else ()
    exclude_rules = _host_rules(options["exclude_hosts"], "exclude_hosts") if "exclude_hosts" in options else ()
    hidden = sorted(INSTANCE_PLUGIN_IDS & {str(p) for p in options.get("exclude_plugin_ids", ())})
    if hidden and any(rule.is_group for rule in (*host_rules, *exclude_rules)):
        # A group rule links hosts by the instance id these plugins prove; excluding them would blind it (-12).
        raise ScopeError(f"scope: a {GROUP_FIELD} rule needs plugins {', '.join(sorted(INSTANCE_PLUGIN_IDS))}, and exclude_plugin_ids leaves out {', '.join(hidden)}")
    ip_filter, server_side = _ip_filter(host_rules, exclude_rules)
    if ip_filter is not None:
        filters.append(ip_filter)
    return Scope(
        options=options,
        filters=filters,
        exclude_plugin_ids=frozenset(options.get("exclude_plugin_ids", ())),
        host_rules=host_rules,
        exclude_rules=exclude_rules,
        max_records=options.get("max_records"),
        incremental_because=tuple(because),
        server_side=server_side,
    )

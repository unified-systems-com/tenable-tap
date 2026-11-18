"""Plugin results: the analysis walk, findings, observed hosts and plugins, and resolution (slice 2b).

Each readable repository is read in the cumulative and the patched view with the run's scope filters
(req-tenable-mitigation-1). Every page is validated against the hand-written contract before any record
becomes a node (req-tenable-response-contract-1); the walk ends on a short page, never on
``totalRecords`` (-3), and stops at the envelope's ``max_records`` as a recorded truncation
(req-tenable-scope-6).

A result is resolved in one of two ways, and says which (req-tenable-states-3): Tenable's patched view
reports it mitigated (``tenable_mitigated``, in any run), or, as the fallback, its repository's two views
were both read completely in a resolving run and it is no longer reported (``not_reported``, or
``aged_out`` past its repository's lifetime, or ``identity_changed`` after the repository's host
uniqueness changed). Nothing is deleted.

Not here yet: compliance results (counted and not stored), the neutral finding, parsers and shared facts.
"""

from __future__ import annotations

import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from tap_plugin.tenable import analysis, contract
from tap_plugin.tenable.collectors.tenable_collector import inventory
from tap_plugin.tenable.identity import FREE_TEXT_CEILING_BYTES, UnkeyableError, assertion_key, host_key, uniqueness_names
from tap_plugin.tenable.scope import Scope
from tap_plugin.tenable.transport import ReadFailed, SecurityCenterClient

PAGE_SIZE = 1000
FINDING = "tenable__tenable_finding"
HOST = "tenable__tenable_observed_host"
PLUGIN = "tenable__tenable_plugin"
CUMULATIVE, PATCHED = "cumulative", "patched"

#: Finding field: record field, stored as returned (req-tenable-findings-4).
FINDING_FIELDS = {
    "plugin_id": "pluginID",
    "port": "port",
    "protocol": "protocol",
    "ip": "ip",
    "dns_name": "dnsName",
    "netbios_name": "netbiosName",
    "mac_address": "macAddress",
    "host_uuid": "hostUUID",
    "agent_uuid": "uuid",
    "repository_id": "repository.id",
    "vuln_uuid": "vulnUUID",
    "vuln_uniqueness": "vulnUniqueness",
    "severity_id": "severity.id",
    "severity_name": "severity.name",
    "first_seen": "firstSeen",
    "last_seen": "lastSeen",
    "last_mitigated": "lastMitigated",
    "has_been_mitigated": "hasBeenMitigated",
    "accept_risk": "acceptRisk",
    "accept_risk_comment": "acceptRiskRuleComment",
    "recast_risk": "recastRisk",
    "recast_risk_comment": "recastRiskRuleComment",
    "operating_system": "operatingSystem",
    "acr_score": "acrScore",
    "asset_exposure_score": "assetExposureScore",
    "plugin_text": "pluginText",
}
HOST_FIELDS = ("repository_id", "ip", "dns_name", "netbios_name", "mac_address", "host_uuid", "agent_uuid", "operating_system")
PLUGIN_FIELDS = {
    "name": "name", "description": "description", "plugin_type": "type", "cpe": "cpe", "xrefs": "xrefs", "dependencies": "dependencies",
    "required_ports": "requiredPorts", "required_udp_ports": "requiredUDPPorts", "risk_factor": "riskFactor", "solution": "solution",
    "see_also": "seeAlso", "synopsis": "synopsis", "check_type": "checkType", "exploit_available": "exploitAvailable",
    "exploit_ease": "exploitEase", "exploit_frameworks": "exploitFrameworks", "base_score": "baseScore", "temporal_score": "temporalScore",
    "cvss_vector": "cvssVector", "cvss_v3_base_score": "cvssV3BaseScore", "cvss_v3_temporal_score": "cvssV3TemporalScore",
    "cvss_v3_vector": "cvssV3Vector", "cvss_v4_base_score": "cvssV4BaseScore", "cvss_v4_vector": "cvssV4Vector", "vpr_score": "vprScore",
    "vpr_context": "vprContext", "epss_score": "epssScore", "plugin_pub_date": "pluginPubDate", "plugin_mod_date": "pluginModDate",
    "patch_pub_date": "patchPubDate", "vuln_pub_date": "vulnPubDate", "modified_time": "modifiedTime", "agent": "agent",
    "seol_date": "seolDate", "stig_severity": "stigSeverity", "version": "version",
}


@dataclass
class Walk:
    """One repository read in one view."""

    records: list[dict[str, Any]] = field(default_factory=list)
    complete: bool = False
    truncated: bool = False
    reason: str | None = None


def walk(client: SecurityCenterClient, repository_id: str, view: str, applied: Scope, version: str | None, bounded: Any) -> Walk:
    """Page through one repository's ``vulndetails`` in one view; never raises for what the instance does."""
    out = Walk()
    filters = [analysis.flt("repositoryIDs", repository_id)] + [f for f in applied.filters if f["filterName"] != "repositoryIDs"]
    start = 0
    while True:
        end = start + PAGE_SIZE
        body = analysis.body("vulndetails", view, start=start, end=end, filters=filters, version=version)
        try:
            reply = bounded(lambda b=body: client.analysis(b), f"analysis-{view}")
        except (ReadFailed, Exception) as exc:  # a ceiling or a transport failure: this view is not read
            out.reason = "refused (not visible to this credential)" if isinstance(exc, ReadFailed) and exc.refused else str(exc).split(": ", 1)[-1] or type(exc).__name__
            return out
        problem = contract.validate("analysis", reply.response)
        if problem is not None:
            out.reason = f"the page did not match the contract ({problem})"
            return out
        page = [r for r in reply.response["results"] if isinstance(r, dict)]
        out.records.extend(page)
        if applied.max_records is not None and len(out.records) >= applied.max_records:
            out.records = out.records[: applied.max_records]
            out.truncated = True
            out.complete = False
            out.reason = f"stopped at the envelope's max_records ({applied.max_records})"
            return out
        if len(page) < PAGE_SIZE:
            out.complete = True
            return out
        start = end


def is_compliance(record: dict[str, Any], plugin_type: str | None) -> bool:
    """A configuration audit check: its plugin is of type compliance, or (plugin unread) its output has a cm: result."""
    if plugin_type is not None:
        return plugin_type == "compliance"
    text = record.get("pluginText")
    return isinstance(text, str) and "<cm:compliance-result>" in text


def _cut(value: str | None) -> tuple[str | None, bool]:
    """Free text cut at the 4 MiB ceiling on a whole character (req-tenable-findings-10)."""
    if value is None:
        return None, False
    raw = value.encode("utf-8")
    if len(raw) <= FREE_TEXT_CEILING_BYTES:
        return value, False
    return raw[:FREE_TEXT_CEILING_BYTES].decode("utf-8", "ignore"), True


@dataclass
class Keyed:
    fields: dict[str, Any]
    host_fields: dict[str, Any]
    uniqueness: str


def key_record(record: dict[str, Any], instance_key: str) -> Keyed:
    """A record's finding fields with both keys, or UnkeyableError (req-tenable-findings-3, -11, -12)."""
    fields: dict[str, Any] = {name: inventory.as_returned(inventory.lookup(record, path)) for name, path in FINDING_FIELDS.items()}
    uniqueness = inventory.as_returned(record.get("hostUniqueness") or record.get("uniqueness"))
    if not uniqueness or not uniqueness_names(uniqueness):
        raise UnkeyableError("the record names no hostUniqueness list")
    columns = {name: fields.get(name) for name in HOST_FIELDS}
    hk = host_key(uniqueness, columns)
    for part in ("repository_id", "plugin_id", "port", "protocol"):
        if not fields.get(part):
            raise UnkeyableError(f"the record has no {part}")
    fields.update(instance_key=instance_key, host_uniqueness=uniqueness, host_key=hk)
    fields["assertion_key"] = assertion_key(fields["repository_id"], hk, fields["plugin_id"], fields["port"], fields["protocol"])
    host = {"instance_key": instance_key, "host_key": hk, "host_uniqueness": uniqueness, **{name: fields.get(name) for name in HOST_FIELDS}}
    return Keyed(fields, host, uniqueness)


def observation_path(plugin_type: str | None, data_format: str | None) -> str:
    """passive for a passive plugin, on_board for an agent repository, network otherwise (req-tenable-repository-2)."""
    if plugin_type == "passive":
        return "passive"
    if data_format == "agent":
        return "on_board"
    return "network"


def lifetime_days(repository: dict[str, Any], path: str) -> int | None:
    """The repository's lifetime that applies to a result on this path, in days, or None when unknown."""
    name = {"passive": "passive_vulns_lifetime"}.get(path, "active_vulns_lifetime")
    value = repository.get(name)
    return int(value) if isinstance(value, str) and value.isdigit() else None


def aged_out(last_seen: str | None, days: int | None, now: float) -> bool:
    """Whether a result last seen at ``last_seen`` (epoch seconds) is past ``days`` (req-tenable-states-6)."""
    if days is None or not (isinstance(last_seen, str) and last_seen.isdigit()):
        return False
    return now - int(last_seen) > days * 86400


def plugin_fields(response: Any, instance_key: str, plugin_id: str, cve: str | None, name_hint: str | None) -> dict[str, Any]:
    """A plugin node's fields from its read, or from its findings' fields alone when the read failed (req-tenable-plugin-4)."""
    fields: dict[str, Any] = {"instance_key": instance_key, "plugin_id": plugin_id, "cve": cve}
    if isinstance(response, dict):
        for ours, theirs in PLUGIN_FIELDS.items():
            fields[ours] = inventory.as_returned(response.get(theirs))
        fields["read_state"] = "read"
    else:
        fields.update(dict.fromkeys(PLUGIN_FIELDS), name=name_hint, read_state="not_read")
    return fields


def cve_ids(cve: str | None) -> list[str]:
    """A plugin's CVE string split exactly on the comma, nothing else normalised (req-tenable-vulnerability-link-3)."""
    if not cve:
        return []
    return [part.strip() for part in cve.split(",") if part.strip()]


def now() -> float:
    return time.time()


def distinct_cves(records: list[dict[str, Any]]) -> dict[str, Counter[str]]:
    """Per plugin, how often each CVE string appears among its records."""
    out: dict[str, Counter[str]] = {}
    for record in records:
        plugin_id = inventory.as_returned(record.get("pluginID"))
        cve = record.get("cve")
        if plugin_id and isinstance(cve, str):
            out.setdefault(plugin_id, Counter())[cve] += 1
    return out


def cut_text(fields: dict[str, Any]) -> bool:
    """Cut the result's plugin output at the ceiling, naming the field when it was cut."""
    text, was_cut = _cut(fields.get("plugin_text"))
    fields["plugin_text"] = text
    fields["truncated_fields"] = ["plugin_text"] if was_cut else []
    return was_cut

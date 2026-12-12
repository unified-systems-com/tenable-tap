"""compliance_core's neutral finding and the shared vulnerability record (req-tenable-neutral).

One neutral finding per observed host and CVE, keyed by source ``tenable`` and the digest of the console,
the host and the CVE. Each current Tenable finding whose plugin names the CVE details it; the observed host
carries it, and an inbound edge-authority claim at the neutral finding lets an armed run retire a carrier
that changed. A neutral finding is resolved only by a run that may resolve its host's repository by
absence, and only when no Tenable finding on the host that stays current names the CVE.

The vulnerability record a plugin's CVE names is created when the grid holds none; the plugin's CVSS v3
base score, else its v2, fills a record with no score and nothing else on a found record changes. Whether
a record has a score is read before the batch is sent, so another producer scoring it in between is
overwritten (WORKAROUND(unified-systems-com/tap#1172)).

The carrier is the computing_core package a parser resolved for a finding naming the CVE
(req-tenable-package-link), else the observed host.

Not here yet: compliance_core's scanner and scan-run types (req-tenable-neutral-7, Backlog).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from tap_plugin.tenable import foreign
from tap_plugin.tenable.collectors.tenable_collector import inventory
from tap_plugin.tenable.identity import neutral_key

SOURCE = "tenable"
NEUTRAL = "compliance_core__compliance_finding"
VULNERABILITY = "compliance_core__compliance_vulnerability"
PACKAGE = "computing_core__package"
CARRIES = "CARRIES_COMPLIANCE_FINDING__compliance_core"
#: Where a neutral finding was found (compliance_core v0.9.4+; owner rulings Q7a and Q11a, 2026-12-10).
FOUND_ON = "FOUND_ON_COMPLIANCE_TARGET__compliance_core"
HOST = "computing_core__host"
#: computing_core's host-type dimension and its aws-ec2 value, as store.py spells them (no tenable module imports computing_core).
HOST_TYPE, AWS_EC2 = "tap.computing.host_type", "aws-ec2"
CONCERNS = "CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core"
DETAILS = "DETAILS_COMPLIANCE_FINDING__tenable"
_CVSS_SOURCE = "NVD, as returned by Tenable"
_CVSS_FIELDS = ("cvss_score", "cvss_vector", "cvss_version", "cvss_source")


def usable(cve: str, misses: set[foreign.TooLong] | None = None) -> bool:
    """Whether the id fits the record's vuln_id column; a longer id gets no record, no edge and no neutral finding."""
    return foreign.fits(cve, VULNERABILITY, "vuln_id", misses)


def label(fields: dict[str, Any]) -> str:
    """How a host is named in a node name: its DNS name, else its address, else the head of its key."""
    return fields.get("dns_name") or fields.get("ip") or fields["host_key"][:12]


def score(plugin: dict[str, Any], misses: set[foreign.TooLong] | None = None) -> dict[str, Any] | None:
    """The plugin's CVSS v3 base score, else its v2, as the record's cvss fields; None when it carries neither."""
    for score_field, vector_field, version in (("cvss_v3_base_score", "cvss_v3_vector", "3"), ("base_score", "cvss_vector", "2.0")):
        try:
            value = float(plugin.get(score_field) or "")
        except ValueError:
            continue
        if not 0 <= value <= 10:
            continue
        vector = plugin.get(vector_field)
        vector = vector if isinstance(vector, str) and vector and foreign.fits(vector, VULNERABILITY, "cvss_vector", misses) else None
        if vector is not None and vector.startswith("CVSS:"):
            version = vector.split("/", 1)[0].removeprefix("CVSS:") or version
        return {"cvss_score": value, "cvss_vector": vector, "cvss_version": version, "cvss_source": _CVSS_SOURCE}
    return None


def vulnerability_nodes(scores: dict[str, dict[str, Any] | None], held: dict[str, dict[str, Any]], tag: str) -> list[dict[str, Any]]:
    """A node per CVE the grid does not hold, and per held record with no score that Tenable can score.

    ``held`` maps a vuln_id to the stored record's cvss fields and dimensions. A fill sends the id, the cvss
    fields the record leaves empty, and the record's own dimensions as the grid holds them.
    """
    from tap_grid.registry import get_model_class

    defaults = dict(get_model_class(VULNERABILITY).DEFAULT_DIMENSIONS)
    nodes = []
    for number, (cve, found) in enumerate(sorted(scores.items())):
        ref = f"{tag}:vulnerability:{number}"
        record = held.get(cve)
        if record is None:
            nodes.append(inventory.envelope(ref, VULNERABILITY, cve, {"vuln_id": cve, **(found or {})}, defaults))
        elif found is not None and record.get("cvss_score") is None:
            fill = {name: value for name, value in found.items() if record.get(name) is None and value is not None}
            nodes.append(inventory.envelope(ref, VULNERABILITY, cve, {"vuln_id": cve, **fill}, record["dimensions"]))
    return nodes


@dataclass
class Exposure:
    """One host and one CVE, and the current Tenable findings that name it."""

    host_key: str
    cve: str
    label: str
    finding_refs: list[str] = field(default_factory=list)
    #: computing_core package keys a parser resolved for a finding naming the CVE, as sorted item tuples.
    packages: set[tuple[tuple[str, str], ...]] = field(default_factory=set)
    severity: tuple[int, str] | None = None
    first_seen: int | None = None

    def add(self, ref: str, fields: dict[str, Any], packages: list[dict[str, str]]) -> None:
        if ref not in self.finding_refs:
            self.finding_refs.append(ref)
        self.packages.update(tuple(sorted(key.items())) for key in packages)
        severity_id, name = fields.get("severity_id"), fields.get("severity_name")
        if isinstance(severity_id, str) and severity_id.isdigit() and name and (self.severity is None or int(severity_id) > self.severity[0]):
            self.severity = (int(severity_id), name)
        first = fields.get("first_seen")
        if isinstance(first, str) and first.isdigit() and (self.first_seen is None or int(first) < self.first_seen):
            self.first_seen = int(first)


def exposures(findings: list[tuple[str, dict[str, Any], list[dict[str, str]]]], cves_of: dict[str, list[str]]) -> dict[tuple[str, str], Exposure]:
    """Per (host, CVE), the current findings that name it.

    ``findings`` is (ref, fields, linked package keys) of current findings only; the package keys are those
    the finding's FOUND_IN_PACKAGE edges reach, which become the neutral finding's carriers.
    """
    out: dict[tuple[str, str], Exposure] = {}
    for ref, fields, packages in findings:
        for cve in cves_of.get(fields["plugin_id"], []):
            if usable(cve):
                pair = (fields["host_key"], cve)
                out.setdefault(pair, Exposure(fields["host_key"], cve, label(fields))).add(ref, fields, packages)
    return out


def pairs(rows: list[dict[str, Any]], cves_of: dict[str, list[str]]) -> dict[tuple[str, str], str]:
    """The (host, CVE) pairs stored findings name, each with its host's label."""
    return {(row["host_key"], cve): label(row) for row in rows for cve in cves_of.get(row["plugin_id"], []) if usable(cve)}


def emit(
    out: Any,
    instance_key: str,
    tag: str,
    repository_id: str,
    open_: dict[tuple[str, str], Exposure],
    resolved: dict[tuple[str, str], str],
    host_refs: dict[str, str],
    *,
    claims: bool,
    found_on: dict[str, str] | None = None,
) -> None:
    """Write the open and resolved neutral findings of one repository, with their edges and, when ``claims``, carrier claims.

    Each open finding is found on one place (req-tenable-neutral-8): the computing_core host ``(aws-ec2, <id>)`` when
    ``found_on`` names the observed host's EC2 instance id, else the observed host itself. A resolving run claims that
    edge complete, so a finding whose host gains, loses or changes its proven instance moves to the new place.

    A carrier claim says the carriers written are all of them. Only a resolving run reads every finding that could
    name a (host, CVE) pair; an incremental or view-changed run may miss another plugin's package link for the same
    pair, so it claims nothing and retires no carrier (AI review on tenable-tap#25).
    """
    from tap_grid.registry import get_model_class

    dims = dict(get_model_class(NEUTRAL).DEFAULT_DIMENSIONS)
    for number, exposure in enumerate(open_.values()):
        ref = f"{tag}:neutral:{repository_id}:{number}"
        _note_host(out, ref, exposure.host_key)
        key = {"source": SOURCE, "source_key": neutral_key(instance_key, exposure.host_key, exposure.cve)}
        fields: dict[str, Any] = {**key, "name": foreign.cut(f"{exposure.cve} on {exposure.label}", NEUTRAL, "name", out.foreign), "summary": exposure.severity[1] if exposure.severity else "", "status": "open"}
        if exposure.first_seen is not None:
            fields["first_detected_at"] = datetime.fromtimestamp(exposure.first_seen, UTC).isoformat()
        out.nodes.append(inventory.envelope(ref, NEUTRAL, fields["name"], fields, dims))
        for index, finding_ref in enumerate(exposure.finding_refs):
            out.edges.append(inventory.edge_between(f"{ref}:details:{index}", DETAILS, finding_ref, ref))
        # The package a parser resolved carries it; the observed host only when there is none (req-tenable-neutral-3).
        if exposure.packages:
            for index, package in enumerate(sorted(exposure.packages)):
                out.edges.append(inventory.edge_from_key(f"{ref}:carrier:{index}", CARRIES, PACKAGE, dict(package), ref))
        else:
            out.edges.append(inventory.edge_between(f"{ref}:carrier", CARRIES, host_refs[exposure.host_key], ref))
        instance_id = (found_on or {}).get(exposure.host_key)
        if instance_id:
            target = {f"dimension:{HOST_TYPE}": AWS_EC2, "stable_id": instance_id}
            out.edges.append(inventory.edge_to_key(f"{ref}:found-on", FOUND_ON, ref, HOST, target))
        else:
            out.edges.append(inventory.edge_between(f"{ref}:found-on", FOUND_ON, ref, host_refs[exposure.host_key]))
        if claims:
            out.claims.append({"edge_type": CARRIES, "anchor": {"entity_type": NEUTRAL, "key": key}, "direction": "inbound", "read": "complete"})
            out.claims.append({"edge_type": FOUND_ON, "anchor": {"entity_type": NEUTRAL, "key": key}, "direction": "outbound", "read": "complete"})
        out.edges.append(inventory.edge_to_key(f"{ref}:concerns", CONCERNS, ref, VULNERABILITY, {"vuln_id": exposure.cve}))
    for number, ((host, cve), name) in enumerate(sorted(resolved.items())):
        key = {"source": SOURCE, "source_key": neutral_key(instance_key, host, cve)}
        fields = {**key, "name": foreign.cut(f"{cve} on {name}", NEUTRAL, "name", out.foreign), "status": "resolved"}
        ref = f"{tag}:neutral-resolved:{repository_id}:{number}"
        _note_host(out, ref, host)
        out.nodes.append(inventory.envelope(ref, NEUTRAL, fields["name"], fields, dims))


def _note_host(out: Any, ref: str, host_key: str) -> None:
    """Record which host a neutral finding is about, so the run's batches can keep it with that host."""
    ref_host = getattr(out, "ref_host", None)
    if ref_host is not None:
        ref_host[ref] = host_key


__all__ = ["CARRIES", "CONCERNS", "DETAILS", "FOUND_ON", "NEUTRAL", "SOURCE", "VULNERABILITY", "emit", "exposures", "pairs", "score", "vulnerability_nodes"]

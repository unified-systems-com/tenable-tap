"""One run's nodes, edges and claims split into layered GRIFT batches (req-tenable-layered-batches, tenable Q83).

The collector reads the whole console before it writes anything, so every fact that spans repositories (a
plugin's CVE union and disagreement, a repository's host uniqueness list) is final before the first batch.
The run is then written lowest dependency first, each layer its own batch:

1. ``inventory``: the console, repositories, scanners, zones, families, scan results, risk rules, asset lists;
2. ``reference``: plugins, the vulnerability records they name, the packages a parser resolved, the EC2
   hosts a parser proved (tenable-tap#60) and the addresses and ports results name (req-tenable-shared-facts), which any repository's findings or hosts may share;
3. ``findings``: per repository, batches of at most ``max_hosts`` whole hosts, in host-key order, each holding
   everything about its hosts: the observed hosts and programs, findings and compliance results, the stored
   findings resolved by absence, and the neutral findings. Every node here is about exactly one host, so a
   host's resolution lands, or is refused, with its findings;
4. ``run``: the run node, last.

Everything a repository's batch points at in-batch is a ref, which costs the importer nothing; an endpoint in
an earlier batch is a natural key, which it looks up (measured: a 2% synthetic run imported in 80.6 s as one
batch, and in about 128 s when resolution and hosts sat in batches of their own and reached back by key).

A node goes in its layer's batch. An edge goes in the batch of its latest endpoint, so it never points at a
node a later batch writes; an endpoint it names by batch-local ref in an earlier batch is rewritten as that
node's natural key, which GRIFT resolves against the batch and then the grid. A claim goes with the node it
anchors on.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

INVENTORY, REFERENCE, FINDINGS, RUN_LAYER = "inventory", "reference", "findings", "run"
ORDER = (INVENTORY, REFERENCE, FINDINGS, RUN_LAYER)

RUN = "tenable__tenable_scan_run"
FINDING = "tenable__tenable_finding"
COMPLIANCE = "tenable__tenable_compliance_result"
NEUTRAL = "compliance_core__compliance_finding"
HOST = "tenable__tenable_observed_host"
PROGRAM = "tenable__tenable_observed_program"
REFERENCE_TYPES = frozenset({"tenable__tenable_plugin", "compliance_core__compliance_vulnerability", "computing_core__package", "computing_core__operating_system", "computing_core__host", "computing_core__ip_address", "computing_core__port"})

#: Refs the collector gives a repository's resolution: stored findings it resolves, and its neutral findings.
_RESOLUTION_REF = re.compile(r":(?:resolved:[^:]+|neutral|neutral-resolved):(?P<repository>[^:]+):\d+$")


#: The edges that may have no endpoint written by the run, as (edge type, source type, target type): a proven EC2 host's
#: INSTALLS_PACKAGE to a package (Q279a) and its RUNS_OPERATING_SYSTEM to an operating system, shared facts the grid
#: holds. Any other such edge is refused (tenable-tap#103).
UNWRITTEN_ENDPOINT_EDGES = frozenset(
    {
        ("INSTALLS_PACKAGE__computing_core", "computing_core__host", "computing_core__package"),
        ("RUNS_OPERATING_SYSTEM__computing_core", "computing_core__host", "computing_core__operating_system"),
    }
)
#: The partial claims whose anchor the run may not have written, as (edge type, anchor type, direction): those same
#: edges, claimed from the host (tenable-tap#103).
UNWRITTEN_ANCHOR_CLAIMS = frozenset(
    {
        ("INSTALLS_PACKAGE__computing_core", "computing_core__host", "outbound"),
        ("RUNS_OPERATING_SYSTEM__computing_core", "computing_core__host", "outbound"),
    }
)


class LayerError(Exception):
    """The run's nodes cannot be layered: a type with no layer, or a cross-batch endpoint with no natural key."""


@dataclass
class Layer:
    """One batch of the run."""

    name: str
    repository_id: str | None = None
    #: For a findings batch, which of the repository's host batches this is (0-based), and how many it has.
    part: int = 0
    parts: int = 1
    nodes: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    claims: list[dict[str, Any]] = field(default_factory=list)

    @property
    def slot(self) -> tuple[str, str | None, int]:
        return self.name, self.repository_id, self.part

    @property
    def label(self) -> str:
        if self.repository_id is None:
            return self.name
        label = f"{self.name}, repository {self.repository_id}"
        return f"{label}, hosts part {self.part + 1} of {self.parts}" if self.parts > 1 else label


def place(node: dict[str, Any], inventory_types: frozenset[str], host_repository: dict[str, str] | None = None) -> tuple[str, str | None]:
    """The layer a node belongs to, and for a repository's batch which repository.

    ``inventory_types`` are the types the inventory layer holds, named by the caller from the inventory manifest;
    any other type with no layer here is refused, never defaulted (owner ruling Q85c, tenable Q84).
    ``host_repository`` maps each observed host's key to its repository, for the programs it hosts.
    """
    entity_type = node["entity"]["entity_type"]
    ref = node["entity"].get("ref") or ""
    fields = node["node"]
    if entity_type == RUN:
        return RUN_LAYER, None
    resolution = _RESOLUTION_REF.search(ref)
    if entity_type == NEUTRAL or (entity_type in (FINDING, COMPLIANCE) and resolution):
        if resolution is None:
            raise LayerError(f"{entity_type} ref {ref!r} names no repository")
        return FINDINGS, resolution["repository"]
    if entity_type in (FINDING, COMPLIANCE, HOST):
        repository = fields.get("repository_id")
        if not repository:
            raise LayerError(f"{entity_type} ref {ref!r} carries no repository_id")
        return FINDINGS, str(repository)
    if entity_type == PROGRAM:
        repository = (host_repository or {}).get(str(fields.get("host_key")))
        if repository is None:
            raise LayerError(f"{entity_type} ref {ref!r} names a host this run did not write")
        return FINDINGS, repository
    if entity_type in REFERENCE_TYPES:
        return REFERENCE, None
    if entity_type in inventory_types:
        return INVENTORY, None
    raise LayerError(f"no layer for node type {entity_type!r}")


def _repository_order(repository: str | None) -> tuple[int, str]:
    text = repository or ""
    return (int(text), text) if text.isdigit() else (1 << 62, text)


def partition(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    claims: list[dict[str, Any]],
    key_fields: Callable[[str], tuple[str, ...]],
    inventory_types: frozenset[str],
    *,
    max_hosts: int,
    ref_host: dict[str, str] | None = None,
) -> list[Layer]:
    """The run as layered batches, in the order they must be written; empty layers are left out.

    ``max_hosts`` bounds the hosts in one findings batch (req-tenable-layered-batches-5). ``ref_host`` names the
    host of a node that carries no ``host_key`` field (a neutral finding). A repository with nothing to write has
    no batch; the caller counts it as landed.
    """
    if max_hosts < 1:
        raise LayerError(f"max_hosts is {max_hosts}; it must be at least 1")
    ref_host = ref_host or {}
    Slot = tuple[str, str | None, int]
    batches: dict[Slot, Layer] = {}
    where: dict[str, Slot] = {}
    by_ref: dict[str, dict[str, Any]] = {}
    by_key: dict[tuple[str, tuple[tuple[str, str], ...]], Slot] = {}
    host_repository: dict[str, str] = {}
    for n in nodes:
        if n["entity"]["entity_type"] == HOST:
            host, repository = str(n["node"].get("host_key")), str(n["node"].get("repository_id"))
            # A host key differs by repository (req-tenable-findings-12), so one host is one repository's; a key in
            # two would send one repository's programs into another's batch, so it is refused, not guessed.
            if host_repository.setdefault(host, repository) != repository:
                raise LayerError(f"observed host {host[:12]} is written for repositories {host_repository[host]} and {repository}")
    placed: list[tuple[dict[str, Any], str, str | None, str | None]] = []
    hosts_of: dict[str, set[str]] = {}
    for node in nodes:
        layer, repository = place(node, inventory_types, host_repository)
        host = None
        if layer == FINDINGS:
            ref = node["entity"].get("ref") or ""
            host = node["node"].get("host_key") or ref_host.get(ref)
            if not host:
                raise LayerError(f"{node['entity']['entity_type']} ref {ref!r} names no host, so it has no host batch")
            host = str(host)
            hosts_of.setdefault(str(repository), set()).add(host)
        placed.append((node, layer, repository, host))
    # Each repository's hosts in key order, max_hosts to a batch; every node about a host rides in that host's batch.
    part_of: dict[tuple[str, str], int] = {}
    parts: dict[str, int] = {}
    for repository, hosts in hosts_of.items():
        for index, host in enumerate(sorted(hosts)):
            part_of[(repository, host)] = index // max_hosts
        parts[repository] = (len(hosts) + max_hosts - 1) // max_hosts
    for node, layer, repository, host in placed:
        if layer == FINDINGS:
            slot: Slot = (layer, repository, part_of[(str(repository), str(host))])
            batch = batches.setdefault(slot, Layer(layer, repository, slot[2], parts[str(repository)]))
        else:
            slot = (layer, None, 0)
            batch = batches.setdefault(slot, Layer(layer))
        batch.nodes.append(node)
        ref = node["entity"].get("ref")
        if ref:
            where[ref] = slot
            by_ref[ref] = node
        ident = _identity(node["entity"]["entity_type"], node["node"], key_fields)
        if ident is not None:
            by_key.setdefault(ident, slot)

    ordered = sorted(batches, key=lambda slot: (ORDER.index(slot[0]), _repository_order(slot[1]), slot[2]))
    rank = {slot: n for n, slot in enumerate(ordered)}

    #: Where each edge landed, by (edge type, direction from the endpoint, endpoint identity), so a claim can be
    #: checked against exactly the edges it covers: outbound from its anchor, or inbound to it.
    landed_at: dict[tuple[str, str, tuple[str, tuple[tuple[str, str], ...]]], set[Slot]] = {}
    for edge in edges:
        payload = edge["edge"]
        slots = []
        for side in ("from", "to"):
            ref = payload.get(f"{side}_ref")
            if ref is not None:
                if ref not in where:
                    raise LayerError(f"edge {edge['entity'].get('ref')!r} names ref {ref!r}, which no node of the run carries")
                slots.append(where[ref])
            key = payload.get(f"{side}_key")
            if key is not None:
                found = by_key.get((key["entity_type"], tuple(sorted((k, str(v)) for k, v in key["key"].items()))))
                if found is not None:
                    slots.append(found)
        if not slots:
            # Both ends named by key and held on the grid: an edge between two shared facts (a proven EC2 host's
            # INSTALLS_PACKAGE to a package, Q279a) rides with the shared facts, so the run's findings never wait on it.
            ends = (payload.get("edge_type"), *(payload.get(f"{side}_key", {}).get("entity_type") for side in ("from", "to")))
            if ends not in UNWRITTEN_ENDPOINT_EDGES:
                raise LayerError(f"edge {edge['entity'].get('ref')!r} has no endpoint written by this run")
            slots.append((REFERENCE, None, 0))
            if slots[0] not in batches:
                batches[slots[0]] = Layer(REFERENCE)
                ordered = sorted(batches, key=lambda slot: (ORDER.index(slot[0]), _repository_order(slot[1]), slot[2]))
                rank = {slot: n for n, slot in enumerate(ordered)}
        home = max(slots, key=lambda slot: rank[slot])
        for side in ("from", "to"):
            ref = payload.get(f"{side}_ref")
            if ref is not None and where[ref] != home:
                node = by_ref[ref]
                entity_type = node["entity"]["entity_type"]
                fields = key_fields(entity_type)
                values = {name: node["node"].get(name) for name in fields}
                if not fields or any(value is None for value in values.values()):
                    raise LayerError(f"{entity_type} ref {ref!r} is an endpoint across batches but has no complete natural key")
                payload.pop(f"{side}_ref")
                payload[f"{side}_key"] = {"entity_type": entity_type, "key": {name: str(value) for name, value in values.items()}}
        batches[home].edges.append(edge)
        for side, direction in (("from", "outbound"), ("to", "inbound")):
            ident = _endpoint_identity(payload, side, by_ref, key_fields)
            if ident is not None:
                landed_at.setdefault((payload["edge_type"], direction, ident), set()).add(home)

    for claim in claims:
        anchor = claim["anchor"]
        slot = by_key.get((anchor["entity_type"], tuple(sorted((k, str(v)) for k, v in anchor["key"].items()))))
        if slot is None and claim.get("read") == "partial" and (claim["edge_type"], anchor["entity_type"], claim["direction"]) in UNWRITTEN_ANCHOR_CLAIMS:
            # A partial claim proposes no retirement, so an anchor the grid holds and this run did not write is fine:
            # the claim rides with its edges, which must all be in one batch (Q279a).
            ident = (anchor["entity_type"], tuple(sorted((k, str(v)) for k, v in anchor["key"].items())))
            homes = landed_at.get((claim["edge_type"], claim["direction"], ident), set())
            if len(homes) == 1:
                slot = next(iter(homes))
        if slot is None:
            # A claim says the edges written for its anchor are all of them; one whose anchor this run did not write
            # has no batch it is true in, so it is refused rather than parked in whichever batch comes last.
            raise LayerError(f"a {claim['edge_type']} claim anchors on a {anchor['entity_type']} this run did not write")
        # A claim says the edges of its type in its direction at its anchor are all of them, so every such edge must
        # ride in the claim's own batch: one that moved later would be missing when the claim is applied
        # (req-tenable-layered-batches-2).
        ident = (anchor["entity_type"], tuple(sorted((k, str(v)) for k, v in anchor["key"].items())))
        elsewhere = landed_at.get((claim["edge_type"], claim["direction"], ident), set()) - {slot}
        if elsewhere:
            raise LayerError(f"a {claim['edge_type']} claim on a {anchor['entity_type']} rides in another batch than its edges")
        batches[slot].claims.append(claim)

    return [batches[slot] for slot in ordered]


def _endpoint_identity(payload: dict[str, Any], side: str, by_ref: dict[str, dict[str, Any]], key_fields: Callable[[str], tuple[str, ...]]) -> tuple[str, tuple[tuple[str, str], ...]] | None:
    """The natural identity of one edge endpoint, whether it is named by ref or by key."""
    ref = payload.get(f"{side}_ref")
    if ref is not None and ref in by_ref:
        node = by_ref[ref]
        return _identity(node["entity"]["entity_type"], node["node"], key_fields)
    key = payload.get(f"{side}_key")
    if key is not None:
        return key["entity_type"], tuple(sorted((k, str(v)) for k, v in key["key"].items()))
    return None


def _identity(entity_type: str, fields: dict[str, Any], key_fields: Callable[[str], tuple[str, ...]]) -> tuple[str, tuple[tuple[str, str], ...]] | None:
    try:
        names = key_fields(entity_type)
    except Exception:  # noqa: BLE001 — a type the registry does not key is simply not addressable by key
        return None
    if not names or any(fields.get(name) is None for name in names):
        return None
    return entity_type, tuple(sorted((name, str(fields[name])) for name in names))

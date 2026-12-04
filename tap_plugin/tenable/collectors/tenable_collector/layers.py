"""One run's nodes, edges and claims split into layered GRIFT batches (req-tenable-layered-batches, tenable Q83).

The collector reads the whole console before it writes anything, so every fact that spans repositories (a
plugin's CVE union and disagreement, a repository's host uniqueness list) is final before the first batch.
The run is then written lowest dependency first, each layer its own batch:

1. ``inventory``: the console, repositories, scanners, zones, families, scan results, risk rules, asset lists;
2. ``reference``: plugins, the vulnerability records they name, and the packages a parser resolved, which
   any repository's findings may share;
3. ``findings``: one batch per repository holding everything about that repository: its observed hosts and
   programs, its findings and compliance results, the stored findings it resolves by absence, and its
   neutral findings. A repository's resolution therefore lands, or is refused, with its findings;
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
REFERENCE_TYPES = frozenset({"tenable__tenable_plugin", "compliance_core__compliance_vulnerability", "computing_core__package"})

#: Refs the collector gives a repository's resolution: stored findings it resolves, and its neutral findings.
_RESOLUTION_REF = re.compile(r":(?:resolved:[^:]+|neutral|neutral-resolved):(?P<repository>[^:]+):\d+$")


class LayerError(Exception):
    """The run's nodes cannot be layered: a type with no layer, or a cross-batch endpoint with no natural key."""


@dataclass
class Layer:
    """One batch of the run."""

    name: str
    repository_id: str | None = None
    nodes: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    claims: list[dict[str, Any]] = field(default_factory=list)

    @property
    def label(self) -> str:
        return f"{self.name}, repository {self.repository_id}" if self.repository_id is not None else self.name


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


def partition(nodes: list[dict[str, Any]], edges: list[dict[str, Any]], claims: list[dict[str, Any]], key_fields: Callable[[str], tuple[str, ...]], inventory_types: frozenset[str]) -> list[Layer]:
    """The run as layered batches, in the order they must be written; empty layers are left out.

    A repository with nothing to write has no batch; the caller counts it as landed.
    """
    batches: dict[tuple[str, str | None], Layer] = {}
    where: dict[str, tuple[str, str | None]] = {}
    by_ref: dict[str, dict[str, Any]] = {}
    by_key: dict[tuple[str, tuple[tuple[str, str], ...]], tuple[str, str | None]] = {}
    host_repository: dict[str, str] = {}
    for n in nodes:
        if n["entity"]["entity_type"] == HOST:
            host, repository = str(n["node"].get("host_key")), str(n["node"].get("repository_id"))
            # A host key differs by repository (req-tenable-findings-12), so one host is one repository's; a key in
            # two would send one repository's programs into another's batch, so it is refused, not guessed.
            if host_repository.setdefault(host, repository) != repository:
                raise LayerError(f"observed host {host[:12]} is written for repositories {host_repository[host]} and {repository}")
    for node in nodes:
        layer, repository = place(node, inventory_types, host_repository)
        slot = (layer, repository if layer == FINDINGS else None)
        batch = batches.setdefault(slot, Layer(layer, slot[1]))
        batch.nodes.append(node)
        ref = node["entity"].get("ref")
        if ref:
            where[ref] = slot
            by_ref[ref] = node
        ident = _identity(node["entity"]["entity_type"], node["node"], key_fields)
        if ident is not None:
            by_key.setdefault(ident, slot)

    ordered = sorted(batches, key=lambda slot: (ORDER.index(slot[0]), _repository_order(slot[1])))
    rank = {slot: n for n, slot in enumerate(ordered)}

    #: Where each edge landed, by (edge type, direction from the endpoint, endpoint identity), so a claim can be
    #: checked against exactly the edges it covers: outbound from its anchor, or inbound to it.
    landed_at: dict[tuple[str, str, tuple[str, tuple[tuple[str, str], ...]]], set[tuple[str, str | None]]] = {}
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
            raise LayerError(f"edge {edge['entity'].get('ref')!r} has no endpoint written by this run")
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

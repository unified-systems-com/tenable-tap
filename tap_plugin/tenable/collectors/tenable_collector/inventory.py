"""Inventory reads as data, and the nodes and edges each record becomes (req-tenable-repository, -scanners-zones,
-plugin-family, -scan-result, -risk-rules, -asset-lists).

The manifest (``inventory.json``) names each read; this module turns a read's records into GRIFT node
and edge envelopes. Values are stored as Security Center returned them (req-tenable-response-contract-2):
a scalar as its string, a nested object or list as its JSON text, and a field the record did not carry
as ``None``, never ``""`` (req-tenable-states-2).

Every edge is built from this console's nodes only: its target is addressed by a natural key that
carries this run's ``instance_key``, so no edge can join two consoles (req-tenable-scanner-run-6).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import jsonschema

from tap_plugin.tenable.identity import KEY_MAX, fit_key

HERE = Path(__file__).resolve().parent
MANIFEST_PATH = HERE / "inventory.json"
SCHEMA_PATH = HERE / "inventory.schema.json"

CURRENT, WITHDRAWN = "current", "withdrawn"

#: The longest name the grid's entity spine holds (``Entity.name``).
SPINE_NAME_LIMIT = 255
#: PostgreSQL's btree (version 4) refuses an index entry over 2704 bytes, a third of an 8 kB page ("index row size
#: exceeds btree version 4 maximum 2704"). The only length a key value has to respect (tenable Q94).
BTREE_ENTRY_MAX = 2704
#: Room in an entry for its tuple header, null bitmap and each column's length header and alignment.
_INDEX_ENTRY_OVERHEAD = 64
#: The most bytes one character takes in UTF-8.
_UTF8_MAX = 4


def index_budgets(bound_of: Any) -> list[tuple[str, tuple[str, ...], int]]:
    """Every btree an insert into a tenable table can meet, with the bytes its widest entry can take (tenable Q94).

    ``bound_of(column)`` gives an unbounded column's cut length in characters, counted at four bytes each; a bounded
    column counts at its ``max_length`` in bytes, because it holds a value this plugin derives, ASCII by construction
    (``identity.canonical_root`` refuses a non-ASCII instance key). Declared indexes, unique constraints,
    ``unique_together`` and single columns that are ``db_index`` or ``unique`` are all walked. Used by the test that
    holds ``identity.KEY_MAX`` and ``identity.HOST_FACT_MAX`` to what PostgreSQL accepts.
    """
    from django.apps import apps
    from django.db import models

    out = []
    for model in apps.get_app_config("tenable").get_models():
        indexed = [list(index.fields) for index in model._meta.indexes]
        indexed += [list(c.fields) for c in model._meta.constraints if isinstance(c, models.UniqueConstraint) and c.fields]
        indexed += [list(names) for names in model._meta.unique_together]
        indexed += [[f.name] for f in model._meta.get_fields() if not f.is_relation and (getattr(f, "db_index", False) or getattr(f, "unique", False))]
        for names in indexed:
            columns = [model._meta.get_field(name.lstrip("-")) for name in names]
            size = sum(_UTF8_MAX * bound_of(c.name) if isinstance(c, models.TextField) else (c.max_length or 0) for c in columns)
            out.append((model.__name__, tuple(names), size + _INDEX_ENTRY_OVERHEAD))
    return out

#: Where each edge kind points, as (entity type, the key field holding the target's id).
TARGETS = {
    "security_center": ("tenable__tenable_security_center", None),
    "repository": ("tenable__tenable_repository", "repository_id"),
    "plugin": ("tenable__tenable_plugin", "plugin_id"),
    "asset_list": ("tenable__tenable_asset_list", "asset_id"),
    "zones": ("tenable__tenable_scan_zone", "zone_id"),
}


class ManifestError(Exception):
    """The inventory manifest is not valid."""


@dataclass(frozen=True)
class Entry:
    id: str
    operation: str
    entity_type: str
    read_by: str
    required: bool
    fields: dict[str, str]
    withdrawable: bool
    edges: list[dict[str, Any]]
    constants: dict[str, str] = field(default_factory=dict)
    window: bool = False
    #: Model field -> Security Center text field stored as the list of its entries (``entries_of``).
    lists: dict[str, str] = field(default_factory=dict)
    #: Model field -> Security Center field stored as the JSON value returned, not as text; as ``{from, when}``, stored
    #: only on a record whose members hold the stated values (tenable-tap#113).
    data: dict[str, str | dict[str, Any]] = field(default_factory=dict)

    @property
    def key_field(self) -> str:
        """The model field holding the record's own id (the first field the manifest maps)."""
        return next(iter(self.fields))


@lru_cache(maxsize=1)
def entries() -> tuple[Entry, ...]:
    """The manifest, validated."""
    data = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    try:
        jsonschema.validate(data, json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))
    except jsonschema.ValidationError as exc:
        raise ManifestError(f"{MANIFEST_PATH.name}: {exc.message}") from None
    return tuple(
        Entry(
            id=e["id"],
            operation=e["operation"],
            entity_type=e["entity_type"],
            read_by=e["read_by"],
            required=e["required"],
            fields=e["fields"],
            withdrawable=e["withdrawable"],
            edges=e["edges"],
            constants=e.get("constants", {}),
            window=e.get("window", False),
            lists=e.get("lists", {}),
            data=e.get("data", {}),
        )
        for e in data["entries"]
    )


def by_id() -> dict[str, Entry]:
    return {entry.id: entry for entry in entries()}


def lookup(record: dict[str, Any], path: str) -> Any:
    """A record's value at ``path`` (``a`` or ``a.b``), or None when any step is absent."""
    value: Any = record
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def as_returned(value: Any) -> str | None:
    """A value as Security Center returned it: strings unchanged, other scalars as text, objects as JSON."""
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return json.dumps(value, sort_keys=True, ensure_ascii=False)


def records_of(response: Any) -> list[dict[str, Any]] | None:
    """The records of a list read: a list, or Security Center's ``{"usable": [...], "manageable": [...]}`` form.

    The two halves of that form overlap, so each id is kept once. None when the response has neither shape.
    """
    return records_of_counted(response)[0]


def records_of_counted(response: Any) -> tuple[list[dict[str, Any]] | None, int]:
    """:func:`records_of`, and how many entries were dropped as malformed (not an object, or no id).

    A repeated id across the two halves is not malformed and is not counted.
    """
    if isinstance(response, list):
        items = response
    elif isinstance(response, dict) and any(k in response for k in ("usable", "manageable")):
        items = [*(response.get("usable") or []), *(response.get("manageable") or [])]
    else:
        return None, 0
    seen: set[str] = set()
    out = []
    malformed = 0
    for item in items:
        if not isinstance(item, dict):
            malformed += 1
            continue
        ident = as_returned(item.get("id"))
        if ident is None:
            malformed += 1
            continue
        if ident in seen:
            continue
        seen.add(ident)
        out.append(item)
    return out, malformed


def node_key(entry: Entry, instance_key: str, ident: str) -> dict[str, str]:
    """The natural key of one record's node."""
    return {"instance_key": instance_key, **entry.constants, entry.key_field: ident}


def fields_of(entry: Entry, record: dict[str, Any], instance_key: str, off_type: list[str] | None = None) -> dict[str, Any]:
    """One record's model fields. A gated data member present on a record its gate does not admit is stored as null
    and its field name appended to ``off_type``, so the mismatch is counted, never stored (tenable-tap#113)."""
    out: dict[str, Any] = {"instance_key": instance_key, **entry.constants}
    for ours, theirs in entry.fields.items():
        out[ours] = as_returned(lookup(record, theirs))
    for ours, theirs in entry.lists.items():
        out[ours] = entries_of(lookup(record, theirs))
    for ours, source in entry.data.items():
        path, when = (source, {}) if isinstance(source, str) else (source["from"], source["when"])
        value = lookup(record, path)
        value = value if isinstance(value, (dict, list)) else None
        if value is not None and any(as_returned(lookup(record, name)) != wanted for name, wanted in when.items()):
            if off_type is not None:
                off_type.append(ours)
            value = None
        out[ours] = value
    return out


def entries_of(value: Any) -> list[str] | None:
    """A list-valued text field's entries, each as returned: split on commas and whitespace, empties dropped.

    Security Center's ``definedIPs`` holds addresses, a-b ranges and CIDR blocks, IPv4 and IPv6, none of which holds a
    comma or a space, so the split cuts no entry. Nothing is normalised. Null when the field is absent or not text;
    an empty list when it is observed empty (tenable-tap#111).
    """
    if not isinstance(value, str):
        return None
    return [part for part in re.split(r"[\s,]+", value) if part]


def _display(entry: Entry, fields: dict[str, Any]) -> str:
    return (fields.get("name") or f"{entry.entity_type.split('__')[-1]} {fields[entry.key_field]}")[:SPINE_NAME_LIMIT]


def envelope(ref: str, entity_type: str, name: str, fields: dict[str, Any], dimensions: dict[str, str]) -> dict[str, Any]:
    """A node envelope.

    GRIFT refuses an envelope ``name`` that differs from the payload's ``name``, and the spine holds at
    most 255 characters while some models hold 512 (a compliance check's title runs past 255). When the
    payload carries a name the envelope cannot repeat exactly, the envelope leaves ``name`` out and the
    grid projects it from the model's ``get_name()``, which cuts it to fit.
    """
    entity: dict[str, Any] = {"ref": ref, "entity_type": entity_type, "dimensions": dict(dimensions)}
    payload_name = fields.get("name")
    if not (isinstance(payload_name, str) and len(payload_name) > SPINE_NAME_LIMIT):
        entity["name"] = name[:SPINE_NAME_LIMIT]
    return {"entity": entity, "node": fields}


def edge_to_key(ref: str, edge_type: str, from_ref: str, entity_type: str, key: dict[str, str]) -> dict[str, Any]:
    return {
        "entity": {"ref": ref, "entity_type": "edge", "name": edge_type, "dimensions": {}},
        "edge": {"from_ref": from_ref, "to_key": {"entity_type": entity_type, "key": key}, "edge_type": edge_type, "properties": {}},
    }


def edge_from_key(ref: str, edge_type: str, entity_type: str, key: dict[str, str], to_ref: str) -> dict[str, Any]:
    return {
        "entity": {"ref": ref, "entity_type": "edge", "name": edge_type, "dimensions": {}},
        "edge": {"from_key": {"entity_type": entity_type, "key": key}, "to_ref": to_ref, "edge_type": edge_type, "properties": {}},
    }


def edge_between(ref: str, edge_type: str, from_ref: str, to_ref: str) -> dict[str, Any]:
    return {"entity": {"ref": ref, "entity_type": "edge", "name": edge_type, "dimensions": {}}, "edge": {"from_ref": from_ref, "to_ref": to_ref, "edge_type": edge_type, "properties": {}}}


@dataclass
class Staged:
    """What one inventory read contributes to the batch."""

    nodes: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    #: (entity type, key, ref) of every node this read observed, for its last-seen edge.
    observed: list[tuple[str, dict[str, str], str]] = field(default_factory=list)
    ids: set[str] = field(default_factory=set)
    withdrawn: int = 0
    unkeyed: int = 0
    #: Gated data members a record carried that its gate does not admit, so not stored (tenable-tap#113).
    off_type: int = 0
    #: (entity type, field, stored value, full length) of every key value cut to fit its column.
    cut: list[tuple[str, str, str, int]] = field(default_factory=list)


def stage(entry: Entry, records: list[dict[str, Any]], *, instance_key: str, center_ref: str, dimensions: dict[str, str], tag: str) -> Staged:
    """The nodes and edges one complete-or-partial read's records become. Withdrawal is decided by the caller."""
    out = Staged()
    for index, record in enumerate(records):
        off_type: list[str] = []
        fields = fields_of(entry, record, instance_key, off_type)
        ident = fields[entry.key_field]
        if not ident or not str(ident).isdigit():
            out.unkeyed += 1
            continue
        if len(ident) > KEY_MAX:
            full = len(ident)
            fields[entry.key_field] = ident = fit_key(ident, KEY_MAX)
            fields["truncated_fields"] = [entry.key_field]
            out.cut.append((entry.entity_type, entry.key_field, ident, full))
        if entry.withdrawable:
            fields["state"] = CURRENT
        out.off_type += len(off_type)
        ref = f"{tag}:{entry.id}:{index}"
        out.nodes.append(envelope(ref, entry.entity_type, _display(entry, fields), fields, dimensions))
        out.observed.append((entry.entity_type, node_key(entry, instance_key, ident), ref))
        out.ids.add(ident)
        for number, spec in enumerate(entry.edges):
            out.edges.extend(_edges(spec, record, ref=f"{ref}:e{number}", from_ref=ref, instance_key=instance_key, center_ref=center_ref))
    return out


def _edges(spec: dict[str, Any], record: dict[str, Any], *, ref: str, from_ref: str, instance_key: str, center_ref: str) -> list[dict[str, Any]]:
    for name, wanted in spec.get("when", {}).items():
        if as_returned(lookup(record, name)) != wanted:
            return []
    if spec["to"] == "security_center":
        return [edge_between(ref, spec["edge_type"], from_ref, center_ref)]
    entity_type, key_field = TARGETS[spec["to"]]
    if spec["to"] == "zones":
        zones = record.get("zones")
        targets = [as_returned(z.get("id")) for z in zones if isinstance(z, dict)] if isinstance(zones, list) else []
    else:
        targets = [as_returned(lookup(record, spec["from_field"]))]
    out = []
    # A target the record names twice is one relationship; two edges to it would fail the whole batch in GRIFT.
    for number, target in enumerate(dict.fromkeys(t for t in targets if t and t.isdigit())):
        assert key_field is not None
        out.append(edge_to_key(f"{ref}:{number}", spec["edge_type"], from_ref, entity_type, {"instance_key": instance_key, key_field: fit_key(target, KEY_MAX)}))
    return out


def withdrawn_node(entry: Entry, row_fields: dict[str, Any], ref: str, dimensions: dict[str, str]) -> dict[str, Any]:
    """A node a complete read no longer returned, rewritten with its stored fields and ``state: withdrawn``."""
    fields = {**row_fields, "state": WITHDRAWN}
    return envelope(ref, entry.entity_type, _display(entry, fields), fields, dimensions)


def combination_operands(tree: Any) -> tuple[list[tuple[str, str]], int]:
    """The asset lists a combination tree names, as ``("id" | "uuid", value)`` in tree order, and how many operands it
    has that name none (tenable-tap#111).

    A node with an ``operator`` is an inner combination whose ``operand1`` and ``operand2`` are walked (``complement``
    has only the first); any other object is a reference to an asset list by ``id``, else ``uuid``. An operand the
    operator needs that is missing or not an object counts as unnamed, so a tree read short never reads as complete.
    """
    names: list[tuple[str, str]] = []
    unnamed = 0
    stack = [tree] if isinstance(tree, dict) else []
    while stack:
        node = stack.pop()
        if "operator" in node:
            needed = ("operand1",) if node.get("operator") == "complement" else ("operand2", "operand1")
            for key in needed:
                child = node.get(key)
                if isinstance(child, dict):
                    stack.append(child)
                else:
                    unnamed += 1
            if node.get("operator") == "complement" and isinstance(node.get("operand2"), dict):
                stack.append(node["operand2"])
            continue
        ident, uuid = as_returned(node.get("id")), as_returned(node.get("uuid"))
        if ident:
            names.append(("id", ident))
        elif uuid:
            names.append(("uuid", uuid))
        else:
            unnamed += 1
    return names, unnamed

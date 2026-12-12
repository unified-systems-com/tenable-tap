"""What the grid already holds that a run needs before it writes: this plugin's own nodes only.

Every read goes through the models' default manager, which excludes tombstoned rows and is guarded to
a bound actor (the collector task binds one).
"""

from __future__ import annotations

from typing import Any

from tap_grid.registry import get_model_class

from tap_plugin.tenable.models import TenableSecurityCenter

#: computing_core's host type, its host-type key entry and the aws-ec2 host type, as computing_core names them. Spelled
#: here rather than imported: no tenable module imports computing_core (tap-plugin.toml, depends_on note).
HOST = "computing_core__host"
HOST_TYPE = "tap.computing.host_type"
#: How a natural-key entry names an identity dimension rather than a column (tap_grid.natural_key).
DIMENSION_PREFIX = "dimension:"
HOST_TYPE_ENTRY = f"{DIMENSION_PREFIX}{HOST_TYPE}"
AWS_EC2 = "aws-ec2"


def console(instance_key: str) -> TenableSecurityCenter | None:
    """The stored console under this instance name, or None before its first run (tenable-tap#53)."""
    return TenableSecurityCenter.objects.filter(instance_key=instance_key).first()


def current_rows(entity_type: str, instance_key: str, constants: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """The stored fields of every node of a type that is still ``current`` for this console."""
    model: Any = get_model_class(entity_type)
    names = list(model.FIELD_CRUD_SCHEMA)
    rows = model.objects.filter(instance_key=instance_key, state="current", **(constants or {}))
    return [{name: getattr(row, name) for name in names} for row in rows]


def finished_with_scanners(instance_key: str) -> set[str]:
    """Ids of this console's scan results stored as Completed that already have a live scanner edge (req-tenable-scan-result-4).

    A completed scan's scanner list does not change, so a run need not read those details again (tenable Q79c).
    """
    from tap_grid.models import Edge

    model: Any = get_model_class("tenable__tenable_scan_result")
    rows = model.objects.filter(instance_key=instance_key, status="Completed", entity__deleted_at__isnull=True)
    linked = Edge.objects.filter(edge_type="RUN_BY_SCANNER__tenable", entity__deleted_at__isnull=True, from_entity_id__in=rows.values("entity_id")).values("from_entity_id")
    return set(rows.filter(entity_id__in=linked).values_list("scan_result_id", flat=True))


def exists(entity_type: str, key: dict[str, str]) -> bool:
    """Whether a live node of this type and natural key is on the grid.

    A key entry naming an identity dimension (``dimension:<name>``, computing_core's host type) is not a column: the rows
    matching the other entries are read and the dimension is checked on each spine the way core reads it.
    """
    model: Any = get_model_class(entity_type)
    columns = {name: value for name, value in key.items() if not name.startswith(DIMENSION_PREFIX)}
    dimensions = {name: value for name, value in key.items() if name.startswith(DIMENSION_PREFIX)}
    rows = model.objects.filter(**columns)
    if not dimensions:
        return rows.exists()
    from tap_grid.natural_key import constituting_properties

    names = tuple(dimensions)
    return any(
        all(constituting_properties(names, {}, row.entity.dimensions).get(name) == value for name, value in dimensions.items())
        for row in rows.select_related("entity")
    )


def ec2_hosts_held(instance_ids: set[str]) -> set[str]:
    """Of these EC2 instance ids, those whose ``(aws-ec2, id)`` computing_core host is live on the grid (req-tenable-observed-host-2).

    The host type is a key dimension, so it is read from the spine the way core reads it; a host of another type that
    shares a ``stable_id`` is not counted. One query for the whole set.
    """
    if not instance_ids:
        return set()
    from tap_grid.natural_key import constituting_properties

    model: Any = get_model_class(HOST)
    held: set[str] = set()
    for row in model.objects.filter(stable_id__in=instance_ids).select_related("entity"):
        values = constituting_properties(model.NATURAL_KEY, {"stable_id": row.stable_id}, row.entity.dimensions)
        if values.get(HOST_TYPE_ENTRY) == AWS_EC2:
            held.add(str(row.stable_id))
    return held


def current_findings(instance_key: str, repository_id: str, entity_type: str = "tenable__tenable_finding") -> list[dict[str, Any]]:
    """The stored fields of every result of a type in a repository that no read has resolved."""
    return current_rows_where(entity_type, instance_key=instance_key, repository_id=repository_id, state="current")


def plugin_cves(instance_key: str, plugin_ids: set[str]) -> dict[str, str | None]:
    """The CVE string each stored plugin carries, by plugin id."""
    model: Any = get_model_class("tenable__tenable_plugin")
    return dict(model.objects.filter(instance_key=instance_key, plugin_id__in=plugin_ids).values_list("plugin_id", "cve"))


def neutral_keys(source: str, source_keys: set[str]) -> set[str]:
    """Which of these neutral findings the grid holds."""
    model: Any = get_model_class("compliance_core__compliance_finding")
    return set(model.objects.filter(source=source, source_key__in=source_keys).values_list("source_key", flat=True))


def vulnerabilities(vuln_ids: set[str]) -> dict[str, dict[str, Any]]:
    """The cvss fields and dimensions of each held vulnerability record, by vuln_id (req-tenable-neutral-5)."""
    model: Any = get_model_class("compliance_core__compliance_vulnerability")
    out = {}
    for row in model.objects.filter(vuln_id__in=vuln_ids).select_related("entity"):
        out[row.vuln_id] = {
            "cvss_score": row.cvss_score, "cvss_vector": row.cvss_vector, "cvss_version": row.cvss_version, "cvss_source": row.cvss_source,
            "dimensions": _dimension_names(row.entity.dimensions),
        }
    return out


def _dimension_names(stored: Any) -> dict[str, str]:
    """A stored dimension map as names and values, however the grid under it keys the map."""
    try:
        from tap_grid.dimension_names import view
    except ImportError:  # tap 0.3.4 and earlier store names directly
        return dict(stored or {})
    return view(stored)


def current_rows_where(entity_type: str, **filters: Any) -> list[dict[str, Any]]:
    model: Any = get_model_class(entity_type)
    names = list(model.FIELD_CRUD_SCHEMA)
    return [{name: getattr(row, name) for name in names} for row in model.objects.filter(**filters)]


def repository_uniqueness(instance_key: str, repository_id: str) -> str | None:
    """The hostUniqueness list the grid holds for a repository from earlier runs, or None."""
    model: Any = get_model_class("tenable__tenable_repository")
    row = model.objects.filter(instance_key=instance_key, repository_id=repository_id).first()
    return row.host_uniqueness if row is not None else None

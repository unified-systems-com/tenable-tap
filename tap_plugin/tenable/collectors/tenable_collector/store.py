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
#: computing_core's host group, its type dimension and the membership edge (computing_core v0.14.0+), spelled likewise.
HOST_GROUP = "computing_core__host_group"
HOST_GROUP_TYPE = "tap.computing.host_group_type"
MEMBER_OF_HOST_GROUP = "MEMBER_OF_HOST_GROUP__computing_core"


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
    return set(ec2_host_entities(instance_ids))


def _by_typed_key(entity_type: str, dimension: str, kind: str, stable_ids: set[str]) -> dict[str, str]:
    """``{stable_id: entity id}`` of the live nodes of a type keyed ``(<dimension>, stable_id)`` whose dimension is ``kind``."""
    if not stable_ids:
        return {}
    from tap_grid.natural_key import constituting_properties

    model: Any = get_model_class(entity_type)
    entry = f"{DIMENSION_PREFIX}{dimension}"
    out: dict[str, str] = {}
    for row in model.objects.filter(stable_id__in=stable_ids).select_related("entity"):
        if constituting_properties((entry,), {}, row.entity.dimensions).get(entry) == kind:
            out[str(row.stable_id)] = str(row.entity_id)
    return out


def ec2_host_entities(instance_ids: set[str]) -> dict[str, str]:
    """``{instance id: entity id}`` of the live ``(aws-ec2, id)`` computing_core hosts among these ids (req-tenable-scope-12)."""
    return _by_typed_key(HOST, HOST_TYPE, AWS_EC2, instance_ids)


def addresses_held(keys: set[tuple[str, str]]) -> set[tuple[str, str]]:
    """Of these ``(network, address)`` keys, those whose computing_core ``ip_address`` is live on the grid (req-tenable-shared-facts-2).

    The network is a key dimension, read from each spine the way core reads it. One query for the whole set.
    """
    if not keys:
        return set()
    rows = get_model_class("computing_core__ip_address").objects.filter(address__in={address for _network, address in keys})
    return {(network, str(row.address)) for row, network in _with_network(rows)} & keys


def ports_held(keys: set[tuple[str, str, str, int]]) -> set[tuple[str, str, str, int]]:
    """Of these ``(network, address, transport, port_number)`` keys, those whose computing_core ``port`` is live on the grid."""
    if not keys:
        return set()
    rows = get_model_class("computing_core__port").objects.filter(address__in={k[1] for k in keys}, port_number__in={k[3] for k in keys})
    return {(network, str(row.address), row.transport, row.port_number) for row, network in _with_network(rows)} & keys


def _with_network(rows: Any) -> list[tuple[Any, str | None]]:
    from tap_grid.natural_key import constituting_properties

    entry = f"{DIMENSION_PREFIX}tap.computing.network_name"
    return [(row, constituting_properties((entry,), {}, row.entity.dimensions).get(entry)) for row in rows.select_related("entity")]


def host_group_members(group_type: str, stable_id: str) -> set[str] | None:
    """The entity ids of the live hosts in a live computing_core host group, or None when the grid holds no such live group.

    A retired group is not live, so it is None too (req-tenable-scope-12, B1). Members are the hosts with a live
    ``MEMBER_OF_HOST_GROUP__computing_core`` edge to it, whoever wrote the edge.
    """
    from tap_grid.models import Edge

    group = _by_typed_key(HOST_GROUP, HOST_GROUP_TYPE, group_type, {stable_id}).get(stable_id)
    if group is None:
        return None
    live = get_model_class(HOST).objects.values("entity_id")
    edges = Edge.objects.filter(edge_type=MEMBER_OF_HOST_GROUP, to_entity_id=group, entity__deleted_at__isnull=True, from_entity_id__in=live)
    return {str(ident) for ident in edges.values_list("from_entity_id", flat=True)}


def observed_instance_ids(instance_key: str, host_keys: set[str]) -> dict[str, str]:
    """``{host_key: ec2_instance_id}`` of this console's observed hosts among these keys that store a proven id."""
    if not host_keys:
        return {}
    model: Any = get_model_class("tenable__tenable_observed_host")
    rows = model.objects.filter(instance_key=instance_key, host_key__in=host_keys, ec2_instance_id__isnull=False)
    return dict(rows.values_list("host_key", "ec2_instance_id"))


def observed_os(instance_key: str, host_keys: set[str]) -> dict[str, dict[str, Any]]:
    """``{host_key: {os_id, version_id, source}}`` of this console's observed hosts among these keys that store an
    authoritative OS reading (tenable-tap#101)."""
    if not host_keys:
        return {}
    model: Any = get_model_class("tenable__tenable_observed_host")
    rows = model.objects.filter(instance_key=instance_key, host_key__in=host_keys, os_id__isnull=False)
    return {
        host_key: {"os_id": os_id, "version_id": version_id, "source": source}
        for host_key, os_id, version_id, source in rows.values_list("host_key", "os_id", "os_version_id", "os_identified_by")
    }


def tracked_hosts(instance_key: str) -> dict[str, str]:
    """``{observed host_key: computing_core host entity id}`` over this console's live ``TRACKS_HOST__tenable`` edges.

    Used by the host-group rule only to strengthen an exclusion, never to admit a host (req-tenable-scope-12).
    """
    from tap_grid.models import Edge

    observed: Any = get_model_class("tenable__tenable_observed_host")
    keys = dict(observed.objects.filter(instance_key=instance_key).values_list("entity_id", "host_key"))
    edges = Edge.objects.filter(edge_type="TRACKS_HOST__tenable", entity__deleted_at__isnull=True, from_entity_id__in=list(keys))
    return {keys[source]: str(target) for source, target in edges.values_list("from_entity_id", "to_entity_id")}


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

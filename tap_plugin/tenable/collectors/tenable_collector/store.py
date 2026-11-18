"""What the grid already holds that a run needs before it writes: this plugin's own nodes only.

Every read goes through the models' default manager, which excludes tombstoned rows and is guarded to
a bound actor (the collector task binds one).
"""

from __future__ import annotations

from typing import Any

from tap_grid.registry import get_model_class

from tap_plugin.tenable.models import TenableScanRun


def previous_run(instance_key: str) -> TenableScanRun | None:
    """The console's latest finished run, or None. A run with no finish time did not end and says nothing."""
    return TenableScanRun.objects.filter(instance_key=instance_key, finished_at__isnull=False).order_by("-finished_at").first()


def current_rows(entity_type: str, instance_key: str, constants: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """The stored fields of every node of a type that is still ``current`` for this console."""
    model: Any = get_model_class(entity_type)
    names = list(model.FIELD_CRUD_SCHEMA)
    rows = model.objects.filter(instance_key=instance_key, state="current", **(constants or {}))
    return [{name: getattr(row, name) for name in names} for row in rows]


def exists(entity_type: str, key: dict[str, str]) -> bool:
    """Whether a live node of this type and natural key is on the grid."""
    model: Any = get_model_class(entity_type)
    return model.objects.filter(**key).exists()


def current_findings(instance_key: str, repository_id: str) -> list[dict[str, Any]]:
    """The stored fields of every finding in a repository that no read has resolved."""
    return current_rows_where("tenable__tenable_finding", instance_key=instance_key, repository_id=repository_id, state="current")


def current_rows_where(entity_type: str, **filters: Any) -> list[dict[str, Any]]:
    model: Any = get_model_class(entity_type)
    names = list(model.FIELD_CRUD_SCHEMA)
    return [{name: getattr(row, name) for name in names} for row in model.objects.filter(**filters)]


def repository_uniqueness(instance_key: str, repository_id: str) -> str | None:
    """The hostUniqueness list the grid holds for a repository from earlier runs, or None."""
    model: Any = get_model_class("tenable__tenable_repository")
    row = model.objects.filter(instance_key=instance_key, repository_id=repository_id).first()
    return row.host_uniqueness if row is not None else None

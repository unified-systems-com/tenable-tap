"""Every tenable migration that rewrites stored values declares it for the upgrade harness (tenable-tap#134).

The upgrade road (``tap.schema_parity --upgraded``, req-boot-upgrade-parity-3) fails a populated database whose rows
change in a column no applied migration declares as ``tap_transforms``. Two writes in this plugin's migrations change
stored values:

- ``apply_version`` moves the type's catalog row, ``tap_entity_type.model_version``.
- An ``AlterField`` that turns a non-JSON column into a ``JSONField`` casts every stored text value to jsonb.

Any other ``RunPython`` must be listed in ``READ_ONLY`` as a function that only reads, or the test fails until its
write is declared.
"""

import inspect

import pytest
from django.db import migrations, models
from django.db.migrations.loader import MigrationLoader
from tap.migration_transforms import ATTRIBUTE

APP = "tenable"
CATALOG = ("tap_entity_type", "model_version")

#: RunPython functions that read and refuse, never write: (migration, function name).
READ_ONLY = {
    ("0012_asset_list_type_fields", "_check_trees"),
    ("0015_plugin_vpr_context_json", "_check_vpr_context"),
}


def _loader():
    return MigrationLoader(None, ignore_no_migrations=True)


def _migrations():
    loader = _loader()
    names = sorted(name for app, name in loader.disk_migrations if app == APP)
    return loader, names


def _table(state, model_name):
    model = state.models[(APP, model_name.lower())]
    return model.options.get("db_table") or f"{APP}_{model.name_lower}"


def _required(loader, name):
    """The (table, column) pairs migration ``name`` rewrites stored values in."""
    migration = loader.disk_migrations[(APP, name)]
    before = loader.project_state((APP, name), at_end=False)
    required, unaudited = set(), []
    for operation in migration.operations:
        if isinstance(operation, migrations.RunPython):
            function = operation.code
            if "apply_version(" in inspect.getsource(function):
                required.add(CATALOG)
            elif (name, function.__name__) not in READ_ONLY:
                unaudited.append(function.__name__)
        elif isinstance(operation, migrations.AlterField):
            old = before.models[(APP, operation.model_name_lower)].fields[
                operation.name
            ]
            if isinstance(operation.field, models.JSONField) and not isinstance(
                old, models.JSONField
            ):
                required.add((_table(before, operation.model_name), operation.name))
    return required, unaudited


def _declared(loader, name):
    migration = loader.disk_migrations[(APP, name)]
    return {
        (transform.table, column)
        for transform in getattr(migration, ATTRIBUTE, ())
        for column in transform.columns
    }


@pytest.mark.parametrize("name", _migrations()[1])
def test_a_migration_declares_every_value_it_rewrites(name):
    loader = _loader()
    required, unaudited = _required(loader, name)
    assert unaudited == [], (
        f"{name}: RunPython {unaudited} is neither apply_version nor listed as read-only; declare what it writes"
    )
    missing = required - _declared(loader, name)
    assert not missing, (
        f"{name} rewrites {sorted(missing)} without declaring it in {ATTRIBUTE}"
    )


def test_the_rule_sees_the_writes_that_turned_the_nightly_red():
    loader = _loader()
    assert _required(loader, "0015_plugin_vpr_context_json")[0] == {
        CATALOG,
        ("tenable_plugin", "vpr_context"),
        ("tenable_historicaltenableplugin", "vpr_context"),
    }
    assert _required(loader, "0016_observed_host_facts")[0] == {CATALOG}
    assert _required(loader, "0017_observed_host_package_sources")[0] == {CATALOG}

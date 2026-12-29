# Generated for tenable-tap#116, then edited: the plugin's type version moves after its columns change
# (tap_grid.version_migration.apply_version).
#
# Version 6 of the plugin (model_links.py): vpr_context is JSON, as Security Center returns it, and invalid_fields names a
# member a read dropped (owner ruling Q405). The text-to-jsonb change casts each stored value. Version 5 refused every
# reply whose vprContext was not a string, and the replies observed carry null or a list, so stored values are expected to
# be null and the upgrade to pass. The guard below stops it first, naming each plugin id and the stored value's JSON type,
# never the value, if any stored text is not a JSON list's.

import json

from django.db import migrations, models
from tap.migration_transforms import Transform
from tap_grid.version_migration import apply_version


def _json_type(text):
    try:
        value = json.loads(text)
    except ValueError:
        return "not JSON"
    return {
        dict: "object",
        list: "list",
        str: "string",
        bool: "boolean",
        type(None): "null",
    }.get(type(value), "number")


def _check_vpr_context(apps, schema_editor):
    """Refuse, by plugin id and JSON type, a stored vpr_context the jsonb cast or version 6 would not take, before any change."""
    bad = []
    for model_name in ("TenablePlugin", "HistoricalTenablePlugin"):
        model = apps.get_model("tenable", model_name)
        rows = (
            model.objects.exclude(vpr_context__isnull=True)
            .values_list("plugin_id", "vpr_context")
            .iterator()
        )
        for plugin_id, text in rows:
            kind = _json_type(text)
            if kind != "list":
                bad.append(f"{model_name} plugin {plugin_id}: {kind}")
    if bad:
        raise TypeError(
            "stored vpr_context values that are not a JSON list's text cannot become the list the column now holds "
            f"(tenable-tap#116); reload these plugins rather than migrate them: {', '.join(sorted(set(bad)))}"
        )


def forwards(apps, schema_editor):
    apply_version(apps, schema_editor, "tenable__tenable_plugin", to_version=6)


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012 — Django's own migration attribute
        ("tenable", "0014_finding_inventory_observation_members"),
    ]

    # What this migration rewrites in stored rows, for the upgrade harness (req-boot-upgrade-parity-3, tenable-tap#134).
    tap_transforms = (  # noqa: RUF012 — read by tap.migration_transforms
        Transform(
            table="tap_entity_type",
            columns=("model_version",),
            reason="the plugin moves to model version 6 (apply_version, tenable-tap#116, #134)",
        ),
        Transform(
            table="tenable_plugin",
            columns=("vpr_context",),
            reason="vpr_context is cast from text to jsonb (tenable-tap#116)",
        ),
        Transform(
            table="tenable_historicaltenableplugin",
            columns=("vpr_context",),
            reason="vpr_context is cast from text to jsonb in history (tenable-tap#116)",
        ),
    )

    operations = [  # noqa: RUF012 — Django's own migration attribute
        migrations.RunPython(_check_vpr_context, migrations.RunPython.noop),
        migrations.AddField(
            model_name="historicaltenableplugin",
            name="invalid_fields",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="Each member a read reply carried in a shape the contract refuses, outside the pinned members, as '<schema>: <path>: fails <check>', never a value; that member is null here and the rest was read (Q405). Null when there was none, or the plugin was not read.",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="tenableplugin",
            name="invalid_fields",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="Each member a read reply carried in a shape the contract refuses, outside the pinned members, as '<schema>: <path>: fails <check>', never a value; that member is null here and the rest was read (Q405). Null when there was none, or the plugin was not read.",
                null=True,
            ),
        ),
        migrations.AlterField(
            model_name="historicaltenableplugin",
            name="vpr_context",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="vprContext as returned: null, or a list of driver objects (id, name, type, value) (tenable-tap#116).",
                null=True,
            ),
        ),
        migrations.AlterField(
            model_name="tenableplugin",
            name="vpr_context",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="vprContext as returned: null, or a list of driver objects (id, name, type, value) (tenable-tap#116).",
                null=True,
            ),
        ),
        migrations.RunPython(forwards, migrations.RunPython.noop),
    ]

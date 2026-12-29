# Generated for tenable-tap#111, then edited: the asset list's type version moves after its columns change
# (tap_grid.version_migration.apply_version).
#
# Version 5 of the asset list (model_links.py): the definition comes from typeFields; rules and combinations become
# JSON data instead of JSON text, and defined_ranges and defined_dns_name_list hold the entries of the two text fields.
# The text-to-jsonb change casts each stored value; version 4 stored these from the top level of the response, where
# Security Center leaves them empty, so they are expected to be null. The new fields are unobserved.

import json

from django.db import migrations, models
from tap.migration_transforms import Transform
from tap_grid.version_migration import apply_version


def _check_trees(apps, schema_editor):
    """Refuse, by name, a stored rules or combinations value the jsonb cast below would fail on, before any change.

    Version 4 read these from the top level of the response, where Security Center leaves them empty, so none is
    expected; one that is not a JSON object's text stops the migration here rather than in a bare cast error.
    """
    for model_name in ("TenableAssetList", "HistoricalTenableAssetList"):
        model = apps.get_model("tenable", model_name)
        for name in ("rules", "combinations"):
            for value in (
                model.objects.exclude(**{f"{name}__isnull": True})
                .values_list(name, flat=True)
                .iterator()
            ):
                try:
                    tree = json.loads(value)
                except ValueError:
                    tree = None
                if not isinstance(tree, dict):
                    raise TypeError(
                        f"{model_name}.{name} holds a value that is not a JSON object's text, so it cannot become the "
                        "tree the column now holds (tenable-tap#111); reload the asset lists rather than migrate them"
                    )


def forwards(apps, schema_editor):
    apply_version(apps, schema_editor, "tenable__tenable_asset_list", to_version=5)


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012 — Django's own migration attribute
        ("tenable", "0011_observed_host_operating_system"),
    ]

    # What this migration rewrites in stored rows, for the upgrade harness (req-boot-upgrade-parity-3, tenable-tap#134).
    tap_transforms = (  # noqa: RUF012 — read by tap.migration_transforms
        Transform(
            table="tap_entity_type",
            columns=("model_version",),
            reason="the asset list moves to model version 5 (apply_version, tenable-tap#134)",
        ),
        Transform(
            table="tenable_asset_list",
            columns=("rules", "combinations"),
            reason="rules and combinations are cast from text to jsonb (tenable-tap#111)",
        ),
        Transform(
            table="tenable_historicaltenableassetlist",
            columns=("rules", "combinations"),
            reason="rules and combinations are cast from text to jsonb in history (tenable-tap#111)",
        ),
    )

    operations = [  # noqa: RUF012 — Django's own migration attribute
        migrations.RunPython(_check_trees, migrations.RunPython.noop),
        migrations.AddField(
            model_name="historicaltenableassetlist",
            name="defined_dns_name_list",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="The entries of typeFields.definedDNSNames, each as returned, split on commas and whitespace.",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="historicaltenableassetlist",
            name="defined_ranges",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="The entries of typeFields.definedIPs, each as returned (an address, an a-b range or a CIDR block, IPv4 or IPv6), split on commas and whitespace; not normalised.",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="tenableassetlist",
            name="defined_dns_name_list",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="The entries of typeFields.definedDNSNames, each as returned, split on commas and whitespace.",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="tenableassetlist",
            name="defined_ranges",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="The entries of typeFields.definedIPs, each as returned (an address, an a-b range or a CIDR block, IPv4 or IPv6), split on commas and whitespace; not normalised.",
                null=True,
            ),
        ),
        migrations.AlterField(
            model_name="historicaltenableassetlist",
            name="combinations",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="typeFields.combinations as returned, for a combination list: the operator tree as JSON data; each operand list the read returned is also a COMBINES_ASSET_LIST__tenable edge (tenable-tap#111).",
                null=True,
            ),
        ),
        migrations.AlterField(
            model_name="historicaltenableassetlist",
            name="defined_dns_names",
            field=models.TextField(
                blank=True,
                default=None,
                help_text="typeFields.definedDNSNames as returned, for a DNS-name list (tenable-tap#111).",
                null=True,
            ),
        ),
        migrations.AlterField(
            model_name="historicaltenableassetlist",
            name="defined_ips",
            field=models.TextField(
                blank=True,
                default=None,
                help_text="typeFields.definedIPs as returned, for a static list (tenable-tap#111).",
                null=True,
            ),
        ),
        migrations.AlterField(
            model_name="historicaltenableassetlist",
            name="rules",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="typeFields.rules as returned, for a dynamic list: the rule tree as JSON data (tenable-tap#111).",
                null=True,
            ),
        ),
        migrations.AlterField(
            model_name="tenableassetlist",
            name="combinations",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="typeFields.combinations as returned, for a combination list: the operator tree as JSON data; each operand list the read returned is also a COMBINES_ASSET_LIST__tenable edge (tenable-tap#111).",
                null=True,
            ),
        ),
        migrations.AlterField(
            model_name="tenableassetlist",
            name="defined_dns_names",
            field=models.TextField(
                blank=True,
                default=None,
                help_text="typeFields.definedDNSNames as returned, for a DNS-name list (tenable-tap#111).",
                null=True,
            ),
        ),
        migrations.AlterField(
            model_name="tenableassetlist",
            name="defined_ips",
            field=models.TextField(
                blank=True,
                default=None,
                help_text="typeFields.definedIPs as returned, for a static list (tenable-tap#111).",
                null=True,
            ),
        ),
        migrations.AlterField(
            model_name="tenableassetlist",
            name="rules",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="typeFields.rules as returned, for a dynamic list: the rule tree as JSON data (tenable-tap#111).",
                null=True,
            ),
        ),
        migrations.RunPython(forwards, migrations.RunPython.noop),
    ]

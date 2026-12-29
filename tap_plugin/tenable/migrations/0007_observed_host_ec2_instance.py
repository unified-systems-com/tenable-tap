# Generated for tenable-tap#60, then edited: the observed host's type version moves after its column is added
# (tap_grid.version_migration.apply_version).
#
# Version 5 of the observed host (model_links.py): ec2_instance_id, the EC2 instance id a parser proved from plugin
# 90191 or 90427 output, and the TRACKS_HOST__tenable edge rule to the computing_core host keyed (aws-ec2, <id>)
# (req-tenable-observed-host-2). A version-4 record carries over unchanged; the new field is unobserved.

from django.db import migrations, models
from tap.migration_transforms import Transform

from tap_grid.version_migration import apply_version

_HELP = "The EC2 instance id a parser proved from plugin 90191 or 90427 output, as reported; null when none is proven (req-tenable-observed-host-2)."


def forwards(apps, schema_editor):
    apply_version(apps, schema_editor, "tenable__tenable_observed_host", to_version=5)


class Migration(migrations.Migration):

    dependencies = [
        ("tenable", "0006_credential_views"),
    ]

    # What this migration rewrites in stored rows, for the upgrade harness (req-boot-upgrade-parity-3, tenable-tap#134).
    tap_transforms = (  # noqa: RUF012 — read by tap.migration_transforms
        Transform(
            table="tap_entity_type",
            columns=("model_version",),
            reason="the observed host moves to model version 5 (apply_version, tenable-tap#134)",
        ),
    )

    operations = [
        migrations.AddField(
            model_name="historicaltenableobservedhost",
            name="ec2_instance_id",
            field=models.TextField(blank=True, db_index=True, default=None, help_text=_HELP, null=True),
        ),
        migrations.AddField(
            model_name="tenableobservedhost",
            name="ec2_instance_id",
            field=models.TextField(blank=True, db_index=True, default=None, help_text=_HELP, null=True),
        ),
        migrations.RunPython(forwards, migrations.RunPython.noop),
    ]

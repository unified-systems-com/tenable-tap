# Generated for tenable-tap#101, then edited: the observed host's type version moves after its columns are added
# (tap_grid.version_migration.apply_version).
#
# Version 6 of the observed host (model_links.py): os_id, os_version_id and os_identified_by, the host's operating
# system as its authoritative OS reading (plugin 11936, else 209654) names it. A version-5 record carries over
# unchanged; the new fields are unobserved.

from django.db import migrations, models
from tap.migration_transforms import Transform
from tap_grid.version_migration import apply_version

_OS_ID = "The os-release ID the host's authoritative OS reading names (plugin 11936, else 209654); null when none does (tenable-tap#101)."
_VERSION = "The os-release VERSION_ID that reading names; null when it names none or there is no reading (tenable-tap#101)."
_BY = "Where the reading came from: plugin id, method and confidence, as '11936 LinuxDistribution 100' (tenable-tap#101)."


def forwards(apps, schema_editor):
    apply_version(apps, schema_editor, "tenable__tenable_observed_host", to_version=6)


def _fields(model_name):
    return [
        migrations.AddField(
            model_name=model_name,
            name="os_id",
            field=models.TextField(
                blank=True, default=None, help_text=_OS_ID, null=True
            ),
        ),
        migrations.AddField(
            model_name=model_name,
            name="os_version_id",
            field=models.TextField(
                blank=True, default=None, help_text=_VERSION, null=True
            ),
        ),
        migrations.AddField(
            model_name=model_name,
            name="os_identified_by",
            field=models.TextField(blank=True, default=None, help_text=_BY, null=True),
        ),
    ]


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012 — Django's own migration attribute
        ("tenable", "0010_plugin_cisa_known_exploited"),
    ]

    # What this migration rewrites in stored rows, for the upgrade harness (req-boot-upgrade-parity-3, tenable-tap#134).
    tap_transforms = (  # noqa: RUF012 — read by tap.migration_transforms
        Transform(
            table="tap_entity_type",
            columns=("model_version",),
            reason="the observed host moves to model version 6 (apply_version, tenable-tap#134)",
        ),
    )

    operations = [  # noqa: RUF012 — Django's own migration attribute
        *_fields("historicaltenableobservedhost"),
        *_fields("tenableobservedhost"),
        migrations.RunPython(forwards, migrations.RunPython.noop),
    ]

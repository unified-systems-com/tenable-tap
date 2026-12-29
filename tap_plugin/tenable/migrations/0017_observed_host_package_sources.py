# Generated for tenable-tap#121, then edited: the observed host's type version moves after its columns are added
# (tap_grid.version_migration.apply_version).
#
# Version 8 of the observed host (model_links.py): Ubuntu Pro attachment and services, and enabled repositories. A
# version-7 record carries over unchanged; the new fields are unobserved.

from django.db import migrations, models
from tap.migration_transforms import Transform
from tap_grid.version_migration import apply_version


def forwards(apps, schema_editor):
    apply_version(apps, schema_editor, "tenable__tenable_observed_host", to_version=8)


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012 — Django's own migration attribute
        ("tenable", "0016_observed_host_facts"),
    ]

    # What this migration rewrites in stored rows, for the upgrade harness (req-boot-upgrade-parity-3, tenable-tap#134).
    tap_transforms = (  # noqa: RUF012 — read by tap.migration_transforms
        Transform(
            table="tap_entity_type",
            columns=("model_version",),
            reason="the observed host moves to model version 8 (apply_version, tenable-tap#121, #134)",
        ),
    )

    operations = [  # noqa: RUF012 — Django's own migration attribute
        migrations.AddField(
            model_name="historicaltenableobservedhost",
            name="enabled_repositories",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="The repository ids plugin 212053 or 149983 lists as enabled, as printed; null when unread (tenable-tap#121).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="historicaltenableobservedhost",
            name="ubuntu_pro_attached",
            field=models.BooleanField(
                blank=True,
                default=None,
                help_text="Whether plugin 198218 says the host is attached to an Ubuntu Pro subscription; null when unread (tenable-tap#121).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="historicaltenableobservedhost",
            name="ubuntu_pro_services",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="The services plugin 198218 lists as enabled, as printed; null when it lists none or is unread (tenable-tap#121).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="tenableobservedhost",
            name="enabled_repositories",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="The repository ids plugin 212053 or 149983 lists as enabled, as printed; null when unread (tenable-tap#121).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="tenableobservedhost",
            name="ubuntu_pro_attached",
            field=models.BooleanField(
                blank=True,
                default=None,
                help_text="Whether plugin 198218 says the host is attached to an Ubuntu Pro subscription; null when unread (tenable-tap#121).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="tenableobservedhost",
            name="ubuntu_pro_services",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="The services plugin 198218 lists as enabled, as printed; null when it lists none or is unread (tenable-tap#121).",
                null=True,
            ),
        ),
        migrations.RunPython(forwards, migrations.RunPython.noop),
    ]

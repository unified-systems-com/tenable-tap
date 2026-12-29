# Generated for tenable-tap#120, then edited: the observed host's type version moves after its columns are added
# (tap_grid.version_migration.apply_version).
#
# Version 7 of the observed host (model_links.py): the facts its current results state about it (image id, credentialed
# scan, local checks, reboot state). A version-6 record carries over unchanged; the new fields are unobserved.

from django.db import migrations, models
from tap.migration_transforms import Transform
from tap_grid.version_migration import apply_version


def forwards(apps, schema_editor):
    apply_version(apps, schema_editor, "tenable__tenable_observed_host", to_version=7)


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012 — Django's own migration attribute
        ("tenable", "0015_plugin_vpr_context_json"),
    ]

    # What this migration rewrites in stored rows, for the upgrade harness (req-boot-upgrade-parity-3, tenable-tap#134).
    tap_transforms = (  # noqa: RUF012 — read by tap.migration_transforms
        Transform(
            table="tap_entity_type",
            columns=("model_version",),
            reason="the observed host moves to model version 7 (apply_version, tenable-tap#120, #134)",
        ),
    )

    operations = [  # noqa: RUF012 — Django's own migration attribute
        migrations.AddField(
            model_name="historicaltenableobservedhost",
            name="ec2_image_id",
            field=models.TextField(
                blank=True,
                default=None,
                help_text="The EC2 image id the instance-metadata output names beside a proven instance id; null when none agrees (tenable-tap#120).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="historicaltenableobservedhost",
            name="last_boot_text",
            field=models.TextField(
                blank=True,
                default=None,
                help_text="The host's most recent boot line from plugin 56468, as printed; never a datetime, since it prints no year (tenable-tap#120).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="historicaltenableobservedhost",
            name="local_checks_available",
            field=models.BooleanField(
                blank=True,
                default=None,
                help_text="True when plugin 117887 or 152742 prints 'Protocol : LOCAL'; null when unread (tenable-tap#120).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="historicaltenableobservedhost",
            name="plugin_feed_version",
            field=models.TextField(
                blank=True,
                default=None,
                help_text="The plugin feed version plugin 19506 prints, as printed (tenable-tap#120).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="historicaltenableobservedhost",
            name="reboot_packages",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="The packages plugin 163103 lists as needing the restart, as printed; null when it lists none or is unread (tenable-tap#120).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="historicaltenableobservedhost",
            name="reboot_required",
            field=models.BooleanField(
                blank=True,
                default=None,
                help_text="True when plugin 163103 says the host's restart flag is set; null when unread (tenable-tap#120).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="historicaltenableobservedhost",
            name="scan_credentialed",
            field=models.BooleanField(
                blank=True,
                default=None,
                help_text="Whether plugin 19506 says the scan ran credentialed checks (yes or no only; the account is never kept); null when unread (tenable-tap#120).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="historicaltenableobservedhost",
            name="scan_type",
            field=models.TextField(
                blank=True,
                default=None,
                help_text="The scan type plugin 19506 prints, as printed (tenable-tap#120).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="tenableobservedhost",
            name="ec2_image_id",
            field=models.TextField(
                blank=True,
                default=None,
                help_text="The EC2 image id the instance-metadata output names beside a proven instance id; null when none agrees (tenable-tap#120).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="tenableobservedhost",
            name="last_boot_text",
            field=models.TextField(
                blank=True,
                default=None,
                help_text="The host's most recent boot line from plugin 56468, as printed; never a datetime, since it prints no year (tenable-tap#120).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="tenableobservedhost",
            name="local_checks_available",
            field=models.BooleanField(
                blank=True,
                default=None,
                help_text="True when plugin 117887 or 152742 prints 'Protocol : LOCAL'; null when unread (tenable-tap#120).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="tenableobservedhost",
            name="plugin_feed_version",
            field=models.TextField(
                blank=True,
                default=None,
                help_text="The plugin feed version plugin 19506 prints, as printed (tenable-tap#120).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="tenableobservedhost",
            name="reboot_packages",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="The packages plugin 163103 lists as needing the restart, as printed; null when it lists none or is unread (tenable-tap#120).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="tenableobservedhost",
            name="reboot_required",
            field=models.BooleanField(
                blank=True,
                default=None,
                help_text="True when plugin 163103 says the host's restart flag is set; null when unread (tenable-tap#120).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="tenableobservedhost",
            name="scan_credentialed",
            field=models.BooleanField(
                blank=True,
                default=None,
                help_text="Whether plugin 19506 says the scan ran credentialed checks (yes or no only; the account is never kept); null when unread (tenable-tap#120).",
                null=True,
            ),
        ),
        migrations.AddField(
            model_name="tenableobservedhost",
            name="scan_type",
            field=models.TextField(
                blank=True,
                default=None,
                help_text="The scan type plugin 19506 prints, as printed (tenable-tap#120).",
                null=True,
            ),
        ),
        migrations.RunPython(forwards, migrations.RunPython.noop),
    ]

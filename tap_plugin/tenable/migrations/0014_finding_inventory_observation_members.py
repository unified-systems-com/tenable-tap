# Generated for tenable-tap#119: the finding's package_observations help text names the three members the installed-product
# detection parser adds (associated_package, managed_by_os, version_state). Help text only; no SQL and no type version change.

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012 — Django's own migration attribute
        ("tenable", "0013_finding_kernel_observation_members"),
    ]

    operations = [  # noqa: RUF012 — Django's own migration attribute
        migrations.AlterField(
            model_name="historicaltenablefinding",
            name="package_observations",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="What the plugin's registered parser read from plugin_text: a list of package observations (ecosystem, product, name, version, installed_path, fixed_version, evidence, mapping_unambiguous, distro, and only where the output names them running_version and remedy, tenable-tap#118, and associated_package, managed_by_os and version_state, tenable-tap#119); [] when it found none, null when no parser ran.",
                null=True,
            ),
        ),
        migrations.AlterField(
            model_name="tenablefinding",
            name="package_observations",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="What the plugin's registered parser read from plugin_text: a list of package observations (ecosystem, product, name, version, installed_path, fixed_version, evidence, mapping_unambiguous, distro, and only where the output names them running_version and remedy, tenable-tap#118, and associated_package, managed_by_os and version_state, tenable-tap#119); [] when it found none, null when no parser ran.",
                null=True,
            ),
        ),
    ]

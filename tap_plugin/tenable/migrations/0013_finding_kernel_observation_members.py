# Generated for tenable-tap#118: the finding's package_observations help text names the two members a kernel check adds
# (running_version, remedy). Help text only; no SQL and no type version change.

from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [  # noqa: RUF012 — Django's own migration attribute
        ("tenable", "0012_asset_list_type_fields"),
    ]

    operations = [  # noqa: RUF012 — Django's own migration attribute
        migrations.AlterField(
            model_name="historicaltenablefinding",
            name="package_observations",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="What the plugin's registered parser read from plugin_text: a list of package observations (ecosystem, product, name, version, installed_path, fixed_version, evidence, mapping_unambiguous, distro, and running_version and remedy only where a kernel check names them, tenable-tap#118); [] when it found none, null when no parser ran.",
                null=True,
            ),
        ),
        migrations.AlterField(
            model_name="tenablefinding",
            name="package_observations",
            field=models.JSONField(
                blank=True,
                default=None,
                help_text="What the plugin's registered parser read from plugin_text: a list of package observations (ecosystem, product, name, version, installed_path, fixed_version, evidence, mapping_unambiguous, distro, and running_version and remedy only where a kernel check names them, tenable-tap#118); [] when it found none, null when no parser ran.",
                null=True,
            ),
        ),
    ]

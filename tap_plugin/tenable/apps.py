"""TAP Tenable plugin AppConfig.

``name`` is derived from this module's package path and ``label`` / ``verbose_name`` come
from tap-plugin.toml (slug / name); nothing is authored here (req-tap-plugin-manifest-v0-scaffold).
The collector registers in ``ready()`` (req-tenable-scanner-run).
"""

from tap_plugins.base import TapPluginConfig


class TenableConfig(TapPluginConfig):
    def ready(self) -> None:
        # Base ready() loads tap-plugin.toml and registers the plugin's models/edges.
        super().ready()

        # Inside ready(), not at module top, so loading the app stays light.
        from tap_cares.registry import register_collector
        from tap_cares.run_report import register_report_extension

        from tap_plugin.tenable.collectors.tenable_collector.collector import (
            PLUGINS_NOT_READ_EXTENSION,
            PLUGINS_NOT_READ_SCHEMA,
            PLUGINS_NOT_READ_VERSION,
            SCOPE_DROPPED_EXTENSION,
            SCOPE_DROPPED_SCHEMA,
            SCOPE_DROPPED_VERSIONS,
            TenableCollector,
        )

        # What the scope left out after the read, on each run's report (req-tenable-scope-13).
        register_report_extension(SCOPE_DROPPED_EXTENSION, SCOPE_DROPPED_SCHEMA, versions=SCOPE_DROPPED_VERSIONS)
        # Each plugin not read and why (req-tenable-plugin-9).
        register_report_extension(PLUGINS_NOT_READ_EXTENSION, PLUGINS_NOT_READ_SCHEMA, versions=(PLUGINS_NOT_READ_VERSION,))

        register_collector(
            key="tenable",
            cls=TenableCollector,
            scope="tenable",
            name="Tenable Security Center",
            description="Reads every configured Tenable Security Center through an allowlist of read-only requests and holds what it returns as Tenable returns it. Meant to run with reconcile authority armed.",
        )

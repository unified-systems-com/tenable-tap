"""Tenable scan run — one collection of one Security Center."""

from typing import Any, ClassVar

from django.db import models

from tap_cares.runs import RunMinted
from tap_grid.event_time import NO_EVENT_TIME

from ._base import TenableNode
from ._schemas import OBJECT_OR_NULL, STR, STR_OR_NULL, validated

#: Every warning code a run may record: the counter table in req-tenable-scanner-run, and nothing else
#: (req-tenable-scanner-run-4).
WARNING_CODES = (
    "PLAINTEXT_TRANSPORT",
    "TLS_VERIFICATION_DISABLED",
    "VERSION_OUTSIDE",
    "VERSION_UNREADABLE",
    "FEED_STALE",
    "CREDENTIAL_VIEW_CHANGED",
    "HOST_UNIQUENESS_CHANGED",
    "RECONCILE_NOT_ARMED",
    "INVENTORY_NOT_VISIBLE",
    "KEY_VALUE_CUT",
    "FOREIGN_VALUE_TOO_LONG",
    "INSTANCE_ADDRESS_CHANGED",
    "SCOPE_GROUP_MEMBER_UNLINKED",
)

#: Every counter a run may record, from the same table.
COUNTER_NAMES = (
    "parsed",
    "no_parser",
    "parser_failed",
    "not_applicable",
    "entries_not_stored",
    "duplicate_assertions",
    "fields_truncated",
    "key_values_cut",
    "foreign_values_too_long",
    "facts_refused",
    "ec2_instance_conflicts",
    "host_fact_conflicts",
    "scope_group_members_unlinked",
    "cve_disagreements",
    "possibly_truncated",
    "plugins_not_read",
    "plugin_reads_failed",
    "plugin_reads_over_ceiling",
    "plugin_replies_invalid",
    "plugin_fields_invalid",
    "unknown_format",
    "package_lines_not_read",
    "package_observations_over_ceiling",
    "parser_failed_host_commands",
    "asset_list_operands_unresolved",
)

_REPOSITORIES = {"type": ["array", "null"], "items": {"type": "string"}}
_CREDENTIAL = {
    "type": ["object", "null"],
    "additionalProperties": False,
    "properties": {name: {"type": ["string", "null"]} for name in ("user_id", "role", "organization", "group")},
}
_VERDICT = {"type": ["string", "null"], "enum": ["observed", "documented_only", "outside", "unreadable", None]}


class TenableScanRun(RunMinted, TenableNode):
    """One collection against one Security Center: what it read, from what, and what it could not.

    A result is judged against the run that last read it, so the run records the probe (version
    and verdict, the credential's identity, the repositories it could see, feed freshness), the
    filter and whether it was armed to reconcile. How the run went (each repository read or not,
    the warnings and counters of the spec's one table) is its collection job's report, not fields
    here (req-tap-cares-run-extensions; req-tenable-run-report). It holds no list of what it saw,
    and no edge joins it to what it read (owner ruling 2026-11-25).

    Run-minted from tap 0.10 (req-tap-cares-run-id): keyed by the console and core's ``tap_run_id``,
    the collection job's id, which core stamps and the collector never sends. So a reader reaches the
    job, its report and its configuration from the node without an edge (req-tenable-run-report-3).

    Spec: specs/spec-tenable-v0.md (req-tenable-scanner-run, req-tenable-probe, req-tenable-run-report).
    """

    ENTITY_TYPE: ClassVar[str] = "tenable__tenable_scan_run"
    # 2: no edge joins a run to its console or what it read (owner ruling 2026-11-25); see model_links.
    MODEL_VERSION: ClassVar[int] = 3
    ENTITY_NAME: ClassVar[str] = "Tenable Scan Run"
    ENTITY_DESCRIPTION: ClassVar[str] = (
        "One collection of one Tenable Security Center: the probe, the credential's view and the "
        "filter; how the run went is its collection job's report."
    )
    ENTITY_ICON: ClassVar[str] = "tenable-scan-run"
    DEFAULT_DIMENSIONS: ClassVar[dict[str, str]] = {"tenable.area": "run"}
    NATURAL_KEY: ClassVar[tuple[str, ...]] = ("instance_key", "tap_run_id")
    EVENT_TIME = NO_EVENT_TIME

    OUTBOUND_EDGES: ClassVar[list[dict[str, Any]]] = []
    INBOUND_EDGES: ClassVar[list[dict[str, Any]]] = []

    FIELD_CRUD_SCHEMA: ClassVar[dict[str, Any]] = {
        "instance_key": STR,
        "started_at": STR_OR_NULL,
        "finished_at": STR_OR_NULL,
        "reported_version": STR_OR_NULL,
        "version_verdict": _VERDICT,
        "credential": _CREDENTIAL,
        "feed": OBJECT_OR_NULL,
        "applied_filter": OBJECT_OR_NULL,
        "incremental": {"type": ["boolean", "null"]},
        "reconcile_armed": {"type": ["boolean", "null"]},
        "repositories_visible": _REPOSITORIES,
    }
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = validated(FIELD_CRUD_SCHEMA)
    CREATE_REQUIRED: ClassVar[list[str]] = ["instance_key"]

    instance_key = models.CharField(max_length=1024, db_index=True, help_text="The Security Center this run read: its instance name.")
    started_at = models.DateTimeField(null=True, blank=True, default=None, help_text="When the collector began the run; null when unobserved.")
    finished_at = models.DateTimeField(null=True, blank=True, default=None, help_text="When the run ended; null while unfinished or unobserved.")
    reported_version = models.TextField(null=True, blank=True, default=None, help_text="The version the console reported in this run's probe; null when not read.")
    version_verdict = models.CharField(
        max_length=16,
        null=True,
        blank=True,
        default=None,
        help_text="The supported-versions verdict: observed, documented_only, outside or unreadable; null when the probe did not run.",
    )
    credential = models.JSONField(
        null=True,
        blank=True,
        default=None,
        help_text="Who the credential is, from GET /rest/currentUser with pinned fields: user id, role, organisation and group; never a name, contact detail or secret. Null when not read.",
    )
    feed = models.JSONField(
        null=True, blank=True, default=None, help_text="The plugin-feed status as returned by GET /rest/feed (pinned fields), recording feed freshness; null when not read."
    )
    applied_filter = models.JSONField(
        null=True, blank=True, default=None, help_text="The scope filter this run applied, from its run configuration's settings; {} for none, null when unobserved."
    )
    incremental = models.BooleanField(
        null=True, blank=True, default=None, help_text="True when a filter made this run incremental, so nothing resolves by absence; null when unobserved."
    )
    reconcile_armed = models.BooleanField(
        null=True, blank=True, default=None, help_text="Whether this run had reconcile authority (the collector armed and its run configuration's reconcile_authority on), so a finding's moved package or neutral-carrier edge retires; null when unobserved."
    )
    repositories_visible = models.JSONField(
        null=True,
        blank=True,
        default=None,
        help_text="The id of every repository the credential could see in this run's probe, so the next run can tell when the view changed; [] when none, null when unobserved.",
    )

    class Meta(TenableNode.Meta):
        db_table = "tenable_scan_run"

    def get_name(self) -> str:
        return f"run {self.tap_run_id}" if self.tap_run_id else ""

    def __str__(self) -> str:
        return self.get_name()

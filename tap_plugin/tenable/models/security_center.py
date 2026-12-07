"""Tenable Security Center — one console this plugin reads."""

from typing import Any, ClassVar

from django.db import models

from tap_grid.event_time import NO_EVENT_TIME

from ._base import TenableNode
from ._schemas import OBJECT_OR_NULL, STR, STR_OR_NULL, validated


class TenableSecurityCenter(TenableNode):
    """One Security Center console, the source every other Tenable node is attributed to.

    Its identity is the operator's name for it, the credential envelope's ``instance_name``
    (tenable-tap#53): one console reached at a second address is still one console. The console is
    not a scanner: the engines it drives are `tenable_scanner` nodes. Where it was last reached
    (``api_root``), the install UUID it reported, its version and the declared network are facts about
    the console as last read, not part of its key; the collector compares the first two run to run
    and never reads a connection setting back from the grid (req-tenable-connection-1).

    Spec: specs/spec-tenable-v0.md (req-tenable-scanner-run, req-tenable-connection-1, -10).
    """

    ENTITY_TYPE: ClassVar[str] = "tenable__tenable_security_center"
    # 2: no edge joins a run to its console or what it read (owner ruling 2026-11-25); see model_links.
    # 4: keyed by the operator's instance name, with api_root and install_uuid as facts (tenable-tap#53).
    # 5: each run configuration's last credential view is kept here, the drift baseline (owner ruling ID5).
    MODEL_VERSION: ClassVar[int] = 5
    ENTITY_NAME: ClassVar[str] = "Tenable Security Center"
    ENTITY_DESCRIPTION: ClassVar[str] = (
        "One Tenable Security Center console: the source every Tenable scan run, repository, scanner "
        "and result is attributed to."
    )
    ENTITY_ICON: ClassVar[str] = "tenable-security-center"
    DEFAULT_DIMENSIONS: ClassVar[dict[str, str]] = {"tenable.area": "run"}
    NATURAL_KEY: ClassVar[tuple[str, ...]] = ("instance_key",)
    EVENT_TIME = NO_EVENT_TIME

    # The console is only ever the far end.
    OUTBOUND_EDGES: ClassVar[list[dict[str, Any]]] = []
    INBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        {"nodes": [{"type": "tenable__tenable_repository"}], "edges": [{"type": "HELD_BY_SECURITY_CENTER__tenable"}]},
        {"nodes": [{"type": "tenable__tenable_scan_result"}], "edges": [{"type": "RESULT_OF_SECURITY_CENTER__tenable"}]},
        {"nodes": [{"type": "tenable__tenable_scanner"}], "edges": [{"type": "MANAGED_BY_SECURITY_CENTER__tenable"}]},
    ]

    FIELD_CRUD_SCHEMA: ClassVar[dict[str, Any]] = {
        "instance_key": STR,
        "platform": {"type": "string", "enum": ["security_center"]},
        "reported_version": STR_OR_NULL,
        "network_name": STR,
        "api_root": STR_OR_NULL,
        "install_uuid": STR_OR_NULL,
        "credential_views": OBJECT_OR_NULL,
    }
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = validated(FIELD_CRUD_SCHEMA)
    CREATE_REQUIRED: ClassVar[list[str]] = ["instance_key", "network_name"]

    instance_key = models.CharField(
        max_length=1024,
        db_index=True,
        help_text="Identity: the credential envelope's instance_name, the operator's name for this console (tenable-tap#53). Not its address.",
    )
    platform = models.CharField(
        max_length=32,
        default="security_center",
        help_text="Which Tenable product this is; only security_center in v0 (vulnerability_management is reserved).",
    )
    reported_version = models.TextField(null=True, blank=True, default=None, help_text="The version the console reported when last probed; null when never observed. Not identity.")
    api_root = models.TextField(
        null=True,
        blank=True,
        default=None,
        help_text="Where the console was last reached: the canonical root of the envelope's base_url (identity.canonical_root). Not identity; null when never observed.",
    )
    install_uuid = models.TextField(
        null=True,
        blank=True,
        default=None,
        help_text="The uuid GET /rest/system last reported, the installation's own identifier; a probe that reports none keeps it. Not identity; null when never observed.",
    )
    credential_views = models.JSONField(
        null=True,
        blank=True,
        default=None,
        help_text="Each run configuration's last credential view of this console (role, organization, group, visible repositories), keyed by the configuration's id: the baseline a changed view is drift against (owner ruling ID5). Null when never observed.",
    )
    network_name = models.CharField(
        max_length=255,
        help_text="The network this console's results come from, as declared in its run configuration's settings: a value of computing_core's tap.computing.network_name dimension.",
    )

    class Meta(TenableNode.Meta):
        db_table = "tenable_security_center"

    def get_name(self) -> str:
        return self.instance_key or ""

    def __str__(self) -> str:
        return self.get_name()

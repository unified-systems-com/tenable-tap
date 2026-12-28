"""Tenable asset list — a named host group in Security Center, by its definition."""

from typing import Any, ClassVar

from django.db import models

from tap_grid.event_time import Interval

from ..event_time import TENABLE_EPOCH
from ._base import TenableNode
from ._schemas import ARRAY_OR_NULL, KEY_STR, OBJECT_OR_NULL, STATEMENT_STATE, STR, STR_OR_NULL, validated

_DEFINITION = ("defined_ips", "defined_dns_names")
_ENTRIES = ("defined_ranges", "defined_dns_name_list")
#: An entry list: every entry a string, as returned.
_ENTRY_LIST = {"type": ["array", "null"], "items": {"type": "string", "minLength": 1}}


_DEFINED_IPS = "typeFields.definedIPs as returned, for a static list (tenable-tap#111)."
_DEFINED_RANGES = "The entries of typeFields.definedIPs, each as returned (an address, an a-b range or a CIDR block, IPv4 or IPv6), split on commas and whitespace; not normalised."
_DEFINED_DNS_NAMES = "typeFields.definedDNSNames as returned, for a DNS-name list (tenable-tap#111)."
_DEFINED_DNS_NAME_LIST = "The entries of typeFields.definedDNSNames, each as returned, split on commas and whitespace."
_RULES = "typeFields.rules as returned, for a dynamic list: the rule tree as JSON data (tenable-tap#111)."
_COMBINATIONS = "typeFields.combinations as returned, for a combination list: the operator tree as JSON data; each operand list the read returned is also a COMBINES_ASSET_LIST__tenable edge (tenable-tap#111)."


class TenableAssetList(TenableNode):
    """A Security Center asset list: its name, type and definition as returned.

    Risk rules, scans and groups refer to asset lists, so a rule scoped to one needs a node to point
    at. Membership is not stored: Security Center recomputes it, so a membership edge would be a
    snapshot (req-tenable-asset-list-membership, Backlog).

    The definition is read from the list's ``typeFields`` (tenable-tap#111): the static list's ranges as returned and as
    their entries, a DNS-name list's names likewise, and a dynamic list's rule tree and a combination list's operator
    tree as JSON data. Each combination operand that names a list the read returned is also a
    ``COMBINES_ASSET_LIST__tenable`` edge. Nothing else in ``typeFields`` is stored: an LDAP-query list's query and any
    LDAP server or credential reference it carries are held only while the run reads them.

    Spec: specs/spec-tenable-v0.md (req-tenable-asset-lists).
    """

    ENTITY_TYPE: ClassVar[str] = "tenable__tenable_asset_list"
    # 2: no edge joins a run to its console or what it read (owner ruling 2026-11-25); see model_links.
    # 5: rules and combinations are JSON data; defined_ranges and defined_dns_name_list (tenable-tap#111).
    MODEL_VERSION: ClassVar[int] = 5
    ENTITY_NAME: ClassVar[str] = "Tenable Asset List"
    ENTITY_DESCRIPTION: ClassVar[str] = "A Tenable Security Center asset list: a named host group, by its type and definition, as returned."
    ENTITY_ICON: ClassVar[str] = "tenable-asset-list"
    DEFAULT_DIMENSIONS: ClassVar[dict[str, str]] = {"tenable.area": "risk"}
    NATURAL_KEY: ClassVar[tuple[str, ...]] = ("instance_key", "asset_id")
    EVENT_TIME = Interval(start="created_time", kind="created", reader=TENABLE_EPOCH)

    OUTBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        {"nodes": [{"type": "tenable__tenable_asset_list"}], "edges": [{"type": "COMBINES_ASSET_LIST__tenable"}]},
    ]
    INBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        {
            "nodes": [{"type": "tenable__tenable_accept_risk_rule"}, {"type": "tenable__tenable_recast_risk_rule"}],
            "edges": [{"type": "COVERS_ASSET_LIST__tenable"}],
        },
        {"nodes": [{"type": "tenable__tenable_asset_list"}], "edges": [{"type": "COMBINES_ASSET_LIST__tenable"}]},
    ]

    FIELD_CRUD_SCHEMA: ClassVar[dict[str, Any]] = {
        "truncated_fields": ARRAY_OR_NULL,
        "instance_key": STR,
        "asset_id": KEY_STR,
        "asset_uuid": STR_OR_NULL,
        "name": STR_OR_NULL,
        "description": STR_OR_NULL,
        "asset_type": STR_OR_NULL,
        **dict.fromkeys(_DEFINITION, STR_OR_NULL),
        **{name: dict(_ENTRY_LIST) for name in _ENTRIES},
        "rules": OBJECT_OR_NULL,
        "combinations": OBJECT_OR_NULL,
        "tags": STR_OR_NULL,
        "created_time": STR_OR_NULL,
        "modified_time": STR_OR_NULL,
        "state": STATEMENT_STATE,
    }
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = validated(FIELD_CRUD_SCHEMA)
    CREATE_REQUIRED: ClassVar[list[str]] = ["instance_key", "asset_id"]

    instance_key = models.CharField(max_length=1024, db_index=True, help_text="The Security Center that holds this asset list.")
    asset_id = models.TextField(help_text="The asset list's id as returned.")
    asset_uuid = models.TextField(null=True, blank=True, default=None, help_text="The asset list's uuid as returned; stored, not keyed.")
    name = models.TextField(null=True, blank=True, default=None, help_text="The asset list's name as returned.")
    description = models.TextField(null=True, blank=True, default=None, help_text="The description as returned.")
    asset_type = models.TextField(null=True, blank=True, default=None, help_text="type as returned (static, dynamic, combination, dnsname, ldapquery, watchlist, ...).")
    defined_ips = models.TextField(null=True, blank=True, default=None, help_text=_DEFINED_IPS)
    defined_ranges = models.JSONField(null=True, blank=True, default=None, help_text=_DEFINED_RANGES)
    defined_dns_names = models.TextField(null=True, blank=True, default=None, help_text=_DEFINED_DNS_NAMES)
    defined_dns_name_list = models.JSONField(null=True, blank=True, default=None, help_text=_DEFINED_DNS_NAME_LIST)
    rules = models.JSONField(null=True, blank=True, default=None, help_text=_RULES)
    combinations = models.JSONField(null=True, blank=True, default=None, help_text=_COMBINATIONS)
    tags = models.TextField(null=True, blank=True, default=None, help_text="tags as returned.")
    created_time = models.TextField(null=True, blank=True, default=None, help_text="createdTime as returned.")
    modified_time = models.TextField(null=True, blank=True, default=None, help_text="modifiedTime as returned.")
    state = models.CharField(
        max_length=16, null=True, blank=True, default=None, help_text="current while a complete read reports the list, withdrawn once one no longer does; null when unobserved."
    )

    class Meta(TenableNode.Meta):
        db_table = "tenable_asset_list"

    def get_name(self) -> str:
        return (self.name or f"asset list {self.asset_id}")[:255] if self.asset_id else ""

    def __str__(self) -> str:
        return self.get_name()

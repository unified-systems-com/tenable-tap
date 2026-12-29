"""Tenable observed host — a host as one Security Center repository tells it apart."""

from typing import Any, ClassVar

from django.core.exceptions import ValidationError
from django.db import models
from tap_grid.event_time import NO_EVENT_TIME

from ..identity import UnkeyableError, host_key
from ._base import TenableNode
from ._schemas import (
    ARRAY_OR_NULL,
    BOOL_OR_NULL,
    EC2_IMAGE_ID_OR_NULL,
    EC2_INSTANCE_ID_OR_NULL,
    HOST_FACT_STR_OR_NULL,
    KEY_STR,
    OBJECT_OR_NULL,
    OS_RELEASE_ID_OR_NULL,
    SHA256_HEX,
    STR,
    STR_OR_NULL,
    validated,
)

_REPORTED = ("host_uuid", "agent_uuid", "ip", "ips", "dns_name", "netbios_name", "mac_address", "operating_system")


class TenableObservedHost(TenableNode):
    """A host as Tenable tracks it in one repository: an observation, not a `computing_core` host.

    Keyed by the console and the host key derived from the record's own `hostUniqueness` list, by
    the same function the findings use, so every result, its host and its programs agree. The
    repository is always in the key, so one machine recorded in two repositories is two observed
    hosts, joined if ever by the reconciler. Facts Tenable can state for certain (an address on a
    network, an interface's MAC) live on shared `computing_core` nodes this host points at. When a parser
    proves the host's EC2 instance id from plugin 90191 or 90427 output, it is kept in ``ec2_instance_id``
    and the host links to the `computing_core` host keyed ``(aws-ec2, <id>)`` by ``TRACKS_HOST__tenable``
    (req-tenable-observed-host-2, tenable-tap#60). What the host's current results state about it is kept beside: its
    EC2 image id, whether the scan was credentialed, whether local checks were available, its reboot state, its Ubuntu Pro
    attachment and its enabled repositories; a fact
    its results state two ways is cleared, never chosen (req-tenable-observed-host-5, tenable-tap#120).

    Spec: specs/spec-tenable-v0.md (req-tenable-observed-host).
    """

    ENTITY_TYPE: ClassVar[str] = "tenable__tenable_observed_host"
    # 2: no edge joins a run to its console or what it read (owner ruling 2026-11-25); see model_links.
    # 5: ec2_instance_id and TRACKS_HOST__tenable (tenable-tap#60); see model_links.
    # 6: os_id, os_version_id, os_identified_by (tenable-tap#101); see model_links.
    # 7: the host facts its current results state (tenable-tap#120); see model_links.
    # 8: Ubuntu Pro and enabled repositories (tenable-tap#121); see model_links.
    MODEL_VERSION: ClassVar[int] = 8
    ENTITY_NAME: ClassVar[str] = "Tenable Observed Host"
    ENTITY_DESCRIPTION: ClassVar[str] = (
        "A host as one Tenable Security Center repository tells it apart: the identifiers it reported "
        "and its per-host scan facts. An observation, not a computing_core host."
    )
    ENTITY_ICON: ClassVar[str] = "tenable-observed-host"
    DEFAULT_DIMENSIONS: ClassVar[dict[str, str]] = {"tenable.area": "observation"}
    NATURAL_KEY: ClassVar[tuple[str, ...]] = ("instance_key", "host_key")
    EVENT_TIME = NO_EVENT_TIME

    OUTBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        {"nodes": [{"type": "tenable__tenable_repository"}], "edges": [{"type": "RECORDED_IN_REPOSITORY__tenable"}]},
        {"nodes": [{"type": "tenable__tenable_observed_program"}], "edges": [{"type": "HOSTS_PROGRAM__tenable"}]},
        {"nodes": [{"type": "computing_core__ip_address"}], "edges": [{"type": "OBSERVED_AT_ADDRESS__tenable"}]},
        {"nodes": [{"type": "computing_core__network_interface"}], "edges": [{"type": "REPORTS_INTERFACE__tenable"}]},
        {"nodes": [{"type": "computing_core__host"}], "edges": [{"type": "TRACKS_HOST__tenable"}]},
    ]
    INBOUND_EDGES: ClassVar[list[dict[str, Any]]] = [
        {
            "nodes": [{"type": "tenable__tenable_finding"}, {"type": "tenable__tenable_compliance_result"}],
            "edges": [{"type": "ABOUT_HOST__tenable"}],
        },
    ]

    FIELD_CRUD_SCHEMA: ClassVar[dict[str, Any]] = {
        "truncated_fields": ARRAY_OR_NULL,
        "instance_key": STR,
        "host_key": SHA256_HEX,
        "repository_id": KEY_STR,
        "host_uniqueness": STR,
        **dict.fromkeys(_REPORTED, STR_OR_NULL),
        **dict.fromkeys(("host_uuid", "agent_uuid", "ip", "dns_name"), HOST_FACT_STR_OR_NULL),
        "host_summary": OBJECT_OR_NULL,
        "ec2_instance_id": EC2_INSTANCE_ID_OR_NULL,
        "os_id": OS_RELEASE_ID_OR_NULL,
        "os_version_id": STR_OR_NULL,
        "os_identified_by": STR_OR_NULL,
        "ec2_image_id": EC2_IMAGE_ID_OR_NULL,
        "scan_credentialed": BOOL_OR_NULL,
        "scan_type": STR_OR_NULL,
        "plugin_feed_version": STR_OR_NULL,
        "local_checks_available": BOOL_OR_NULL,
        "reboot_required": BOOL_OR_NULL,
        "reboot_packages": {"type": ["array", "null"], "items": {"type": "string"}},
        "last_boot_text": STR_OR_NULL,
        "ubuntu_pro_attached": BOOL_OR_NULL,
        "ubuntu_pro_services": {"type": ["array", "null"], "items": {"type": "string"}},
        "enabled_repositories": {"type": ["array", "null"], "items": {"type": "string"}},
    }
    FIELD_VALIDATION_SCHEMA: ClassVar[dict[str, Any]] = validated(FIELD_CRUD_SCHEMA)
    CREATE_REQUIRED: ClassVar[list[str]] = ["instance_key", "host_key", "repository_id", "host_uniqueness"]

    instance_key = models.CharField(max_length=1024, db_index=True, help_text="The Security Center that reported this host.")
    host_key = models.CharField(
        max_length=64, db_index=True, help_text="Identity: derived from host_uniqueness and the component columns (identity.host_key), validated against them."
    )
    repository_id = models.TextField(db_index=True, help_text="The repository this host is recorded in, as returned; always part of the host key.")
    host_uniqueness = models.TextField(help_text="The hostUniqueness list as returned: which fields tell this host apart in its repository.")
    host_uuid = models.TextField(null=True, blank=True, default=None, db_index=True, help_text="hostUUID as last reported.")
    agent_uuid = models.TextField(null=True, blank=True, default=None, db_index=True, help_text="The agent UUID (uuid) as last reported.")
    ip = models.TextField(null=True, blank=True, default=None, db_index=True, help_text="The IP as last reported.")
    ips = models.TextField(null=True, blank=True, default=None, help_text="Every IP the host summary reported, as returned.")
    dns_name = models.TextField(null=True, blank=True, default=None, db_index=True, help_text="dnsName as last reported.")
    netbios_name = models.TextField(null=True, blank=True, default=None, help_text="netbiosName as last reported; held here until a NetBIOS node exists.")
    mac_address = models.TextField(null=True, blank=True, default=None, help_text="macAddress as last reported.")
    operating_system = models.TextField(null=True, blank=True, default=None, help_text="operatingSystem as last reported: Tenable's guess.")
    host_summary = models.JSONField(
        null=True,
        blank=True,
        default=None,
        help_text="The host's record from the sumip analysis tool, as returned (last authenticated and unauthenticated scan, OS CPE, ...); null when not read.",
    )

    ec2_instance_id = models.TextField(
        null=True,
        blank=True,
        default=None,
        db_index=True,
        help_text="The EC2 instance id a parser proved from plugin 90191 or 90427 output, as reported; null when none is proven (req-tenable-observed-host-2).",
    )

    os_id = models.TextField(
        null=True,
        blank=True,
        default=None,
        help_text="The os-release ID the host's authoritative OS reading names (plugin 11936, else 209654); null when none does (tenable-tap#101).",
    )
    os_version_id = models.TextField(
        null=True,
        blank=True,
        default=None,
        help_text="The os-release VERSION_ID that reading names; null when it names none or there is no reading (tenable-tap#101).",
    )
    os_identified_by = models.TextField(
        null=True,
        blank=True,
        default=None,
        help_text="Where the reading came from: plugin id, method and confidence, as '11936 LinuxDistribution 100' (tenable-tap#101).",
    )

    ec2_image_id = models.TextField(
        null=True,
        blank=True,
        default=None,
        help_text="The EC2 image id the instance-metadata output names beside a proven instance id; null when none agrees (tenable-tap#120).",
    )
    scan_credentialed = models.BooleanField(
        null=True,
        blank=True,
        default=None,
        help_text="Whether plugin 19506 says the scan ran credentialed checks (yes or no only; the account is never kept); null when unread (tenable-tap#120).",
    )
    scan_type = models.TextField(null=True, blank=True, default=None, help_text="The scan type plugin 19506 prints, as printed (tenable-tap#120).")
    plugin_feed_version = models.TextField(
        null=True, blank=True, default=None, help_text="The plugin feed version plugin 19506 prints, as printed (tenable-tap#120)."
    )
    local_checks_available = models.BooleanField(
        null=True,
        blank=True,
        default=None,
        help_text="True when plugin 117887 or 152742 prints 'Protocol : LOCAL'; null when unread (tenable-tap#120).",
    )
    reboot_required = models.BooleanField(
        null=True, blank=True, default=None, help_text="True when plugin 163103 says the host's restart flag is set; null when unread (tenable-tap#120)."
    )
    reboot_packages = models.JSONField(
        null=True,
        blank=True,
        default=None,
        help_text="The packages plugin 163103 lists as needing the restart, as printed; null when it lists none or is unread (tenable-tap#120).",
    )
    last_boot_text = models.TextField(
        null=True,
        blank=True,
        default=None,
        help_text="The host's most recent boot line from plugin 56468, as printed; never a datetime, since it prints no year (tenable-tap#120).",
    )

    ubuntu_pro_attached = models.BooleanField(
        null=True,
        blank=True,
        default=None,
        help_text="Whether plugin 198218 says the host is attached to an Ubuntu Pro subscription; null when unread (tenable-tap#121).",
    )
    ubuntu_pro_services = models.JSONField(
        null=True,
        blank=True,
        default=None,
        help_text="The services plugin 198218 lists as enabled, as printed; null when it lists none or is unread (tenable-tap#121).",
    )
    enabled_repositories = models.JSONField(
        null=True,
        blank=True,
        default=None,
        help_text="The repository ids plugin 212053 or 149983 lists as enabled, as printed; null when unread (tenable-tap#121).",
    )

    class Meta(TenableNode.Meta):
        db_table = "tenable_observed_host"

    def validate(self) -> None:
        """The key must say what the columns say (req-tenable-observed-host, req-tenable-findings-11), after the checks every node makes."""
        super().validate()
        try:
            expected = host_key(
                self.host_uniqueness,
                {
                    "repository_id": self.repository_id,
                    "ip": self.ip,
                    "dns_name": self.dns_name,
                    "netbios_name": self.netbios_name,
                    "mac_address": self.mac_address,
                    "agent_uuid": self.agent_uuid,
                    "host_uuid": self.host_uuid,
                },
            )
        except UnkeyableError as exc:
            raise ValidationError({"host_key": [str(exc)]}) from exc
        if self.host_key != expected:
            raise ValidationError({"host_key": ["host_key does not match host_uniqueness and the component columns"]})

    def get_name(self) -> str:
        if not self.host_key:
            return ""
        return (self.dns_name or self.ip or self.netbios_name or self.host_uuid or self.agent_uuid or self.host_key[:12])[:255]

    def __str__(self) -> str:
        return self.get_name()

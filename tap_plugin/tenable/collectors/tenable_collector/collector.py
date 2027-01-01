"""The Tenable collector: one run reads one configured Security Center and submits one GRIFT batch.

A run configuration names one Security Center by its envelope (``secret_ref``) and says what to read in its
settings (req-tenable-run-configuration); the administrator envelope whose ``for_key`` names that envelope,
if any, serves the inventory reads. The run applies the scope (refusing before any read when it cannot),
probes the instance, reads the inventory the manifest lists, and writes the console, the run and the
inventory nodes and their edges. An optional inventory read that fails or is narrowed is recorded and
withdraws nothing.

Each readable repository is then read in both views: findings, compliance results and their observed
hosts, the plugins behind them, resolution, and compliance_core's neutral finding per host and CVE with
the vulnerability records their CVEs name. Every finding is parsed by its plugin's registered parser,
which may link it to a computing_core package and name the program on its port.

The run reports through core's context (req-tap-cares-run-report): one scope for the console's inventory
and one per repository in scope, each ending with its own status, so a repository not read whole makes the
run ``partial`` (req-tenable-run-report). Warnings are diagnostics and the spec's counters are component
counts; the scan-run node keeps only what a later run or a reader joins on.

Not here yet: computing_core facts (addresses, ports, DNS names, interfaces).

Spec: specs/spec-tenable-v0.md (req-tenable-run-configuration, -run-report, -scanner-run, -scanners-zones,
-repository, -plugin-family, -scan-result, -risk-rules, -asset-lists, -scope, -states, -findings,
-plugin, -observed-host, -observed-program, -mitigation, -compliance-results, -neutral,
-vulnerability-link, -parsers, -package-link).
"""

from __future__ import annotations

import json
import queue
import threading
import time
import uuid
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar

from requests.adapters import BaseAdapter

from tap_cares.collectors import CeilingExceeded, CollectorBase, CollectorConfig, run_with_ceiling
from tap_cares.collectors.readiness import CollectorReadinessStatus, CollectorSelfTestResult, check_fail, check_pass
from tap_cares.run_context import CollectionContext
from tap_cares.run_report import Scope
from tap_cares.exceptions import InvalidSecretRegistryKeyError, SecretNotFoundError
from tap_cares.secrets.models import SecretRef
from tap_cares.secrets.registry import resolve_secret, secret_registry
from tap_plugin.tenable import contract, parsers
from tap_plugin.tenable.parsers import _os_identity as os_identity
from tap_plugin.tenable.parsers import software_enumeration
from tap_plugin.tenable import foreign as foreign_module
from tap_plugin.tenable import probe as probe_module
from tap_plugin.tenable import scope as scope_module
from tap_plugin.tenable.collectors.tenable_collector import facts as facts_module
from tap_plugin.tenable.collectors.tenable_collector import inventory, layers, neutral, results, store
from tap_plugin.tenable.credential import (
    ADMIN_KIND,
    KIND,
    SCOPE,
    AdminCredential,
    Credential,
    CredentialError,
    SettingsError,
    admin_from_envelope,
    credential_from_envelope,
    credential_schema,
    pair_one,
    settings_from,
    settings_schema,
)
from tap_plugin.tenable.identity import FREE_TEXT_CEILING_BYTES, KEY_MAX, UnkeyableError, fit_key, neutral_key, uniqueness_names
from tap_plugin.tenable.models import TenableScanRun, TenableSecurityCenter
from tap_plugin.tenable.models.scan_run import COUNTER_NAMES, WARNING_CODES
from tap_plugin.tenable.transport import ADMIN, ReadFailed, SecurityCenterClient, TransportError

#: The shared host's installed-software edge, written from a proven EC2 host (Q279a).
INSTALLS_PACKAGE = "INSTALLS_PACKAGE__computing_core"
#: The shared host's operating system and the edge to it, written from a proven EC2 host (tenable-tap#101, Q285 b).
OPERATING_SYSTEM = "computing_core__operating_system"
RUNS_OPERATING_SYSTEM = "RUNS_OPERATING_SYSTEM__computing_core"
#: A combination asset list to each asset list its tree names (tenable-tap#111).
#: The observed host's facts its results state about the machine (tenable-tap#120, #121): cleared when the machine changes.
HOST_FACT_FIELDS = (
    "ec2_image_id",
    "scan_credentialed",
    "scan_type",
    "plugin_feed_version",
    "local_checks_available",
    "reboot_required",
    "reboot_packages",
    "last_boot_text",
    "ubuntu_pro_attached",
    "ubuntu_pro_services",
    "enabled_repositories",
)
COMBINES_ASSET_LIST = "COMBINES_ASSET_LIST__tenable"

# Report call-site tokens, minted with scripts/log-site-id.
_SITE_RUN_STARTED = "e712"
_SITE_NO_CREDENTIAL = "dcfd"
_SITE_CREDENTIAL_REFUSED = "86be"
_SITE_INSTANCE_SKIPPED = "d0a6"
_SITE_WARNING = "2dab"
_SITE_KEY_CUT = "5c3e"
_SITE_FOREIGN = "9a71"
_SITE_INSTANCE_CHANGED = "c4e9"
_SITE_NOT_READ = "54a6"
_SITE_NOTHING_WRITTEN = "8022"
_SITE_RUN_FINISHED = "47ef"
_SITE_NOT_ARMED = "8206"
_SITE_BATCH_REJECTED = "b47c"
_SITE_IP_NOT_SENT = "3e1d"

#: The client's own budget ends a read first; the ceiling catches what it cannot (DNS, a stalled thread).
READ_CEILING_SECONDS = 300 + 30

#: The spec's one counter table, as the scan-run model declares it (req-tenable-scanner-run-4).
WARNINGS = frozenset(WARNING_CODES)
COUNTERS = frozenset(COUNTER_NAMES)

#: Report scope kinds (req-tenable-run-report): the console's inventory, and each repository in scope.
CONSOLE, REPOSITORY = "console", "repository"
CONSOLE_KEY = "inventory"

#: The run report block that says what the scope left out after the read (req-tenable-scope-13), registered at ready().
SCOPE_DROPPED_EXTENSION, SCOPE_DROPPED_VERSION = "tenable.scope_dropped", "2"
#: Every version of the block a report may carry: 2 adds the optional per-group-rule counts (req-tenable-scope-12).
SCOPE_DROPPED_VERSIONS = ("1", "2")
SCOPE_DROPPED_SCHEMA = Path(__file__).resolve().parent / "scope_dropped.schema.json"
#: The run report block naming each plugin not read and why (req-tenable-plugin-9), registered at ready().
PLUGINS_NOT_READ_EXTENSION, PLUGINS_NOT_READ_VERSION = "tenable.plugins_not_read", "1"
PLUGINS_NOT_READ_SCHEMA = Path(__file__).resolve().parent / "plugins_not_read.schema.json"
#: The counter each cause of an unread plugin adds to, beside ``plugins_not_read``.
_CAUSE_COUNTERS = {
    results.READ_FAILED: "plugin_reads_failed",
    results.CEILING_EXCEEDED: "plugin_reads_over_ceiling",
    results.INVALID_REPLY: "plugin_replies_invalid",
}


class TenableCollectorError(Exception):
    """The run wrote nothing."""


class _InstanceSkipped(Exception):
    """The console could not be read; nothing was written for it."""


@dataclass
class _Instance:
    nodes: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    claims: list[dict[str, Any]] = field(default_factory=list)
    #: Identity drift this run (owner rulings IR4, ID3 and ID5, 2026-12-07): the console's address or this configuration's
    #: credential view changed, so the run resolves nothing by absence, withdraws nothing, claims nothing complete and ends partial.
    drifted: bool = False
    #: Each run configuration's last credential view of this console, this run's included (ID5), for the console node.
    credential_views: dict[str, Any] = field(default_factory=dict)
    #: Package keys this run links, each with whether the grid already held it.
    packages: dict[tuple[tuple[str, str], ...], bool] = field(default_factory=dict)
    #: EC2 instance ids this run links an observed host to, each with whether the grid already held its host (#60).
    ec2_hosts: dict[str, bool] = field(default_factory=dict)
    #: EC2 instance ids a stored id named whose host is neither live nor written by this run, looked up once per run. Kept
    #: apart from ec2_hosts, whose keys mean "written or held", so a later repository never takes absence for a host
    #: (AI review on #68).
    ec2_absent: set[str] = field(default_factory=set)
    #: Each observed host's EC2 instance id as this run decides it: the id a current 90191 or 90427 result proved, or None when
    #: this run's results conflict. A host absent here keeps its stored id (req-tenable-observed-host-2, -neutral-8).
    host_instance: dict[str, str | None] = field(default_factory=dict)
    #: (EC2 instance id, package key) pairs this run writes INSTALLS_PACKAGE for (Q279a), so a machine two repositories
    #: observe is one link per package.
    installs: set[tuple[str, tuple[tuple[str, str], ...]]] = field(default_factory=set)
    summary: str = ""
    #: Package-list lines a line-counting parser could not read (Q278a), summed over the run; None when no such parser ran,
    #: so "none unread" and "nothing counted" stay apart.
    package_lines_not_read: int | None = None
    #: Findings whose parsed observations were over the free-text ceiling, so recorded parser_failed (Q278a).
    observations_over_ceiling: int = 0
    #: Findings whose parser failed because the host could not run the plugin's commands (tenable-tap#118).
    host_commands_failed: int = 0
    #: Distribution-package observations whose distribution nothing proved, so stored with no key (tenable-tap#105).
    packages_without_distro: int = 0
    #: Package lists by where their distribution came from (host_os, banner, none), and those a cross-check disagreed
    #: with (tenable-tap#101).
    package_list_sources: Counter[str] = field(default_factory=Counter)
    package_distro_disagreements: int = 0
    #: Each observed host's operating system as its authoritative OS reading names it, this run's or stored.
    host_os: dict[str, dict[str, Any]] = field(default_factory=dict)
    #: Hosts whose current OS readings named two different operating systems, so none (tenable-tap#101).
    os_conflicts: int = 0
    #: Proven hosts whose OS reading names no VERSION_ID, so no operating_system node is written for them.
    os_version_unread: int = 0
    #: Operating systems this run named, by key, and whether the grid held each; and the (instance id, key) edges sent.
    systems: dict[tuple[tuple[str, str], ...], bool] = field(default_factory=dict)
    runs_os: set[tuple[str, tuple[tuple[str, str], ...]]] = field(default_factory=set)
    #: What the scopes are ended from, once the batches have been written (req-tenable-run-report-1, -2).
    console: Any = None
    in_scope: list[Any] = field(default_factory=list)
    read: list[str] = field(default_factory=list)
    not_read: list[dict[str, str]] = field(default_factory=list)
    #: The (layer, repository, part) batches that landed, so the scopes end from what is on the grid.
    landed: set[tuple[str, str | None, int]] = field(default_factory=set)
    #: Each repository's findings batches; None until the run is layered.
    planned: dict[str, set[tuple[str, str | None, int]]] | None = None
    #: The host of each neutral finding by ref, which carries no host field (req-tenable-layered-batches-5).
    ref_host: dict[str, str] = field(default_factory=dict)
    #: Values too long for another plugin's column, each skipped or cut and warned (req-tenable-response-contract-9).
    foreign: set[foreign_module.TooLong] = field(default_factory=set)
    #: What the scope left out after the read (req-tenable-scope-13): per (option, rule number), the host keys and the
    #: number of result records; and the records exclude_plugin_ids left out.
    scope_dropped: dict[tuple[str, int], tuple[set[str], list[int]]] = field(default_factory=dict)
    plugin_records_dropped: int = 0
    #: Per host-group rule, (option, rule number): counts of its members, the observed hosts linked to them, the
    #: members linked to none, and the read's hosts with no proven instance id (req-tenable-scope-12). Counts only (C1).
    groups: dict[tuple[str, int], dict[str, int]] = field(default_factory=dict)
    #: Repositories some, but not all, of whose host batches landed, each with the reason.
    partial: dict[str, str] = field(default_factory=dict)
    #: (entity type, field, stored value, full length) of each key value cut to fit its column, warned once each.
    cut: set[tuple[str, str, str, int]] = field(default_factory=set)
    #: Each plugin this run could not read, with its cause and what is known of it (req-tenable-plugin-9).
    plugins_not_read: list[dict[str, str | None]] = field(default_factory=list)
    #: The address and port facts this run's results name (req-tenable-shared-facts); set once the network is known.
    facts: facts_module.Facts | None = None
    #: Edge targets by key that this run found on the grid, so dangling-edge checks need not look them up again.
    held: set[tuple[str, tuple[tuple[str, str], ...]]] = field(default_factory=set)


def _plugin_read(reply: Any) -> tuple[dict[str, Any] | None, str | None, str | None, list[str]]:
    """A plugin detail read as ``(response, cause, detail, invalid)``: the response when it was read, else the cause.

    Three causes, told apart (owner ruling Q89, TENABLE-3 D1): the read failed (``detail`` its HTTP status), it ran past
    the ceiling, or the reply failed the schema on a pinned member or at its top (``detail`` the path, never the value).
    A member outside ``contract.PINNED`` that fails is dropped from the response and named in ``invalid``, and the rest
    is read (owner ruling Q405).
    """
    if isinstance(reply, ReadFailed):
        return None, results.READ_FAILED, f"HTTP {reply.status}" if reply.status is not None else "no HTTP status", []
    if isinstance(reply, CeilingExceeded):
        return None, results.CEILING_EXCEEDED, None, []
    problem, invalid = contract.partition("plugin", reply.response)
    if problem is not None:
        return None, results.INVALID_REPLY, problem, []
    response = {k: v for k, v in reply.response.items() if k not in invalid}
    return response, None, None, sorted(invalid.values())


def _bounded(call: Any, what: str) -> Any:
    return run_with_ceiling(call, READ_CEILING_SECONDS, name=f"tenable-{what}")


class _DetailReader:
    """Single-id detail reads sent up to ``concurrency`` at a time (req-tenable-run-configuration-5, tenable Q79).

    Each worker holds its own client: a client keeps per-attempt state (the session's deadline, pyTenable's
    timeout), so two reads must never share one. A client goes back to the pool only when its request has
    really ended, even one the ceiling abandoned, so no more than ``concurrency`` requests are ever in flight.
    A worker waits at most the ceiling for a free client; the first wait that runs out marks the pool stalled,
    and from then on a read is sent only if a client is free at that moment, in this call and in later ones
    until some client comes free. A stalled Security Center costs one ceiling per run, not one per id or per read. :meth:`close` closes idle clients now and a busy one when its request ends. Replies come
    back in the order the ids were given, so what a run builds from them does not depend on the concurrency.
    """

    def __init__(self, make_client: Callable[[], SecurityCenterClient], concurrency: int) -> None:
        self._make = make_client
        self._concurrency = concurrency
        self._made: list[SecurityCenterClient] = []
        self._idle: queue.SimpleQueue[SecurityCenterClient] = queue.SimpleQueue()
        self._lock = threading.Lock()
        self._closed = False
        # Set when a wait for a client ran out; cleared when any client comes free. A later read then
        # starts stalled instead of waiting a whole ceiling again for clients still held by hung requests.
        self._starved = False

    def _release(self, client: SecurityCenterClient) -> None:
        """A client whose request has ended: back to the pool, or closed if the reader already is."""
        with self._lock:
            self._starved = False
            if not self._closed:
                self._idle.put(client)
                return
        client.close()

    def read(self, operation: str, ids: Iterable[str], what: str) -> list[Any]:
        """Each id's reply, or the ReadFailed / CeilingExceeded it raised, in the order of ``ids``."""
        ids = list(ids)
        if not ids:
            return []
        workers = min(self._concurrency, len(ids))
        while len(self._made) < workers:  # clients are made once per run and reused by later reads
            client = self._make()
            self._made.append(client)
            self._idle.put(client)
        stalled = threading.Event()
        if self._starved:
            stalled.set()

        def one(path_id: str) -> Any:
            # Once stalled, a read takes a client only if one is free right now, and fails otherwise.
            try:
                client = self._idle.get_nowait() if stalled.is_set() else self._idle.get(timeout=READ_CEILING_SECONDS)
            except queue.Empty:
                stalled.set()
                self._starved = True
                return CeilingExceeded(f"not sent: no {what} reader came free; every one is held by a stalled request")

            def call() -> Any:
                try:
                    return client.get(operation, path_id=path_id)
                finally:
                    self._release(client)  # only once the request has ended, abandoned or not

            try:
                return _bounded(call, what)
            except (ReadFailed, CeilingExceeded) as exc:
                return exc

        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix=f"tenable-{what}") as pool:
            return list(pool.map(one, ids))

    def close(self) -> None:
        """Close every idle client now; a client still serving an abandoned request closes when that request ends."""
        with self._lock:
            self._closed = True
            idle = []
            while True:
                try:
                    idle.append(self._idle.get_nowait())
                except queue.Empty:
                    break
        for client in idle:
            client.close()


def _dimensions(model: Any, instance_key: str) -> dict[str, str]:
    """A node's default dimensions plus the console it came from (tenable.instance)."""
    return {**model.DEFAULT_DIMENSIONS, "tenable.instance": instance_key}


def _identity_changes(stored: Any, api_root: str) -> list[tuple[str, str]]:
    """The address drift between the console stored under this instance name and this run's (tenable-tap#53, ID5).

    A console seen for the first time is no change. The install UUID is not compared here: core's
    ``confirm_instance`` refuses a changed one (owner ruling ID6), and a local comparison would not be reset by
    core's ``acknowledge_instance_id``.
    """
    if stored is None:
        return []
    out: list[tuple[str, str]] = []
    if stored.api_root is not None and stored.api_root != api_root:
        out.append((
            "INSTANCE_ADDRESS_CHANGED",
            (
                "this instance name was last read at another address. If it is the same Security Center reached another way, nothing is wrong. "
                "If it is a different installation, give it its own instance_name."
            ),
        ))
    return out


def _envelope_of(secret: Any) -> Any:
    """Core's resolved Secret in the shape the credential module validates (scope, key, kind, data)."""
    from tap.runtime_secrets import SecretEnvelope

    return SecretEnvelope(scope=secret.ref.scope, key=secret.ref.key, kind=secret.kind, description=secret.description, data=secret.data, metadata=secret.metadata, source_path=secret.source_path)


def resolve_credential(config: CollectorConfig) -> tuple[Credential, list[CredentialError]]:
    """The configuration's Security Center: its envelope, the administrator envelope paired with it, and its settings.

    Raises CredentialError or SettingsError, each naming where and never a value. The returned errors are
    administrator envelopes that name this envelope but cannot serve it; the run records them and goes on.
    """
    settings = settings_from(config.settings)
    if not config.secret_ref or ":" not in config.secret_ref:
        raise CredentialError(SCOPE, "the run configuration names no tenable_sc_credential envelope")
    scope_part, key = config.secret_ref.split(":", 1)
    try:
        secret = resolve_secret(SecretRef(scope=scope_part, key=key))
    except (LookupError, SecretNotFoundError, InvalidSecretRegistryKeyError):
        raise CredentialError(config.secret_ref, "the envelope is not loaded") from None
    main = credential_from_envelope(_envelope_of(secret))
    admins: list[AdminCredential] = []
    errors: list[CredentialError] = []
    for other in secret_registry.all().get(SCOPE, {}).values():
        if other.kind != ADMIN_KIND:
            continue
        try:
            admins.append(admin_from_envelope(_envelope_of(other)))
        except CredentialError as exc:
            errors.append(exc)
    paired, pair_errors = pair_one(main, admins)
    return paired.with_settings(settings), [e for e in errors if e.qualified != main.qualified] + pair_errors


class TenableCollector(CollectorBase):
    """Collect from the one Tenable Security Center a run configuration names."""

    #: A transport adapter for tests; None in production, where the client mounts a real one.
    TRANSPORT: ClassVar[BaseAdapter | None] = None

    # The run configuration (req-tenable-run-configuration, req-tap-cares-runconfig-schema-1).
    CONFIG_SCHEMA: ClassVar[dict[str, Any]] = settings_schema()
    CONFIG_SCHEMA_VERSION: ClassVar[int] = 5
    # 1 -> 2 added the required detail_concurrency (tenable Q79). The step passes the settings through untouched:
    # no value is filled in, so a version-1 configuration fails the new schema, naming the field, and refuses to
    # run until its operator sets it (req-tap-cares-runconfig-schema-migration, explicit over silent defaults).
    # 2 -> 3 added the optional scope.exclude_hosts (req-tenable-scope-11): every version-2 setting is valid at 3,
    # so the step is the identity, and core's migration writes it as a new revision at version 3.
    # 3 -> 4 added the optional host-group rule to hosts and exclude_hosts (req-tenable-scope-12): every version-3 setting is
    # valid at 4, so the step is the identity too.
    # 4 -> 5 made every ip rule declare server_side (req-tenable-scope-10, owner ruling 155a). The step passes the settings
    # through untouched, as 1 -> 2 did: a version-4 ip rule fails the new schema, naming the field, and its configuration
    # refuses to run until its operator declares it. Configurations with no ip rule are valid at 5 unchanged.
    CONFIG_MIGRATIONS: ClassVar[dict[int, Callable[[dict[str, Any]], dict[str, Any]]]] = {
        2: lambda settings: dict(settings),
        3: lambda settings: dict(settings),
        4: lambda settings: dict(settings),
        5: lambda settings: dict(settings),
    }
    # Two runs of one configuration read and write the same console's nodes; the second waits.
    OVERLAP_WITHIN_CONFIGURATION: ClassVar[bool] = False
    # Two configurations may name the same envelope (core does not keep secret_ref unique), and two runs of one
    # console would write the same natural keys at once. So runs of this collector never overlap, whichever
    # configuration they belong to (AI review on #25).
    OVERLAP_ACROSS_CONFIGURATIONS: ClassVar[bool] = False
    SECRET_KINDS: ClassVar[dict[str, Any]] = {KIND: credential_schema()}

    @classmethod
    def self_test(cls, config: CollectorConfig) -> CollectorSelfTestResult:
        """Whether this configuration's envelope is loaded and valid and its settings usable. Reads no instance."""
        context = {"credential": config.secret_ref}
        try:
            credential, refused = resolve_credential(config)
            scope_module.build(credential.scope)
        except (CredentialError, SettingsError, scope_module.ScopeError) as exc:
            return CollectorSelfTestResult.from_checks(
                [check_fail("NOT_CONFIGURED", str(exc), readiness_status=CollectorReadinessStatus.UNCONFIGURED, context=context)],
                summary="The configuration cannot be used.",
            )
        return CollectorSelfTestResult.from_checks(
            [check_pass("CONFIGURED", f"{credential.qualified} is valid; administrator envelope: {'yes' if credential.admin else 'no'}; {len(refused)} refused.", context={**context, "refused": [e.qualified for e in refused]})],
            summary="The configuration is usable.",
        )

    def run(self, ctx: CollectionContext) -> None:
        """One Security Center: its inventory and each repository in scope are the run's scopes."""
        ctx.report.info(_SITE_RUN_STARTED, "RUN_STARTED", "Tenable collection started.")
        # Declared so the run reaches its reconcile phase, where edge authority retires a finding's moved package
        # or neutral-carrier edge (req-tenable-package-link, req-tenable-neutral).
        ctx.declare_no_surfaces()
        try:
            credential, refused = resolve_credential(self.config)
            applied = scope_module.build(credential.scope)
            # A group the grid does not hold live refuses the run before any read (req-tenable-scope-12, ruling B1).
            self._group_hosts = _group_hosts(applied)
        except (CredentialError, SettingsError, scope_module.ScopeError) as exc:
            ctx.report.declare_no_scopes()  # no console is known to declare
            ctx.report.error(_SITE_NO_CREDENTIAL, "NOT_CONFIGURED", f"{exc}; nothing was read or written.", message_data={"credential": self.config.secret_ref})
            raise TenableCollectorError(str(exc)) from None
        for error in refused:
            ctx.report.warn(_SITE_CREDENTIAL_REFUSED, "CREDENTIAL_REFUSED", str(error), message_data={"credential": error.qualified})
        # The run's effective reconcile authority, the value core's reconcile reads: the Collector's switch
        # (manage.py arm_reconcile) and the run configuration's reconcile_authority, both on. Read from the run's
        # context, never from a node.
        armed = ctx.reconcile_authority
        if not armed:
            ctx.report.warn(
                _SITE_NOT_ARMED,
                "RECONCILE_NOT_ARMED",
                "This run has no reconcile authority, so a package or neutral-carrier edge a finding no longer claims stays beside its replacement "
                "until an armed run retires it. It needs both switches on: an operator arms the collector "
                "(manage.py arm_reconcile <collector_registry> --on --as <operator>), and the run configuration states reconcile_authority true.",
            )
        try:
            instance = self._collect(ctx, credential, applied, "i0", armed)
        except _InstanceSkipped as exc:
            ctx.report.error(_SITE_INSTANCE_SKIPPED, "INSTANCE_SKIPPED", str(exc), message_data={"credential": credential.qualified})
            ctx.report.set_summary(f"{credential.qualified}: nothing was written.")
            raise TenableCollectorError(str(exc)) from None
        try:
            written, run_landed = self._write(ctx, instance, credential)
        except BaseException as exc:
            # Whatever stopped the write (a refused lower layer, a layering defect, a failed submit), the scopes still
            # end from what actually landed, so the report says what was lost (req-tenable-layered-batches-4).
            _unlanded(instance, f"the run stopped before this repository's batch landed ({type(exc).__name__})")
            _report_scopes(ctx, instance.console, instance.in_scope, instance.read, instance.not_read, instance.partial, instance.drifted)
            raise
        _report_scopes(ctx, instance.console, instance.in_scope, instance.read, instance.not_read, instance.partial, instance.drifted)
        summary = f"{instance.summary}; {written}"
        ctx.report.set_summary(summary)
        if not run_landed:
            # The run node is what the next run compares its view against (req-tenable-run-report): without it this
            # run is not one a later run can build on, so it fails rather than finish as if it had landed.
            raise TenableCollectorError(f"{credential.qualified}: the run batch was rejected; {written}")
        ctx.report.info(_SITE_RUN_FINISHED, "RUN_FINISHED", summary)

    def _write(self, ctx: CollectionContext, instance: _Instance, credential: Credential) -> tuple[str, bool]:
        """Submit the run as layered batches, lowest dependency first (req-tenable-layered-batches, tenable Q83).

        A rejected inventory or reference batch stops the run, since every later batch points at it. A rejected
        findings batch loses its hosts only: their resolution and neutral findings ride in the same batch, so
        nothing is resolved for them. A repository loses all its host batches or some: its scope then fails or is
        partial (tenable Q83c, req-tenable-layered-batches-5). Returns what was written, for the summary, and
        whether the run batch landed.
        """
        instance.landed = set()
        planned = layers.partition(
            instance.nodes, instance.edges, instance.claims, _key_fields, _inventory_types(),
            max_hosts=credential.batch_max_hosts, ref_host=instance.ref_host,
        )
        # The layers now hold every envelope; drop the run-wide lists, and each layer once it is submitted, so the
        # documents and the importer's working set are one batch at a time. The read itself stays in memory.
        instance.nodes, instance.edges, instance.claims, instance.ref_host = [], [], [], {}
        instance.planned = {}
        for layer in planned:
            if layer.name == layers.FINDINGS:
                instance.planned.setdefault(str(layer.repository_id), set()).add(layer.slot)
        refused: dict[str, int] = {}
        landed = 0
        run_landed = False
        for layer in planned:
            document = self._document(layer.nodes, layer.edges, layer.claims, [f"{instance.summary} ({layer.label})"], layer.label)
            result = ctx.submit_grift(document, on_rejection="return")
            del document
            layer.nodes, layer.edges, layer.claims = [], [], []
            if not result.errors:
                instance.landed.add(layer.slot)
                landed += 1
                run_landed = run_landed or layer.name == layers.RUN_LAYER
                continue
            first = "; ".join(f"{e.code}: {str(getattr(e, 'message', e))[:300]}" for e in result.errors[:3])
            ctx.report.error(_SITE_BATCH_REJECTED, "GRIFT_BATCH_REJECTED", f"{credential.qualified}: the {layer.label} batch was rejected with {len(result.errors)} error(s); nothing in it landed. {first}", message_data={"credential": credential.qualified, "layer": layer.name, "repository": layer.repository_id, "part": layer.part, "error_count": len(result.errors)})
            if layer.name == layers.FINDINGS and layer.repository_id is not None:
                refused[layer.repository_id] = refused.get(layer.repository_id, 0) + 1
                continue
            if layer.name == layers.RUN_LAYER:
                instance.not_read.append({"scope": "run", "reason": "the run node's batch was rejected"})
                continue
            message = f"{credential.qualified}: the {layer.label} batch was rejected; the batches after it point at it, so nothing more was written"
            _unlanded(instance, f"the {layer.label} batch was rejected")
            ctx.report.set_summary(message)
            raise TenableCollectorError(message)
        _unlanded(instance, "its findings batch was rejected")
        if refused:
            ctx.report.count("host_batches_rejected", sum(refused.values()))
        detail = "; ".join(f"repository {r}: {n} of {len(instance.planned[r])} host batch(es) rejected" for r, n in sorted(refused.items(), key=lambda item: (len(item[0]), item[0])))
        return f"{landed} of {len(planned)} batch(es) landed" + (f"; {detail}" if detail else ""), run_landed

    def _collect(self, ctx: CollectionContext, credential: Credential, applied: scope_module.Scope, tag: str, armed: bool) -> _Instance:
        instance_key = credential.instance_key
        # The run node is run-minted: core stamps its tap_run_id with the collection job's id on the run's import
        # path (req-tap-cares-run-id-11), and the collector never sends it, so core is the one source of the run's id.
        # A reader reaches the job, its report and its configuration from the node without an edge
        # (req-tenable-run-report-3). The id here only names the node.
        run_id = str(self.config.collection_job_entity_id)
        started = datetime.now(UTC)
        out = _Instance(facts=facts_module.Facts(credential.network_name))
        warnings: list[str] = []
        counters: dict[str, int] = {}
        read: list[str] = []
        not_read: list[dict[str, str]] = []
        center_ref, run_ref = f"{tag}:center", f"{tag}:run"
        # A run reads one console, so its scope needs no identifier. The envelope key is a string value of an
        # envelope, which core's sanitizer masks wherever it appears (req-tap-cares-run-report-6).
        console = Scope(CONSOLE, CONSOLE_KEY)
        client = SecurityCenterClient(credential, transport=self.TRANSPORT)
        admin = SecurityCenterClient(credential, role=ADMIN, transport=self.TRANSPORT) if credential.admin is not None else None
        self._details = _DetailReader(lambda: SecurityCenterClient(credential, transport=self.TRANSPORT), credential.detail_concurrency)
        try:
            try:
                probed = _bounded(lambda: probe_module.run(client, credential, now=time.time()), "probe")
            except probe_module.ProbeError as exc:
                ctx.report.declare_scopes([console])
                ctx.report.scope_done(console, "failed", reason="probe_failed")
                raise _InstanceSkipped(f"{credential.qualified}: {exc}; nothing was written") from None
            except (CeilingExceeded, TransportError) as exc:
                ctx.report.declare_scopes([console])
                ctx.report.scope_done(console, "failed", reason="probe_failed")
                raise _InstanceSkipped(f"{credential.qualified}: the probe did not complete ({type(exc).__name__}); nothing was written") from None
            scoped = set(applied.options.get("repository_ids") or ())
            in_scope = [r for r in probed.repositories if not scoped or r.id in scoped]
            ctx.report.declare_scopes([console, *(Scope(REPOSITORY, r.id) for r in in_scope)])
            warnings.extend(probed.warnings)
            for name, reason in probed.not_read.items():
                not_read.append({"scope": f"probe:{name}", "reason": reason})
            view = _credential(probed)
            visible = sorted(r.id for r in probed.repositories)
            stored_console = store.console(instance_key)
            identity_changes = _identity_changes(stored_console, credential.api_root)
            # ID6: the install UUID is confirmed with core, which refuses a changed one (the run ends misconfigured
            # before any batch) until an operator runs acknowledge_instance_id. A probe that reported none confirms
            # nothing; core keeps its last record.
            if probed.install_uuid is not None:
                ctx.confirm_instance(probed.install_uuid)
            # A run whose probe did not report the uuid keeps the last one reported, so the comparison baseline
            # survives it and a different installation is still warned on the next run that reports one.
            install_uuid = probed.install_uuid if probed.install_uuid is not None else getattr(stored_console, "install_uuid", None)
            seen = {"credential": view, "repositories_visible": visible}
            configuration = str(self.config.run_configuration_entity_id)
            if _view_changed(stored_console, configuration, seen):
                warnings.append("CREDENTIAL_VIEW_CHANGED")
            out.credential_views = {**((stored_console.credential_views or {}) if stored_console is not None else {}), configuration: seen}
            # Identity drift (owner rulings IR4, ID3 and ID5, 2026-12-07): a changed address or credential view holds this
            # run's standing scope. It resolves nothing by absence, withdraws no inventory, sends every edge claim as
            # partial and ends the console partial (identity_drift); everything read is still written. Both compare
            # against the console node, which this run updates, so the hold lasts one run.
            out.drifted = bool(identity_changes) or "CREDENTIAL_VIEW_CHANGED" in warnings
            unknown = sum(1 for r in probed.repositories if r.treatment == "unknown_format")
            if unknown:
                counters["unknown_format"] = unknown
            for entry in inventory.entries():
                self._inventory(ctx, entry, credential, client, admin, probed, instance_key, center_ref, tag, out, read, not_read, warnings, counters)
            self._results(credential, client, probed, applied, instance_key, tag, out, read, not_read, warnings, counters, view_changed=out.drifted)
        finally:
            self._details.close()
            client.close()
            if admin is not None:
                admin.close()

        _drop_dangling(out, not_read)
        out.console, out.in_scope, out.read, out.not_read = console, in_scope, read, not_read
        dims = _dimensions(TenableSecurityCenter, instance_key)
        out.nodes.insert(0, inventory.envelope(center_ref, TenableSecurityCenter.ENTITY_TYPE, instance_key, {"instance_key": instance_key, "platform": "security_center", "reported_version": probed.version, "network_name": credential.network_name, "api_root": credential.api_root, "install_uuid": install_uuid, "credential_views": out.credential_views or None}, dims))
        for code, message in identity_changes:
            # tenable-tap#53: the name is the key, so the collector cannot tell another address of one console from two
            # consoles given one name; it says so, and blocks resolution by absence for this run (IR4).
            ctx.report.warn(_SITE_INSTANCE_CHANGED, code, f"{credential.qualified}: {message}", message_data={"credential": credential.qualified})
        for disposition in applied.declared_not_sent():
            # req-tenable-scope-10: a rule declared server_side that could not go to Security Center is still applied
            # client-side, and the run says so per rule, naming the option and position, never a value.
            ctx.report.warn(
                _SITE_IP_NOT_SENT,
                "SCOPE_IP_RULE_NOT_SENT",
                f"{credential.qualified}: scope.{disposition['option']} rule {disposition['rule']} declares server_side but was applied client-side only ({disposition['reason']})",
                message_data={"credential": credential.qualified, "option": disposition["option"], "rule": disposition["rule"], "reason": disposition["reason"]},
            )
        for code in sorted(set(warnings)):
            ctx.report.warn(_SITE_WARNING, code, f"{credential.qualified}: {code}", message_data={"credential": credential.qualified})
        for entity_type, name, stored, length in sorted(out.cut):
            # Owner ruling 2026-12-03: a key value too long for its column is cut with a digest, stored, named in the
            # node's truncated_fields and warned here, so it can be traced to the record Security Center returned.
            ctx.report.warn(
                _SITE_KEY_CUT,
                "KEY_VALUE_CUT",
                f"{credential.qualified}: {entity_type}.{name} was {length} characters; stored as {stored}",
                message_data={"credential": credential.qualified, "entity_type": entity_type, "field": name, "stored": stored, "length": length},
            )
        if out.cut:
            counters["key_values_cut"] = len(out.cut)
        for miss in sorted(out.foreign):
            # Owner ruling 2026-12-04 (Q91a): a value another plugin's column cannot hold is never dropped quietly.
            ctx.report.warn(
                _SITE_FOREIGN,
                "FOREIGN_VALUE_TOO_LONG",
                f"{credential.qualified}: a value of {miss.length} characters for {miss.entity_type}.{miss.field} (at most {miss.bound}) was {miss.action}",
                message_data={"credential": credential.qualified, "entity_type": miss.entity_type, "field": miss.field, "length": miss.length, "bound": miss.bound, "action": miss.action, "sha256_head": miss.digest},
            )
        if out.foreign:
            counters["foreign_values_too_long"] = len(out.foreign)
        if out.observations_over_ceiling:
            counters["package_observations_over_ceiling"] = out.observations_over_ceiling
        if out.host_commands_failed:
            counters["parser_failed_host_commands"] = out.host_commands_failed
        if out.packages_without_distro:
            counters["packages_without_distro"] = out.packages_without_distro
        for source, count in sorted(out.package_list_sources.items()):
            counters[f"package_lists_distro_from_{source}"] = count
        if out.package_distro_disagreements:
            counters["package_distro_disagreements"] = out.package_distro_disagreements
        if out.os_conflicts:
            counters["os_identification_conflicts"] = out.os_conflicts
        if out.os_version_unread:
            counters["os_version_unread"] = out.os_version_unread
        if out.package_lines_not_read is not None:
            # Recorded whenever a line-counting parser ran, zero included: a line it cannot read is never dropped silently (Q278a).
            counters["package_lines_not_read"] = out.package_lines_not_read
        for name, value in sorted(counters.items()):
            ctx.report.count(name, value)
        ctx.report.extension(SCOPE_DROPPED_EXTENSION, schema_version=SCOPE_DROPPED_VERSION, data=scope_dropped(applied, out))
        ctx.report.extension(PLUGINS_NOT_READ_EXTENSION, schema_version=PLUGINS_NOT_READ_VERSION, data={"plugins": out.plugins_not_read})
        run_fields = {
            "instance_key": instance_key,
            "started_at": started.isoformat(),
            "finished_at": datetime.now(UTC).isoformat(),
            "reported_version": probed.version,
            # The model spells the verdict with an underscore (documented_only); compat uses a hyphen.
            "version_verdict": probed.verdict.replace("-", "_"),
            "credential": view,
            "repositories_visible": visible,
            "feed": {"entries": probed.feed, "stale": probed.feed_stale},
            "applied_filter": applied.record(),
            "incremental": applied.incremental,
            "reconcile_armed": armed,
        }
        out.nodes.insert(1, inventory.envelope(run_ref, TenableScanRun.ENTITY_TYPE, f"run {run_id}", run_fields, _dimensions(TenableScanRun, instance_key)))
        out.summary = f"{credential.qualified}: {len(read)} read, {len(not_read)} not read, {len(out.nodes) - 2} node(s)"
        return out

    def _inventory(
        self,
        ctx: CollectionContext,
        entry: inventory.Entry,
        credential: Credential,
        client: SecurityCenterClient,
        admin: SecurityCenterClient | None,
        probed: probe_module.Probe,
        instance_key: str,
        center_ref: str,
        tag: str,
        out: _Instance,
        read: list[str],
        not_read: list[dict[str, str]],
        warnings: list[str],
        counters: dict[str, int],
    ) -> None:
        # A read is complete only when the credential can see the whole list; the main credential's view of
        # scanners and zones is an organisation's narrowed view, so it adds and updates but withdraws nothing.
        complete = entry.read_by != "admin_or_main" or admin is not None
        malformed = 0
        if entry.read_by == "probe":
            records: list[dict[str, Any]] | None = [r.fields for r in probed.repositories]
        else:
            reader = admin if (entry.read_by == "admin_or_main" and admin is not None) else client
            params = self._window(credential) if entry.window else None
            try:
                reply = _bounded(lambda: reader.get(entry.operation, params=params), entry.id)
            except (ReadFailed, CeilingExceeded) as exc:
                refused = isinstance(exc, ReadFailed) and exc.refused
                reason = "refused (not visible to this credential)" if refused else str(exc).split(": ", 1)[-1]
                if entry.read_by == "admin_or_main" and refused:
                    # A list this credential is refused is the narrowed view at its narrowest: complete for what the
                    # credential may see, warned and withdrawing nothing, so it does not end the console partial
                    # (owner ruling Q89, TENABLE-5 D1; req-tap-cares-run-conclusion-6). Any other failure is a gap.
                    not_read.append({"scope": f"inventory:{entry.id}:complete", "reason": f"{reason}; nothing was withdrawn"})
                else:
                    not_read.append({"scope": f"inventory:{entry.id}", "reason": reason})
                if entry.read_by == "admin_or_main":
                    warnings.append("INVENTORY_NOT_VISIBLE")
                ctx.report.warn(_SITE_NOT_READ, "INVENTORY_NOT_READ", f"{credential.qualified}: {entry.id} was not read ({reason}); nothing of it was withdrawn.")
                return
            records, malformed = inventory.records_of_counted(reply.response)
            if malformed:
                # An entry that is not an object, or has no id, cannot be staged; it also cannot be told apart from a
                # record that is gone, so it blocks withdrawal like an unkeyed one (AI review on #25).
                counters["entries_not_stored"] = counters.get("entries_not_stored", 0) + malformed
            if records is None:
                not_read.append({"scope": f"inventory:{entry.id}", "reason": "the response was not a list"})
                return
        if not complete:
            warnings.append("INVENTORY_NOT_VISIBLE")
            not_read.append({"scope": f"inventory:{entry.id}:complete", "reason": "read with the main credential's narrowed view; nothing was withdrawn"})
        dims = _dimensions(_model(entry.entity_type), instance_key)
        staged = inventory.stage(entry, records, instance_key=instance_key, center_ref=center_ref, dimensions=dims, tag=tag)
        if staged.unkeyed:
            counters["entries_not_stored"] = counters.get("entries_not_stored", 0) + staged.unkeyed
        if staged.off_type:
            counters["asset_list_members_off_type"] = counters.get("asset_list_members_off_type", 0) + staged.off_type
        out.nodes.extend(staged.nodes)
        out.edges.extend(staged.edges)
        out.cut.update(staged.cut)
        read.append(f"inventory:{entry.id}")
        if entry.withdrawable and complete and not staged.unkeyed and not malformed and not out.drifted:
            for number, row in enumerate(store.current_rows(entry.entity_type, instance_key, entry.constants)):
                if str(row[entry.key_field]) not in staged.ids:
                    out.nodes.append(inventory.withdrawn_node(entry, row, f"{tag}:{entry.id}:w{number}", dims))
        if entry.id == "scan_results":
            self._scanners_of_results(staged, instance_key, center_ref, tag, out, not_read, counters)
        if entry.id == "asset_lists":
            _operands_of_combinations(staged, out, counters)

    def _scanners_of_results(self, staged: inventory.Staged, instance_key: str, center_ref: str, tag: str, out: _Instance, not_read: list[dict[str, str]], counters: dict[str, int]) -> None:
        """Link each scan result to every scanner its detail record names (req-tenable-scan-result-4).

        A scanner the inventory did not return is written from the fields the detail carries; a detail read
        that fails leaves the result without scanner edges and is counted. A result Security Center still calls
        Completed that the grid already holds as Completed with a scanner edge is not read again: a finished
        scan's scanners do not change, and its stored edges are kept (tenable Q79c).
        """
        scanner_type = "tenable__tenable_scanner"
        known = {n["node"]["scanner_id"] for n in out.nodes if n["entity"]["entity_type"] == scanner_type and n["node"].get("scanner_kind") == "active"}
        status_of = {n["node"]["scan_result_id"]: n["node"].get("status") for n in staged.nodes}
        finished = store.finished_with_scanners(instance_key)
        pending = []
        for _entity_type, key, ref in list(staged.observed):
            result_id = key["scan_result_id"]
            if status_of.get(result_id) == "Completed" and result_id in finished:
                counters["scan_result_details_reused"] = counters.get("scan_result_details_reused", 0) + 1
                continue
            pending.append((result_id, ref))
        failed = 0
        replies = self._details.read("scan_result", (result_id for result_id, _ref in pending), "scan-result-detail")
        for (result_id, ref), reply in zip(pending, replies, strict=True):
            if isinstance(reply, (ReadFailed, CeilingExceeded)):
                failed += 1
                continue
            progress = reply.response.get("progress") if isinstance(reply.response, dict) else None
            scanners = progress.get("scanners") if isinstance(progress, dict) else None
            linked_scanners: set[str] = set()
            for number, scanner in enumerate(s for s in (scanners if isinstance(scanners, list) else []) if isinstance(s, dict)):
                scanner_id = inventory.as_returned(scanner.get("id"))
                # A scanner the progress lists twice ran the result once: one edge, or GRIFT refuses the batch.
                if not scanner_id or not scanner_id.isdigit() or scanner_id in linked_scanners:
                    continue
                linked_scanners.add(scanner_id)
                key_of = {"instance_key": instance_key, "scanner_kind": "active", "scanner_id": scanner_id}
                if scanner_id not in known and not store.exists(scanner_type, key_of):
                    scanner_ref = f"{ref}:scanner:{number}"
                    fields = {**key_of, "name": inventory.as_returned(scanner.get("name")), "state": inventory.CURRENT}
                    out.nodes.append(inventory.envelope(scanner_ref, scanner_type, fields["name"] or f"scanner {scanner_id}", fields, {**_model(scanner_type).DEFAULT_DIMENSIONS, "tenable.instance": instance_key}))
                    out.edges.append(inventory.edge_between(f"{scanner_ref}:managed", "MANAGED_BY_SECURITY_CENTER__tenable", scanner_ref, center_ref))
                    known.add(scanner_id)
                out.edges.append(inventory.edge_to_key(f"{ref}:ran:{number}", "RUN_BY_SCANNER__tenable", ref, scanner_type, key_of))
        if failed:
            not_read.append({"scope": "inventory:scan_results:detail", "reason": f"{failed} scan result detail read(s) failed; those results have no scanner edges"})

    def _results(
        self,
        credential: Credential,
        client: SecurityCenterClient,
        probed: probe_module.Probe,
        applied: scope_module.Scope,
        instance_key: str,
        tag: str,
        out: _Instance,
        read: list[str],
        not_read: list[dict[str, str]],
        warnings: list[str],
        counters: dict[str, int],
        *,
        view_changed: bool,
    ) -> None:
        """Findings, observed hosts and plugins from both views of each readable repository, then resolution."""
        scoped = set(applied.options.get("repository_ids") or ())
        repositories = [r for r in probed.repositories if r.treatment == "read" and (not scoped or r.id in scoped)]
        walks: dict[tuple[str, str], results.Walk] = {}
        for repository in repositories:
            for view in (results.CUMULATIVE, results.PATCHED):
                done = results.walk(client, repository.id, view, applied, probed.version, _bounded)
                walks[(repository.id, view)] = done
                scope_name = f"repository:{repository.id}:{view}"
                if done.complete:
                    read.append(scope_name)
                else:
                    not_read.append({"scope": scope_name, "reason": done.reason or "not read"})
                if done.truncated:
                    counters["possibly_truncated"] = counters.get("possibly_truncated", 0) + 1
        every = [r for w in walks.values() for r in w.records]
        plugins = self._plugins(every, instance_key, tag, out, counters)
        if applied.group_rules():
            applied = self._resolve_groups(applied, walks, instance_key, out, warnings, counters)
        hosts: dict[str, str] = {}
        for repository in repositories:
            self._repository(repository, walks, plugins, hosts, applied, instance_key, tag, out, not_read, warnings, counters, view_changed=view_changed)
        self._stage_facts(out, counters)

    @staticmethod
    def _stage_facts(out: _Instance, counters: dict[str, int]) -> None:
        """Create the address and port facts the grid does not hold, once per run, and count the refused (req-tenable-shared-facts-2, -3)."""
        facts = out.facts
        if facts is None:
            return
        held_addresses = store.addresses_held(set(facts.addresses))
        held_ports = store.ports_held(set(facts.ports))
        out.nodes.extend(facts.nodes(held_addresses, held_ports))
        for network, address in held_addresses:
            out.held.add(_ident(facts_module.IP_ADDRESS, {facts_module.NETWORK_ENTRY: network, "address": address}))
        for network, address, transport, port in held_ports:
            out.held.add(_ident(facts_module.PORT, {facts_module.NETWORK_ENTRY: network, "address": address, "transport": transport, "port_number": port}))
        if facts.refused:
            counters["facts_refused"] = counters.get("facts_refused", 0) + len(facts.refused)

    def _resolve_groups(
        self, applied: scope_module.Scope, walks: dict[tuple[str, str], results.Walk], instance_key: str, out: _Instance, warnings: list[str], counters: dict[str, int]
    ) -> scope_module.Scope:
        """Each host-group rule as the observed-host keys that track a member, by host identity (req-tenable-scope-12).

        An observed host tracks the computing_core host its current 90191 or 90427 result in this read proves (the cumulative view
        holds current results only; read before the scope is applied, so an excluded host is still placed). A stored
        ``TRACKS_HOST__tenable`` edge is not used: an excluded host's newer proof is not written, so a stored link can be
        stale and would let a member through on a later run (AI review on #65, Grok). It is used the other way only: on
        ``exclude_hosts``, a host this read does not place whose stored link names a member is also left out, so a member
        absent from the read keeps its stored findings instead of having them resolved by absence (AI review on #65,
        round 2). A member no observed host on this console tracks in this read is unlinked:

        - on ``hosts``, the run warns ``SCOPE_GROUP_MEMBER_UNLINKED`` and counts it;
        - on ``exclude_hosts``, it refuses the run, writing nothing, when the read also holds a host whose instance id is
          unproven, since that host could be the member; otherwise it warns and counts (owner ruling Q66 "refine",
          2026-12-12). A member with no host in the read has no records to leak.
        """
        proven: dict[str, set[str]] = {}
        read_hosts: set[str] = set()
        excluded = {fit_key(plugin_id, KEY_MAX) for plugin_id in applied.exclude_plugin_ids}
        for (_repository, view), walk in walks.items():
            for record in walk.records:
                try:
                    keyed = results.key_record(record, instance_key)
                except UnkeyableError:
                    continue
                fields = keyed.fields
                if fields["plugin_id"] in excluded:
                    continue
                read_hosts.add(fields["host_key"])
                if view == results.CUMULATIVE and fields["plugin_id"] in scope_module.INSTANCE_PLUGIN_IDS:
                    # A cut output is a prefix and proves nothing, as in the per-finding parse (req-tenable-findings-10).
                    copy = dict(fields)
                    results.cut_text(copy)
                    if "plugin_text" in copy["truncated_fields"]:
                        continue
                    parsed = parsers.parse(copy, None, None)
                    proven.setdefault(fields["host_key"], set()).update(o.instance_id for o in parsed.instances)
        in_run = {host_key: next(iter(ids)) for host_key, ids in proven.items() if len(ids) == 1}
        by_instance = store.ec2_host_entities(set(in_run.values()))
        tracks = {host_key: by_instance[instance_id] for host_key, instance_id in in_run.items() if instance_id in by_instance}
        # A host with two ids in this read proves neither (req-tenable-observed-host-2), so it is unproven too.
        unproven = read_hosts - set(in_run)
        stored = store.tracked_hosts(instance_key) if any(option == "exclude_hosts" for option, _n, _r in applied.group_rules()) else {}
        members: dict[tuple[str, int], frozenset[str]] = {}
        resolvable: dict[tuple[str, int], frozenset[str]] = {}
        for option, number, _rule in applied.group_rules():
            hosts_of_members = self._group_hosts[(option, number)]
            linked = frozenset(host_key for host_key, host in tracks.items() if host in hosts_of_members)
            unlinked = hosts_of_members - {tracks[host_key] for host_key in linked}
            # Fail closed on exclude: a stored link to a member keeps a host this read does not place out of the write and
            # out of resolution by absence; it never admits a host the read proves to be elsewhere. A host whose read is
            # contradictory (two ids) is not placed, so its stored link still keeps it out (AI review on #65, round 3).
            kept_out = frozenset(host_key for host_key, host in stored.items() if host in hosts_of_members and host_key not in in_run) if option == "exclude_hosts" else frozenset()
            members[(option, number)] = linked | kept_out
            out.groups[(option, number)] = {"members": len(hosts_of_members), "hosts_linked": len(linked), "members_unlinked": len(unlinked), "hosts_unproven": len(unproven)}
            if not unlinked:
                continue
            if option == "exclude_hosts":
                # A stored host this read does not prove (a historical host never linked, or one absent from the read)
                # could be an unlinked member: only hosts this read proves may resolve by absence (follow-up to #65).
                resolvable[(option, number)] = frozenset(in_run)
            if option == "exclude_hosts" and unproven:
                raise _InstanceSkipped(
                    f"scope.exclude_hosts rule {number}: {len(unlinked)} host group member(s) are linked to no observed host on this console, "
                    f"and {len(unproven)} host(s) in the read have no proven EC2 instance id, so a member could be written; nothing was written "
                    "(SCOPE_GROUP_MEMBER_UNLINKED, req-tenable-scope-12)"
                )
            warnings.append("SCOPE_GROUP_MEMBER_UNLINKED")
            counters["scope_group_members_unlinked"] = counters.get("scope_group_members_unlinked", 0) + len(unlinked)
        return applied.with_members(members, resolvable)

    def _plugins(self, records: list[dict[str, Any]], instance_key: str, tag: str, out: _Instance, counters: dict[str, int]) -> dict[str, results.PluginSeen]:
        """One plugin node per distinct plugin id the run saw, and the vulnerability records their CVEs name (req-tenable-plugin, req-tenable-neutral-4, -5)."""
        cves = results.distinct_cves(records)
        names = {inventory.as_returned(r.get("pluginID")): inventory.as_returned(r.get("pluginName")) for r in records}
        out_map: dict[str, results.PluginSeen] = {}
        scores: dict[str, dict[str, Any] | None] = {}
        dims = _dimensions(_model(results.PLUGIN), instance_key)
        plugin_ids = sorted((p for p in names if p and p.isdigit()), key=int)
        replies = self._details.read("plugin", plugin_ids, "plugin")
        for number, (plugin_id, reply) in enumerate(zip(plugin_ids, replies, strict=True)):
            response, cause, detail, invalid = _plugin_read(reply)
            if invalid:
                counters["plugin_fields_invalid"] = counters.get("plugin_fields_invalid", 0) + 1
            if response is None:
                # Each unread plugin is named with its cause on the run report, and counted by cause (req-tenable-plugin-9).
                counters["plugins_not_read"] = counters.get("plugins_not_read", 0) + 1
                counters[_CAUSE_COUNTERS[cause]] = counters.get(_CAUSE_COUNTERS[cause], 0) + 1
                out.plugins_not_read.append({"plugin_id": plugin_id, "cause": cause, "detail": detail})
            seen = cves.get(plugin_id, Counter())
            disagreed = len(seen) > 1
            if disagreed:
                counters["cve_disagreements"] = counters.get("cve_disagreements", 0) + 1
            # Every variant's CVEs, not the majority's: a host-specific CVE set must not vanish (AI review on #25).
            cve = results.cve_union(seen)
            fields = results.plugin_fields(response, instance_key, plugin_id, cve, names.get(plugin_id), cause, detail, invalid)
            # The plugin is keyed as its results are: an id past the column is cut the same way, named and warned.
            key_id = fit_key(plugin_id, KEY_MAX)
            if key_id != plugin_id:
                fields.update(plugin_id=key_id, truncated_fields=[*(fields.get("truncated_fields") or ()), "plugin_id"])
                out.cut.add((results.PLUGIN, "plugin_id", key_id, len(plugin_id)))
            ref = f"{tag}:plugin:{number}"
            out.nodes.append(inventory.envelope(ref, results.PLUGIN, fields.get("name") or f"plugin {plugin_id}", fields, dims))
            family = inventory.as_returned(inventory.lookup(response, "family.id")) if isinstance(response, dict) else None
            if family and family.isdigit():
                out.edges.append(inventory.edge_to_key(f"{ref}:family", "IN_PLUGIN_FAMILY__tenable", ref, "tenable__tenable_plugin_family", {"instance_key": instance_key, "family_id": fit_key(family, KEY_MAX)}))
            ids = tuple(results.cve_ids(cve))
            for index, cve_id in enumerate(c for c in ids if neutral.usable(c, out.foreign)):
                out.edges.append(inventory.edge_to_key(f"{ref}:cve:{index}", "ABOUT_VULNERABILITY__tenable", ref, neutral.VULNERABILITY, {"vuln_id": cve_id}))
                # The lowest plugin id with a score scores the record, so the choice does not depend on read order.
                if scores.get(cve_id) is None:
                    scores[cve_id] = neutral.score(fields, out.foreign)
            family_name = inventory.as_returned(inventory.lookup(response, "family.name")) if isinstance(response, dict) else None
            out_map[key_id] = results.PluginSeen(ref, fields.get("plugin_type"), ids, fields.get("cpe"), family_name, disagreed)
        out.nodes.extend(neutral.vulnerability_nodes(scores, store.vulnerabilities(set(scores)), tag))
        return out_map

    def _repository(
        self,
        repository: probe_module.Repository,
        walks: dict[tuple[str, str], results.Walk],
        plugins: dict[str, results.PluginSeen],
        hosts: dict[str, str],
        applied: scope_module.Scope,
        instance_key: str,
        tag: str,
        out: _Instance,
        not_read: list[dict[str, str]],
        warnings: list[str],
        counters: dict[str, int],
        *,
        view_changed: bool,
    ) -> None:
        """Findings and compliance results of one repository, their hosts, resolution and the neutral findings."""
        cumulative, patched = walks[(repository.id, results.CUMULATIVE)], walks[(repository.id, results.PATCHED)]
        host_dims = _dimensions(_model(results.HOST), instance_key)
        seen: dict[tuple[str, str], dict[str, Any]] = {}
        lists: Counter[str] = Counter()
        unkeyable = 0
        repo_fields = {"active_vulns_lifetime": inventory.as_returned(repository.fields.get("activeVulnsLifetime")), "passive_vulns_lifetime": inventory.as_returned(repository.fields.get("passiveVulnsLifetime"))}
        excluded = {fit_key(plugin_id, KEY_MAX) for plugin_id in applied.exclude_plugin_ids}
        for view, done in ((results.CUMULATIVE, cumulative), (results.PATCHED, patched)):
            for record in done.records:
                try:
                    keyed = results.key_record(record, instance_key)
                except UnkeyableError:
                    unkeyable += 1
                    continue
                fields = keyed.fields
                # The exclusion names the id as Security Center returns it; a long one is held cut, so compare cut forms.
                if fields["plugin_id"] in excluded:
                    out.plugin_records_dropped += 1
                    continue
                # The host selector keeps only the hosts it names and leaves out those exclude_hosts names; the rest were
                # read and are not written (req-tenable-scope-8, -11). Each is counted against the rule that left it out (-13).
                dropped_by = applied.dropped_by(keyed.host_fields)
                if dropped_by is not None:
                    hosts_left, records_left = out.scope_dropped.setdefault(dropped_by, (set(), [0]))
                    hosts_left.add(keyed.host_fields["host_key"])
                    records_left[0] += 1
                    continue
                plugin = plugins.get(fields["plugin_id"])
                entity_type = results.COMPLIANCE if results.is_compliance(record, plugin.plugin_type if plugin else None) else results.FINDING
                out.cut.update((entity_type, name, fields[name], length) for name, length in keyed.cut)
                key = (entity_type, fields["assertion_key"])
                if key in seen:
                    # Twice in one view is a duplicate (req-tenable-scanner-run-5); in both views the current
                    # read wins, because it was seen first (req-tenable-mitigation-3).
                    if seen[key]["_view"] == view:
                        counters["duplicate_assertions"] = counters.get("duplicate_assertions", 0) + 1
                    continue
                lists[keyed.uniqueness] += 1
                if entity_type == results.COMPLIANCE:
                    results.as_compliance(fields)
                if results.cut_text(fields):
                    counters["fields_truncated"] = counters.get("fields_truncated", 0) + 1
                fields["observation_path"] = results.observation_path(plugin.plugin_type if plugin else None, repository.data_format)
                if view == results.CUMULATIVE:
                    fields.update(state="current", resolution_source=None)
                else:
                    # Tenable's positive statement, honoured in any run, filtered or not (req-tenable-mitigation-2, -5).
                    fields.update(state="resolved", resolution_source="tenable_mitigated")
                fields["_view"] = view
                seen[key] = fields
                if fields["host_key"] not in hosts:
                    host_ref = f"{tag}:host:{len(hosts)}"
                    hosts[fields["host_key"]] = host_ref
                    out.nodes.append(inventory.envelope(host_ref, results.HOST, neutral.label(fields), keyed.host_fields, host_dims))
                    out.edges.append(inventory.edge_to_key(f"{host_ref}:repo", "RECORDED_IN_REPOSITORY__tenable", host_ref, "tenable__tenable_repository", {"instance_key": instance_key, "repository_id": repository.id}))
                    self._observed_at(host_ref, keyed.host_fields, instance_key, out)
        current: list[tuple[str, dict[str, Any], list[dict[str, str]]]] = []
        # Each host's operating system before any package list is keyed: a list takes its distribution from it (#101).
        host_os = self._host_os(seen, plugins, hosts, instance_key, out)
        proven: dict[str, set[str]] = {}
        #: Each observed host's facts from its current results, by field, as the JSON of each value seen (tenable-tap#120).
        host_facts: dict[str, dict[str, set[str]]] = {}
        #: Each observed host's packages from a current, parsed full package list (plugin 22869), for INSTALLS_PACKAGE.
        inventories: dict[str, list[dict[str, str]]] = {}
        for number, ((entity_type, _key), fields) in enumerate(seen.items()):
            fields.pop("_view")
            kind = "finding" if entity_type == results.FINDING else "compliance"
            ref = f"{tag}:{kind}:{repository.id}:{number}"
            linked: list[dict[str, str]] = []
            if entity_type == results.FINDING:
                linked = self._parse(
                    fields, plugins.get(fields["plugin_id"]), ref, hosts, instance_key, tag, out, proven, host_os.get(fields["host_key"]), host_facts
                )
                if fields["plugin_id"] in software_enumeration.PLUGIN_IDS and fields["state"] == "current" and fields["parse_state"] == parsers.PARSED:
                    inventories.setdefault(fields["host_key"], []).extend(linked)
            counters[fields["parse_state"]] = counters.get(fields["parse_state"], 0) + 1
            name = f"{fields['plugin_id']} on {neutral.label(fields)}:{fields['port']}"
            out.nodes.append(inventory.envelope(ref, entity_type, name, fields, _dimensions(_model(entity_type), instance_key)))
            plugin = plugins.get(fields["plugin_id"])
            if plugin is not None:
                out.edges.append(inventory.edge_between(f"{ref}:plugin", "ABOUT_PLUGIN__tenable", ref, plugin.ref))
            out.edges.append(inventory.edge_between(f"{ref}:host", "ABOUT_HOST__tenable", ref, hosts[fields["host_key"]]))
            if entity_type == results.FINDING:
                self._about_facts(ref, fields, instance_key, out)
            if entity_type == results.FINDING and fields["state"] == "current":
                current.append((ref, fields, linked))
        self._track_hosts(proven, hosts, instance_key, out, counters)
        self._installs(inventories, instance_key, out)
        self._runs_os(host_os, instance_key, out)
        if unkeyable:
            counters["entries_not_stored"] = counters.get("entries_not_stored", 0) + unkeyable
        # One list is the repository's list. Several in one read mean identity is changing under this run: nothing is
        # resolved by absence and the stored list is kept, so the next run compares against it (AI review on #25).
        # Lists are compared as the sets of names they hold, so a reordered or repeated list is the same list (-12).
        mixed = len({tuple(uniqueness_names(text)) for text in lists}) > 1
        current_list = lists.most_common(1)[0][0] if lists and not mixed else None
        if current_list is not None:
            self._set_repository_uniqueness(out, repository.id, current_list)
        before = store.repository_uniqueness(instance_key, repository.id)
        uniqueness_changed = mixed or (before is not None and current_list is not None and before != current_list)
        if uniqueness_changed:
            warnings.append("HOST_UNIQUENESS_CHANGED")
        # A plugin whose findings disagree on their CVEs leaves which host has which CVE unknown (req-tenable-plugin-7).
        disagreement = any(plugins[f["plugin_id"]].disagreed for (_t, _k), f in seen.items() if f["plugin_id"] in plugins)
        cves_of = {pid: list(p.cves) for pid, p in plugins.items()}
        open_ = neutral.exposures(current, cves_of)
        resolving = cumulative.complete and patched.complete and not unkeyable and not applied.incremental and not view_changed and not uniqueness_changed and not disagreement
        # Facts hold while a current result states them: a read that can conclude by absence clears what it no longer
        # states for the hosts it saw; one that cannot keeps their last values (AI review on #130, round 2).
        seen_hosts = {fields["host_key"] for fields in seen.values()}
        self._host_facts(host_facts, hosts, instance_key, out, counters, seen_hosts=seen_hosts, complete=resolving and not out.drifted)
        if not resolving:
            if cumulative.complete and patched.complete:
                why = (
                    "incremental filter" if applied.incremental
                    else "the credential's view changed" if view_changed
                    else "the read mixed host uniqueness lists" if mixed
                    else "the host uniqueness list changed" if uniqueness_changed
                    else "a plugin's findings disagree on their CVEs" if disagreement
                    else "entries could not be stored"
                )
                not_read.append({"scope": f"resolution:repository:{repository.id}", "reason": f"nothing resolved by absence: {why}"})
            neutral.emit(out, instance_key, tag, repository.id, open_, {}, hosts, claims=False, found_on=self._found_on(open_, instance_key, out))
            return
        now = results.now()
        stored_findings: list[dict[str, Any]] = []
        for entity_type in (results.FINDING, results.COMPLIANCE):
            dims = _dimensions(_model(entity_type), instance_key)
            for number, row in enumerate(store.current_findings(instance_key, repository.id, entity_type)):
                if entity_type == results.FINDING:
                    stored_findings.append(row)
                if (entity_type, row["assertion_key"]) in seen or not applied.covers(row):
                    continue
                if current_list is not None and row["host_uniqueness"] != current_list:
                    source = "identity_changed"
                elif results.aged_out(row.get("last_seen"), results.lifetime_days(repo_fields, row.get("observation_path") or "network"), now):
                    source = "aged_out"
                else:
                    source = "not_reported"
                fields = {**row, "state": "resolved", "resolution_source": source}
                out.nodes.append(inventory.envelope(f"{tag}:resolved:{entity_type}:{repository.id}:{number}", entity_type, f"{row['plugin_id']} resolved", fields, dims))
        self._resolve_neutral(stored_findings, seen, open_, cves_of, applied, instance_key, tag, repository.id, out, hosts)

    def _parse(
        self,
        fields: dict[str, Any],
        plugin: results.PluginSeen | None,
        ref: str,
        hosts: dict[str, str],
        instance_key: str,
        tag: str,
        out: _Instance,
        proven: dict[str, set[str]] | None = None,
        host_os: dict[str, Any] | None = None,
        host_facts: dict[str, dict[str, set[str]]] | None = None,
    ) -> list[dict[str, str]]:
        """Parse one finding, link the packages its parser vouches for, and write the program it names.

        Returns the package keys this finding's FOUND_IN_PACKAGE edges reach. A package the grid does not hold
        is created with its key fields only (ruled 2026-11-19, Q62), once per run. A finding whose parser ran
        claims its FOUND_IN_PACKAGE edges, so an armed run retires one to a version the output no longer names
        (ruled 2026-11-19, Q63a); any other parse state claims nothing, and its last link stays.
        """
        if "plugin_text" in fields.get("truncated_fields", ()):
            # A cut output is a prefix: nothing parsed from it is vouched for, so no package, program or claim (-10).
            parsed = parsers.Parsed(parsers.PARSER_FAILED, None, [], None)
        else:
            parsed = parsers.parse(fields, plugin.cpe if plugin else None, plugin.family if plugin else None, host_os)
            stored = parsed.stored()
            if stored is not None and len(json.dumps(stored).encode("utf-8")) > FREE_TEXT_CEILING_BYTES:
                # Observations too large to store with their evidence would fail the finding's validation and refuse its
                # host's batch, whichever parser made them; a full 22869 inventory of some 13,000 packages is the one known
                # to reach it. It is a counted parser failure instead, the raw text kept and the parser's line count kept,
                # so nothing is dropped quietly and the batch lands (Q278a; AI review on #102).
                out.observations_over_ceiling += 1
                parsed = parsers.Parsed(parsers.PARSER_FAILED, None, [], parsed.version, lines_not_read=parsed.lines_not_read)
        fields.update(parse_state=parsed.state, parser_version=parsed.version, package_observations=parsed.stored())
        if parsed.cause == parsers.HostCommandsFailed.CAUSE:
            out.host_commands_failed += 1
        if parsed.lines_not_read is not None:
            out.package_lines_not_read = (out.package_lines_not_read or 0) + parsed.lines_not_read
        if parsed.state == parsers.PARSED and parsed.distro is not None:
            out.package_list_sources[parsed.distro.source] += 1
            if parsed.distro.disagreements:
                out.package_distro_disagreements += 1
        linked = []
        edged: set[tuple[tuple[str, str], ...]] = set()
        from tap_plugin.computing_core.package_identity import DISTRO_PURL_TYPES

        for index, observation in enumerate(parsed.packages or []):
            if observation.distro is None and observation.ecosystem in DISTRO_PURL_TYPES:
                # Read and stored, never keyed: a banner name more than one distribution prints, unconfirmed (tenable-tap#105).
                out.packages_without_distro += 1
            key = observation.package_key(out.foreign)
            if key is None:
                continue
            ident = tuple(sorted(key.items()))
            # Output naming one package twice is one link: a second edge would be the same relationship (GRIFT refuses).
            if ident in edged:
                continue
            edged.add(ident)
            if ident not in out.packages:
                out.packages[ident] = store.exists(neutral.PACKAGE, key)
                if not out.packages[ident]:
                    # The envelope name must be the package's own name field (GRIFT checks the projection).
                    out.nodes.append(inventory.envelope(f"{tag}:package:{len(out.packages)}", neutral.PACKAGE, key["name"], dict(key), dict(_model(neutral.PACKAGE).DEFAULT_DIMENSIONS)))
            out.edges.append(inventory.edge_to_key(f"{ref}:package:{index}", "FOUND_IN_PACKAGE__tenable", ref, neutral.PACKAGE, key))
            linked.append(key)
        if parsed.state == "parsed":
            anchor = {"entity_type": results.FINDING, "key": {"instance_key": instance_key, "assertion_key": fields["assertion_key"]}}
            # A drifted run's claims are partial: recorded, proposing no retirement (ID3).
            out.claims.append({"edge_type": "FOUND_IN_PACKAGE__tenable", "anchor": anchor, "direction": "outbound", "read": "partial" if out.drifted else "complete"})
        if parsed.instances and fields["state"] == "current" and proven is not None:
            # A current instance-metadata result proves the host's EC2 instance id; a mitigated one proves nothing now.
            proven.setdefault(fields["host_key"], set()).update(o.instance_id for o in parsed.instances)
        if fields["state"] == "current" and host_facts is not None:
            # Facts about the host come from current results only; the image id only beside a proven instance id (#120).
            facts = host_facts.setdefault(fields["host_key"], {})
            # A fact the output does not print (None) states nothing, so it neither sets nor contradicts one.
            for fact in parsed.facts:
                if fact.value is not None:
                    facts.setdefault(fact.name, set()).add(json.dumps(fact.value))
            for observation in parsed.instances:
                if observation.image_id is not None:
                    facts.setdefault("ec2_image_id", set()).add(json.dumps(observation.image_id))
        if parsed.services and fields["state"] == "current":
            service = parsed.services[0]
            program_key = {"instance_key": instance_key, "host_key": fields["host_key"], "transport": fields["protocol"], "port_number": fields["port"]}
            program_ref = f"{ref}:program"
            program = {**program_key, "service_name": service.service_name, "detecting_plugin_id": fields["plugin_id"], "evidence": service.evidence}
            # The program is keyed by the finding's port and protocol, so a cut there is named on the program too.
            program_cut = [ours for theirs, ours in (("protocol", "transport"), ("port", "port_number")) if theirs in (fields.get("truncated_fields") or ())]
            if program_cut:
                program["truncated_fields"] = program_cut
            name = f"{service.service_name} on {neutral.label(fields)}:{fields['port']}/{fields['protocol']}"
            out.nodes.append(inventory.envelope(program_ref, results.PROGRAM, name, program, _dimensions(_model(results.PROGRAM), instance_key)))
            out.edges.append(inventory.edge_between(f"{program_ref}:hosted", "HOSTS_PROGRAM__tenable", hosts[fields["host_key"]], program_ref))
            port = out.facts.port(fields.get("ip"), fields.get("protocol"), fields.get("port")) if out.facts else None
            if port is not None:
                out.edges.append(inventory.edge_to_key(f"{program_ref}:port", "OBSERVED_ON_PORT__tenable", program_ref, facts_module.PORT, port))
            anchor = {"entity_type": results.PROGRAM, "key": program_key}
            out.claims.append({"edge_type": "OBSERVED_ON_PORT__tenable", "anchor": anchor, "direction": "outbound", "read": "partial" if out.drifted else "complete"})
        return linked

    @staticmethod
    def _observed_at(host_ref: str, host_fields: dict[str, Any], instance_key: str, out: _Instance) -> None:
        """The observed host's address as a shared fact, claimed so a host reported at a new address loses the old edge (req-tenable-observed-host-3)."""
        address = out.facts.address(host_fields.get("ip")) if out.facts else None
        if address is not None:
            out.edges.append(inventory.edge_to_key(f"{host_ref}:address", "OBSERVED_AT_ADDRESS__tenable", host_ref, facts_module.IP_ADDRESS, address))
        anchor = {"entity_type": results.HOST, "key": {"instance_key": instance_key, "host_key": host_fields["host_key"]}}
        out.claims.append({"edge_type": "OBSERVED_AT_ADDRESS__tenable", "anchor": anchor, "direction": "outbound", "read": "partial" if out.drifted else "complete"})

    @staticmethod
    def _about_facts(ref: str, fields: dict[str, Any], instance_key: str, out: _Instance) -> None:
        """The port a finding concerns, or its address when it names no port (req-tenable-shared-facts, req-tenable-findings).

        Both edge types are claimed on the finding, so a finding whose host moved to another address loses the old edge.
        """
        if out.facts is None:
            return
        port = out.facts.port(fields.get("ip"), fields.get("protocol"), fields.get("port"))
        if port is not None:
            out.edges.append(inventory.edge_to_key(f"{ref}:port", "ABOUT_PORT__tenable", ref, facts_module.PORT, port))
        elif fields.get("port") in (None, "", "0"):
            address = out.facts.address(fields.get("ip"))
            if address is not None:
                out.edges.append(inventory.edge_to_key(f"{ref}:address", "ABOUT_ADDRESS__tenable", ref, facts_module.IP_ADDRESS, address))
        anchor = {"entity_type": results.FINDING, "key": {"instance_key": instance_key, "assertion_key": fields["assertion_key"]}}
        read = "partial" if out.drifted else "complete"
        out.claims.extend({"edge_type": edge_type, "anchor": anchor, "direction": "outbound", "read": read} for edge_type in ("ABOUT_PORT__tenable", "ABOUT_ADDRESS__tenable"))

    @staticmethod
    def _found_on(open_: dict[tuple[str, str], neutral.Exposure], instance_key: str, out: _Instance) -> dict[str, str]:
        """``{observed host_key: EC2 instance id}`` for the hosts whose neutral findings are found on their computing_core host.

        The id is the one this run proved, or else the one the observed host stores; a conflict this run proves none. An
        id whose ``(aws-ec2, id)`` host is not live, and not written by this run, is dropped, so the finding is found on
        the observed host rather than on nothing (req-tenable-neutral-8).
        """
        return TenableCollector._ec2_ids({host_key for host_key, _cve in open_}, instance_key, out)

    @staticmethod
    def _ec2_ids(wanted: set[str], instance_key: str, out: _Instance) -> dict[str, str]:
        """``{observed host_key: EC2 instance id}`` for the wanted hosts whose computing_core host is live or written by this run.

        The id is the one this run proved, or else the one the observed host stores; a conflict this run proves none.
        """
        stored = store.observed_instance_ids(instance_key, wanted - set(out.host_instance))
        ids = {host_key: out.host_instance.get(host_key, stored.get(host_key)) for host_key in wanted}
        ids = {host_key: instance_id for host_key, instance_id in ids.items() if instance_id}
        unknown = {instance_id for instance_id in ids.values() if instance_id not in out.ec2_hosts and instance_id not in out.ec2_absent}
        if unknown:
            held = store.ec2_hosts_held(unknown)
            for instance_id in unknown:
                if instance_id in held:
                    out.ec2_hosts[instance_id] = True
                else:
                    out.ec2_absent.add(instance_id)
        # A key in ec2_hosts means this run wrote the host or the grid holds it; anything else falls back.
        return {host_key: instance_id for host_key, instance_id in ids.items() if instance_id in out.ec2_hosts}

    @staticmethod
    def _track_hosts(proven: dict[str, set[str]], hosts: dict[str, str], instance_key: str, out: _Instance, counters: dict[str, int]) -> None:
        """Link each observed host whose EC2 instance id a parser proved to its computing_core host (req-tenable-observed-host-2).

        The observed host keeps the id in ``ec2_instance_id`` and gains ``TRACKS_HOST__tenable`` to the host keyed
        ``(aws-ec2, <id>)``, the key aws_core writes for the same instance, so the two meet with no address. A host the grid
        does not hold is created with its key alone (the shared-fact rule), once per run; one it holds is named by key and
        not rewritten. The edge is claimed ``complete`` on the observed host, so a later run proving a different id retires
        the old link (``partial`` in a drifted run). A host with no current proof this run sends nothing and claims nothing:
        its last id and edge stay. A host whose current results name two ids is counted and proves neither: its id is
        cleared and its edge claimed with none, so a link an earlier run made is retired, never left standing on
        contradicted evidence (AI review on #64, round 2).
        """
        if not proven:
            return
        conflicted = {host_key for host_key, ids in proven.items() if len(ids) != 1}
        if conflicted:
            counters["ec2_instance_conflicts"] = counters.get("ec2_instance_conflicts", 0) + len(conflicted)
        chosen = {host_key: next(iter(ids)) for host_key, ids in proven.items() if len(ids) == 1}
        by_ref = {node["entity"].get("ref"): node for node in out.nodes if node["entity"]["entity_type"] == results.HOST}
        for host_key in sorted(conflicted):
            out.host_instance[host_key] = None
            by_ref[hosts[host_key]]["node"]["ec2_instance_id"] = None
            anchor = {"entity_type": results.HOST, "key": {"instance_key": instance_key, "host_key": host_key}}
            out.claims.append({"edge_type": "TRACKS_HOST__tenable", "anchor": anchor, "direction": "outbound", "read": "partial" if out.drifted else "complete"})
        if not chosen:
            return
        missing = {instance_id for instance_id in chosen.values() if instance_id not in out.ec2_hosts}
        if missing:
            held = store.ec2_hosts_held(missing)
            for instance_id in sorted(missing):
                out.ec2_hosts[instance_id] = instance_id in held
                if instance_id not in held:
                    dims = {**_model(store.HOST).DEFAULT_DIMENSIONS, store.HOST_TYPE: store.AWS_EC2}
                    out.nodes.append(inventory.envelope(f"ec2-host:{instance_id}", store.HOST, instance_id, {"stable_id": instance_id}, dims))
        for host_key, instance_id in sorted(chosen.items()):
            out.host_instance[host_key] = instance_id
            host_ref = hosts[host_key]
            by_ref[host_ref]["node"]["ec2_instance_id"] = instance_id
            out.edges.append(inventory.edge_to_key(f"{host_ref}:tracks", "TRACKS_HOST__tenable", host_ref, store.HOST, {store.HOST_TYPE_ENTRY: store.AWS_EC2, "stable_id": instance_id}))
            anchor = {"entity_type": results.HOST, "key": {"instance_key": instance_key, "host_key": host_key}}
            out.claims.append({"edge_type": "TRACKS_HOST__tenable", "anchor": anchor, "direction": "outbound", "read": "partial" if out.drifted else "complete"})

    @staticmethod
    def _host_facts(
        host_facts: dict[str, dict[str, set[str]]],
        hosts: dict[str, str],
        instance_key: str,
        out: _Instance,
        counters: dict[str, int],
        *,
        seen_hosts: set[str],
        complete: bool,
    ) -> None:
        """Write each fact a host's current results state onto its observed host (tenable-tap#120).

        A fact one value states is set. A fact two of its results state differently is contradicted: it is cleared and
        counted, never chosen between. A fact a result does not print states nothing.

        A fact holds while a current result states it (AI review on #130, round 2). When this run reads the repository
        completely, so that absence resolves a finding (``complete``), every fact it does not state for a host it saw is
        cleared to null: 163103 resolved after a reboot means the host no longer says a reboot is required. Null, never
        false: nothing is inferred. When the run cannot conclude by absence (incremental, partial or drifted), a fact it
        does not state keeps its last value, as the instance id's does. A host the run did not see keeps everything.

        Two exceptions, both because a fact belongs to the machine it was read from (AI review on #130). The image id
        names its instance, so whenever this run decides a host's instance, proven or contradicted, the image id comes
        from this run alone: its one agreeing value, else null. And when this run proves a different instance than the
        host stored, the host is another machine, so every fact this run does not state is cleared, not kept.
        """
        by_ref = {node["entity"].get("ref"): node for node in out.nodes if node["entity"]["entity_type"] == results.HOST}
        # This repository's hosts only: ``hosts`` and ``host_instance`` hold every repository's so far this run, and a host
        # with a current result here is in ``host_facts``, as is every host this repository proved an instance for.
        decided = {host_key for host_key in host_facts if host_key in out.host_instance}
        stored = store.observed_instance_ids(instance_key, decided)
        conflicts = 0
        for host_key in sorted(set(host_facts) | (seen_hosts if complete else set())):
            node = by_ref[hosts[host_key]]["node"]
            facts = host_facts.get(host_key, {})
            if complete:
                for name in HOST_FACT_FIELDS:
                    if name not in facts:
                        node[name] = None
            for name, values in sorted(facts.items()):
                if len(values) == 1:
                    node[name] = json.loads(next(iter(values)))
                else:
                    node[name] = None
                    conflicts += 1
            if host_key not in decided:
                continue
            instance_id = out.host_instance[host_key]
            images = facts.get("ec2_image_id", set())
            node["ec2_image_id"] = json.loads(next(iter(images))) if instance_id is not None and len(images) == 1 else None
            if instance_id is not None and stored.get(host_key) not in (None, instance_id):
                for name in HOST_FACT_FIELDS:
                    node.setdefault(name, None)
        if conflicts:
            counters["host_fact_conflicts"] = counters.get("host_fact_conflicts", 0) + conflicts

    @staticmethod
    def _installs(inventories: dict[str, list[dict[str, str]]], instance_key: str, out: _Instance) -> None:
        """``INSTALLS_PACKAGE__computing_core`` from each proven EC2 host to the packages its full package list names (Q279a).

        Tenable writes a computing_core host only on EC2 proof (req-tenable-observed-host-2), so only a host whose observed
        host is linked to one, by this run's proof or its stored one as ``FOUND_ON`` reads it, gains the edges; every
        other host keeps the packages through ``FOUND_IN_PACKAGE__tenable`` on its 22869 finding alone. The claim is always
        partial: a claim's scope is every live edge of its type at the anchor, whoever wrote it, so a complete Tenable
        claim would retire what another scanner saw. Tenable therefore never retires an install it no longer sees, until
        claims are scoped to their writer (unified-systems-com/tap#907).
        """
        if not inventories:
            return
        for host_key, instance_id in sorted(TenableCollector._ec2_ids(set(inventories), instance_key, out).items()):
            host = {store.HOST_TYPE_ENTRY: store.AWS_EC2, "stable_id": instance_id}
            wrote = False
            for key in inventories[host_key]:
                ident = tuple(sorted(key.items()))
                if (instance_id, ident) in out.installs:
                    continue
                out.installs.add((instance_id, ident))
                ref = f"ec2-host:{instance_id}:installs:{len(out.installs)}"
                out.edges.append({
                    "entity": {"ref": ref, "entity_type": "edge", "name": INSTALLS_PACKAGE, "dimensions": {}},
                    "edge": {"from_key": {"entity_type": store.HOST, "key": host}, "to_key": {"entity_type": neutral.PACKAGE, "key": key}, "edge_type": INSTALLS_PACKAGE, "properties": {}},
                })
                wrote = True
            if wrote and not any(c["edge_type"] == INSTALLS_PACKAGE and c["anchor"]["key"] == host for c in out.claims):
                out.claims.append({"edge_type": INSTALLS_PACKAGE, "anchor": {"entity_type": store.HOST, "key": host}, "direction": "outbound", "read": "partial"})

    @staticmethod
    def _host_os(seen: dict[tuple[str, str], dict[str, Any]], plugins: dict[str, Any], hosts: dict[str, str], instance_key: str, out: _Instance) -> dict[str, dict[str, Any]]:
        """``{observed host_key: {os_id, version_id, source}}``: each host's operating system as its authoritative OS reading
        names it (tenable-tap#101, ``_os_identity``).

        This read's current 11936 and 209654 results are parsed first, so a package list read later in the same read
        already knows its host. A host this read gives an authoritative reading keeps it in ``os_id``, ``os_version_id``
        and ``os_identified_by``; a host whose readings name two different operating systems is counted and has them
        cleared, never left on contradicted evidence; a host this read gives no authoritative reading keeps what it stores,
        as the EC2 id does (``observed_instance_ids``).
        """
        readings: dict[str, list[Any]] = {}
        for (entity_type, _key), fields in seen.items():
            if entity_type != results.FINDING or fields["plugin_id"] not in os_identity.OS_PLUGIN_IDS or fields["state"] != "current":
                continue
            if "plugin_text" in fields.get("truncated_fields", ()):
                continue
            plugin = plugins.get(fields["plugin_id"])
            readings.setdefault(fields["host_key"], []).extend(parsers.parse(fields, plugin.cpe if plugin else None, plugin.family if plugin else None).systems)
        by_ref = {node["entity"].get("ref"): node for node in out.nodes if node["entity"]["entity_type"] == results.HOST}
        decided: dict[str, dict[str, Any] | None] = {}
        for host_key, found in sorted(readings.items()):
            choice = os_identity.choose(found)
            if choice.conflict:
                out.os_conflicts += 1
                decided[host_key] = None
            elif choice.chosen is not None:
                decided[host_key] = os_identity.as_host_os(choice.chosen)
            else:
                continue
            node = by_ref[hosts[host_key]]["node"]
            chosen = decided[host_key]
            node["os_id"] = chosen["os_id"] if chosen else None
            node["os_version_id"] = chosen["version_id"] if chosen else None
            node["os_identified_by"] = chosen["source"] if chosen else None
        stored = store.observed_os(instance_key, set(hosts) - set(decided))
        host_os = {**stored, **{host_key: chosen for host_key, chosen in decided.items() if chosen is not None}}
        out.host_os.update(host_os)
        return host_os

    @staticmethod
    def _runs_os(host_os: dict[str, dict[str, Any]], instance_key: str, out: _Instance) -> None:
        """``RUNS_OPERATING_SYSTEM__computing_core`` from each proven EC2 host to the operating system its reading names
        (tenable-tap#101, Q285 b).

        As ``INSTALLS_PACKAGE``: only a host linked to its computing_core host by an EC2 instance id gains it, and the claim
        is always partial, so Tenable never retires an operating system another writer, or an earlier reading, linked
        (unified-systems-com/tap#907). The node is keyed ``(os_id, version_id, "")``: the reading reports no build, and
        these are point releases. A reading that names no ``VERSION_ID`` writes nothing and is counted, never keyed with an
        invented version: computing_core's reserved unknown version needs a release this plugin's core floor cannot load.
        """
        if not host_os:
            return
        for host_key, instance_id in sorted(TenableCollector._ec2_ids(set(host_os), instance_key, out).items()):
            reading = host_os[host_key]
            if not reading.get("version_id"):
                out.os_version_unread += 1
                continue
            key = {"os_id": reading["os_id"], "version_id": reading["version_id"], "build_id": ""}
            ident = tuple(sorted(key.items()))
            if ident not in out.systems:
                out.systems[ident] = store.exists(OPERATING_SYSTEM, key)
                if not out.systems[ident]:
                    dims = dict(_model(OPERATING_SYSTEM).DEFAULT_DIMENSIONS)
                    out.nodes.append(inventory.envelope(f"os:{reading['os_id']}:{reading['version_id']}", OPERATING_SYSTEM, reading["os_id"], dict(key), dims))
            if (instance_id, ident) in out.runs_os:
                continue
            out.runs_os.add((instance_id, ident))
            host = {store.HOST_TYPE_ENTRY: store.AWS_EC2, "stable_id": instance_id}
            out.edges.append({
                "entity": {"ref": f"ec2-host:{instance_id}:runs-os:{len(out.runs_os)}", "entity_type": "edge", "name": RUNS_OPERATING_SYSTEM, "dimensions": {}},
                "edge": {"from_key": {"entity_type": store.HOST, "key": host}, "to_key": {"entity_type": OPERATING_SYSTEM, "key": key}, "edge_type": RUNS_OPERATING_SYSTEM, "properties": {}},
            })
            if not any(c["edge_type"] == RUNS_OPERATING_SYSTEM and c["anchor"]["key"] == host for c in out.claims):
                out.claims.append({"edge_type": RUNS_OPERATING_SYSTEM, "anchor": {"entity_type": store.HOST, "key": host}, "direction": "outbound", "read": "partial"})

    def _resolve_neutral(
        self,
        stored: list[dict[str, Any]],
        seen: dict[tuple[str, str], dict[str, Any]],
        open_: dict[tuple[str, str], neutral.Exposure],
        cves_of: dict[str, list[str]],
        applied: scope_module.Scope,
        instance_key: str,
        tag: str,
        repository_id: str,
        out: _Instance,
        hosts: dict[str, str],
    ) -> None:
        """In a resolving run, a neutral finding no current Tenable finding names any more is resolved (req-tenable-neutral-2).

        A stored finding outside the scope filters was not read, so it stays current and keeps its pairs open.
        """
        # The CVEs each plugin carried before this run: the grid still holds them, since this run's plugin nodes are
        # written in the same batch. A plugin whose CVE list changed leaves a neutral finding for a CVE it no longer
        # names, which must be a candidate too, or it would stay open forever (AI review on #25).
        mitigated = [fields for (entity_type, _key), fields in seen.items() if entity_type == results.FINDING and fields["state"] == "resolved"]
        held_cves = {pid: results.cve_ids(cve) for pid, cve in store.plugin_cves(instance_key, {row["plugin_id"] for row in [*stored, *mitigated]}).items()}
        cves_of = {**held_cves, **cves_of}
        unread = [row for row in stored if (results.FINDING, row["assertion_key"]) not in seen and not applied.covers(row)]
        candidates = {**neutral.pairs(stored, held_cves), **neutral.pairs(mitigated, held_cves), **neutral.pairs(stored, cves_of), **neutral.pairs(mitigated, cves_of)}
        # A finding not read keeps every pair it named, before and now.
        still_open = set(open_) | set(neutral.pairs(unread, cves_of)) | set(neutral.pairs(unread, held_cves))
        resolved = {pair: name for pair, name in candidates.items() if pair not in still_open}
        held = store.neutral_keys(neutral.SOURCE, {neutral_key(instance_key, host, cve) for host, cve in resolved})
        resolved = {(host, cve): name for (host, cve), name in resolved.items() if neutral_key(instance_key, host, cve) in held}
        neutral.emit(out, instance_key, tag, repository_id, open_, resolved, hosts, claims=True, found_on=self._found_on(open_, instance_key, out))

    @staticmethod
    def _set_repository_uniqueness(out: _Instance, repository_id: str, uniqueness: str) -> None:
        for node in out.nodes:
            if node["entity"]["entity_type"] == "tenable__tenable_repository" and node["node"].get("repository_id") == repository_id:
                node["node"]["host_uniqueness"] = uniqueness

    @staticmethod
    def _window(credential: Credential) -> dict[str, str]:
        now = int(time.time())
        return {"startTime": str(now - credential.scan_result_window_days * 86400), "endTime": str(now)}

    @staticmethod
    def _document(nodes: list[dict[str, Any]], edges: list[dict[str, Any]], claims: list[dict[str, Any]], written: list[str], layer: str = "") -> dict[str, Any]:
        name = f"Tenable collection: {layer}" if layer else "Tenable collection"
        container: dict[str, Any] = {
            "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": name, "dimensions": {}},
            "batch_node": {
                "source": "tap_plugin.tenable.collectors.tenable_collector",
                "name": name,
                "description": "One layer of one run of the Tenable collector.",
                "description_json": {"format": "tap.tenable.collection-v0", "data": {"instances": written, "layer": layer}},
            },
            "nodes": nodes,
            "edges": edges,
        }
        if claims:
            container["edge_cases"] = {"authority": claims}
        from tap_grid.grift.upgrade import build_header

        document: dict[str, Any] = {"_reserved": {}, "batches": [container]}
        # GRIFT format 1: the header states the spine and every type's version on this grid (req-grift-header-versions).
        return {"metadata": build_header(document), **document}


def _operands_of_combinations(staged: inventory.Staged, out: _Instance, counters: dict[str, int]) -> None:
    """Link each combination asset list to every asset list its tree names, at any depth (tenable-tap#111).

    An operand is joined by id, else uuid, only to a list this same read returned; one the read did not return (not
    visible to the credential, or gone) and one that names no list get no edge and are counted, never guessed. A list
    the tree names twice is one edge. The tree itself, with its operators, is the node's ``combinations``.

    Every list read claims its edges, so a tree that changes loses the operands it dropped. The claim is ``partial``
    when one of the list's operands went unresolved, when a combination list (or one of no stated type) brought no
    tree object, or in a drifted run, so an edge is never retired on what this read could not see.
    """
    payload = {n["entity"]["ref"]: n["node"] for n in staged.nodes}
    by_id = {key["asset_id"]: ref for _type, key, ref in staged.observed}
    by_uuid = {node["asset_uuid"]: ref for ref, node in payload.items() if node.get("asset_uuid")}
    unresolved = 0
    for entity_type, key, from_ref in staged.observed:
        names, missed = inventory.combination_operands(payload[from_ref].get("combinations"))
        linked: set[str] = set()
        for kind, value in names:
            to_ref = (by_id if kind == "id" else by_uuid).get(value)
            if to_ref is None:
                missed += 1
            elif to_ref not in linked:
                linked.add(to_ref)
                out.edges.append(inventory.edge_between(f"{from_ref}:operand{len(linked)}", COMBINES_ASSET_LIST, from_ref, to_ref))
        unresolved += missed
        # A list that is, or may be, a combination but brought no tree object was not seen whole: claiming it complete
        # would retire every operand it had (AI review on #112, round 3). A list of another known type has no operands.
        tree = payload[from_ref].get("combinations")
        unseen = not isinstance(tree, dict) and payload[from_ref].get("asset_type") in (None, "combination")
        read = "partial" if (missed or unseen or out.drifted) else "complete"
        out.claims.append({"edge_type": COMBINES_ASSET_LIST, "anchor": {"entity_type": entity_type, "key": key}, "direction": "outbound", "read": read})
    if unresolved:
        counters["asset_list_operands_unresolved"] = counters.get("asset_list_operands_unresolved", 0) + unresolved


def _inventory_types() -> frozenset[str]:
    """The node types the inventory layer holds: every type the inventory manifest reads, and the console's node."""
    return frozenset({entry.entity_type for entry in inventory.entries()} | {TenableSecurityCenter.ENTITY_TYPE})


def _unlanded(instance: _Instance, reason: str) -> None:
    """End each repository from its host batches: all landed, some (partial), or none (unread); and the console.

    A repository with nothing to write lost nothing, provided its own repository node, which rides in the inventory
    batch, landed (req-tenable-layered-batches-4, tenable Q85). Idempotent.
    """
    inventory_landed = (layers.INVENTORY, None, 0) in instance.landed
    planned = instance.planned
    marked = {n["scope"] for n in instance.not_read}
    for name in [n for n in instance.read if n.startswith("repository:")]:
        repository = name.split(":")[1]
        slots = (planned or {}).get(repository, set())
        if planned is not None and not slots and inventory_landed:
            continue
        landed = slots & instance.landed
        if slots and landed == slots:
            continue
        if landed:
            instance.partial[repository] = f"{len(slots) - len(landed)} of {len(slots)} host batch(es) did not land ({reason})"
            continue
        instance.read.remove(name)
        if name not in marked:
            instance.not_read.append({"scope": name, "reason": reason})
    if not inventory_landed and "inventory:batch" not in marked:
        instance.not_read.append({"scope": "inventory:batch", "reason": reason})


def _group_hosts(applied: scope_module.Scope) -> dict[tuple[str, int], frozenset[str]]:
    """Each host-group rule's member hosts (computing_core host entity ids), read from the grid at run start.

    A group the grid does not hold live, or holds retired, refuses the run as misconfigured before any read
    (req-tenable-scope-12, owner ruling B1); the error names the rule and the group's position, not its key.
    """
    out: dict[tuple[str, int], frozenset[str]] = {}
    for option, number, rule in applied.group_rules():
        hosts: set[str] = set()
        for position, (kind, ident) in enumerate(rule.groups, 1):
            found = store.host_group_members(kind, ident)
            if found is None:
                raise scope_module.ScopeError(f"scope.{option} rule {number}: group {position} is not a live host group on the grid")
            hosts |= found
        out[(option, number)] = frozenset(hosts)
    return out


def scope_dropped(applied: scope_module.Scope, instance: _Instance) -> dict[str, Any]:
    """What the scope left out after the read, as counts only (req-tenable-scope-13; owner ruling C1, 2026-12-11).

    Every configured host rule is listed, a rule that left nothing out with zeros, so "set and dropped nothing" reads
    differently from "not set". A host is counted against the one rule that left it out (Scope.dropped_by); records
    are counted across both views. The totals count distinct host keys. No host key or value is recorded.
    """
    rules = [("hosts", n) for n in range(1, len(applied.host_rules) + 1)] + [("exclude_hosts", n) for n in range(1, len(applied.exclude_rules) + 1)]
    every: set[str] = set()
    rows = []
    for option, number in rules:
        hosts, records = instance.scope_dropped.get((option, number), (set(), [0]))
        every |= hosts
        rows.append({"option": option, "rule": number, "hosts": len(hosts), "records": records[0]})
    report: dict[str, Any] = {
        "rules": rows,
        "hosts": len(every),
        "records": sum(row["records"] for row in rows),
        "plugin_records": instance.plugin_records_dropped,
    }
    if instance.groups:
        # Settings order, hosts rules first, as the schema promises (AI review on #65): the dict is filled in that order.
        report["groups"] = [{"option": option, "rule": number, **counts} for (option, number), counts in instance.groups.items()]
    return report


def _report_scopes(ctx: CollectionContext, console: Scope, in_scope: list[probe_module.Repository], read: list[str], not_read: list[dict[str, str]], partial: dict[str, str] | None = None, drifted: bool = False) -> None:
    """End each declared scope from what the run read (req-tenable-run-report-1, -2).

    The console is complete when every inventory list and probe read succeeded, and partial otherwise. A
    repository is complete when both views were read whole, partial when one was, failed when neither was, and
    not attempted when its format is not one the plugin reads.
    """
    # A list read whole through the main credential's narrowed view (no administrator envelope), or refused to it, is complete for what
    # that credential is allowed to see: it withdraws nothing and warns INVENTORY_NOT_VISIBLE, and a warning alone
    # never makes a run partial (req-tap-cares-run-conclusion-6). Any other failed read is a gap.
    console_gaps = [n for n in not_read if n["scope"].startswith(("inventory:", "probe:")) and not n["scope"].endswith(":complete")]
    if drifted:
        # ID3: a run whose console identity drifted is partial, whatever it read, so its standing scope is held.
        ctx.report.scope_done(console, "partial", reason="identity_drift", message="the console's address or this configuration's credential view changed; nothing was resolved or withdrawn this run")
    elif console_gaps:
        ctx.report.scope_done(console, "partial", reason="inventory_not_read", message=f"{len(console_gaps)} inventory or probe read(s) not complete")
    else:
        ctx.report.scope_done(console, "complete")
    done = set(read)
    for repository in in_scope:
        scope = Scope(REPOSITORY, repository.id)
        if repository.treatment != "read":
            ctx.report.scope_done(scope, "not_attempted", reason=repository.treatment or "not_read", message=repository.reason or "")
            continue
        views = [f"repository:{repository.id}:{view}" for view in (results.CUMULATIVE, results.PATCHED)]
        whole = [v for v in views if v in done]
        if len(whole) == len(views) and repository.id in (partial or {}):
            ctx.report.scope_done(scope, "partial", reason="host_batch_rejected", message=(partial or {})[repository.id])
        elif len(whole) == len(views):
            ctx.report.scope_done(scope, "complete")
        else:
            reasons = "; ".join(n["reason"] for n in not_read if n["scope"] in views)
            ctx.report.scope_done(scope, "partial" if whole else "failed", reason="view_not_read", message=reasons)


def _key_value(envelope: dict[str, Any], name: str) -> Any:
    """One natural-key entry of a staged node: a ``dimension:`` entry from its envelope's dimensions, else its payload."""
    if name.startswith(store.DIMENSION_PREFIX):
        return envelope["entity"].get("dimensions", {}).get(name.removeprefix(store.DIMENSION_PREFIX))
    return envelope["node"].get(name)


def _drop_dangling(out: _Instance, not_read: list[dict[str, str]]) -> None:
    """Keep an edge to a node by key only when that node is in this batch or already on the grid.

    GRIFT refuses a whole batch for one dangling endpoint, so an edge whose target this run did not read
    (a rule's plugin before plugins are collected, an asset list not visible) is left unwritten and
    counted on the run, by edge type (req-tenable-risk-rules-4).
    """
    staged = {(n["entity"]["entity_type"], tuple(sorted((k, str(_key_value(n, k))) for k in _key_fields(n["entity"]["entity_type"])))) for n in out.nodes}
    kept, dropped = [], {}
    for edge in out.edges:
        target = edge["edge"].get("to_key")
        if target is not None:
            ident = _ident(target["entity_type"], target["key"])
            if ident not in staged and ident not in out.held and not store.exists(target["entity_type"], target["key"]):
                dropped[edge["edge"]["edge_type"]] = dropped.get(edge["edge"]["edge_type"], 0) + 1
                continue
        kept.append(edge)
    out.edges = kept
    for edge_type, count in sorted(dropped.items()):
        not_read.append({"scope": f"edge:{edge_type}", "reason": f"{count} edge(s) left unwritten: the target was not read in this run and is not on the grid"})


def _ident(entity_type: str, key: dict[str, Any]) -> tuple[str, tuple[tuple[str, str], ...]]:
    return entity_type, tuple(sorted((k, str(v)) for k, v in key.items()))


def _key_fields(entity_type: str) -> tuple[str, ...]:
    return tuple(_model(entity_type).NATURAL_KEY)


def _view_changed(stored: Any, configuration: str, view: dict[str, Any]) -> bool:
    """Whether this configuration's credential saw something else last time it read this console (ID5).

    The baseline is the view recorded on the console node for this run configuration, never the previous complete run:
    a drifted run ends partial, so a run-based baseline would never move and the hold would repeat on every run. Each
    configuration keeps its own entry, because several envelopes (one per account) may read one console (IR5).
    """
    previous = ((stored.credential_views or {}) if stored is not None else {}).get(configuration)
    return previous is not None and previous != view


def _credential(probed: probe_module.Probe) -> dict[str, str | None]:
    """The credential's identity as the run records it: ids only, never a name (req-tenable-probe-4)."""
    return {"user_id": probed.user_id, "role": probed.role_id, "organization": probed.organization_id, "group": probed.group_id}


def _model(entity_type: str) -> Any:
    from tap_grid.registry import get_model_class

    return get_model_class(entity_type)


__all__ = ["TenableCollector", "TenableCollectorError"]

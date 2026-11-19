"""The Tenable collector: one run reads every configured Security Center and submits one GRIFT batch.

For each credential it applies the envelope's scope (refusing before any read when it cannot), probes
the instance, reads the inventory the manifest lists, and writes the console, the run, the inventory
nodes and their edges. Every node the run read gets one ``LAST_SEEN_IN_RUN__tenable`` edge to the run,
and an edge-authority claim per node lets an armed run retire the previous run's edge
(req-tenable-run-links). A console whose scope or probe fails is skipped with nothing written for it;
an optional inventory read that fails or is narrowed is recorded and withdraws nothing.

Each readable repository is then read in both views: findings, compliance results and their observed
hosts, the plugins behind them, resolution, and compliance_core's neutral finding per host and CVE with
the vulnerability records their CVEs name. Every finding is parsed by its plugin's registered parser,
which may link it to a computing_core package and name the program on its port.

Not here yet: computing_core facts (addresses, ports, DNS names, interfaces).

Spec: specs/spec-tenable-v0.md (req-tenable-scanner-run, -scanners-zones, -repository, -plugin-family,
-scan-result, -risk-rules, -asset-lists, -run-links, -scope, -states, -findings, -plugin,
-observed-host, -observed-program, -mitigation, -compliance-results, -neutral, -vulnerability-link,
-parsers, -package-link).
"""

from __future__ import annotations

import time
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, ClassVar

from requests.adapters import BaseAdapter
from tap import secrets_root

from tap_cares.collectors import CeilingExceeded, CollectorBase, run_with_ceiling
from tap_cares.collectors.readiness import CollectorReadinessStatus, CollectorSelfTestResult, check_fail, check_pass
from tap_plugin.tenable import contract, parsers
from tap_plugin.tenable import probe as probe_module
from tap_plugin.tenable import scope as scope_module
from tap_plugin.tenable.collectors.tenable_collector import inventory, neutral, results, store
from tap_plugin.tenable.identity import UnkeyableError, neutral_key
from tap_plugin.tenable.credential import Credential, discover
from tap_plugin.tenable.models import TenableScanRun, TenableSecurityCenter
from tap_plugin.tenable.models.scan_run import COUNTER_NAMES, WARNING_CODES
from tap_plugin.tenable.transport import ADMIN, ReadFailed, SecurityCenterClient, TransportError

# record_* call-site tokens, minted with scripts/log-site-id.
_SITE_RUN_STARTED = "e712"
_SITE_NO_CREDENTIAL = "dcfd"
_SITE_CREDENTIAL_REFUSED = "86be"
_SITE_INSTANCE_SKIPPED = "d0a6"
_SITE_WARNING = "2dab"
_SITE_NOT_READ = "54a6"
_SITE_NOTHING_WRITTEN = "8022"
_SITE_RUN_FINISHED = "47ef"
_SITE_NOT_ARMED = "8206"

#: The client's own budget ends a read first; the ceiling catches what it cannot (DNS, a stalled thread).
READ_CEILING_SECONDS = 300 + 30
RUN_EDGE = "LAST_SEEN_IN_RUN__tenable"

#: The spec's one counter table, as the scan-run model declares it (req-tenable-scanner-run-4).
WARNINGS = frozenset(WARNING_CODES)
COUNTERS = frozenset(COUNTER_NAMES)


class TenableCollectorError(Exception):
    """The run wrote nothing."""


class _InstanceSkipped(Exception):
    """One console is skipped; the others go on."""


@dataclass
class _Instance:
    nodes: list[dict[str, Any]] = field(default_factory=list)
    edges: list[dict[str, Any]] = field(default_factory=list)
    claims: list[dict[str, Any]] = field(default_factory=list)
    #: Package keys this run links, each with whether the grid already held it.
    packages: dict[tuple[tuple[str, str], ...], bool] = field(default_factory=dict)
    summary: str = ""


def _bounded(call: Any, what: str) -> Any:
    return run_with_ceiling(call, READ_CEILING_SECONDS, name=f"tenable-{what}")


def _dimensions(model: Any, instance_key: str) -> dict[str, str]:
    """A node's default dimensions plus the console it came from (tenable.instance)."""
    return {**model.DEFAULT_DIMENSIONS, "tenable.instance": instance_key}


class TenableCollector(CollectorBase):
    """Collect from every configured Tenable Security Center."""

    #: Inventory reads are a handful per console; the falsifier budget is not used by this plugin.
    RECONCILE_BUDGET_DEFAULT: ClassVar[int] = 0
    #: A transport adapter for tests; None in production, where the client mounts a real one.
    TRANSPORT: ClassVar[BaseAdapter | None] = None

    @classmethod
    def self_test(cls) -> CollectorSelfTestResult:
        """Whether a usable credential exists. Reads no instance."""
        usable, refused = discover(secrets_root.resolve())
        if usable:
            return CollectorSelfTestResult.from_checks(
                [check_pass("CREDENTIAL_PRESENT", f"{len(usable)} usable credential(s); {len(refused)} refused.", context={"usable": [c.qualified for c in usable], "refused": [e.qualified for e in refused]})],
                summary="A credential is configured.",
            )
        return CollectorSelfTestResult.from_checks(
            [check_fail("NO_CREDENTIAL", "No usable credential in scope tenable.", readiness_status=CollectorReadinessStatus.UNCONFIGURED, context={"refused": [e.qualified for e in refused]})],
            summary="No credential is configured.",
        )

    def run(self) -> None:
        self.record_info(_SITE_RUN_STARTED, "RUN_STARTED", "Tenable collection started.")
        # Declared so the run reaches its reconcile phase, where edge authority retires moved run edges.
        self.declare_no_surfaces()
        usable, refused = discover(secrets_root.resolve())
        for error in refused:
            self.record_warn(_SITE_CREDENTIAL_REFUSED, "CREDENTIAL_REFUSED", str(error), message_data={"credential": error.qualified})
        if not usable:
            self.record_error(_SITE_NO_CREDENTIAL, "NO_CREDENTIAL", "No usable credential in scope tenable; nothing was read or written.")
            raise TenableCollectorError("no usable credential")
        armed = self._armed()
        if not armed:
            self.record_warn(_SITE_NOT_ARMED, "RECONCILE_NOT_ARMED", "This collector's reconcile authority is off, so each observation's previous run edge stays beside the new one until an armed run retires it.")
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        claims: list[dict[str, Any]] = []
        written: list[str] = []
        for number, credential in enumerate(usable):
            try:
                instance = self._collect(credential, f"i{number}", armed)
            except _InstanceSkipped as exc:
                self.record_error(_SITE_INSTANCE_SKIPPED, "INSTANCE_SKIPPED", str(exc), message_data={"credential": credential.qualified})
                continue
            nodes.extend(instance.nodes)
            edges.extend(instance.edges)
            claims.extend(instance.claims)
            written.append(instance.summary)
        if not written:
            self.summary = "No Security Center could be read; nothing was written."
            self.record_error(_SITE_NOTHING_WRITTEN, "NOTHING_WRITTEN", self.summary)
            raise TenableCollectorError(self.summary)
        self.submit_grift(self._document(nodes, edges, claims, written))
        self.summary = "; ".join(written)
        self.record_info(_SITE_RUN_FINISHED, "RUN_FINISHED", self.summary)

    def _armed(self) -> bool:
        """Whether an operator armed this collector's reconcile authority. Read only to report it; never set here."""
        from tap_cares.models import Collector

        node = Collector.objects.filter(entity_id=self.config.collector_entity_id).first()
        return bool(node and node.reconcile_authority)

    def _collect(self, credential: Credential, tag: str, armed: bool) -> _Instance:
        try:
            applied = scope_module.build(credential.scope)
        except scope_module.ScopeError as exc:
            raise _InstanceSkipped(f"{credential.qualified}: {exc}; nothing was read or written") from None
        instance_key = credential.instance_key
        run_id = uuid.uuid4().hex
        started = datetime.now(UTC)
        out = _Instance()
        warnings: list[str] = []
        counters: dict[str, int] = {}
        read: list[str] = []
        not_read: list[dict[str, str]] = []
        center_ref, run_ref = f"{tag}:center", f"{tag}:run"
        client = SecurityCenterClient(credential, transport=self.TRANSPORT)
        admin = SecurityCenterClient(credential, role=ADMIN, transport=self.TRANSPORT) if credential.admin is not None else None
        try:
            try:
                probed = _bounded(lambda: probe_module.run(client, credential, now=time.time()), "probe")
            except probe_module.ProbeError as exc:
                raise _InstanceSkipped(f"{credential.qualified}: {exc}; nothing was written") from None
            except (CeilingExceeded, TransportError) as exc:
                raise _InstanceSkipped(f"{credential.qualified}: the probe did not complete ({type(exc).__name__}); nothing was written") from None
            warnings.extend(probed.warnings)
            for name, reason in probed.not_read.items():
                not_read.append({"scope": f"probe:{name}", "reason": reason})
            view = _credential(probed)
            visible = sorted(r.id for r in probed.repositories)
            read.extend(f"repository:{ident}" for ident in visible)
            previous = store.previous_run(instance_key)
            if previous is not None and previous.credential is not None:
                # Only the bare "repository:<id>" entries name the visible set; view reads add ":<view>".
                before = sorted(s.split(":", 1)[1] for s in previous.scopes_read or [] if s.startswith("repository:") and s.count(":") == 1)
                if previous.credential != view or before != visible:
                    warnings.append("CREDENTIAL_VIEW_CHANGED")
            unknown = sum(1 for r in probed.repositories if r.treatment == "unknown_format")
            if unknown:
                counters["unknown_format"] = unknown
            for entry in inventory.entries():
                self._inventory(entry, credential, client, admin, probed, instance_key, center_ref, tag, out, read, not_read, warnings, counters)
            self._results(credential, client, probed, applied, instance_key, tag, out, read, not_read, warnings, counters, view_changed="CREDENTIAL_VIEW_CHANGED" in warnings)
        finally:
            client.close()
            if admin is not None:
                admin.close()

        _drop_dangling(out, not_read)
        dims = _dimensions(TenableSecurityCenter, instance_key)
        out.nodes.insert(0, inventory.envelope(center_ref, TenableSecurityCenter.ENTITY_TYPE, instance_key, {"instance_key": instance_key, "platform": "security_center", "reported_version": probed.version, "network_name": credential.network_name}, dims))
        unique_warnings = sorted(set(warnings) | ({"RECONCILE_NOT_ARMED"} if not armed else set()))
        for code in unique_warnings:
            if code != "RECONCILE_NOT_ARMED":
                self.record_warn(_SITE_WARNING, code, f"{credential.qualified}: {code}", message_data={"credential": credential.qualified})
        run_fields = {
            "instance_key": instance_key,
            "run_id": run_id,
            "started_at": started.isoformat(),
            "finished_at": datetime.now(UTC).isoformat(),
            "reported_version": probed.version,
            # The model spells the verdict with an underscore (documented_only); compat uses a hyphen.
            "version_verdict": probed.verdict.replace("-", "_"),
            "credential": view,
            "feed": {"entries": probed.feed, "stale": probed.feed_stale},
            "applied_filter": applied.record(),
            "incremental": applied.incremental,
            "reconcile_armed": armed,
            "scopes_read": read,
            "scopes_not_read": not_read,
            "warnings": [{"code": code} for code in unique_warnings],
            "counters": counters,
        }
        out.nodes.insert(1, inventory.envelope(run_ref, TenableScanRun.ENTITY_TYPE, f"run {run_id}", run_fields, _dimensions(TenableScanRun, instance_key)))
        out.edges.append(inventory.edge_between(f"{run_ref}:of", "RUN_OF_SECURITY_CENTER__tenable", run_ref, center_ref))
        out.summary = f"{credential.qualified}: {len(read)} read, {len(not_read)} not read, {len(out.nodes) - 2} inventory node(s)"
        return out

    def _inventory(
        self,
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
                not_read.append({"scope": f"inventory:{entry.id}", "reason": reason})
                if entry.read_by == "admin_or_main":
                    warnings.append("INVENTORY_NOT_VISIBLE")
                self.record_warn(_SITE_NOT_READ, "INVENTORY_NOT_READ", f"{credential.qualified}: {entry.id} was not read ({reason}); nothing of it was withdrawn.")
                return
            records = inventory.records_of(reply.response)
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
        out.nodes.extend(staged.nodes)
        out.edges.extend(staged.edges)
        read.append(f"inventory:{entry.id}")
        if entry.withdrawable and complete and not staged.unkeyed:
            for number, row in enumerate(store.current_rows(entry.entity_type, instance_key, entry.constants)):
                if str(row[entry.key_field]) not in staged.ids:
                    out.nodes.append(inventory.withdrawn_node(entry, row, f"{tag}:{entry.id}:w{number}", dims))
        if entry.id == "scan_results":
            self._scanners_of_results(staged, client, instance_key, center_ref, tag, out, not_read)
        for entity_type, key, ref in staged.observed:
            out.edges.append(inventory.edge_between(f"{ref}:seen", RUN_EDGE, ref, f"{tag}:run"))
            out.claims.append({"edge_type": RUN_EDGE, "anchor": {"entity_type": entity_type, "key": key}, "direction": "outbound", "read": "complete"})

    def _scanners_of_results(self, staged: inventory.Staged, client: SecurityCenterClient, instance_key: str, center_ref: str, tag: str, out: _Instance, not_read: list[dict[str, str]]) -> None:
        """Link each scan result to every scanner its detail record names (req-tenable-scan-result-4).

        A scanner the inventory did not return is written from the fields the detail carries; a detail read
        that fails leaves the result without scanner edges and is counted.
        """
        scanner_type = "tenable__tenable_scanner"
        known = {n["node"]["scanner_id"] for n in out.nodes if n["entity"]["entity_type"] == scanner_type and n["node"].get("scanner_kind") == "active"}
        failed = 0
        for _entity_type, key, ref in list(staged.observed):
            result_id = key["scan_result_id"]
            try:
                # Bound now: the ceiling may abandon this call while the loop moves on.
                reply = _bounded(lambda rid=result_id: client.get("scan_result", path_id=rid), "scan-result-detail")
            except (ReadFailed, CeilingExceeded):
                failed += 1
                continue
            progress = reply.response.get("progress") if isinstance(reply.response, dict) else None
            scanners = progress.get("scanners") if isinstance(progress, dict) else None
            for number, scanner in enumerate(s for s in (scanners if isinstance(scanners, list) else []) if isinstance(s, dict)):
                scanner_id = inventory.as_returned(scanner.get("id"))
                if not scanner_id or not scanner_id.isdigit():
                    continue
                key_of = {"instance_key": instance_key, "scanner_kind": "active", "scanner_id": scanner_id}
                if scanner_id not in known and not store.exists(scanner_type, key_of):
                    scanner_ref = f"{ref}:scanner:{number}"
                    fields = {**key_of, "name": inventory.as_returned(scanner.get("name")), "state": inventory.CURRENT}
                    out.nodes.append(inventory.envelope(scanner_ref, scanner_type, fields["name"] or f"scanner {scanner_id}", fields, {**_model(scanner_type).DEFAULT_DIMENSIONS, "tenable.instance": instance_key}))
                    out.edges.append(inventory.edge_between(f"{scanner_ref}:managed", "MANAGED_BY_SECURITY_CENTER__tenable", scanner_ref, center_ref))
                    out.edges.append(inventory.edge_between(f"{scanner_ref}:seen", RUN_EDGE, scanner_ref, f"{tag}:run"))
                    out.claims.append({"edge_type": RUN_EDGE, "anchor": {"entity_type": scanner_type, "key": key_of}, "direction": "outbound", "read": "complete"})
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
        plugins = self._plugins(client, every, instance_key, tag, out, counters)
        hosts: dict[str, str] = {}
        for repository in repositories:
            self._repository(repository, walks, plugins, hosts, applied, instance_key, tag, out, not_read, warnings, counters, view_changed=view_changed)

    def _plugins(self, client: SecurityCenterClient, records: list[dict[str, Any]], instance_key: str, tag: str, out: _Instance, counters: dict[str, int]) -> dict[str, results.PluginSeen]:
        """One plugin node per distinct plugin id the run saw, and the vulnerability records their CVEs name (req-tenable-plugin, req-tenable-neutral-4, -5)."""
        cves = results.distinct_cves(records)
        names = {inventory.as_returned(r.get("pluginID")): inventory.as_returned(r.get("pluginName")) for r in records}
        out_map: dict[str, results.PluginSeen] = {}
        scores: dict[str, dict[str, Any] | None] = {}
        dims = _dimensions(_model(results.PLUGIN), instance_key)
        for number, plugin_id in enumerate(sorted((p for p in names if p and p.isdigit()), key=int)):
            try:
                reply = _bounded(lambda pid=plugin_id: client.get("plugin", path_id=pid), "plugin")
                response = reply.response if contract.validate("plugin", reply.response) is None else None
            except (ReadFailed, CeilingExceeded):
                response = None
            if response is None:
                counters["plugins_not_read"] = counters.get("plugins_not_read", 0) + 1
            seen = cves.get(plugin_id, Counter())
            if len(seen) > 1:
                counters["cve_disagreements"] = counters.get("cve_disagreements", 0) + 1
            cve = seen.most_common(1)[0][0] if seen else None
            fields = results.plugin_fields(response, instance_key, plugin_id, cve, names.get(plugin_id))
            ref = f"{tag}:plugin:{number}"
            out.nodes.append(inventory.envelope(ref, results.PLUGIN, fields.get("name") or f"plugin {plugin_id}", fields, dims))
            family = inventory.as_returned(inventory.lookup(response, "family.id")) if isinstance(response, dict) else None
            if family and family.isdigit():
                out.edges.append(inventory.edge_to_key(f"{ref}:family", "IN_PLUGIN_FAMILY__tenable", ref, "tenable__tenable_plugin_family", {"instance_key": instance_key, "family_id": family}))
            ids = tuple(results.cve_ids(cve))
            for index, cve_id in enumerate(c for c in ids if neutral.usable(c)):
                out.edges.append(inventory.edge_to_key(f"{ref}:cve:{index}", "ABOUT_VULNERABILITY__tenable", ref, neutral.VULNERABILITY, {"vuln_id": cve_id}))
                # The lowest plugin id with a score scores the record, so the choice does not depend on read order.
                if scores.get(cve_id) is None:
                    scores[cve_id] = neutral.score(fields)
            family_name = inventory.as_returned(inventory.lookup(response, "family.name")) if isinstance(response, dict) else None
            out_map[plugin_id] = results.PluginSeen(ref, fields.get("plugin_type"), ids, fields.get("cpe"), family_name)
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
        for view, done in ((results.CUMULATIVE, cumulative), (results.PATCHED, patched)):
            for record in done.records:
                try:
                    keyed = results.key_record(record, instance_key)
                except UnkeyableError:
                    unkeyable += 1
                    continue
                fields = keyed.fields
                if fields["plugin_id"] in applied.exclude_plugin_ids:
                    continue
                plugin = plugins.get(fields["plugin_id"])
                entity_type = results.COMPLIANCE if results.is_compliance(record, plugin.plugin_type if plugin else None) else results.FINDING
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
                    self._seen(out, results.HOST, {"instance_key": instance_key, "host_key": fields["host_key"]}, host_ref, tag)
        current: list[tuple[str, dict[str, Any], list[dict[str, str]]]] = []
        for number, ((entity_type, key), fields) in enumerate(seen.items()):
            fields.pop("_view")
            kind = "finding" if entity_type == results.FINDING else "compliance"
            ref = f"{tag}:{kind}:{repository.id}:{number}"
            linked: list[dict[str, str]] = []
            if entity_type == results.FINDING:
                linked = self._parse(fields, plugins.get(fields["plugin_id"]), ref, hosts, instance_key, tag, out)
            counters[fields["parse_state"]] = counters.get(fields["parse_state"], 0) + 1
            name = f"{fields['plugin_id']} on {neutral.label(fields)}:{fields['port']}"
            out.nodes.append(inventory.envelope(ref, entity_type, name, fields, _dimensions(_model(entity_type), instance_key)))
            plugin = plugins.get(fields["plugin_id"])
            if plugin is not None:
                out.edges.append(inventory.edge_between(f"{ref}:plugin", "ABOUT_PLUGIN__tenable", ref, plugin.ref))
            out.edges.append(inventory.edge_between(f"{ref}:host", "ABOUT_HOST__tenable", ref, hosts[fields["host_key"]]))
            self._seen(out, entity_type, {"instance_key": instance_key, "assertion_key": key}, ref, tag)
            if entity_type == results.FINDING and fields["state"] == "current":
                current.append((ref, fields, linked))
        if unkeyable:
            counters["entries_not_stored"] = counters.get("entries_not_stored", 0) + unkeyable
        current_list = lists.most_common(1)[0][0] if lists else None
        if current_list is not None:
            self._set_repository_uniqueness(out, repository.id, current_list)
        before = store.repository_uniqueness(instance_key, repository.id)
        uniqueness_changed = before is not None and current_list is not None and before != current_list
        if uniqueness_changed:
            warnings.append("HOST_UNIQUENESS_CHANGED")
        cves_of = {pid: list(p.cves) for pid, p in plugins.items()}
        open_ = neutral.exposures(current, cves_of)
        resolving = cumulative.complete and patched.complete and not unkeyable and not applied.incremental and not view_changed and not uniqueness_changed
        if not resolving:
            if cumulative.complete and patched.complete:
                why = "incremental filter" if applied.incremental else "the credential's view changed" if view_changed else "the host uniqueness list changed" if uniqueness_changed else "entries could not be stored"
                not_read.append({"scope": f"resolution:repository:{repository.id}", "reason": f"nothing resolved by absence: {why}"})
            neutral.emit(out, instance_key, tag, repository.id, open_, {}, hosts)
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

    def _parse(self, fields: dict[str, Any], plugin: results.PluginSeen | None, ref: str, hosts: dict[str, str], instance_key: str, tag: str, out: _Instance) -> list[dict[str, str]]:
        """Parse one finding, link the packages its parser vouches for, and write the program it names.

        Returns the package keys this finding's FOUND_IN_PACKAGE edges reach. A package the grid does not hold
        is created with its key fields only (ruled 2026-11-19, Q62), once per run. A finding whose parser ran
        claims its FOUND_IN_PACKAGE edges, so an armed run retires one to a version the output no longer names
        (ruled 2026-11-19, Q63a); any other parse state claims nothing, and its last link stays.
        """
        parsed = parsers.parse(fields, plugin.cpe if plugin else None, plugin.family if plugin else None)
        fields.update(parse_state=parsed.state, parser_version=parsed.version, package_observations=parsed.stored())
        linked = []
        for index, observation in enumerate(parsed.packages or []):
            key = observation.package_key()
            if key is None:
                continue
            ident = tuple(sorted(key.items()))
            if ident not in out.packages:
                out.packages[ident] = store.exists(neutral.PACKAGE, key)
                if not out.packages[ident]:
                    # The envelope name must be the package's own name field (GRIFT checks the projection).
                    out.nodes.append(inventory.envelope(f"{tag}:package:{len(out.packages)}", neutral.PACKAGE, key["name"], dict(key), dict(_model(neutral.PACKAGE).DEFAULT_DIMENSIONS)))
            out.edges.append(inventory.edge_to_key(f"{ref}:package:{index}", "FOUND_IN_PACKAGE__tenable", ref, neutral.PACKAGE, key))
            linked.append(key)
        if parsed.state == "parsed":
            anchor = {"entity_type": results.FINDING, "key": {"instance_key": instance_key, "assertion_key": fields["assertion_key"]}}
            out.claims.append({"edge_type": "FOUND_IN_PACKAGE__tenable", "anchor": anchor, "direction": "outbound", "read": "complete"})
        if parsed.services and fields["state"] == "current":
            service = parsed.services[0]
            program_key = {"instance_key": instance_key, "host_key": fields["host_key"], "transport": fields["protocol"], "port_number": fields["port"]}
            program_ref = f"{ref}:program"
            program = {**program_key, "service_name": service.service_name[:255], "detecting_plugin_id": fields["plugin_id"], "evidence": service.evidence}
            name = f"{service.service_name} on {neutral.label(fields)}:{fields['port']}/{fields['protocol']}"
            out.nodes.append(inventory.envelope(program_ref, results.PROGRAM, name, program, _dimensions(_model(results.PROGRAM), instance_key)))
            out.edges.append(inventory.edge_between(f"{program_ref}:hosted", "HOSTS_PROGRAM__tenable", hosts[fields["host_key"]], program_ref))
            self._seen(out, results.PROGRAM, program_key, program_ref, tag)
        return linked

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
        missing = {row["plugin_id"] for row in stored if row["plugin_id"] not in cves_of}
        cves_of = {**cves_of, **{pid: results.cve_ids(cve) for pid, cve in store.plugin_cves(instance_key, missing).items()}}
        unread = [row for row in stored if (results.FINDING, row["assertion_key"]) not in seen and not applied.covers(row)]
        mitigated = [fields for (entity_type, _key), fields in seen.items() if entity_type == results.FINDING and fields["state"] == "resolved"]
        candidates = {**neutral.pairs(stored, cves_of), **neutral.pairs(mitigated, cves_of)}
        still_open = set(open_) | set(neutral.pairs(unread, cves_of))
        resolved = {pair: name for pair, name in candidates.items() if pair not in still_open}
        held = store.neutral_keys(neutral.SOURCE, {neutral_key(instance_key, host, cve) for host, cve in resolved})
        resolved = {(host, cve): name for (host, cve), name in resolved.items() if neutral_key(instance_key, host, cve) in held}
        neutral.emit(out, instance_key, tag, repository_id, open_, resolved, hosts)

    @staticmethod
    def _seen(out: _Instance, entity_type: str, key: dict[str, str], ref: str, tag: str) -> None:
        out.edges.append(inventory.edge_between(f"{ref}:seen", RUN_EDGE, ref, f"{tag}:run"))
        out.claims.append({"edge_type": RUN_EDGE, "anchor": {"entity_type": entity_type, "key": key}, "direction": "outbound", "read": "complete"})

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
    def _document(nodes: list[dict[str, Any]], edges: list[dict[str, Any]], claims: list[dict[str, Any]], written: list[str]) -> dict[str, Any]:
        container: dict[str, Any] = {
            "batch_entity": {"entity_id": str(uuid.uuid4()), "entity_type": "batch", "name": "Tenable collection", "dimensions": {}},
            "batch_node": {
                "source": "tap_plugin.tenable.collectors.tenable_collector",
                "name": "Tenable collection",
                "description": "One run of the Tenable collector.",
                "description_json": {"format": "tap.tenable.collection-v0", "data": {"instances": written}},
            },
            "nodes": nodes,
            "edges": edges,
        }
        if claims:
            container["edge_cases"] = {"authority": claims}
        return {"metadata": {"grift_version": "0"}, "_reserved": {}, "batches": [container]}


def _drop_dangling(out: _Instance, not_read: list[dict[str, str]]) -> None:
    """Keep an edge to a node by key only when that node is in this batch or already on the grid.

    GRIFT refuses a whole batch for one dangling endpoint, so an edge whose target this run did not read
    (a rule's plugin before plugins are collected, an asset list not visible) is left unwritten and
    counted on the run, by edge type (req-tenable-risk-rules-4).
    """
    staged = {(n["entity"]["entity_type"], tuple(sorted((k, str(n["node"].get(k))) for k in _key_fields(n["entity"]["entity_type"])))) for n in out.nodes}
    kept, dropped = [], {}
    for edge in out.edges:
        target = edge["edge"].get("to_key")
        if target is not None:
            ident = (target["entity_type"], tuple(sorted((k, str(v)) for k, v in target["key"].items())))
            if ident not in staged and not store.exists(target["entity_type"], target["key"]):
                dropped[edge["edge"]["edge_type"]] = dropped.get(edge["edge"]["edge_type"], 0) + 1
                continue
        kept.append(edge)
    out.edges = kept
    for edge_type, count in sorted(dropped.items()):
        not_read.append({"scope": f"edge:{edge_type}", "reason": f"{count} edge(s) left unwritten: the target was not read in this run and is not on the grid"})


def _key_fields(entity_type: str) -> tuple[str, ...]:
    return tuple(_model(entity_type).NATURAL_KEY)


def _credential(probed: probe_module.Probe) -> dict[str, str | None]:
    """The credential's identity as the run records it: ids only, never a name (req-tenable-probe-4)."""
    return {"user_id": probed.user_id, "role": probed.role_id, "organization": probed.organization_id, "group": probed.group_id}


def _model(entity_type: str) -> Any:
    from tap_grid.registry import get_model_class

    return get_model_class(entity_type)


__all__ = ["TenableCollector", "TenableCollectorError"]

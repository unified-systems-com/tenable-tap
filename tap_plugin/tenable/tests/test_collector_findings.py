"""Findings, plugins and resolution end to end against a canned console (slice 2b).

No socket is opened; the import is the real GRIFT importer. Records are shaped from Tenable's
documented vulndetails examples, not recorded from an instance.
"""

import functools
import json
import socket

import pytest
import tap_plugin.tenable.models  # noqa: F401 — trigger model registration

from tap_grid.models import Edge
from tap_plugin.tenable.collectors.tenable_collector import collector as collector_module
from tap_plugin.tenable.collectors.tenable_collector import results as results_module
from tap_plugin.tenable.collectors.tenable_collector.collector import TenableCollector
from tap_plugin.tenable.models import TenableFinding, TenableObservedHost, TenablePlugin, TenableRepository, TenableScanRun
from tap_plugin.tenable.tests.fakes import FakeAdapter, envelope_payload, install_secrets, no_sleep, ok, raw, run_collector, sealed, settings_for, write_envelope
from tap_plugin.tenable.transport import SecurityCenterClient

NOW = 1_800_000_000
DAY = 86400


def record(plugin="19506", ip="10.0.0.5", port="443", uniqueness="repositoryID,ip,dnsName", repo="1", **over):
    base = {
        "pluginID": plugin, "port": port, "protocol": "TCP", "ip": ip, "dnsName": "web01.corp.example", "hostUniqueness": uniqueness,
        "hostUUID": "h-1", "repository": {"id": repo, "name": "main"}, "severity": {"id": "3", "name": "High"},
        "firstSeen": str(NOW - 10 * DAY), "lastSeen": str(NOW - DAY), "pluginText": "<plugin_output>x</plugin_output>",
        "cve": "CVE-2026-0001,CVE-2026-0002", "pluginName": "Name of " + plugin,
    }
    base.update(over)
    return base


#: The inventory lists the manifest reads, each answered empty (the asset and scan-result lists are {usable: []}).
INVENTORY_PATHS = {
    "/rest/pluginFamily": [],
    "/rest/scanner": [],
    "/rest/passivescanner": [],
    "/rest/zone": [],
    "/rest/scanResult": {"usable": []},
    "/rest/acceptRiskRule": [],
    "/rest/recastRiskRule": [],
    "/rest/asset": {"usable": [], "manageable": []},
}


class Console:
    """One console with repository 1 (IPv4); each view's records can be changed between runs."""

    def __init__(self):
        self.views = {"cumulative": [record()], "patched": []}
        self.failing = set()
        self.invalid = set()
        self.plugins = {"19506": {"id": "19506", "name": "Nessus Scan Information", "type": "active", "family": {"id": "11"}, "cvssV3BaseScore": "7.5"}}
        self.repositories = [{"id": "1", "name": "main", "dataFormat": "IPv4", "activeVulnsLifetime": "365"}]
        #: What GET /rest/system answers; None leaves the fake's default (install uuid "abc").
        self.system = None
        self.sent_filters = []  # each analysis query's filters, by source type, as sent

    def adapter(self):
        def analysis(sent):
            view = sent.body["sourceType"]
            self.sent_filters.append((view, sent.body["query"]["filters"]))
            if view in self.failing:
                return raw(500, json.dumps({"error_code": 1, "error_msg": "x"}))
            if view in self.invalid:
                return ok({"results": "not a list"})
            start, end = sent.body["startOffset"], sent.body["endOffset"]
            page = self.views[view][start:end]
            return ok({"totalRecords": str(len(self.views[view])), "results": page})

        def plugin(sent):
            pid = sent.path.rsplit("/", 1)[-1]
            return ok(self.plugins[pid]) if pid in self.plugins else raw(404, json.dumps({"error_code": 404, "error_msg": "no"}))

        routes = {
            ("GET", "/rest/status"): [ok({})],
            ("GET", "/rest/currentUser"): [ok({"id": "7", "role": {"id": "3"}, "group": {"id": "2"}, "organization": {"id": "1"}})],
            ("GET", "/rest/currentOrganization"): [ok({"id": "1", "zones": []})],
            ("GET", "/rest/feed"): [ok({"active": {"updateTime": str(NOW)}, "passive": {"updateTime": str(NOW)}})],
            ("GET", "/rest/repository"): lambda sent: ok(self.repositories),
            ("POST", "/rest/analysis"): analysis,
            # Every inventory list answers, empty, so the console's scope ends complete (req-tenable-run-report-1)
            # and a run of tap's real path reaches reconcile.
            **{("GET", path): [ok(empty)] for path, empty in INVENTORY_PATHS.items()},
        }
        if self.system is not None:
            routes[("GET", "/rest/system")] = [ok(self.system)]
        adapter = FakeAdapter(routes=routes)
        for pid in {"19506", "10863", "1", "2", *self.plugins}:
            adapter.routes[("GET", f"/rest/plugin/{pid}")] = plugin
        return adapter


@pytest.fixture(autouse=True)
def no_sockets(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("these tests must not open a socket")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(results_module, "now", lambda: NOW)


@pytest.fixture
def secrets(tmp_path, monkeypatch):
    write_envelope(tmp_path, envelope_payload("sc-one"))
    install_secrets(monkeypatch, tmp_path, collector_module)
    return tmp_path


def run(monkeypatch, console):
    monkeypatch.setattr(collector_module, "SecurityCenterClient", functools.partial(SecurityCenterClient, sleep=no_sleep()))
    monkeypatch.setattr(TenableCollector, "TRANSPORT", console.adapter())
    monkeypatch.setattr(TenableCollector, "_armed", lambda self: True)
    return RunView(run_collector(TenableCollector))


class RunView:
    """A run's scan-run node, with how the run went read from the report core would store (req-tenable-run-report).

    ``counters`` are the report's component counts, ``warnings`` its warning codes and ``scopes`` its scopes by
    (kind, key); any other attribute is the node's.
    """

    def __init__(self, collector):
        self.collector = collector
        self.node = TenableScanRun.objects.get(run_id=str(collector.config.collection_job_entity_id))
        done = sealed(collector)
        self.conclusion = done.conclusion
        self.counters = done.report["counts"]["component"]
        self.warnings = [{"code": code} for code in done.report["counts"]["diagnostics"]["warn"]["by_code"]]
        self.scopes = {(s["kind"], s["key"]): s for s in done.report["scopes"]}
        self.extensions = done.report.get("extensions", {})

    def __getattr__(self, name):
        return getattr(self.node, name)


def finding(**filters):
    return TenableFinding.objects.get(**filters)


def live(edge_type):
    return Edge.objects.filter(edge_type=edge_type, entity__deleted_at__isnull=True)


@pytest.mark.django_db
class TestFindings:
    @pytest.mark.spec("req-tenable-findings-1")
    @pytest.mark.spec("req-tenable-observed-host-1")
    def test_one_finding_per_assertion_across_runs_with_its_host(self, secrets, monkeypatch):
        console = Console()
        run(monkeypatch, console)
        run(monkeypatch, console)
        (row,) = TenableFinding.objects.all()
        assert row.state == "current" and row.plugin_id == "19506" and row.port == "443" and row.protocol == "TCP"
        assert TenableObservedHost.objects.get().host_key == row.host_key
        assert live("ABOUT_HOST__tenable").count() == 1 and live("ABOUT_PLUGIN__tenable").count() == 1

    @pytest.mark.spec("req-tenable-plugin-1")
    @pytest.mark.spec("req-tenable-plugin-5")
    def test_one_plugin_node_holds_the_cve_string_and_findings_hold_none(self, secrets, monkeypatch):
        console = Console()
        console.views["cumulative"] = [record(), record(ip="10.0.0.6", dnsName="web02.corp.example")]
        run(monkeypatch, console)
        plugin = TenablePlugin.objects.get()
        assert plugin.cve == "CVE-2026-0001,CVE-2026-0002" and plugin.read_state == "read" and plugin.cvss_v3_base_score == "7.5"
        assert TenableFinding.objects.count() == 2 and not hasattr(TenableFinding, "cve")

    @pytest.mark.spec("req-tenable-plugin-4")
    def test_an_unread_plugin_is_still_written_from_its_findings(self, secrets, monkeypatch):
        console = Console()
        console.views["cumulative"] = [record(plugin="10863")]
        last = run(monkeypatch, console)
        plugin = TenablePlugin.objects.get()
        assert (plugin.read_state, plugin.read_detail, plugin.name) == ("read_failed", "HTTP 404", "Name of 10863") and last.counters["plugins_not_read"] == 1
        assert TenableFinding.objects.count() == 1

    @pytest.mark.spec("req-tenable-plugin-9")
    def test_each_unread_plugin_is_named_with_its_cause(self, secrets, monkeypatch):
        # TENABLE-3 (owner ruling Q89, D1): the run says which plugins were not read and why, not only how many.
        console = Console()
        console.plugins["2"] = {"id": 2, "name": "an id that is not a string"}
        console.views["cumulative"] = [record(), record(plugin="10863", port="1"), record(plugin="2", port="2")]
        last = run(monkeypatch, console)
        states = {p.plugin_id: (p.read_state, p.read_detail) for p in TenablePlugin.objects.all()}
        assert states == {"19506": ("read", None), "10863": ("read_failed", "HTTP 404"), "2": ("invalid_reply", "plugin: id: fails 'type'")}
        assert (last.counters["plugins_not_read"], last.counters["plugin_reads_failed"], last.counters["plugin_replies_invalid"]) == (2, 1, 1)
        block = last.extensions["tenable.plugins_not_read"]
        assert block["schema_version"] == "1"
        assert sorted(block["data"]["plugins"], key=lambda p: p["plugin_id"]) == [
            {"plugin_id": "10863", "cause": "read_failed", "detail": "HTTP 404"},
            {"plugin_id": "2", "cause": "invalid_reply", "detail": "plugin: id: fails 'type'"},
        ]

    @pytest.mark.spec("req-tenable-plugin-9")
    def test_a_read_past_the_ceiling_is_its_own_cause(self, secrets, monkeypatch):
        from tap_cares.collectors import CeilingExceeded

        from tap_plugin.tenable.collectors.tenable_collector import collector as collector_module

        assert collector_module._plugin_read(CeilingExceeded("plugin")) == (None, "ceiling_exceeded", None, [])

    @pytest.mark.spec("req-tenable-plugin-9")
    def test_every_plugin_read_leaves_the_block_empty(self, secrets, monkeypatch):
        assert run(monkeypatch, Console()).extensions["tenable.plugins_not_read"]["data"] == {"plugins": []}

    @pytest.mark.spec("req-tenable-findings-3")
    def test_an_unkeyable_entry_is_counted_and_blocks_resolution(self, secrets, monkeypatch):
        console = Console()
        run(monkeypatch, console)
        console.views["cumulative"] = [record(dnsName=None)]
        last = run(monkeypatch, console)
        assert last.counters["entries_not_stored"] == 1 and finding().state == "current"

    @pytest.mark.spec("req-tenable-scanner-run-5")
    def test_a_repeated_assertion_is_stored_once_and_counted(self, secrets, monkeypatch):
        console = Console()
        console.views["cumulative"] = [record(), record()]
        last = run(monkeypatch, console)
        assert TenableFinding.objects.count() == 1 and last.counters["duplicate_assertions"] == 1

    @pytest.mark.spec("req-tenable-repository-2")
    def test_the_observation_path_follows_the_plugin_and_the_repository(self, secrets, monkeypatch):
        console = Console()
        console.plugins["10863"] = {"id": "10863", "type": "passive"}
        console.views["cumulative"] = [record(), record(plugin="10863", port="80")]
        run(monkeypatch, console)
        assert {f.plugin_id: f.observation_path for f in TenableFinding.objects.all()} == {"19506": "network", "10863": "passive"}

    @pytest.mark.spec("req-tenable-plugin-1")
    def test_a_plugin_name_longer_than_the_spine_lands_whole_on_the_node(self, secrets, monkeypatch):
        # A DISA STIG audit title runs past 255 characters; the model holds 512. The batch must import, the
        # node keep the whole name, and the spine hold the model's get_name() cut to 255.
        long_name = "RHEL-08-010370 - RHEL 8 must prevent the installation of software " + "x" * 262
        assert len(long_name) == 328
        console = Console()
        console.plugins["19506"] = {**console.plugins["19506"], "name": long_name}
        last = run(monkeypatch, console)
        plugin = TenablePlugin.objects.get()
        assert last.conclusion != "failed" and plugin.name == long_name
        assert plugin.entity.name == long_name[:255]

    @pytest.mark.spec("req-tenable-response-contract-8")
    def test_vendor_text_past_any_assumed_length_lands_whole(self, secrets, monkeypatch):
        # Job 44 (2026-12-03): an Ubuntu kernel advisory's 545-character title refused the reference batch at the
        # model's 512. Tenable documents no length, so the name and its sibling lists land whole, however long.
        console = Console()
        name = "Ubuntu 20.04 LTS / 22.04 LTS : Linux kernel vulnerabilities (USN-0000-1) " + ", ".join(f"linux-flavour-{n}" for n in range(120))
        assert len(name) > 2000
        ports = ", ".join(str(n) for n in range(1, 400))
        console.plugins["19506"] = {**console.plugins["19506"], "name": name, "requiredPorts": ports, "exploitFrameworks": "Metasploit, " * 100, "exploitEase": "e" * 1000}
        last = run(monkeypatch, console)
        plugin = TenablePlugin.objects.get()
        assert last.conclusion != "failed" and plugin.name == name and plugin.required_ports == ports
        assert len(plugin.exploit_frameworks) == 1200 and len(plugin.exploit_ease) == 1000 and not plugin.truncated_fields
        assert TenableFinding.objects.count() == 1

    @pytest.mark.spec("req-tenable-response-contract-8")
    def test_a_key_value_past_its_column_is_cut_with_a_digest_named_and_warned(self, secrets, monkeypatch):
        from tap_plugin.tenable.identity import KEY_MAX
        from tap_plugin.tenable.identity import fit_key

        console = Console()
        # Past what every index over a key can hold (tenable Q94): the one length a key value still has.
        bound = KEY_MAX
        repo, port = "7" * (bound + 6), "4" * (bound + 6)
        console.repositories = [{**console.repositories[0], "id": repo}]
        console.views["cumulative"] = [record(repo=repo, port=port), record(repo=repo, port="4" * (bound + 5) + "5")]
        last = run(monkeypatch, console)
        assert last.conclusion != "failed"
        stored_repo = TenableRepository.objects.get()
        assert stored_repo.repository_id == fit_key(repo, bound) and len(stored_repo.repository_id) == bound and "~" in stored_repo.repository_id
        assert stored_repo.truncated_fields == ["repository_id"]
        findings = list(TenableFinding.objects.order_by("port"))
        # Two ports sharing a head stay two findings: the digest keeps them apart.
        assert len(findings) == 2 and len({f.port for f in findings}) == 2
        assert {f.repository_id for f in findings} == {stored_repo.repository_id}
        assert all(f.truncated_fields == ["repository_id", "port"] for f in findings)
        assert TenableObservedHost.objects.get().truncated_fields == ["repository_id"]
        assert {"code": "KEY_VALUE_CUT"} in last.warnings and last.counters["key_values_cut"] == 4
        again = run(monkeypatch, console)
        assert TenableFinding.objects.count() == 2 and TenableRepository.objects.count() == 1 and again.conclusion != "failed"

    @pytest.mark.spec("req-tenable-response-contract-8")
    def test_ids_ports_and_protocols_past_the_old_32_land_whole(self, secrets, monkeypatch):
        # Tenable Q94: Security Center documents no length for an id, port or protocol, so their columns are unbounded.
        console = Console()
        repo, plugin_id, port, protocol = "7" * 40, "9" * 40, "4" * 40, "P" * 40
        console.repositories = [{**console.repositories[0], "id": repo}]
        console.plugins[plugin_id] = {**console.plugins["19506"], "id": plugin_id}
        console.views["cumulative"] = [record(repo=repo, plugin=plugin_id, port=port, protocol=protocol)]
        last = run(monkeypatch, console)
        finding = TenableFinding.objects.get()
        assert (finding.repository_id, finding.plugin_id, finding.port, finding.protocol) == (repo, plugin_id, port, protocol)
        assert finding.truncated_fields == [] and TenableRepository.objects.get().repository_id == repo
        assert TenablePlugin.objects.get().plugin_id == plugin_id and {"code": "KEY_VALUE_CUT"} not in last.warnings

    @pytest.mark.spec("req-tenable-response-contract-8")
    def test_a_plugin_id_past_its_column_is_read_whole_and_keyed_cut(self, secrets, monkeypatch):
        # AI review on #42: the plugin node and its results must cut a long id the same way, or the reference batch
        # refuses it and the finding cannot reach its plugin. The read still asks Security Center for the whole id.
        from tap_plugin.tenable.identity import KEY_MAX
        from tap_plugin.tenable.identity import fit_key

        console = Console()
        long_id = "8" * (KEY_MAX + 6)
        console.plugins[long_id] = {**console.plugins["19506"], "id": long_id}
        console.views["cumulative"] = [record(plugin=long_id)]
        last = run(monkeypatch, console)
        plugin = TenablePlugin.objects.get()
        assert last.conclusion != "failed" and plugin.plugin_id == fit_key(long_id, KEY_MAX) and plugin.truncated_fields == ["plugin_id"]
        assert plugin.read_state == "read" and plugin.name == "Nessus Scan Information"
        finding = TenableFinding.objects.get()
        assert finding.plugin_id == plugin.plugin_id
        assert Edge.objects.filter(edge_type="ABOUT_PLUGIN__tenable", from_entity_id=finding.entity_id, to_entity_id=plugin.entity_id).exists()

    @pytest.mark.spec("req-tenable-response-contract-8")
    def test_an_excluded_long_plugin_id_stays_excluded_after_its_cut(self, tmp_path, monkeypatch):
        # AI review on #42, round 2: the exclusion names the whole id and the finding holds the cut one.
        from tap_plugin.tenable.identity import KEY_MAX

        long_id = "8" * (KEY_MAX + 6)
        write_envelope(tmp_path, envelope_payload("sc-one", scope={"exclude_plugin_ids": [long_id]}))
        install_secrets(monkeypatch, tmp_path, collector_module)
        console = Console()
        console.plugins[long_id] = {**console.plugins["19506"], "id": long_id}
        console.views["cumulative"] = [record(plugin=long_id), record()]
        run(monkeypatch, console)
        assert [f.plugin_id for f in TenableFinding.objects.all()] == ["19506"]

    @pytest.mark.spec("req-tenable-run-configuration-5")
    def test_concurrent_plugin_reads_each_land_on_their_own_plugin(self, secrets, monkeypatch):
        console = Console()
        ids = [str(n) for n in range(101, 113)]
        console.views["cumulative"] = [record(plugin=pid, port=str(1000 + n)) for n, pid in enumerate(ids)]
        adapter = console.adapter()
        for pid in ids:
            adapter.routes[("GET", f"/rest/plugin/{pid}")] = lambda sent, pid=pid: ok({"id": pid, "name": f"read {pid}", "type": "active", "family": {"id": "11"}})
        monkeypatch.setattr(TenableCollector, "TRANSPORT", adapter)
        monkeypatch.setattr(collector_module, "SecurityCenterClient", functools.partial(SecurityCenterClient, sleep=no_sleep()))
        monkeypatch.setattr(TenableCollector, "_armed", lambda self: True)
        run_collector(TenableCollector, settings={**settings_for("sc-one"), "detail_concurrency": 8})
        assert {p.plugin_id: p.name for p in TenablePlugin.objects.all()} == {pid: f"read {pid}" for pid in ids}


@pytest.mark.django_db
class TestResolution:
    @pytest.mark.spec("req-tenable-mitigation-2")
    def test_a_patched_result_is_resolved_as_tenable_mitigated(self, secrets, monkeypatch):
        console = Console()
        console.views = {"cumulative": [], "patched": [record(lastMitigated=str(NOW - DAY), hasBeenMitigated="1")]}
        run(monkeypatch, console)
        row = finding()
        assert (row.state, row.resolution_source, row.last_mitigated) == ("resolved", "tenable_mitigated", str(NOW - DAY))

    @pytest.mark.spec("req-tenable-mitigation-3")
    def test_a_result_in_both_views_is_current(self, secrets, monkeypatch):
        console = Console()
        console.views["patched"] = [record()]
        run(monkeypatch, console)
        assert finding().state == "current"

    @pytest.mark.spec("req-tenable-states-3")
    @pytest.mark.spec("req-tenable-states-5")
    def test_a_result_no_longer_reported_resolves_and_a_returning_one_reopens(self, secrets, monkeypatch):
        console = Console()
        run(monkeypatch, console)
        console.views["cumulative"] = []
        run(monkeypatch, console)
        row = finding()
        assert (row.state, row.resolution_source, row.plugin_text) == ("resolved", "not_reported", "<plugin_output>x</plugin_output>")
        console.views["cumulative"] = [record()]
        run(monkeypatch, console)
        assert (finding().state, finding().resolution_source) == ("current", None)

    @pytest.mark.spec("req-tenable-probe-4")
    def test_a_changed_credential_view_resolves_nothing_by_absence(self, secrets, monkeypatch):
        console = Console()
        run(monkeypatch, console)
        console.views["cumulative"] = []
        console.repositories.append({"id": "2", "name": "new", "dataFormat": "IPv4"})
        changed = run(monkeypatch, console)
        assert {"code": "CREDENTIAL_VIEW_CHANGED"} in changed.warnings and finding().state == "current"
        # ID5: a changed view is drift, so the run also ends partial (identity_drift); the next run compares with this one.
        assert changed.scopes[("console", "inventory")]["reason"] == "identity_drift"
        unchanged = run(monkeypatch, console)
        assert {"code": "CREDENTIAL_VIEW_CHANGED"} not in unchanged.warnings and finding().resolution_source == "not_reported"

    @pytest.mark.spec("req-tenable-scanner-run-7")
    def test_a_changed_address_resolves_nothing_by_absence_for_one_run(self, secrets, monkeypatch):
        # Owner ruling IR4 (2026-12-07, tenable Q97): identity drift blocks resolution by absence for that run.
        console = Console()
        run(monkeypatch, console)
        console.views["cumulative"] = []
        write_envelope(secrets, envelope_payload("sc-one", base_url="https://proxy.example:8443"))
        install_secrets(monkeypatch, secrets, collector_module)
        drifted = run(monkeypatch, console)
        assert {"code": "INSTANCE_ADDRESS_CHANGED"} in drifted.warnings and finding().state == "current"
        # ID3: the drifted run holds its standing scope and ends partial.
        assert drifted.conclusion == "partial" and drifted.scopes[("console", "inventory")]["reason"] == "identity_drift"
        steady = run(monkeypatch, console)
        assert {"code": "INSTANCE_ADDRESS_CHANGED"} not in steady.warnings and finding().resolution_source == "not_reported"

    @pytest.mark.spec("req-tenable-states-6")
    def test_past_the_lifetime_is_aged_out_not_fixed(self, secrets, monkeypatch):
        console = Console()
        console.views["cumulative"] = [record(), record(ip="10.0.0.9", dnsName="old.corp.example", lastSeen=str(NOW - 366 * DAY))]
        run(monkeypatch, console)
        console.views["cumulative"] = []
        run(monkeypatch, console)
        assert {f.ip: f.resolution_source for f in TenableFinding.objects.all()} == {"10.0.0.5": "not_reported", "10.0.0.9": "aged_out"}

    @pytest.mark.spec("req-tenable-mitigation-4")
    @pytest.mark.spec("req-tenable-states-1")
    def test_a_failed_patched_read_blocks_the_fallback(self, secrets, monkeypatch):
        console = Console()
        run(monkeypatch, console)
        console.views["cumulative"] = []
        console.failing = {"patched"}
        last = run(monkeypatch, console)
        assert finding().state == "current"
        repository = last.scopes[("repository", "1")]
        assert (repository["status"], repository["reason"]) == ("partial", "view_not_read") and last.conclusion == "partial"

    @pytest.mark.spec("req-tenable-mitigation-5")
    @pytest.mark.spec("req-tenable-scope-3")
    def test_a_filtered_run_honours_tenable_mitigated_and_resolves_nothing_by_absence(self, tmp_path, monkeypatch):
        write_envelope(tmp_path, envelope_payload("sc-one", scope={"min_severity": 2}))
        install_secrets(monkeypatch, tmp_path, collector_module)
        console = Console()
        console.views["cumulative"] = [record(), record(ip="10.0.0.6", dnsName="b.corp.example")]
        run(monkeypatch, console)
        console.views = {"cumulative": [], "patched": [record(ip="10.0.0.6", dnsName="b.corp.example")]}
        run(monkeypatch, console)
        assert {f.ip: (f.state, f.resolution_source) for f in TenableFinding.objects.all()} == {"10.0.0.5": ("current", None), "10.0.0.6": ("resolved", "tenable_mitigated")}

    @pytest.mark.spec("req-tenable-scope-8")
    def test_a_host_selector_writes_only_the_hosts_it_names(self, tmp_path, monkeypatch):
        write_envelope(tmp_path, envelope_payload("sc-one", scope={"hosts": [{"field": "ip", "match": "cidr", "values": ["10.0.0.0/30", "10.0.0.4/30"], "server_side": False}]}))
        install_secrets(monkeypatch, tmp_path, collector_module)
        console = Console()
        console.views["cumulative"] = [record(), record(ip="10.0.1.6", dnsName="b.corp.example")]
        done = run(monkeypatch, console)
        assert [f.ip for f in TenableFinding.objects.all()] == ["10.0.0.5"]
        assert [h.ip for h in TenableObservedHost.objects.all()] == ["10.0.0.5"]
        assert done.node.applied_filter["client_side"]["hosts"][0]["values"] == ["10.0.0.0/30", "10.0.0.4/30"] and done.node.applied_filter["incremental"] is False

    @pytest.mark.spec("req-tenable-scope-10")
    def test_a_declared_ip_rule_narrows_every_finding_read_and_the_client_side_test_still_decides(self, tmp_path, monkeypatch):
        rules = {
            "hosts": [{"field": "ip", "match": "cidr", "values": ["10.0.0.0/30"], "server_side": True}, {"field": "ip", "match": "exact", "values": ["10.0.0.1", "10.0.0.5"], "server_side": True}],
            "exclude_hosts": [{"field": "ip", "match": "exact", "values": ["10.0.0.2"], "server_side": False}],
        }
        write_envelope(tmp_path, envelope_payload("sc-one", scope=rules))
        install_secrets(monkeypatch, tmp_path, collector_module)
        console = Console()
        # A console that ignored the filter: the client-side rules still keep only 10.0.0.1.
        console.views["cumulative"] = [record(ip="10.0.0.1"), record(ip="10.0.0.2", dnsName="b.corp.example"), record(ip="10.0.0.5", dnsName="c.corp.example")]
        done = run(monkeypatch, console)
        assert [f.ip for f in TenableFinding.objects.all()] == ["10.0.0.1"]
        reads = [(view, filters) for view, filters in console.sent_filters if view in ("cumulative", "patched")]
        assert {view for view, _ in reads} == {"cumulative", "patched"}
        for _view, filters in reads:
            assert [f for f in filters if f["filterName"] == "ip"] == [{"filterName": "ip", "operator": "=", "value": "10.0.0.0/30"}]
        applied = done.node.applied_filter
        assert {"filterName": "ip", "operator": "=", "value": "10.0.0.0/30"} in applied["filters"]
        assert [(d["option"], d["rule"], d["reason"]) for d in applied["server_side"]] == [("hosts", 1, "sent"), ("hosts", 2, "one ip filter per query"), ("exclude_hosts", 1, "server_side false")]
        # The second declared rule could not be sent: the run warns, naming the rule and never a value.
        assert {"code": "SCOPE_IP_RULE_NOT_SENT"} in done.warnings
        report = sealed(done.collector).report
        assert report["counts"]["diagnostics"]["warn"]["by_code"]["SCOPE_IP_RULE_NOT_SENT"] == 1
        assert "10.0.0.5" not in json.dumps(report, default=str)

    @pytest.mark.spec("req-tenable-scope-10")
    def test_a_rule_declared_false_sends_no_ip_filter_and_warns_nothing(self, tmp_path, monkeypatch):
        write_envelope(tmp_path, envelope_payload("sc-one", scope={"hosts": [{"field": "ip", "match": "cidr", "values": ["10.0.0.0/24"], "server_side": False}]}))
        install_secrets(monkeypatch, tmp_path, collector_module)
        console = Console()
        done = run(monkeypatch, console)
        assert all(f["filterName"] != "ip" for _view, filters in console.sent_filters for f in filters)
        assert {"code": "SCOPE_IP_RULE_NOT_SENT"} not in done.warnings

    @pytest.mark.spec("req-tenable-scope-11")
    @pytest.mark.spec("req-tenable-scope-13")
    def test_exclude_hosts_leaves_out_the_hosts_it_names_and_the_report_counts_them(self, tmp_path, monkeypatch):
        rules = {"hosts": [{"field": "ip", "match": "cidr", "values": ["10.0.0.0/24"], "server_side": False}], "exclude_hosts": [{"field": "dns_name", "match": "wildcard", "values": ["node-*"]}, {"field": "ip", "match": "exact", "values": ["10.0.0.9"], "server_side": False}]}
        write_envelope(tmp_path, envelope_payload("sc-one", scope={**rules, "exclude_plugin_ids": ["99999"]}))
        install_secrets(monkeypatch, tmp_path, collector_module)
        console = Console()
        console.views["cumulative"] = [
            record(),
            record(ip="10.0.0.6", dnsName="node-a.corp.example"),
            record(ip="10.0.0.6", dnsName="node-a.corp.example", pluginID="19507"),
            record(ip="10.0.0.7", dnsName="node-b.corp.example"),
            record(ip="10.0.1.8", dnsName="outside.corp.example"),
            record(ip="10.0.0.5", pluginID="99999"),
        ]
        done = run(monkeypatch, console)
        assert [f.ip for f in TenableFinding.objects.all()] == ["10.0.0.5"]
        assert done.node.applied_filter["client_side"]["exclude_hosts"] == rules["exclude_hosts"]
        assert done.extensions["tenable.scope_dropped"] == {
            "schema_version": "2",
            "data": {
                "rules": [
                    {"option": "hosts", "rule": 1, "hosts": 1, "records": 1},
                    {"option": "exclude_hosts", "rule": 1, "hosts": 2, "records": 3},
                    {"option": "exclude_hosts", "rule": 2, "hosts": 0, "records": 0},
                ],
                "hosts": 3,
                "records": 4,
                "plugin_records": 1,
            },
        }

    @pytest.mark.spec("req-tenable-scope-13")
    def test_a_run_without_host_rules_reports_that_it_dropped_nothing(self, secrets, monkeypatch):
        done = run(monkeypatch, Console())
        assert done.extensions["tenable.scope_dropped"]["data"] == {"rules": [], "hosts": 0, "records": 0, "plugin_records": 0}

    @pytest.mark.spec("req-tenable-scope-11")
    def test_an_excluded_reload_resolves_only_hosts_keyed_on_the_field_it_does_not_exclude(self, tmp_path, monkeypatch):
        write_envelope(tmp_path, envelope_payload("sc-one"))
        install_secrets(monkeypatch, tmp_path, collector_module)
        console = Console()
        console.views["cumulative"] = [record(), record(ip="10.0.0.6", dnsName="b.corp.example"), record(ip="10.0.0.7", dnsName="c.corp.example", uniqueness="repositoryID,hostUUID")]
        run(monkeypatch, console)
        write_envelope(tmp_path, envelope_payload("sc-one", scope={"exclude_hosts": [{"field": "ip", "match": "exact", "values": ["10.0.0.6"], "server_side": False}]}))
        install_secrets(monkeypatch, tmp_path, collector_module)
        console.views["cumulative"] = []
        run(monkeypatch, console)
        states = {f.ip: (f.state, f.resolution_source) for f in TenableFinding.objects.all()}
        # 10.0.0.5 was read and is gone: resolved. 10.0.0.6 was left out, so it keeps what it had; 10.0.0.7's host is
        # keyed by uuid, so the ip exclusion cannot be tested against it and it keeps what it had too.
        assert states == {"10.0.0.5": ("resolved", "not_reported"), "10.0.0.6": ("current", None), "10.0.0.7": ("current", None)}

    @pytest.mark.spec("req-tenable-scope-9")
    def test_a_host_selected_reload_resolves_only_selected_hosts_keyed_on_the_field(self, tmp_path, monkeypatch):
        write_envelope(tmp_path, envelope_payload("sc-one"))
        install_secrets(monkeypatch, tmp_path, collector_module)
        console = Console()
        console.views["cumulative"] = [record(), record(ip="10.0.0.6", dnsName="b.corp.example")]
        run(monkeypatch, console)
        write_envelope(tmp_path, envelope_payload("sc-one", scope={"hosts": [{"field": "ip", "match": "range", "values": ["10.0.0.5-10.0.0.5"], "server_side": False}]}))
        install_secrets(monkeypatch, tmp_path, collector_module)
        console.views["cumulative"] = []
        run(monkeypatch, console)
        states = {f.ip: (f.state, f.resolution_source) for f in TenableFinding.objects.all()}
        assert states == {"10.0.0.5": ("resolved", "not_reported"), "10.0.0.6": ("current", None)}

    @pytest.mark.spec("req-tenable-scope-8")
    @pytest.mark.spec("req-tenable-scope-9")
    def test_a_dns_name_selector_writes_and_resolves_by_the_same_field(self, tmp_path, monkeypatch):
        write_envelope(tmp_path, envelope_payload("sc-one"))
        install_secrets(monkeypatch, tmp_path, collector_module)
        console = Console()
        console.views["cumulative"] = [record(), record(ip="10.0.0.6", dnsName="db01.lab.example")]
        run(monkeypatch, console)
        write_envelope(tmp_path, envelope_payload("sc-one", scope={"hosts": [{"field": "dns_name", "match": "wildcard", "values": ["*.CORP.example"]}]}))
        install_secrets(monkeypatch, tmp_path, collector_module)
        console.views["cumulative"] = [record(ip="10.0.0.6", dnsName="db01.lab.example")]
        run(monkeypatch, console)
        states = {f.dns_name: (f.state, f.resolution_source) for f in TenableFinding.objects.all()}
        assert states == {"web01.corp.example": ("resolved", "not_reported"), "db01.lab.example": ("current", None)}

    @pytest.mark.spec("req-tenable-scope-9")
    def test_a_selector_on_a_field_outside_the_host_key_resolves_nothing_by_absence(self, tmp_path, monkeypatch):
        write_envelope(tmp_path, envelope_payload("sc-one"))
        install_secrets(monkeypatch, tmp_path, collector_module)
        console = Console()
        console.views["cumulative"] = [record(uniqueness="repositoryID,hostUUID")]
        run(monkeypatch, console)
        write_envelope(tmp_path, envelope_payload("sc-one", scope={"hosts": [{"field": "ip", "match": "exact", "values": ["10.0.0.5"], "server_side": False}]}))
        install_secrets(monkeypatch, tmp_path, collector_module)
        console.views["cumulative"] = []
        run(monkeypatch, console)
        assert (finding().state, finding().resolution_source) == ("current", None)

    @pytest.mark.spec("req-tenable-states-8")
    @pytest.mark.spec("req-tenable-findings-12")
    def test_a_host_uniqueness_change_resolves_nothing_then_resolves_the_old_keys_as_identity_changed(self, secrets, monkeypatch):
        console = Console()
        run(monkeypatch, console)
        console.views["cumulative"] = [record(uniqueness="repositoryID,hostUUID")]
        changed = run(monkeypatch, console)
        assert {"code": "HOST_UNIQUENESS_CHANGED"} in changed.warnings
        assert set(TenableFinding.objects.values_list("state", flat=True)) == {"current"}
        run(monkeypatch, console)
        old = TenableFinding.objects.get(host_uniqueness="repositoryID,ip,dnsName")
        assert (old.state, old.resolution_source) == ("resolved", "identity_changed")
        assert TenableRepository.objects.get().host_uniqueness == "repositoryID,hostUUID"

    @pytest.mark.spec("req-tenable-findings-12")
    def test_a_read_mixing_host_uniqueness_lists_resolves_nothing_and_keeps_the_stored_list(self, secrets, monkeypatch):
        """The old list in the majority must not hide the new one (AI review on #25)."""
        console = Console()
        console.views["cumulative"] = [record(), record(ip="10.0.0.6", dnsName="b.corp.example")]
        run(monkeypatch, console)
        console.views["cumulative"] = [record(), record(ip="10.0.0.7", dnsName="c.corp.example"), record(ip="10.0.0.8", uniqueness="repositoryID,hostUUID", hostUUID="h-8")]
        mixed = run(monkeypatch, console)
        assert {"code": "HOST_UNIQUENESS_CHANGED"} in mixed.warnings
        assert finding(ip="10.0.0.6").state == "current"
        assert TenableRepository.objects.get().host_uniqueness == "repositoryID,ip,dnsName"

    @pytest.mark.spec("req-tenable-findings-12")
    def test_a_reordered_list_in_the_same_read_is_the_same_list(self, secrets, monkeypatch):
        console = Console()
        console.views["cumulative"] = [record(), record(ip="10.0.0.6", dnsName="b.corp.example")]
        run(monkeypatch, console)
        console.views["cumulative"] = [record(), record(ip="10.0.0.7", dnsName="c.corp.example"), record(ip="10.0.0.8", dnsName="d.corp.example", uniqueness="dnsName,ip,repositoryID")]
        last = run(monkeypatch, console)
        assert {"code": "HOST_UNIQUENESS_CHANGED"} not in last.warnings
        assert (finding(ip="10.0.0.6").state, finding(ip="10.0.0.6").resolution_source) == ("resolved", "not_reported")

    @pytest.mark.spec("req-tenable-plugin-7")
    def test_a_cve_disagreement_keeps_every_cve_and_resolves_nothing(self, secrets, monkeypatch):
        """A minority CVE string must not vanish, and absence proves nothing while it disagrees (AI review on #25)."""
        from tap_plugin.compliance_core.models import ComplianceVulnerability

        console = Console()
        console.views["cumulative"] = [record(), record(ip="10.0.0.6", dnsName="b.corp.example")]
        run(monkeypatch, console)
        console.views["cumulative"] = [
            record(cve="CVE-2026-0001"),
            record(ip="10.0.0.7", dnsName="c.corp.example", cve="CVE-2026-0001"),
            record(ip="10.0.0.8", dnsName="d.corp.example", cve="CVE-2026-0003"),
        ]
        last = run(monkeypatch, console)
        assert last.counters["cve_disagreements"] == 1
        assert TenablePlugin.objects.get().cve == "CVE-2026-0001, CVE-2026-0003"
        assert "CVE-2026-0003" in set(ComplianceVulnerability.objects.values_list("vuln_id", flat=True))
        assert finding(ip="10.0.0.6").state == "current"


@pytest.mark.django_db
class TestContractAndPaging:
    @pytest.mark.spec("req-tenable-response-contract-1")
    @pytest.mark.spec("req-tenable-states-4")
    def test_a_page_that_fails_the_contract_is_not_read_and_resolves_nothing(self, secrets, monkeypatch):
        console = Console()
        run(monkeypatch, console)
        console.invalid = {"cumulative"}
        last = run(monkeypatch, console)
        assert finding().state == "current"
        repository = last.scopes[("repository", "1")]
        assert repository["status"] == "partial" and "contract" in repository["message"]

    @pytest.mark.spec("req-tenable-response-contract-3")
    def test_the_walk_ends_on_a_short_page_not_on_the_total(self, secrets, monkeypatch):
        monkeypatch.setattr(results_module, "PAGE_SIZE", 2)
        console = Console()
        console.views["cumulative"] = [record(ip=f"10.0.0.{i}", dnsName=f"h{i}.corp.example") for i in range(5)]
        run(monkeypatch, console)
        assert TenableFinding.objects.count() == 5

    @pytest.mark.spec("req-tenable-scope-6")
    def test_the_record_ceiling_is_a_recorded_stop_that_resolves_nothing(self, tmp_path, monkeypatch):
        write_envelope(tmp_path, envelope_payload("sc-one", scope={"max_records": 2}))
        install_secrets(monkeypatch, tmp_path, collector_module)
        console = Console()
        console.views["cumulative"] = [record(ip=f"10.0.0.{i}", dnsName=f"h{i}.corp.example") for i in range(4)]
        last = run(monkeypatch, console)
        assert TenableFinding.objects.count() == 2 and last.counters["possibly_truncated"] == 1


def test_a_defect_in_the_read_fails_the_run_instead_of_reading_as_a_gap():
    """Only a failed read or a ceiling marks a view not read; any other exception propagates (AI review on #25)."""
    from tap_plugin.tenable import scope as scope_module

    class Broken:
        def analysis(self, body):
            raise RuntimeError("a bug in this plugin")

    with pytest.raises(RuntimeError, match="a bug"):
        results_module.walk(Broken(), "1", results_module.CUMULATIVE, scope_module.build({}), "6.4.0", lambda call, what: call())

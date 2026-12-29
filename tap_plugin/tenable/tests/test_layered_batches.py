"""A run is written as layered batches, lowest dependency first (req-tenable-layered-batches, tenable Q83).

The same canned console as the findings tests, with two repositories; no socket is opened and every batch is
imported by the real GRIFT importer unless a test has it refused.
"""

import functools
import json

import pytest
import tap_plugin.compliance_core.models  # noqa: F401 — trigger model registration
import tap_plugin.tenable.models  # noqa: F401

from tap_plugin.compliance_core.models import ComplianceFinding
from tap_plugin.tenable.collectors.tenable_collector import collector as collector_module
from tap_plugin.tenable.collectors.tenable_collector import layers
from tap_plugin.tenable.collectors.tenable_collector.collector import TenableCollector, TenableCollectorError
from tap_plugin.tenable.models import TenableFinding, TenablePlugin
from tap_plugin.tenable.tests import fakes
from tap_plugin.tenable.tests.fakes import LAST, no_sleep, ok, run_collector, sealed
from tap_plugin.tenable.tests.test_collector_findings import Console, live, no_sockets, record, secrets  # noqa: F401 — fixtures
from tap_plugin.tenable.transport import SecurityCenterClient

CVE = "CVE-2026-0001"
#: The inventory layer's types, as the collector names them for partition.
INVENTORY = frozenset({"tenable__tenable_accept_risk_rule", "tenable__tenable_security_center"})


class TwoRepositories(Console):
    """Repository 1 and 2, each answering with its own records."""

    def __init__(self):
        super().__init__()
        self.repositories = [{"id": "1", "name": "one", "dataFormat": "IPv4"}, {"id": "2", "name": "two", "dataFormat": "IPv4"}]
        self.by_repository = {
            "1": [record(repo="1", cve=CVE), record(repo="1", ip="10.0.0.6", dnsName="web02.corp.example", cve=CVE)],
            "2": [record(repo="2", ip="10.0.1.5", dnsName="db01.corp.example", cve=CVE)],
        }
        self.patched = {"1": [], "2": []}

    def adapter(self):
        adapter = super().adapter()

        def analysis(sent):
            query = sent.body["query"]
            repo = next(f["value"] for f in query["filters"] if f["filterName"] == "repositoryIDs")
            rows = self.by_repository[repo] if sent.body["sourceType"] == "cumulative" else self.patched[repo]
            return ok({"totalRecords": str(len(rows)), "results": rows[query["startOffset"]:query["endOffset"]]})

        adapter.routes[("POST", "/rest/analysis")] = analysis
        return adapter


def run(monkeypatch, console, reject=None, **settings):
    monkeypatch.setattr(collector_module, "SecurityCenterClient", functools.partial(SecurityCenterClient, sleep=no_sleep()))
    monkeypatch.setattr(TenableCollector, "TRANSPORT", console.adapter())
    monkeypatch.setattr(TenableCollector, "_armed", lambda self: True)
    return run_collector(TenableCollector, reject=reject, settings={**fakes.settings_for("sc-one"), **settings} if settings else None)


def layer_of(document):
    return document["batches"][0]["batch_node"]["description_json"]["data"]["layer"]


def refused(label):
    return lambda document: layer_of(document) == label


@pytest.mark.django_db
class TestLayers:
    @pytest.mark.spec("req-tenable-layered-batches-1")
    def test_a_run_is_written_lowest_dependency_first_one_findings_batch_per_repository(self, secrets, monkeypatch):
        run(monkeypatch, TwoRepositories())
        assert [layer_of(d) for d in fakes.SUBMITTED] == ["inventory", "reference", "findings, repository 1", "findings, repository 2", "run"]
        assert TenableFinding.objects.count() == 3 and ComplianceFinding.objects.count() == 3

    @pytest.mark.spec("req-tenable-layered-batches-2")
    def test_no_batch_local_ref_crosses_a_batch(self, secrets, monkeypatch):
        run(monkeypatch, TwoRepositories())
        for document in fakes.SUBMITTED:
            batch = document["batches"][0]
            refs = {n["entity"]["ref"] for n in batch["nodes"]}
            for edge in batch["edges"]:
                for side in ("from_ref", "to_ref"):
                    if side in edge["edge"]:
                        assert edge["edge"][side] in refs, (layer_of(document), edge["edge"])

    @pytest.mark.spec("req-tenable-layered-batches-2")
    def test_a_repository_batch_reaches_plugins_by_key_and_its_own_hosts_and_findings_by_ref(self, secrets, monkeypatch):
        run(monkeypatch, TwoRepositories())
        findings = [d for d in fakes.SUBMITTED if layer_of(d).startswith("findings")]
        edges = [e["edge"] for d in findings for e in d["batches"][0]["edges"]]
        assert all("to_key" in e for e in edges if e["edge_type"] == "ABOUT_PLUGIN__tenable")
        assert all("to_ref" in e for e in edges if e["edge_type"] == "ABOUT_HOST__tenable")
        assert all("from_ref" in e for e in edges if e["edge_type"] == "DETAILS_COMPLIANCE_FINDING__tenable")
        assert live("ABOUT_PLUGIN__tenable").count() == 3 and live("ABOUT_HOST__tenable").count() == 3

    @pytest.mark.spec("req-tenable-layered-batches-3")
    def test_a_rejected_findings_batch_loses_that_repository_and_resolves_nothing_for_it(self, secrets, monkeypatch):
        console = TwoRepositories()
        run(monkeypatch, console)
        # Next run: both repositories report nothing, so both would resolve by absence; repository 2's batch is refused.
        console.by_repository = {"1": [], "2": [record(repo="2", ip="10.0.1.9", dnsName="db09.corp.example", cve=CVE)]}
        run(monkeypatch, console, reject=refused("findings, repository 2"))
        done = sealed(LAST[0])
        scopes = {s["key"]: s for s in done.report["scopes"] if s["kind"] == "repository"}
        assert scopes["2"]["status"] == "failed" and scopes["1"]["status"] == "complete"
        assert "GRIFT_BATCH_REJECTED" in done.report["counts"]["diagnostics"]["error"]["by_code"]
        assert sorted(f.state for f in TenableFinding.objects.filter(repository_id="1")) == ["resolved", "resolved"]
        # Repository 2's stored finding stays current and its neutral finding open: nothing written, nothing resolved.
        assert TenableFinding.objects.get(repository_id="2").state == "current"
        assert sorted(c.status for c in ComplianceFinding.objects.all()) == ["open", "resolved", "resolved"]

    @pytest.mark.spec("req-tenable-layered-batches-4")
    def test_a_rejected_reference_batch_stops_the_run_before_any_finding(self, secrets, monkeypatch):
        with pytest.raises(TenableCollectorError, match="reference batch was rejected"):
            run(monkeypatch, TwoRepositories(), reject=refused("reference"))
        assert [layer_of(d) for d in fakes.SUBMITTED] == ["inventory", "reference"]
        assert not TenableFinding.objects.exists() and not TenablePlugin.objects.exists()
        done = sealed(LAST[0], raised=True)
        assert {s["key"]: s["status"] for s in done.report["scopes"] if s["kind"] == "repository"} == {"1": "failed", "2": "failed"}

    @pytest.mark.spec("req-tenable-layered-batches-4")
    def test_a_rejected_inventory_batch_ends_the_console_scope_partial(self, secrets, monkeypatch):
        with pytest.raises(TenableCollectorError, match="inventory batch was rejected"):
            run(monkeypatch, TwoRepositories(), reject=refused("inventory"))
        done = sealed(LAST[0], raised=True)
        (console,) = [s for s in done.report["scopes"] if s["kind"] != "repository"]
        assert console["status"] == "partial"

    @pytest.mark.spec("req-tenable-layered-batches-3")
    def test_core_returns_a_refused_batch_and_writes_nothing_of_it(self, secrets):
        """``on_rejection="return"`` on core's real submit path: the errors come back and nothing lands."""
        from tap_cares.run_context import CollectionContext

        config = fakes.run_config("sc-one")
        ctx = CollectionContext(config, collector_class=TenableCollector, registry_key="tenable:tenable", run=None)
        plugin = {"entity": {"ref": "p", "entity_type": "tenable__tenable_plugin", "name": "plugin 1", "dimensions": {}}, "node": {"instance_key": "https://sc.example:443", "plugin_id": "1"}}
        dangling = {"entity": {"ref": "e", "entity_type": "edge", "name": "ABOUT_VULNERABILITY__tenable", "dimensions": {}},
                    "edge": {"from_ref": "p", "to_key": {"entity_type": "compliance_core__compliance_vulnerability", "key": {"vuln_id": "CVE-0000-00000"}}, "edge_type": "ABOUT_VULNERABILITY__tenable", "properties": {}}}
        result = ctx.submit_grift(TenableCollector._document([plugin], [dangling], [], ["test"], "reference"), on_rejection="return")
        assert result.errors and not TenablePlugin.objects.exists()


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-layered-batches-4")
def test_a_rejected_run_batch_fails_the_run_after_ending_its_scopes(secrets, monkeypatch):
    with pytest.raises(TenableCollectorError, match="run batch was rejected"):
        run(monkeypatch, TwoRepositories(), reject=refused("run"))
    done = sealed(LAST[0], raised=True)
    assert {s["key"]: s["status"] for s in done.report["scopes"] if s["kind"] == "repository"} == {"1": "complete", "2": "complete"}
    assert TenableFinding.objects.count() == 3


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-layered-batches-4")
def test_a_layering_defect_still_ends_every_scope_failed(secrets, monkeypatch):
    def broken(*_a, **_k):
        raise layers.LayerError("a defect")

    monkeypatch.setattr(layers, "partition", broken)
    with pytest.raises(layers.LayerError):
        run(monkeypatch, TwoRepositories())
    done = sealed(LAST[0], raised=True)
    statuses = {(s["kind"], s["key"]): s["status"] for s in done.report["scopes"]}
    assert statuses[("repository", "1")] == statuses[("repository", "2")] == "failed"
    assert [v for (kind, _k), v in statuses.items() if kind != "repository"] == ["partial"]


def test_a_claim_whose_edge_moved_to_a_later_batch_is_refused():
    keys = {"tenable__tenable_accept_risk_rule": ("instance_key", "rule_id"), "tenable__tenable_plugin": ("instance_key", "plugin_id")}
    rule = {"entity": {"ref": "r", "entity_type": "tenable__tenable_accept_risk_rule"}, "node": {"instance_key": "i", "rule_id": "9"}}
    plugin = {"entity": {"ref": "p", "entity_type": "tenable__tenable_plugin"}, "node": {"instance_key": "i", "plugin_id": "1"}}
    edge = {"entity": {"ref": "e"}, "edge": {"from_ref": "r", "to_ref": "p", "edge_type": "X"}}
    claim = {"edge_type": "X", "anchor": {"entity_type": "tenable__tenable_accept_risk_rule", "key": {"instance_key": "i", "rule_id": "9"}}, "direction": "outbound", "read": "complete"}
    with pytest.raises(layers.LayerError, match="another batch than its edges"):
        layers.partition([rule, plugin], [edge], [claim], lambda t: keys[t], INVENTORY, max_hosts=25)


def test_a_claim_is_checked_only_against_edges_in_its_own_direction():
    keys = {"tenable__tenable_accept_risk_rule": ("instance_key", "rule_id"), "tenable__tenable_plugin": ("instance_key", "plugin_id")}
    rule = {"entity": {"ref": "r", "entity_type": "tenable__tenable_accept_risk_rule"}, "node": {"instance_key": "i", "rule_id": "9"}}
    plugin = {"entity": {"ref": "p", "entity_type": "tenable__tenable_plugin"}, "node": {"instance_key": "i", "plugin_id": "1"}}
    # The edge arrives at the plugin from the rule and so rides in the plugin's batch; an outbound claim on the plugin
    # does not cover it, so the claim stays with the plugin and nothing is refused.
    edge = {"entity": {"ref": "e"}, "edge": {"from_ref": "r", "to_ref": "p", "edge_type": "X"}}
    outbound = {"edge_type": "X", "anchor": {"entity_type": "tenable__tenable_plugin", "key": {"instance_key": "i", "plugin_id": "1"}}, "direction": "outbound", "read": "complete"}
    planned = layers.partition([rule, plugin], [edge], [outbound], lambda t: keys[t], INVENTORY, max_hosts=25)
    assert planned[1].claims == [outbound]


def test_a_claim_on_an_anchor_the_run_did_not_write_is_refused():
    claim = {"edge_type": "FOUND_IN_PACKAGE__tenable", "anchor": {"entity_type": "tenable__tenable_finding", "key": {"instance_key": "i", "assertion_key": "a"}}, "direction": "outbound", "read": "complete"}
    with pytest.raises(layers.LayerError, match="did not write"):
        layers.partition([], [], [claim], lambda t: ("instance_key", "assertion_key"), INVENTORY, max_hosts=25)


def test_one_host_key_in_two_repositories_is_refused():
    def host(repo):
        return {"entity": {"ref": f"h{repo}", "entity_type": "tenable__tenable_observed_host"}, "node": {"instance_key": "i", "host_key": "same", "repository_id": repo}}

    with pytest.raises(layers.LayerError, match="repositories 1 and 2"):
        layers.partition([host("1"), host("2")], [], [], lambda t: ("instance_key", "host_key"), INVENTORY, max_hosts=25)


@pytest.mark.spec("req-tenable-layered-batches-2")
def test_an_edge_moves_to_the_batch_of_its_latest_endpoint_and_an_earlier_ref_becomes_a_key():
    keys = {"tenable__tenable_accept_risk_rule": ("instance_key", "rule_id"), "tenable__tenable_plugin": ("instance_key", "plugin_id")}
    rule = {"entity": {"ref": "r", "entity_type": "tenable__tenable_accept_risk_rule"}, "node": {"instance_key": "i", "rule_id": "9"}}
    plugin = {"entity": {"ref": "p", "entity_type": "tenable__tenable_plugin"}, "node": {"instance_key": "i", "plugin_id": "19506"}}
    edge = {"entity": {"ref": "e"}, "edge": {"from_ref": "r", "to_key": {"entity_type": "tenable__tenable_plugin", "key": {"instance_key": "i", "plugin_id": "19506"}}, "edge_type": "X"}}
    planned = layers.partition([rule, plugin], [edge], [], lambda t: keys[t], INVENTORY, max_hosts=25)
    assert [b.name for b in planned] == ["inventory", "reference"]
    assert planned[0].edges == [] and planned[1].edges[0]["edge"]["from_key"] == {"entity_type": "tenable__tenable_accept_risk_rule", "key": {"instance_key": "i", "rule_id": "9"}}
    assert "from_ref" not in planned[1].edges[0]["edge"]


def test_a_node_type_with_no_layer_is_refused_by_name():
    with pytest.raises(layers.LayerError, match="no layer for node type 'other__thing'"):
        layers.partition([{"entity": {"ref": "x", "entity_type": "other__thing"}, "node": {}}], [], [], lambda t: (), INVENTORY, max_hosts=25)


@pytest.mark.spec("req-tenable-layered-batches-2")
def test_an_unlisted_tenable_type_is_refused_not_defaulted_to_inventory():
    with pytest.raises(layers.LayerError, match="no layer for node type 'tenable__tenable_new_thing'"):
        layers.partition([{"entity": {"ref": "x", "entity_type": "tenable__tenable_new_thing"}, "node": {}}], [], [], lambda t: (), INVENTORY, max_hosts=25)


def test_the_inventory_layer_is_exactly_the_manifest_types_and_the_console():
    from tap_plugin.tenable.collectors.tenable_collector import inventory as inventory_module
    from tap_plugin.tenable.collectors.tenable_collector.collector import _inventory_types

    assert _inventory_types() == {e.entity_type for e in inventory_module.entries()} | {"tenable__tenable_security_center"}


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-layered-batches-4")
def test_a_repository_with_nothing_to_write_is_not_failed_when_a_later_batch_stops_the_run(secrets, monkeypatch):
    console = TwoRepositories()
    console.by_repository["2"] = []
    with pytest.raises(TenableCollectorError, match="reference batch was rejected"):
        run(monkeypatch, console, reject=refused("reference"))
    # Repository 1's batch never went out; repository 2 read nothing and had nothing to write, so it lost nothing.
    statuses = {s["key"]: s["status"] for s in sealed(LAST[0], raised=True).report["scopes"] if s["kind"] == "repository"}
    assert statuses == {"1": "failed", "2": "complete"}


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-layered-batches-4")
def test_a_repository_with_nothing_to_write_fails_when_its_inventory_did_not_land(secrets, monkeypatch):
    console = TwoRepositories()
    console.by_repository["2"] = []
    with pytest.raises(TenableCollectorError, match="inventory batch was rejected"):
        run(monkeypatch, console, reject=refused("inventory"))
    # Repository 2's own node rides in the inventory batch, so it lost something too.
    statuses = {s["key"]: s["status"] for s in sealed(LAST[0], raised=True).report["scopes"] if s["kind"] == "repository"}
    assert statuses == {"1": "failed", "2": "failed"}


@pytest.mark.django_db
def test_a_document_carries_its_layer_by_name():
    assert json.dumps(TenableCollector._document([], [], [], ["x"], "hosts")).count('"layer": "hosts"') == 1



@pytest.mark.django_db
class TestHostBatches:
    @pytest.mark.spec("req-tenable-layered-batches-5")
    def test_a_repository_with_more_hosts_than_the_limit_is_written_in_host_batches(self, secrets, monkeypatch):
        run(monkeypatch, TwoRepositories(), batch_max_hosts=1)
        assert [layer_of(d) for d in fakes.SUBMITTED] == [
            "inventory", "reference", "findings, repository 1, hosts part 1 of 2", "findings, repository 1, hosts part 2 of 2", "findings, repository 2", "run"]
        for document in fakes.SUBMITTED:
            if layer_of(document).startswith("findings, repository 1"):
                types = [n["entity"]["entity_type"] for n in document["batches"][0]["nodes"]]
                # One host per batch, with its finding and its neutral finding beside it.
                assert types.count("tenable__tenable_observed_host") == 1 and types.count("compliance_core__compliance_finding") == 1
        assert TenableFinding.objects.count() == 3

    @pytest.mark.spec("req-tenable-layered-batches-5")
    def test_a_rejected_host_batch_loses_only_its_hosts_and_the_repository_is_partial(self, secrets, monkeypatch):
        console = TwoRepositories()
        run(monkeypatch, console, batch_max_hosts=1)
        console.by_repository["1"] = []
        run(monkeypatch, console, reject=refused("findings, repository 1, hosts part 2 of 2"), batch_max_hosts=1)
        done = sealed(LAST[0])
        statuses = {s["key"]: s for s in done.report["scopes"] if s["kind"] == "repository"}
        assert statuses["1"]["status"] == "partial" and statuses["1"]["reason"] == "host_batch_rejected"
        # The landed host's finding resolved; the refused host's stored finding stays current.
        assert sorted(f.state for f in TenableFinding.objects.filter(repository_id="1")) == ["current", "resolved"]
        assert done.report["counts"]["component"]["host_batches_rejected"] == 1

    @pytest.mark.spec("req-tenable-layered-batches-5")
    def test_the_limit_is_25_hosts_when_a_configuration_states_none(self):
        from tap_plugin.tenable import credential as cred

        base = {"network_name": "corp", "scope": {}, "scan_result_window_days": 30, "feed_stale_days": 7, "detail_concurrency": 8}
        assert cred.settings_from(base).batch_max_hosts == 25 and cred.settings_from({**base, "batch_max_hosts": 3}).batch_max_hosts == 3
        for bad in (0, 10001, "25"):
            with pytest.raises(cred.SettingsError):
                cred.settings_from({**base, "batch_max_hosts": bad})


def test_a_findings_node_with_no_host_is_refused():
    node = {"entity": {"ref": "t:neutral:1:0", "entity_type": "compliance_core__compliance_finding"}, "node": {"source": "tenable", "source_key": "x"}}
    with pytest.raises(layers.LayerError, match="names no host"):
        layers.partition([node], [], [], lambda t: ("source", "source_key"), INVENTORY, max_hosts=25)


_HOST = {"entity_type": "computing_core__host", "key": {"ec2_instance_id": "i-0123456789abcdef0"}}
_PACKAGE = {"entity_type": "computing_core__package", "key": {"ecosystem": "deb", "name": "openssl", "version": "3.0.13", "distro": "ubuntu-24.04"}}


class TestOnlyTheInstallsSkipTheWrittenEndpointRule:
    """tenable-tap#103: the two exceptions #102 made hold only for a proven host's installs and its operating system."""

    HOST = _HOST
    PACKAGE = _PACKAGE
    INSTALLS = "INSTALLS_PACKAGE__computing_core"

    def edge(self, edge_type, source, target):
        return {"entity": {"ref": "e"}, "edge": {"from_key": source, "to_key": target, "edge_type": edge_type}}

    def claim(self, edge_type=INSTALLS, anchor=None, read="partial", direction="outbound"):
        return {"edge_type": edge_type, "anchor": anchor or self.HOST, "direction": direction, "read": read}

    def partition(self, edges, claims):
        return layers.partition([], edges, claims, lambda t: (), INVENTORY, max_hosts=25)

    def test_the_installs_and_their_partial_claim_still_land_together(self):
        planned = self.partition([self.edge(self.INSTALLS, self.HOST, self.PACKAGE)], [self.claim()])
        (reference,) = planned
        assert (reference.name, len(reference.edges), reference.claims) == (layers.REFERENCE, 1, [self.claim()])

    @pytest.mark.parametrize(
        ("edge_type", "source", "target"),
        [
            ("OTHER__computing_core", HOST, PACKAGE),
            (INSTALLS, {"entity_type": "computing_core__package", "key": {"name": "a"}}, PACKAGE),
            (INSTALLS, HOST, {"entity_type": "computing_core__host", "key": {"ec2_instance_id": "i-1"}}),
            ("RUNS_OPERATING_SYSTEM__computing_core", HOST, PACKAGE),
        ],
        ids=["another edge type between reference types", "installs from a package", "installs to a host", "os edge to a package"],
    )
    def test_any_other_edge_with_no_written_endpoint_is_refused(self, edge_type, source, target):
        with pytest.raises(layers.LayerError, match="no endpoint written by this run"):
            self.partition([self.edge(edge_type, source, target)], [])

    def test_a_complete_installs_claim_on_an_unwritten_host_is_refused(self):
        with pytest.raises(layers.LayerError, match="did not write"):
            self.partition([self.edge(self.INSTALLS, self.HOST, self.PACKAGE)], [self.claim(read="complete")])

    def test_a_partial_claim_on_the_unwritten_package_end_is_refused(self):
        # Its one edge landed in one batch, which #102 alone would have accepted; only a claim from the host may ride.
        with pytest.raises(layers.LayerError, match="did not write"):
            self.partition([self.edge(self.INSTALLS, self.HOST, self.PACKAGE)], [self.claim(anchor=self.PACKAGE, direction="inbound")])

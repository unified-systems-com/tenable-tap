"""The collector end to end against a canned Security Center: scope, probe, inventory, one GRIFT batch (slice 2a).

No socket is opened. The instance is a route table served through the guarded client's transport, the
import is the real GRIFT importer, and nodes are read back through the models. Payloads are derived from
Tenable's documented examples, not recorded from an instance.
"""

import functools
import socket

import pytest
import tap_plugin.tenable.models  # noqa: F401 — trigger model registration

from tap_grid.models import Edge
from tap_plugin.tenable.collectors.tenable_collector import collector as collector_module
from tap_plugin.tenable.collectors.tenable_collector.collector import COUNTERS, WARNINGS, TenableCollector, TenableCollectorError
from tap_plugin.tenable.models import (
    TenableAcceptRiskRule,
    TenableAssetList,
    TenableRepository,
    TenableScanner,
    TenableScanResult,
    TenableScanRun,
    TenableScanZone,
    TenableSecurityCenter,
)
from tap_plugin.tenable.tests.fakes import LAST, BASE, FakeAdapter, admin_payload, codes, envelope_payload, install_secrets, instance_name_for, no_sleep, ok, raw, run_collector, scopes, sealed, stored_configuration, write_envelope
from tap_plugin.tenable.transport import SecurityCenterClient

OTHER = "https://sc-two.example:443"
#: The run configuration's name for the console envelope sc-one reaches (tenable-tap#53).
NAME = instance_name_for("sc-one")


class Instance:
    """A canned console whose lists a test can change between runs."""

    def __init__(self):
        self.repositories = [{"id": "1", "name": "IPv4 main", "dataFormat": "IPv4", "activeVulnsLifetime": "365"}, {"id": "2", "name": "Agents", "dataFormat": "agent"}]
        self.scanners = [{"id": "1", "name": "nessus-a", "zones": [{"id": "4"}]}, {"id": "2", "name": "nessus-b", "zones": []}, {"id": "3", "name": "nessus-c", "zones": [{"id": "4"}, {"id": "5"}]}]
        self.passive = [{"id": "1", "name": "nnm-a", "zones": []}]
        self.zones = [{"id": "4", "name": "DMZ", "ipList": "10.0.0.0/24"}, {"id": "5", "name": "LAN"}]
        self.accept = [{"id": "9", "repository": {"id": "1"}, "plugin": {"id": "19506"}, "user": {"id": "7", "username": "jane"}, "hostType": "asset", "hostValue": "12", "expires": "-1"}]
        self.recast = []
        self.assets = {"usable": [{"id": "12", "name": "Crown jewels", "type": "static", "definedIPs": "10.0.0.5"}], "manageable": [{"id": "12", "name": "Crown jewels"}]}
        self.families = [{"id": "11", "name": "General", "type": "active", "count": "42"}]
        self.scan_results = {"usable": [{"id": "55", "name": "weekly", "status": "Completed", "initiator": {"id": "7", "username": "jane"}, "owner": {"id": "7"}, "repository": {"id": "1"}, "scan": {"id": "3", "name": "weekly"}, "finishTime": "1800000000"}]}
        self.refuse_admin_lists = False

    def adapter(self):
        def listing(name):
            def answer(sent):
                if self.refuse_admin_lists and name in ("scanners", "passive", "zones") and "X-APIKey" in sent.headers and "admin" in sent.headers["X-APIKey"].lower():
                    return raw(403, '{"error_code": 403, "error_msg": "forbidden"}')
                return ok(getattr(self, name))

            return answer

        return FakeAdapter(
            routes={
                ("GET", "/rest/status"): [ok({})],
                ("GET", "/rest/currentUser"): [ok({"id": "7", "role": {"id": "3"}, "group": {"id": "2"}, "organization": {"id": "1"}})],
                ("GET", "/rest/currentOrganization"): [ok({"id": "1", "zones": []})],
                ("GET", "/rest/feed"): [ok({"active": {"updateTime": "1800000000"}, "passive": {"updateTime": "1800000000"}})],
                ("GET", "/rest/repository"): lambda sent: ok(self.repositories),
                ("GET", "/rest/pluginFamily"): listing("families"),
                ("GET", "/rest/scanner"): listing("scanners"),
                ("GET", "/rest/passivescanner"): listing("passive"),
                ("GET", "/rest/zone"): listing("zones"),
                ("GET", "/rest/scanResult"): listing("scan_results"),
                ("GET", "/rest/acceptRiskRule"): listing("accept"),
                ("GET", "/rest/recastRiskRule"): listing("recast"),
                ("GET", "/rest/asset"): listing("assets"),
                ("GET", "/rest/scanResult/55"): lambda sent: ok({"id": "55", "progress": {"scanners": [{"id": "1", "name": "nessus-a"}, {"id": "8", "name": "nessus-new"}]}}),
            }
        )


@pytest.fixture(autouse=True)
def no_sockets(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("these tests must not open a socket")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture
def secrets(tmp_path, monkeypatch):
    write_envelope(tmp_path, envelope_payload("sc-one"))
    write_envelope(tmp_path, admin_payload())
    install_secrets(monkeypatch, tmp_path, collector_module)
    return tmp_path


def run_against(monkeypatch, adapter, armed=False, key="sc-one"):
    monkeypatch.setattr(collector_module, "SecurityCenterClient", functools.partial(SecurityCenterClient, sleep=no_sleep()))
    monkeypatch.setattr(TenableCollector, "TRANSPORT", adapter)
    monkeypatch.setattr(TenableCollector, "_armed", lambda self: armed)
    return run_collector(TenableCollector, key)


def _typed(entity):
    from tap_grid.registry import get_model_class

    return get_model_class(entity.entity_type).objects.get(entity=entity)


def edges(edge_type):
    return list(Edge.objects.filter(edge_type=edge_type, entity__deleted_at__isnull=True))




@pytest.mark.django_db
class TestFirstRun:
    @pytest.mark.spec("req-tenable-scanner-run-1")
    def test_the_run_names_what_it_read(self, secrets, monkeypatch):
        run_against(monkeypatch, Instance().adapter())
        center = TenableSecurityCenter.objects.get()
        assert (center.instance_key, center.platform, center.reported_version, center.network_name) == (NAME, "security_center", "6.4.0", "corp")
        # Where it was reached and what it reported are facts beside the key (tenable-tap#53).
        assert (center.api_root, center.install_uuid) == (BASE, "abc")
        run = TenableScanRun.objects.get()
        assert run.instance_key == NAME and run.reported_version == "6.4.0" and run.version_verdict == "documented_only"
        assert run.applied_filter["incremental"] is False and run.incremental is False
        assert run.credential == {"user_id": "7", "role": "3", "organization": "1", "group": "2"}
        assert run.repositories_visible == ["1", "2"]
        assert edges("RUN_OF_SECURITY_CENTER__tenable") == []

    @pytest.mark.spec("req-tenable-run-report-1")
    @pytest.mark.spec("req-tenable-run-report-2")
    def test_the_console_and_each_repository_are_the_run_s_scopes(self, secrets, monkeypatch):
        collector = run_against(monkeypatch, Instance().adapter())
        done = sealed(collector)
        assert done.report["scopes_declared"] == "declared"
        # This console serves no analysis query, so neither repository is read in either view.
        assert scopes(collector) == {("console", "inventory"): ("complete", ""), ("repository", "1"): ("failed", "view_not_read"), ("repository", "2"): ("failed", "view_not_read")}
        assert (done.status, done.conclusion, done.conclusion_reason) == ("complete", "partial", "scope_partial")
        assert BASE not in str(done.report["scopes"])
        assert "RECONCILE_NOT_ARMED" in codes(collector)

    @pytest.mark.spec("req-tenable-run-report-3")
    def test_the_run_node_is_keyed_by_the_job(self, secrets, monkeypatch):
        collector = run_against(monkeypatch, Instance().adapter())
        assert TenableScanRun.objects.get().run_id == str(collector.config.collection_job_entity_id)


    def test_every_node_carries_its_console_as_tenable_instance(self, secrets, monkeypatch):
        from tap_plugin.tenable.tests.conftest import dimension_view

        run_against(monkeypatch, Instance().adapter())
        for model in (TenableSecurityCenter, TenableScanRun, TenableRepository, TenableScanner, TenableScanZone, TenableScanResult, TenableAcceptRiskRule, TenableAssetList):
            for node in model.objects.all():
                view = dimension_view(node.entity)
                assert view.get("tenable.instance") == NAME and view.get("tenable.area"), (model.__name__, view)

    @pytest.mark.spec("req-tenable-scanners-zones-1")
    @pytest.mark.spec("req-tenable-scanners-zones-5")
    def test_console_and_engines_apart_with_zone_edges(self, secrets, monkeypatch):
        run_against(monkeypatch, Instance().adapter())
        assert TenableSecurityCenter.objects.count() == 1
        # Three from the scanner list; a fourth (id 8) comes from a scan result's detail record.
        assert TenableScanner.objects.filter(scanner_kind="active").exclude(scanner_id="8").count() == 3
        assert len(edges("MANAGED_BY_SECURITY_CENTER__tenable")) == 5
        assert len(edges("IN_SCAN_ZONE__tenable")) == 3

    @pytest.mark.spec("req-tenable-scanners-zones-2")
    def test_an_active_and_a_passive_scanner_with_one_id_are_two_nodes(self, secrets, monkeypatch):
        run_against(monkeypatch, Instance().adapter())
        assert {(s.scanner_kind, s.scanner_id) for s in TenableScanner.objects.filter(scanner_id="1")} == {("active", "1"), ("passive", "1")}

    @pytest.mark.spec("req-tenable-repository-1")
    @pytest.mark.spec("req-tenable-repository-3")
    def test_one_node_per_repository_with_its_lifetimes(self, secrets, monkeypatch):
        run_against(monkeypatch, Instance().adapter())
        repos = {r.repository_id: r for r in TenableRepository.objects.all()}
        assert set(repos) == {"1", "2"} and repos["1"].active_vulns_lifetime == "365" and repos["2"].active_vulns_lifetime is None
        assert len(edges("HELD_BY_SECURITY_CENTER__tenable")) == 2

    @pytest.mark.spec("req-tenable-scan-result-1")
    @pytest.mark.spec("req-tenable-scan-result-2")
    def test_scan_results_are_read_in_the_window_with_ids_only(self, secrets, monkeypatch):
        adapter = Instance().adapter()
        run_against(monkeypatch, adapter)
        (listing,) = [s for s in adapter.sent if s.path == "/rest/scanResult"]
        assert int(listing.params["endTime"]) - int(listing.params["startTime"]) == 30 * 86400
        result = TenableScanResult.objects.get()
        assert (result.initiator_id, result.owner_id, result.scan_id, result.scan_name) == ("7", "7", "3", "weekly")
        assert "jane" not in str(result.details) and len(edges("IMPORTED_INTO_REPOSITORY__tenable")) == 1

    @pytest.mark.spec("req-tenable-scan-result-4")
    def test_a_scan_result_links_to_the_scanners_its_detail_names(self, secrets, monkeypatch):
        run_against(monkeypatch, Instance().adapter())
        assert len(edges("RUN_BY_SCANNER__tenable")) == 2
        assert TenableScanner.objects.get(scanner_kind="active", scanner_id="8").name == "nessus-new"

    @pytest.mark.spec("req-tenable-scan-result-4")
    @pytest.mark.spec("req-tenable-scanners-zones-5")
    def test_a_scanner_or_zone_named_twice_is_one_edge(self, secrets, monkeypatch):
        # A repeated id would be the same relationship twice, which GRIFT refuses for the whole batch.
        instance = Instance()
        instance.scanners[0]["zones"] = [{"id": "4"}, {"id": "4"}]
        adapter = instance.adapter()
        adapter.routes[("GET", "/rest/scanResult/55")] = lambda sent: ok({"id": "55", "progress": {"scanners": [{"id": "1"}, {"id": "1"}, {"id": "8", "name": "nessus-new"}]}})
        run_against(monkeypatch, adapter)
        assert len(edges("RUN_BY_SCANNER__tenable")) == 2 and len(edges("IN_SCAN_ZONE__tenable")) == 3

    @pytest.mark.spec("req-tenable-scan-result-6")
    def test_a_finished_result_is_read_once_and_keeps_its_scanner_edges(self, secrets, monkeypatch):
        adapter = Instance().adapter()
        run_against(monkeypatch, adapter)
        run_against(monkeypatch, adapter)
        assert [s.path for s in adapter.sent].count("/rest/scanResult/55") == 1
        assert len(edges("RUN_BY_SCANNER__tenable")) == 2
        assert sealed(LAST[0]).report["counts"]["component"]["scan_result_details_reused"] == 1

    @pytest.mark.spec("req-tenable-scan-result-6")
    def test_a_result_still_running_is_read_every_run(self, secrets, monkeypatch):
        instance = Instance()
        instance.scan_results["usable"][0]["status"] = "Running"
        adapter = instance.adapter()
        run_against(monkeypatch, adapter)
        run_against(monkeypatch, adapter)
        assert [s.path for s in adapter.sent].count("/rest/scanResult/55") == 2

    @pytest.mark.spec("req-tenable-scan-result-4")
    def test_a_failed_detail_read_leaves_no_scanner_edge_and_is_counted(self, secrets, monkeypatch):
        adapter = Instance().adapter()
        adapter.routes[("GET", "/rest/scanResult/55")] = [raw(500, '{"error_code": 1, "error_msg": "x"}')]
        run_against(monkeypatch, adapter)
        collector = LAST[0]
        assert edges("RUN_BY_SCANNER__tenable") == []
        assert scopes(collector)[("console", "inventory")] == ("partial", "inventory_not_read")
        assert sealed(collector).conclusion == "partial"

    @pytest.mark.spec("req-tenable-risk-rules-1")
    @pytest.mark.spec("req-tenable-risk-rules-4")
    def test_rules_as_returned_with_their_asset_list_edge(self, secrets, monkeypatch):
        run_against(monkeypatch, Instance().adapter())
        rule = TenableAcceptRiskRule.objects.get()
        assert (rule.user_id, rule.plugin_id, rule.host_type, rule.expires) == ("7", "19506", "asset", "-1")
        assert TenableAssetList.objects.get().asset_id == "12"
        assert len(edges("COVERS_ASSET_LIST__tenable")) == 1 and len(edges("COVERS_REPOSITORY__tenable")) == 1

    @pytest.mark.spec("req-tenable-run-report-4")
    def test_every_emitted_warning_and_counter_is_a_row_of_the_spec_table(self, secrets, monkeypatch):
        instance = Instance()
        instance.repositories.append({"id": "3", "name": "odd", "dataFormat": "quantum"})
        collector = run_against(monkeypatch, instance.adapter())
        done = sealed(collector)
        warned = set(done.report["counts"]["diagnostics"].get("warn", {}).get("by_code", {})) - {"CREDENTIAL_REFUSED", "INVENTORY_NOT_READ"}
        assert warned <= WARNINGS and set(done.report["counts"]["component"]) <= COUNTERS
        assert done.report["counts"]["component"].get("unknown_format") == 1


@pytest.mark.django_db
class TestNarrowedAndWithdrawn:
    @pytest.mark.spec("req-tenable-scanners-zones-4")
    def test_a_narrowed_view_withdraws_nothing_and_says_so(self, tmp_path, monkeypatch):
        instance = Instance()
        write_envelope(tmp_path, envelope_payload("sc-one"))
        install_secrets(monkeypatch, tmp_path, collector_module)
        run_against(monkeypatch, instance.adapter())
        instance.scanners = instance.scanners[:1]
        run_against(monkeypatch, instance.adapter())
        assert set(TenableScanner.objects.filter(scanner_kind="active").values_list("state", flat=True)) == {"current"}
        assert "INVENTORY_NOT_VISIBLE" in codes(LAST[0])

    @pytest.mark.spec("req-tenable-states-7")
    def test_a_complete_read_withdraws_what_it_no_longer_returns_and_restores_what_returns(self, secrets, monkeypatch):
        instance = Instance()
        run_against(monkeypatch, instance.adapter())
        instance.zones = instance.zones[:1]
        run_against(monkeypatch, instance.adapter())
        assert TenableScanZone.objects.get(zone_id="5").state == "withdrawn"
        instance.zones = Instance().zones
        run_against(monkeypatch, instance.adapter())
        assert TenableScanZone.objects.get(zone_id="5").state == "current"

    @pytest.mark.spec("req-tenable-states-7")
    def test_a_malformed_entry_withdraws_nothing(self, secrets, monkeypatch):
        """An entry that is not an object, or has no id, cannot be told apart from a record that is gone (AI review on #25)."""
        instance = Instance()
        run_against(monkeypatch, instance.adapter())
        instance.zones = [instance.zones[0], {"id": None, "name": "garbled"}, "not an object"]
        collector = run_against(monkeypatch, instance.adapter())
        assert set(TenableScanZone.objects.values_list("state", flat=True)) == {"current"}
        assert sealed(collector).report["counts"]["component"].get("entries_not_stored") == 2

    @pytest.mark.spec("req-tenable-states-7")
    def test_a_failed_read_withdraws_nothing(self, secrets, monkeypatch):
        instance = Instance()
        run_against(monkeypatch, instance.adapter())
        instance.refuse_admin_lists = True
        collector = run_against(monkeypatch, instance.adapter())
        assert set(TenableScanZone.objects.values_list("state", flat=True)) == {"current"}
        assert "INVENTORY_NOT_READ" in codes(collector)

    @pytest.mark.spec("req-tenable-scanners-zones-6")
    def test_a_list_refused_to_the_credential_does_not_end_the_console_partial(self, secrets, monkeypatch):
        # TENABLE-5 (owner ruling Q89, D1): a refused optional list is not visible, like the narrowed view, not a gap.
        instance = Instance()
        run_against(monkeypatch, instance.adapter())
        adapter = instance.adapter()
        adapter.routes[("GET", "/rest/zone")] = lambda sent: raw(403, '{"error_code": 403, "error_msg": "forbidden"}')
        collector = run_against(monkeypatch, adapter)
        # This fake serves no results, so the repositories fail; the console scope is what the ruling settles.
        assert scopes(collector)[("console", "inventory")] == ("complete", "")
        assert "INVENTORY_NOT_VISIBLE" in codes(collector)
        assert set(TenableScanZone.objects.values_list("state", flat=True)) == {"current"}

    @pytest.mark.spec("req-tenable-scanners-zones-6")
    def test_any_other_failure_of_that_list_still_ends_it_partial(self, secrets, monkeypatch):
        adapter = Instance().adapter()
        adapter.routes[("GET", "/rest/zone")] = lambda sent: raw(500, '{"error_code": 1, "error_msg": "x"}')
        collector = run_against(monkeypatch, adapter)
        assert scopes(collector)[("console", "inventory")] == ("partial", "inventory_not_read")


@pytest.mark.django_db
class TestConsoles:
    @pytest.mark.spec("req-tenable-scanner-run-6")
    def test_no_edge_joins_two_consoles(self, tmp_path, monkeypatch):
        write_envelope(tmp_path, envelope_payload("sc-one"))
        write_envelope(tmp_path, envelope_payload("sc-two", base_url=OTHER))
        install_secrets(monkeypatch, tmp_path, collector_module)
        # One run configuration per console (req-tenable-run-configuration): two configurations, two runs.
        run_against(monkeypatch, Instance().adapter(), key="sc-one")
        run_against(monkeypatch, Instance().adapter(), key="sc-two")
        assert TenableSecurityCenter.objects.count() == 2
        crossing = []
        for edge in Edge.objects.filter(entity__deleted_at__isnull=True, edge_type__endswith="__tenable"):
            keys = {_typed(entity).instance_key for entity in (edge.from_entity, edge.to_entity)}
            if len(keys) != 1:
                crossing.append(edge.edge_type)
        assert crossing == []

    @pytest.mark.spec("req-tenable-scope-5")
    def test_a_scope_that_cannot_be_applied_skips_the_console_before_any_read(self, tmp_path, monkeypatch):
        write_envelope(tmp_path, envelope_payload("sc-one", scope={"protocols": ["sctp"]}))
        install_secrets(monkeypatch, tmp_path, collector_module)
        adapter = Instance().adapter()
        with pytest.raises(TenableCollectorError):
            run_against(monkeypatch, adapter)
        assert adapter.sent == [] and TenableSecurityCenter.objects.count() == 0


@pytest.fixture
def isolate_collector_registry():
    """The collector registry emptied for the test and restored after, as tap_cares's own tests do."""
    from tap.pytest_harness import isolated_registry
    from tap_cares.registry import collector_registry

    from tap_cares.registry import register_collector

    with isolated_registry(collector_registry):
        register_collector(key="tenable", cls=TenableCollector, scope="tenable", name="Tenable Security Center", description="test")
        yield


def _run_collection(monkeypatch, adapter, *, armed, key="sc-one"):
    """One run through tap's real collection path, so reconcile and edge authority apply as in production.

    The run is of the stored configuration naming ``tenable:<key>``, so two calls are one series.
    """
    from tap_cares.models import Collector
    from tap_cares.registry import reconcile_collector_nodes
    from tap_cares.services import arm_reconcile, run_collection

    monkeypatch.setattr(collector_module, "SecurityCenterClient", functools.partial(SecurityCenterClient, sleep=no_sleep()))
    monkeypatch.setattr(TenableCollector, "TRANSPORT", adapter)
    reconcile_collector_nodes()
    arm_reconcile("tenable:tenable", authority=armed)
    job = run_collection(Collector.objects.get(collector_registry="tenable:tenable"), run_configuration=stored_configuration(key))
    job.refresh_from_db()
    assert (job.status, job.conclusion) == ("complete", "complete"), job.report
    return job


@pytest.mark.django_db
class TestNamedNotAddressed:
    """tenable-tap#53: the console is its operator-given name, so a second address is not a second console."""

    @pytest.mark.spec("req-tenable-scanner-run-7")
    def test_one_name_at_two_addresses_is_one_console_and_the_run_says_so(self, secrets, monkeypatch):
        run_against(monkeypatch, Instance().adapter())
        before = {m.__name__: m.objects.count() for m in (TenableSecurityCenter, TenableRepository, TenableScanner, TenableScanZone)}
        assert "INSTANCE_ADDRESS_CHANGED" not in codes(LAST[0])
        # The same Security Center, reached through a proxy at another address.
        write_envelope(secrets, envelope_payload("sc-one", base_url=OTHER))
        write_envelope(secrets, admin_payload(base_url=OTHER))
        install_secrets(monkeypatch, secrets, collector_module)
        run_against(monkeypatch, Instance().adapter())
        assert {m.__name__: m.objects.count() for m in (TenableSecurityCenter, TenableRepository, TenableScanner, TenableScanZone)} == before
        center = TenableSecurityCenter.objects.get()
        assert (center.instance_key, center.api_root) == (NAME, OTHER)
        assert "INSTANCE_ADDRESS_CHANGED" in codes(LAST[0])

    @pytest.mark.spec("req-tenable-scanner-run-7")
    def test_the_install_uuid_is_confirmed_with_core_and_never_compared_here(self, secrets, monkeypatch):
        # Owner ruling ID6 (2026-12-07): core's confirm_instance refuses a changed install id; the plugin keeps the
        # last one reported as a record only, and a different one is not drift here.
        run_against(monkeypatch, Instance().adapter())
        assert LAST[0].ctx.instance == ("tenable_sc_credential", NAME, "abc")
        other = Instance().adapter()
        other.routes[("GET", "/rest/system")] = [ok({"version": "6.4.0", "buildID": "202401010000", "uuid": "another-install"})]
        confirmed = []
        monkeypatch.setattr("tap_cares.run_context.CollectionContext.confirm_instance", lambda self, vendor_id: confirmed.append(vendor_id))
        run_against(monkeypatch, other)
        assert confirmed == ["another-install"] and "INSTANCE_ADDRESS_CHANGED" not in codes(LAST[0])
        assert sealed(LAST[0]).report["scopes"] and _console_reason(LAST[0]) != "identity_drift"
        assert TenableSecurityCenter.objects.get().install_uuid == "another-install"

    @pytest.mark.spec("req-tenable-scanner-run-7")
    def test_core_refusing_the_install_uuid_ends_the_run_before_any_batch(self, secrets, monkeypatch):
        from tap_cares.instance_identity import InstanceIdMismatchError

        def refuse(self, vendor_id):
            raise InstanceIdMismatchError("misconfigured: instance_id_mismatch: test")

        monkeypatch.setattr("tap_cares.run_context.CollectionContext.confirm_instance", refuse)
        with pytest.raises(Exception, match="instance_id_mismatch"):
            run_against(monkeypatch, Instance().adapter())
        assert not TenableSecurityCenter.objects.exists()

    @pytest.mark.spec("req-tenable-scanner-run-7")
    def test_an_unreported_install_uuid_confirms_nothing_and_keeps_the_record(self, secrets, monkeypatch):
        run_against(monkeypatch, Instance().adapter())
        silent = Instance().adapter()
        silent.routes[("GET", "/rest/system")] = [ok({"version": "6.4.0", "buildID": "202401010000"})]
        confirmed = []
        monkeypatch.setattr("tap_cares.run_context.CollectionContext.confirm_instance", lambda self, vendor_id: confirmed.append(vendor_id))
        run_against(monkeypatch, silent)
        assert confirmed == [] and TenableSecurityCenter.objects.get().install_uuid == "abc"


@pytest.mark.django_db
class TestIdentityDriftHoldsTheRun:
    """Owner ruling ID3 (2026-12-07): a run whose console identity drifted withdraws nothing and ends partial."""

    @pytest.mark.spec("req-tenable-scanner-run-7")
    def test_a_drifted_run_withdraws_no_inventory_and_the_next_one_does(self, secrets, monkeypatch):
        instance = Instance()
        run_against(monkeypatch, instance.adapter())
        instance.zones = instance.zones[:1]
        # The same console reached at another address: address drift (IR4, ID3).
        write_envelope(secrets, envelope_payload("sc-one", base_url=OTHER))
        write_envelope(secrets, admin_payload(base_url=OTHER))
        install_secrets(monkeypatch, secrets, collector_module)
        run_against(monkeypatch, instance.adapter())
        assert "INSTANCE_ADDRESS_CHANGED" in codes(LAST[0]) and sealed(LAST[0]).conclusion == "partial"
        assert _console_reason(LAST[0]) == "identity_drift"
        assert TenableScanZone.objects.get(zone_id="5").state == "current"
        run_against(monkeypatch, instance.adapter())
        # This canned console's own gaps may still end the run partial; what matters is that drift no longer does.
        assert "INSTANCE_ADDRESS_CHANGED" not in codes(LAST[0]) and _console_reason(LAST[0]) != "identity_drift"
        assert TenableScanZone.objects.get(zone_id="5").state == "withdrawn"

    @pytest.mark.spec("req-tenable-probe-4")
    @pytest.mark.spec("req-tenable-scanner-run-7")
    def test_a_changed_view_holds_one_run_against_the_console_node(self, secrets, monkeypatch):
        # Owner ruling ID5: the view baseline is the console node's, so the hold lasts exactly one run even though the
        # drifted run ends partial (a previous-complete-run baseline would hold forever).
        instance = Instance()
        run_against(monkeypatch, instance.adapter())
        instance.zones = instance.zones[:1]
        instance.repositories = [*instance.repositories, {"id": "3", "name": "new", "dataFormat": "IPv4"}]
        run_against(monkeypatch, instance.adapter())
        assert "CREDENTIAL_VIEW_CHANGED" in codes(LAST[0]) and _console_reason(LAST[0]) == "identity_drift"
        assert TenableScanZone.objects.get(zone_id="5").state == "current"
        run_against(monkeypatch, instance.adapter())
        assert "CREDENTIAL_VIEW_CHANGED" not in codes(LAST[0]) and _console_reason(LAST[0]) != "identity_drift"
        assert TenableScanZone.objects.get(zone_id="5").state == "withdrawn"

    @pytest.mark.spec("req-tenable-scanner-run-7")
    def test_two_configurations_on_one_console_keep_their_own_view(self, tmp_path, monkeypatch):
        # IR5: several envelopes (one per account) may name one console; each configuration is compared with its own view.
        write_envelope(tmp_path, envelope_payload("sc-one", instance_name="shared"))
        write_envelope(tmp_path, envelope_payload("sc-two", instance_name="shared"))
        install_secrets(monkeypatch, tmp_path, collector_module)
        one, two = Instance(), Instance()
        two.repositories = two.repositories[:1]
        for instance, key in ((one, "sc-one"), (two, "sc-two"), (one, "sc-one"), (two, "sc-two")):
            run_against(monkeypatch, instance.adapter(), key=key)
            assert "CREDENTIAL_VIEW_CHANGED" not in codes(LAST[0]), key
        assert len(TenableSecurityCenter.objects.get().credential_views) == 2


def _console_reason(collector):
    """The reason the console scope ended with, from the report core would store."""
    return next(scope.get("reason") for scope in sealed(collector).report["scopes"] if scope["kind"] == "console")

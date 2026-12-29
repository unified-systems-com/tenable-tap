"""The EC2 instance a 90191 result proves, and the observed host's link to its computing_core host (tenable-tap#60).

The plugin output here is a short form of the 90191 report; the full structure a live console prints is the parser
fixture, observed by the field check (A27, 2026-12-13).
"""

# ruff: noqa: F811 — the imported fixtures are requested by name, which reads as a redefinition.

import pytest
import tap_plugin.compliance_core.models  # trigger model registration
import tap_plugin.computing_core.models
import tap_plugin.tenable.models  # noqa: F401

from tap_grid.services import create_node
from tap_plugin.computing_core.models import Host
from tap_plugin.tenable.collectors.tenable_collector import store
from tap_plugin.tenable.models import TenableFinding, TenableObservedHost
from tap_plugin.tenable.tests.test_collector_findings import Console, live, no_sockets, record, run, secrets  # noqa: F401 — fixtures
from tap_plugin.tenable.tests.test_collector_parsing import _with_plugin_routes
from tap_plugin.tenable.tests.test_collector_run import _run_collection, isolate_collector_registry  # noqa: F401 — fixture
from tap_plugin.tenable.tests.conftest import dimension_view

INSTANCE = "i-0123456789abcdef0"
OTHER = "i-0fedcba9876543210"


def metadata(instance_id=INSTANCE):
    return f"<plugin_output>\n\n  It was possible to retrieve the following API items :\n\n    - accountId: 123456789012\n    - instanceId: {instance_id}\n    - region: us-east-1\n</plugin_output>"


def ec2_console(*texts, plugin="90191", agent="a-1"):
    """An agent repository host with one instance-metadata result per text, and one ordinary finding."""
    console = Console()
    console.plugins[plugin] = {"id": plugin, "name": "Amazon Web Services EC2 Instance Metadata Enumeration", "type": "local", "family": {"id": "2", "name": "Misc."}}
    host = {"uniqueness": "repositoryID,uuid", "uuid": agent}
    console.views["cumulative"] = [record(**host), *(record(plugin=plugin, port=str(index), cve="", pluginText=text, **host) for index, text in enumerate(texts))]
    return console


@pytest.fixture(autouse=True)
def metadata_routes(monkeypatch):
    monkeypatch.setattr(Console, "adapter", _with_plugin_routes(Console.adapter, "90191", "90427"))


def ec2_hosts():
    return [h for h in Host.objects.select_related("entity") if dimension_view(h.entity).get(store.HOST_TYPE) == store.AWS_EC2]


@pytest.mark.django_db
class TestInstanceProof:
    @pytest.mark.spec("req-tenable-observed-host-2")
    @pytest.mark.spec("req-tenable-shared-facts-6")
    def test_a_proven_id_is_kept_and_the_host_is_created_with_its_key_only(self, secrets, monkeypatch):
        console = ec2_console(metadata())
        run(monkeypatch, console)
        run(monkeypatch, console)
        observed = TenableObservedHost.objects.get()
        assert observed.ec2_instance_id == INSTANCE
        (host,) = ec2_hosts()
        assert host.stable_id == INSTANCE and host.kind in ("", None)
        assert not any(name.startswith("tenable.") for name in dimension_view(host.entity))
        (edge,) = live("TRACKS_HOST__tenable")
        assert (edge.from_entity_id, edge.to_entity_id) == (observed.entity_id, host.entity_id)

    @pytest.mark.spec("req-tenable-observed-host-2")
    def test_a_host_another_producer_wrote_is_linked_and_not_rewritten(self, secrets, monkeypatch):
        held = create_node("computing_core__host", {"stable_id": INSTANCE, "name": "web-prod-1", "kind": "virtual_machine"}, dimensions={"tap.computing": "host", store.HOST_TYPE: store.AWS_EC2})
        assert held.success, held.errors
        run(monkeypatch, ec2_console(metadata()))
        (host,) = ec2_hosts()
        assert (host.entity_id, host.name, host.kind) == (held.entity_id, "web-prod-1", "virtual_machine")
        assert live("TRACKS_HOST__tenable").get().to_entity_id == held.entity_id

    @pytest.mark.spec("req-tenable-observed-host-2")
    def test_a_host_of_another_type_with_the_same_id_is_not_the_ec2_host(self, secrets, monkeypatch):
        assert create_node("computing_core__host", {"stable_id": INSTANCE}, dimensions={"tap.computing": "host", store.HOST_TYPE: "assert"}).success
        run(monkeypatch, ec2_console(metadata()))
        (host,) = ec2_hosts()
        assert live("TRACKS_HOST__tenable").get().to_entity_id == host.entity_id and Host.objects.count() == 2

    @pytest.mark.spec("req-tenable-observed-host-2")
    @pytest.mark.spec("req-tenable-parsers-7")
    def test_no_proof_writes_no_id_no_host_and_no_edge(self, secrets, monkeypatch):
        last = run(monkeypatch, ec2_console("<plugin_output>Failed to retrieve IMDSv2 token.</plugin_output>"))
        # The console's default 19506 result is read by scan_information since tenable-tap#120 and fails too, so the
        # instance-metadata finding's own state is what this asserts.
        assert TenableObservedHost.objects.get().ec2_instance_id is None and last.counters["parser_failed"] >= 1
        assert TenableFinding.objects.get(plugin_id="90191").parse_state == "parser_failed"
        assert not ec2_hosts() and not live("TRACKS_HOST__tenable").exists()

    @pytest.mark.spec("req-tenable-observed-host-2")
    def test_two_ids_for_one_host_prove_neither(self, secrets, monkeypatch):
        last = run(monkeypatch, ec2_console(metadata(), metadata(OTHER)))
        assert TenableObservedHost.objects.get().ec2_instance_id is None and last.counters["ec2_instance_conflicts"] == 1
        assert not ec2_hosts() and not live("TRACKS_HOST__tenable").exists()

    @pytest.mark.spec("req-tenable-observed-host-2")
    def test_two_hosts_on_one_instance_share_its_host(self, secrets, monkeypatch):
        console = ec2_console(metadata())
        console.views["cumulative"].append(record(plugin="90191", port="0", cve="", pluginText=metadata(), uniqueness="repositoryID,uuid", uuid="a-2"))
        run(monkeypatch, console)
        assert len(ec2_hosts()) == 1 and live("TRACKS_HOST__tenable").count() == 2


@pytest.mark.django_db(transaction=True)
class TestTracksHostAuthority:
    @pytest.mark.spec("req-tenable-observed-host-2")
    def test_a_new_id_retires_the_old_link(self, secrets, monkeypatch, isolate_collector_registry):
        _run_collection(monkeypatch, ec2_console(metadata()).adapter(), armed=True)
        _run_collection(monkeypatch, ec2_console(metadata(OTHER)).adapter(), armed=True)
        (edge,) = live("TRACKS_HOST__tenable")
        assert edge.to_entity_id == Host.objects.get(stable_id=OTHER).entity_id
        assert TenableObservedHost.objects.get().ec2_instance_id == OTHER
        assert Host.objects.filter(stable_id=INSTANCE).exists()  # the old host is shared, never retired by tenable

    @pytest.mark.spec("req-tenable-observed-host-2")
    def test_a_conflict_after_a_link_retires_it_and_clears_the_id(self, secrets, monkeypatch, isolate_collector_registry):
        # AI review on #64, round 2 (Codex, Grok): contradicted evidence must not leave the earlier link standing.
        _run_collection(monkeypatch, ec2_console(metadata()).adapter(), armed=True)
        _run_collection(monkeypatch, ec2_console(metadata(), metadata(OTHER)).adapter(), armed=True)
        assert not live("TRACKS_HOST__tenable").exists() and TenableObservedHost.objects.get().ec2_instance_id is None

    @pytest.mark.spec("req-tenable-observed-host-2")
    def test_a_run_without_proof_keeps_the_last_link(self, secrets, monkeypatch, isolate_collector_registry):
        _run_collection(monkeypatch, ec2_console(metadata()).adapter(), armed=True)
        _run_collection(monkeypatch, ec2_console().adapter(), armed=True)
        assert live("TRACKS_HOST__tenable").count() == 1 and TenableObservedHost.objects.get().ec2_instance_id == INSTANCE

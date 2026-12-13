"""The address and port facts a result establishes, written to or linked with computing_core (req-tenable-shared-facts, TENABLE-4b)."""

# ruff: noqa: F811 — the imported fixtures are requested by name, which reads as a redefinition.

import pytest
import tap_plugin.compliance_core.models  # trigger model registration
import tap_plugin.computing_core.models
import tap_plugin.tenable.models  # noqa: F401

from tap_grid.services import create_node
from tap_plugin.computing_core.models import IpAddress, Port
from tap_plugin.tenable.models import TenableFinding, TenableObservedHost, TenableObservedProgram
from tap_plugin.tenable.tests.conftest import dimension_view
from tap_plugin.tenable.tests.test_collector_findings import Console, live, no_sockets, record, run, secrets  # noqa: F401 — fixtures
from tap_plugin.tenable.tests.test_collector_parsing import SERVICE, _with_plugin_routes
from tap_plugin.tenable.tests.test_collector_run import _run_collection, isolate_collector_registry  # noqa: F401 — fixture

NETWORK = "tap.computing.network_name"


@pytest.fixture(autouse=True)
def service_routes(monkeypatch):
    monkeypatch.setattr(Console, "adapter", _with_plugin_routes(Console.adapter, "22964"))


def _address(address):
    return [a for a in IpAddress.objects.select_related("entity") if a.address == address]


def _network(node):
    return dimension_view(node.entity).get(NETWORK)


def _target(edge_type, source_entity_id):
    return {e.to_entity_id for e in live(edge_type).filter(from_entity_id=source_entity_id)}


@pytest.mark.django_db
class TestFactsWritten:
    @pytest.mark.spec("req-tenable-shared-facts-1")
    @pytest.mark.spec("req-tenable-shared-facts-6")
    def test_a_port_result_links_its_port_and_its_host_links_the_address(self, secrets, monkeypatch):
        console = Console()
        run(monkeypatch, console)
        run(monkeypatch, console)
        (address,) = IpAddress.objects.select_related("entity")
        (port,) = Port.objects.select_related("entity")
        assert (address.address, _network(address)) == ("10.0.0.5", "corp")
        assert (port.address, port.transport, port.port_number, _network(port)) == ("10.0.0.5", "tcp", 443, "corp")
        finding, host = TenableFinding.objects.get(), TenableObservedHost.objects.get()
        assert _target("ABOUT_PORT__tenable", finding.entity_id) == {port.entity_id}
        assert not live("ABOUT_ADDRESS__tenable").exists()
        assert _target("OBSERVED_AT_ADDRESS__tenable", host.entity_id) == {address.entity_id}
        # Tenable's own node keeps the value as returned; shared nodes carry no tenable dimension.
        assert (finding.port, finding.protocol) == ("443", "TCP")
        for node in (address, port):
            assert not any(name.startswith("tenable.") for name in dimension_view(node.entity))

    @pytest.mark.spec("req-tenable-shared-facts-4")
    def test_a_host_level_result_concerns_the_address_and_no_port(self, secrets, monkeypatch):
        console = Console()
        console.views["cumulative"] = [record(port="0")]
        run(monkeypatch, console)
        assert not Port.objects.exists()
        (address,) = IpAddress.objects.all()
        assert _target("ABOUT_ADDRESS__tenable", TenableFinding.objects.get().entity_id) == {address.entity_id}

    @pytest.mark.spec("req-tenable-shared-facts-1")
    def test_a_public_address_is_on_the_internet(self, secrets, monkeypatch):
        console = Console()
        console.views["cumulative"] = [record(ip="93.184.216.34")]
        run(monkeypatch, console)
        (address,) = _address("93.184.216.34")
        assert _network(address) == "Internet"
        assert _network(Port.objects.select_related("entity").get()) == "Internet"

    @pytest.mark.spec("req-tenable-shared-facts-7")
    def test_an_ipv4_mapped_address_is_the_ipv4_node(self, secrets, monkeypatch):
        console = Console()
        console.views["cumulative"] = [record(port="0"), record(port="0", ip="::ffff:10.0.0.5", dnsName="web02.corp.example")]
        run(monkeypatch, console)
        (address,) = IpAddress.objects.all()
        assert address.address == "10.0.0.5" and TenableObservedHost.objects.count() == 2
        assert live("OBSERVED_AT_ADDRESS__tenable").count() == 2 and {e.to_entity_id for e in live("OBSERVED_AT_ADDRESS__tenable")} == {address.entity_id}

    @pytest.mark.spec("req-tenable-shared-facts-3")
    def test_refused_facts_are_counted_and_the_results_still_stored(self, secrets, monkeypatch):
        console = Console()
        console.views["cumulative"] = [
            record(ip="127.0.0.1", port="0"),
            record(ip="169.254.10.10", port="0", dnsName="b.corp.example"),
            record(ip="10.0.0.9", port="7", protocol="ICMP", dnsName="c.corp.example"),
        ]
        last = run(monkeypatch, console)
        assert TenableFinding.objects.count() == 3
        assert last.counters["facts_refused"] == 3
        assert {a.address for a in IpAddress.objects.all()} == {"10.0.0.9"} and not Port.objects.exists()
        assert not live("ABOUT_PORT__tenable").exists() and not live("ABOUT_ADDRESS__tenable").exists()

    @pytest.mark.spec("req-tenable-shared-facts-2")
    def test_a_fact_the_grid_holds_is_linked_and_not_rewritten(self, secrets, monkeypatch):
        held = create_node("computing_core__ip_address", {"address": "10.0.0.5", "name": "gateway"}, dimensions={"tap.computing": "network", NETWORK: "corp"})
        assert held.success, held.errors
        run(monkeypatch, Console())
        (address,) = IpAddress.objects.all()
        assert (address.entity_id, address.name) == (held.entity_id, "gateway")
        assert _target("OBSERVED_AT_ADDRESS__tenable", TenableObservedHost.objects.get().entity_id) == {held.entity_id}

    @pytest.mark.spec("req-tenable-shared-facts-1")
    def test_a_program_is_observed_on_its_port(self, secrets, monkeypatch):
        console = Console()
        console.plugins["22964"] = {"id": "22964", "name": "Service Detection", "type": "remote"}
        console.views["cumulative"] = [record(plugin="22964", port="80", pluginText=SERVICE)]
        run(monkeypatch, console)
        (port,) = Port.objects.all()
        assert port.port_number == 80
        assert _target("OBSERVED_ON_PORT__tenable", TenableObservedProgram.objects.get().entity_id) == {port.entity_id}


@pytest.mark.django_db(transaction=True)
class TestMovesRetireEdges:
    @pytest.mark.spec("req-tenable-observed-host-3")
    def test_a_uuid_keyed_host_at_a_new_address_loses_the_old_edges(self, secrets, monkeypatch, isolate_collector_registry):
        def console(ip):
            c = Console()
            c.views["cumulative"] = [record(ip=ip, uniqueness="repositoryID,hostUUID")]
            return c.adapter()

        _run_collection(monkeypatch, console("10.0.0.5"), armed=True)
        _run_collection(monkeypatch, console("10.0.0.6"), armed=True)
        host, finding = TenableObservedHost.objects.get(), TenableFinding.objects.get()
        (new,) = _address("10.0.0.6")
        assert _target("OBSERVED_AT_ADDRESS__tenable", host.entity_id) == {new.entity_id}
        assert _target("ABOUT_PORT__tenable", finding.entity_id) == {Port.objects.get(address="10.0.0.6").entity_id}
        assert _address("10.0.0.5")  # the old address is shared and stays

    @pytest.mark.spec("req-tenable-observed-host-3")
    def test_an_ip_keyed_host_at_a_new_address_is_a_new_host_and_the_old_edge_stays(self, secrets, monkeypatch, isolate_collector_registry):
        def console(ip):
            c = Console()
            c.views["cumulative"] = [record(ip=ip)]
            return c.adapter()

        _run_collection(monkeypatch, console("10.0.0.5"), armed=True)
        _run_collection(monkeypatch, console("10.0.0.6"), armed=True)
        assert TenableObservedHost.objects.count() == 2 and live("OBSERVED_AT_ADDRESS__tenable").count() == 2

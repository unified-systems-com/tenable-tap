"""Where a neutral finding was found: the EC2 host a 90191 result proves, else the observed host (req-tenable-neutral-8).

The 90191 output follows the fixture reconstructed from the plugin's published source, unverified against a live console.
"""

# ruff: noqa: F811 — the imported fixtures are requested by name, which reads as a redefinition.

import pytest
import tap_plugin.compliance_core.models  # trigger model registration
import tap_plugin.computing_core.models
import tap_plugin.tenable.models  # noqa: F401

from tap_plugin.compliance_core.models import ComplianceFinding
from tap_plugin.computing_core.models import Host
from tap_plugin.tenable.models import TenableObservedHost
from tap_plugin.tenable.tests.test_collector_ec2_host import INSTANCE, OTHER, ec2_console, metadata, metadata_routes  # noqa: F401 — fixture
from tap_plugin.tenable.tests.test_collector_findings import live, no_sockets, run, secrets  # noqa: F401 — fixtures
from tap_plugin.tenable.tests.test_collector_run import _run_collection, isolate_collector_registry  # noqa: F401 — fixture

FOUND_ON = "FOUND_ON_COMPLIANCE_TARGET__compliance_core"


def targets():
    """Each open neutral finding's found-on target entity ids."""
    out = {}
    for finding in ComplianceFinding.objects.filter(source="tenable", status="open"):
        out[finding.source_key] = sorted(str(e.to_entity_id) for e in live(FOUND_ON).filter(from_entity_id=finding.entity_id))
    return out


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-neutral-8")
class TestFoundOn:
    def test_without_proof_a_finding_is_found_on_its_observed_host(self, secrets, monkeypatch):
        run(monkeypatch, ec2_console())
        host = str(TenableObservedHost.objects.get().entity_id)
        found = targets()
        assert found and all(t == [host] for t in found.values())

    def test_with_proof_a_finding_is_found_on_the_ec2_host(self, secrets, monkeypatch):
        run(monkeypatch, ec2_console(metadata()))
        ec2 = str(Host.objects.get(stable_id=INSTANCE).entity_id)
        found = targets()
        assert found and all(t == [ec2] for t in found.values())

    def test_a_retired_stored_host_falls_back_to_the_observed_host(self, secrets, monkeypatch):
        from tap_grid.services import delete_node

        run(monkeypatch, ec2_console(metadata()))
        assert delete_node(Host.objects.get(stable_id=INSTANCE).entity_id).success
        run(monkeypatch, ec2_console())
        host = str(TenableObservedHost.objects.get().entity_id)
        assert all(host in t for t in targets().values())


@pytest.mark.django_db(transaction=True)
@pytest.mark.spec("req-tenable-neutral-8")
class TestFoundOnAuthority:
    def test_a_proof_moves_the_finding_from_the_observed_host_to_the_ec2_host(self, secrets, monkeypatch, isolate_collector_registry):
        _run_collection(monkeypatch, ec2_console().adapter(), armed=True)
        _run_collection(monkeypatch, ec2_console(metadata()).adapter(), armed=True)
        ec2 = str(Host.objects.get(stable_id=INSTANCE).entity_id)
        found = targets()
        assert found and all(t == [ec2] for t in found.values())

    def test_a_run_without_proof_keeps_the_stored_instance(self, secrets, monkeypatch, isolate_collector_registry):
        _run_collection(monkeypatch, ec2_console(metadata()).adapter(), armed=True)
        _run_collection(monkeypatch, ec2_console().adapter(), armed=True)
        ec2 = str(Host.objects.get(stable_id=INSTANCE).entity_id)
        assert all(t == [ec2] for t in targets().values())

    def test_a_new_instance_moves_the_finding(self, secrets, monkeypatch, isolate_collector_registry):
        _run_collection(monkeypatch, ec2_console(metadata()).adapter(), armed=True)
        _run_collection(monkeypatch, ec2_console(metadata(OTHER)).adapter(), armed=True)
        other = str(Host.objects.get(stable_id=OTHER).entity_id)
        assert all(t == [other] for t in targets().values())

    def test_a_conflict_moves_the_finding_back_to_the_observed_host(self, secrets, monkeypatch, isolate_collector_registry):
        _run_collection(monkeypatch, ec2_console(metadata()).adapter(), armed=True)
        _run_collection(monkeypatch, ec2_console(metadata(), metadata(OTHER)).adapter(), armed=True)
        host = str(TenableObservedHost.objects.get().entity_id)
        assert all(t == [host] for t in targets().values())


@pytest.mark.spec("req-tenable-neutral-8")
class TestFoundOnAcrossRepositories:
    """AI review on #68 (Codex, Grok): _found_on runs once per repository on one run's _Instance."""

    @staticmethod
    def _exposure(host_key):
        return {(host_key, "CVE-2026-0001"): object()}

    def test_an_absent_host_stays_absent_for_a_later_repository(self, monkeypatch):
        from tap_plugin.tenable.collectors.tenable_collector import collector as collector_module, store

        lookups = []
        monkeypatch.setattr(store, "observed_instance_ids", lambda _key, keys: dict.fromkeys(keys, INSTANCE))
        monkeypatch.setattr(store, "ec2_hosts_held", lambda ids: lookups.append(set(ids)) or set())
        out = collector_module._Instance()
        first = collector_module.TenableCollector._found_on(self._exposure("h1"), "sc", out)
        second = collector_module.TenableCollector._found_on(self._exposure("h2"), "sc", out)
        assert first == {} and second == {} and lookups == [{INSTANCE}]
        assert INSTANCE not in out.ec2_hosts

    def test_an_id_absent_earlier_is_still_written_when_a_later_repository_proves_it(self, monkeypatch):
        from tap_plugin.tenable.collectors.tenable_collector import collector as collector_module, results, store

        monkeypatch.setattr(store, "observed_instance_ids", lambda _key, keys: dict.fromkeys(keys, INSTANCE))
        monkeypatch.setattr(store, "ec2_hosts_held", lambda ids: set())
        out = collector_module._Instance()
        collector_module.TenableCollector._found_on(self._exposure("h1"), "sc", out)
        out.nodes.append({"entity": {"ref": "host-ref", "entity_type": results.HOST}, "node": {}})
        collector_module.TenableCollector._track_hosts({"h2": {INSTANCE}}, {"h2": "host-ref"}, "sc", out, {})
        assert any(n["entity"]["entity_type"] == store.HOST and n["node"] == {"stable_id": INSTANCE} for n in out.nodes)
        assert collector_module.TenableCollector._found_on(self._exposure("h3"), "sc", out) == {"h3": INSTANCE}

"""INSTALLS_PACKAGE from a proven EC2 host to each package its 22869 list names, claimed partial (Q279a).

The 22869 output is documented from public fixtures, not observed; the values here are synthetic.
"""

import pytest
from tap_grid.models import Entity
from tap_grid.services import create_edge, create_node
from tap_plugin.computing_core.models import Host, Package

from tap_plugin.tenable.collectors.tenable_collector import store
from tap_plugin.tenable.tests.conftest import dimension_view
from tap_plugin.tenable.tests.test_collector_findings import (  # noqa: F401 — fixtures
    Console,
    live,
    no_sockets,
    record,
    run,
    secrets,
)
from tap_plugin.tenable.tests.test_collector_parsing import _with_plugin_routes

INSTANCE = "i-0123456789abcdef0"
INSTALLS = "INSTALLS_PACKAGE__computing_core"
LIST = "Here is the list of packages installed on the remote Alpine Linux system :\n\n  musl-1.2.4-r2\n  zlib-1.3.1-r0\n"

pytestmark = [
    pytest.mark.spec("req-tenable-parsers-11"),
    pytest.mark.django_db,
    pytest.mark.usefixtures("secrets"),
]


@pytest.fixture(autouse=True)
def routes(monkeypatch):
    monkeypatch.setattr(
        Console, "adapter", _with_plugin_routes(Console.adapter, "90191", "22869")
    )


def metadata(instance_id=INSTANCE):
    return f"<plugin_output>\n\n  It was possible to retrieve the following API items :\n\n    - accountId: 123456789012\n    - instanceId: {instance_id}\n    - region: us-east-1\n</plugin_output>"


def console(packages=LIST, proof=True):
    """An agent host with a 22869 package list and, when ``proof``, a 90191 result proving its instance id."""
    out = Console()
    out.plugins["22869"] = {
        "id": "22869",
        "name": "Software Enumeration (SSH)",
        "type": "local",
        "family": {"id": "2", "name": "General"},
    }
    out.plugins["90191"] = {
        "id": "90191",
        "name": "Amazon Web Services EC2 Instance Metadata Enumeration",
        "type": "local",
        "family": {"id": "2", "name": "Misc."},
    }
    host = {"uniqueness": "repositoryID,uuid", "uuid": "a-1"}
    rows = [
        record(
            plugin="22869",
            port="0",
            cve="",
            pluginText=f"<plugin_output>\n{packages}</plugin_output>",
            **host,
        )
    ]
    if proof:
        rows.append(
            record(plugin="90191", port="1", cve="", pluginText=metadata(), **host)
        )
    out.views["cumulative"] = rows
    return out


def ec2_host():
    (host,) = [
        h
        for h in Host.objects.select_related("entity")
        if dimension_view(h.entity).get(store.HOST_TYPE) == store.AWS_EC2
    ]
    return host


def installed(host):
    return sorted(
        Package.objects.get(entity_id=e.to_entity_id).name
        for e in live(INSTALLS).filter(from_entity_id=host.entity_id)
    )


def test_a_proven_host_installs_each_listed_package_and_the_finding_still_links_them(
    monkeypatch,
):
    run(monkeypatch, console())
    assert installed(ec2_host()) == ["musl", "zlib"]
    assert live("FOUND_IN_PACKAGE__tenable").count() == 2


def test_a_second_run_against_the_held_host_and_packages_writes_the_same_edges(
    monkeypatch,
):
    run(monkeypatch, console())
    run(monkeypatch, console())
    assert installed(ec2_host()) == ["musl", "zlib"] and live(INSTALLS).count() == 2


def test_no_proof_writes_no_install(monkeypatch):
    run(monkeypatch, console(proof=False))
    assert (
        not live(INSTALLS).exists() and live("FOUND_IN_PACKAGE__tenable").count() == 2
    )


def test_the_claim_is_partial_so_another_writers_install_and_a_package_no_longer_listed_stay(
    monkeypatch,
):
    held = create_node(
        "computing_core__host",
        {"stable_id": INSTANCE},
        dimensions={"tap.computing": "host", store.HOST_TYPE: store.AWS_EC2},
    )
    assert held.success, held.errors
    other = create_node(
        "computing_core__package",
        {"ecosystem": "deb", "distro": "debian", "name": "curl", "version": "8.5.0-2"},
    )
    assert other.success, other.errors
    create_edge(
        Entity.objects.get(id=held.entity_id),
        Entity.objects.get(id=other.entity_id),
        INSTALLS,
    )
    run(monkeypatch, console())
    run(monkeypatch, console(packages=LIST.replace("  zlib-1.3.1-r0\n", "")))
    assert installed(ec2_host()) == ["curl", "musl", "zlib"]

"""The host's operating system through a run: the package list takes it, it is kept across runs, and a proven EC2 host
runs it (req-tenable-parsers-12, tenable-tap#101).

The output shapes are documented from public sample output, not observed; the values here are synthetic.
"""

import pytest
from tap_grid.models import Entity
from tap_grid.services import create_edge, create_node
from tap_plugin.computing_core.models import Host, OperatingSystem, Package

from tap_plugin.tenable.collectors.tenable_collector import store
from tap_plugin.tenable.models import TenableObservedHost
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
RUNS_OS = "RUNS_OPERATING_SYSTEM__computing_core"
# A Red Hat Linux banner over Amazon Linux lines with no redhat-release: unconfirmed, so only the host's reading keys it.
LIST = (
    "Here is the list of packages installed on the remote Red Hat Linux system :\n\n"
    "  bash-5.2.15-1.amzn2023.0.2.x86_64|(none) Thu 01 Feb 2024 10:00:00 AM UTC|Amazon Linux|Amazon Linux\n"
)

pytestmark = [
    pytest.mark.spec("req-tenable-parsers-12"),
    pytest.mark.django_db,
    pytest.mark.usefixtures("secrets"),
]


@pytest.fixture(autouse=True)
def routes(monkeypatch):
    monkeypatch.setattr(
        Console,
        "adapter",
        _with_plugin_routes(Console.adapter, "90191", "22869", "11936", "209654"),
    )


def reading(name, confidence="100", method="LinuxDistribution"):
    return f"<plugin_output>\nRemote operating system : {name}\nConfidence level : {confidence}\nMethod : {method}\n</plugin_output>"


def fingerprints(*names):
    blocks = "".join(
        f"Remote operating system : {name}\nConfidence level : 100\nMethod : LinuxDistribution\nType : general-purpose\nFingerprint : unknown\n\n"
        for name in names
    )
    return f"<plugin_output>\nFollowing OS Fingerprints were found\n\n{blocks}</plugin_output>"


def metadata():
    return f"<plugin_output>\n\n  It was possible to retrieve the following API items :\n\n    - accountId: 123456789012\n    - instanceId: {INSTANCE}\n    - region: us-east-1\n</plugin_output>"


def console(
    os_text="Amazon Linux 2023", fingerprint_names=(), proof=True, package_list=True
):
    """One agent host with a 22869 list, an 11936 reading when ``os_text``, 209654 blocks, and EC2 proof when ``proof``."""
    out = Console()
    for pid, name in (
        ("22869", "Software Enumeration (SSH)"),
        ("90191", "Amazon Web Services EC2 Instance Metadata Enumeration"),
        ("11936", "OS Identification"),
        ("209654", "OS Fingerprints Detected"),
    ):
        out.plugins[pid] = {
            "id": pid,
            "name": name,
            "type": "local",
            "family": {"id": "2", "name": "General"},
        }
    host = {"uniqueness": "repositoryID,uuid", "uuid": "a-1", "cve": ""}
    rows = []
    if package_list:
        rows.append(
            record(
                plugin="22869",
                port="0",
                pluginText=f"<plugin_output>\n{LIST}</plugin_output>",
                **host,
            )
        )
    if os_text:
        rows.append(
            record(plugin="11936", port="1", pluginText=reading(os_text), **host)
        )
    if fingerprint_names:
        rows.append(
            record(
                plugin="209654",
                port="2",
                pluginText=fingerprints(*fingerprint_names),
                **host,
            )
        )
    if proof:
        rows.append(record(plugin="90191", port="3", pluginText=metadata(), **host))
    out.views["cumulative"] = rows
    return out


def observed():
    (row,) = TenableObservedHost.objects.all()
    return (row.os_id, row.os_version_id, row.os_identified_by)


def packages():
    return sorted((p.distro, p.name) for p in Package.objects.all())


def ec2_host():
    (host,) = [
        h
        for h in Host.objects.select_related("entity")
        if dimension_view(h.entity).get(store.HOST_TYPE) == store.AWS_EC2
    ]
    return host


def systems_run(host):
    return sorted(
        (o.os_id, o.version_id, o.build_id)
        for o in OperatingSystem.objects.filter(
            entity_id__in=live(RUNS_OS)
            .filter(from_entity_id=host.entity_id)
            .values("to_entity_id")
        )
    )


def test_the_package_list_takes_the_hosts_reading_and_the_proven_host_runs_it(
    monkeypatch,
):
    last = run(monkeypatch, console())
    assert observed() == ("amzn", "2023", "11936 LinuxDistribution 100")
    assert packages() == [("amzn", "bash")]
    assert last.counters["package_lists_distro_from_host_os"] == 1
    assert systems_run(ec2_host()) == [("amzn", "2023", "")]


def test_a_later_run_without_a_reading_uses_the_stored_one(monkeypatch):
    run(monkeypatch, console())
    last = run(monkeypatch, console(os_text=None))
    assert observed() == ("amzn", "2023", "11936 LinuxDistribution 100")
    assert last.counters["package_lists_distro_from_host_os"] == 1
    assert systems_run(ec2_host()) == [("amzn", "2023", "")]


def test_with_no_reading_ever_the_unconfirmed_banner_keys_nothing(monkeypatch):
    last = run(monkeypatch, console(os_text=None))
    assert observed() == (None, None, None)
    assert packages() == []
    assert last.counters["package_lists_distro_from_none"] == 1
    assert not live(RUNS_OS).exists()


def test_two_authoritative_fingerprints_conflict_and_clear_the_stored_reading(
    monkeypatch,
):
    run(monkeypatch, console())
    last = run(
        monkeypatch,
        console(
            os_text="Microsoft Windows", fingerprint_names=("Ubuntu 22.04", "Debian 12")
        ),
    )
    assert last.counters["os_identification_conflicts"] == 1
    assert observed() == (None, None, None)


def test_a_reading_with_no_version_keys_packages_but_writes_no_operating_system(
    monkeypatch,
):
    last = run(monkeypatch, console(os_text="Amazon Linux"))
    assert packages() == [("amzn", "bash")]
    assert last.counters["os_version_unread"] == 1
    assert not OperatingSystem.objects.exists()


def test_without_ec2_proof_no_operating_system_is_written(monkeypatch):
    run(monkeypatch, console(proof=False))
    assert observed()[0] == "amzn" and not OperatingSystem.objects.exists()


def test_the_claim_is_partial_so_another_writers_operating_system_stays(monkeypatch):
    held = create_node(
        "computing_core__host",
        {"stable_id": INSTANCE},
        dimensions={"tap.computing": "host", store.HOST_TYPE: store.AWS_EC2},
    )
    assert held.success, held.errors
    other = create_node(
        "computing_core__operating_system",
        {"os_id": "amzn", "version_id": "2", "build_id": ""},
    )
    assert other.success, other.errors
    create_edge(
        Entity.objects.get(id=held.entity_id),
        Entity.objects.get(id=other.entity_id),
        RUNS_OS,
    )
    run(monkeypatch, console())
    assert systems_run(ec2_host()) == [("amzn", "2", ""), ("amzn", "2023", "")]

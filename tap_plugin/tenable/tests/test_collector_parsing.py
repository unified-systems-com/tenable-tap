"""Parse states, observed programs and the package link end to end (slice 2c).

The same canned console as the findings tests. Package output follows the documented shape of Tenable's
distribution local checks, not a recording.
"""

# ruff: noqa: F811 — the imported fixtures are requested by name, which reads as a redefinition.

import pytest
import tap_plugin.compliance_core.models  # noqa: F401 — trigger model registration
import tap_plugin.computing_core.models  # noqa: F401
import tap_plugin.tenable.models  # noqa: F401

from tap_grid.services import create_node
from tap_plugin.tenable import parsers
from tap_plugin.compliance_core.models import ComplianceFinding
from tap_plugin.computing_core.models import Package
from tap_plugin.tenable.models import TenableFinding, TenableObservedHost, TenableObservedProgram
from tap_plugin.tenable.tests.test_collector_findings import Console, live, no_sockets, record, run, secrets  # noqa: F401 — fixtures
from tap_plugin.tenable.tests.test_collector_run import _run_collection, isolate_collector_registry  # noqa: F401 — fixture

CVE = "CVE-2026-0001"
USN = "158869"
PACKAGE = {"ecosystem": "deb", "distro": "ubuntu", "name": "openssl", "version": "1.1.1f-1ubuntu2.16"}
DEB_OUTPUT = "<plugin_output>\n  - Installed package : openssl_1.1.1f-1ubuntu2.16\n  - Fixed package     : openssl_1.1.1f-1ubuntu2.17\n</plugin_output>"
SERVICE = "<plugin_output>\nA web server is running on this port.\n</plugin_output>"


def package_console(family="Ubuntu Local Security Checks", text=DEB_OUTPUT, readable=True):
    """One finding from a distribution local check, its plugin of the given family."""
    console = Console()
    if readable:
        console.plugins[USN] = {"id": USN, "name": "USN-0000-1: OpenSSL vulnerabilities", "type": "local", "family": {"id": "1", "name": family}, "cve": CVE}
    console.views["cumulative"] = [record(plugin=USN, port="0", cve=CVE, pluginText=text)]
    return console


@pytest.fixture(autouse=True)
def usn_route(monkeypatch):
    monkeypatch.setattr(Console, "adapter", _with_plugin_routes(Console.adapter, USN, "22964"))


@pytest.mark.django_db
class TestParseStates:
    @pytest.mark.spec("req-tenable-parsers-2")
    @pytest.mark.spec("req-tenable-parsers-3")
    def test_every_finding_carries_exactly_one_state_and_no_parser_claims_nothing(self, secrets, monkeypatch):
        # 19506 has a parser since tenable-tap#120; listing it here keeps the not_applicable state in the run under test.
        monkeypatch.setitem(parsers.NOT_APPLICABLE, "19506", "listed for this test")
        console = Console()
        console.plugins["22964"] = {"id": "22964", "name": "Service Detection", "type": "remote"}
        console.plugins["10863"] = {"id": "10863", "name": "Other", "type": "remote"}
        console.views["cumulative"] = [record(), record(plugin="22964", port="80", pluginText=SERVICE), record(plugin="10863", port="22")]
        last = run(monkeypatch, console)
        states = {f.plugin_id: (f.parse_state, f.package_observations) for f in TenableFinding.objects.all()}
        assert states == {"19506": ("not_applicable", None), "22964": ("parsed", []), "10863": ("no_parser", None)}
        assert (last.counters["not_applicable"], last.counters["parsed"], last.counters["no_parser"]) == (1, 1, 1)

    @pytest.mark.spec("req-tenable-response-contract-8")
    def test_a_cut_port_is_named_on_the_program_it_keys(self, secrets, monkeypatch):
        # AI review on #42, round 2: the program is keyed by the finding's port, so its cut is named there too.
        from tap_plugin.tenable.identity import KEY_MAX

        console = Console()
        console.plugins["22964"] = {"id": "22964", "name": "Service Detection", "type": "remote"}
        console.views["cumulative"] = [record(plugin="22964", port="8" * (KEY_MAX + 6), pluginText=SERVICE)]
        run(monkeypatch, console)
        program = TenableObservedProgram.objects.get()
        assert len(program.port_number) == KEY_MAX and "~" in program.port_number and program.truncated_fields == ["port_number"]
        assert program.port_number == TenableFinding.objects.get().port

    @pytest.mark.spec("req-tenable-parsers-7")
    @pytest.mark.spec("req-tenable-parsers-5")
    def test_a_failed_parse_is_counted_and_keeps_the_raw_text(self, secrets, monkeypatch):
        console = Console()
        console.plugins["22964"] = {"id": "22964", "type": "remote"}
        console.views["cumulative"] = [record(plugin="22964", pluginText="<plugin_output>no sentence here</plugin_output>")]
        last = run(monkeypatch, console)
        row = TenableFinding.objects.get()
        assert (row.parse_state, row.plugin_text, row.parser_version) == ("parser_failed", "<plugin_output>no sentence here</plugin_output>", "service_detection/1")
        assert last.counters["parser_failed"] == 1 and not TenableObservedProgram.objects.exists()


@pytest.mark.django_db
class TestObservedPrograms:
    @pytest.mark.spec("req-tenable-observed-program-1")
    @pytest.mark.spec("req-tenable-observed-program-3")
    def test_a_program_per_host_and_socket_from_service_detection_only(self, secrets, monkeypatch):
        console = Console()
        console.plugins["22964"] = {"id": "22964", "type": "remote"}
        console.views["cumulative"] = [
            record(),
            record(plugin="22964", port="80", pluginText=SERVICE),
            record(plugin="22964", port="8080", pluginText=SERVICE),
            record(plugin="22964", port="80", ip="10.0.0.6", dnsName="web02.corp.example", pluginText=SERVICE),
        ]
        run(monkeypatch, console)
        run(monkeypatch, console)
        programs = TenableObservedProgram.objects.all()
        assert sorted((p.port_number, p.service_name, p.detecting_plugin_id) for p in programs) == [("80", "web server", "22964")] * 2 + [("8080", "web server", "22964")]
        assert {p.evidence for p in programs} == {"A web server is running on this port."}
        assert live("HOSTS_PROGRAM__tenable").count() == 3 and TenableObservedHost.objects.count() == 2

    @pytest.mark.spec("req-tenable-observed-program-2")
    def test_no_computing_core_program_is_written(self, secrets, monkeypatch):
        from tap_grid.registry import get_model_class

        console = Console()
        console.plugins["22964"] = {"id": "22964", "type": "remote"}
        console.views["cumulative"] = [record(plugin="22964", port="80", pluginText=SERVICE)]
        run(monkeypatch, console)
        assert TenableObservedProgram.objects.count() == 1 and not get_model_class("computing_core__program").objects.exists()


@pytest.mark.django_db
class TestPackageLink:
    @pytest.mark.spec("req-tenable-package-link-1")
    @pytest.mark.spec("req-tenable-parsers-6")
    def test_a_family_parser_links_the_held_package(self, secrets, monkeypatch):
        held = create_node("computing_core__package", PACKAGE)
        assert held.success, held.errors
        run(monkeypatch, package_console())
        row = TenableFinding.objects.get()
        assert (row.parse_state, row.parser_version) == ("parsed", "deb_packages/3")
        assert row.package_observations[0]["evidence"] == "  - Installed package : openssl_1.1.1f-1ubuntu2.16\n  - Fixed package     : openssl_1.1.1f-1ubuntu2.17"
        assert row.package_observations[0]["fixed_version"] == "1.1.1f-1ubuntu2.17"
        (edge,) = live("FOUND_IN_PACKAGE__tenable")
        assert edge.to_entity_id == held.entity_id and edge.from_entity_id == row.entity_id

    @pytest.mark.spec("req-tenable-findings-10")
    def test_output_cut_at_the_ceiling_is_a_parser_failure_that_links_nothing(self, secrets, monkeypatch):
        """A prefix vouches for nothing: no package, no claim (AI review on #25)."""
        from tap_plugin.tenable.collectors.tenable_collector import results as results_module

        assert create_node("computing_core__package", PACKAGE).success
        monkeypatch.setattr(results_module, "FREE_TEXT_CEILING_BYTES", len(DEB_OUTPUT.encode()) - 20)
        last = run(monkeypatch, package_console())
        row = TenableFinding.objects.get()
        assert (row.parse_state, row.package_observations, row.truncated_fields) == ("parser_failed", None, ["plugin_text"])
        assert not live("FOUND_IN_PACKAGE__tenable").exists() and last.counters["fields_truncated"] == 1

    @pytest.mark.spec("req-tenable-response-contract-9")
    def test_a_package_name_too_long_for_computing_core_links_nothing_and_is_warned(self, secrets, monkeypatch):
        long_name = "openssl" + "x" * 300
        last = run(monkeypatch, package_console(text=DEB_OUTPUT.replace("openssl_", f"{long_name}_")))
        assert last.conclusion != "failed" and not Package.objects.exists()
        assert {"code": "FOREIGN_VALUE_TOO_LONG"} in last.warnings and last.counters["foreign_values_too_long"] >= 1

    @pytest.mark.spec("req-tenable-package-link-1")
    def test_output_naming_one_package_twice_links_it_once(self, secrets, monkeypatch):
        twice = DEB_OUTPUT.replace("</plugin_output>", "  - Installed package : openssl_1.1.1f-1ubuntu2.16\n  - Fixed package     : openssl_1.1.1f-1ubuntu2.17\n</plugin_output>")
        last = run(monkeypatch, package_console(text=twice))
        assert last.conclusion != "failed" and len(TenableFinding.objects.get().package_observations) == 2
        assert live("FOUND_IN_PACKAGE__tenable").count() == 1

    @pytest.mark.spec("req-tenable-package-link-1")
    def test_a_package_the_grid_lacks_is_created_with_its_key_fields_only(self, secrets, monkeypatch):
        console = package_console()
        run(monkeypatch, console)
        run(monkeypatch, console)
        (package,) = Package.objects.all()
        assert (package.ecosystem, package.distro, package.name, package.version, package.purl, package.architecture) == ("deb", "ubuntu", "openssl", "1.1.1f-1ubuntu2.16", "", "")
        assert package.distro_release is None
        assert live("FOUND_IN_PACKAGE__tenable").count() == 1

    @pytest.mark.spec("req-tenable-package-link-1")
    @pytest.mark.spec("req-tenable-package-link-3")
    def test_an_ambiguous_observation_stays_on_the_finding_with_no_edge(self, secrets, monkeypatch):
        text = "<plugin_output>\nRemote package installed : openssl-1:1.0.2k-19.el7\nShould be                : openssl-1:1.0.2k-22.el7_9\n</plugin_output>"
        run(monkeypatch, package_console(family="Red Hat Local Security Checks", text=text))
        row = TenableFinding.objects.get()
        assert row.parse_state == "parsed" and row.package_observations[0]["mapping_unambiguous"] is False
        assert row.package_observations[0]["name"] == "openssl" and row.package_observations[0]["version"] == "1:1.0.2k-19.el7"
        assert not live("FOUND_IN_PACKAGE__tenable").exists() and not Package.objects.exists()

    @pytest.mark.spec("req-tenable-package-link-3")
    def test_a_key_computing_core_would_refuse_writes_no_package_and_keeps_the_observation(self, secrets, monkeypatch):
        text = f"<plugin_output>\n  - Installed package : openssl_{'9' * 200}\n</plugin_output>"
        run(monkeypatch, package_console(text=text))
        assert TenableFinding.objects.get().package_observations and not Package.objects.exists()

    @pytest.mark.spec("req-tenable-package-link-2")
    def test_the_cpe_alone_never_links_a_package(self, secrets, monkeypatch):
        assert create_node("computing_core__package", PACKAGE).success
        console = Console()
        console.plugins["10863"] = {"id": "10863", "type": "local", "cpe": "cpe:/a:openssl:openssl:1.1.1f"}
        console.views["cumulative"] = [record(plugin="10863", cve=CVE)]
        run(monkeypatch, console)
        assert TenableFinding.objects.get().parse_state == "no_parser" and not live("FOUND_IN_PACKAGE__tenable").exists()

    @pytest.mark.spec("req-tenable-parsers-3")
    def test_an_unread_plugin_has_no_family_so_no_parser(self, secrets, monkeypatch):
        run(monkeypatch, package_console(readable=False))
        row = TenableFinding.objects.get()
        assert (row.parse_state, row.package_observations) == ("no_parser", None)

    @pytest.mark.spec("req-tenable-neutral-3")
    def test_the_package_carries_the_neutral_finding_instead_of_the_host(self, secrets, monkeypatch):
        run(monkeypatch, package_console())
        (carrier,) = live("CARRIES_COMPLIANCE_FINDING__compliance_core").filter(to_entity_id=_neutral(CVE).entity_id)
        assert carrier.from_entity_id == Package.objects.get().entity_id


@pytest.mark.django_db(transaction=True)
class TestCarrierMoves:
    @pytest.mark.spec("req-tenable-neutral-3")
    def test_an_armed_run_moves_the_carrier_from_host_to_package(self, secrets, monkeypatch, isolate_collector_registry):
        # First the plugin cannot be read, so no parser runs and the host carries; then it can.
        _run_collection(monkeypatch, package_console(readable=False).adapter(), armed=True)
        host = TenableObservedHost.objects.get()
        (carrier,) = live("CARRIES_COMPLIANCE_FINDING__compliance_core").filter(to_entity_id=_neutral(CVE).entity_id)
        assert carrier.from_entity_id == host.entity_id
        _run_collection(monkeypatch, package_console().adapter(), armed=True)
        (carrier,) = live("CARRIES_COMPLIANCE_FINDING__compliance_core").filter(to_entity_id=_neutral(CVE).entity_id)
        assert carrier.from_entity_id == Package.objects.get().entity_id


UPGRADED = DEB_OUTPUT.replace("1ubuntu2.16", "1ubuntu2.165").replace("1ubuntu2.17", "1ubuntu2.18")


@pytest.mark.django_db(transaction=True)
class TestPackageEdgeAuthority:
    @pytest.mark.spec("req-tenable-package-link-4")
    def test_an_upgrade_still_vulnerable_retires_the_old_version_edge(self, secrets, monkeypatch, isolate_collector_registry):
        _run_collection(monkeypatch, package_console().adapter(), armed=True)
        _run_collection(monkeypatch, package_console(text=UPGRADED).adapter(), armed=True)
        (edge,) = live("FOUND_IN_PACKAGE__tenable")
        assert edge.to_entity_id == Package.objects.get(version="1.1.1f-1ubuntu2.165").entity_id
        assert Package.objects.count() == 2  # the old release stays: it is shared, never retired

    @pytest.mark.spec("req-tenable-package-link-4")
    @pytest.mark.spec("req-tenable-package-link-5")
    def test_a_package_under_another_distribution_is_another_package_and_the_old_edge_retires(self, secrets, monkeypatch, isolate_collector_registry):
        # One name at one version from two distributions is two builds (Q95). The edge a finding's last parse named
        # retires on an armed run, as the edge to a package keyed without a distribution does after the upgrade.
        _run_collection(monkeypatch, package_console(family="Debian Local Security Checks").adapter(), armed=True)
        _run_collection(monkeypatch, package_console().adapter(), armed=True)
        assert sorted(Package.objects.values_list("distro", flat=True)) == ["debian", "ubuntu"]
        (edge,) = live("FOUND_IN_PACKAGE__tenable")
        assert edge.to_entity_id == Package.objects.get(distro="ubuntu").entity_id

    @pytest.mark.spec("req-tenable-package-link-4")
    @pytest.mark.spec("req-tenable-package-link-5")
    def test_an_edge_to_a_package_keyed_before_the_distribution_retires_on_the_next_armed_run(self, secrets, monkeypatch, isolate_collector_registry):
        # The upgrade (AI review on #84, Codex): computing_core 0.15.0's migration 0007 leaves a package written under the
        # three-part key with distro "", and its validation refuses that row's next write, so nothing can mint one now.
        # The first run links a package; blanking its distro in place gives that migrated row, still linked.
        _run_collection(monkeypatch, package_console().adapter(), armed=True)
        old = Package.objects.get()
        Package.objects.filter(pk=old.pk).update(distro="")
        (edge,) = live("FOUND_IN_PACKAGE__tenable")
        assert edge.to_entity_id == old.entity_id
        _run_collection(monkeypatch, package_console().adapter(), armed=True)
        new = Package.objects.get(distro="ubuntu")
        (edge,) = live("FOUND_IN_PACKAGE__tenable")
        assert edge.to_entity_id == new.entity_id != old.entity_id
        assert Package.objects.filter(pk=old.pk, distro="").exists()  # the old release stays: it is shared, never retired

    @pytest.mark.spec("req-tenable-package-link-4")
    def test_a_failed_parse_claims_nothing_and_the_last_link_stays(self, secrets, monkeypatch, isolate_collector_registry):
        _run_collection(monkeypatch, package_console().adapter(), armed=True)
        _run_collection(monkeypatch, package_console(text="<plugin_output>unrecognised</plugin_output>").adapter(), armed=True)
        assert TenableFinding.objects.get().parse_state == "parser_failed"
        (edge,) = live("FOUND_IN_PACKAGE__tenable")
        assert edge.to_entity_id == Package.objects.get().entity_id


def _neutral(cve):
    return ComplianceFinding.objects.get(source="tenable", name__startswith=f"{cve} on")


def _with_plugin_routes(original, *plugin_ids):
    """The console's adapter with plugin reads routed for more plugin ids."""

    def adapter(console):
        built = original(console)
        route = built.routes[("GET", "/rest/plugin/19506")]
        for pid in plugin_ids:
            built.routes[("GET", f"/rest/plugin/{pid}")] = route
        return built

    return adapter

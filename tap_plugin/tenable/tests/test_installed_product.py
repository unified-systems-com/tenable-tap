"""A product found at a path, and the field check's view of any plugin's output (TENABLE-2; owner ruling Q90)."""

# ruff: noqa: F811 — the imported fixtures are requested by name, which reads as a redefinition.

import io

import pytest
import tap_plugin.compliance_core.models  # trigger model registration
import tap_plugin.computing_core.models
import tap_plugin.tenable.models  # noqa: F401

from django.core.management import call_command
from django.core.management.base import CommandError

from tap_plugin.computing_core.models import Package
from tap_plugin.tenable import instance_metadata_check as check
from tap_plugin.tenable import parsers
from tap_plugin.tenable.models import TenableFinding
from tap_plugin.tenable.parsers import PackageObservation, ParseError, installed_product
from tap_plugin.tenable.tests.fakes import ok
from tap_plugin.tenable.tests.test_collector_findings import Console, live, no_sockets, record, run, secrets  # noqa: F401 — fixtures
from tap_plugin.tenable.tests.test_collector_parsing import _with_plugin_routes
from tap_plugin.tenable.tests.test_instance_metadata_check import _operator
from tap_plugin.tenable.tests.test_parsers import finding, fixture

CPE = "cpe:/a:apache:http_server"
WEB = {"id": "11", "name": "Web Servers"}
BLOCK = "  Path              : /opt/example-app/httpd\n  Installed version : 2.4.49\n  Fixed version     : 2.4.51\n"


@pytest.mark.spec("req-tenable-parsers-10")
class TestTheForm:
    def test_the_fixture_is_one_install_with_its_path_and_versions(self):
        _, body = fixture("installed_product")
        parsed = parsers.parse(finding("170001", body), CPE, "Web Servers")
        assert parsed.state == "parsed" and parsed.version == "installed_product/2"
        (observation,) = parsed.packages
        assert observation == PackageObservation(
            None, CPE, None, "2.4.49", "/opt/example-app/httpd", "2.4.51",
            "Path              : /opt/example-app/httpd\nInstalled version : 2.4.49\nFixed version     : 2.4.51",
        )
        # No ecosystem, so no package key and no package edge (D1).
        assert observation.package_key() is None

    def test_several_installs_are_several_observations_and_a_path_is_optional(self):
        text = BLOCK + "\n" + BLOCK.replace("/opt/example-app/httpd", "/srv/other/httpd").replace("2.4.49", "2.4.48")
        assert [(o.installed_path, o.version) for o in installed_product.parse({"plugin_text": text, "cpe": CPE})] == [
            ("/opt/example-app/httpd", "2.4.49"), ("/srv/other/httpd", "2.4.48"),
        ]
        remote = "  URL               : http://example.test/\n  Installed version : 2.4.49\n  Fixed version     : 2.4.51\n"
        (observation,) = installed_product.parse({"plugin_text": remote, "cpe": CPE})
        assert observation.installed_path is None and observation.fixed_version == "2.4.51"

    def test_a_reported_version_is_the_installed_version(self):
        text = BLOCK.replace("Installed version", "Reported version ")
        (observation,) = installed_product.parse({"plugin_text": text, "cpe": CPE})
        assert (observation.version, observation.fixed_version) == ("2.4.49", "2.4.51")
        assert "Reported version  : 2.4.49" in observation.evidence

    @pytest.mark.parametrize(
        ("cpe", "named"),
        [(CPE, CPE), (f"{CPE}:2.4.49", CPE), (None, None), ("", None), (f"{CPE}\ncpe:/a:nginx:nginx", None), ("cpe:/o:linux:kernel", None)],
    )
    def test_the_product_comes_from_exactly_one_application_cpe(self, cpe, named):
        # D3: from the plugin's CPE only, never guessed from the path.
        assert installed_product.product(cpe) == named

    @pytest.mark.parametrize(
        ("text", "why"),
        [
            ("Nothing labelled here.\n", "no installed version and fixed version items"),
            ("  Path : /opt/x\n  Installed version : 1.2.3\n", "exactly one fixed version"),
            ("  Installed version : 1.2.3\n  Fixed version : \n", "fixed version item has no value"),
            ("  Path : /opt/x\n  Path : /opt/y\n  Installed version : 1.2.3\n  Fixed version : 1.2.4\n", "path item names no installed version"),
            ("  Installed version : 1.2.3\n  Installed version : 1.2.4\n  Fixed version : 1.2.5\n", "exactly one fixed version"),
            ("  Path : /opt/x\n  Installed version : 1.2.3\n  Reported version : 1.2.3\n  Fixed version : 1.2.4\n", "exactly one installed version"),
            ("  Path : /opt/x\n  Detected version : 1.2.3\n  Fixed version : 1.2.4\n", "exactly one installed version"),
        ],
    )
    def test_it_fails_closed(self, text, why):
        with pytest.raises(ParseError, match=why):
            installed_product.parse({"plugin_text": text, "cpe": CPE})
        assert parsers.parse(finding("170001", text), CPE, "Web Servers").state == "parser_failed"

    def test_only_its_family_is_read_by_it(self):
        assert parsers.registry().find("170001", "Web Servers") is installed_product
        assert parsers.parse(finding("170001", BLOCK), CPE, "Misc.").state == "no_parser"


@pytest.fixture
def web_console(monkeypatch):
    monkeypatch.setattr(Console, "adapter", _with_plugin_routes(Console.adapter, "170001"))
    console = Console()
    console.plugins["170001"] = {"id": "170001", "name": "Web server < 2.4.51", "type": "local", "family": WEB, "cpe": CPE}
    console.views["cumulative"] = [record(plugin="170001", port="0", pluginText=f"<plugin_output>\n{BLOCK}</plugin_output>")]
    return console


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-parsers-10")
def test_a_finding_carries_the_install_and_links_no_package(secrets, monkeypatch, web_console):
    run(monkeypatch, web_console)
    row = TenableFinding.objects.get()
    assert row.parse_state == "parsed"
    (stored,) = row.package_observations
    assert (stored["product"], stored["version"], stored["fixed_version"], stored["installed_path"], stored["ecosystem"]) == (CPE, "2.4.49", "2.4.51", "/opt/example-app/httpd", None)
    assert not Package.objects.exists() and not live("FOUND_IN_PACKAGE__tenable").exists()


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-instance-metadata-check-4")
class TestAnyPluginsShape:
    def _check(self, user, *args):
        out = io.StringIO()
        call_command("tenable_instance_metadata_check", "--as", user.username, *args, stdout=out)
        return out.getvalue()

    def _families(self, monkeypatch, console):
        original = console.adapter

        def adapter():
            built = original()
            built.routes[("GET", "/rest/pluginFamily")] = [ok([{**WEB, "type": "active", "count": "1"}])]
            return built

        console.adapter = adapter

    def test_by_family_and_by_id_with_no_value_printed(self, secrets, monkeypatch, web_console):
        self._families(monkeypatch, web_console)
        run(monkeypatch, web_console)
        reader = _operator("grid.read")
        for args in (("--family", "Web Servers"), ("--plugin", "170001")):
            text = self._check(reader, *args)
            assert "| 170001 | " in text and " | 1 | parsed 1 |" in text and "Web Servers" not in text
            assert "shape matched today: installed product: 1 install(s), 1 with a path" in text
            assert "  Path              : <path>" in text and "  Installed version : <version>" in text
            for value in ("/opt/example-app", "2.4.49", "2.4.51", "10.0.0.5", "web01.corp.example"):
                assert value not in text, value

    def test_a_custom_family_name_is_never_printed(self):
        # AI review on #79, Codex: a console's family names are its own data, and the operator's argument is too.
        outputs = check.PluginOutputs("a requested family", 1)
        outputs.groups[("current", "parsed", "matches", ("  Path : <path>",), False)] = 1
        text = check.plugin_report({"c": {"1": outputs}}, set(), "1 family by name, not printed", "0")
        assert "| 1 | a requested family | 1 |" in text

    @pytest.mark.parametrize(
        ("line", "shown"),
        [
            ("  Note              : seen on web01.corp.example by payroll-admin", "  Note              : <text>"),
            ("  Path              : \\\\dc01\\share\\httpd", "  Path              : <path>"),
            ("  Path              : C:/Program Files/Example App/httpd", "  Path              : <path>"),
            ("  Path              : C:\\Program Files\\Example\\httpd", "  Path              : <path>"),
            ("  URL               : https://intranet.payroll.example/admin", "  URL               : <dotted-name>"),
            ("  Installed version : 2.4.49-1ubuntu2", "  Installed version : <version>"),
            ("Note that payroll-db-7 answered from web01.corp.example.", "Note that <word> <word> from <dotted-name>."),
        ],
    )
    def test_a_version_check_value_is_only_ever_its_kind(self, line, shown):
        # AI review on #79, Grok: every labelled value goes through kind_of, and prose words not on the list are kinds too.
        (printed,) = check.skeleton(line)
        assert printed == shown
        for value in ("web01", "payroll", "dc01", "Program Files", "intranet", "2.4.49"):
            assert value not in printed

    def test_values_only_in_the_output_never_reach_the_report(self, secrets, monkeypatch, web_console):
        # tenable-tap#80 (AI review on #79, round 2, Codex): sentinels stored only in plugin_text, in a labelled value, a
        # prose word and a value under an unknown label, through the real gather_plugins and plugin_report path.
        sentinels = ("zq7sentinelpath", "zq7sentinelprose", "zq7sentinelunknown")
        text = (
            f"<plugin_output>\n  Path              : /opt/{sentinels[0]}/httpd\n  Installed version : 2.4.49\n"
            f"  Fixed version     : 2.4.51\n  Reported by       : {sentinels[2]}\n\nThe server {sentinels[1]} answered.\n</plugin_output>"
        )
        web_console.views["cumulative"] = [record(plugin="170001", port="0", pluginText=text)]
        self._families(monkeypatch, web_console)
        run(monkeypatch, web_console)
        plugins, seen = check.gather_plugins(["170001"], [])
        report = check.plugin_report(plugins, seen, "plugins 170001", "0")
        for sentinel in sentinels:
            assert sentinel not in report.casefold(), sentinel
        assert "shape matched today: installed product: 1 install(s), 1 with a path" in report

    def test_the_hosts_identifying_values_are_checked_too(self, secrets, monkeypatch, web_console):
        # tenable-tap#80 (AI review on #79, round 2, Grok): the observed host's values join the leak check, as in gather().
        # A 90191 result on the same host proves its EC2 instance id, which only the observed host holds; the check selects
        # the web-server plugin alone, so that id can reach `seen` only through the host.
        from tap_plugin.tenable.tests.test_collector_ec2_host import INSTANCE, metadata

        monkeypatch.setattr(Console, "adapter", _with_plugin_routes(Console.adapter, "170001", "90191"))
        web_console.plugins["90191"] = {"id": "90191", "name": "AWS EC2 Instance Metadata Enumeration", "type": "local", "family": {"id": "2", "name": "Misc."}}
        web_console.views["cumulative"].append(record(plugin="90191", port="0", cve="", pluginText=metadata()))
        run(monkeypatch, web_console)
        _plugins, seen = check.gather_plugins(["170001"], [])
        assert INSTANCE in seen
        assert all(INSTANCE not in str(v) for row in TenableFinding.objects.filter(plugin_id="170001") for v in vars(row).values())

    def test_a_plugin_id_must_be_digits(self, secrets):
        with pytest.raises(CommandError, match="digits"):
            self._check(_operator("grid.read"), "--plugin", "payroll-db-7")

    def test_nothing_stored_says_so(self, secrets):
        assert "No stored results of these plugins" in self._check(_operator("grid.read"), "--plugin", "170001")

    def test_a_value_that_would_slip_through_refuses_the_report(self):
        outputs = check.PluginOutputs("Web Servers", 1)
        outputs.groups[("current", "parsed", "matches", ("  Note : payroll-db-7",), False)] = 1
        with pytest.raises(check.Leak):
            check.plugin_report({"c": {"1": outputs}}, {"payroll-db-7"}, "plugins 1", "0")

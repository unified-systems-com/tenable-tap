"""Ubuntu Pro, enabled repositories and Python packages (tenable-tap#121).

Every value here is synthetic.
"""

import pathlib

import pytest
import tap_plugin.compliance_core.models
import tap_plugin.computing_core.models

import tap_plugin.tenable.models  # noqa: F401
from tap_plugin.tenable import parsers
from tap_plugin.tenable.models import TenableFinding, TenableObservedHost
from tap_plugin.tenable.parsers import (
    ParseError,
    enabled_repositories,
    python_packages,
    ubuntu_pro,
)
from tap_plugin.tenable.tests.test_collector_findings import (  # noqa: F401 — secrets is a fixture
    Console,
    live,
    record,
    run,
    secrets,
)
from tap_plugin.tenable.tests.test_collector_parsing import _with_plugin_routes
from tap_plugin.tenable.tests.test_parsers import finding

FIXTURES = pathlib.Path(__file__).parent / "fixtures"


def body(name):
    return (FIXTURES / f"{name}.txt").read_text().partition("\n")[2]


def facts(plugin_id, text):
    parsed = parsers.parse(finding(plugin_id, text), None)
    assert parsed.state == "parsed", parsed
    return {o.name: o.value for o in parsed.facts}


@pytest.mark.spec("req-tenable-observed-host-6")
class TestUbuntuPro:
    def test_the_fixture_is_attached_with_its_services_and_no_account(self):
        parsed = parsers.parse(finding("198218", body("ubuntu_pro")), None)
        assert parsed.version == "ubuntu_pro/1"
        assert {o.name: o.value for o in parsed.facts} == {
            "ubuntu_pro_attached": True,
            "ubuntu_pro_services": ["esm-apps", "esm-infra", "livepatch"],
        }
        assert "0000000000" not in repr(parsed)

    def test_not_attached_is_false_and_no_service_heading_is_none(self):
        assert facts(
            "198218", "The remote host is not attached to an Ubuntu Pro subscription.\n"
        ) == {
            "ubuntu_pro_attached": False,
            "ubuntu_pro_services": None,
        }

    @pytest.mark.parametrize(
        ("text", "why"),
        [
            ("Ubuntu Pro status could not be read.\n", "not exactly one"),
            ("The host is attached.\nThe host is not attached.\n", "not exactly one"),
            (
                "The host is attached.\n\nEnabled services:\n  esm-apps\n  Account: 0000000000\n",
                "not one service name",
            ),
        ],
    )
    def test_it_fails_closed(self, text, why):
        with pytest.raises(ParseError, match=why):
            ubuntu_pro.parse({"plugin_text": text})


@pytest.mark.spec("req-tenable-observed-host-6")
class TestEnabledRepositories:
    @pytest.mark.parametrize("plugin_id", ["212053", "149983"])
    def test_the_repository_ids_as_printed(self, plugin_id):
        assert facts(plugin_id, body("enabled_repositories")) == {
            "enabled_repositories": ["amazonlinux", "kernel-livepatch"]
        }

    def test_a_heading_with_nothing_under_it_is_an_observed_empty_list(self):
        assert facts("212053", "Enabled repositories:\n") == {
            "enabled_repositories": []
        }

    @pytest.mark.parametrize(
        ("text", "why"),
        [
            ("Nothing here.\n", "no enabled repositories heading"),
            (
                "Enabled repositories:\n  rhel-9-baseos\n  see the docs for more\n",
                "not one repository id",
            ),
        ],
    )
    def test_it_fails_closed(self, text, why):
        with pytest.raises(ParseError, match=why):
            enabled_repositories.parse({"plugin_text": text})


@pytest.mark.spec("req-tenable-parsers-16")
class TestPythonPackages:
    def test_the_fixture_is_two_unkeyed_pypi_packages_with_their_paths(self):
        parsed = parsers.parse(finding("164122", body("python_packages")), None)
        assert parsed.state == "parsed" and parsed.version == "python_packages/1"
        assert [
            (p.ecosystem, p.name, p.version, p.installed_path) for p in parsed.packages
        ] == [
            ("pypi", "requests", "2.31.0", "/usr/lib/python3/dist-packages"),
            (
                "pypi",
                "urllib3",
                "1.26.18",
                "/opt/example-app/venv/lib/python3.12/site-packages",
            ),
        ]
        assert all(p.package_key() is None for p in parsed.packages)

    @pytest.mark.parametrize(
        ("text", "why"),
        [
            ("Nothing labelled.\n", "no name item"),
            ("  Version : 1.0\n  Name : a\n  Path : /p\n", "before the first name"),
            ("1 Python package:\n  Name : a\n  Version : 1.0\n", "exactly one path"),
            (
                "1 Python package:\n  Name : a\n  Version : \n  Path : /p\n",
                "exactly one version",
            ),
            (
                "Nessus detected 3 Python packages:\n  Name : a\n  Version : 1\n  Path : /p\n",
                "count line does not match",
            ),
        ],
    )
    def test_it_fails_closed(self, text, why):
        with pytest.raises(ParseError, match=why):
            python_packages.parse({"plugin_text": text})


SOURCE_PLUGINS = ("198218", "212053", "164122")


@pytest.mark.django_db
@pytest.mark.usefixtures("secrets")
@pytest.mark.spec("req-tenable-observed-host-6")
def test_a_run_keeps_the_facts_on_the_host_and_the_packages_on_the_finding(monkeypatch):
    monkeypatch.setattr(
        Console, "adapter", _with_plugin_routes(Console.adapter, *SOURCE_PLUGINS)
    )
    console = Console()
    for port, plugin_id in enumerate(SOURCE_PLUGINS):
        console.plugins[plugin_id] = {
            "id": plugin_id,
            "name": f"Plugin {plugin_id}",
            "type": "local",
            "family": {"id": "2", "name": "General"},
        }
    console.views["cumulative"] = [
        record(plugin="198218", port="0", pluginText=body("ubuntu_pro")),
        record(plugin="212053", port="1", pluginText=body("enabled_repositories")),
        record(plugin="164122", port="2", pluginText=body("python_packages")),
    ]
    run(monkeypatch, console)
    (host,) = TenableObservedHost.objects.all()
    assert (
        host.ubuntu_pro_attached,
        host.ubuntu_pro_services,
        host.enabled_repositories,
    ) == (
        True,
        ["esm-apps", "esm-infra", "livepatch"],
        ["amazonlinux", "kernel-livepatch"],
    )
    stored = TenableFinding.objects.get(plugin_id="164122").package_observations
    assert [(o["ecosystem"], o["name"], o["installed_path"]) for o in stored] == [
        ("pypi", "requests", "/usr/lib/python3/dist-packages"),
        ("pypi", "urllib3", "/opt/example-app/venv/lib/python3.12/site-packages"),
    ]
    assert not live("FOUND_IN_PACKAGE__tenable").exists()


class TestOnlyTheListItSays:
    """AI review on #133: a list's heading says what it lists, and the count is the completeness check."""

    @pytest.mark.parametrize(
        "heading",
        [
            "Disabled repositories:",
            "Available repositories:",
            "Repositories not enabled:",
            "Repositories:",
        ],
    )
    def test_a_repository_heading_not_of_enabled_repositories_fails(self, heading):
        with pytest.raises(ParseError, match="not of enabled repositories"):
            enabled_repositories.parse({"plugin_text": f"{heading}\n  example\n"})

    @pytest.mark.parametrize(
        "heading",
        [
            "Disabled services:",
            "Available services:",
            "Services not enabled:",
            "Services:",
        ],
    )
    def test_a_services_heading_not_of_enabled_services_fails(self, heading):
        with pytest.raises(ParseError, match="not of enabled services"):
            ubuntu_pro.parse(
                {"plugin_text": f"The host is attached.\n\n{heading}\n  livepatch\n"}
            )

    @pytest.mark.parametrize(
        ("text", "why"),
        [
            ("  Name : a\n  Version : 1\n  Path : /p\n", "no count line"),
            (
                "  Name : a\n  Version : 1\n  Path : /p\n1 Python package\n",
                "after a package",
            ),
        ],
        ids=["no count line", "count line after a block"],
    )
    def test_the_python_package_count_is_required_before_the_blocks(self, text, why):
        with pytest.raises(ParseError, match=why):
            python_packages.parse({"plugin_text": text})

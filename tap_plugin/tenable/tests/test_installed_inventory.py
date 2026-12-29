"""Installed-product detection: each install's path, version, owning package and whether the OS manages it (tenable-tap#119).

Every value here is synthetic.
"""

import pytest
import tap_plugin.compliance_core.models
import tap_plugin.computing_core.models

import tap_plugin.tenable.models  # noqa: F401
from tap_plugin.tenable import parsers
from tap_plugin.tenable.models import TenableFinding
from tap_plugin.tenable.parsers import ParseError, installed_inventory
from tap_plugin.tenable.tests.test_collector_findings import (  # noqa: F401 — secrets is a fixture
    Console,
    live,
    record,
    run,
    secrets,
)
from tap_plugin.tenable.tests.test_collector_parsing import _with_plugin_routes
from tap_plugin.tenable.tests.test_parsers import finding, fixture

CPE = "cpe:/a:openssl:openssl"
BLOCK = "  Path    : /usr/lib64/libcurl.so.4\n  Version : 8.5.0\n"

pytestmark = pytest.mark.spec("req-tenable-parsers-15")


class TestTheForm:
    def test_the_fixture_is_two_installs_with_their_owner_and_management(self):
        _, body = fixture("installed_inventory")
        parsed = parsers.parse(finding("168007", body), CPE, "General")
        assert parsed.state == "parsed" and parsed.version == "installed_inventory/1"
        first, second = parsed.packages
        assert (
            first.product,
            first.installed_path,
            first.version,
            first.associated_package,
            first.managed_by_os,
            first.version_state,
        ) == (
            CPE,
            "/usr/bin/openssl",
            "3.0.7",
            "openssl-3.0.7-27.el9",
            True,
            None,
        )
        assert (
            second.version,
            second.version_state,
            second.associated_package,
            second.managed_by_os,
        ) == (None, "unknown", None, False)
        assert "Version            : unknown" in second.evidence
        assert all(o.package_key() is None for o in parsed.packages)

    def test_an_unknown_version_is_stored_as_its_state_and_absent_members_are_not_stored(
        self,
    ):
        _, body = fixture("installed_inventory")
        first, second = parsers.parse(finding("168007", body), CPE, "General").stored()
        assert first["managed_by_os"] is True and "version_state" not in first
        assert (
            second["version"] is None
            and second["version_state"] == "unknown"
            and "associated_package" not in second
        )

    def test_a_single_block_with_no_count_line_and_lower_case_labels(self):
        text = "  path : /usr/bin/xz\n  version : 5.4.1\n"
        (one,) = installed_inventory.parse({"plugin_text": text, "cpe": None})
        assert (one.installed_path, one.version, one.product, one.managed_by_os) == (
            "/usr/bin/xz",
            "5.4.1",
            None,
            None,
        )

    def test_other_labelled_items_are_left_unread(self):
        (one,) = installed_inventory.parse(
            {"plugin_text": BLOCK + "  Release : stable\n", "cpe": None}
        )
        assert "Release" not in one.evidence

    def test_only_its_nine_plugins_are_read_by_it(self):
        assert set(installed_inventory.PLUGIN_IDS) == {
            "168007",
            "182848",
            "182774",
            "192709",
            "151883",
            "237414",
            "112063",
            "189731",
            "136340",
        }
        assert parsers.registry().find("189731", None) is installed_inventory
        assert (
            parsers.parse(finding("100001", BLOCK), None, "General").state
            == "no_parser"
        )

    @pytest.mark.parametrize(
        ("text", "why"),
        [
            ("Nothing labelled here.\n", "no path item"),
            ("  Version : 1.2.3\n  Path : /opt/x\n", "before the first path"),
            ("  Path : /opt/x\n", "exactly one version"),
            ("  Path : /opt/x\n  Version : \n", "version item has no value"),
            ("  Path : /opt/x\n  Version : 1\n  Version : 2\n", "exactly one version"),
            (
                "  Path : /opt/x\n  Version : 1\n  Managed by OS : maybe\n",
                "neither True nor False",
            ),
            (
                "  Path : /opt/x\n  Version : 1\n  Associated Package : a\n  Associated Package : b\n",
                "at most one associated package",
            ),
            (
                "Nessus detected 3 installs of curl:\n\n" + BLOCK + "\n" + BLOCK,
                "count line does not match",
            ),
            (
                "Nessus detected 1 install of curl:\nNessus detected 1 install of curl:\n"
                + BLOCK,
                "more than one count line",
            ),
        ],
    )
    def test_it_fails_closed(self, text, why):
        with pytest.raises(ParseError, match=why):
            installed_inventory.parse({"plugin_text": text, "cpe": None})
        assert (
            parsers.parse(finding("182848", text), None, "General").state
            == "parser_failed"
        )


@pytest.mark.django_db
@pytest.mark.usefixtures("secrets")
def test_a_run_stores_each_install_and_links_no_package(monkeypatch):
    monkeypatch.setattr(
        Console, "adapter", _with_plugin_routes(Console.adapter, "168007")
    )
    _, body = fixture("installed_inventory")
    console = Console()
    console.plugins["168007"] = {
        "id": "168007",
        "name": "OpenSSL Installed (Linux)",
        "type": "local",
        "family": {"id": "2", "name": "General"},
        "cpe": CPE,
    }
    console.views["cumulative"] = [record(plugin="168007", port="0", pluginText=body)]
    run(monkeypatch, console)
    row = TenableFinding.objects.get()
    assert (row.parse_state, row.parser_version) == ("parsed", "installed_inventory/1")
    assert [
        (o["installed_path"], o["version"], o.get("version_state"), o["managed_by_os"])
        for o in row.package_observations
    ] == [
        ("/usr/bin/openssl", "3.0.7", None, True),
        ("/opt/example-app/lib/libssl.so.3", None, "unknown", False),
    ]
    assert not live("FOUND_IN_PACKAGE__tenable").exists()

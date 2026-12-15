"""CISA KEV read from each plugin's own xrefs (`req-tenable-plugin-10`; owner ruling Q149 a, field check A69)."""

# ruff: noqa: F811 — the imported fixtures are requested by name, which reads as a redefinition.

import pytest
from tap_plugin.tenable import kev
from tap_plugin.tenable.model_links import LINKS
from tap_plugin.tenable.models import TenablePlugin
from tap_plugin.tenable.tests.test_collector_findings import (  # noqa: F401 — fixtures
    Console,
    no_sockets,
    record,
    run,
    secrets,
)

ON_THE_LIST = "CVE #CVE-2026-0001, CISA-KNOWN-EXPLOITED #2026/01/31, IAVA #2026-A-0001"


@pytest.mark.spec("req-tenable-plugin-10")
class TestTheReader:
    def test_the_reference_anywhere_in_the_xrefs_is_on_the_list(self):
        assert kev.known_exploited(ON_THE_LIST) == "true"
        assert kev.known_exploited("CISA-KNOWN-EXPLOITED #2026/01/31") == "true"

    def test_xrefs_that_name_other_references_or_none_are_not(self):
        assert kev.known_exploited("CVE #CVE-2026-0001, IAVA #2026-A-0001") == "false"
        assert kev.known_exploited("") == "false"

    def test_a_longer_reference_type_that_starts_the_same_is_not_this_one(self):
        assert kev.known_exploited("CISA-KNOWN-EXPLOITED-DRAFT #1") == "false"
        assert kev.known_exploited("XCISA-KNOWN-EXPLOITED #1") == "false"

    def test_the_text_inside_another_references_value_is_not_the_reference(self):
        assert (
            kev.known_exploited("URL #https://example.com/CISA-KNOWN-EXPLOITED/info")
            == "false"
        )
        assert kev.known_exploited("CERT #CISA-KNOWN-EXPLOITED") == "false"

    def test_the_reference_with_no_value_or_spaced_still_counts(self):
        assert kev.known_exploited("IAVA #1,CISA-KNOWN-EXPLOITED") == "true"
        assert kev.known_exploited("  CISA-KNOWN-EXPLOITED  #2026/01/31") == "true"

    def test_absent_xrefs_cannot_say(self):
        assert kev.known_exploited(None) is None


@pytest.mark.spec("req-tenable-plugin-10")
class TestTheVersionStep:
    def test_a_version_4_record_carries_over_unchanged_and_kev_stays_unobserved(self):
        record = {
            "xrefs": ON_THE_LIST,
            "read_state": "read",
            "name": "n",
            "plugin_id": "1",
        }
        assert LINKS["tenable__tenable_plugin"].links[5].upgrade(record) == record


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-plugin-10")
class TestCollected:
    def test_each_plugin_says_whether_its_xrefs_name_the_list(
        self, secrets, monkeypatch
    ):
        console = Console()
        console.plugins["19506"]["xrefs"] = ON_THE_LIST
        console.plugins["10863"] = {
            "id": "10863",
            "name": "Certificate Information",
            "type": "active",
            "family": {"id": "11"},
            "xrefs": "IAVA #2026-A-0001",
        }
        console.plugins["10864"] = {
            "id": "10864",
            "name": "No References",
            "type": "active",
            "family": {"id": "11"},
        }
        console.views["cumulative"] = [
            record(),
            record(plugin="10863", port="8443"),
            record(plugin="10864", port="22"),
            record(plugin="10865", port="25"),
        ]
        run(monkeypatch, console)
        got = {
            p.plugin_id: (p.read_state, p.cisa_known_exploited)
            for p in TenablePlugin.objects.all()
        }
        assert got == {
            "19506": ("read", "true"),
            "10863": ("read", "false"),
            "10864": ("read", None),
            "10865": ("read_failed", None),
        }

    def test_the_xrefs_are_still_kept_as_returned(self, secrets, monkeypatch):
        console = Console()
        console.plugins["19506"]["xrefs"] = ON_THE_LIST
        console.views["cumulative"] = [record()]
        run(monkeypatch, console)
        assert TenablePlugin.objects.get().xrefs == ON_THE_LIST

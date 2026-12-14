"""The standard pages (`req-tenable-pages`): the bundle as written, then its Searches run on a collected grid.

The first class reads the JSON only. The second imports the bundle through the real importer, runs the
collector against a canned console and executes every Search, so a query the grid refuses fails here
and not in a browser. How the pages look was checked in a browser against a dev stack, not here.
"""

# ruff: noqa: F811 — the imported fixtures are requested by name, which reads as a redefinition.

import json
import re
from pathlib import Path

import pytest

from tap_grid.grift.importer import grift_import
from tap_grid.gryphon.executor import execute_gryphon_raw
from tap_plugin.tenable.models import TenableObservedHost
from tap_plugin.tenable.tests.test_collector_findings import Console, no_sockets, record, run, secrets  # noqa: F401 — fixtures

BUNDLE = Path(__file__).resolve().parents[1] / "grift" / "pages.grift.json"
PAGES = {"/tenable", "/tenable/hosts", "/tenable/host", "/tenable/health"}
STANDARD = {"table_panel", "stat_card_panel", "text_panel", "html"}
# What a Search may name: this plugin's own types and computing_core's, which it writes.
VOCABULARY = ("tenable__", "computing_core__")


def bundle() -> dict:
    return json.loads(BUNDLE.read_text(encoding="utf-8"))


def of(kind: str) -> list[dict]:
    return [n for n in bundle()["batches"][0]["nodes"] if n["entity"]["entity_type"] == kind]


def edges(kind: str) -> list[dict]:
    return [e["edge"] for e in bundle()["batches"][0]["edges"] if e["edge"]["edge_type"] == kind]


def query(name: str) -> str:
    return next("\n".join(s["node"]["definition"]["query"]) for s in of("search") if s["node"]["name"] == f"tenable — {name}")


def rows(name: str, **inputs) -> list[dict]:
    # The default connection, not the read-only role: a test's rows are in its own open transaction.
    return execute_gryphon_raw(query(name), inputs, db_alias="default").get("rows", [])


@pytest.mark.spec("req-tenable-pages-1")
@pytest.mark.spec("req-tenable-pages-2")
@pytest.mark.spec("req-tenable-pages-3")
class TestBundle:
    def test_the_four_pages_and_only_those(self):
        assert {p["node"]["slug"] for p in of("page")} == PAGES

    def test_the_page_that_needs_a_host_is_not_offered_without_one(self):
        assert {p["node"]["slug"] for p in of("page") if p["node"].get("discoverable") is False} == {"/tenable/host"}

    def test_the_bundle_is_registered(self):
        manifest = (BUNDLE.parents[1] / "tap-plugin.toml").read_text(encoding="utf-8")
        assert 'pages = "grift/pages.grift.json"' in manifest

    def test_every_id_is_used_once(self):
        batch = bundle()["batches"][0]
        ids = [batch["batch_entity"]["entity_id"]] + [n["entity"]["entity_id"] for n in batch["nodes"]] + [e["entity"]["entity_id"] for e in batch["edges"]]
        assert len(ids) == len(set(ids))

    def test_every_panel_is_a_standard_type(self):
        views = {p["node"]["view"] for p in of("panel")}
        assert {v.removeprefix("tap_web/panels/").removesuffix(".html") for v in views} <= STANDARD

    def test_every_slot_has_its_panel_and_every_panel_a_slot(self):
        panels = {p["entity"]["entity_id"]: p["node"]["slug"] for p in of("panel")}
        for page in of("page"):
            slots = {row["panel-id"] for column in page["node"]["layout"]["columns"].values() for row in column["rows"].values()}
            mounted = {e["properties"]["hotlink"]["value"]: panels[e["to_entity_id"]] for e in edges("USES_PANEL") if e["from_entity_id"] == page["entity"]["entity_id"]}
            assert set(mounted) == slots and all(slot == slug for slot, slug in mounted.items()), page["node"]["slug"]
        assert {e["to_entity_id"] for e in edges("USES_PANEL")} == set(panels)

    def test_every_table_and_card_reads_one_search_and_shows_only_what_it_returns(self):
        searches = {s["entity"]["entity_id"]: s["node"] for s in of("search")}
        used = set()
        for panel in of("panel"):
            links = [e["to_entity_id"] for e in edges("USES_SEARCH") if e["from_entity_id"] == panel["entity"]["entity_id"]]
            view = panel["node"]["view"]
            if "table_panel" not in view and "stat_card" not in view:
                assert links == []
                continue
            assert len(links) == 1, panel["node"]["slug"]
            used.add(links[0])
            returned = set(re.findall(r" AS ([a-z_]+)", " ".join(searches[links[0]]["definition"]["query"])))
            config = panel["node"]["config"]
            shown = {c["field"] for c in config["columns"]} if "columns" in config else {config["value_field"]}
            assert shown <= returned, (panel["node"]["slug"], shown - returned)
            for column in config.get("columns", []):
                template = (column.get("formatter_params") or {}).get("href_template", "")
                assert set(re.findall(r"\{([a-z_]+)\}", template)) <= returned, panel["node"]["slug"]
        assert used == set(searches), "a Search no panel reads"

    def test_a_search_names_only_this_plugins_types_and_its_dependencies(self):
        for search in of("search"):
            text = " ".join(search["node"]["definition"]["query"])
            for label in re.findall(r"\(\w+:([a-z0-9_]+)\)", text):
                assert label.startswith(VOCABULARY), (search["node"]["name"], label)

    def test_no_search_orders_a_traversal(self):
        """Gryphon refuses ORDER BY on a traversal pattern; the table sorts instead."""
        for search in of("search"):
            text = " ".join(search["node"]["definition"]["query"])
            assert not ("ORDER BY" in text and "]->" in text), search["node"]["name"]

    def test_no_card_claims_cisa_kev(self):
        """Tenable's data carries no KEV flag; the exploit card is Tenable's own exploitAvailable and says so."""
        for panel in of("panel"):
            assert "KEV" not in panel["node"]["name"]
        (exploit,) = [p for p in of("panel") if p["node"]["slug"] == "tenable-card-exploit"]
        assert "not CISA KEV" in exploit["node"]["description"]

    def test_links_between_pages_point_at_pages_of_the_bundle(self):
        text = BUNDLE.read_text(encoding="utf-8")
        targets = set(re.findall(r'"(/tenable[a-z/]*)\?', text)) | set(re.findall(r'href=\\"(/tenable[a-z/]*)\\"', text))
        assert targets and targets <= PAGES


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-pages-4")
class TestSearchesOnACollectedGrid:
    @pytest.fixture
    def collected(self, secrets, monkeypatch):
        result = grift_import(bundle())
        assert result.success, result.errors
        console = Console()
        console.plugins["19506"]["exploitAvailable"] = "true"
        console.plugins["10863"] = {"id": "10863", "name": "Certificate Information", "type": "active", "family": {"id": "11"}, "exploitAvailable": "false"}
        console.views["cumulative"] = [
            record(),
            record(plugin="10863", port="8443", severity={"id": "2", "name": "Medium"}),
            record(plugin="10863", port="22", severity={"id": "0", "name": "Info"}),
            record(plugin="19506", ip="10.0.0.6", dnsName="db01.corp.example", hostUUID="h-2"),
        ]
        run(monkeypatch, console)
        # A second run in which the second host's result is gone, so the grid holds a resolved finding too.
        console.views["cumulative"] = console.views["cumulative"][:3]
        run(monkeypatch, console)
        return console

    def test_every_search_runs(self, collected):
        host = str(TenableObservedHost.objects.order_by("ip").first().entity_id)
        for search in of("search"):
            needs = (search["node"].get("input_schema") or {}).get("required", [])
            rows(search["node"]["name"].removeprefix("tenable — "), **{name: host for name in needs})

    def test_the_cards_count_current_rated_results_and_resolved_apart(self, collected):
        assert rows("card-open") == [{"n": 2}]  # the Info result is not counted
        assert rows("card-severe") == [{"n": 1}]
        assert rows("card-exploit") == [{"n": 1}]
        assert rows("card-resolved") == [{"n": 1}]

    def test_what_to_fix_is_one_row_per_plugin_and_severity(self, collected):
        got = {(r["plugin_id"], r["severity"], r["results"], r["exploit"]) for r in rows("by-plugin")}
        assert got == {("19506", "High", 1, "true"), ("10863", "Medium", 1, "false")}

    def test_an_open_result_names_its_host_and_port(self, collected):
        got = {(r["dns"], r["port"], r["plugin_id"]) for r in rows("open-findings")}
        assert got == {("web01.corp.example", "443", "19506"), ("web01.corp.example", "8443", "10863")}
        assert all(r["first_seen"] for r in rows("open-findings"))

    def test_the_host_page_shows_current_and_resolved_results(self, collected):
        resolved = TenableObservedHost.objects.get(ip="10.0.0.6")
        (row,) = rows("host-findings", host=str(resolved.entity_id))
        assert (row["state"], row["resolved_by"]) == ("resolved", "not_reported")
        web = TenableObservedHost.objects.get(ip="10.0.0.5")
        assert {r["severity"] for r in rows("host-findings", host=str(web.entity_id))} == {"High", "Medium", "Info"}
        assert rows("host-identity", host=str(web.entity_id))[0]["dns"] == "web01.corp.example"

    def test_an_unknown_host_is_no_rows_and_not_an_error(self, collected):
        for name in ("host-identity", "host-findings"):
            assert rows(name, host="00000000-0000-7000-8000-000000000000") == []

    def test_hosts_with_open_results_are_counted(self, collected):
        assert {(r["dns"], r["results"]) for r in rows("host-counts")} == {("web01.corp.example", 2)}
        assert len(rows("hosts")) == 2

    def test_health_lists_each_run_with_its_job(self, collected):
        runs = rows("runs")
        assert len(runs) == 2 and all(r["job"] and r["started"] for r in runs)
        assert rows("card-runs") == [{"n": 2}] and len(rows("consoles")) == 1

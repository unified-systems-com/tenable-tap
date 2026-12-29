"""vprContext as Security Center returns it, and a bad optional member that no longer drops the plugin (tenable-tap#116, Q405).

The shapes are observed (2026-12-28, shape only); every value here is synthetic.
"""

import json
import pathlib

import pytest
import tap_plugin.compliance_core.models
import tap_plugin.computing_core.models

import tap_plugin.tenable.models  # noqa: F401
from tap_plugin.tenable import contract
from tap_plugin.tenable.model_links import _plugin_6
from tap_plugin.tenable.models import TenablePlugin
from tap_plugin.tenable.tests.test_collector_findings import (  # noqa: F401 — secrets is a fixture
    Console,
    live,
    record,
    run,
    secrets,
)

FIXTURES = pathlib.Path(__file__).parent / "fixtures"


def drivers():
    """The driver list: synthetic ids, names and values, six string values and one numeric, as observed."""
    return json.loads((FIXTURES / "plugin_vpr_context.json").read_text())["vprContext"]


def plugin(**over):
    return {
        "id": "19506",
        "name": "Nessus Scan Information",
        "type": "active",
        "family": {"id": "11"},
        "cvssV3BaseScore": "7.5",
        **over,
    }


@pytest.mark.spec("req-tenable-plugin-11")
class TestTheContract:
    @pytest.mark.parametrize(
        "value", [None, [], "driver list"], ids=["null", "empty list", "driver list"]
    )
    def test_each_observed_shape_passes(self, value):
        value = drivers() if value == "driver list" else value
        assert contract.partition("plugin", plugin(vprContext=value)) == (None, {})

    def test_the_driver_list_is_not_pinned_to_its_length_or_its_ids(self):
        longer = [
            *drivers(),
            {"id": "a_new_driver", "name": "A New Driver", "type": "other", "value": 1},
        ]
        assert contract.partition("plugin", plugin(vprContext=longer)) == (None, {})

    @pytest.mark.parametrize(
        "value",
        [
            "a string",
            [{"id": "x", "name": "X", "type": "t"}],
            [{"id": "x", "name": "X", "type": "t", "value": {"nested": 1}}],
        ],
        ids=["a string", "a driver with no value", "a value that is an object"],
    )
    def test_an_unseen_shape_is_named_and_dropped_never_echoed(self, value):
        problem, invalid = contract.partition("plugin", plugin(vprContext=value))
        assert problem is None and list(invalid) == ["vprContext"]
        assert (
            invalid["vprContext"].startswith("plugin: vprContext")
            and "nested" not in invalid["vprContext"]
        )

    @pytest.mark.parametrize("member", sorted(contract.PINNED["plugin"]))
    def test_a_pinned_member_still_rejects_the_record(self, member):
        problem, invalid = contract.partition(
            "plugin", plugin(**{member: ["not", "its", "shape"]})
        )
        assert (
            problem is not None
            and problem.startswith(f"plugin: {member}")
            and invalid == {}
        )

    def test_a_reply_that_is_not_an_object_is_rejected(self):
        assert (
            contract.partition("plugin", ["not", "an", "object"])[0]
            == "plugin: (top): fails 'type'"
        )


@pytest.mark.django_db
@pytest.mark.usefixtures("secrets")
@pytest.mark.spec("req-tenable-plugin-11")
class TestARun:
    def test_the_driver_list_is_stored_as_json(self, monkeypatch):
        console = Console()
        console.plugins["19506"] = plugin(vprContext=drivers())
        run(monkeypatch, console)
        stored = TenablePlugin.objects.get()
        assert (stored.read_state, stored.invalid_fields) == ("read", None)
        assert stored.vpr_context == drivers()
        assert (
            sum(isinstance(d["value"], (int, float)) for d in stored.vpr_context) == 1
        )

    def test_an_empty_list_is_stored_as_returned(self, monkeypatch):
        console = Console()
        console.plugins["19506"] = plugin(vprContext=[])
        run(monkeypatch, console)
        assert TenablePlugin.objects.get().vpr_context == []

    def test_a_bad_optional_member_is_dropped_and_the_family_is_still_read(
        self, monkeypatch
    ):
        from tap_plugin.tenable.tests import test_collector_findings

        # The family list carries the plugin's family, so its edge has a node to land on.
        family = {"id": "11", "name": "Settings", "type": "active", "count": "1"}
        paths = {
            **test_collector_findings.INVENTORY_PATHS,
            "/rest/pluginFamily": [family],
        }
        monkeypatch.setattr(test_collector_findings, "INVENTORY_PATHS", paths)
        console = Console()
        console.plugins["19506"] = plugin(
            vprContext="a string", synopsis=["not", "a", "string"]
        )
        last = run(monkeypatch, console)
        stored = TenablePlugin.objects.get()
        assert (
            stored.read_state,
            stored.vpr_context,
            stored.synopsis,
            stored.name,
        ) == ("read", None, None, "Nessus Scan Information")
        assert stored.invalid_fields == [
            "plugin: synopsis: fails 'type'",
            "plugin: vprContext: fails 'type'",
        ]
        assert live("IN_PLUGIN_FAMILY__tenable").count() == 1
        assert (
            last.counters["plugin_fields_invalid"] == 1
            and last.counters.get("plugins_not_read", 0) == 0
        )

    def test_a_bad_pinned_member_still_leaves_the_plugin_unread(self, monkeypatch):
        console = Console()
        console.plugins["19506"] = plugin(type=["not", "a", "string"])
        last = run(monkeypatch, console)
        stored = TenablePlugin.objects.get()
        assert (stored.read_state, stored.read_detail, stored.invalid_fields) == (
            "invalid_reply",
            "plugin: type: fails 'type'",
            None,
        )
        assert last.counters["plugin_replies_invalid"] == 1


@pytest.mark.spec("req-tenable-plugin-11")
class TestVersionSix:
    def test_json_list_text_becomes_the_list_and_null_stays_null(self):
        assert (
            _plugin_6({"vpr_context": json.dumps(drivers())})["vpr_context"]
            == drivers()
        )
        assert _plugin_6({"vpr_context": None}) == {"vpr_context": None}

    @pytest.mark.parametrize(
        "text",
        ["not json", json.dumps({"an": "object"})],
        ids=["not JSON", "JSON but not a list"],
    )
    def test_other_text_is_refused(self, text):
        from tap_grid.version_links import RecordRefused

        with pytest.raises(RecordRefused, match="vpr_context"):
            _plugin_6({"vpr_context": text})


class TestTheUpgradeGuard:
    """0015 stops an upgrade on stored text it cannot take, naming the plugin id and the JSON type only."""

    @staticmethod
    def guard():
        import importlib

        return importlib.import_module(
            "tap_plugin.tenable.migrations.0015_plugin_vpr_context_json"
        )

    def test_null_and_list_text_pass_and_other_text_names_its_type_never_its_value(
        self,
    ):
        module = self.guard()

        class Rows:
            def __init__(self, rows):
                self.rows = rows

            def exclude(self, **_):
                return self

            def values_list(self, *_):
                return self

            def iterator(self):
                return iter(self.rows)

        class Model:
            def __init__(self, rows):
                self.objects = Rows(rows)

        class Apps:
            def __init__(self, rows):
                self.rows = rows

            def get_model(self, _app, name):
                return Model(self.rows if name == "TenablePlugin" else [])

        module._check_vpr_context(
            Apps([("1", json.dumps(drivers())), ("2", "[]")]), None
        )
        with pytest.raises(TypeError) as raised:
            module._check_vpr_context(
                Apps([("3", '"a secret-looking value"'), ("4", "not json at all")]),
                None,
            )
        message = str(raised.value)
        assert (
            "TenablePlugin plugin 3: string" in message
            and "TenablePlugin plugin 4: not JSON" in message
        )
        assert "secret-looking" not in message and "not json at all" not in message

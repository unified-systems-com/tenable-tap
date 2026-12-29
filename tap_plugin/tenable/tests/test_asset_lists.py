"""An asset list's definition from its typeFields, and a combination's operands as edges (tenable-tap#111).

The list responses are shaped from Tenable's API page for /asset (typeFields among the list read's fields; the request
shapes of definedIPs, definedDNSNames, rules and combinations; the combination and LDAP-query response examples) and
from the field report on tenable-tap#111. The values are synthetic.
"""

import json

import pytest
from tap_grid.services import create_node

from tap_plugin.tenable.collectors.tenable_collector import inventory
from tap_plugin.tenable.identity import FREE_TEXT_CEILING_BYTES
from tap_plugin.tenable.model_links import _asset_list_5
from tap_plugin.tenable.models import TenableAssetList
from tap_plugin.tenable.tests.fakes import LAST, ok, sealed
from tap_plugin.tenable.tests.test_collector_findings import Console
from tap_plugin.tenable.tests.test_collector_run import (  # noqa: F401 — fixtures
    Instance,
    _run_collection,
    edges,
    isolate_collector_registry,
    no_sockets,
    run_against,
    secrets,
)

COMBINES = "COMBINES_ASSET_LIST__tenable"
RANGES = "10.0.0.1-10.0.0.20,192.0.2.0/24, 2001:db8::/32,2001:db8:1::1-2001:db8:1::ff\n198.51.100.7"
RULES = {
    "operator": "all",
    "children": [
        {
            "type": "clause",
            "filterName": "ip",
            "operator": "eq",
            "value": "10.0.0.0/8",
            "pluginIDConstraint": "-1",
        },
        {
            "type": "group",
            "operator": "any",
            "children": [
                {
                    "type": "clause",
                    "filterName": "severity",
                    "operator": "gte",
                    "value": {"id": 3},
                }
            ],
        },
    ],
}
LDAP = {
    "definedLDAPQuery": {
        "searchBase": "DC=example,DC=com",
        "searchString": "(objectclass=Computer)",
    },
    "ldap": {"id": "2", "password": "not-stored"},
}


def static(ident, uuid, ranges=RANGES):
    return {
        "id": ident,
        "uuid": uuid,
        "name": f"static {ident}",
        "type": "static",
        "typeFields": {"definedIPs": ranges},
    }


def combination(ident, tree):
    return {
        "id": ident,
        "uuid": f"C-{ident}",
        "name": f"combination {ident}",
        "type": "combination",
        "typeFields": {"combinations": tree},
    }


#: union(list 12, intersection(list by uuid U-13, list 99 which the read does not return)), and list 12 again.
TREE = {
    "operator": "union",
    "operand1": {"id": "12", "name": "static 12", "description": "", "uuid": "U-12"},
    "operand2": {
        "operator": "intersection",
        "operand1": {"uuid": "U-13"},
        "operand2": {
            "operator": "difference",
            "operand1": {"id": "99"},
            "operand2": {"id": "12"},
        },
    },
}


def console(*lists):
    instance = Instance()
    instance.assets = {"usable": list(lists), "manageable": []}
    return instance


def armed_console(*lists):
    """A console whose every read answers, so a run of tap's real path ends complete and reaches reconcile."""
    adapter = Console().adapter()
    adapter.routes[("GET", "/rest/asset")] = [
        ok({"usable": list(lists), "manageable": []})
    ]
    return adapter


def row(ident):
    return TenableAssetList.objects.get(asset_id=ident)


def targets(ident):
    source = row(ident).entity_id
    return sorted(
        TenableAssetList.objects.get(entity_id=e.to_entity_id).asset_id
        for e in edges(COMBINES)
        if e.from_entity_id == source
    )


class TestEntries:
    @pytest.mark.spec("req-tenable-asset-lists-4")
    def test_mixed_ipv4_and_ipv6_entries_survive_as_returned(self):
        assert inventory.entries_of(RANGES) == [
            "10.0.0.1-10.0.0.20",
            "192.0.2.0/24",
            "2001:db8::/32",
            "2001:db8:1::1-2001:db8:1::ff",
            "198.51.100.7",
        ]

    def test_observed_empty_is_an_empty_list_and_absent_is_null(self):
        assert (
            inventory.entries_of("") == []
            and inventory.entries_of(None) is None
            and inventory.entries_of(["10.0.0.1"]) is None
        )


class TestOperands:
    @pytest.mark.spec("req-tenable-asset-lists-5")
    def test_every_leaf_at_any_depth_in_tree_order(self):
        assert inventory.combination_operands(TREE) == (
            [("id", "12"), ("uuid", "U-13"), ("id", "99"), ("id", "12")],
            0,
        )

    def test_complement_has_one_operand_and_a_leaf_naming_nothing_is_counted(self):
        tree = {
            "operator": "complement",
            "operand1": {
                "operator": "union",
                "operand1": {"name": "no id"},
                "operand2": "12",
            },
        }
        assert inventory.combination_operands(tree) == ([], 2)

    @pytest.mark.parametrize(
        ("tree", "expected"),
        [
            ({"operator": "union", "operand1": {"id": "12"}}, ([("id", "12")], 1)),
            ({"operator": "difference", "operand2": {"id": "13"}}, ([("id", "13")], 1)),
            ({"operator": "intersection"}, ([], 2)),
            ({"operator": "complement"}, ([], 1)),
            ({"operator": "complement", "operand1": {"id": "12"}}, ([("id", "12")], 0)),
        ],
        ids=[
            "no operand2",
            "no operand1",
            "neither",
            "complement without one",
            "complement whole",
        ],
    )
    def test_an_operand_the_operator_needs_and_lacks_is_counted(self, tree, expected):
        assert inventory.combination_operands(tree) == expected

    def test_no_tree_names_nothing(self):
        assert inventory.combination_operands(None) == ([], 0)


@pytest.mark.django_db
@pytest.mark.usefixtures("secrets")
class TestTheRead:
    @pytest.mark.spec("req-tenable-asset-lists-4")
    def test_a_static_list_stores_its_ranges_as_text_and_entries(self, monkeypatch):
        run_against(monkeypatch, console(static("12", "U-12")).adapter())
        stored = row("12")
        assert stored.defined_ips == RANGES
        assert stored.defined_ranges == inventory.entries_of(RANGES)
        assert (stored.rules, stored.combinations, stored.defined_dns_names) == (
            None,
            None,
            None,
        )

    @pytest.mark.spec("req-tenable-asset-lists-4")
    def test_a_dns_name_list_and_a_dynamic_list(self, monkeypatch):
        dns = {
            "id": "20",
            "name": "by name",
            "type": "dnsname",
            "typeFields": {"definedDNSNames": "a.example.com,b.example.com"},
        }
        dynamic = {
            "id": "21",
            "name": "by rule",
            "type": "dynamic",
            "typeFields": {"rules": RULES},
        }
        run_against(monkeypatch, console(dns, dynamic).adapter())
        assert (row("20").defined_dns_names, row("20").defined_dns_name_list) == (
            "a.example.com,b.example.com",
            ["a.example.com", "b.example.com"],
        )
        assert row("21").rules == RULES

    @pytest.mark.spec("req-tenable-asset-lists-4")
    def test_the_top_level_is_not_read(self, monkeypatch):
        top = {
            "id": "12",
            "name": "old shape",
            "type": "static",
            "definedIPs": "10.0.0.5",
            "rules": RULES,
            "typeFields": None,
        }
        run_against(monkeypatch, console(top).adapter())
        assert (row("12").defined_ips, row("12").defined_ranges, row("12").rules) == (
            None,
            None,
            None,
        )

    @pytest.mark.spec("req-tenable-asset-lists-3")
    def test_an_ldap_query_lists_type_fields_are_not_stored(self, monkeypatch):
        run_against(
            monkeypatch,
            console(
                {
                    "id": "30",
                    "name": "from ldap",
                    "type": "ldapquery",
                    "typeFields": LDAP,
                }
            ).adapter(),
        )
        stored = row("30")
        written = json.dumps(
            {
                f.name: getattr(stored, f.name)
                for f in TenableAssetList._meta.concrete_fields
                if f.name != "entity"
            },
            default=str,
        )
        assert (
            "not-stored" not in written
            and "searchBase" not in written
            and "definedLDAPQuery" not in written
        )

    def test_the_read_pins_type_fields_and_none_of_the_top_level_definition(
        self, monkeypatch
    ):
        adapter = console(static("12", "U-12")).adapter()
        run_against(monkeypatch, adapter)
        (sent,) = [s for s in adapter.sent if s.path == "/rest/asset"]
        fields = sent.params["fields"].split(",")
        assert "typeFields" in fields and not {
            "definedIPs",
            "definedDNSNames",
            "rules",
            "combinations",
        } & set(fields)


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-asset-lists-5")
@pytest.mark.usefixtures("secrets")
class TestCombinations:
    def test_the_tree_is_data_and_each_returned_operand_is_one_edge(self, monkeypatch):
        run_against(
            monkeypatch,
            console(
                static("12", "U-12"), static("13", "U-13"), combination("40", TREE)
            ).adapter(),
        )
        assert row("40").combinations == TREE
        assert targets("40") == ["12", "13"]
        assert (
            sealed(LAST[0]).report["counts"]["component"][
                "asset_list_operands_unresolved"
            ]
            == 1
        )

    def test_a_list_with_no_tree_has_no_edge(self, monkeypatch):
        run_against(monkeypatch, console(static("12", "U-12")).adapter())
        assert edges(COMBINES) == []
        assert (
            "asset_list_operands_unresolved"
            not in sealed(LAST[0]).report["counts"]["component"]
        )


@pytest.mark.django_db(transaction=True)
@pytest.mark.spec("req-tenable-asset-lists-5")
@pytest.mark.usefixtures("secrets", "isolate_collector_registry")
class TestCombinationAuthority:
    def test_an_armed_run_retires_an_operand_the_tree_dropped(self, monkeypatch):
        lists = [static("12", "U-12"), static("13", "U-13")]
        both = {"operator": "union", "operand1": {"id": "12"}, "operand2": {"id": "13"}}
        _run_collection(
            monkeypatch, armed_console(*lists, combination("40", both)), armed=True
        )
        assert targets("40") == ["12", "13"]
        one = {"operator": "complement", "operand1": {"id": "12"}}
        _run_collection(
            monkeypatch, armed_console(*lists, combination("40", one)), armed=True
        )
        assert targets("40") == ["12"]

    def test_an_unresolved_operand_keeps_the_edges_it_had(self, monkeypatch):
        lists = [static("12", "U-12"), static("13", "U-13")]
        both = {"operator": "union", "operand1": {"id": "12"}, "operand2": {"id": "13"}}
        _run_collection(
            monkeypatch, armed_console(*lists, combination("40", both)), armed=True
        )
        missing = {
            "operator": "union",
            "operand1": {"id": "12"},
            "operand2": {"id": "77"},
        }
        _run_collection(
            monkeypatch, armed_console(*lists, combination("40", missing)), armed=True
        )
        assert targets("40") == ["12", "13"]

    def test_a_missing_operand_keeps_the_edge_it_had(self, monkeypatch):
        lists = [static("12", "U-12"), static("13", "U-13")]
        both = {"operator": "union", "operand1": {"id": "12"}, "operand2": {"id": "13"}}
        _run_collection(
            monkeypatch, armed_console(*lists, combination("40", both)), armed=True
        )
        short = {"operator": "union", "operand1": {"id": "12"}}
        _run_collection(
            monkeypatch, armed_console(*lists, combination("40", short)), armed=True
        )
        assert targets("40") == ["12", "13"]


class TestVersionFive:
    def test_json_text_becomes_the_tree_and_null_stays_null(self):
        assert _asset_list_5({"rules": json.dumps(RULES), "combinations": None}) == {
            "rules": RULES,
            "combinations": None,
        }

    def test_text_that_is_not_a_json_object_is_refused(self):
        from tap_grid.version_links import RecordRefused

        with pytest.raises(RecordRefused):
            _asset_list_5({"rules": "10.0.0.1"})
        with pytest.raises(RecordRefused):
            _asset_list_5({"combinations": "[1, 2]"})


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("rules", {"operator": "all", "children": ["x" * FREE_TEXT_CEILING_BYTES]}),
        (
            "combinations",
            {"operator": "union", "operand1": {"id": "x" * FREE_TEXT_CEILING_BYTES}},
        ),
        ("defined_ranges", ["x" * FREE_TEXT_CEILING_BYTES]),
        ("defined_dns_name_list", ["x" * FREE_TEXT_CEILING_BYTES]),
    ],
)
def test_the_new_json_columns_have_the_free_text_ceiling(field, value):
    payload = {"instance_key": "sc-one", "asset_id": "12"}
    assert create_node("tenable__tenable_asset_list", payload).success
    assert not create_node(
        "tenable__tenable_asset_list", {**payload, "asset_id": "13", field: value}
    ).success


@pytest.mark.django_db(transaction=True)
@pytest.mark.spec("req-tenable-asset-lists-5")
@pytest.mark.usefixtures("secrets", "isolate_collector_registry")
@pytest.mark.parametrize(
    "later",
    [
        {"id": "40", "name": "no tree", "type": "combination", "typeFields": {}},
        {
            "id": "40",
            "name": "tree not an object",
            "type": "combination",
            "typeFields": {"combinations": "12"},
        },
        {"id": "40", "name": "no type, no tree"},
    ],
    ids=["missing", "not an object", "no type"],
)
def test_a_combination_read_without_its_tree_keeps_its_edges(monkeypatch, later):
    lists = [static("12", "U-12"), static("13", "U-13")]
    both = {"operator": "union", "operand1": {"id": "12"}, "operand2": {"id": "13"}}
    _run_collection(
        monkeypatch, armed_console(*lists, combination("40", both)), armed=True
    )
    _run_collection(monkeypatch, armed_console(*lists, later), armed=True)
    assert targets("40") == ["12", "13"]


@pytest.mark.django_db(transaction=True)
@pytest.mark.spec("req-tenable-asset-lists-5")
@pytest.mark.usefixtures("secrets", "isolate_collector_registry")
def test_a_list_that_became_static_loses_its_operand_edges(monkeypatch):
    lists = [static("12", "U-12"), static("13", "U-13")]
    both = {"operator": "union", "operand1": {"id": "12"}, "operand2": {"id": "13"}}
    _run_collection(
        monkeypatch, armed_console(*lists, combination("40", both)), armed=True
    )
    _run_collection(
        monkeypatch, armed_console(*lists, static("40", "C-40")), armed=True
    )
    assert targets("40") == []


class TestTheMembersOfItsType:
    """tenable-tap#113: rules are stored only on a dynamic list, combinations only on a combination list."""

    ENTRY = inventory.by_id()["asset_lists"]

    def stored(self, record):
        off_type: list[str] = []
        fields = inventory.fields_of(self.ENTRY, {"id": "50", **record}, "sc-one", off_type)
        return (fields["rules"], fields["combinations"]), off_type

    @pytest.mark.parametrize(
        ("list_type", "kept", "off"),
        [
            ("dynamic", (RULES, None), ["combinations"]),
            ("combination", (None, TREE), ["rules"]),
            ("static", (None, None), ["rules", "combinations"]),
            ("dnsname", (None, None), ["rules", "combinations"]),
            ("ldapquery", (None, None), ["rules", "combinations"]),
            ("watchlist", (None, None), ["rules", "combinations"]),
            (None, (None, None), ["rules", "combinations"]),
        ],
        ids=["dynamic", "combination", "static", "dnsname", "ldapquery", "watchlist", "no type"],
    )
    def test_each_list_type_keeps_only_its_own_member(self, list_type, kept, off):
        record = {"typeFields": {"rules": RULES, "combinations": TREE}}
        if list_type is not None:
            record["type"] = list_type
        assert self.stored(record) == (kept, off)

    def test_an_absent_member_is_not_counted(self):
        assert self.stored({"type": "static", "typeFields": {"definedIPs": "10.0.0.1"}}) == ((None, None), [])


@pytest.mark.django_db
@pytest.mark.usefixtures("secrets")
@pytest.mark.spec("req-tenable-asset-lists-5")
def test_a_stray_tree_is_counted_and_makes_no_operand_edge(monkeypatch):
    stray = {**static("41", "U-41"), "typeFields": {"definedIPs": "10.0.0.1", "combinations": TREE}}
    run_against(monkeypatch, console(static("12", "U-12"), static("13", "U-13"), stray).adapter())
    assert (row("41").combinations, row("41").defined_ips) == (None, "10.0.0.1")
    assert edges(COMBINES) == []
    assert sealed(LAST[0]).report["counts"]["component"]["asset_list_members_off_type"] == 1


@pytest.mark.django_db(transaction=True)
@pytest.mark.spec("req-tenable-asset-lists-5")
@pytest.mark.usefixtures("secrets", "isolate_collector_registry")
def test_a_list_that_becomes_dynamic_loses_its_operand_edges(monkeypatch):
    lists = [static("12", "U-12"), static("13", "U-13")]
    both = {"operator": "union", "operand1": {"id": "12"}, "operand2": {"id": "13"}}
    _run_collection(monkeypatch, armed_console(*lists, combination("40", both)), armed=True)
    assert targets("40") == ["12", "13"]
    changed = {**combination("40", both), "type": "dynamic"}
    _run_collection(monkeypatch, armed_console(*lists, changed), armed=True)
    assert targets("40") == [] and row("40").combinations is None

"""The envelope's scope as filters, and what each lets resolution conclude (req-tenable-scope-*)."""

import json

import pytest

from tap_plugin.tenable import credential as cred
from tap_plugin.tenable import scope
from tap_plugin.tenable.tests.fakes import credential


def filters_of(options):
    return {f["filterName"]: (f["operator"], f["value"]) for f in scope.build(options).filters}


@pytest.mark.spec("req-tenable-scope-1")
def test_the_scope_comes_from_the_envelope_only():
    c = credential(scope={"plugin_ids": ["19506"]})
    assert scope.build(c.scope).options == {"plugin_ids": ["19506"]}
    assert scope.build(None).filters == [] and scope.build({}).incremental is False


@pytest.mark.spec("req-tenable-scope-2")
def test_the_canonical_filter_is_recorded_as_applied():
    record = scope.build({"repository_ids": ["2", "1"], "min_severity": 3, "exclude_plugin_ids": ["10"]}).record()
    assert record["options"]["min_severity"] == 3
    assert {"filterName": "severity", "operator": "=", "value": "3,4"} in record["filters"]
    assert record["client_side"] == {"exclude_plugin_ids": ["10"]}
    assert record["incremental"] is True and record["incremental_because"] == ["min_severity"]
    json.dumps(record)


@pytest.mark.spec("req-tenable-scope-3")
@pytest.mark.parametrize(
    "option",
    [
        {"last_seen_within": 30},
        {"asset_ids": ["4"]},
        {"min_severity": 2},
        {"exploit_available": True},
        {"has_cve": True},
        {"recast_risk_status": "recast"},
        {"plugin_families": ["11"]},
    ],
)
def test_window_and_non_resolving_filters_make_the_run_incremental(option):
    applied = scope.build(option)
    assert applied.incremental and applied.incremental_because == tuple(option)


@pytest.mark.spec("req-tenable-scope-3")
def test_scope_filters_alone_leave_the_run_resolving():
    applied = scope.build({"repository_ids": ["1"], "plugin_ids": ["19506"], "ports": ["443"], "protocols": ["tcp"], "exclude_plugin_ids": ["10"]})
    assert applied.incremental is False


@pytest.mark.spec("req-tenable-scope-4")
class TestCovers:
    applied = scope.build({"repository_ids": ["1"], "plugin_ids": ["19506", "10863"], "protocols": ["tcp"], "exclude_plugin_ids": ["10863"]})

    def test_a_finding_whose_key_satisfies_every_scope_filter_is_covered(self):
        assert self.applied.covers({"repository_id": "1", "plugin_id": "19506", "port": "443", "protocol": "6"})
        assert self.applied.covers({"repository_id": "1", "plugin_id": "19506", "port": "443", "protocol": "TCP"})

    @pytest.mark.parametrize(
        "finding",
        [
            {"repository_id": "2", "plugin_id": "19506", "port": "443", "protocol": "6"},
            {"repository_id": "1", "plugin_id": "1", "port": "443", "protocol": "6"},
            {"repository_id": "1", "plugin_id": "10863", "port": "443", "protocol": "6"},
            {"repository_id": "1", "plugin_id": "19506", "port": "443", "protocol": "17"},
            {"plugin_id": "19506", "port": "443", "protocol": "6"},
        ],
    )
    def test_a_finding_outside_any_scope_filter_or_missing_a_key_part_is_not(self, finding):
        assert not self.applied.covers(finding)

    def test_non_resolving_options_are_never_tested_against_a_finding(self):
        assert scope.build({"min_severity": 4}).covers({"repository_id": "9", "plugin_id": "1"})


@pytest.mark.spec("req-tenable-scope-5")
@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"protocols": ["sctp"]}, "protocols"),
        ({"asset_ids": ["1", "2"]}, "asset"),
        ({"has_cve": False}, "has_cve"),
        ({"query_id": "5"}, "not supported"),
    ],
)
def test_an_option_that_cannot_be_applied_refuses_rather_than_widens(options, message):
    with pytest.raises(scope.ScopeError, match=message) as raised:
        scope.build(options)
    assert "sctp" not in str(raised.value)


@pytest.mark.spec("req-tenable-scope-6")
def test_the_ceiling_is_carried_but_never_sent_as_a_filter():
    applied = scope.build({"max_records": 500})
    assert applied.max_records == 500 and applied.filters == [] and applied.incremental is False


@pytest.mark.spec("req-tenable-scope-7")
def test_a_saved_query_is_refused_by_the_settings_schema():
    with pytest.raises(cred.SettingsError):
        cred.settings_from({"network_name": "corp", "scope": {"query_id": "5"}, "scan_result_window_days": 30, "feed_stale_days": 7})


def test_every_settings_option_has_a_row_and_every_row_a_settings_option():
    schema = json.loads(cred.SETTINGS_SCHEMA_PATH.read_text(encoding="utf-8"))
    assert set(schema["properties"]["scope"]["properties"]) == set(scope.BY_NAME)


@pytest.mark.parametrize(
    ("options", "expected"),
    [
        ({"repository_ids": ["1", "2"]}, {"repositoryIDs": ("=", "1,2")}),
        ({"protocols": ["tcp", "17"]}, {"protocol": ("=", "6,17")}),
        ({"asset_ids": ["7"]}, {"asset": ("~", {"id": "7"})}),
        ({"last_seen_within": 7}, {"lastSeen": ("=", "0:7")}),
        ({"exploit_available": False}, {"exploitAvailable": ("=", "false")}),
        ({"exclude_plugin_ids": ["1"], "max_records": 3}, {}),
    ],
)
def test_each_option_encodes_as_documented(options, expected):
    assert filters_of(options) == expected


@pytest.mark.spec("req-tenable-scope-8")
class TestHostSelector:
    def rule(self, field, match, *values):
        return scope.build({"hosts": [{"field": field, "match": match, "values": list(values)}]})

    @pytest.mark.parametrize(
        ("field", "match", "values", "host", "selected"),
        [
            ("ip", "exact", ["10.0.0.5"], {"ip": "10.0.0.5"}, True),
            ("ip", "exact", ["10.0.0.5"], {"ip": "10.0.0.6"}, False),
            ("ip", "exact", ["2001:db8::1"], {"ip": "2001:DB8:0::1"}, True),
            ("ip", "cidr", ["10.0.0.0/30", "192.168.0.0/16"], {"ip": "192.168.4.4"}, True),
            ("ip", "cidr", ["10.0.0.0/30"], {"ip": "10.0.0.4"}, False),
            ("ip", "range", ["10.0.0.5-10.0.0.9"], {"ip": "10.0.0.9"}, True),
            ("ip", "range", ["10.0.0.5-10.0.0.9"], {"ip": "10.0.0.10"}, False),
            ("ip", "cidr", ["10.0.0.0/8"], {"ip": "not an address"}, False),
            ("dns_name", "wildcard", ["*.corp.example"], {"dns_name": "Web01.CORP.example"}, True),
            ("dns_name", "wildcard", ["*.corp.example"], {"dns_name": "web01.lab.example"}, False),
            ("dns_name", "exact", ["web01.corp.example"], {"dns_name": None}, False),
            ("operating_system", "wildcard", ["*windows*"], {"operating_system": "Microsoft Windows Server 2022"}, True),
            ("agent_uuid", "exact", ["ABC-1"], {"agent_uuid": "abc-1"}, True),
            ("dns_name", "wildcard", ["db[1]"], {"dns_name": "db1"}, False),
            ("dns_name", "wildcard", ["db[1]"], {"dns_name": "DB[1]"}, True),
            ("dns_name", "wildcard", ["web0?.*"], {"dns_name": "web01.corp"}, True),
            ("dns_name", "wildcard", ["a.b"], {"dns_name": "axb"}, False),
            ("ip", "cidr", ["10.0.0.0/8"], {"ip": "2001:db8::1"}, False),
            ("ip", "cidr", ["2001:db8::/32", "10.0.0.0/8"], {"ip": "10.1.2.3"}, True),
            ("ip", "range", ["10.0.0.1-10.0.0.9"], {"ip": "2001:db8::1"}, False),
        ],
    )
    def test_each_match_selects_the_hosts_it_names(self, field, match, values, host, selected):
        assert self.rule(field, match, *values).selects(host) is selected

    def test_every_rule_must_hold(self):
        applied = scope.build({"hosts": [{"field": "ip", "match": "cidr", "values": ["10.0.0.0/24"]}, {"field": "dns_name", "match": "wildcard", "values": ["web*"]}]})
        assert applied.selects({"ip": "10.0.0.5", "dns_name": "web01"})
        assert not applied.selects({"ip": "10.0.0.5", "dns_name": "db01"})

    def test_no_selector_selects_every_host(self):
        assert scope.build({}).selects({})

    def test_it_is_a_scope_filter_recorded_as_client_side(self):
        applied = scope.build({"hosts": [{"field": "ip", "match": "cidr", "values": ["10.0.0.0/24"]}]})
        assert applied.incremental is False and applied.filters == []
        assert applied.record()["client_side"] == {"hosts": [{"field": "ip", "match": "cidr", "values": ["10.0.0.0/24"]}]}


@pytest.mark.spec("req-tenable-scope-9")
class TestHostSelectorCovers:
    applied = scope.build({"hosts": [{"field": "ip", "match": "cidr", "values": ["10.0.0.0/24"]}]})

    def stored(self, ip, uniqueness):
        return {"repository_id": "1", "plugin_id": "19506", "port": "443", "protocol": "6", "ip": ip, "host_uniqueness": uniqueness}

    def test_a_selected_host_keyed_on_the_field_is_covered(self):
        assert self.applied.covers(self.stored("10.0.0.5", "repositoryID,ip,dnsName"))

    def test_a_host_outside_the_selector_is_not(self):
        assert not self.applied.covers(self.stored("10.0.1.5", "repositoryID,ip"))

    def test_a_host_not_keyed_on_the_field_is_never_covered(self):
        # The address can move while the uuid-keyed host keeps its key, so absence from this read proves nothing.
        assert not self.applied.covers(self.stored("10.0.0.5", "repositoryID,hostUUID"))

    def test_a_field_no_host_key_holds_never_covers(self):
        applied = scope.build({"hosts": [{"field": "operating_system", "match": "wildcard", "values": ["*"]}]})
        assert not applied.covers({**self.stored("10.0.0.5", "repositoryID,ip"), "operating_system": "Linux"})


@pytest.mark.spec("req-tenable-scope-5")
@pytest.mark.parametrize(
    ("rule", "message"),
    [
        ({"field": "ip", "match": "cidr", "values": ["10.0.0.0/99"]}, "not a network"),
        ({"field": "ip", "match": "range", "values": ["10.0.0.9-10.0.0.1"]}, "low-high"),
        ({"field": "ip", "match": "range", "values": ["10.0.0.1-2001:db8::1"]}, "low-high"),
        ({"field": "ip", "match": "exact", "values": ["10.0.0.999"]}, "not an IP"),
        ({"field": "ip", "match": "wildcard", "values": ["10.*"]}, "takes match"),
        ({"field": "host_uuid", "match": "wildcard", "values": ["a*"]}, "takes match"),
        ({"field": "os", "match": "exact", "values": ["x"]}, "field must be"),
        ({"field": "dns_name", "match": "exact", "values": []}, "non-empty"),
        ({"field": "dns_name", "match": "exact", "values": ["   "]}, "non-empty"),
    ],
)
def test_a_host_rule_that_cannot_be_applied_refuses_without_echoing_it(rule, message):
    with pytest.raises(scope.ScopeError, match=message) as raised:
        scope.build({"hosts": [rule]})
    for value in rule["values"]:
        assert value not in str(raised.value)


@pytest.mark.parametrize(
    "rule",
    [
        {"field": "os", "match": "exact", "values": ["a"]},
        {"field": "dns_name", "match": "regex", "values": ["a"]},
        {"field": "dns_name", "match": "exact", "values": [""]},
        {"field": "dns_name", "match": "exact", "values": ["a"], "extra": 1},
    ],
)
def test_the_settings_schema_refuses_a_malformed_host_rule(rule):
    with pytest.raises(cred.SettingsError):
        cred.settings_from({"network_name": "corp", "scope": {"hosts": [rule]}, "scan_result_window_days": 30, "feed_stale_days": 7, "detail_concurrency": 1})


def test_every_selector_field_is_a_host_field_the_write_and_the_store_both_carry():
    # The write path tests keyed.host_fields and the resolve path a stored finding row; both are named by HOST_FIELDS.
    from tap_plugin.tenable.collectors.tenable_collector.results import HOST_FIELDS
    from tap_plugin.tenable.identity import HOST_UNIQUENESS_COLUMNS

    assert set(scope.HOST_SELECTOR_FIELDS) <= set(HOST_FIELDS)
    assert set(HOST_UNIQUENESS_COLUMNS.values()) - {"repository_id"} <= set(scope.HOST_SELECTOR_FIELDS)

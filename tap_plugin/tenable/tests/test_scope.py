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
        return scope.build({"hosts": [{"field": field, "match": match, "values": list(values), **({"server_side": False} if field == "ip" else {})}]})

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
        applied = scope.build({"hosts": [{"field": "ip", "match": "cidr", "values": ["10.0.0.0/24"], "server_side": False}, {"field": "dns_name", "match": "wildcard", "values": ["web*"]}]})
        assert applied.selects({"ip": "10.0.0.5", "dns_name": "web01"})
        assert not applied.selects({"ip": "10.0.0.5", "dns_name": "db01"})

    def test_no_selector_selects_every_host(self):
        assert scope.build({}).selects({})

    def test_it_is_a_scope_filter_recorded_as_client_side(self):
        applied = scope.build({"hosts": [{"field": "ip", "match": "cidr", "values": ["10.0.0.0/24"], "server_side": False}]})
        assert applied.incremental is False and applied.filters == []
        assert applied.record()["client_side"] == {"hosts": [{"field": "ip", "match": "cidr", "values": ["10.0.0.0/24"], "server_side": False}]}


@pytest.mark.spec("req-tenable-scope-9")
class TestHostSelectorCovers:
    applied = scope.build({"hosts": [{"field": "ip", "match": "cidr", "values": ["10.0.0.0/24"], "server_side": False}]})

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


_NODES = {"field": "dns_name", "match": "wildcard", "values": ["node-*"]}
_SUBNET = {"field": "ip", "match": "cidr", "values": ["10.0.0.0/24"], "server_side": False}


@pytest.mark.spec("req-tenable-scope-11")
class TestExcludeHosts:

    def test_alone_it_keeps_every_host_but_those_it_names(self):
        applied = scope.build({"exclude_hosts": [_NODES]})
        assert applied.selects({"dns_name": "web01"}) and applied.selects({})
        assert not applied.selects({"dns_name": "NODE-7"})

    def test_any_one_rule_leaves_a_host_out(self):
        applied = scope.build({"exclude_hosts": [_NODES, {"field": "ip", "match": "exact", "values": ["10.0.0.9"], "server_side": False}]})
        assert not applied.selects({"ip": "10.0.0.9", "dns_name": "web01"})
        assert not applied.selects({"ip": "10.0.0.1", "dns_name": "node-1"})
        assert applied.selects({"ip": "10.0.0.1", "dns_name": "web01"})

    def test_with_hosts_a_host_must_satisfy_every_include_and_no_exclude(self):
        applied = scope.build({"hosts": [_SUBNET], "exclude_hosts": [_NODES]})
        assert applied.selects({"ip": "10.0.0.5", "dns_name": "web01"})
        assert not applied.selects({"ip": "10.0.0.5", "dns_name": "node-1"})
        assert not applied.selects({"ip": "10.0.1.5", "dns_name": "web01"})

    @pytest.mark.spec("req-tenable-scope-13")
    def test_each_dropped_host_names_one_rule_include_first(self):
        applied = scope.build({"hosts": [_SUBNET], "exclude_hosts": [_NODES, {"field": "dns_name", "match": "exact", "values": ["node-1"]}]})
        assert applied.dropped_by({"ip": "10.0.1.5", "dns_name": "node-1"}) == ("hosts", 1)
        assert applied.dropped_by({"ip": "10.0.0.5", "dns_name": "node-1"}) == ("exclude_hosts", 1)
        assert applied.dropped_by({"ip": "10.0.0.5", "dns_name": "web01"}) is None

    def test_it_is_a_scope_filter_recorded_as_client_side(self):
        applied = scope.build({"exclude_hosts": [_SUBNET]})
        assert applied.incremental is False and applied.filters == []
        assert applied.record()["client_side"] == {"exclude_hosts": [_SUBNET]}

    def stored(self, ip, uniqueness, dns_name="web01"):
        return {"repository_id": "1", "plugin_id": "19506", "port": "443", "protocol": "6", "ip": ip, "dns_name": dns_name, "host_uniqueness": uniqueness}

    def test_a_host_it_does_not_leave_out_keyed_on_the_field_is_covered(self):
        applied = scope.build({"exclude_hosts": [{"field": "ip", "match": "exact", "values": ["10.0.0.9"], "server_side": False}]})
        assert applied.covers(self.stored("10.0.0.5", "repositoryID,ip"))

    def test_a_host_it_leaves_out_is_not_covered(self):
        applied = scope.build({"exclude_hosts": [{"field": "ip", "match": "exact", "values": ["10.0.0.9"], "server_side": False}]})
        assert not applied.covers(self.stored("10.0.0.9", "repositoryID,ip"))

    def test_a_host_not_keyed_on_an_excluded_field_is_never_covered(self):
        # The DNS name can change while an ip-keyed host keeps its key, so the read may have left this very host out.
        applied = scope.build({"exclude_hosts": [_NODES]})
        assert not applied.covers(self.stored("10.0.0.5", "repositoryID,ip"))

    @pytest.mark.spec("req-tenable-scope-5")
    def test_a_rule_that_cannot_be_applied_refuses_naming_the_option(self):
        with pytest.raises(scope.ScopeError, match=r"scope\.exclude_hosts rule 1: a cidr value") as raised:
            scope.build({"exclude_hosts": [{"field": "ip", "match": "cidr", "values": ["10.0.0.0/99"], "server_side": False}]})
        assert "10.0.0.0/99" not in str(raised.value)

    def test_the_settings_schema_accepts_it_and_refuses_a_malformed_rule(self):
        base = {"network_name": "corp", "scan_result_window_days": 30, "feed_stale_days": 7, "detail_concurrency": 1}
        assert cred.settings_from({**base, "scope": {"exclude_hosts": [_NODES]}})
        with pytest.raises(cred.SettingsError):
            cred.settings_from({**base, "scope": {"exclude_hosts": [{**_NODES, "match": "regex"}]}})
        with pytest.raises(cred.SettingsError):
            cred.settings_from({**base, "scope": {"exclude_hosts": []}})


@pytest.mark.spec("req-tenable-scope-5")
@pytest.mark.parametrize(
    ("rule", "message"),
    [
        ({"field": "ip", "match": "cidr", "values": ["10.0.0.0/99"], "server_side": False}, "not a network"),
        ({"field": "ip", "match": "range", "values": ["10.0.0.9-10.0.0.1"], "server_side": False}, "low-high"),
        ({"field": "ip", "match": "range", "values": ["10.0.0.1-2001:db8::1"], "server_side": False}, "low-high"),
        ({"field": "ip", "match": "exact", "values": ["10.0.0.999"], "server_side": False}, "not an IP"),
        ({"field": "ip", "match": "wildcard", "values": ["10.*"], "server_side": False}, "takes match"),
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


_GROUP = {"field": "host_group", "match": "member", "groups": [{"host_group_type": "team", "stable_id": "web"}]}


@pytest.mark.spec("req-tenable-scope-12")
class TestHostGroupRule:
    def test_it_is_built_unresolved_and_recorded_with_its_groups(self):
        applied = scope.build({"exclude_hosts": [_GROUP], "hosts": [_SUBNET]})
        assert [(option, number) for option, number, _rule in applied.group_rules()] == [("exclude_hosts", 1)]
        assert applied.record()["client_side"]["exclude_hosts"] == [_GROUP]
        with pytest.raises(scope.ScopeError, match="before its groups were resolved"):
            applied.selects({"ip": "10.0.0.5", "host_key": "a" * 64})

    def test_it_matches_on_the_resolved_host_keys(self):
        applied = scope.build({"hosts": [_SUBNET], "exclude_hosts": [_GROUP]}).with_members({("exclude_hosts", 1): frozenset({"k1"})})
        assert applied.dropped_by({"ip": "10.0.0.5", "host_key": "k1"}) == ("exclude_hosts", 1)
        assert applied.selects({"ip": "10.0.0.5", "host_key": "k2"})
        included = scope.build({"hosts": [_GROUP]}).with_members({("hosts", 1): frozenset({"k1"})})
        assert included.selects({"host_key": "k1"}) and included.dropped_by({"host_key": "k2"}) == ("hosts", 1)

    def test_it_covers_a_finding_by_its_host_key_whatever_the_uniqueness_list(self):
        applied = scope.build({"exclude_hosts": [_GROUP]}).with_members({("exclude_hosts", 1): frozenset({"k1"})})
        finding = {"host_uniqueness": "repositoryID,ip,dnsName", "host_key": "k2", "plugin_id": "1"}
        assert applied.covers(finding) and not applied.covers({**finding, "host_key": "k1"})

    @pytest.mark.parametrize(
        ("rule", "why"),
        [
            ({**_GROUP, "match": "exact"}, "takes match member"),
            ({**_GROUP, "values": ["x"]}, "names groups, not values"),
            ({**_GROUP, "groups": []}, "non-empty list of host groups"),
            ({**_GROUP, "groups": [{"host_group_type": "team"}]}, "object of host_group_type and stable_id"),
            ({**_GROUP, "groups": [{"host_group_type": " ", "stable_id": "web"}]}, "non-empty strings"),
        ],
    )
    def test_a_rule_it_cannot_apply_is_refused_before_any_read_naming_no_value(self, rule, why):
        with pytest.raises(scope.ScopeError, match=why) as caught:
            scope.build({"hosts": [rule]})
        assert "web" not in str(caught.value) and "team" not in str(caught.value)

    def test_excluding_the_plugins_that_prove_the_instance_id_is_refused(self):
        with pytest.raises(scope.ScopeError, match="90191"):
            scope.build({"hosts": [_GROUP], "exclude_plugin_ids": ["90191"]})
        with pytest.raises(scope.ScopeError, match="90427"):
            scope.build({"exclude_hosts": [_GROUP], "exclude_plugin_ids": ["90427"]})
        with pytest.raises(scope.ScopeError, match="90191"):
            scope.build({"exclude_hosts": [_GROUP], "exclude_plugin_ids": ["90191"]})
        assert scope.build({"exclude_hosts": [_SUBNET], "exclude_plugin_ids": ["90191"]})

    def test_a_group_named_twice_is_one_group(self):
        rule = {**_GROUP, "groups": [*_GROUP["groups"], *_GROUP["groups"]]}
        (_option, _number, built), = scope.build({"hosts": [rule]}).group_rules()
        assert built.groups == (("team", "web"),)

    def test_an_exclusion_with_an_unlinked_member_covers_only_hosts_the_read_proves(self):
        applied = scope.build({"exclude_hosts": [_GROUP]}).with_members({("exclude_hosts", 1): frozenset({"k1"})}, {("exclude_hosts", 1): frozenset({"k1", "k2"})})
        finding = {"host_uniqueness": "repositoryID,uuid", "plugin_id": "1"}
        assert applied.covers({**finding, "host_key": "k2"})
        assert not applied.covers({**finding, "host_key": "k3"}) and not applied.covers({**finding, "host_key": "k1"})


def _ip(match, *values, server_side=True):
    return {"field": "ip", "match": match, "values": list(values), "server_side": server_side}


@pytest.mark.spec("req-tenable-scope-10")
class TestServerSideIp:
    """An ip rule declared server_side also goes to Security Center as its ip filter (owner ruling 155, 2026-12-15)."""

    @pytest.mark.parametrize(
        ("rule", "value"),
        [
            (_ip("cidr", "10.0.0.0/24", "10.0.2.0/24"), "10.0.0.0/24,10.0.2.0/24"),
            (_ip("range", "10.0.0.1-10.0.0.9"), "10.0.0.1-10.0.0.9"),
            (_ip("exact", " 10.0.0.5 ", "2001:db8::1"), "10.0.0.5,2001:db8::1"),
        ],
    )
    def test_a_declared_hosts_rule_is_sent_as_ip_equals_and_still_tested_client_side(self, rule, value):
        applied = scope.build({"hosts": [rule]})
        assert applied.filters == [{"filterName": "ip", "operator": "=", "value": value}]
        assert applied.record()["client_side"]["hosts"] == [{**rule, "values": [v.strip() for v in rule["values"]]}]
        assert applied.server_side == ({"option": "hosts", "rule": 1, "field": "ip", "sent": True, "reason": scope.SENT},)
        # The client-side test stays the authority: a record outside the rule is still dropped (Q93).
        assert not applied.selects({"ip": "192.0.2.1"})
        assert applied.incremental is False

    def test_a_declared_exclusion_is_sent_as_ip_not_equals(self):
        applied = scope.build({"exclude_hosts": [_ip("cidr", "10.9.0.0/16")]})
        assert applied.filters == [{"filterName": "ip", "operator": "!=", "value": "10.9.0.0/16"}]
        assert not applied.selects({"ip": "10.9.1.1"}) and applied.selects({"ip": "10.8.1.1"})

    def test_a_rule_declared_false_is_not_sent(self):
        applied = scope.build({"hosts": [_ip("cidr", "10.0.0.0/24", server_side=False)]})
        assert applied.filters == []
        assert applied.server_side[0]["reason"] == scope.NOT_DECLARED and applied.declared_not_sent() == []

    def test_one_ip_filter_per_query_hosts_first_and_the_rest_reported_per_rule(self):
        applied = scope.build(
            {
                "hosts": [{"field": "dns_name", "match": "wildcard", "values": ["web*"]}, _ip("cidr", "10.0.0.0/16"), _ip("range", "10.0.0.1-10.0.0.9")],
                "exclude_hosts": [_ip("exact", "10.0.0.5"), _ip("exact", "10.0.0.6", server_side=False)],
            }
        )
        assert [f for f in applied.filters if f["filterName"] == "ip"] == [{"filterName": "ip", "operator": "=", "value": "10.0.0.0/16"}]
        assert [(d["option"], d["rule"], d["sent"], d["reason"]) for d in applied.server_side] == [
            ("hosts", 1, False, scope.NO_SERVER_FORM),
            ("hosts", 2, True, scope.SENT),
            ("hosts", 3, False, scope.ONE_IP_FILTER),
            ("exclude_hosts", 1, False, scope.ONE_IP_FILTER),
            ("exclude_hosts", 2, False, scope.NOT_DECLARED),
        ]
        assert [(d["option"], d["rule"]) for d in applied.declared_not_sent()] == [("hosts", 3), ("exclude_hosts", 1)]
        assert applied.record()["server_side"] == [dict(d) for d in applied.server_side]
        # Every rule still decides client-side.
        assert applied.selects({"ip": "10.0.0.7", "dns_name": "web1"})
        assert not applied.selects({"ip": "10.0.0.5", "dns_name": "web1"})
        assert not applied.selects({"ip": "10.0.0.20", "dns_name": "web1"})

    def test_the_first_declared_exclusion_is_sent_when_no_hosts_rule_is(self):
        applied = scope.build({"hosts": [_ip("cidr", "10.0.0.0/16", server_side=False)], "exclude_hosts": [_ip("cidr", "10.0.5.0/24"), _ip("cidr", "10.0.6.0/24")]})
        assert applied.filters == [{"filterName": "ip", "operator": "!=", "value": "10.0.5.0/24"}]

    def test_the_ip_filter_rides_beside_the_other_scope_filters(self):
        applied = scope.build({"repository_ids": ["1"], "hosts": [_ip("cidr", "10.0.0.0/24")]})
        assert [f["filterName"] for f in applied.filters] == ["repositoryIDs", "ip"]

    @pytest.mark.parametrize("declared", [None, "true", 1])
    def test_an_ip_rule_must_declare_server_side_as_a_boolean(self, declared):
        rule = {"field": "ip", "match": "cidr", "values": ["10.0.0.0/24"]}
        if declared is not None:
            rule["server_side"] = declared
        for option in ("hosts", "exclude_hosts"):
            with pytest.raises(scope.ScopeError, match=f"scope.{option} rule 1: an ip rule must declare server_side") as raised:
                scope.build({option: [rule]})
            assert "10.0.0.0" not in str(raised.value)

    def test_no_other_field_takes_server_side(self):
        with pytest.raises(scope.ScopeError, match="only an ip rule takes server_side"):
            scope.build({"hosts": [{"field": "dns_name", "match": "exact", "values": ["web"], "server_side": True}]})

    def test_the_settings_schema_requires_the_declaration_on_an_ip_rule(self):
        base = {"network_name": "corp", "scan_result_window_days": 30, "feed_stale_days": 7, "detail_concurrency": 1}
        for option in ("hosts", "exclude_hosts"):
            with pytest.raises(cred.SettingsError):
                cred.settings_from({**base, "scope": {option: [{"field": "ip", "match": "cidr", "values": ["10.0.0.0/24"]}]}})
            assert cred.settings_from({**base, "scope": {option: [_ip("cidr", "10.0.0.0/24")]}})

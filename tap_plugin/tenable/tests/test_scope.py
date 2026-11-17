"""The envelope's scope as filters, and what each lets resolution conclude (req-tenable-scope-*)."""

import json

import pytest

from tap_plugin.tenable import credential as cred
from tap_plugin.tenable import scope
from tap_plugin.tenable.tests.fakes import credential, envelope_payload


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
def test_a_saved_query_is_refused_by_the_envelope_schema():
    from pathlib import Path

    from tap.runtime_secrets import SecretEnvelope

    payload = envelope_payload(scope={"query_id": "5"})
    with pytest.raises(cred.CredentialError):
        cred.credential_from_envelope(SecretEnvelope(payload["scope"], payload["key"], payload["kind"], "t", payload["data"], {}, Path("/x")))


def test_every_envelope_option_has_a_row_and_every_row_an_envelope_option():
    schema = json.loads(cred.SCHEMA_PATH.read_text(encoding="utf-8"))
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

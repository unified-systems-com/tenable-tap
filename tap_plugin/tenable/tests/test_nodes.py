"""The Tenable node types through the service layer (specs/spec-tenable-v0.md, Model catalog).

Creation, display, the area dimension, required fields, the declared natural keys (found again by
the generated search), keys checked against the columns they rest on, null as unobserved, and
the free-text ceiling. The payloads are spec-derived from Tenable's documented API, not recorded
from an instance.
"""

import uuid

import pytest
import tap_plugin.tenable.models  # noqa: F401 — trigger model registration

from tap_grid.models import Entity
from tap_grid.registry import get_model_class
from tap_grid.services import create_node
from tap_plugin.tenable.collectors.tenable_collector.inventory import SPINE_NAME_LIMIT, envelope
from tap_plugin.tenable.identity import FREE_TEXT_CEILING_BYTES, assertion_key, host_key
from tap_plugin.tenable.tests.conftest import dimension_view, keyed_by_node

INSTANCE = "corp-sc"
IPV4_UNIQUENESS = "repositoryID,ip,dnsName"
HOST_COLUMNS = {"repository_id": "1", "ip": "10.0.0.5", "dns_name": "web01.corp"}
HOST_KEY = host_key(IPV4_UNIQUENESS, HOST_COLUMNS)


def _result(plugin_id: str = "19506", port: str = "0", protocol: str = "TCP") -> dict:
    return {
        "instance_key": INSTANCE,
        "assertion_key": assertion_key("1", HOST_KEY, plugin_id, port, protocol),
        "host_key": HOST_KEY,
        "host_uniqueness": IPV4_UNIQUENESS,
        "plugin_id": plugin_id,
        "port": port,
        "protocol": protocol,
        **HOST_COLUMNS,
    }


#: One valid minimal payload per type, with its expected area and display name.
#: A scan run's tap_run_id: core's run stamp, a UUID; outside a run the writer states it (req-tap-cares-run-id-17).
RUN_1 = "0193f6d2-0000-7000-8000-000000000001"

# The fixed id tenable's dimension seed gives tenable.area (grift/dimension.grift.json).
AREA_DIMENSION_ID = "01a1d54a-cfad-7bcc-926b-baf7d7a7c2ed"

PAYLOADS = {
    "tenable__tenable_security_center": ({"instance_key": INSTANCE, "network_name": "corp"}, "run", INSTANCE),
    "tenable__tenable_scan_run": ({"instance_key": INSTANCE, "tap_run_id": RUN_1}, "run", f"run {RUN_1}"),
    "tenable__tenable_scanner": (
        {"instance_key": INSTANCE, "scanner_kind": "active", "scanner_id": "3", "name": "dmz-nessus"},
        "run",
        "dmz-nessus",
    ),
    "tenable__tenable_scan_zone": ({"instance_key": INSTANCE, "zone_id": "2", "name": "DMZ"}, "run", "DMZ"),
    "tenable__tenable_plugin_family": ({"instance_key": INSTANCE, "family_id": "5", "name": "General"}, "plugin", "General"),
    "tenable__tenable_plugin": ({"instance_key": INSTANCE, "plugin_id": "19506", "name": "Nessus Scan Information"}, "plugin", "Nessus Scan Information"),
    "tenable__tenable_repository": ({"instance_key": INSTANCE, "repository_id": "1", "name": "Corp IPv4"}, "run", "Corp IPv4"),
    "tenable__tenable_scan_result": ({"instance_key": INSTANCE, "scan_result_id": "77", "name": "Weekly"}, "run", "Weekly"),
    "tenable__tenable_observed_host": (
        {"instance_key": INSTANCE, "host_key": HOST_KEY, "host_uniqueness": IPV4_UNIQUENESS, **HOST_COLUMNS},
        "observation",
        "web01.corp",
    ),
    "tenable__tenable_observed_program": (
        {"instance_key": INSTANCE, "host_key": HOST_KEY, "transport": "TCP", "port_number": "443", "service_name": "www"},
        "observation",
        "www on 443/TCP",
    ),
    "tenable__tenable_finding": (_result(), "finding", "19506 on web01.corp:0/TCP"),
    "tenable__tenable_compliance_result": (_result("1000123"), "finding", "1000123 on web01.corp:0/TCP"),
    "tenable__tenable_accept_risk_rule": ({"instance_key": INSTANCE, "rule_id": "9", "plugin_id": "19506"}, "risk", "rule 9 on plugin 19506"),
    "tenable__tenable_recast_risk_rule": ({"instance_key": INSTANCE, "rule_id": "9", "plugin_id": "19506"}, "risk", "rule 9 on plugin 19506"),
    "tenable__tenable_asset_list": ({"instance_key": INSTANCE, "asset_id": "4", "name": "Web servers"}, "risk", "Web servers"),
}


def _create(type_slug: str, payload: dict):
    result = create_node(type_slug, payload)
    assert result.success, f"create_node failed: {result.errors}"
    return get_model_class(type_slug).objects.get(entity=Entity.objects.get(pk=result.entity_id))


@pytest.mark.django_db
@pytest.mark.parametrize("type_slug", sorted(PAYLOADS))
class TestEveryType:
    def test_create_display_and_area(self, type_slug):
        payload, area, name = PAYLOADS[type_slug]
        node = _create(type_slug, payload)
        node.entity.refresh_from_db()
        assert node.entity.name == name
        # Stored under the uuid tenable's dimension seed declares for tenable.area (tap PR 1196).
        assert dimension_view(node.entity).get("tenable.area") == area
        if keyed_by_node():
            assert AREA_DIMENSION_ID in node.entity.dimensions

    def test_found_again_by_its_natural_key(self, type_slug):
        payload, _, _ = PAYLOADS[type_slug]
        node = _create(type_slug, payload)
        model = get_model_class(type_slug)
        assert model.find_existing(**{k: payload[k] for k in model.NATURAL_KEY}).pk == node.pk

    def test_every_key_part_is_required(self, type_slug):
        payload, _, _ = PAYLOADS[type_slug]
        for part in get_model_class(type_slug).NATURAL_KEY:
            assert not create_node(type_slug, {k: v for k, v in payload.items() if k != part}).success, part

    def test_icon_is_shipped(self, type_slug):
        from pathlib import Path

        icon = get_model_class(type_slug).ENTITY_ICON
        assert (Path(__file__).resolve().parents[1] / "static" / "tenable" / "icons" / f"{icon}.svg").is_file()


@pytest.mark.django_db
class TestSecurityCenter:
    @pytest.mark.spec("req-tenable-scanner-run-2")
    def test_the_address_and_install_uuid_are_facts_not_identity(self):
        # tenable-tap#53: one name reached at two addresses is one console, and the name alone finds it.
        model = get_model_class("tenable__tenable_security_center")
        assert model.NATURAL_KEY == ("instance_key",)
        node = _create("tenable__tenable_security_center", {"instance_key": INSTANCE, "network_name": "corp", "api_root": "https://sc.example:443", "install_uuid": "u-1"})
        assert model.find_existing(instance_key=INSTANCE).pk == node.pk and (node.api_root, node.install_uuid) == ("https://sc.example:443", "u-1")
        # Another name at the same address is another console: the operator says they differ, and the name decides.
        other = _create("tenable__tenable_security_center", {"instance_key": "lab-sc", "network_name": "corp", "api_root": "https://sc.example:443"})
        assert other.pk != node.pk

    @pytest.mark.spec("req-tenable-connection-10")
    def test_network_is_required(self):
        assert not create_node("tenable__tenable_security_center", {"instance_key": INSTANCE}).success
        assert not create_node("tenable__tenable_security_center", {"instance_key": INSTANCE, "network_name": ""}).success

    @pytest.mark.spec("req-tenable-connection-1")
    def test_no_connection_setting_is_a_field(self):
        fields = {f.name for f in get_model_class("tenable__tenable_security_center")._meta.get_fields()}
        assert not fields & {"access_key", "secret_key", "ssl_verify", "ca_bundle", "scope", "base_url"}

    def test_unread_version_is_null_not_empty(self):
        assert _create("tenable__tenable_security_center", PAYLOADS["tenable__tenable_security_center"][0]).reported_version is None


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-scanner-run-7")
@pytest.mark.parametrize("type_slug", sorted(PAYLOADS))
def test_every_type_refuses_an_unusable_instance_name(type_slug):
    """An empty name, one past INSTANCE_NAME_MAX, or one holding a control character is refused on every type (tenable-tap#53)."""
    from tap_plugin.tenable.identity import INSTANCE_NAME_MAX

    payload, _, _ = PAYLOADS[type_slug]
    for key in ("", "s" * (INSTANCE_NAME_MAX + 1), "corp\nsc", "corp\tsc", "corp\x85sc"):
        assert not create_node(type_slug, {**payload, "instance_key": key}).success, key


@pytest.mark.django_db
class TestScanRun:
    @pytest.mark.spec("req-tenable-run-report-4")
    def test_the_run_node_holds_no_run_status(self):
        """Warnings, counters and scopes read are the job's report (req-tap-cares-run-extensions), never node fields."""
        base = {"instance_key": INSTANCE, "tap_run_id": str(uuid.uuid4())}
        assert create_node("tenable__tenable_scan_run", {**base, "repositories_visible": ["1", "2"]}).success
        for field, value in (("warnings", [{"code": "FEED_STALE"}]), ("counters", {"parsed": 3}), ("scopes_read", []), ("scopes_not_read", [])):
            assert not create_node("tenable__tenable_scan_run", {**base, "tap_run_id": str(uuid.uuid4()), field: value}).success

    def test_credential_identity_holds_no_secret(self):
        payload = {"instance_key": INSTANCE, "tap_run_id": str(uuid.uuid4()), "credential": {"user_id": "7", "password": "x"}}
        assert not create_node("tenable__tenable_scan_run", payload).success


@pytest.mark.django_db
class TestScanner:
    @pytest.mark.spec("req-tenable-scanners-zones-2")
    def test_kind_is_in_the_key(self):
        model = get_model_class("tenable__tenable_scanner")
        active = _create("tenable__tenable_scanner", {"instance_key": INSTANCE, "scanner_kind": "active", "scanner_id": "1"})
        passive = _create("tenable__tenable_scanner", {"instance_key": INSTANCE, "scanner_kind": "passive", "scanner_id": "1"})
        assert active.pk != passive.pk
        assert model.find_existing(instance_key=INSTANCE, scanner_kind="passive", scanner_id="1").pk == passive.pk

    @pytest.mark.spec("req-tenable-scanners-zones-3")
    def test_no_secret_fields(self):
        fields = {f.name for f in get_model_class("tenable__tenable_scanner")._meta.get_fields()}
        assert not fields & {"username", "password", "cert", "access_key", "secret_key"}


@pytest.mark.django_db
class TestResultKeys:
    @pytest.mark.parametrize("type_slug", ["tenable__tenable_finding", "tenable__tenable_compliance_result"])
    @pytest.mark.spec("req-tenable-findings-2")
    def test_a_key_that_disagrees_with_its_columns_is_refused(self, type_slug):
        assert not create_node(type_slug, {**_result(), "ip": "10.0.0.6"}).success
        assert not create_node(type_slug, {**_result(), "port": "443"}).success
        assert not create_node(type_slug, {**_result(), "host_uniqueness": "repositoryID,hostUUID"}).success

    @pytest.mark.spec("req-tenable-findings-11")
    def test_universal_record_keys_on_host_uuid(self):
        columns = {"repository_id": "2", "host_uuid": "h-1"}
        hk = host_key("repositoryID,hostUUID", columns)
        payload = {
            "instance_key": INSTANCE,
            "assertion_key": assertion_key("2", hk, "19506", "0", "TCP"),
            "host_key": hk,
            "host_uniqueness": "repositoryID,hostUUID",
            "plugin_id": "19506",
            "port": "0",
            "protocol": "TCP",
            **columns,
        }
        assert create_node("tenable__tenable_finding", payload).success

    def test_observed_host_key_checked_against_columns(self):
        payload, _, _ = PAYLOADS["tenable__tenable_observed_host"]
        assert not create_node("tenable__tenable_observed_host", {**payload, "dns_name": "other.corp"}).success

    @pytest.mark.spec("req-tenable-plugin-5")
    def test_no_cve_or_cpe_on_a_result(self):
        for type_slug in ("tenable__tenable_finding", "tenable__tenable_compliance_result"):
            fields = {f.name for f in get_model_class(type_slug)._meta.get_fields()}
            assert not fields & {"cve", "cpe"}, type_slug

    @pytest.mark.spec("req-tenable-states-3")
    def test_state_and_resolution_source_agree(self):
        assert not create_node("tenable__tenable_finding", {**_result("4"), "state": "current", "resolution_source": "not_reported"}).success
        assert not create_node("tenable__tenable_finding", {**_result("5"), "resolution_source": "aged_out"}).success
        assert not create_node("tenable__tenable_finding", {**_result("6"), "state": "resolved"}).success
        assert create_node("tenable__tenable_finding", {**_result("7"), "state": "resolved", "resolution_source": "tenable_mitigated"}).success

    def test_state_is_null_until_observed_and_enumerated(self):
        assert _create("tenable__tenable_finding", _result()).state is None
        assert not create_node("tenable__tenable_finding", {**_result("2"), "state": "fixed"}).success
        assert not create_node("tenable__tenable_finding", {**_result("3"), "resolution_source": "guessed"}).success


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-findings-10")
class TestFreeTextCeiling:
    def test_large_output_below_the_ceiling_reads_back_unchanged(self):
        text = "x" * 300_000 + "é" * 10
        node = _create("tenable__tenable_finding", {**_result(), "plugin_text": text})
        node.refresh_from_db()
        assert node.plugin_text == text

    def test_output_above_the_ceiling_is_refused(self):
        assert not create_node("tenable__tenable_finding", {**_result(), "plugin_text": "x" * (FREE_TEXT_CEILING_BYTES + 1)}).success

    @pytest.mark.spec("req-tenable-findings-13")
    @pytest.mark.parametrize(
        ("type_slug", "field"),
        [
            ("tenable__tenable_plugin", "description"),
            ("tenable__tenable_plugin", "cve"),
            ("tenable__tenable_observed_program", "evidence"),
            ("tenable__tenable_asset_list", "defined_ips"),
            ("tenable__tenable_scan_result", "error_details"),
            ("tenable__tenable_scan_zone", "ip_list"),
            ("tenable__tenable_accept_risk_rule", "host_value"),
        ],
    )
    def test_every_text_column_has_the_ceiling(self, type_slug, field):
        payload, _, _ = PAYLOADS[type_slug]
        assert not create_node(type_slug, {**payload, field: "x" * (FREE_TEXT_CEILING_BYTES + 1)}).success

    def test_json_columns_have_the_ceiling(self):
        payload, _, _ = PAYLOADS["tenable__tenable_observed_host"]
        assert not create_node("tenable__tenable_observed_host", {**payload, "host_summary": {"x": "y" * FREE_TEXT_CEILING_BYTES}}).success

    @pytest.mark.parametrize("type_slug", sorted(PAYLOADS))
    def test_the_only_columns_the_ceiling_skips_are_cores_spine_copies(self, type_slug):
        # The ceiling skips editable=False columns; today those are exactly the two copies core's
        # triggers keep. A plugin column marked editable=False would leave the ceiling silently,
        # so it fails here first and has to be argued for.
        skipped = {f.name for f in get_model_class(type_slug)._meta.concrete_fields if not f.editable}
        assert skipped == {"spine_deleted_at", "spine_dimensions"}

    @pytest.mark.spec("req-tenable-findings-13")
    def test_the_same_ceiling_on_audit_columns_and_rule_comments(self):
        big = "x" * (FREE_TEXT_CEILING_BYTES + 1)
        assert not create_node("tenable__tenable_compliance_result", {**_result("1000123"), "cm_actual_value": big}).success
        assert not create_node("tenable__tenable_accept_risk_rule", {"instance_key": INSTANCE, "rule_id": "1", "comments": big}).success


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-states-7")
class TestStatements:
    @pytest.mark.parametrize(
        "type_slug",
        [
            "tenable__tenable_accept_risk_rule",
            "tenable__tenable_recast_risk_rule",
            "tenable__tenable_repository",
            "tenable__tenable_scanner",
            "tenable__tenable_scan_zone",
            "tenable__tenable_asset_list",
        ],
    )
    def test_current_or_withdrawn_only(self, type_slug):
        payload, _, _ = PAYLOADS[type_slug]
        assert _create(type_slug, {**payload, "state": "withdrawn"}).state == "withdrawn"

    def test_any_other_state_is_refused(self):
        payload, _, _ = PAYLOADS["tenable__tenable_accept_risk_rule"]
        assert not create_node("tenable__tenable_accept_risk_rule", {**payload, "state": "expired"}).success

    def test_observations_carry_no_state(self):
        for type_slug in ("tenable__tenable_observed_host", "tenable__tenable_observed_program"):
            fields = {f.name for f in get_model_class(type_slug)._meta.get_fields()}
            assert "state" not in fields, type_slug


def test_an_envelope_never_cuts_a_payload_name_it_cannot_repeat():
    """GRIFT refuses an envelope name that differs from the payload's; a name past the spine is left out."""
    long_name = "y" * (SPINE_NAME_LIMIT + 73)
    assert "name" not in envelope("r", "t", long_name, {"name": long_name}, {})["entity"]
    assert "name" not in envelope("r", "t", " " * 328, {"name": " " * 328}, {})["entity"]
    assert envelope("r", "t", "short", {"name": "short"}, {})["entity"]["name"] == "short"
    assert envelope("r", "t", "plugin 7", {"name": None}, {})["entity"]["name"] == "plugin 7"
    assert envelope("r", "t", "z" * 300, {}, {})["entity"]["name"] == "z" * SPINE_NAME_LIMIT


@pytest.mark.spec("req-tenable-response-contract-8")
def test_fit_key_leaves_a_fitting_value_and_cuts_a_long_one_with_a_digest():
    from tap_plugin.tenable.identity import fit_key

    assert fit_key("12345", 32) == "12345" and fit_key("9" * 32, 32) == "9" * 32
    long_a, long_b = "1" * 60 + "a", "1" * 60 + "b"
    cut_a, cut_b = fit_key(long_a, 32), fit_key(long_b, 32)
    assert len(cut_a) == len(cut_b) == 32 and cut_a != cut_b and cut_a == fit_key(long_a, 32)
    assert cut_a.startswith("1" * 15 + "~")
    port = fit_key("4" * 20, 16)
    assert len(port) == 16 and port.startswith("4" * 7 + "~") and port != fit_key("4" * 19 + "5", 16)


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-response-contract-9")
def test_another_plugins_bound_is_read_from_its_model_and_every_miss_is_recorded():
    import tap_plugin.compliance_core.models  # noqa: F401
    from tap_grid.registry import get_model_class
    from tap_plugin.tenable import foreign

    bound = get_model_class("compliance_core__compliance_vulnerability")._meta.get_field("vuln_id").max_length
    assert foreign.bound("compliance_core__compliance_vulnerability", "vuln_id") == bound
    misses: set = set()
    assert foreign.fits("CVE-1", "compliance_core__compliance_vulnerability", "vuln_id", misses) and not misses
    assert not foreign.fits("C" * (bound + 1), "compliance_core__compliance_vulnerability", "vuln_id", misses)
    name_bound = foreign.bound("compliance_core__compliance_finding", "name")
    assert foreign.cut("n" * (name_bound + 5), "compliance_core__compliance_finding", "name", misses) == "n" * name_bound
    assert sorted((m.field, m.length, m.action) for m in misses) == [("name", name_bound + 5, "cut"), ("vuln_id", bound + 1, "skipped")]


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-response-contract-8")
def test_the_pinned_cut_lengths_fit_every_tenable_index_at_four_bytes_a_character():
    # tenable Q94: KEY_MAX and HOST_FACT_MAX are pinned so a value always cuts the same way; this holds them to what
    # PostgreSQL's btree accepts. A schema change that fails here must move a constant, and rekey, on purpose.
    from tap_plugin.tenable.collectors.tenable_collector import inventory
    from tap_plugin.tenable.collectors.tenable_collector.results import INDEXED_HOST_FACTS
    from tap_plugin.tenable.identity import HOST_FACT_MAX, KEY_MAX

    budgets = inventory.index_budgets(lambda column: HOST_FACT_MAX if column in INDEXED_HOST_FACTS else KEY_MAX)
    assert budgets and all(size <= inventory.BTREE_ENTRY_MAX for _model, _names, size in budgets), [b for b in budgets if b[2] > inventory.BTREE_ENTRY_MAX]
    # The tightest is the observed program's natural key: KEY_MAX is exactly its budget.
    assert max(size for _m, names, size in budgets if "transport" in names) > inventory.BTREE_ENTRY_MAX - 8


@pytest.mark.django_db(transaction=True)
@pytest.mark.spec("req-tenable-response-contract-8")
def test_values_at_the_pinned_lengths_insert_into_postgres_whole():
    # Against the real database, not the formula: the widest entries the cut lengths allow are accepted.
    from tap_plugin.tenable.identity import HOST_FACT_MAX, KEY_MAX

    wide = "\U0001d538"  # four bytes in UTF-8
    # The widest instance name: INSTANCE_NAME_MAX four-byte characters, the 1024 bytes the budgets hold for it.
    from tap_plugin.tenable.identity import INSTANCE_NAME_MAX

    instance = wide * INSTANCE_NAME_MAX
    program = {"instance_key": instance, "host_key": HOST_KEY, "transport": wide * KEY_MAX, "port_number": wide * KEY_MAX, "service_name": "www"}
    assert _create("tenable__tenable_observed_program", program).port_number == wide * KEY_MAX
    from tap_plugin.tenable.identity import host_key

    host = {**PAYLOADS["tenable__tenable_observed_host"][0], "instance_key": instance, "dns_name": wide * HOST_FACT_MAX, "ip": wide * HOST_FACT_MAX}
    host["host_key"] = host_key(host["host_uniqueness"], host)
    assert _create("tenable__tenable_observed_host", host).dns_name == wide * HOST_FACT_MAX

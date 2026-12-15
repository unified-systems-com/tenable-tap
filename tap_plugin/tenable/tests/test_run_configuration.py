"""The run configuration: one Security Center per configuration, every setting stated (req-tenable-run-configuration)."""

import pytest

from tap_plugin.tenable.collectors.tenable_collector import collector as collector_module
from tap_plugin.tenable.collectors.tenable_collector.collector import TenableCollector, resolve_credential
from tap_plugin.tenable.credential import CredentialError
from tap_plugin.tenable.tests.fakes import BASE, admin_payload, envelope_payload, install_secrets, run_config, write_envelope


@pytest.mark.spec("req-tenable-run-configuration-4")
def test_the_collector_passes_core_s_declaration_check():
    from tap_cares.run_configuration import check_declaration

    declaration = check_declaration(TenableCollector)
    assert declaration.configurability == "configurable" and declaration.schema_version == 5
    assert (declaration.overlap_within_configuration, declaration.overlap_across_configurations) == (False, False)
    assert set(declaration.secret_kinds) == {"tenable_sc_credential"}


@pytest.mark.spec("req-tenable-run-configuration-2")
def test_a_run_reads_only_the_envelope_its_configuration_names(tmp_path, monkeypatch):
    write_envelope(tmp_path, envelope_payload("sc-one"))
    write_envelope(tmp_path, envelope_payload("sc-two", base_url="https://sc-two.example:443"))
    install_secrets(monkeypatch, tmp_path, collector_module)
    credential, refused = resolve_credential(run_config("sc-one"))
    assert (credential.key, credential.instance_key, credential.api_root, refused) == ("sc-one", "Security Center one", BASE, [])
    with pytest.raises(CredentialError, match="not loaded"):
        resolve_credential(run_config("sc-three"))


@pytest.mark.spec("req-tenable-run-configuration-3")
def test_the_admin_envelope_is_the_one_whose_for_key_names_it(tmp_path, monkeypatch):
    write_envelope(tmp_path, envelope_payload("sc-one"))
    write_envelope(tmp_path, envelope_payload("sc-two", base_url="https://sc-two.example:443"))
    write_envelope(tmp_path, admin_payload("sc-two-admin", for_key="sc-two", base_url="https://sc-two.example:443"))
    install_secrets(monkeypatch, tmp_path, collector_module)
    alone, _ = resolve_credential(run_config("sc-one"))
    paired, _ = resolve_credential(run_config("sc-two"))
    assert alone.admin is None and paired.admin is not None and paired.admin.for_key == "sc-two"


@pytest.mark.spec("req-tenable-run-configuration-1")
def test_a_configuration_with_a_missing_setting_never_reads(tmp_path, monkeypatch):
    from tap_plugin.tenable.credential import SettingsError

    write_envelope(tmp_path, envelope_payload("sc-one"))
    install_secrets(monkeypatch, tmp_path, collector_module)
    with pytest.raises(SettingsError, match="required"):
        resolve_credential(run_config("sc-one", settings={"network_name": "corp", "scope": {}, "feed_stale_days": 7}))


@pytest.mark.spec("req-tenable-run-configuration-1")
@pytest.mark.spec("req-tenable-run-configuration-5")
@pytest.mark.parametrize("value", [None, 0, 17, "8"])
def test_detail_concurrency_is_required_and_bounded(value):
    from tap_plugin.tenable import credential as cred

    settings = {"network_name": "corp", "scope": {}, "scan_result_window_days": 30, "feed_stale_days": 7}
    if value is not None:
        settings["detail_concurrency"] = value
    with pytest.raises(cred.SettingsError, match="detail_concurrency|required"):
        cred.settings_from(settings)
    assert cred.settings_from({**settings, "detail_concurrency": 16}).detail_concurrency == 16


@pytest.mark.spec("req-tenable-run-configuration-6")
def test_a_version_1_configuration_is_refused_naming_the_new_setting_not_filled_in():
    from tap_cares.run_configuration import SettingsInvalidError, check_declaration, migrate_settings

    version_1 = {"network_name": "corp", "scope": {}, "scan_result_window_days": 30, "feed_stale_days": 7}
    with pytest.raises(SettingsInvalidError) as refused:
        migrate_settings(check_declaration(TenableCollector), version_1, 1)
    assert "detail_concurrency" in repr(refused.value.errors)
    assert migrate_settings(check_declaration(TenableCollector), {**version_1, "detail_concurrency": 8}, 1)["detail_concurrency"] == 8


@pytest.mark.spec("req-tenable-run-configuration-7")
def test_a_version_2_configuration_runs_unchanged_at_version_3():
    from tap_cares.run_configuration import check_declaration, migrate_settings

    # An ip rule must declare server_side from version 5 (req-run-configuration-9), so the unchanged rule is another field.
    version_2 = {"network_name": "corp", "scope": {"hosts": [{"field": "dns_name", "match": "wildcard", "values": ["web*"]}]}, "scan_result_window_days": 30, "feed_stale_days": 7, "detail_concurrency": 4}
    assert migrate_settings(check_declaration(TenableCollector), version_2, 2) == version_2


@pytest.mark.spec("req-tenable-scope-12")
def test_a_version_3_configuration_runs_unchanged_at_version_4_and_a_group_rule_is_valid():
    import jsonschema

    from tap_cares.run_configuration import check_declaration, migrate_settings

    version_3 = {"network_name": "corp", "scope": {"exclude_hosts": [{"field": "dns_name", "match": "wildcard", "values": ["*.lab"]}]}, "scan_result_window_days": 30, "feed_stale_days": 7, "detail_concurrency": 4}
    assert migrate_settings(check_declaration(TenableCollector), version_3, 3) == version_3
    schema = TenableCollector.CONFIG_SCHEMA
    rule = {"field": "host_group", "match": "member", "groups": [{"host_group_type": "team", "stable_id": "web"}]}
    jsonschema.validate({**version_3, "scope": {"exclude_hosts": [rule], "hosts": [rule]}}, schema)
    for bad in ({**rule, "values": ["x"]}, {**rule, "groups": []}, {**rule, "match": "exact"}, {"field": "host_group", "match": "member", "groups": [{"host_group_type": "team"}]}):
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate({**version_3, "scope": {"hosts": [bad]}}, schema)



@pytest.mark.spec("req-tenable-run-configuration-9")
def test_a_version_4_ip_rule_is_refused_naming_the_rule_until_its_operator_declares_it():
    from tap_cares.run_configuration import SettingsInvalidError, check_declaration, migrate_settings

    declaration = check_declaration(TenableCollector)
    base = {"network_name": "corp", "scan_result_window_days": 30, "feed_stale_days": 7, "detail_concurrency": 4}
    rule = {"field": "ip", "match": "cidr", "values": ["10.0.0.0/24"]}
    for option in ("hosts", "exclude_hosts"):
        version_4 = {**base, "scope": {option: [rule]}}
        with pytest.raises(SettingsInvalidError) as refused:
            migrate_settings(declaration, version_4, 4)
        # Core names the rule that fails; the scope names the missing declaration if a run ever reaches it.
        assert [path for path, _ in refused.value.errors] == [f"scope.{option}.0"]
        for declared in (True, False):
            stated = {**base, "scope": {option: [{**rule, "server_side": declared}]}}
            assert migrate_settings(declaration, stated, 4) == stated
    # No ip rule: valid at 5 unchanged, and no other field takes server_side.
    other = {**base, "scope": {"hosts": [{"field": "dns_name", "match": "exact", "values": ["web"]}]}}
    assert migrate_settings(declaration, other, 4) == other
    with pytest.raises(SettingsInvalidError):
        migrate_settings(declaration, {**base, "scope": {"hosts": [{"field": "dns_name", "match": "exact", "values": ["web"], "server_side": True}]}}, 4)


@pytest.mark.spec("req-tenable-run-configuration-1")
def test_the_instance_name_is_not_a_setting():
    # Owner ruling 2026-12-06: the name lives in the envelope, so a configuration cannot state another one.
    from tap_plugin.tenable import credential as cred

    settings = {"network_name": "corp", "scope": {}, "scan_result_window_days": 30, "feed_stale_days": 7, "detail_concurrency": 8}
    with pytest.raises(cred.SettingsError):
        cred.settings_from({**settings, "instance_name": "corp-sc"})

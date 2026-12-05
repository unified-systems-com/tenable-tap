"""The neutral finding, the shared vulnerability record and compliance results end to end (slice 2b).

The same canned console as the findings tests; no socket is opened and the import is the real GRIFT
importer. Plugin output with ``cm:`` elements follows the documented element format (MITRE's
``nessus-to-hdf`` fixtures), not a recording.
"""

# ruff: noqa: F811 — the imported fixtures are requested by name, which reads as a redefinition.


import pytest
import tap_plugin.compliance_core.models  # noqa: F401 — trigger model registration
import tap_plugin.tenable.models  # noqa: F401

from tap_grid.models import Edge
from tap_grid.services import create_edge, create_node
from tap_plugin.compliance_core.models import ComplianceFinding, ComplianceVulnerability
from tap_plugin.tenable.collectors.tenable_collector import collector as collector_module
from tap_plugin.tenable.identity import neutral_key
from tap_plugin.tenable.models import TenableComplianceResult, TenableFinding, TenableObservedHost, TenablePlugin
from tap_plugin.tenable.parsers import compliance as compliance_parser
from tap_plugin.tenable.tests.conftest import dimension_view
from tap_plugin.tenable.tests.fakes import envelope_payload, install_secrets, write_envelope
from tap_plugin.tenable.tests.test_collector_findings import Console, live, no_sockets, record, run, secrets  # noqa: F401 — fixtures
from tap_plugin.tenable.tests.test_collector_run import _run_collection, isolate_collector_registry  # noqa: F401 — fixture

CVE = "CVE-2026-0001"
CHECK = (
    "<plugin_output><cm:compliance-check-name>1.1.1 Ensure mounting of cramfs is disabled</cm:compliance-check-name>"
    "<cm:compliance-result>FAILED</cm:compliance-result>"
    "<cm:compliance-actual-value>install /bin/false &amp; more</cm:compliance-actual-value>"
    "<cm:compliance-policy-value>install /bin/true</cm:compliance-policy-value>"
    "<cm:compliance-audit-file>CIS_Linux_v2.0.0_L1.audit</cm:compliance-audit-file></plugin_output>"
)


def two_plugins_one_cve(console):
    console.plugins["10863"] = {"id": "10863", "name": "Other", "type": "active", "cve": CVE}
    console.views["cumulative"] = [record(cve=CVE, severity={"id": "2", "name": "Medium"}), record(plugin="10863", port="80", cve=CVE, firstSeen="1700000000")]


def host_key():
    return TenableObservedHost.objects.get().host_key


def neutral_rows():
    return ComplianceFinding.objects.filter(source="tenable")


@pytest.mark.django_db
class TestNeutralFinding:
    @pytest.mark.spec("req-tenable-neutral-1")
    def test_two_plugins_naming_one_cve_on_one_host_make_one_neutral_finding(self, secrets, monkeypatch):
        console = Console()
        two_plugins_one_cve(console)
        run(monkeypatch, console)
        run(monkeypatch, console)
        (finding,) = neutral_rows()
        assert finding.status == "open" and finding.source == "tenable"
        details = live("DETAILS_COMPLIANCE_FINDING__tenable")
        assert details.count() == 2 and {e.to_entity_id for e in details} == {finding.entity_id}

    @pytest.mark.spec("req-tenable-neutral-1")
    def test_the_key_is_the_digest_of_console_host_and_cve(self, secrets, monkeypatch):
        console = Console()
        two_plugins_one_cve(console)
        run(monkeypatch, console)
        (finding,) = neutral_rows()
        instance = TenableFinding.objects.first().instance_key
        assert finding.source_key == neutral_key(instance, host_key(), CVE) and len(finding.source_key) == 64
        assert finding.name == f"{CVE} on web01.corp.example" and finding.summary == "High"
        assert finding.first_detected_at.timestamp() == 1_700_000_000

    @pytest.mark.spec("req-tenable-neutral-2")
    def test_resolved_once_no_current_finding_names_it_in_a_complete_read(self, secrets, monkeypatch):
        console = Console()
        two_plugins_one_cve(console)
        run(monkeypatch, console)
        console.views["cumulative"] = [record(plugin="10863", port="80", cve=CVE)]
        run(monkeypatch, console)
        assert neutral_rows().get().status == "open"
        console.views["cumulative"] = []
        run(monkeypatch, console)
        assert neutral_rows().get().status == "resolved"
        console.views["cumulative"] = [record(cve=CVE)]
        run(monkeypatch, console)
        assert neutral_rows().get().status == "open"

    @pytest.mark.spec("req-tenable-neutral-2")
    def test_a_plugin_whose_cve_changed_resolves_the_old_neutral_finding(self, secrets, monkeypatch):
        """The finding is the same assertion; only its plugin's CVE moved (AI review on #25)."""
        other = "CVE-2026-0002"
        console = Console()
        console.views["cumulative"] = [record(cve=CVE)]
        run(monkeypatch, console)
        console.views["cumulative"] = [record(cve=other)]
        run(monkeypatch, console)
        statuses = {row.name.split(" ")[0]: row.status for row in neutral_rows()}
        assert statuses == {CVE: "resolved", other: "open"}

    @pytest.mark.spec("req-tenable-neutral-2")
    def test_an_unread_repository_changes_no_status(self, secrets, monkeypatch):
        console = Console()
        run(monkeypatch, console)
        console.views["cumulative"] = []
        console.failing = {"patched"}
        run(monkeypatch, console)
        assert set(neutral_rows().values_list("status", flat=True)) == {"open"}

    @pytest.mark.spec("req-tenable-neutral-2")
    def test_a_finding_outside_the_scope_keeps_its_neutral_finding_open(self, tmp_path, monkeypatch):
        write_envelope(tmp_path, envelope_payload("sc-one"))
        install_secrets(monkeypatch, tmp_path, collector_module)
        console = Console()
        two_plugins_one_cve(console)
        run(monkeypatch, console)
        write_envelope(tmp_path, envelope_payload("sc-one", scope={"ports": ["443"]}))
        console.views["cumulative"] = []
        run(monkeypatch, console)
        assert TenableFinding.objects.get(port="443").state == "resolved" and TenableFinding.objects.get(port="80").state == "current"
        assert neutral_rows().get().status == "open"

    @pytest.mark.spec("req-tenable-neutral-2")
    def test_a_mitigated_finding_resolves_its_neutral_finding_in_a_resolving_run(self, secrets, monkeypatch):
        console = Console()
        console.views["cumulative"] = [record(cve=CVE)]
        run(monkeypatch, console)
        console.views = {"cumulative": [], "patched": [record(cve=CVE)]}
        run(monkeypatch, console)
        assert neutral_rows().get().status == "resolved"

    @pytest.mark.spec("req-tenable-neutral-6")
    def test_no_tenable_dimension_on_the_neutral_finding(self, secrets, monkeypatch):
        console = Console()
        run(monkeypatch, console)
        for finding in neutral_rows():
            assert not [name for name in dimension_view(finding.entity) if name.startswith("tenable.")]

    def test_it_concerns_the_vulnerability_record(self, secrets, monkeypatch):
        console = Console()
        console.views["cumulative"] = [record(cve=CVE)]
        run(monkeypatch, console)
        (concerns,) = live("CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core")
        assert concerns.to_entity_id == ComplianceVulnerability.objects.get(vuln_id=CVE).entity_id
        assert concerns.from_entity_id == neutral_rows().get().entity_id and concerns.properties == {}


@pytest.mark.django_db(transaction=True)
class TestCarrier:
    @pytest.mark.spec("req-tenable-neutral-3")
    def test_the_host_carries_it_once_and_an_armed_run_retires_another_carrier(self, secrets, monkeypatch, isolate_collector_registry):
        console = Console()
        console.views["cumulative"] = [record(cve=CVE)]
        _run_collection(monkeypatch, console.adapter(), armed=True)
        _run_collection(monkeypatch, console.adapter(), armed=True)
        host = TenableObservedHost.objects.get()
        (carrier,) = live("CARRIES_COMPLIANCE_FINDING__compliance_core")
        assert carrier.from_entity_id == host.entity_id
        # Any node may carry a finding; the plugin node stands in for a carrier a later run no longer sends.
        create_edge(TenablePlugin.objects.get().entity, neutral_rows().get().entity, "CARRIES_COMPLIANCE_FINDING__compliance_core")
        assert live("CARRIES_COMPLIANCE_FINDING__compliance_core").count() == 2
        _run_collection(monkeypatch, console.adapter(), armed=True)
        (carrier,) = live("CARRIES_COMPLIANCE_FINDING__compliance_core")
        assert carrier.from_entity_id == host.entity_id

    @pytest.mark.spec("req-tenable-vulnerability-link-2")
    def test_a_cve_string_naming_one_id_twice_links_it_once(self, secrets, monkeypatch):
        # A repeated id once made two identical edges, and GRIFT refused the whole batch (duplicate_edge).
        console = Console()
        console.views["cumulative"] = [record(cve=f"{CVE},{CVE},CVE-2026-0002")]
        last = run(monkeypatch, console)
        assert last.conclusion != "failed"
        assert live("ABOUT_VULNERABILITY__tenable").count() == 2 and neutral_rows().count() == 2
        assert live("DETAILS_COMPLIANCE_FINDING__tenable").count() == 2


@pytest.mark.django_db
class TestVulnerabilityRecord:
    @pytest.mark.spec("req-tenable-neutral-4")
    @pytest.mark.spec("req-tenable-neutral-5")
    @pytest.mark.spec("req-tenable-vulnerability-link-1")
    def test_an_absent_record_is_created_with_the_exact_id_and_tenables_score(self, secrets, monkeypatch):
        console = Console()
        run(monkeypatch, console)
        records = {v.vuln_id: v for v in ComplianceVulnerability.objects.all()}
        assert set(records) == {"CVE-2026-0001", "CVE-2026-0002"}
        assert (records[CVE].cvss_score, records[CVE].cvss_version, records[CVE].cvss_source) == (7.5, "3", "NVD, as returned by Tenable")
        assert live("ABOUT_VULNERABILITY__tenable").count() == 2

    @pytest.mark.spec("req-tenable-neutral-4")
    @pytest.mark.spec("req-tenable-vulnerability-link-2")
    def test_an_id_over_128_characters_gets_no_record_edge_or_neutral_finding(self, secrets, monkeypatch):
        long_id = "CVE-" + "9" * 130
        console = Console()
        console.views["cumulative"] = [record(cve=f"{CVE},{long_id}")]
        done = run(monkeypatch, console)
        assert set(ComplianceVulnerability.objects.values_list("vuln_id", flat=True)) == {CVE}
        assert live("ABOUT_VULNERABILITY__tenable").count() == 1 and neutral_rows().count() == 1
        # Never dropped quietly (Q91a): the skip is warned and counted once.
        assert {"code": "FOREIGN_VALUE_TOO_LONG"} in done.warnings and done.counters["foreign_values_too_long"] == 1

    @pytest.mark.spec("req-tenable-response-contract-9")
    def test_a_vector_too_long_for_the_record_is_left_out_and_warned(self, secrets, monkeypatch):
        console = Console()
        console.plugins["19506"]["cvssV3Vector"] = "CVSS:3.1/" + "AV:N/" * 60
        console.views["cumulative"] = [record(cve=CVE)]
        done = run(monkeypatch, console)
        held = ComplianceVulnerability.objects.get(vuln_id=CVE)
        assert (held.cvss_score, held.cvss_vector) == (7.5, None)
        assert {"code": "FOREIGN_VALUE_TOO_LONG"} in done.warnings and done.counters["foreign_values_too_long"] == 1

    @pytest.mark.spec("req-tenable-neutral-5")
    def test_a_held_record_with_no_score_is_filled_and_keeps_its_other_fields(self, secrets, monkeypatch):
        assert create_node("compliance_core__compliance_vulnerability", {"vuln_id": CVE, "title": "Held title"}).success
        console = Console()
        console.plugins["19506"]["cvssV3Vector"] = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        console.views["cumulative"] = [record(cve=CVE)]
        run(monkeypatch, console)
        held = ComplianceVulnerability.objects.get(vuln_id=CVE)
        assert (held.title, held.cvss_score, held.cvss_version) == ("Held title", 7.5, "3.1")
        assert held.cvss_vector.startswith("CVSS:3.1/")

    @pytest.mark.spec("req-tenable-neutral-5")
    def test_a_scored_record_is_not_written(self, secrets, monkeypatch):
        assert create_node("compliance_core__compliance_vulnerability", {"vuln_id": CVE, "cvss_score": 9.1, "cvss_source": "the CNA"}).success
        console = Console()
        console.views["cumulative"] = [record(cve=CVE)]
        run(monkeypatch, console)
        held = ComplianceVulnerability.objects.get(vuln_id=CVE)
        assert (held.cvss_score, held.cvss_source) == (9.1, "the CNA")

    @pytest.mark.spec("req-tenable-neutral-5")
    def test_the_v2_score_fills_only_when_there_is_no_v3_score(self, secrets, monkeypatch):
        console = Console()
        console.plugins["19506"] = {"id": "19506", "type": "active", "baseScore": "5.0", "cvssVector": "AV:N/AC:L/Au:N/C:P/I:N/A:N"}
        console.views["cumulative"] = [record(cve=CVE)]
        run(monkeypatch, console)
        held = ComplianceVulnerability.objects.get(vuln_id=CVE)
        assert (held.cvss_score, held.cvss_version, held.cvss_vector) == (5.0, "2.0", "AV:N/AC:L/Au:N/C:P/I:N/A:N")

    @pytest.mark.spec("req-tenable-vulnerability-link-3")
    def test_no_case_fold_or_alias_is_applied(self, secrets, monkeypatch):
        console = Console()
        console.views["cumulative"] = [record(cve="cve-2026-0003")]
        run(monkeypatch, console)
        assert set(ComplianceVulnerability.objects.values_list("vuln_id", flat=True)) == {"cve-2026-0003"}

    @pytest.mark.spec("req-tenable-vulnerability-link-4")
    def test_vulnerability_edges_scale_with_plugins_not_hosts(self, secrets, monkeypatch):
        console = Console()
        console.views["cumulative"] = [record(ip=f"10.0.0.{n}", dnsName=f"web{n}.corp.example") for n in range(1, 6)]
        run(monkeypatch, console)
        assert TenableFinding.objects.count() == 5 and live("ABOUT_VULNERABILITY__tenable").count() == 2
        finding_entities = set(TenableFinding.objects.values_list("entity_id", flat=True))
        assert not Edge.objects.filter(edge_type="ABOUT_VULNERABILITY__tenable", from_entity_id__in=finding_entities).exists()


@pytest.mark.django_db
class TestComplianceResults:
    def compliance_console(self):
        console = Console()
        console.plugins["1000001"] = {"id": "1000001", "name": "1.1.1 cramfs", "type": "compliance"}
        console.plugins["1000002"] = {"id": "1000002", "name": "1.1.2 freevxfs", "type": "compliance"}
        console.views["cumulative"] = [record(), record(plugin="1000001", port="0", cve=None, pluginText=CHECK), record(plugin="1000002", port="0", cve=None, pluginText=CHECK)]
        return console

    @pytest.fixture(autouse=True)
    def compliance_routes(self, monkeypatch):
        original = Console.adapter

        def adapter(console):
            built = original(console)
            plugin_route = built.routes[("GET", "/rest/plugin/19506")]
            for pid in ("1000001", "1000002"):
                built.routes[("GET", f"/rest/plugin/{pid}")] = plugin_route
            return built

        monkeypatch.setattr(Console, "adapter", adapter)

    @pytest.mark.spec("req-tenable-compliance-results-1")
    @pytest.mark.spec("req-tenable-compliance-results-3")
    def test_a_compliance_plugin_result_is_its_own_type_one_node_per_check(self, secrets, monkeypatch):
        last = run(monkeypatch, self.compliance_console())
        assert TenableFinding.objects.get().plugin_id == "19506"
        rows = TenableComplianceResult.objects.order_by("plugin_id")
        assert [r.plugin_id for r in rows] == ["1000001", "1000002"] and len({r.assertion_key for r in rows}) == 2
        assert all(s["status"] == "complete" for s in last.scopes.values())
        assert live("ABOUT_HOST__tenable").count() == 3 and live("ABOUT_PLUGIN__tenable").count() == 3

    @pytest.mark.spec("req-tenable-compliance-results-2")
    def test_the_cm_elements_are_stored_as_written_and_absent_ones_are_null(self, secrets, monkeypatch):
        run(monkeypatch, self.compliance_console())
        row = TenableComplianceResult.objects.get(plugin_id="1000001")
        assert (row.cm_result, row.cm_actual_value, row.cm_audit_file) == ("FAILED", "install /bin/false &amp; more", "CIS_Linux_v2.0.0_L1.audit")
        assert row.cm_benchmark_name is None and row.cm_error is None and row.plugin_text == CHECK
        assert (row.parse_state, row.parser_version, row.state) == ("parsed", compliance_parser.PARSER_VERSION, "current")

    @pytest.mark.spec("req-tenable-compliance-results-2")
    def test_output_with_no_element_is_a_parser_failure_not_a_pass(self, secrets, monkeypatch):
        console = self.compliance_console()
        console.views["cumulative"][1]["pluginText"] = "<plugin_output>nothing structured</plugin_output>"
        run(monkeypatch, console)
        row = TenableComplianceResult.objects.get(plugin_id="1000001")
        assert row.parse_state == "parser_failed" and row.cm_result is None

    @pytest.mark.spec("req-tenable-findings-10")
    def test_a_check_whose_output_was_cut_is_a_parser_failure(self, secrets, monkeypatch):
        from tap_plugin.tenable.collectors.tenable_collector import results as results_module

        monkeypatch.setattr(results_module, "FREE_TEXT_CEILING_BYTES", len(CHECK.encode()) - 20)
        run(monkeypatch, self.compliance_console())
        row = TenableComplianceResult.objects.get(plugin_id="1000001")
        assert (row.parse_state, row.cm_result, row.truncated_fields) == ("parser_failed", None, ["plugin_text"])

    @pytest.mark.spec("req-tenable-compliance-results-4")
    def test_no_compliance_result_is_linked_to_compliance_core(self, secrets, monkeypatch):
        run(monkeypatch, self.compliance_console())
        results = set(TenableComplianceResult.objects.values_list("entity_id", flat=True))
        assert not Edge.objects.filter(from_entity_id__in=results).exclude(edge_type__in=["ABOUT_PLUGIN__tenable", "ABOUT_HOST__tenable", "LAST_SEEN_IN_RUN__tenable"]).exists()
        assert not Edge.objects.filter(to_entity_id__in=results).exists()
        assert neutral_rows().count() == 2  # the one vulnerability finding's two CVEs, nothing from the checks

    def test_a_check_no_longer_reported_resolves_like_a_finding(self, secrets, monkeypatch):
        console = self.compliance_console()
        run(monkeypatch, console)
        console.views["cumulative"] = console.views["cumulative"][:2]
        run(monkeypatch, console)
        row = TenableComplianceResult.objects.get(plugin_id="1000002")
        assert (row.state, row.resolution_source) == ("resolved", "not_reported")


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-neutral-3")
def test_a_run_that_is_not_resolving_sends_no_carrier_claim(tmp_path, monkeypatch):
    """An incremental run may miss another plugin's package link for the same (host, CVE) pair, so it claims nothing
    (AI review on tenable-tap#25); the neutral finding and its carrier edge are still written."""
    from tap_plugin.tenable.collectors.tenable_collector import collector as collector_module, neutral as neutral_module

    sent = []
    real = neutral_module.emit

    def spy(*args, claims, **kwargs):
        sent.append(claims)
        return real(*args, claims=claims, **kwargs)

    monkeypatch.setattr(neutral_module, "emit", spy)
    write_envelope(tmp_path, envelope_payload("sc-one", scope={"min_severity": 2}))
    install_secrets(monkeypatch, tmp_path, collector_module)
    console = Console()
    console.views["cumulative"] = [record(cve=CVE)]
    run(monkeypatch, console)
    assert sent == [False] and neutral_rows().get().status == "open"
    assert live("CARRIES_COMPLIANCE_FINDING__compliance_core").count() == 1


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-response-contract-8")
def test_a_cut_on_a_compliance_result_is_warned_as_a_compliance_result(secrets, monkeypatch):
    # AI review on #42, round 3: the warning names the type the record became, not the finding type it started as.
    from tap_plugin.tenable.tests.fakes import sealed

    console = Console()
    console.plugins["1000001"] = {"id": "1000001", "name": "1.1.1 cramfs", "type": "compliance"}
    from tap_plugin.tenable.collectors.tenable_collector.inventory import key_max

    console.views["cumulative"] = [record(plugin="1000001", port="4" * (key_max() + 6), cve=None, pluginText=CHECK)]
    last = run(monkeypatch, console)
    result = TenableComplianceResult.objects.get()
    assert result.truncated_fields == ["port"]
    warned = [d["message_data"] for d in sealed(last.collector).report["diagnostics"]["warn"]["entries"] if d["message_code"] == "KEY_VALUE_CUT"]
    assert [(w["entity_type"], w["field"]) for w in warned] == [(TenableComplianceResult.ENTITY_TYPE, "port")]

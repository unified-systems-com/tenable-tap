"""The observation command: read one instance through the allowlist and record shapes, never values (req-tenable-observe-*)."""

import contextlib
import io
import json
import re
import stat
from pathlib import Path

import pytest

from tap_plugin.tenable import observe
from tap_plugin.tenable.credential import settings_from
from tap_plugin.tenable.tests.fakes import (
    ACCESS,
    ADMIN_ACCESS,
    ADMIN_SECRET,
    SECRET,
    FakeAdapter,
    admin_payload,
    envelope_payload,
    no_sleep,
    ok,
    raw,
    settings_for,
    write_envelope,
)
from tap_plugin.tenable.transport import ALLOWLIST

SPEC = Path(observe.__file__).resolve().parents[2] / "specs" / "spec-tenable-v0.md"

# Instance data that must never reach the report: a host, an address, an asset name.
HOST, IP, ASSET = "web01.corp.example", "10.20.30.40", "Crown Jewels"
UNIQ = "repositoryID,ip,dnsName"
FILTERS_MSG = "Invalid filter 'tapProbeUnknownFilter'. valid filters: repositoryIDs, pluginID, port, protocol, severity, familyID, exploitAvailable, cveID, asset, recastRiskStatus, lastSeen, wasVuln"



def observe_main(argv, **kwargs):
    """``observe.main`` with the run configuration's settings for the observed key written to a file and passed,
    as an operator does (req-tenable-run-configuration); a test that passes ``--settings`` itself is left alone."""
    if "--key" in argv and "--settings" not in argv:
        path = Path(kwargs["secrets"]) / "settings.json"
        path.write_text(json.dumps(settings_for(argv[argv.index("--key") + 1])), encoding="utf-8")
        argv = [*argv, "--settings", str(path)]
        # The settings file must sit under home or the current directory, so run from where it was written.
        with contextlib.chdir(path.parent):
            return observe.main(argv, **kwargs)
    return observe.main(argv, **kwargs)

def finding(plugin="19506", **over):
    base = {
        "pluginID": plugin,
        "port": "443",
        "ip": IP,
        "dnsName": HOST,
        "hostUniqueness": UNIQ,
        "hostUUID": "",
        "repository": {"id": "1"},
        "lastMitigated": "0",
        "vulnUUID": "u",
        "vulnUniqueness": "repositoryID,ip,port,protocol,pluginID",
        "cve": "CVE-2026-0001",
        # A plugin echoing what it was sent: the key must be replaced before any body is saved.
        "pluginText": f"<plugin_output>header accessKey={ACCESS}; secretKey={SECRET}</plugin_output>",
    }
    base.update(over)
    return base


def analysis(sent):
    query = sent.body["query"]
    names = {f["filterName"] for f in query["filters"]}
    if "tapProbeUnknownFilter" in names:
        return raw(403, json.dumps({"error_code": 146, "error_msg": FILTERS_MSG}))
    tool = query["tool"]
    asked = {f["filterName"]: f["value"] for f in query["filters"]}.get("ip")
    if tool == "vulndetails" and asked is not None:
        # Security Center answers only the forms it documents, for the one address the fake holds.
        return ok({"results": [finding(), finding("10863")]}) if asked in (f"{IP}/32", f"{IP}-{IP}") else ok({"results": []})
    if tool == "vulndetails":
        return ok({"totalRecords": "2", "returnedRecords": 2, "results": [finding(), finding("10863")]})
    if tool == "sumid":
        return ok({"results": [{"pluginID": "10863", "total": "4"}, {"pluginID": "19506", "total": "90"}, {"pluginID": "1", "total": "x"}]})
    if tool == "sumip":
        return ok({"results": [{"ip": IP, "dnsName": HOST, "lastAuthRun": "1", "lastUnauthRun": "2", "osCPE": "cpe:/o:x"}]})
    return ok({"results": [{"name": ASSET}]})


def instance(over=None):
    routes = {
        ("POST", "/rest/analysis"): analysis,
        ("GET", "/rest/status"): [ok({"jobd": "Running"})],
        ("GET", "/rest/currentUser"): [ok({"id": "7", "role": {"id": "3"}, "group": {"id": "2"}, "organization": {"id": "1"}})],
        ("GET", "/rest/currentOrganization"): [ok({"id": "1", "zones": [{"id": "4"}]})],
        ("GET", "/rest/feed"): [ok({"active": {"updateTime": "1"}, "passive": {"updateTime": "1"}})],
        ("GET", "/rest/repository"): [
            ok(
                [
                    {"id": "1", "name": ASSET, "dataFormat": "IPv4", "activeVulnsLifetime": "1", "passiveVulnsLifetime": "1", "complianceVulnsLifetime": "1", "mitigatedVulnsLifetime": "1"},
                    {"id": "3", "name": "Phones", "dataFormat": "mobile"},
                ]
            )
        ],
        ("GET", "/rest/plugin"): [ok([{"id": "19506", "name": "Nessus Scan Information"}])],
        ("GET", "/rest/plugin/19506"): [ok({"id": "19506", "checkType": "remote"})],
        ("GET", "/rest/pluginFamily"): [ok([{"id": "1", "name": "General"}])],
        ("GET", "/rest/scanResult"): [ok({"usable": [{"id": "55", "importStatus": "Finished", "finishTime": "100", "name": ASSET}]})],
        ("GET", "/rest/scanResult/55"): [ok({"id": "55", "progress": {"scanners": [{"id": "9"}]}})],
        ("GET", "/rest/acceptRiskRule"): [ok([])],
        ("GET", "/rest/recastRiskRule"): [ok([])],
        ("GET", "/rest/asset"): [ok({"usable": [{"id": "1", "name": ASSET}]})],
        ("GET", "/rest/scanner"): [ok([{"id": "9", "name": HOST}])],
        ("GET", "/rest/passivescanner"): [ok([])],
        ("GET", "/rest/zone"): [ok([{"id": "4", "name": "DMZ", "ipList": IP}])],
        ("GET", "/rest/organization"): [ok([{"id": "1", "zones": []}])],
    }
    routes.update(over or {})
    return FakeAdapter(routes=routes)


@pytest.fixture
def secrets(tmp_path):
    root = tmp_path / "secrets"
    root.mkdir()
    write_envelope(root, envelope_payload("sc-one"))
    write_envelope(root, admin_payload())
    return root


@pytest.fixture
def home(tmp_path):
    out = tmp_path / "home"
    out.mkdir()
    return out


def observe_run(secrets, home, adapter, *flags):
    stdout = io.StringIO()
    code = observe_main(["--key", "sc-one", *flags], stdout=stdout, out_root=home, secrets=secrets, transport=adapter, sleep=no_sleep())
    assert code == 0
    run_dir = next((home / observe.RECORDINGS_DIRNAME).iterdir())
    return stdout.getvalue(), run_dir


class Refuses:
    """A transport that fails the test if anything is sent."""

    def send(self, *args, **kwargs):
        raise AssertionError("a request was sent")

    def close(self):
        pass


@pytest.mark.spec("req-tenable-observe-1")
def test_every_request_is_an_allowlisted_operation(secrets, home):
    adapter = instance()
    observe_run(secrets, home, adapter)
    patterns = {(op.method, re.compile("^" + op.path.replace("{id}", "[0-9]+") + "$")) for op in ALLOWLIST}
    for sent in adapter.sent:
        assert any(sent.method == m and p.match(sent.path) for m, p in patterns), f"{sent.method} {sent.path}"


@pytest.mark.spec("req-tenable-observe-2")
def test_recordings_are_owner_only_and_never_inside_a_repository(secrets, home, tmp_path):
    _, run_dir = observe_run(secrets, home, instance(), "--record-bodies")
    assert stat.S_IMODE(run_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(run_dir.parent.stat().st_mode) == 0o700
    assert all(stat.S_IMODE(f.stat().st_mode) == 0o600 for f in run_dir.iterdir())
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    with pytest.raises(SystemExit, match="git repository"):
        observe_main(["--key", "sc-one"], stdout=io.StringIO(), out_root=repo, secrets=secrets, transport=instance(), sleep=no_sleep())


def test_the_settings_file_must_be_a_regular_file_and_not_a_link(secrets, home, tmp_path, monkeypatch):
    real = tmp_path / "settings.json"
    real.write_text(json.dumps(settings_for("sc-one")), encoding="utf-8")
    link = tmp_path / "settings-link.json"
    link.symlink_to(real)
    monkeypatch.chdir(tmp_path)
    for bad in (link, tmp_path, tmp_path / "missing.json", Path("/etc/hostname")):
        stdout = io.StringIO()
        code = observe.main(["--key", "sc-one", "--settings", str(bad)], stdout=stdout, out_root=home, secrets=secrets, transport=Refuses(), sleep=no_sleep())
        assert code == 2 and "regular file" in stdout.getvalue()


def test_a_bare_repository_is_refused_too(secrets, tmp_path):
    """A bare repository has no .git entry; it is still a repository (AI review on PR 7, round 4)."""
    import subprocess

    bare = tmp_path / "recordings.git"
    subprocess.run(["git", "init", "--bare", "-q", str(bare)], check=True)
    assert observe._inside_repository(bare) and observe._inside_repository(bare / "tenable-observations")
    with pytest.raises(SystemExit, match="git repository"):
        observe_main(["--key", "sc-one"], stdout=io.StringIO(), out_root=bare, secrets=secrets, transport=instance(), sleep=no_sleep())
    assert not observe._inside_repository(tmp_path / "plain")


@pytest.mark.spec("req-tenable-observe-3")
def test_the_report_and_shapes_hold_no_key_body_host_or_asset(secrets, home):
    report, run_dir = observe_run(secrets, home, instance())
    shapes = (run_dir / "shapes.json").read_text()
    assert [f.name for f in run_dir.iterdir()] == ["shapes.json"]
    for text in (report, shapes):
        for value in (ACCESS, SECRET, ADMIN_ACCESS, ADMIN_SECRET, HOST, IP, ASSET, "plugin_output", "Nessus Scan Information"):
            assert value not in text, value
    assert "sc.example" not in report


@pytest.mark.spec("req-tenable-observe-3")
def test_text_from_the_instance_is_stripped_of_control_characters(secrets, home):
    adapter = instance({("GET", "/rest/system"): [ok({"version": "6.4.0\x1b[2J\x07"})]})
    report, _ = observe_run(secrets, home, adapter)
    assert "\x1b" not in report and "\x07" not in report


@pytest.mark.spec("req-tenable-observe-4")
def test_a_step_that_cannot_run_is_not_read_with_its_reason(secrets, home):
    refused = raw(403, json.dumps({"error_code": 403, "error_msg": "forbidden"}))
    adapter = instance({("GET", "/rest/scanResult"): [refused]})
    report, run_dir = observe_run(secrets, home, adapter)
    assert re.search(r"scan_result_list\s+not read: refused", report)
    assert re.search(r"scan_result\s+not read: no finished scan result", report)
    ledger = {e["id"]: e for e in json.loads((run_dir / "shapes.json").read_text())["ledger"]}
    assert ledger["individual-view"]["verdict"] == observe.NOT_REACHED and ledger["individual-view"]["note"]


@pytest.mark.spec("req-tenable-observe-5")
@pytest.mark.parametrize("flags", [["--list"], ["--key", "sc-one", "--dry-run"]])
def test_dry_run_and_list_send_nothing(secrets, home, flags):
    stdout = io.StringIO()
    assert observe_main(flags, stdout=stdout, out_root=home, secrets=secrets, transport=Refuses(), sleep=no_sleep()) == 0
    assert not (home / observe.RECORDINGS_DIRNAME).exists()
    assert "sc.example" not in stdout.getvalue() and "sc-one" in stdout.getvalue()


@pytest.mark.spec("req-tenable-observe-6")
def test_plugins_are_ranked_by_result_count(secrets, home):
    report, _ = observe_run(secrets, home, instance())
    section = report.split("Plugins by result count (top 25)\n", 1)[1].split("\n\n", 1)[0]
    assert [line.split() for line in section.splitlines()] == [["19506", "90"], ["10863", "4"]]


@pytest.mark.spec("req-tenable-observe-7")
def test_bodies_are_saved_only_when_asked_with_the_path_and_a_reminder(secrets, home):
    report, run_dir = observe_run(secrets, home, instance(), "--record-bodies")
    bodies = [f for f in run_dir.iterdir() if f.name != "shapes.json"]
    assert bodies and str(run_dir) in report and "delete them when done" in report


@pytest.mark.spec("req-tenable-observe-8")
def test_an_echoed_key_is_replaced_before_saving_and_counted(secrets, home):
    report, run_dir = observe_run(secrets, home, instance(), "--record-bodies")
    saved = "".join(f.read_text() for f in run_dir.iterdir())
    assert ACCESS not in saved and SECRET not in saved
    assert HOST in saved, "bodies are raw apart from the keys"
    count = int(re.search(r"\((\d+) key replacements\)", report).group(1))
    assert count > 0


@pytest.mark.spec("req-tenable-observe-9")
def test_every_allowlisted_operation_is_reached_by_a_step(secrets, home):
    report, _ = observe_run(secrets, home, instance())
    section = report.split("Operations\n", 1)[1].split("\n\n", 1)[0]
    listed = {line.split()[0]: line.split(None, 1)[1] for line in section.splitlines()}
    assert set(listed) == {op.name for op in ALLOWLIST}
    unreached = {name for name, status in listed.items() if "no step reached it" in status}
    assert not unreached, f"the allowlist has operations no step reads: {unreached}"


@pytest.mark.spec("req-tenable-observe-9")
def test_without_an_admin_envelope_the_admin_read_says_why(tmp_path, home):
    root = tmp_path / "only-main"
    root.mkdir()
    write_envelope(root, envelope_payload("sc-one"))
    report, _ = observe_run(root, home, instance())
    assert re.search(r"organization_list\s+not read: no administrator envelope", report)


@pytest.mark.spec("req-tenable-observe-10")
def test_the_ledger_names_every_assumption_and_each_gets_a_verdict(secrets, home):
    entries = json.loads(observe.LEDGER_PATH.read_text())["assumptions"]
    ids = [e["id"] for e in entries]
    assert len(ids) == len(set(ids)) and all(e["acid"].startswith("req-tenable-") and e["claim"] for e in entries)
    if SPEC.exists():
        spec = SPEC.read_text()
        assert all(e["acid"] in spec for e in entries), [e["acid"] for e in entries if e["acid"] not in spec]
    report, run_dir = observe_run(secrets, home, instance())
    ledger = json.loads((run_dir / "shapes.json").read_text())["ledger"]
    assert [e["id"] for e in ledger] == ids
    assert {e["verdict"] for e in ledger} <= {observe.SETTLED, observe.CONTRADICTED, observe.NOT_REACHED}
    verdicts = {e["id"]: e["verdict"] for e in ledger}
    assert verdicts["valid-filter-names"] == observe.SETTLED
    assert verdicts["host-uniqueness"] == observe.SETTLED
    assert verdicts["accepted-default"] == observe.NOT_REACHED
    assert verdicts["ip-filter-cidr"] == observe.SETTLED and verdicts["ip-filter-range"] == observe.SETTLED
    for entry in ledger:
        assert entry["id"] in report


@pytest.mark.spec("req-tenable-observe-3")
def test_a_key_echoed_into_printed_or_shaped_text_is_replaced(secrets, home):
    """A compromised or careless instance can echo a key into a version, a field value or a field name."""
    # The hostUniqueness value is printed cut to 60 characters; the key straddles the cut.
    straddling = "repositoryID," + "x" * 40 + ACCESS

    def echoing(sent):
        if sent.body["query"]["tool"] == "vulndetails":
            return ok({"totalRecords": "1", "results": [finding(hostUniqueness=straddling)]})
        return analysis(sent)

    adapter = instance(
        {
            ("GET", "/rest/system"): [ok({"version": "6.4.0"}), ok({"version": f"6.4.0 {SECRET}"})],
            ("GET", "/rest/feed"): [ok({"active": {"updateTime": "1"}, "passive": {"updateTime": "1"}, ADMIN_SECRET: {"updateTime": "1"}})],
            ("POST", "/rest/analysis"): echoing,
        }
    )
    report, run_dir = observe_run(secrets, home, adapter)
    shapes = (run_dir / "shapes.json").read_text()
    for text in (report, shapes):
        for key in (ACCESS, SECRET, ADMIN_SECRET):
            assert key not in text and key[:8] not in text, key


@pytest.mark.spec("req-tenable-observe-4")
def test_the_probes_own_reads_are_recorded_like_every_other_step(secrets, home):
    _, run_dir = observe_run(secrets, home, instance(), "--record-bodies")
    responses = json.loads((run_dir / "shapes.json").read_text())["responses"]
    probe_steps = [r["step"] for r in responses.values() if r["step"].startswith("probe ")]
    assert probe_steps == ["probe system", "probe status", "probe current_user", "probe current_organization", "probe feed", "probe repository_list"]
    assert any(f.name.endswith("probe-repository-list.json") for f in run_dir.iterdir())


@pytest.mark.spec("req-tenable-observe-4")
def test_a_refused_probe_read_is_recorded_as_failed_not_absent(secrets, home):
    refused = raw(403, json.dumps({"error_code": 403, "error_msg": "forbidden"}))
    _, run_dir = observe_run(secrets, home, instance({("GET", "/rest/feed"): [refused]}))
    responses = json.loads((run_dir / "shapes.json").read_text())["responses"]
    feed = [r for r in responses.values() if r["step"] == "probe feed"]
    assert feed and feed[0]["status"] == 403 and feed[0]["failed"]


@pytest.mark.spec("req-tenable-observe-8")
def test_a_key_spelled_with_json_escapes_is_replaced_in_saved_bodies(secrets, home):
    escaped = "".join(f"\\u{ord(ch):04x}" for ch in ACCESS)
    body = '{"type": "regular", "error_code": 0, "error_msg": "", "warnings": [], "timestamp": 0, "response": {"jobd": "' + escaped + '"}}'
    _, run_dir = observe_run(secrets, home, instance({("GET", "/rest/status"): [raw(200, body)]}), "--record-bodies")
    for path in run_dir.iterdir():
        assert ACCESS not in json.dumps(json.loads(path.read_text()), ensure_ascii=False), path.name


@pytest.mark.spec("req-tenable-observe-2")
def test_a_symlink_cannot_lead_recordings_into_a_repository(secrets, tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "inside").mkdir()
    linked_base = tmp_path / "home-a"
    linked_base.mkdir()
    (linked_base / observe.RECORDINGS_DIRNAME).symlink_to(repo / "inside")
    linked_root = tmp_path / "home-b"
    linked_root.symlink_to(repo / "inside")
    for home, reason in ((linked_base, "symbolic link"), (linked_root, "symbolic link")):
        with pytest.raises(SystemExit, match=reason):
            observe_main(["--key", "sc-one"], stdout=io.StringIO(), out_root=home, secrets=secrets, transport=instance(), sleep=no_sleep())
    assert list((repo / "inside").iterdir()) == []


@pytest.mark.spec("req-tenable-observe-1")
def test_every_query_carries_the_envelopes_scope_filters(tmp_path, home):
    root = tmp_path / "scoped"
    root.mkdir()
    write_envelope(root, envelope_payload("sc-one", scope={"repository_ids": ["1"], "min_severity": 2, "exclude_plugin_ids": ["10"]}))
    two = ok([{"id": "1", "name": "a", "dataFormat": "IPv4"}, {"id": "2", "name": "b", "dataFormat": "IPv4"}])
    adapter = instance({("GET", "/rest/repository"): [two]})
    report, _ = observe_run(root, home, adapter)
    queries = [s.body["query"]["filters"] for s in adapter.sent if s.path == "/rest/analysis"]
    assert queries
    for filters in queries:
        repos = [f["value"] for f in filters if f["filterName"] == "repositoryIDs"]
        assert repos == ["1"], filters
        assert {"filterName": "severity", "operator": "=", "value": "2,3,4"} in filters, filters
    assert re.search(r"findings repo 2\s+analysis\s+not read", report)
    assert "applied by the collector, not by this command: exclude_plugin_ids" in report


@pytest.mark.spec("req-tenable-scope-5")
def test_a_scope_that_cannot_be_applied_sends_nothing(tmp_path, home):
    root = tmp_path / "bad"
    root.mkdir()
    write_envelope(root, envelope_payload("sc-one", scope={"protocols": ["sctp"]}))
    with pytest.raises(SystemExit, match="protocols"):
        observe_main(["--key", "sc-one"], stdout=io.StringIO(), out_root=home, secrets=root, transport=Refuses(), sleep=no_sleep())


class _NoAnalysis:
    """A client stand-in that fails the test if a query is sent."""

    def analysis(self, body):
        raise AssertionError("a query was sent")


@pytest.mark.spec("req-tenable-observe-1")
def test_a_query_that_names_a_repository_outside_the_scope_is_not_sent(tmp_path):
    root = tmp_path / "scoped"
    root.mkdir()
    write_envelope(root, envelope_payload("sc-one", scope={"repository_ids": ["1"]}))
    credential = observe.discover(root)[0][0].with_settings(settings_from(settings_for("sc-one")))
    ctx = observe.Context(credential, _NoAnalysis(), None, None, False)
    body = {"query": {"filters": [observe.repo_filter("1,2")]}}
    reply, failure = observe.query(ctx, "probe outside", body)
    assert reply is None and failure is not None
    assert "outside the envelope" in ctx.lines[-1].note


@pytest.mark.spec("req-tenable-observe-2")
def test_a_symlinked_recordings_root_is_refused(tmp_path):
    root = tmp_path / "secrets-for-link"
    root.mkdir()
    write_envelope(root, envelope_payload("sc-one"))
    credential = observe.discover(root)[0][0]
    target = tmp_path / "elsewhere"
    target.mkdir()
    link = tmp_path / "root-link"
    link.symlink_to(target)
    with pytest.raises(SystemExit, match="symbolic link"):
        observe._out_dir(credential, link)
    assert list(target.iterdir()) == []


@pytest.mark.spec("req-tenable-observe-1")
def test_an_unapplied_scope_is_warned_before_any_request_and_refuses_recorded_bodies(tmp_path, home):
    """exclude_plugin_ids has no filter, so a body could hold what the scope excludes (AI review on PR 7)."""
    root = tmp_path / "scoped"
    root.mkdir()
    write_envelope(root, envelope_payload("sc-one", scope={"plugin_ids": ["19506"], "exclude_plugin_ids": ["10"], "max_records": 5}))
    stdout = io.StringIO()
    code = observe_main(["--key", "sc-one", "--record-bodies"], stdout=stdout, out_root=home, secrets=root, transport=Refuses(), sleep=no_sleep())
    assert code == 2
    # plugin_ids is a filter and max_records a safety bound, so only exclude_plugin_ids is named.
    assert "scope options not applied by this command: exclude_plugin_ids\n" in stdout.getvalue()
    assert not (home / observe.RECORDINGS_DIRNAME).exists() or not any((home / observe.RECORDINGS_DIRNAME).iterdir())
    report, _ = observe_run(root, home, instance())
    assert report.index("scope options not applied") < report.index("Tenable observation of")


@pytest.mark.spec("req-tenable-observe-3")
def test_instance_text_in_key_positions_is_never_printed_or_shaped(secrets, home):
    """A host, an address or an asset name placed where a field name goes is counted, never kept."""

    def keyed(sent):
        if sent.body["query"]["tool"] == "vulndetails":
            return ok({"totalRecords": "1", "results": [finding(**{IP: "x", "hostUniqueness": f"repositoryID,{HOST}"})]})
        return analysis(sent)

    adapter = instance(
        {
            ("GET", "/rest/system"): [ok({"version": "6.4.0"}), ok({"version": f"6.4.0 {HOST}"})],
            ("GET", "/rest/feed"): [ok({"active": {"updateTime": "1"}, HOST: {}})],
            ("GET", "/rest/repository"): [ok([{"id": "1", "name": ASSET, "dataFormat": "IPv4", ASSET: 1}])],
            ("GET", "/rest/zone"): [ok({IP: {"name": "x"}})],
            ("POST", "/rest/analysis"): keyed,
        }
    )
    report, run_dir = observe_run(secrets, home, adapter)
    shapes = (run_dir / "shapes.json").read_text()
    for text in (report, shapes):
        for value in (HOST, IP, ASSET):
            assert value not in text, value
    assert observe.OTHER_KEYS in shapes and "version 6.4.0.0 " in report


@pytest.mark.spec("req-tenable-probe-3")
def test_a_repository_id_that_is_not_a_number_ends_the_probe(secrets, home):
    adapter = instance({("GET", "/rest/repository"): [ok([{"id": HOST, "dataFormat": "IPv4"}])]})
    report, _ = observe_run(secrets, home, adapter)
    assert HOST not in report and "numeric id" in report


@pytest.mark.spec("req-tenable-observe-3")
def test_a_dotless_name_in_an_instance_chosen_position_is_never_printed(secrets, home):
    """A field-name test cannot tell a short host name from a column name, so the report goes by known lists."""
    name = "server01"

    def keyed(sent):
        if sent.body["query"]["tool"] == "vulndetails":
            return ok({"totalRecords": "1", "results": [finding(hostUniqueness=f"repositoryID,{name}")]})
        return analysis(sent)

    adapter = instance(
        {
            ("GET", "/rest/feed"): [ok({"active": {"updateTime": "1"}, name: {}})],
            ("POST", "/rest/analysis"): keyed,
        }
    )
    report, _ = observe_run(secrets, home, adapter)
    assert name not in report
    below = instance({("GET", "/rest/system"): [ok({"version": "6.4.0"}), ok({"version": f"5.12.0 {name}"})]})
    report, _ = observe_run(secrets, home, below)
    assert name not in report and "5.12.0.0 is below" in report


@pytest.mark.spec("req-tenable-observe-2")
def test_two_runs_in_one_second_get_separate_directories(secrets, home, monkeypatch):
    class Frozen:
        @staticmethod
        def now(tz=None):
            from datetime import datetime as real

            return real(2026, 11, 13, 5, 0, 0, tzinfo=tz)

    monkeypatch.setattr(observe, "datetime", Frozen)
    for _ in range(2):
        observe_main(["--key", "sc-one"], stdout=io.StringIO(), out_root=home, secrets=secrets, transport=instance(), sleep=no_sleep())
    assert sorted(p.name for p in (home / observe.RECORDINGS_DIRNAME).iterdir()) == ["sc-one-20261113T050000Z", "sc-one-20261113T050000Z-2"]


@pytest.mark.spec("req-tenable-scope-10")
def test_an_ip_filter_that_returns_other_addresses_is_contradicted_and_the_address_is_never_printed(secrets, home):
    adapter = instance()
    original = adapter.routes[("POST", "/rest/analysis")]

    def loose(sent):
        names = {f["filterName"] for f in sent.body["query"]["filters"]}
        if "ip" in names:
            return ok({"results": [finding(), finding(ip="10.99.99.99")]})
        return original(sent)

    adapter.routes[("POST", "/rest/analysis")] = loose
    report, run_dir = observe_run(secrets, home, adapter)
    verdicts = {e["id"]: e["verdict"] for e in json.loads((run_dir / "shapes.json").read_text())["ledger"]}
    assert verdicts["ip-filter-cidr"] == observe.CONTRADICTED and verdicts["ip-filter-range"] == observe.CONTRADICTED
    assert IP not in report and "10.99.99.99" not in report


@pytest.mark.spec("req-tenable-scope-10")
@pytest.mark.parametrize(
    ("answer", "verdict", "baseline"),
    [
        ([finding()], observe.CONTRADICTED, None),  # drops a result the unfiltered page holds for the address
        ([finding(ip="10.020.030.040"), finding("10863")], observe.CONTRADICTED, None),  # not an address at all
        ([finding(), finding("10863")], observe.SETTLED, None),
        # Same plugin, port and protocol in two repositories: both are expected back.
        ([finding(), finding("10863")], observe.CONTRADICTED, [finding(), finding("10863"), finding(repository={"id": "2", "name": "b"})]),
        ([finding(), finding("10863"), finding(repository={"id": "2", "name": "b"})], observe.SETTLED, [finding(), finding("10863"), finding(repository={"id": "2", "name": "b"})]),
    ],
)
def test_an_ip_filter_must_return_every_result_for_the_address(secrets, home, answer, verdict, baseline):
    adapter = instance()
    original = adapter.routes[("POST", "/rest/analysis")]

    def answering(sent):
        query = sent.body["query"]
        if "ip" in {f["filterName"] for f in query["filters"]}:
            return ok({"results": answer})
        if baseline is not None and query["tool"] == "vulndetails":
            return ok({"results": baseline})
        return original(sent)

    adapter.routes[("POST", "/rest/analysis")] = answering
    _report, run_dir = observe_run(secrets, home, adapter)
    verdicts = {e["id"]: e["verdict"] for e in json.loads((run_dir / "shapes.json").read_text())["ledger"]}
    assert verdicts["ip-filter-cidr"] == verdict and verdicts["ip-filter-range"] == verdict


def test_an_address_spelled_another_way_is_the_same_address():
    assert observe._ip({"ip": "2001:0DB8:0:0:0:0:0:1"}) == observe._ip({"ip": "2001:db8::1"})




OTHER_IP = "10.0.0.99"
THIRD_IP = "10.0.0.98"
BOTH = f"{IP}/32,{OTHER_IP}-{OTHER_IP}"


def _page(records, total=True):
    return ok({**({"totalRecords": str(len(records))} if total is True else {} if total is None else {"totalRecords": str(total)}), "results": records})


def _console(baseline, *, listed=None, excluded=None):
    """A console that answers each ip form correctly from ``baseline``, unless a list or != answer is given."""
    adapter = instance()
    original = adapter.routes[("POST", "/rest/analysis")]
    sent = []

    def answering(request):
        query = request.body["query"]
        ip = next((f for f in query["filters"] if f["filterName"] == "ip"), None)
        if query["tool"] != "vulndetails":
            return original(request)
        if ip is None:
            return _page(baseline)
        sent.append((ip["operator"], ip["value"]))
        if ip["operator"] == "!=":
            if excluded == "refused":
                return raw(403, json.dumps({"error_code": 146, "error_msg": "Invalid filter"}))
            return excluded if excluded is not None else _page([r for r in baseline if r["ip"] not in (IP, OTHER_IP)])
        if ip["value"] == BOTH:
            return listed if listed is not None else _page([r for r in baseline if r["ip"] in (IP, OTHER_IP)])
        asked = ip["value"].split("/")[0].split("-")[0]
        return _page([r for r in baseline if r["ip"] == asked])

    adapter.routes[("POST", "/rest/analysis")] = answering
    return adapter, sent


def _verdicts(secrets, home, adapter):
    report, run_dir = observe_run(secrets, home, adapter)
    assert IP not in report and OTHER_IP not in report and THIRD_IP not in report
    return {e["id"]: e["verdict"] for e in json.loads((run_dir / "shapes.json").read_text())["ledger"]}


THREE = [finding(), finding(ip=OTHER_IP), finding(ip=THIRD_IP)]


@pytest.mark.spec("req-tenable-scope-10")
def test_a_console_that_answers_every_form_correctly_settles_all_four(secrets, home):
    adapter, sent = _console(THREE)
    verdicts = _verdicts(secrets, home, adapter)
    assert [verdicts[n] for n in observe.IP_FORMS] == [observe.SETTLED] * 4
    assert sent == [("=", f"{IP}/32"), ("=", f"{IP}-{IP}"), ("=", f"{OTHER_IP}/32"), ("=", BOTH), ("!=", BOTH)]


@pytest.mark.spec("req-tenable-scope-10")
@pytest.mark.parametrize(
    ("listed", "verdict"),
    [
        (_page([finding()]), observe.CONTRADICTED),  # dropped the second address
        (_page([finding(), finding(ip=OTHER_IP), finding(ip=THIRD_IP)]), observe.CONTRADICTED),  # admitted a third
        (_page([finding(), finding(ip=OTHER_IP)], total=3), observe.CONTRADICTED),  # its total disagrees with the addresses'
        (_page([finding(), finding(ip=OTHER_IP)], total=None), observe.NOT_REACHED),
    ],
)
def test_the_list_form_must_return_exactly_both_addresses(secrets, home, listed, verdict):
    adapter, _ = _console(THREE, listed=listed)
    assert _verdicts(secrets, home, adapter)["ip-filter-list"] == verdict


@pytest.mark.spec("req-tenable-scope-10")
@pytest.mark.parametrize(
    ("excluded", "verdict"),
    [
        (_page([finding(), finding(ip=THIRD_IP)]), observe.CONTRADICTED),  # an excluded address came back
        (_page([]), observe.CONTRADICTED),  # its total is short of the unfiltered total less both addresses'
        # The total claims every other record, but one the complete unfiltered page holds did not come back (AI review on #94).
        (_page([], total=1), observe.CONTRADICTED),
        (_page([finding(ip=THIRD_IP)], total=None), observe.NOT_REACHED),
        ("refused", observe.CONTRADICTED),
    ],
)
def test_the_not_form_must_return_exactly_the_other_records(secrets, home, excluded, verdict):
    adapter, _ = _console(THREE, excluded=excluded)
    assert _verdicts(secrets, home, adapter)["ip-filter-not"] == verdict


@pytest.mark.spec("req-tenable-scope-10")
def test_one_address_on_the_page_leaves_the_list_forms_not_reached(secrets, home):
    adapter, sent = _console([finding()])
    verdicts = _verdicts(secrets, home, adapter)
    assert verdicts["ip-filter-cidr"] == observe.SETTLED
    assert verdicts["ip-filter-list"] == verdicts["ip-filter-not"] == observe.NOT_REACHED
    assert all(op == "=" and value != BOTH for op, value in sent)


ENUMERATION_BANNER = "Here is the list of packages installed on the remote {} system :\n\n"


def _enumeration_console(*texts):
    """A console whose plugin 22869 results carry the given outputs; every other read as ``instance()`` answers it."""
    adapter = instance()
    original = adapter.routes[("POST", "/rest/analysis")]

    def answering(request):
        query = request.body["query"]
        asked = {f["filterName"]: f["value"] for f in query["filters"]}
        if query["tool"] == "vulndetails" and asked.get("pluginID") == "22869":
            return _page([finding("22869", pluginText=f"<plugin_output>{text}</plugin_output>") for text in texts])
        return original(request)

    adapter.routes[("POST", "/rest/analysis")] = answering
    return adapter


@pytest.mark.spec("req-tenable-parsers-11")
def test_documented_software_enumeration_output_settles_each_format_and_prints_no_package(secrets, home):
    adapter = _enumeration_console(
        ENUMERATION_BANNER.format("Red Hat Linux") + "  zlib-1.2.11-25.el8.x86_64|(none)|Thu 01 Feb 2024 10:00:00 AM UTC|Red Hat, Inc.\n",
        ENUMERATION_BANNER.format("Ubuntu Linux") + "ii   acl  2.3.2-1build1.1  arm64  access control list\n",
    )
    report, run_dir = observe_run(secrets, home, adapter)
    verdicts = {e["id"]: e["verdict"] for e in json.loads((run_dir / "shapes.json").read_text())["ledger"]}
    assert (verdicts["swenum-banner"], verdicts["swenum-os-names"], verdicts["swenum-rpm-lines"], verdicts["swenum-dpkg-lines"]) == (observe.SETTLED,) * 4
    assert verdicts["swenum-apk-lines"] == observe.NOT_REACHED
    for value in ("zlib", "acl", "Red Hat Linux", "Ubuntu Linux"):
        assert value not in report


@pytest.mark.spec("req-tenable-parsers-11")
def test_an_unread_line_or_an_unknown_os_contradicts_the_claim(secrets, home):
    adapter = _enumeration_console(
        ENUMERATION_BANNER.format("Alpine Linux") + "musl-1.2.4-r2\nmusl 1.2.4\n",
        ENUMERATION_BANNER.format("Some Other OS") + "thing\n",
        "no banner at all\n",
    )
    _report, run_dir = observe_run(secrets, home, adapter)
    verdicts = {e["id"]: e["verdict"] for e in json.loads((run_dir / "shapes.json").read_text())["ledger"]}
    assert (verdicts["swenum-banner"], verdicts["swenum-os-names"], verdicts["swenum-apk-lines"]) == (observe.CONTRADICTED,) * 3
    assert verdicts["swenum-rpm-lines"] == verdicts["swenum-dpkg-lines"] == observe.NOT_REACHED


@pytest.mark.spec("req-tenable-observe-5")
def test_main_without_secrets_reads_the_root_from_the_environment(secrets, monkeypatch):
    # The command-line path: no ``secrets=`` argument, so the root comes from core's resolver (tenable-tap#106).
    monkeypatch.setenv("TAP_SECRETS_ROOT", str(secrets))
    stdout = io.StringIO()
    assert observe.main(["--list"], stdout=stdout) == 0
    assert "sc-one" in stdout.getvalue()


@pytest.mark.spec("req-tenable-observe-5")
def test_main_without_secrets_or_a_root_refuses(monkeypatch):
    monkeypatch.delenv("TAP_SECRETS_ROOT", raising=False)
    stdout = io.StringIO()
    assert observe.main(["--list"], stdout=stdout) == 2
    assert stdout.getvalue().startswith("refused: TAP_SECRETS_ROOT is not set")


def _os_console(lists, readings):
    """A console whose 22869 results carry ``lists`` and whose 11936 results carry ``readings``, all about one host."""
    adapter = instance()
    original = adapter.routes[("POST", "/rest/analysis")]

    def answering(request):
        query = request.body["query"]
        asked = {f["filterName"]: f["value"] for f in query["filters"]}
        texts = {"22869": lists, "11936": readings, "209654": ()}.get(asked.get("pluginID")) if query["tool"] == "vulndetails" else None
        if texts is not None:
            return _page([finding(asked["pluginID"], pluginText=f"<plugin_output>{text}</plugin_output>") for text in texts])
        return original(request)

    adapter.routes[("POST", "/rest/analysis")] = answering
    return adapter


def _os_reading(name):
    return f"\nRemote operating system : {name}\nConfidence level : 100\nMethod : LinuxDistribution\n"


@pytest.mark.spec("req-tenable-parsers-12")
def test_a_banner_name_settles_only_against_the_hosts_own_reading(secrets, home):
    adapter = _os_console(
        [ENUMERATION_BANNER.format("Amazon Linux") + "  bash-5.2.15-1.amzn2023.0.2.x86_64|(none)\n"],
        [_os_reading("Amazon Linux 2023")],
    )
    report, run_dir = observe_run(secrets, home, adapter)
    verdicts = {e["id"]: e["verdict"] for e in json.loads((run_dir / "shapes.json").read_text())["ledger"]}
    for entry in ("swenum-os-amazon", "osid-11936-shape", "osid-names", "osid-authoritative-methods"):
        assert verdicts[entry] == observe.SETTLED, entry
    assert verdicts["osid-209654-shape"] == observe.NOT_REACHED
    for value in ("bash", "Amazon Linux"):
        assert value not in report


@pytest.mark.spec("req-tenable-parsers-12")
def test_a_confirmation_the_hosts_reading_contradicts_is_contradicted(secrets, home):
    adapter = _os_console(
        [ENUMERATION_BANNER.format("Red Hat Linux") + "  redhat-release-8.9-0.1.el8.x86_64|(none)\n"],
        [_os_reading("Oracle Linux Server 8.9")],
    )
    _report, run_dir = observe_run(secrets, home, adapter)
    verdicts = {e["id"]: e["verdict"] for e in json.loads((run_dir / "shapes.json").read_text())["ledger"]}
    assert verdicts["swenum-rhel-confirmed"] == observe.CONTRADICTED


@pytest.mark.spec("req-tenable-parsers-12")
def test_without_a_hosts_reading_a_banner_name_is_not_reached(secrets, home):
    adapter = _os_console([ENUMERATION_BANNER.format("Amazon Linux") + "  bash-5.2.15-1.amzn2023.0.2.x86_64|(none)\n"], [])
    _report, run_dir = observe_run(secrets, home, adapter)
    verdicts = {e["id"]: e["verdict"] for e in json.loads((run_dir / "shapes.json").read_text())["ledger"]}
    assert verdicts["swenum-os-amazon"] == observe.NOT_REACHED
    assert verdicts["osid-authoritative-methods"] == observe.CONTRADICTED


@pytest.mark.spec("req-tenable-asset-lists-4")
@pytest.mark.parametrize(
    ("lists", "verdict", "note"),
    [
        (
            [
                {"id": "1", "type": "static", "typeFields": {"definedIPs": "10.0.0.1,2001:db8::1"}},
                {"id": "2", "type": "combination", "typeFields": {"combinations": {"operator": "union"}}},
                {"id": "3", "type": "ldapquery", "typeFields": {"definedLDAPQuery": {}}},
            ],
            observe.SETTLED,
            "combination 1/1, static 1/1",
        ),
        ([{"id": "1", "type": "static", "definedIPs": "10.0.0.1"}], observe.CONTRADICTED, "static 0/1"),
        ([{"id": "3", "type": "ldapquery"}], observe.NOT_REACHED, "no static"),
    ],
    ids=["carried", "top level only", "no documented type"],
)
def test_the_asset_list_read_says_whether_type_fields_carry_the_definition(secrets, home, lists, verdict, note):
    _report, run_dir = observe_run(secrets, home, instance({("GET", "/rest/asset"): [ok({"usable": lists})]}))
    (entry,) = [e for e in json.loads((run_dir / "shapes.json").read_text())["ledger"] if e["id"] == "assetlist-typefields"]
    assert entry["verdict"] == verdict and note in entry["note"]
    assert "10.0.0.1" not in (run_dir / "shapes.json").read_text()


@pytest.mark.spec("req-tenable-asset-lists-3")
def test_a_recorded_asset_list_body_keeps_no_ldap_material(secrets, home):
    ldap = {"id": "3", "type": "ldapquery", "typeFields": {"definedLDAPQuery": {"searchBase": "DC=sentinel-base"}, "ldap": {"id": "2", "password": "sentinel-password"}}}
    static = {"id": "1", "type": "static", "typeFields": {"definedIPs": "192.0.2.0/24"}}
    _, run_dir = observe_run(secrets, home, instance({("GET", "/rest/asset"): [ok({"usable": [ldap, static], "manageable": [ldap]})]}), "--record-bodies")
    written = "".join(p.read_text() for p in run_dir.iterdir() if p.is_file())
    assert "sentinel-password" not in written and "sentinel-base" not in written
    (body,) = [p for p in run_dir.iterdir() if p.name.endswith("-asset-lists.json")]
    assert "192.0.2.0/24" in body.read_text() and observe.NOT_RECORDED in body.read_text()


@pytest.mark.spec("req-tenable-asset-lists-3")
@pytest.mark.parametrize(
    "body",
    [
        [{"id": "3", "typeFields": {"ldap": {"password": "sentinel-password"}}}],
        {"elsewhere": {"nested": [{"id": "3", "typeFields": {"ldap": {"password": "sentinel-password"}}}]}},
        {"usable": [{"id": "3", "typeFields": "sentinel-password"}]},
        [{"id": "3", "typeFields": {"rules": {"typeFields": {"ldap": {"password": "sentinel-password"}}}}}],
    ],
    ids=["a bare list", "an unexpected envelope", "typeFields not an object", "nested inside a kept member"],
)
def test_any_type_fields_in_a_recorded_asset_list_body_is_scrubbed(body):
    recorded = json.dumps(observe._recordable("asset_list", {"response": body}))
    assert "sentinel-password" not in recorded and observe.NOT_RECORDED in recorded

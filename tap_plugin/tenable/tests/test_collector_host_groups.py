"""A scope rule that names computing_core host groups, matched by host identity (req-tenable-scope-12, tenable-tap#61 part b).

Members are linked to observed hosts by the EC2 instance id a 90191 result proves (90427 is not read) (tenable-tap#60). The plugin
output follows the fixture reconstructed from the published NASL source of 90191, unverified against a live console.
"""


import pytest
import tap_plugin.compliance_core.models  # trigger model registration
import tap_plugin.computing_core.models
import tap_plugin.tenable.models  # noqa: F401

from tap_grid.models import Entity
from tap_grid.services import create_edge, create_node
from tap_plugin.tenable.collectors.tenable_collector import collector as collector_module
from tap_plugin.tenable.collectors.tenable_collector import store
from tap_plugin.tenable.collectors.tenable_collector.collector import TenableCollectorError
from tap_plugin.tenable.models import TenableFinding, TenableObservedHost
from tap_plugin.tenable.tests.fakes import envelope_payload, install_secrets, write_envelope
from tap_plugin.tenable.tests.test_collector_ec2_host import INSTANCE, OTHER, metadata, metadata_routes  # noqa: F401 — fixture
from tap_plugin.tenable.tests.test_collector_findings import Console, live, no_sockets, record, run, secrets  # noqa: F401 — fixtures

AGENT = "repositoryID,uuid"
THIRD = "i-0aaaaaaaaaaaaaaaa"
GROUP = {"host_group_type": "team", "stable_id": "web"}
RULE = {"field": "host_group", "match": "member", "groups": [GROUP]}


def scoped(tmp_path, monkeypatch, **scope):
    write_envelope(tmp_path, envelope_payload("sc-one", scope=scope))
    install_secrets(monkeypatch, tmp_path, collector_module)


def ec2_host(instance_id):
    made = create_node("computing_core__host", {"stable_id": instance_id}, dimensions={"tap.computing": "host", store.HOST_TYPE: store.AWS_EC2})
    assert made.success, made.errors
    return Entity.objects.get(id=made.entity_id)


def group_of(*members, kind="team", ident="web"):
    made = create_node("computing_core__host_group", {"stable_id": ident, "name": ident}, dimensions={"tap.computing": "host", store.HOST_GROUP_TYPE: kind})
    assert made.success, made.errors
    group = Entity.objects.get(id=made.entity_id)
    for host in members:
        create_edge(host, group, store.MEMBER_OF_HOST_GROUP)
    return group


def agent(uuid, instance_id=None, ip="10.0.0.5"):
    """One ordinary finding on an agent host, and its 90191 result when it has an instance id."""
    rows = [record(uniqueness=AGENT, uuid=uuid, ip=ip)]
    if instance_id:
        rows.append(record(plugin="90191", port="0", cve="", pluginText=metadata(instance_id), uniqueness=AGENT, uuid=uuid, ip=ip))
    return rows


def console_of(*hosts):
    console = Console()
    console.plugins["90191"] = {"id": "90191", "name": "Amazon Web Services EC2 Instance Metadata Enumeration (Unix)", "type": "local", "family": {"id": "2", "name": "Misc."}}
    console.views["cumulative"] = [row for host in hosts for row in host]
    return console


def written_agents():
    return sorted({h.agent_uuid for h in TenableObservedHost.objects.all() if TenableFinding.objects.filter(host_key=h.host_key).exists()})


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-scope-12")
class TestHostGroupScope:
    def test_exclude_leaves_out_the_member_proven_in_this_read(self, tmp_path, monkeypatch):
        group_of(ec2_host(INSTANCE))
        scoped(tmp_path, monkeypatch, exclude_hosts=[RULE])
        done = run(monkeypatch, console_of(agent("a-1", INSTANCE), agent("a-2", OTHER)))
        assert written_agents() == ["a-2"]
        data = done.extensions["tenable.scope_dropped"]["data"]
        assert data["rules"] == [{"option": "exclude_hosts", "rule": 1, "hosts": 1, "records": 2}]
        assert data["groups"] == [{"option": "exclude_hosts", "rule": 1, "members": 1, "hosts_linked": 1, "members_unlinked": 0, "hosts_unproven": 0}]
        assert done.node.applied_filter["client_side"]["exclude_hosts"] == [RULE]

    def test_include_keeps_only_members(self, tmp_path, monkeypatch):
        group_of(ec2_host(INSTANCE))
        scoped(tmp_path, monkeypatch, hosts=[RULE])
        run(monkeypatch, console_of(agent("a-1", INSTANCE), agent("a-2", OTHER), agent("a-3")))
        assert written_agents() == ["a-1"]

    def test_a_stored_link_does_not_place_a_host_whose_proof_is_not_in_this_read(self, tmp_path, monkeypatch):
        # AI review on #65 (Grok): an excluded host's newer proof is not written, so a stored link can be stale; only this
        # read's proof counts, and a member placed by nothing in the read refuses an exclude run while a host is unproven.
        group_of(ec2_host(INSTANCE))
        scoped(tmp_path, monkeypatch)
        run(monkeypatch, console_of(agent("a-1", INSTANCE), agent("a-2", OTHER)))
        assert live("TRACKS_HOST__tenable").count() == 2
        scoped(tmp_path, monkeypatch, exclude_hosts=[RULE])
        before = set(TenableFinding.objects.values_list("assertion_key", "state"))
        with pytest.raises(TenableCollectorError, match="SCOPE_GROUP_MEMBER_UNLINKED"):
            run(monkeypatch, console_of(agent("a-1"), agent("a-2")))
        assert set(TenableFinding.objects.values_list("assertion_key", "state")) == before

    def test_an_excluded_host_that_moved_to_a_member_is_still_left_out(self, tmp_path, monkeypatch):
        # The sequence Grok named: a stored link to a non-member, then a read proving a member. The host is left out on
        # this read's proof, and a later read without proof refuses rather than trusting the stale stored link.
        group_of(ec2_host(INSTANCE))
        ec2_host(OTHER)
        scoped(tmp_path, monkeypatch)
        run(monkeypatch, console_of(agent("a-1", OTHER)))
        scoped(tmp_path, monkeypatch, exclude_hosts=[RULE])
        run(monkeypatch, console_of(agent("a-1", INSTANCE), agent("a-2", THIRD)))
        assert written_agents() == ["a-1", "a-2"] and TenableObservedHost.objects.get(agent_uuid="a-1").ec2_instance_id == OTHER
        a1_findings = TenableFinding.objects.filter(host_key=TenableObservedHost.objects.get(agent_uuid="a-1").host_key)
        assert {f.state for f in a1_findings} == {"current"}
        with pytest.raises(TenableCollectorError, match="SCOPE_GROUP_MEMBER_UNLINKED"):
            run(monkeypatch, console_of(agent("a-1"), agent("a-2", THIRD)))

    def test_a_retired_group_refuses_the_run(self, tmp_path, monkeypatch):
        from tap_grid.services import delete_node

        group = group_of(ec2_host(INSTANCE))
        assert delete_node(group.id).success
        scoped(tmp_path, monkeypatch, exclude_hosts=[RULE])
        with pytest.raises(TenableCollectorError, match="not a live host group"):
            run(monkeypatch, console_of(agent("a-1", INSTANCE)))

    def test_a_group_the_grid_does_not_hold_refuses_the_run_before_any_read(self, tmp_path, monkeypatch):
        scoped(tmp_path, monkeypatch, exclude_hosts=[RULE])
        with pytest.raises(TenableCollectorError, match="group 1 is not a live host group"):
            run(monkeypatch, console_of(agent("a-1", INSTANCE)))
        assert not TenableFinding.objects.exists()

    def test_a_group_of_another_type_with_the_same_id_is_not_the_group(self, tmp_path, monkeypatch):
        group_of(ec2_host(INSTANCE), kind="aws-tag")
        scoped(tmp_path, monkeypatch, hosts=[RULE])
        with pytest.raises(TenableCollectorError, match="not a live host group"):
            run(monkeypatch, console_of(agent("a-1", INSTANCE)))

    def test_exclude_refuses_when_a_member_is_unlinked_and_a_host_in_the_read_is_unproven(self, tmp_path, monkeypatch):
        group_of(ec2_host(INSTANCE), ec2_host(THIRD))
        scoped(tmp_path, monkeypatch, exclude_hosts=[RULE])
        with pytest.raises(TenableCollectorError, match="SCOPE_GROUP_MEMBER_UNLINKED"):
            run(monkeypatch, console_of(agent("a-1", INSTANCE), agent("a-3")))
        assert not TenableFinding.objects.exists()

    def test_exclude_warns_when_a_member_is_unlinked_but_every_host_in_the_read_is_proven(self, tmp_path, monkeypatch):
        group_of(ec2_host(INSTANCE), ec2_host(THIRD))
        scoped(tmp_path, monkeypatch, exclude_hosts=[RULE])
        done = run(monkeypatch, console_of(agent("a-1", INSTANCE), agent("a-2", OTHER)))
        assert written_agents() == ["a-2"]
        assert {"code": "SCOPE_GROUP_MEMBER_UNLINKED"} in done.warnings and done.counters["scope_group_members_unlinked"] == 1

    def test_include_warns_and_counts_an_unlinked_member(self, tmp_path, monkeypatch):
        group_of(ec2_host(INSTANCE), ec2_host(THIRD))
        scoped(tmp_path, monkeypatch, hosts=[RULE])
        done = run(monkeypatch, console_of(agent("a-1", INSTANCE), agent("a-3")))
        assert written_agents() == ["a-1"]
        assert {"code": "SCOPE_GROUP_MEMBER_UNLINKED"} in done.warnings and done.counters["scope_group_members_unlinked"] == 1
        assert done.extensions["tenable.scope_dropped"]["data"]["groups"] == [{"option": "hosts", "rule": 1, "members": 2, "hosts_linked": 1, "members_unlinked": 1, "hosts_unproven": 1}]

    def test_a_proof_in_this_read_overrides_a_stored_link(self, tmp_path, monkeypatch):
        group_of(ec2_host(INSTANCE))
        ec2_host(OTHER)
        scoped(tmp_path, monkeypatch)
        run(monkeypatch, console_of(agent("a-1", INSTANCE)))
        scoped(tmp_path, monkeypatch, exclude_hosts=[RULE])
        # a-1 now proves another instance, which is no member: it is written, not left out.
        run(monkeypatch, console_of(agent("a-1", OTHER)))
        assert written_agents() == ["a-1"] and TenableObservedHost.objects.get().ec2_instance_id == OTHER

    def test_a_retired_member_is_no_member(self, tmp_path, monkeypatch):
        from tap_grid.services import delete_node

        host = ec2_host(INSTANCE)
        group_of(host)
        assert delete_node(host.id).success
        scoped(tmp_path, monkeypatch, hosts=[RULE])
        done = run(monkeypatch, console_of(agent("a-1", INSTANCE)))
        assert written_agents() == [] and done.extensions["tenable.scope_dropped"]["data"]["groups"][0]["members"] == 0

    def test_an_absent_members_stored_findings_are_kept_on_exclude(self, tmp_path, monkeypatch):
        # AI review on #65, round 2 (Grok): a member whose host is not in this read must not have its stored findings
        # resolved by absence just because nothing in the read placed it.
        group_of(ec2_host(INSTANCE))
        scoped(tmp_path, monkeypatch)
        run(monkeypatch, console_of(agent("a-1", INSTANCE), agent("a-2", OTHER)))
        a1 = TenableObservedHost.objects.get(agent_uuid="a-1").host_key
        scoped(tmp_path, monkeypatch, exclude_hosts=[RULE])
        done = run(monkeypatch, console_of(agent("a-2", OTHER)))
        assert {f.state for f in TenableFinding.objects.filter(host_key=a1)} == {"current"}
        assert {"code": "SCOPE_GROUP_MEMBER_UNLINKED"} in done.warnings

    def test_group_report_entries_follow_settings_order_hosts_first(self, tmp_path, monkeypatch):
        group_of(ec2_host(INSTANCE))
        scoped(tmp_path, monkeypatch, hosts=[RULE], exclude_hosts=[RULE])
        done = run(monkeypatch, console_of(agent("a-1", INSTANCE)))
        assert [g["option"] for g in done.extensions["tenable.scope_dropped"]["data"]["groups"]] == ["hosts", "exclude_hosts"]

    def test_a_contradictory_read_does_not_release_a_host_stored_as_a_member(self, tmp_path, monkeypatch):
        # AI review on #65, round 3 (Codex): a-1 is stored as the member; this read gives a-1 two ids while a-2 proves
        # the member, so no member is unlinked and nothing refuses. a-1 must still be left out on its stored link.
        group_of(ec2_host(INSTANCE))
        ec2_host(OTHER)
        scoped(tmp_path, monkeypatch)
        run(monkeypatch, console_of(agent("a-1", INSTANCE)))
        scoped(tmp_path, monkeypatch, exclude_hosts=[RULE])
        conflicted = [*agent("a-1", INSTANCE), record(plugin="90191", port="1", cve="", pluginText=metadata(OTHER), uniqueness=AGENT, uuid="a-1")]
        done = run(monkeypatch, console_of(conflicted, agent("a-2", INSTANCE)))
        a1 = TenableObservedHost.objects.get(agent_uuid="a-1")
        # Not written this run: the conflict would have cleared its id, and its new port-1 result would exist.
        assert a1.ec2_instance_id == INSTANCE and not TenableFinding.objects.filter(host_key=a1.host_key, port="1").exists()
        assert written_agents() == ["a-1"] and done.extensions["tenable.scope_dropped"]["data"]["rules"][0]["hosts"] == 2

    def test_a_never_linked_historical_hosts_findings_are_kept_while_a_member_is_unlinked(self, tmp_path, monkeypatch):
        # AI review on #65, round 4 (Codex): a-3 was collected before with no 90191, so no link; the member is linked to
        # nothing; this read holds only a proven non-member. Nothing refuses, so a-3 must not be resolved: it could be the
        # member under another identity.
        group_of(ec2_host(INSTANCE))
        scoped(tmp_path, monkeypatch)
        run(monkeypatch, console_of(agent("a-3"), agent("a-2", OTHER)))
        a3 = TenableObservedHost.objects.get(agent_uuid="a-3").host_key
        scoped(tmp_path, monkeypatch, exclude_hosts=[RULE])
        done = run(monkeypatch, console_of(agent("a-2", OTHER)))
        assert {"code": "SCOPE_GROUP_MEMBER_UNLINKED"} in done.warnings
        assert {f.state for f in TenableFinding.objects.filter(host_key=a3)} == {"current"}

    def test_with_every_member_linked_an_absent_non_members_findings_still_resolve(self, tmp_path, monkeypatch):
        # The restriction applies only while a member is unlinked: otherwise exclusion resolves as before.
        group_of(ec2_host(INSTANCE))
        scoped(tmp_path, monkeypatch)
        run(monkeypatch, console_of(agent("a-3"), agent("a-1", INSTANCE)))
        a3 = TenableObservedHost.objects.get(agent_uuid="a-3").host_key
        scoped(tmp_path, monkeypatch, exclude_hosts=[RULE])
        run(monkeypatch, console_of(agent("a-1", INSTANCE)))
        assert {f.state for f in TenableFinding.objects.filter(host_key=a3)} == {"resolved"}

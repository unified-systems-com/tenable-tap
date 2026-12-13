"""The field check: the stored 90191/90427 output's shape, safe to paste into an issue (req-tenable-instance-metadata-check)."""

# ruff: noqa: F811 — the imported fixtures are requested by name, which reads as a redefinition.

import io
import re

import pytest
import tap_plugin.compliance_core.models  # trigger model registration
import tap_plugin.computing_core.models
import tap_plugin.tenable.models  # noqa: F401

from django.core.management import call_command
from django.core.management.base import CommandError

from tap_plugin.tenable import instance_metadata_check as check
from tap_plugin.tenable.parsers import aws_instance_metadata
from tap_plugin.tenable.tests.test_collector_ec2_host import ec2_console, metadata, metadata_routes  # noqa: F401 — fixture
from tap_plugin.tenable.tests.test_collector_findings import no_sockets, record, run, secrets  # noqa: F401 — fixtures

#: Real-looking values, each of which the report must never print.
INSTANCE, ACCOUNT, MAC, VPC = "i-0a1b2c3d4e5f60718", "987654321098", "0e:4f:9a:11:22:33", "vpc-0a1b2c3d4e5f60718"
SECRETS_IN_TEXT = (
    INSTANCE, ACCOUNT, MAC, VPC, "10.20.30.40", "203.0.113.77", "ip-10-20-30-40.ec2.internal", "payroll-db-7",
    "ami-0a1b2c3d4e5f60718", "eu-west-3", "eu-west-3b", f"arn:aws:ec2:eu-west-3:{ACCOUNT}:instance/{INSTANCE}", "payrollhost",
)
REAL_OUTPUT = (
    "<plugin_output>\n"
    "\n  It was possible to retrieve the following API items :\n\n"
    f"    - accountId: {ACCOUNT}\n"
    "    - architecture: x86_64\n"
    "    - availabilityZone: eu-west-3b\n"
    "    - imageId: ami-0a1b2c3d4e5f60718\n"
    f"    - instanceId: {INSTANCE}\n"
    f"    - instance-id: {INSTANCE}\n"
    "    - privateIp: 10.20.30.40\n"
    "    - public-ipv4: 203.0.113.77\n"
    "    - region: eu-west-3\n"
    "    - local-hostname: ip-10-20-30-40.ec2.internal\n"
    f"    - mac: {MAC}\n"
    f"    - vpc-id: {VPC}\n"
    f"    - instanceArn: arn:aws:ec2:eu-west-3:{ACCOUNT}:instance/{INSTANCE}\n"
    "    - payrollhost: payroll-db-7\n"
    "\n  Note payrollhost answered from payroll-db-7 at 10.20.30.40\n"
    "\n  The following items could not be retrieved :\n\n"
    "    - kernelId\n"
    "</plugin_output>"
)
HOST_VALUES = ("10.9.8.7", "payroll-db-7.corp.example", "agent-uuid-5f1e", "host-uuid-77aa", "PAYROLL7")


def _operator(*capability_names):
    """A human holding exactly the named capabilities (as tap_cares' own tests make one)."""
    from django.contrib.auth import get_user_model
    from django.contrib.auth.models import Group, Permission
    from django.contrib.contenttypes.models import ContentType

    from tap_auth import capabilities as caps
    from tap_auth.models import Capability

    user = get_user_model().objects.create_user(username="check-" + ("-".join(c.split(".")[-1] for c in capability_names) or "none"))
    group = Group.objects.create(name=f"grp-{user.username}")
    content_type = ContentType.objects.get_for_model(Capability)
    for name in capability_names:
        group.permissions.add(Permission.objects.get(content_type=content_type, codename=caps.codename_for(name)))
    user.groups.add(group)
    return user


def _check(user, **options):
    out = io.StringIO()
    call_command("tenable_instance_metadata_check", operator=user.username, stdout=out, **options)
    return out.getvalue()


def _real_console(text=REAL_OUTPUT, plugin="90191"):
    console = ec2_console(text, plugin=plugin, agent="agent-uuid-5f1e")
    host = {"ip": "10.9.8.7", "dnsName": "payroll-db-7.corp.example", "netbiosName": "PAYROLL7", "hostUUID": "host-uuid-77aa"}
    console.views["cumulative"] = [{**r, **host} for r in console.views["cumulative"]]
    # A second agent host with no instance-metadata output, and a non-agent host.
    console.views["cumulative"] += [record(uniqueness="repositoryID,uuid", uuid="agent-uuid-0000", ip="10.9.8.8"), record(ip="10.9.8.9")]
    return console


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-instance-metadata-check-1")
class TestNothingIdentifyingIsPrinted:
    def test_real_looking_values_never_appear_in_the_report(self, secrets, monkeypatch):
        run(monkeypatch, _real_console())
        text = _check(_operator("grid.read"))
        for value in (*SECRETS_IN_TEXT, *HOST_VALUES, "Security Center one", "sc-one"):
            assert value not in text, value
        # No digit-bearing token survives outside counts, the version line and placeholders.
        body = text.split("\n", 3)[3]
        assert not re.search(r"\d{3,}|\d+\.\d+\.\d+", re.sub(r"\| \d+ \||\d+ hosts?|version [\d.]+|group \d+|Console \d+|9019\d|90427|ipv[46]|12-digits", "", body))

    def test_a_value_that_would_slip_through_refuses_the_report(self):
        console = check.Console(hosts=1)
        output = check.Output("90191", "current", "parsed", "x", ("    - instanceId: payroll-db-7",), (), (), (), "1.47")
        console.groups[("k",)] = 1
        console.examples[("k",)] = (True, True, (output,))
        with pytest.raises(check.Leak) as refused:
            check.report([console], {"payroll-db-7"}, "0")
        assert "payroll-db-7" not in str(refused.value)
        # A kept word in another capitalization is still the value (AI review on #70, Codex).
        console.examples[("k",)] = (True, True, (check.Output("90191", "current", "parsed", "x", ("  HOST answered",), (), (), (), "1.47"),))
        with pytest.raises(check.Leak):
            check.report([console], {"host"}, "0")

    def test_a_hostuniqueness_name_is_printed_only_when_known(self):
        # AI review on #70, round 4: a name shaped like a field name could still be a tenant's own word.
        from types import SimpleNamespace

        from tap_plugin.tenable.collectors.tenable_collector.results import FINDING_FIELDS

        row = SimpleNamespace(**{**dict.fromkeys(FINDING_FIELDS), "instance_key": "sc", "plugin_id": "90191", "state": "current", "parse_state": "parsed",
                              "plugin_text": None, "truncated_fields": None, "host_uniqueness": "repositoryID,customerAlpha,uuid"})
        output = check._output(row, {})
        assert output.host_uniqueness == ("repositoryID", "<other field name>", "uuid")

    @pytest.mark.parametrize("value", SECRETS_IN_TEXT)
    def test_each_value_is_replaced_by_its_kind(self, value):
        assert value not in "\n".join(check.skeleton(f"    - instanceId: {value}\n  seen {value} here\n"))


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-instance-metadata-check-2")
@pytest.mark.spec("req-tenable-instance-metadata-check-3")
class TestWhatItReports:
    def test_structure_shape_fields_and_counts(self, secrets, monkeypatch):
        run(monkeypatch, _real_console())
        text = _check(_operator("grid.read"))
        assert "| observed hosts | 3 |" in text and "| agent hosts | 2 |" in text
        assert "| hosts with 90191 output | 1 |" in text and "| linked to an EC2 instance | 1 |" in text
        assert "| agent hosts with no 90191 or 90427 output | 1 |" in text
        assert f"shape matched today: {aws_instance_metadata.ITEMS_AND_ARN}" in text
        assert "hostUniqueness: repositoryID,uuid" in text
        assert "pluginText" in text and "ip" in text.split("fields returned: ", 1)[1].split("\n", 1)[0].split(", ")
        skeleton = text.split("```text\n", 1)[1].split("```", 1)[0].splitlines()
        assert skeleton == [
            "",
            "",
            "  It was possible to retrieve the following API items :",
            "",
            "    - accountId: <12-digits>",
            "    - architecture: <word>",
            "    - availabilityZone: <availability-zone>",
            "    - imageId: <ami-id>",
            "    - instanceId: <instance-id>",
            "    - instance-id: <instance-id>",
            "    - privateIp: <ipv4>",
            "    - public-ipv4: <ipv4>",
            "    - region: <region>",
            "    - local-hostname: <dotted-name>",
            "    - mac: <mac>",
            "    - vpc-id: <vpc-id>",
            "    - instanceArn: <arn>",
            "    - <label:lowercase>: <word>",
            "",
            "  Note <word> <word> from <word> at <ipv4>",
            "",
            "  The following items could not be retrieved :",
            "",
            "    - kernelId",
        ]

    def test_output_no_shape_matches_says_why_and_stays_unlinked(self, secrets, monkeypatch):
        windows = "<plugin_output>\nInstance ID : i-0a1b2c3d4e5f60718\nRegion : eu-west-3\n</plugin_output>"
        run(monkeypatch, _real_console(windows, plugin="90427"))
        text = _check(_operator("grid.read"))
        assert "| hosts with 90427 output | 1 |" in text and "| with output but unlinked | 1 |" in text
        assert "shape matched today: no match: no retrieved-items heading" in text
        assert "stored parse state parser_failed" in text
        assert "i-0a1b2c3d4e5f60718" not in text and "eu-west-3" not in text

    def test_one_console_by_name_and_none_stored(self, secrets, monkeypatch):
        reader = _operator("grid.read")
        assert "No observed hosts are stored" in _check(reader)
        run(monkeypatch, ec2_console(metadata()))
        assert "No observed hosts are stored" in _check(reader, instance="no such console")
        assert "### Console 1" in _check(reader)


@pytest.mark.django_db
@pytest.mark.spec("req-tenable-instance-metadata-check-1")
def test_the_reader_needs_grid_read():
    with pytest.raises(CommandError, match="refused"):
        _check(_operator())
    with pytest.raises(CommandError, match="no user"):
        call_command("tenable_instance_metadata_check", operator="nobody", stdout=io.StringIO())

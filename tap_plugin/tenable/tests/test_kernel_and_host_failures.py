"""Kernel checks against the running kernel, and a named parse failure cause (tenable-tap#118).

Every value here is synthetic.
"""

import pytest
import tap_plugin.compliance_core.models
import tap_plugin.computing_core.models

import tap_plugin.tenable.models  # noqa: F401
from tap_plugin.tenable import parsers
from tap_plugin.tenable.models import TenableFinding
from tap_plugin.tenable.parsers import aws_instance_metadata, deb_packages, rpm_packages
from tap_plugin.tenable.tests.test_collector_findings import (  # noqa: F401 — secrets is a fixture
    Console,
    live,
    record,
    run,
    secrets,
)
from tap_plugin.tenable.tests.test_collector_parsing import _with_plugin_routes
from tap_plugin.tenable.tests.test_parsers import finding

RHEL = "Red Hat Local Security Checks"
UBUNTU = "Ubuntu Local Security Checks"


def group(package, installed, fixed, running, reboot=True):
    lines = [
        f"  Installed package {package}-{installed}.x86_64 is greater than {package}-{fixed}.",
        f"  However, according to uname -r, the current running kernel level is {running}.x86_64.",
    ]
    if reboot:
        lines.append(
            "  This system requires a reboot to begin using the patched kernel level."
        )
    return "\n".join(lines) + "\n\n"


REBOOT_PENDING = group(
    "kernel", "4.18.0-600.1.1.el8", "4.18.0-500.1.1.el8", "4.18.0-400.1.1.el8"
) + group(
    "kernel-core", "4.18.0-600.1.1.el8", "4.18.0-500.1.1.el8", "4.18.0-400.1.1.el8"
)
RUNNING = "Running Kernel level of 5.15.0-1000-example does not meet the minimum fixed level of 5.15.0-1100-example for this advisory.\n"
PACKAGE_LINES = "Remote package installed : kernel-tools-4.18.0-400.1.1.el8.x86_64\nShould be                : kernel-tools-4.18.0-500.1.1.el8\n"
SHELL_ERROR = (
    "  It was possible to retrieve the following API items :\n\n"
    "    - ami-id: ami-00000000000000000\n"
    "    - mac: 00:00:5e:00:53:00\n"
    "    - block-device-mapping/ami: sh: 1: Cannot fork\n"
    "    - block-device-mapping/root: sh: 1: Cannot fork\n"
)


@pytest.mark.spec("req-tenable-parsers-13")
class TestTheRhelRebootPendingForm:
    def test_each_group_is_installed_fixed_and_running_with_a_reboot_and_no_key(self):
        parsed = parsers.parse(finding("170002", REBOOT_PENDING), None, RHEL)
        assert parsed.state == "parsed" and parsed.version == "rpm_packages/3"
        assert [
            (p.name, p.version, p.fixed_version, p.running_version, p.remedy, p.distro)
            for p in parsed.packages
        ] == [
            (
                "kernel",
                "4.18.0-600.1.1.el8",
                "4.18.0-500.1.1.el8",
                "4.18.0-400.1.1.el8.x86_64",
                "reboot",
                "rhel",
            ),
            (
                "kernel-core",
                "4.18.0-600.1.1.el8",
                "4.18.0-500.1.1.el8",
                "4.18.0-400.1.1.el8.x86_64",
                "reboot",
                "rhel",
            ),
        ]
        assert all(p.package_key() is None for p in parsed.packages)
        assert parsed.packages[0].evidence.count("\n") == 2

    def test_without_the_reboot_sentence_the_remedy_is_not_recorded(self):
        text = group(
            "kernel",
            "4.18.0-600.1.1.el8",
            "4.18.0-500.1.1.el8",
            "4.18.0-400.1.1.el8",
            reboot=False,
        )
        (one,) = rpm_packages.parse({"plugin_text": text, "family": RHEL})
        assert (one.running_version, one.remedy) == ("4.18.0-400.1.1.el8.x86_64", None)

    def test_a_result_with_both_forms_reads_both(self):
        found = rpm_packages.parse(
            {"plugin_text": PACKAGE_LINES + "\n" + REBOOT_PENDING, "family": RHEL}
        )
        assert [(p.name, p.remedy, p.package_key() is not None) for p in found] == [
            ("kernel-tools", None, True),
            ("kernel", "reboot", False),
            ("kernel-core", "reboot", False),
        ]

    @pytest.mark.parametrize(
        ("text", "why"),
        [
            (
                "  Installed package kernel-4.18.0-600.1.1.el8.x86_64 is greater than kernel-4.18.0-500.1.1.el8.\n",
                "no running-kernel line",
            ),
            (
                "  However, according to uname -r, the current running kernel level is 4.18.0-400.1.1.el8.x86_64.\n",
                "does not follow",
            ),
            (
                (
                    "  Installed package kernel-4.18.0-600.1.1.el8 is greater than kernel-tools-4.18.0-500.1.1.el8.\n"
                    "  However, according to uname -r, the current running kernel level is 4.18.0-400.1.1.el8.\n"
                ),
                "one package at two versions",
            ),
            (
                "  Installed package kernel-4.18.0-600.1.1.el8 is greater than or equal to kernel-4.18.0-500.1.1.el8.\n",
                "not of the expected shape",
            ),
        ],
    )
    def test_it_fails_closed(self, text, why):
        with pytest.raises(parsers.ParseError, match=why):
            rpm_packages.parse({"plugin_text": text, "family": RHEL})


@pytest.mark.spec("req-tenable-parsers-13")
class TestTheUbuntuRunningKernelSentence:
    def test_the_sentence_is_the_running_and_fixed_levels_with_no_package_and_no_remedy(
        self,
    ):
        parsed = parsers.parse(finding("170003", RUNNING), None, UBUNTU)
        assert parsed.state == "parsed" and parsed.version == "deb_packages/3"
        (one,) = parsed.packages
        assert (
            one.ecosystem,
            one.name,
            one.version,
            one.fixed_version,
            one.running_version,
            one.remedy,
        ) == (
            "deb",
            None,
            None,
            "5.15.0-1100-example",
            "5.15.0-1000-example",
            None,
        )
        assert one.package_key() is None and one.evidence == RUNNING.strip()

    def test_a_result_with_both_forms_reads_both(self):
        text = (
            "  - Installed package : openssl_1.1.1f-1ubuntu2.16\n  - Fixed package     : openssl_1.1.1f-1ubuntu2.17\n"
            + RUNNING
        )
        assert [
            (p.name, p.running_version)
            for p in deb_packages.parse({"plugin_text": text, "family": UBUNTU})
        ] == [
            ("openssl", None),
            (None, "5.15.0-1000-example"),
        ]

    def test_a_running_kernel_line_of_another_shape_fails(self):
        with pytest.raises(parsers.ParseError, match="not of the expected shape"):
            deb_packages.parse(
                {
                    "plugin_text": "Running Kernel level of 5.15.0-1000-example is below the fixed level.\n",
                    "family": UBUNTU,
                }
            )


@pytest.mark.spec("req-tenable-parsers-13")
def test_only_an_observation_that_carries_them_stores_the_running_version_and_remedy():
    text = (
        "  - Installed package : openssl_1.1.1f-1ubuntu2.16\n  - Fixed package     : openssl_1.1.1f-1ubuntu2.17\n"
        + RUNNING
    )
    plain, kernel = parsers.parse(finding("170003", text), None, UBUNTU).stored()
    assert "running_version" not in plain and "remedy" not in plain
    assert kernel["running_version"] == "5.15.0-1000-example" and "remedy" not in kernel


@pytest.mark.spec("req-tenable-parsers-14")
class TestTheHostCouldNotRunTheCommands:
    def test_a_shell_error_with_no_id_names_the_cause(self):
        with pytest.raises(
            parsers.HostCommandsFailed, match="could not run the plugin's commands"
        ):
            aws_instance_metadata.parse({"plugin_text": SHELL_ERROR})
        parsed = parsers.parse(finding("90191", SHELL_ERROR), None)
        assert (parsed.state, parsed.cause) == ("parser_failed", "host_commands_failed")
        assert aws_instance_metadata.match_shape(SHELL_ERROR).startswith(
            "no match: no instance id item; the host could not"
        )

    def test_an_id_item_beside_a_shell_error_is_still_proof(self):
        text = SHELL_ERROR + "    - instanceId: i-0123456789abcdef0\n"
        (one,) = aws_instance_metadata.parse({"plugin_text": text})
        assert one.instance_id == "i-0123456789abcdef0"

    def test_no_id_and_no_shell_error_is_the_plain_failure(self):
        parsed = parsers.parse(
            finding(
                "90191",
                "  It was possible to retrieve the following API items :\n    - mac: 00:00:5e:00:53:00\n",
            ),
            None,
        )
        assert (parsed.state, parsed.cause) == ("parser_failed", None)


@pytest.mark.django_db
@pytest.mark.usefixtures("secrets")
def test_a_run_stores_the_kernel_observation_and_counts_the_host_failure(monkeypatch):
    monkeypatch.setattr(
        Console, "adapter", _with_plugin_routes(Console.adapter, "170002", "90191")
    )
    console = Console()
    console.plugins["170002"] = {
        "id": "170002",
        "name": "RHEL 8 : kernel",
        "type": "local",
        "family": {"id": "1", "name": RHEL},
    }
    console.plugins["90191"] = {
        "id": "90191",
        "name": "Amazon Web Services EC2 Instance Metadata Enumeration",
        "type": "local",
        "family": {"id": "2", "name": "General"},
    }
    console.views["cumulative"] = [
        record(
            plugin="170002",
            port="0",
            pluginText=f"<plugin_output>\n{REBOOT_PENDING}</plugin_output>",
        ),
        record(
            plugin="90191",
            port="1",
            pluginText=f"<plugin_output>\n{SHELL_ERROR}</plugin_output>",
        ),
    ]
    last = run(monkeypatch, console)
    kernel = TenableFinding.objects.get(plugin_id="170002")
    assert kernel.parse_state == "parsed"
    assert [
        (o["name"], o["running_version"], o["remedy"])
        for o in kernel.package_observations
    ] == [
        ("kernel", "4.18.0-400.1.1.el8.x86_64", "reboot"),
        ("kernel-core", "4.18.0-400.1.1.el8.x86_64", "reboot"),
    ]
    assert not live("FOUND_IN_PACKAGE__tenable").exists()
    assert TenableFinding.objects.get(plugin_id="90191").parse_state == "parser_failed"
    assert last.counters["parser_failed_host_commands"] == 1

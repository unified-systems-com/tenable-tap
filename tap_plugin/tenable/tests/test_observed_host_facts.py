"""What a host's results state about it: image id, credentialed scan, local checks and reboot state (tenable-tap#120).

Every value here is synthetic.
"""

import pathlib

import pytest
import tap_plugin.compliance_core.models
import tap_plugin.computing_core.models

import tap_plugin.tenable.models  # noqa: F401
from tap_plugin.tenable import parsers
from tap_plugin.tenable.models import TenableObservedHost
from tap_plugin.tenable.parsers import (
    ParseError,
    aws_instance_metadata,
    last_boot,
    local_checks,
    restart_required,
    scan_information,
)
from tap_plugin.tenable.tests.test_collector_findings import (  # noqa: F401 — secrets is a fixture
    Console,
    record,
    run,
    secrets,
)
from tap_plugin.tenable.tests.test_collector_parsing import _with_plugin_routes
from tap_plugin.tenable.tests.test_parsers import finding

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
INSTANCE = "i-0123456789abcdef0"
IMAGE = "ami-0123456789abcdef0"
FACT_PLUGINS = ("19506", "117887", "163103", "56468", "90191")

pytestmark = pytest.mark.spec("req-tenable-observed-host-5")


def body(name):
    return (FIXTURES / f"{name}.txt").read_text().partition("\n")[2]


def metadata(*items):
    lines = "".join(f"    - {item}\n" for item in items)
    return f"  It was possible to retrieve the following API items :\n\n{lines}"


def facts(name, text):
    return {o.name: o.value for o in parsers.parse(finding(name, text), None).facts}


class TestTheImageId:
    def test_both_items_agreeing_name_the_image(self):
        (one,) = aws_instance_metadata.parse(
            {
                "plugin_text": metadata(
                    f"imageId: {IMAGE}", f"instanceId: {INSTANCE}", f"ami-id: {IMAGE}"
                )
            }
        )
        assert (one.instance_id, one.image_id) == (INSTANCE, IMAGE)

    @pytest.mark.parametrize(
        "items",
        [
            (f"instanceId: {INSTANCE}",),
            (
                f"instanceId: {INSTANCE}",
                f"imageId: {IMAGE}",
                "ami-id: ami-0fedcba9876543210",
            ),
            (f"instanceId: {INSTANCE}", "imageId: ami-NOTHEX"),
        ],
        ids=["none printed", "two that disagree", "one of another shape"],
    )
    def test_no_agreeing_image_id_is_none_and_the_instance_is_still_proven(self, items):
        (one,) = aws_instance_metadata.parse({"plugin_text": metadata(*items)})
        assert (one.instance_id, one.image_id) == (INSTANCE, None)

    def test_the_observed_fixture_names_its_image(self):
        (one,) = parsers.parse(
            finding("90191", body("aws_instance_metadata")), None
        ).instances
        assert one.image_id is not None and aws_instance_metadata.IMAGE_ID.match(
            one.image_id
        )


class TestTheScanInformation:
    def test_the_fixture_is_credentialed_with_its_type_and_feed_and_no_account(self):
        parsed = parsers.parse(finding("19506", body("scan_information")), None)
        assert parsed.state == "parsed" and parsed.version == "scan_information/1"
        assert {o.name: o.value for o in parsed.facts} == {
            "scan_credentialed": True,
            "scan_type": "Normal",
            "plugin_feed_version": "202612280000",
        }
        assert (
            "example-user" not in repr(parsed)
            and "Example scan" not in repr(parsed)
            and "Example policy" not in repr(parsed)
        )

    def test_no_is_not_credentialed_and_absent_lines_are_none(self):
        text = "Information about this scan : \n\nCredentialed checks : no\n"
        assert facts("19506", text) == {
            "scan_credentialed": False,
            "scan_type": None,
            "plugin_feed_version": None,
        }

    @pytest.mark.parametrize(
        ("text", "why"),
        [
            ("Credentialed checks : yes\n", "no scan information heading"),
            (
                "Information about this scan :\nScan type : Normal\n",
                "not exactly one credentialed",
            ),
            (
                "Information about this scan :\nCredentialed checks : partial\n",
                "neither yes nor no",
            ),
            (
                "Information about this scan :\nCredentialed checks : no\nCredentialed checks : yes\n",
                "not exactly one credentialed",
            ),
            (
                "Information about this scan :\nCredentialed checks : no\nScan type : A\nScan type : B\n",
                "more than one scan type",
            ),
        ],
    )
    def test_it_fails_closed(self, text, why):
        with pytest.raises(ParseError, match=why):
            scan_information.parse({"plugin_text": text})

    def test_19506_is_no_longer_not_applicable(self):
        assert (
            "19506" not in parsers.NOT_APPLICABLE
            and parsers.registry().find("19506", None) is scan_information
        )


class TestTheLocalChecks:
    @pytest.mark.parametrize("plugin_id", ["117887", "152742"])
    def test_protocol_local_is_available_and_no_account_is_kept(self, plugin_id):
        text = "Unix Software Discovery Commands are available.\n\nAccount  : example-user\nProtocol : LOCAL\n"
        parsed = parsers.parse(finding(plugin_id, text), None)
        assert {o.name: o.value for o in parsed.facts} == {
            "local_checks_available": True
        }
        assert "example-user" not in repr(parsed)

    @pytest.mark.parametrize(
        ("text", "why"),
        [
            (
                "OS Security Patch Assessment is available.\n",
                "not exactly one protocol",
            ),
            ("Protocol : SSH\n", "other than LOCAL"),
        ],
    )
    def test_it_fails_closed(self, text, why):
        with pytest.raises(ParseError, match=why):
            local_checks.parse({"plugin_text": text})


class TestTheRebootState:
    def test_the_restart_flag_and_its_packages_as_printed(self):
        assert facts("163103", body("restart_required")) == {
            "reboot_required": True,
            "reboot_packages": ["linux-image-6.8.0-1000-example", "libc6"],
        }

    def test_a_restart_sentence_with_no_package_heading_has_no_list(self):
        assert facts("163103", "The remote host requires a reboot.\n") == {
            "reboot_required": True,
            "reboot_packages": None,
        }

    @pytest.mark.parametrize(
        ("text", "why"),
        [("Nothing here.\n", "no sentence"), ("No restart is required.\n", "negates")],
    )
    def test_the_restart_parser_fails_closed(self, text, why):
        with pytest.raises(ParseError, match=why):
            restart_required.parse({"plugin_text": text})

    def test_the_most_recent_boot_line_as_printed_never_a_datetime(self):
        (fact,) = parsers.parse(finding("56468", body("last_boot")), None).facts
        assert (
            fact.value
            == "reboot   system boot  6.8.0-1000-examp Sun Dec 28 09:00   still running"
        )
        assert isinstance(fact.value, str)

    def test_no_boot_line_fails(self):
        with pytest.raises(ParseError, match="no reboot system boot line"):
            last_boot.parse({"plugin_text": "wtmp begins Mon Dec  1 00:00:00 2026\n"})


def console(*overrides):
    """One host with a current result of each fact plugin; ``overrides`` swap one plugin's output, or drop it with None."""
    out = Console()
    texts = {
        "19506": body("scan_information"),
        "117887": body("local_checks"),
        "163103": body("restart_required"),
        "56468": body("last_boot"),
        "90191": metadata(f"instanceId: {INSTANCE}", f"imageId: {IMAGE}"),
    }
    texts.update(dict(overrides))
    rows = []
    for port, (plugin_id, text) in enumerate(texts.items()):
        out.plugins[plugin_id] = {
            "id": plugin_id,
            "name": f"Plugin {plugin_id}",
            "type": "local",
            "family": {"id": "2", "name": "General"},
        }
        if text is not None:
            # A fixture body is already wrapped; a built output is wrapped here.
            wrapped = (
                text
                if text.lstrip().startswith("<plugin_output>")
                else f"<plugin_output>\n{text}</plugin_output>"
            )
            rows.append(record(plugin=plugin_id, port=str(port), pluginText=wrapped))
    out.views["cumulative"] = rows
    return out


def host_facts():
    (row,) = TenableObservedHost.objects.all()
    return {
        name: getattr(row, name)
        for name in (
            "ec2_image_id",
            "scan_credentialed",
            "scan_type",
            "plugin_feed_version",
            "local_checks_available",
            "reboot_required",
            "reboot_packages",
            "last_boot_text",
        )
    }


EVERY_FACT = {
    "ec2_image_id": IMAGE,
    "scan_credentialed": True,
    "scan_type": "Normal",
    "plugin_feed_version": "202612280000",
    "local_checks_available": True,
    "reboot_required": True,
    "reboot_packages": ["linux-image-6.8.0-1000-example", "libc6"],
    "last_boot_text": "reboot   system boot  6.8.0-1000-examp Sun Dec 28 09:00   still running",
}


@pytest.mark.django_db
@pytest.mark.usefixtures("secrets")
class TestARun:
    @pytest.fixture(autouse=True)
    def routes(self, monkeypatch):
        monkeypatch.setattr(
            Console, "adapter", _with_plugin_routes(Console.adapter, *FACT_PLUGINS)
        )

    def test_a_run_sets_every_fact_on_the_observed_host(self, monkeypatch):
        run(monkeypatch, console())
        assert host_facts() == EVERY_FACT

    def test_a_later_run_that_states_nothing_keeps_the_last_values(self, monkeypatch):
        run(monkeypatch, console())
        run(monkeypatch, console(*((plugin_id, None) for plugin_id in FACT_PLUGINS)))
        assert host_facts() == EVERY_FACT

    def test_two_results_that_disagree_clear_the_fact_and_are_counted(
        self, monkeypatch
    ):
        run(monkeypatch, console())
        disagreeing = console(("152742", "Protocol : LOCAL\n"))
        disagreeing.views["cumulative"].append(
            record(
                plugin="19506",
                port="9",
                pluginText="<plugin_output>\nInformation about this scan :\nCredentialed checks : no\n</plugin_output>",
            )
        )
        last = run(monkeypatch, disagreeing)
        stated = host_facts()
        # The second 19506 result prints no scan type or feed version, so only the credentialed answer disagrees.
        assert (
            stated["scan_credentialed"],
            stated["scan_type"],
            stated["local_checks_available"],
        ) == (None, "Normal", True)
        assert last.counters["host_fact_conflicts"] == 1

    def test_a_mitigated_result_states_nothing(self, monkeypatch):
        mitigated = console(*((plugin_id, None) for plugin_id in FACT_PLUGINS))
        mitigated.views["patched"] = [
            record(
                plugin="163103",
                port="0",
                pluginText=body("restart_required"),
            )
        ]
        run(monkeypatch, mitigated)
        assert host_facts()["reboot_required"] is None


class TestFailClosedOnFreeText:
    """AI review on #130: a hedge is not a fact, and a line that is not the field's form is never copied."""

    @pytest.mark.parametrize(
        ("text", "why"),
        [
            ("A reboot may be required.\n", "no sentence"),
            ("The host might require a restart.\n", "hedges"),
            (
                "A restart is required.\n\nThe following packages require a restart:\n  libc6\n  Account: root\n",
                "not one package name",
            ),
            (
                "A restart is required.\n\nThe following packages require a restart:\n  libc6 and more\n",
                "not one package name",
            ),
        ],
    )
    def test_the_restart_parser_refuses_a_hedge_or_a_line_that_is_no_package(
        self, text, why
    ):
        with pytest.raises(ParseError, match=why):
            restart_required.parse({"plugin_text": text})

    @pytest.mark.parametrize(
        "text",
        [
            "A restart is required if the kernel was updated.\n",
            "A reboot is required unless livepatch applied the update.\n",
            "The host requires a restart when the update completes.\n",
            "A restart is required once the packages are installed.\n",
            "IF a new kernel is installed, a reboot is required.\n",
        ],
        ids=["if", "unless", "when", "once", "upper case"],
    )
    def test_the_restart_parser_refuses_a_conditional_restart(self, text):
        """tenable-tap#131: a restart that holds only on a condition is not the flag being set."""
        with pytest.raises(ParseError, match="makes it conditional"):
            restart_required.parse({"plugin_text": text})

    def test_a_word_that_only_contains_a_condition_is_not_one(self):
        text = "A restart is required; Wifi drivers changed.\n"
        assert facts("163103", text)["reboot_required"] is True

    def test_a_package_with_an_architecture_is_one_package(self):
        text = "A restart is required.\n\nThe following packages require a restart:\n  libc6:amd64\n"
        assert facts("163103", text)["reboot_packages"] == ["libc6:amd64"]

    @pytest.mark.parametrize(
        "value",
        ["yes, but authentication failed", "yes (partial)", "yesterday"],
    )
    def test_a_yes_in_any_other_form_is_not_a_credentialed_scan(self, value):
        with pytest.raises(ParseError, match="neither yes nor no"):
            scan_information.parse(
                {
                    "plugin_text": f"Information about this scan :\nCredentialed checks : {value}\n"
                }
            )

    @pytest.mark.parametrize("value", ["yes", "Yes", "yes, as 'example-user' via ssh"])
    def test_yes_alone_or_in_the_public_form_is_credentialed(self, value):
        text = f"Information about this scan :\nCredentialed checks : {value}\n"
        assert facts("19506", text)["scan_credentialed"] is True

    def test_an_unrelated_package_list_is_not_the_restart_list(self):
        text = "Installed packages:\n  openssl\n\nA restart is required.\n"
        assert facts("163103", text) == {
            "reboot_required": True,
            "reboot_packages": None,
        }

    def test_a_credentialed_line_above_the_heading_is_no_part_of_it(self):
        with pytest.raises(ParseError, match="not exactly one credentialed"):
            scan_information.parse(
                {
                    "plugin_text": "Credentialed checks : yes\nInformation about this scan :\n"
                }
            )

    @pytest.mark.parametrize(
        ("line", "why"),
        [
            (
                "Scan type : Normal; see the policy 'Example policy'\n",
                "scan type value",
            ),
            ("Plugin feed version : 2026-12-28\n", "plugin feed version value"),
        ],
    )
    def test_the_scan_information_parser_refuses_a_value_of_another_form(
        self, line, why
    ):
        with pytest.raises(ParseError, match=why):
            scan_information.parse(
                {
                    "plugin_text": "Information about this scan :\nCredentialed checks : yes\n"
                    + line
                }
            )


OTHER_INSTANCE = "i-0fedcba9876543210"


@pytest.mark.django_db
@pytest.mark.usefixtures("secrets")
class TestTheMachineChanges:
    """AI review on #130: a fact belongs to the machine it was read from."""

    @pytest.fixture(autouse=True)
    def routes(self, monkeypatch):
        monkeypatch.setattr(
            Console, "adapter", _with_plugin_routes(Console.adapter, *FACT_PLUGINS)
        )

    def test_the_image_id_comes_only_from_the_run_that_decides_the_instance(
        self, monkeypatch
    ):
        run(monkeypatch, console())
        run(monkeypatch, console(("90191", metadata(f"instanceId: {INSTANCE}"))))
        assert host_facts()["ec2_image_id"] is None

    def test_one_result_with_two_disagreeing_image_ids_clears_it(self, monkeypatch):
        run(monkeypatch, console())
        run(
            monkeypatch,
            console(
                (
                    "90191",
                    metadata(
                        f"instanceId: {INSTANCE}",
                        f"imageId: {IMAGE}",
                        "ami-id: ami-0fedcba9876543210",
                    ),
                )
            ),
        )
        assert host_facts()["ec2_image_id"] is None

    def test_another_instance_clears_every_fact_it_does_not_state(self, monkeypatch):
        run(monkeypatch, console())
        others = [
            (plugin_id, None)
            for plugin_id in FACT_PLUGINS
            if plugin_id not in ("90191", "56468")
        ]
        run(
            monkeypatch,
            console(*others, ("90191", metadata(f"instanceId: {OTHER_INSTANCE}"))),
        )
        stated = host_facts()
        assert stated["last_boot_text"] == EVERY_FACT["last_boot_text"]
        assert {
            name: value for name, value in stated.items() if name != "last_boot_text"
        } == dict.fromkeys((n for n in EVERY_FACT if n != "last_boot_text"), None)

    def test_a_complete_read_clears_what_it_no_longer_states(self, monkeypatch):
        run(monkeypatch, console())
        others = [
            (plugin_id, None) for plugin_id in FACT_PLUGINS if plugin_id != "90191"
        ]
        run(
            monkeypatch,
            console(
                *others,
                ("90191", metadata(f"instanceId: {INSTANCE}", f"imageId: {IMAGE}")),
            ),
        )
        assert host_facts() == {**dict.fromkeys(EVERY_FACT), "ec2_image_id": IMAGE}

    def test_a_read_that_cannot_conclude_by_absence_keeps_what_it_does_not_state(
        self, monkeypatch
    ):
        run(monkeypatch, console())
        others = [
            (plugin_id, None)
            for plugin_id in FACT_PLUGINS
            if plugin_id not in ("90191", "19506")
        ]
        partial = console(
            *others,
            ("90191", metadata(f"instanceId: {INSTANCE}", f"imageId: {IMAGE}")),
            ("19506", "Information about this scan :\nCredentialed checks : no\n"),
        )
        partial.invalid = {"patched"}
        last = run(monkeypatch, partial)
        # The read is partial, and it did write: the fact it states changed, and the ones it does not state stayed.
        assert last.scopes[("repository", "1")]["status"] == "partial"
        assert host_facts() == {**EVERY_FACT, "scan_credentialed": False}

    def test_a_restart_flag_that_resolved_after_a_reboot_is_no_longer_stated(
        self, monkeypatch
    ):
        run(monkeypatch, console())
        rebooted = console(("163103", None))
        rebooted.views["patched"] = [
            record(plugin="163103", port="2", pluginText=body("restart_required"))
        ]
        run(monkeypatch, rebooted)
        stated = host_facts()
        assert (stated["reboot_required"], stated["reboot_packages"]) == (None, None)
        assert (
            stated["scan_credentialed"] is True
            and stated["last_boot_text"] == EVERY_FACT["last_boot_text"]
        )

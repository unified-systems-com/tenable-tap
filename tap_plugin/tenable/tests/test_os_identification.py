"""The host's operating system from plugins 11936 and 209654, and how the package list takes it (req-tenable-parsers-12).

The output shapes are documented from public sample output and Tenable's plugin pages, not observed; the values here are
synthetic.
"""

import json
import pathlib

import jsonschema
import pytest

from tap_plugin.tenable import parsers
from tap_plugin.tenable.parsers import _os_identity as os_identity
from tap_plugin.tenable.parsers import software_enumeration

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
PARSERS = pathlib.Path(parsers.__file__).parent

pytestmark = pytest.mark.spec("req-tenable-parsers-12")


def reading(
    name, confidence="100", method="LinuxDistribution", label="Confidence level"
):
    return f"Remote operating system : {name}\n{label} : {confidence}\nMethod : {method}\n\nThe remote host is running {name}\n"


def read(plugin_id, text):
    return parsers.parse({"plugin_id": plugin_id, "plugin_text": text}, None, "General")


def fixture(name):
    return parsers.unwrap(
        (FIXTURES / f"{name}.txt").read_text().partition("\n")[2].strip()
    )


class TestTheReadings:
    def test_the_11936_fixture_is_one_authoritative_reading(self):
        parsed = read("11936", fixture("os_identification"))
        assert parsed.state == "parsed" and parsed.version == "os_identification/1"
        (only,) = parsed.systems
        assert (
            only.names,
            only.confidence,
            only.method,
            only.os_id,
            only.version_id,
            only.authoritative,
        ) == (("Amazon Linux 2023",), 100, "LinuxDistribution", "amzn", "2023", True)
        assert only.source() == "11936 LinuxDistribution 100"

    def test_the_209654_fixture_is_one_block_per_candidate(self):
        parsed = read("209654", fixture("os_fingerprints"))
        assert parsed.state == "parsed"
        first, second = parsed.systems
        assert (first.os_id, first.version_id, first.authoritative) == (
            "ubuntu",
            "22.04",
            True,
        )
        assert second.names == ("Linux Kernel 5.15", "Linux Kernel 6.1")
        assert (second.os_id, second.authoritative) == (None, False)

    @pytest.mark.parametrize(
        ("text", "authoritative"),
        [
            (reading("Amazon Linux 2"), True),
            (reading("Amazon Linux 2", label="Confidence Level"), True),
            (reading("Amazon Linux 2", method="uname"), True),
            (reading("Amazon Linux 2", confidence="95"), False),
            (reading("Amazon Linux 2", method="SinFP"), False),
            (reading("Microsoft Windows Server 2019"), False),
            (
                "Remote operating system : Amazon Linux 2\nAmazon Linux 2023\nConfidence level : 100\nMethod : LinuxDistribution\n",
                False,
            ),
        ],
        ids=[
            "credentialed",
            "capital L",
            "uname",
            "below 100",
            "a fingerprint",
            "a name that maps to nothing",
            "two names",
        ],
    )
    def test_only_one_mapped_name_at_100_by_a_direct_method_is_authoritative(
        self, text, authoritative
    ):
        (only,) = read("11936", text).systems
        assert only.authoritative is authoritative

    @pytest.mark.parametrize(
        "text",
        [
            "Remote operating system : Amazon Linux 2\nMethod : LinuxDistribution\n",
            "Remote operating system : Amazon Linux 2\nConfidence level : high\nMethod : LinuxDistribution\n",
            "Remote operating system : Amazon Linux 2\nConfidence level : 100\n",
            reading("Amazon Linux 2") + reading("Ubuntu 22.04"),
            "Remote operating system : Amazon Linux 2\n\nConfidence level : 100\nMethod : uname\n",
            "nothing here",
            reading("Amazon Linux 2", confidence="101"),
        ],
        ids=[
            "no confidence",
            "a confidence that is no number",
            "no method",
            "two readings",
            "a blank line inside",
            "no reading",
            "a confidence above 100",
        ],
    )
    def test_an_11936_output_it_cannot_read_fails_the_finding(self, text):
        assert read("11936", text).state == "parser_failed"

    def test_a_209654_output_without_its_heading_or_any_block_fails(self):
        assert read("209654", reading("Amazon Linux 2")).state == "parser_failed"
        assert (
            read("209654", "Following OS Fingerprints were found\n\n").state
            == "parser_failed"
        )


class TestTheNames:
    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            (
                "Linux Kernel 3.10.35-43.137.amzn1.x86_64 on Amazon Linux AMI 2014.03",
                ("amzn", "2014.03"),
            ),
            ("Amazon Linux 2", ("amzn", "2")),
            ("Amazon Linux 2023.6.20241111", ("amzn", "2023")),
            ("Amazon Linux", ("amzn", None)),
            ("Red Hat Enterprise Linux Server 6.10", ("rhel", "6.10")),
            (
                "Linux Kernel 3.10.0-1160.el7.x86_64 on Red Hat Enterprise Linux Server release 7.9 (Maipo)",
                ("rhel", "7.9"),
            ),
            ("Red Hat Enterprise Linux 9", ("rhel", None)),
            ("Linux Kernel 3.0 on Ubuntu 12.04 (precise)", ("ubuntu", "12.04")),
            ("Ubuntu 22.04.4 LTS", ("ubuntu", "22.04")),
            ("Debian 12.5 (bookworm)", ("debian", "12")),
            ("Oracle Linux Server 8.9", ("ol", "8.9")),
            ("Rocky Linux 9.3", ("rocky", "9.3")),
            ("AlmaLinux 9.3", ("almalinux", "9.3")),
            ("CentOS Linux 7.9.2009", ("centos", "7")),
            ("SUSE Linux Enterprise Server 15 SP5", ("sles", "15.5")),
            ("Alpine Linux 3.19.1", ("alpine", "3.19.1")),
            ("Linux Kernel 2.6", (None, None)),
            ("Microsoft Windows Server 2019", (None, None)),
        ],
    )
    def test_a_name_maps_to_its_os_release_id_and_version(self, name, expected):
        assert os_identity.read_name(name) == expected

    def test_the_data_file_meets_its_schema_and_every_id_is_a_distro_computing_core_accepts(
        self,
    ):
        from tap_plugin.computing_core.package_identity import distro_problem

        data = json.loads((PARSERS / "os_names.json").read_text())
        schema = json.loads((PARSERS / "os_names.schema.json").read_text())
        jsonschema.validate(data, schema)
        for entry in data["distributions"]:
            assert distro_problem(entry["ecosystem"], entry["os_id"]) is None
            for name in entry["names"]:
                assert name["source"].strip()


def observed(plugin_id, os_id, version_id="1", authoritative=True):
    return parsers.OsObservation(
        ("n",),
        100,
        "LinuxDistribution",
        os_id,
        version_id,
        authoritative,
        plugin_id,
        "e",
    )


class TestTheAuthority:
    def test_11936_comes_before_209654(self):
        choice = os_identity.choose(
            [observed("209654", "ubuntu"), observed("11936", "amzn")]
        )
        assert choice.chosen.os_id == "amzn" and not choice.conflict

    def test_209654_is_used_when_11936_has_no_authoritative_reading(self):
        choice = os_identity.choose(
            [
                observed("11936", "amzn", authoritative=False),
                observed("209654", "ubuntu"),
            ]
        )
        assert choice.chosen.os_id == "ubuntu"

    def test_two_different_authoritative_readings_name_none(self):
        choice = os_identity.choose(
            [observed("209654", "ubuntu"), observed("209654", "debian")]
        )
        assert (choice.chosen, choice.conflict) == (None, True)

    def test_no_authoritative_reading_names_none_without_a_conflict(self):
        assert os_identity.choose(
            [observed("11936", "amzn", authoritative=False)]
        ) == os_identity.Choice(None)


def banner(os_name):
    return (
        f"Here is the list of packages installed on the remote {os_name} system :\n\n"
    )


RHEL_LIST = (
    "zlib-1.2.11-25.el8.x86_64|(none)\nredhat-release-8.9-0.1.el8.x86_64|(none)\n"
)
AMZN_LIST = "bash-5.2.15-1.amzn2023.0.2.x86_64|(none) Thu 01 Feb 2024 10:00:00 AM UTC|Amazon Linux|Amazon Linux\n"


def listed(os_name, lines, host_os=None):
    return parsers.parse(
        {"plugin_id": "22869", "plugin_text": banner(os_name) + lines},
        None,
        "General",
        host_os,
    )


def host(os_id, version_id="1"):
    return {
        "os_id": os_id,
        "version_id": version_id,
        "source": "11936 LinuxDistribution 100",
    }


@pytest.mark.spec("req-tenable-parsers-11")
class TestThePackageListTakesTheHostsDistribution:
    def test_an_agreeing_banner_and_tag_key_by_the_host(self):
        parsed = listed("Red Hat Linux", RHEL_LIST, host("rhel"))
        assert {p.distro for p in parsed.packages} == {"rhel"}
        assert parsed.distro == parsers.DistroDecision("host_os")

    def test_a_host_the_banner_cannot_confirm_is_keyed_by_its_reading(self):
        lines = "zlib-1.2.11-25.el8.x86_64|(none)\noraclelinux-release-8.9-1.0.4.el8.x86_64|(none)\n"
        parsed = listed("Red Hat Linux", lines, host("ol"))
        assert {p.distro for p in parsed.packages} == {"ol"}
        assert parsed.distro == parsers.DistroDecision("host_os")

    def test_a_disagreeing_banner_and_tag_are_named_and_the_host_still_keys(self):
        parsed = listed("Red Hat Linux", RHEL_LIST, host("amzn"))
        assert {p.distro for p in parsed.packages} == {"amzn"}
        assert parsed.distro == parsers.DistroDecision(
            "host_os", ("banner", "release_tag")
        )

    def test_lines_of_another_ecosystem_key_nothing(self):
        parsed = listed("Red Hat Linux", RHEL_LIST, host("ubuntu"))
        assert {p.distro for p in parsed.packages} == {None}
        assert parsed.distro == parsers.DistroDecision("none", ("ecosystem",))

    def test_with_no_reading_the_banner_is_the_fallback(self):
        parsed = listed("Amazon Linux", AMZN_LIST)
        assert {p.distro for p in parsed.packages} == {"amzn"}
        assert parsed.distro == parsers.DistroDecision("banner")

    def test_a_name_the_table_does_not_hold_is_read_and_keyed_only_by_the_host(self):
        lines = "zypper-1.14.68-150500.3.3.1.x86_64|(none)\n"
        alone = listed("SuSE Linux", lines)
        assert alone.state == "parsed"
        assert {p.distro for p in alone.packages} == {None}
        assert alone.distro == parsers.DistroDecision("none")
        with_host = listed("SuSE Linux", lines, host("sles", "15.5"))
        assert {p.distro for p in with_host.packages} == {"sles"}

    def test_the_format_is_the_lines_own_whatever_the_banner_says(self):
        lines = "ii   acl  2.3.2-1build1.1  arm64  access control list\n"
        parsed = listed("Red Hat Linux", lines, host("ubuntu", "24.04"))
        assert [(p.ecosystem, p.distro) for p in parsed.packages] == [("deb", "ubuntu")]

    def test_a_list_no_format_reads_fails(self):
        parsed = listed("Gentoo Linux", "sys-libs/zlib-1.2.13-r1\n")
        assert parsed.state == "parser_failed"

    def test_the_shape_counts_where_the_distribution_came_from(self):
        shape = software_enumeration.classify(
            banner("Red Hat Linux") + RHEL_LIST, host("ol")
        )
        assert (shape["format"], shape["banner_distro"], shape["confirmed"]) == (
            "rpm",
            "rhel",
            True,
        )
        assert shape["decision"] == parsers.DistroDecision("host_os", ("banner",))

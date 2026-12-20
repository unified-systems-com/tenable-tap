"""Software Enumeration (SSH), plugin 22869: each host's full package list (req-tenable-parsers-11, Q278a).

The output is documented from public fixtures, not observed; the values here are synthetic.
"""

import pathlib

import pytest
from tap_plugin.computing_core.models import Package

from tap_plugin.tenable import parsers
from tap_plugin.tenable.models import TenableFinding
from tap_plugin.tenable.parsers import (
    LinesNotRead,
    PackageObservation,
    software_enumeration,
)
from tap_plugin.tenable.tests import test_collector_parsing
from tap_plugin.tenable.tests.test_collector_findings import (  # noqa: F401 — fixtures
    Console,
    live,
    no_sockets,
    record,
    run,
    secrets,
)

PLUGIN = "22869"
FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "software_enumeration.txt"


def banner(os_name):
    return (
        f"Here is the list of packages installed on the remote {os_name} system :\n\n"
    )


def read(text):
    return parsers.parse({"plugin_id": PLUGIN, "plugin_text": text}, None, "General")


def keys(parsed):
    return [
        (p.ecosystem, p.distro, p.name, p.version, p.mapping_unambiguous)
        for p in parsed.packages
    ]


pytestmark = pytest.mark.spec("req-tenable-parsers-11")


class TestTheParser:
    def test_it_is_registered_by_plugin_id_whatever_the_family(self):
        assert parsers.registry().find(PLUGIN, None) is software_enumeration
        assert parsers.registry().find(PLUGIN, "General") is software_enumeration

    def test_the_fixture_reads_both_rpm_epoch_forms_and_skips_the_signing_key(self):
        parsed = read(FIXTURE.read_text().partition("\n")[2])
        assert (parsed.state, parsed.version, parsed.lines_not_read) == (
            "parsed",
            "software_enumeration/2",
            0,
        )
        assert keys(parsed) == [
            ("rpm", "rhel", "zlib", "1.2.11-25.el8", True),
            ("rpm", "rhel", "openssl-libs", "1.1.1k-12.el8_9", True),
            ("rpm", "rhel", "tzdata", "2024a-1.el8", True),
            ("rpm", "rhel", "redhat-release", "8.9-0.1.el8", True),
        ]
        assert (
            parsed.packages[1].evidence
            == "openssl-libs-1.1.1k-12.el8_9.x86_64|1|Thu 01 Feb 2024 10:00:00 AM UTC|Red Hat, Inc."
        )
        assert parsed.packages[0].package_key() == {
            "ecosystem": "rpm",
            "distro": "rhel",
            "name": "zlib",
            "version": "1.2.11-25.el8",
        }

    def test_dpkg_reads_installed_packages_only_and_drops_a_matching_multiarch_suffix(
        self,
    ):
        text = banner("Ubuntu Linux") + (
            "Desired=Unknown/Install/Remove/Purge/Hold\n"
            "| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n"
            "|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n"
            "||/ Name  Version  Architecture  Description\n"
            "+++-====-=======-============-===========\n"
            "  ii   acl  2.3.2-1build1.1  arm64  access control list - utilities\n"
            "  ii   libc6:arm64  2.39-0ubuntu8.3  arm64  GNU C Library: Shared libraries\n"
            "  ii   vim  2:9.1.0016-1ubuntu7.2  arm64  Vi IMproved\n"
            "  rc   oldpkg  1.0-1  arm64  removed, configuration left\n"
        )
        parsed = read(text)
        assert parsed.lines_not_read == 0
        assert keys(parsed) == [
            ("deb", "ubuntu", "acl", "2.3.2-1build1.1", True),
            ("deb", "ubuntu", "libc6", "2.39-0ubuntu8.3", True),
            ("deb", "ubuntu", "vim", "2:9.1.0016-1ubuntu7.2", True),
        ]

    def test_a_multiarch_suffix_that_is_not_the_lines_architecture_is_not_read(self):
        parsed = read(
            banner("Debian Linux") + "ii   libc6:i386  2.36-9  amd64  GNU C Library\n"
        )
        assert (parsed.packages, parsed.lines_not_read) == ([], 1)

    def test_apk_reads_name_version_release(self):
        parsed = read(
            banner("Alpine Linux") + "  musl-1.2.4-r2\n  py3-setuptools-68.0.0-r0\n"
        )
        assert keys(parsed) == [
            ("apk", "alpine", "musl", "1.2.4-r2", True),
            ("apk", "alpine", "py3-setuptools", "68.0.0-r0", True),
        ]

    @pytest.mark.parametrize(
        ("os_name", "lines", "unread"),
        [
            (
                "Red Hat Linux",
                "zlib-1.2.11-25.el8|(none)\nnot a package line\nzlib-1.2.11|(none)\nopenssl-1.1.1k-12.el8|later\n",
                3,
            ),
            ("Ubuntu Linux", "ii acl\nsomething else entirely\n", 2),
            ("Alpine Linux", "musl-1.2.4\nmusl 1.2.4-r2\n", 2),
        ],
    )
    def test_a_line_it_cannot_read_is_counted_never_dropped(
        self, os_name, lines, unread
    ):
        parsed = read(banner(os_name) + lines)
        assert parsed.state == "parsed" and parsed.lines_not_read == unread

    def test_there_is_no_limit_on_the_number_of_packages(self):
        many = "".join(f"pkg{n}-1.0-1.el9.x86_64|(none)\n" for n in range(25_000))
        parsed = read(banner("Red Hat Linux") + many)
        assert len(parsed.packages) == 25_000 and parsed.lines_not_read == 0

    @pytest.mark.spec("req-tenable-parsers-7")
    @pytest.mark.parametrize(
        "text",
        [
            "zlib-1.2.11-25.el8|(none)\n",
            banner("Red Hat Linux") + banner("Red Hat Linux"),
            banner("Mac OS X") + "Safari 17.0\n",
            banner("Some Unknown Linux") + "zlib-1.2.11-25.el8|(none)\n",
        ],
        ids=[
            "no banner",
            "two banners",
            "an OS it does not read",
            "an unknown OS name",
        ],
    )
    def test_output_it_cannot_place_fails_the_finding(self, text):
        parsed = read(text)
        assert (parsed.state, parsed.packages, parsed.lines_not_read) == (
            "parser_failed",
            None,
            None,
        )

    @pytest.mark.parametrize(
        ("os_name", "distro"),
        [
            ("Amazon Linux", "amzn"),
            ("Amazon Linux AMI", "amzn"),
            ("CentOS Linux", "centos"),
            ("Rocky Linux", "rocky"),
            ("Alma Linux", "almalinux"),
            ("VMware PhotonOS", "photon"),
            ("EulerOS", "euleros"),
        ],
    )
    def test_each_added_rpm_name_keys_its_distribution(self, os_name, distro):
        parsed = read(
            banner(os_name)
            + "bash-5.2.15-1.amzn2023.0.2.x86_64|(none) Thu 01 Feb 2024 10:00:00 AM UTC|Amazon Linux|Amazon Linux\n"
        )
        assert parsed.state == "parsed" and parsed.lines_not_read == 0
        assert keys(parsed) == [("rpm", distro, "bash", "5.2.15-1.amzn2023.0.2", True)]

    @pytest.mark.parametrize(
        ("release_lines", "distro"),
        [
            ("redhat-release-9.4-0.5.el9.x86_64|(none)\n", "rhel"),
            ("redhat-release-server-7.9-6.el7_9.x86_64|(none)\n", "rhel"),
            ("", None),
            ("redhat-release-39-1.fc39.noarch|(none)\n", None),
            (
                "redhat-release-server-7.9-6.0.1.el7_9.x86_64|(none)\noraclelinux-release-7.9-1.0.9.el7.x86_64|(none)\n",
                None,
            ),
            ("fedora-release-39-36.noarch|(none)\n", None),
            (
                "redhat-release-8.9-0.1.el8.x86_64|(none)\noraclelinux-release-el8-1.0-35.el8.x86_64|(none)\n",
                None,
            ),
            ("redhat-release-notes-8.9-1.el8.noarch|(none)\n", None),
            (
                "redhat-release-8.5-0.8.el8.x86_64|(none)\ncentos-linux-release-8.5-1.2111.el8.noarch|(none)\n",
                None,
            ),
        ],
        ids=[
            "rhel 9",
            "rhel 7 variant",
            "no release package",
            "a fedora tag",
            "oracle's release package",
            "fedora's release package",
            "a variant of oracle's release package",
            "a package only named like red hat's",
            "centos 8's release package",
        ],
    )
    def test_red_hat_linux_keys_rhel_only_when_the_list_confirms_it(
        self, release_lines, distro
    ):
        parsed = read(
            banner("Red Hat Linux")
            + "zlib-1.2.11-25.el8.x86_64|(none)\n"
            + release_lines
        )
        assert parsed.state == "parsed" and parsed.lines_not_read == 0
        assert {p.distro for p in parsed.packages} == {distro}
        assert all(
            (p.package_key() is None) == (distro is None) for p in parsed.packages
        )

    @pytest.mark.parametrize(
        ("base_files", "distro"),
        [
            ("12.4+deb12u7", "debian"),
            ("13.8", "debian"),
            ("13ubuntu10.1", None),
            ("1:2024.4.1", None),
            (None, None),
        ],
    )
    def test_debian_linux_keys_debian_only_when_base_files_confirms_it(
        self, base_files, distro
    ):
        lines = "ii   acl  2.3.1-3  amd64  access control list\n"
        if base_files:
            lines += f"ii   base-files  {base_files}  amd64  Debian base system\n"
        parsed = read(banner("Debian Linux") + lines)
        assert parsed.state == "parsed"
        assert {p.distro for p in parsed.packages} == {distro}

    @pytest.mark.parametrize("os_name", ["Red Hat Linux", "Some Unknown Linux"])
    def test_the_empty_list_sentence_is_an_observed_empty_result(self, os_name):
        parsed = read(
            f"\nThere are no packages installed on the remote {os_name} system.\n"
        )
        assert (parsed.state, parsed.packages, parsed.lines_not_read) == (
            "parsed",
            [],
            0,
        )
        assert (
            software_enumeration.match_shape(
                f"There are no packages installed on the remote {os_name} system."
            )
            == "software enumeration: an empty package list"
        )

    def test_the_empty_sentence_without_its_full_stop_is_not_an_empty_list(self):
        parsed = read(
            "There are no packages installed on the remote Red Hat Linux system\n"
        )
        assert parsed.state == "parser_failed"

    def test_the_empty_sentence_beside_other_text_is_not_an_empty_list(self):
        parsed = read(
            "There are no packages installed on the remote Red Hat Linux system.\nzlib-1.2.11-25.el8|(none)\n"
        )
        assert parsed.state == "parser_failed"

    def test_text_before_the_banner_is_counted_not_skipped(self):
        parsed = read(
            "unexpected package line\n\n" + banner("Alpine Linux") + "musl-1.2.4-r2\n"
        )
        assert (len(parsed.packages), parsed.lines_not_read) == (1, 1)

    def test_an_empty_list_after_the_banner_is_an_observed_empty_result(self):
        parsed = read(banner("Debian Linux"))
        assert (parsed.state, parsed.packages, parsed.lines_not_read) == (
            "parsed",
            [],
            0,
        )

    def test_other_parsers_count_no_lines(self):
        parsed = parsers.parse(
            {
                "plugin_id": "22964",
                "plugin_text": "A web server is running on this port.",
            },
            None,
            None,
        )
        assert parsed.lines_not_read is None

    def test_the_shape_names_the_format_and_counts_but_no_value(self):
        body = FIXTURE.read_text().partition("\n")[2]
        assert (
            software_enumeration.match_shape(parsers.unwrap(body))
            == "software enumeration (rpm): 4 package(s), 0 line(s) not read"
        )
        assert (
            software_enumeration.match_shape(banner("Mac OS X"))
            == "no match: an operating system this parser does not read"
        )
        assert (
            software_enumeration.match_shape("nothing")
            == "no match: no single package list banner"
        )

    def test_parse_returns_packages_and_one_count(self):
        found = software_enumeration.parse(
            {"plugin_text": banner("Alpine Linux") + "musl-1.2.4-r2\n"}
        )
        assert [type(o) for o in found] == [PackageObservation, LinesNotRead]


@pytest.fixture(autouse=True)
def enumeration_route(monkeypatch):
    from tap_plugin.tenable.tests.test_collector_findings import Console as ConsoleClass

    monkeypatch.setattr(
        ConsoleClass,
        "adapter",
        test_collector_parsing._with_plugin_routes(ConsoleClass.adapter, PLUGIN),
    )


def enumeration_console(text):
    console = Console()
    console.plugins[PLUGIN] = {
        "id": PLUGIN,
        "name": "Software Enumeration (SSH)",
        "type": "local",
        "family": {"id": "2", "name": "General"},
    }
    console.views["cumulative"] = [
        record(
            plugin=PLUGIN,
            port="0",
            pluginText=f"<plugin_output>\n{text}</plugin_output>",
        )
    ]
    return console


@pytest.mark.django_db
@pytest.mark.usefixtures("secrets")
class TestCollected:
    def test_each_package_lands_and_is_linked_and_the_unread_lines_are_counted(
        self, monkeypatch
    ):
        text = (
            banner("Ubuntu Linux")
            + "ii   acl  2.3.2-1build1.1  arm64  access control list\nii   bash  5.2.21-2ubuntu4  arm64  GNU Bourne Again SHell\nnot a dpkg line\n"
        )
        last = run(monkeypatch, enumeration_console(text))
        row = TenableFinding.objects.get()
        assert (row.parse_state, row.parser_version, len(row.package_observations)) == (
            "parsed",
            "software_enumeration/2",
            2,
        )
        assert sorted(
            (p.ecosystem, p.distro, p.name, p.version) for p in Package.objects.all()
        ) == [
            ("deb", "ubuntu", "acl", "2.3.2-1build1.1"),
            ("deb", "ubuntu", "bash", "5.2.21-2ubuntu4"),
        ]
        assert live("FOUND_IN_PACKAGE__tenable").count() == 2
        assert last.counters["package_lines_not_read"] == 1

    def test_an_unconfirmed_shared_name_stores_its_packages_unkeyed_and_counts_them(
        self, monkeypatch
    ):
        last = run(
            monkeypatch,
            enumeration_console(
                banner("Red Hat Linux")
                + "zlib-1.2.11-25.el8.x86_64|(none)\noraclelinux-release-8.9-1.0.4.el8.x86_64|(none)\n"
            ),
        )
        row = TenableFinding.objects.get()
        assert (row.parse_state, len(row.package_observations)) == ("parsed", 2)
        assert not Package.objects.exists()
        assert not live("FOUND_IN_PACKAGE__tenable").exists()
        assert last.counters["packages_without_distro"] == 2

    def test_output_not_wrapped_in_plugin_output_is_read_the_same(self, monkeypatch):
        console = enumeration_console("")
        console.views["cumulative"] = [
            record(
                plugin=PLUGIN,
                port="0",
                pluginText=banner("Amazon Linux")
                + "bash-5.2.15-1.amzn2023.0.2.x86_64|(none) Thu 01 Feb 2024 10:00:00 AM UTC|Amazon Linux|Amazon Linux\n",
            )
        ]
        last = run(monkeypatch, console)
        assert TenableFinding.objects.get().parse_state == "parsed"
        assert [(p.distro, p.name) for p in Package.objects.all()] == [
            ("amzn", "bash")
        ]
        assert "packages_without_distro" not in last.counters

    def test_the_counter_is_recorded_as_zero_when_every_line_was_read(
        self, monkeypatch
    ):
        last = run(
            monkeypatch, enumeration_console(banner("Alpine Linux") + "musl-1.2.4-r2\n")
        )
        assert last.counters["package_lines_not_read"] == 0

    def test_no_counter_when_no_line_counting_parser_ran(self, monkeypatch):
        console = Console()
        console.views["cumulative"] = [record()]
        last = run(monkeypatch, console)
        assert "package_lines_not_read" not in last.counters

    def test_observations_too_large_to_store_are_a_counted_failure_and_the_batch_lands(
        self, monkeypatch
    ):
        from tap_plugin.tenable.collectors.tenable_collector import (
            collector as collector_module,
        )

        monkeypatch.setattr(collector_module, "FREE_TEXT_CEILING_BYTES", 400)
        text = banner("Alpine Linux") + "".join(f"pkg{n}-1.0-r0\n" for n in range(10))
        last = run(monkeypatch, enumeration_console(text))
        row = TenableFinding.objects.get()
        assert (row.parse_state, row.package_observations, row.parser_version) == (
            "parser_failed",
            None,
            "software_enumeration/2",
        )
        assert (
            last.counters["package_observations_over_ceiling"] == 1
            and last.counters["parser_failed"] == 1
        )
        assert not Package.objects.exists()
        assert last.counters["package_lines_not_read"] == 0

    def test_the_ceiling_guard_covers_every_package_parser(self, monkeypatch):
        from tap_plugin.tenable.collectors.tenable_collector import (
            collector as collector_module,
        )

        monkeypatch.setattr(
            Console,
            "adapter",
            test_collector_parsing._with_plugin_routes(
                Console.adapter, test_collector_parsing.USN
            ),
        )
        monkeypatch.setattr(collector_module, "FREE_TEXT_CEILING_BYTES", 100)
        last = run(
            monkeypatch,
            test_collector_parsing.package_console(
                text=test_collector_parsing.DEB_OUTPUT
            ),
        )
        assert TenableFinding.objects.get().parse_state == "parser_failed"
        assert last.counters["package_observations_over_ceiling"] == 1
        assert "package_lines_not_read" not in last.counters

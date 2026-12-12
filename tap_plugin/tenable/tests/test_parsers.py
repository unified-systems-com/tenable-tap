"""The parser registry, its contract and the parsers themselves (req-tenable-parsers).

No database: parsers are pure functions over a finding's fields.
"""

import ast
import pathlib

import pytest

from tap_plugin.tenable import parsers
from tap_plugin.tenable.parsers import InstanceObservation, PackageObservation, ServiceObservation, aws_instance_metadata, compliance

PARSERS = pathlib.Path(parsers.__file__).parent
FIXTURES = pathlib.Path(__file__).parent / "fixtures"
#: What a parser module may import: nothing that reaches a file, a socket or the grid.
ALLOWED_IMPORTS = {"__future__", "re", "typing", "dataclasses", "collections.abc", "tap_plugin.tenable.parsers", "tap_plugin.tenable.parsers._packages"}
#: Modules in the package that are not per-format parsers: the shared cm: parser and private helpers.
NOT_FORMAT_PARSERS = {"compliance"}


def fixture(name):
    """A fixture's evidence marker and its body."""
    header, _, body = (FIXTURES / f"{name}.txt").read_text().partition("\n")
    return header, body


def finding(plugin_id, text, **over):
    return {"plugin_id": plugin_id, "plugin_text": text, "port": "443", "protocol": "TCP", **over}


@pytest.mark.spec("req-tenable-parsers-1")
def test_every_module_is_registered_and_every_registration_is_a_module():
    modules = {p.stem for p in PARSERS.glob("*.py") if not p.stem.startswith("_")} - NOT_FORMAT_PARSERS
    assert modules == set(parsers.REGISTERED)
    found = parsers.registry()
    assert {m.__name__.rsplit(".", 1)[-1] for m in [*found.by_plugin.values(), *found.by_family.values()]} == modules


@pytest.mark.spec("req-tenable-parsers-1")
def test_a_plugin_id_or_family_claimed_twice_is_refused(monkeypatch):
    monkeypatch.setattr(parsers, "REGISTERED", ("deb_packages", "deb_packages"))
    parsers.registry.cache_clear()
    try:
        with pytest.raises(ValueError, match="claimed by two parsers"):
            parsers.registry()
    finally:
        parsers.registry.cache_clear()


@pytest.mark.spec("req-tenable-parsers-1")
def test_a_plugin_id_is_matched_before_its_family():
    found = parsers.registry()
    assert found.find("22964", "Ubuntu Local Security Checks").__name__.endswith("service_detection")
    assert found.find("158869", "Ubuntu Local Security Checks").__name__.endswith("deb_packages")
    assert found.find("158869", None) is None


@pytest.mark.spec("req-tenable-parsers-4")
@pytest.mark.spec("req-tenable-parsers-8")
@pytest.mark.parametrize("name", parsers.REGISTERED)
def test_every_parser_is_pure_and_has_a_marked_fixture(name):
    tree = ast.parse((PARSERS / f"{name}.py").read_text())
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert imported <= ALLOWED_IMPORTS, imported - ALLOWED_IMPORTS
    header, body = fixture(name)
    assert header.startswith(("# fixture-evidence: documented", "# fixture-evidence: observed")), header
    assert body.strip()


@pytest.mark.spec("req-tenable-parsers-2")
@pytest.mark.spec("req-tenable-parsers-3")
def test_the_four_states():
    _, body = fixture("service_detection")
    assert parsers.parse(finding("22964", body), None).state == "parsed"
    no_parser = parsers.parse(finding("99999", "anything"), None)
    assert (no_parser.state, no_parser.stored(), no_parser.version) == ("no_parser", None, None)
    assert parsers.parse(finding("22964", "<plugin_output>unrelated</plugin_output>"), None).state == "parser_failed"
    assert parsers.parse(finding("19506", "Nessus version : 10.8.0"), None).state == "not_applicable"


@pytest.mark.spec("req-tenable-parsers-7")
def test_a_parser_that_breaks_fails_the_finding_and_does_not_raise(monkeypatch):
    def broken(_finding):
        raise KeyError("boom")

    module = parsers.registry().find("22964", None)
    monkeypatch.setattr(module, "parse", broken)
    assert parsers.parse(finding("22964", "x"), None).state == "parser_failed"


@pytest.mark.spec("req-tenable-parsers-5")
def test_parsing_changes_no_field_it_is_given():
    _, body = fixture("service_detection")
    given = finding("22964", body)
    before = dict(given)
    parsers.parse(given, "cpe:/a:apache:http_server")
    assert given == before


@pytest.mark.spec("req-tenable-parsers-6")
@pytest.mark.spec("req-tenable-observed-program-1")
def test_service_detection_names_the_service_and_quotes_its_sentence():
    _, body = fixture("service_detection")
    parsed = parsers.parse(finding("22964", body), None)
    assert parsed.services == [ServiceObservation("web server", "A web server is running on this port through TLSv1.2.")]
    assert parsed.packages == [] and parsed.stored() == []
    tls = parsers.parse(finding("22964", "A TLSv1.3 server answered on this port.\n"), None)
    assert tls.services[0].service_name == "TLSv1.3 server"


def test_the_wrapper_is_removed_only_when_it_wraps_the_whole_output():
    assert parsers.unwrap("<plugin_output>\nA\n</plugin_output>") == "\nA\n"
    assert parsers.unwrap("before <plugin_output>A</plugin_output>") == "before <plugin_output>A</plugin_output>"
    assert parsers.unwrap(None) == ""


@pytest.mark.spec("req-tenable-package-link-1")
def test_a_package_key_needs_all_three_parts_and_the_parsers_word():
    whole = PackageObservation("deb", None, "openssl", "3.0.2-0ubuntu1.10", None, None, "x", mapping_unambiguous=True)
    assert whole.package_key() == {"ecosystem": "deb", "name": "openssl", "version": "3.0.2-0ubuntu1.10"}
    assert PackageObservation("deb", None, "openssl", "3.0.2", None, None, "x", mapping_unambiguous=False).package_key() is None
    assert PackageObservation(None, "OpenSSL", "openssl", "3.0.2", None, None, "x", mapping_unambiguous=True).package_key() is None


DEB = "deb_packages"
RPM = "rpm_packages"


def family_finding(text):
    return finding("158869", text)


def test_the_deb_parser_reads_each_installed_and_fixed_pair():
    _, body = fixture(DEB)
    parsed = parsers.parse(family_finding(body), None, "Ubuntu Local Security Checks")
    assert [(p.ecosystem, p.name, p.version, p.fixed_version, p.mapping_unambiguous) for p in parsed.packages] == [
        ("deb", "libssl1.1", "1.1.1f-1ubuntu2.16", "1.1.1f-1ubuntu2.17", True),
        ("deb", "openssl", "1.1.1f-1ubuntu2.16", "1.1.1f-1ubuntu2.17", True),
    ]
    assert parsed.packages[1].evidence == "  - Installed package : openssl_1.1.1f-1ubuntu2.16\n  - Fixed package     : openssl_1.1.1f-1ubuntu2.17"
    debian = "Remote package installed : openssl_1.1.1n-0+deb11u3\nShould be                : openssl_1.1.1n-0+deb11u4\n"
    (one,) = parsers.parse(family_finding(debian), None, "Debian Local Security Checks").packages
    assert (one.name, one.version, one.fixed_version) == ("openssl", "1.1.1n-0+deb11u3", "1.1.1n-0+deb11u4")


def test_the_rpm_parser_splits_from_the_right_and_drops_the_architecture():
    _, body = fixture(RPM)
    parsed = parsers.parse(family_finding(body), None, "Red Hat Local Security Checks")
    assert [(p.ecosystem, p.name, p.version, p.fixed_version, p.mapping_unambiguous) for p in parsed.packages] == [
        ("rpm", "openssl", "1.0.2k-19.el7", "1.0.2k-22.el7_9", True),
        ("rpm", "openssl-libs", "1.0.2k-19.el7", "1.0.2k-22.el7_9", True),
    ]


def test_an_rpm_epoch_is_kept_but_is_not_a_package_key():
    (one,) = parsers.parse(family_finding("Remote package installed : openssl-1:1.0.2k-19.el7\n"), None, "CentOS Local Security Checks").packages
    assert (one.version, one.mapping_unambiguous, one.package_key()) == ("1:1.0.2k-19.el7", False, None)


@pytest.mark.spec("req-tenable-parsers-7")
def test_output_with_no_package_line_fails_the_family_parsers():
    assert parsers.parse(family_finding("nothing here"), None, "Ubuntu Local Security Checks").state == "parser_failed"
    assert parsers.parse(family_finding("Remote package installed : noversion\n"), None, "Red Hat Local Security Checks").state == "parser_failed"


def test_the_compliance_parser_is_not_a_per_plugin_parser():
    assert "compliance" not in parsers.REGISTERED and compliance.PARSER_VERSION


# The 90191/90427 fixture is reconstructed from the published NASL source of 90191 (v1.47), not observed on a console:
# unverified against a live Security Center. TODO(tenable-tap#60): re-check against the agent sample (A15).
@pytest.mark.spec("req-tenable-observed-host-2")
@pytest.mark.spec("req-tenable-parsers-6")
def test_the_instance_metadata_parser_proves_the_instance_id():
    _, body = fixture("aws_instance_metadata")
    parsed = parsers.parse(finding("90191", body, port="0", protocol="TCP"), None)
    assert parsed.state == "parsed"
    assert parsed.instances == [InstanceObservation(instance_id="i-0123456789abcdef0", evidence="- instanceId: i-0123456789abcdef0")]
    assert parsed.packages == [] and parsed.services == []
    assert parsed.version == "aws_instance_metadata/1"


@pytest.mark.spec("req-tenable-observed-host-2")
def test_the_hyphenated_item_and_an_eight_digit_id_are_read():
    text = "  It was possible to retrieve the following API items :\n\n    - instance-id: i-0123abcd\n"
    assert aws_instance_metadata.parse({"plugin_text": text}) == [InstanceObservation("i-0123abcd", "- instance-id: i-0123abcd")]


@pytest.mark.spec("req-tenable-observed-host-2")
@pytest.mark.parametrize(
    ("text", "why"),
    [
        ("    - accountId: 123456789012\n", "no instance id item"),
        ("    - instanceId: i-0123456789abcdef0\n    - instance-id: i-0fedcba9876543210\n", "more than one"),
        ("    - instanceId: i-0123456789ABCDEF0\n", "not an EC2 instance id"),
        ("    - instanceId: i-0123456789abcd\n", "not an EC2 instance id"),
        ("    - instanceId: \n", "not an EC2 instance id"),
        ("    - instanceId: i-0123456789abcdef0 extra\n", "not an item of the expected shape"),
        ("    - instanceId: i-0123456789abcdef0\n    - instanceId: i-0fedcba9876543210 extra\n", "not an item of the expected shape"),
        ("    - instanceId = i-0123456789abcdef0\n", "not an item of the expected shape"),
        ("The EC2 instance metadata below appears to be from a proxy due to the\n    - instanceId: i-0123456789abcdef0\n", "proxy"),
        ("    - instanceId: i-0123456789abcdef0\n", "no retrieved-items heading"),
        ("    - instanceId: i-0123456789abcdef0\n  It was possible to retrieve the following API items :\n    - instanceId: i-0123456789abcdef0\n", "before the retrieved-items heading"),
    ],
)
def test_the_instance_metadata_parser_fails_closed(text, why):
    text = text if "heading" in why else "  It was possible to retrieve the following API items :\n" + text
    with pytest.raises(parsers.ParseError, match=why):
        aws_instance_metadata.parse({"plugin_text": text})
    assert parsers.parse(finding("90191", text), None).state == "parser_failed"


@pytest.mark.spec("req-tenable-observed-host-2")
def test_the_unobserved_windows_plugin_is_not_read():
    _, body = fixture("aws_instance_metadata")
    assert parsers.parse(finding("90427", body), None).state == "no_parser"


@pytest.mark.spec("req-tenable-observed-host-2")
def test_the_parser_and_the_model_accept_the_same_instance_ids():
    from tap_plugin.tenable.identity import EC2_INSTANCE_ID_PATTERN

    assert aws_instance_metadata.INSTANCE_ID.pattern == EC2_INSTANCE_ID_PATTERN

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
ALLOWED_IMPORTS = {"__future__", "re", "typing", "dataclasses", "collections.abc", "tap_plugin.tenable.parsers", "tap_plugin.tenable.parsers._packages", "tap_plugin.tenable.parsers._labelled"}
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
def test_the_four_states(monkeypatch):
    # No plugin is listed as not applicable since 19506 gained a parser (tenable-tap#120); the state stays, so a listed id is set here.
    monkeypatch.setitem(parsers.NOT_APPLICABLE, "10001", "a plugin listed as carrying no package information")
    _, body = fixture("service_detection")
    assert parsers.parse(finding("22964", body), None).state == "parsed"
    no_parser = parsers.parse(finding("99999", "anything"), None)
    assert (no_parser.state, no_parser.stored(), no_parser.version) == ("no_parser", None, None)
    assert parsers.parse(finding("22964", "<plugin_output>unrelated</plugin_output>"), None).state == "parser_failed"
    assert parsers.parse(finding("10001", "Nessus version : 10.8.0"), None).state == "not_applicable"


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
@pytest.mark.spec("req-tenable-package-link-5")
def test_a_package_key_needs_every_part_and_the_parsers_word():
    whole = PackageObservation("deb", None, "openssl", "3.0.2-0ubuntu1.10", None, None, "x", mapping_unambiguous=True, distro="ubuntu")
    assert whole.package_key() == {"ecosystem": "deb", "distro": "ubuntu", "name": "openssl", "version": "3.0.2-0ubuntu1.10"}
    assert PackageObservation("deb", None, "openssl", "3.0.2", None, None, "x", mapping_unambiguous=False, distro="ubuntu").package_key() is None
    assert PackageObservation(None, "OpenSSL", "openssl", "3.0.2", None, None, "x", mapping_unambiguous=True).package_key() is None


@pytest.mark.spec("req-tenable-package-link-5")
@pytest.mark.parametrize(
    "distro",
    # No distribution proven; the language-ecosystem token on a distribution package; not an os-release ID.
    [None, "", "none", "Ubuntu", "ubuntu 22.04"],
)
def test_a_distribution_package_with_no_proven_distribution_has_no_key(distro):
    # computing_core's own rule decides (package_identity.distro_problem, Q98a): no key, so no package and no edge.
    assert PackageObservation("deb", None, "openssl", "3.0.2", None, None, "x", mapping_unambiguous=True, distro=distro).package_key() is None


@pytest.mark.spec("req-tenable-package-link-5")
@pytest.mark.parametrize(
    ("family", "distro"),
    [
        ("Ubuntu Local Security Checks", "ubuntu"),
        ("Debian Local Security Checks", "debian"),
        ("Red Hat Local Security Checks", "rhel"),
        ("CentOS Local Security Checks", "centos"),
        ("Oracle Linux Local Security Checks", "ol"),
        ("Amazon Linux Local Security Checks", "amzn"),
        ("Rocky Linux Local Security Checks", "rocky"),
        ("Alma Linux Local Security Checks", "almalinux"),
        ("Fedora Local Security Checks", "fedora"),
    ],
)
def test_the_family_names_the_distribution(family, distro):
    from tap_plugin.computing_core.package_identity import distro_problem

    text = "  - Installed package : openssl_3.0.2-0ubuntu1.10\n" if distro in ("ubuntu", "debian") else "Remote package installed : openssl-3.0.7-27.el9\n"
    parsed = parsers.parse(family_finding(text), None, family)
    (one,) = parsed.packages
    assert one.distro == distro and parsed.stored()[0]["distro"] == distro
    assert distro_problem(one.ecosystem, distro) is None and one.package_key()["distro"] == distro


@pytest.mark.spec("req-tenable-package-link-5")
def test_a_family_parser_given_no_family_proves_no_distribution():
    # The registry only hands these parsers a family it names; called without one, the module proves nothing.
    from tap_plugin.tenable.parsers import deb_packages, rpm_packages

    (deb,) = deb_packages.parse({"plugin_text": "  - Installed package : openssl_3.0.2-0ubuntu1.10\n"})
    (rpm,) = rpm_packages.parse({"plugin_text": "Remote package installed : openssl-3.0.7-27.el9\n", "family": "Some Other Checks"})
    assert (deb.distro, deb.package_key(), rpm.distro, rpm.package_key()) == (None, None, None, None)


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


# The 90191 fixture has the structure the field check printed on a live console (A27, 2026-12-13), with synthetic values;
# 90427 has not been seen (no host in that run carried it), so it is still read by 90191's rules as a best guess (A15).
@pytest.mark.spec("req-tenable-observed-host-2")
@pytest.mark.spec("req-tenable-parsers-6")
def test_the_instance_metadata_parser_proves_the_instance_id():
    _, body = fixture("aws_instance_metadata")
    parsed = parsers.parse(finding("90191", body, port="0", protocol="TCP"), None)
    assert parsed.state == "parsed"
    assert parsed.instances == [
        InstanceObservation(instance_id="i-0123456789abcdef0", evidence="- instanceId: i-0123456789abcdef0", image_id="ami-0123456789abcdef0")
    ]
    assert parsed.packages == [] and parsed.services == []
    assert parsed.version == "aws_instance_metadata/5"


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


HEADING = "  It was possible to retrieve the following API items :\n\n"
FAILED = "\n  The following items could not be retrieved :\n\n"
ID, OTHER_ID = "i-0123456789abcdef0", "i-0fedcba9876543210"
ARN = f"arn:aws:ec2:us-east-1:123456789012:instance/{ID}"


#: The structure the field check printed for 90191 on a live console (A27, 2026-12-13), as pasted.
OBSERVED_SKELETON = """
  It was possible to retrieve the following API items :

    - <label:other>: <arn>
    - accountId: <12-digits>
    - architecture: <word>
    - availabilityZone: <availability-zone>
    - billingProducts: <word>
    - devpayProductCodes: <word>
    - marketplaceProductCodes: <word>
    - imageId: <ami-id>
    - instanceId: <instance-id>
    - instanceType: <dotted-name>
    - kernelId: <word>
    - pendingTime: <date>
    - privateIp: <ipv4>
    - ramdiskId: <word>
    - region: <region>
    - version: <date>
    - instance-id: <instance-id>
    - hostname: <dotted-name>
    - local-ipv4: <ipv4>
    - local-hostname: <dotted-name>
    - ami-id: <ami-id>
    - mac: <mac>
    - <label:kebab-case>: <word>
    - <label:kebab-case>: <word>
    - <label:kebab-case>: <word>
    - <label:kebab-case>: <number>
    - <label:kebab-case>: <number>
    - vpc-id: <vpc-id>

  The following items could not be retrieved :

    - public-hostname
    - public-ipv4"""


@pytest.mark.spec("req-tenable-observed-host-2")
@pytest.mark.spec("req-tenable-parsers-6")
def test_the_fixture_has_the_observed_shape_and_is_proven():
    # A27: every host's output failed under parser 2 on its first item, an ARN under a label that is not letters and
    # hyphens only. The fixture reproduces the printed structure exactly, and is now read with the ARN corroborating.
    from tap_plugin.tenable.instance_metadata_check import skeleton

    _, body = fixture("aws_instance_metadata")
    assert "\n".join(skeleton(body)).strip("\n") == OBSERVED_SKELETON.strip("\n")
    assert aws_instance_metadata.match_shape(parsers.unwrap(body)) == aws_instance_metadata.ITEMS_AND_ARN


@pytest.mark.spec("req-tenable-observed-host-2")
@pytest.mark.parametrize("label", ["Instance ARN", "Instance Arn", "ARN", "instance_ARN", "Instance ARN (full)", "arn2"])
def test_an_arn_under_any_label_corroborates(label):
    text = HEADING + f"    - {label}: {ARN}\n    - instanceId: {ID}\n    - instance-id: {ID}\n"
    assert aws_instance_metadata.match_shape(text) == aws_instance_metadata.ITEMS_AND_ARN


@pytest.mark.spec("req-tenable-observed-host-2")
def test_the_windows_plugin_is_read_by_the_same_rules():
    # Owner ruling A15 (2026-12-12): best guess that 90427 reports through the same builder; a different shape is unproven.
    _, body = fixture("aws_instance_metadata")
    parsed = parsers.parse(finding("90427", body), None)
    assert parsed.state == "parsed" and [o.instance_id for o in parsed.instances] == [ID]
    assert parsers.parse(finding("90427", "Instance ID : " + ID), None).state == "parser_failed"


@pytest.mark.spec("req-tenable-observed-host-2")
@pytest.mark.parametrize(
    ("text", "shape"),
    [
        # The metadata path and the identity document name the same id: v1.47 prints both when both are retrieved.
        (HEADING + f"    - instance-id: {ID}\n    - instanceId: {ID}\n", aws_instance_metadata.ITEMS),
        # A failed item is a name only and does not stop the id the identity document gave.
        (HEADING + f"    - instanceId: {ID}\n" + FAILED + "    - instance-id\n    - kernelId\n", aws_instance_metadata.ITEMS),
        # v1.52 reports the instance ARN under a label nobody has published.
        (HEADING + f"    - instanceId: {ID}\n    - instanceArn: {ARN}\n", aws_instance_metadata.ITEMS_AND_ARN),
        (HEADING + f"    - instance-id: {ID}\n    - instance-arn: arn:aws-us-gov:ec2:us-gov-west-1:123456789012:instance/{ID}\n", aws_instance_metadata.ITEMS_AND_ARN),
        # The source's own layout: a leading newline, items without a trailing blank line.
        (f"\n{HEADING}    - instanceId: {ID}", aws_instance_metadata.ITEMS),
    ],
)
def test_the_documented_variants_prove_the_instance_id(text, shape):
    assert [o.instance_id for o in aws_instance_metadata.parse({"plugin_text": text})] == [ID]
    assert aws_instance_metadata.match_shape(text) == shape


@pytest.mark.spec("req-tenable-observed-host-2")
@pytest.mark.parametrize(
    ("text", "why"),
    [
        # An ARN under an unpublished label only corroborates (AI review on #70, Codex).
        (HEADING + f"    - arn: {ARN}\n    - region: us-east-1\n", "an instance ARN alone proves nothing"),
        # v1.7 printed item names without values: no value, no proof.
        (HEADING + "    - instance-id\n", "not an item of the expected shape"),
        (HEADING + f"    - instanceId: {ID}\n    - instanceArn: arn:aws:ec2:us-east-1:123456789012:instance/{OTHER_ID}\n", "more than one"),
        (HEADING + f"    - instanceId: {ID}\n    - instanceArn: arn:aws:ec2:us-east-1:123456789012:instance/i-XYZ\n", "more than one"),
        # An ARN is proof only as the whole value of an item, complete (AI review on #70, Codex).
        (HEADING + f"    - region: us-east-1\n  diagnostic mentions {ARN}\n", "naming an instance ARN is not an item"),
        (HEADING + f"    - instanceArn: {ARN} trailing\n", "naming an instance ARN is not an item"),
        (HEADING + f"    - instanceArn: arn:aws:ec2:::instance/{ID}\n", "value is not one complete ARN"),
        (HEADING + f"    - instanceArn: arn:aws:ec2:us-east-1:1234:instance/{ID}\n", "value is not one complete ARN"),
        # A label of any shape is accepted (A27), but an ARN naming another instance is still a conflict.
        (HEADING + f"    - Instance ARN: arn:aws:ec2:us-east-1:123456789012:instance/{OTHER_ID}\n    - instanceId: {ID}\n", "more than one"),
        (HEADING + f"    - Instance ARN: {ARN}\n    - region: us-east-1\n", "an instance ARN alone proves nothing"),
        (HEADING + "    - region: us-east-1\n" + FAILED + f"    - instanceId: {ID}\n", "after the not-retrieved heading"),
        (HEADING + "    - region: us-east-1\n" + FAILED + f"    - {ARN}\n", "ARN comes after"),
        (f"    - arn: {ARN}\n" + HEADING + f"    - instanceId: {ID}\n", "before the retrieved-items heading"),
        (
            "\nThe EC2 instance metadata below appears to be from a proxy due to the\nIP addresses not matching any collected IP addresses.\n"
            + HEADING + f"    - instanceId: {ID}\n",
            "proxy",
        ),
    ],
)
def test_the_variants_still_fail_closed(text, why):
    with pytest.raises(parsers.ParseError, match=why):
        aws_instance_metadata.parse({"plugin_text": text})
    assert aws_instance_metadata.match_shape(text).startswith("no match: ")
    assert ID not in aws_instance_metadata.match_shape(text) and OTHER_ID not in aws_instance_metadata.match_shape(text)


@pytest.mark.spec("req-tenable-observed-host-2")
def test_the_parser_and_the_model_accept_the_same_instance_ids():
    from tap_plugin.tenable.identity import EC2_INSTANCE_ID_PATTERN

    assert aws_instance_metadata.INSTANCE_ID.pattern == EC2_INSTANCE_ID_PATTERN

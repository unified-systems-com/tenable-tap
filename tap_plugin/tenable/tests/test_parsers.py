"""The parser registry, its contract and the parsers themselves (req-tenable-parsers).

No database: parsers are pure functions over a finding's fields.
"""

import ast
import pathlib

import pytest

from tap_plugin.tenable import parsers
from tap_plugin.tenable.parsers import PackageObservation, ServiceObservation, compliance

PARSERS = pathlib.Path(parsers.__file__).parent
FIXTURES = pathlib.Path(__file__).parent / "fixtures"
#: What a parser module may import: nothing that reaches a file, a socket or the grid.
ALLOWED_IMPORTS = {"__future__", "re", "typing", "dataclasses", "tap_plugin.tenable.parsers"}


def fixture(plugin_id):
    """A fixture's evidence marker and its body."""
    header, _, body = (FIXTURES / f"plugin_{plugin_id}.txt").read_text().partition("\n")
    return header, body


def finding(plugin_id, text, **over):
    return {"plugin_id": plugin_id, "plugin_text": text, "port": "443", "protocol": "TCP", **over}


@pytest.mark.spec("req-tenable-parsers-1")
def test_every_module_is_registered_and_every_registration_is_a_module():
    modules = {p.stem for p in PARSERS.glob("plugin_*.py")}
    assert modules == set(parsers.REGISTERED)
    assert {m.PLUGIN_ID for m in parsers.registry().values()} == {name.removeprefix("plugin_") for name in modules}


@pytest.mark.spec("req-tenable-parsers-4")
@pytest.mark.spec("req-tenable-parsers-8")
@pytest.mark.parametrize("name", parsers.REGISTERED)
def test_every_parser_is_pure_and_has_a_marked_fixture(name):
    tree = ast.parse((PARSERS / f"{name}.py").read_text())
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert imported <= ALLOWED_IMPORTS, imported - ALLOWED_IMPORTS
    header, body = fixture(name.removeprefix("plugin_"))
    assert header.startswith(("# fixture-evidence: documented", "# fixture-evidence: observed")), header
    assert body.strip()


@pytest.mark.spec("req-tenable-parsers-2")
@pytest.mark.spec("req-tenable-parsers-3")
def test_the_four_states():
    _, body = fixture("22964")
    assert parsers.parse(finding("22964", body), None).state == "parsed"
    no_parser = parsers.parse(finding("99999", "anything"), None)
    assert (no_parser.state, no_parser.stored(), no_parser.version) == ("no_parser", None, None)
    assert parsers.parse(finding("22964", "<plugin_output>unrelated</plugin_output>"), None).state == "parser_failed"
    assert parsers.parse(finding("19506", "Nessus version : 10.8.0"), None).state == "not_applicable"


@pytest.mark.spec("req-tenable-parsers-7")
def test_a_parser_that_breaks_fails_the_finding_and_does_not_raise(monkeypatch):
    def broken(_finding):
        raise KeyError("boom")

    module = parsers.registry()["22964"]
    monkeypatch.setattr(module, "parse", broken)
    assert parsers.parse(finding("22964", "x"), None).state == "parser_failed"


@pytest.mark.spec("req-tenable-parsers-5")
def test_parsing_changes_no_field_it_is_given():
    _, body = fixture("22964")
    given = finding("22964", body)
    before = dict(given)
    parsers.parse(given, "cpe:/a:apache:http_server")
    assert given == before


@pytest.mark.spec("req-tenable-parsers-6")
@pytest.mark.spec("req-tenable-observed-program-1")
def test_service_detection_names_the_service_and_quotes_its_sentence():
    _, body = fixture("22964")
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


def test_the_compliance_parser_is_not_a_per_plugin_parser():
    assert "compliance" not in parsers.REGISTERED and compliance.PARSER_VERSION

"""OS Identification, plugin 11936: Tenable's single best reading of the host's operating system (tenable-tap#101).

Documented from public sample output and Tenable's plugin page, not observed: no output of 11936 has been recorded from
an instance. The shape (``osid-11936-shape`` in the observation ledger):

    Remote operating system : <name>
    <another name>                  (further candidates, one per line, when Tenable could not choose)
    Confidence level : <0-100>      (also printed ``Confidence Level``)
    Method : <method>

then a blank line and prose ("The remote host is running ...", and sometimes the fingerprints that gave no match), which
is not read. Several names are kept, and a reading with several names is never authoritative.

Fail closed: exactly one ``Remote operating system`` line, the names on it and the lines straight after it up to exactly
one ``Confidence level`` line holding a whole number, then exactly one ``Method`` line; anything else is a
``ParseError``. The reading is judged by ``_os_identity``; this module only reads it.
"""

from __future__ import annotations

from typing import Any

from tap_plugin.tenable.parsers import OsObservation, ParseError
from tap_plugin.tenable.parsers import _os_identity as os_identity

PLUGIN_IDS = (os_identity.OS_IDENTIFICATION,)
PARSER_VERSION = "1"


def parse(finding: dict[str, Any]) -> list[OsObservation]:
    lines = finding["plugin_text"].splitlines()
    starts = [n for n, line in enumerate(lines) if os_identity.NAME.match(line)]
    if len(starts) != 1:
        raise ParseError(
            "the output does not carry exactly one operating system reading"
        )
    if (
        sum(1 for line in lines if os_identity.CONFIDENCE_LABEL.match(line)) != 1
        or sum(1 for line in lines if os_identity.METHOD.match(line)) != 1
    ):
        raise ParseError(
            "the output does not carry exactly one confidence and one method"
        )
    names, confidence, method, end = os_identity.read_block(lines, starts[0])
    evidence = "\n".join(lines[starts[0] : end])
    return [
        os_identity.observation(
            names, confidence, method, os_identity.OS_IDENTIFICATION, evidence
        )
    ]

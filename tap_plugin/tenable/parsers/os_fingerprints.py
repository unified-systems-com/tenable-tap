"""OS Fingerprints Detected, plugin 209654: every candidate operating system Tenable's probes produced (tenable-tap#101).

Documented from public sample output and Tenable's plugin page (published 2025-02), not observed on an instance. The
shape (``osid-209654-shape`` in the observation ledger): a ``Following OS Fingerprints were found`` heading, then one
block per candidate, blocks separated by blank lines:

    Remote operating system : <name>
    <another name>                  (further names, one per line)
    Confidence level : <0-100>
    Method : <method>
    Type : <type>
    Fingerprint : <fingerprint>     (may continue on indented lines)

and, optionally, a ``Following fingerprints could not be used to determine OS :`` section, which is not read.

Each block is one reading, judged by ``_os_identity``; a block is authoritative only on the same bar as 11936's reading,
and is consulted only when 11936 gives none. Fail closed: the heading must be there, and every ``Remote operating
system`` line must start a block that reads in full (names, a whole-number confidence, a method); no block is a
``ParseError``.
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import OsObservation, ParseError
from tap_plugin.tenable.parsers import _os_identity as os_identity

PLUGIN_IDS = (os_identity.OS_FINGERPRINTS,)
PARSER_VERSION = "1"

_HEADING = re.compile(r"^\s*Following OS Fingerprints were found\s*$", re.IGNORECASE)
_UNUSED = re.compile(r"^\s*Following fingerprints could not be used", re.IGNORECASE)
_NAME = re.compile(r"^\s*Remote operating system\s*:", re.IGNORECASE)


def parse(finding: dict[str, Any]) -> list[OsObservation]:
    lines = finding["plugin_text"].splitlines()
    headings = [n for n, line in enumerate(lines) if _HEADING.match(line)]
    if len(headings) != 1:
        raise ParseError("the output does not carry exactly one fingerprints heading")
    end = next((n for n, line in enumerate(lines) if _UNUSED.match(line)), len(lines))
    found: list[OsObservation] = []
    for start in (n for n in range(headings[0] + 1, end) if _NAME.match(lines[n])):
        names, confidence, method, after = os_identity.read_block(lines, start)
        found.append(
            os_identity.observation(
                names,
                confidence,
                method,
                os_identity.OS_FINGERPRINTS,
                "\n".join(lines[start:after]),
            )
        )
    if not found:
        raise ParseError("no fingerprint block")
    return found

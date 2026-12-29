"""OS Security Patch Assessment Available (117887) and Unix Software Discovery Commands Available (152742) (tenable-tap#120).

Each prints one sentence and a ``Protocol : <protocol>`` line, and may print the account the checks ran as. Only the
protocol is read: ``Protocol : LOCAL`` sets ``local_checks_available`` True. The account is never read or copied.

Fail closed: no protocol line, more than one, or a protocol other than ``LOCAL`` fails the parse. Another protocol is a
shape not yet seen, and what it means is not guessed.
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import HostFactObservation, ParseError

PLUGIN_IDS = ("117887", "152742")
PARSER_VERSION = "1"

_PROTOCOL = re.compile(
    r"^[ \t]*Protocol[ \t]*:[ \t]*(.*?)[ \t]*$", re.MULTILINE | re.IGNORECASE
)


def parse(finding: dict[str, Any]) -> list[HostFactObservation]:
    found = _PROTOCOL.findall(finding["plugin_text"])
    if len(found) != 1:
        raise ParseError("not exactly one protocol line")
    if found[0] != "LOCAL":
        raise ParseError("a protocol other than LOCAL")
    return [HostFactObservation("local_checks_available", True)]

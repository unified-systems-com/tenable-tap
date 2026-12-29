"""System Restart Required (plugin 163103): the host's restart flag is set, and which packages need it (tenable-tap#120).

The output is a sentence that the restart flag is set, then the packages that need the restart, one per line. Read:
``reboot_required`` True from that sentence, and ``reboot_packages`` as the lines that follow a heading line that names
packages and ends in a colon, each stripped, up to the first blank line, as observed. ``reboot_packages`` is None when no
such heading is printed.

Fail closed: no sentence that says a restart or reboot is required, or one that negates it, fails the parse.
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import HostFactObservation, ParseError

PLUGIN_IDS = ("163103",)
PARSER_VERSION = "1"

_REQUIRED = re.compile(
    r"\b(?:restart|reboot)\b[^\n]*\brequired\b|\brequires? a (?:restart|reboot)\b|reboot-required",
    re.IGNORECASE,
)
_NEGATED = re.compile(r"\b(?:no|not)\b", re.IGNORECASE)
_PACKAGES = re.compile(r"\bpackages?\b.*:[ \t]*$", re.IGNORECASE)


def parse(finding: dict[str, Any]) -> list[HostFactObservation]:
    lines = finding["plugin_text"].splitlines()
    stated = [line for line in lines if _REQUIRED.search(line)]
    if not stated:
        raise ParseError("no sentence that says a restart is required")
    if any(_NEGATED.search(line) for line in stated):
        raise ParseError("a restart sentence that negates it")
    packages = None
    for number, line in enumerate(lines):
        if _PACKAGES.search(line):
            packages = []
            for following in lines[number + 1 :]:
                if not following.strip():
                    if packages:
                        break
                    continue
                packages.append(following.strip())
            break
    return [
        HostFactObservation("reboot_required", True),
        HostFactObservation("reboot_packages", packages),
    ]

"""System Restart Required (plugin 163103): the host's restart flag is set, and which packages need it (tenable-tap#120).

The output is a sentence that the restart flag is set, then the packages that need the restart, one per line. Read:
``reboot_required`` True from that sentence, and ``reboot_packages`` as the lines that follow a heading line that names
packages and a restart or reboot and ends in a colon, each stripped, up to the first blank line, as observed.
``reboot_packages`` is None when no such heading is printed.

Fail closed (AI review on #130): the restart must be stated definitely, as ``requires a restart`` or ``reboot``,
``restart is required``, ``reboot is required`` or ``reboot-required``. No such sentence, one that negates it, or one that
hedges it (may, might, could, possibly, probably) fails the parse, and so does one that makes it conditional (if, unless,
when, once; tenable-tap#131). Each package line must be one token in a package
name's form; any other line in the list fails the parse rather than being copied.
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import HostFactObservation, ParseError

PLUGIN_IDS = ("163103",)
PARSER_VERSION = "2"

_REQUIRED = re.compile(
    r"\brequires? an? (?:restart|reboot)\b|\b(?:restart|reboot) is required\b|\breboot-required\b",
    re.IGNORECASE,
)
_NEGATED = re.compile(r"\b(?:no|not)\b", re.IGNORECASE)
_HEDGED = re.compile(r"\b(?:may|might|could|possibly|probably)\b", re.IGNORECASE)
#: A restart that holds only on a condition is not the flag being set (tenable-tap#131).
_CONDITIONAL = re.compile(r"\b(?:if|unless|when|once)\b", re.IGNORECASE)
#: One package as a package manager names it: no spaces, no colon-separated label.
_PACKAGE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9.+_~-]*(?::[A-Za-z0-9][A-Za-z0-9.+_~-]*)?$"
)
#: The heading of the packages that need the restart: it names packages and a restart or reboot, and ends in a colon. A
#: heading of any other package list is not this one (AI review on #130, round 3).
_PACKAGES = re.compile(
    r"\bpackages?\b.*\b(?:restart|reboot)\b.*:[ \t]*$", re.IGNORECASE
)


def parse(finding: dict[str, Any]) -> list[HostFactObservation]:
    lines = finding["plugin_text"].splitlines()
    stated = [line for line in lines if _REQUIRED.search(line)]
    if not stated:
        raise ParseError("no sentence that says a restart is required")
    if any(_NEGATED.search(line) for line in stated):
        raise ParseError("a restart sentence that negates it")
    if any(_HEDGED.search(line) for line in stated):
        raise ParseError("a restart sentence that hedges it")
    if any(_CONDITIONAL.search(line) for line in stated):
        raise ParseError("a restart sentence that makes it conditional")
    packages = None
    for number, line in enumerate(lines):
        if _PACKAGES.search(line):
            packages = []
            for following in lines[number + 1 :]:
                if not following.strip():
                    if packages:
                        break
                    continue
                if not _PACKAGE.match(following.strip()):
                    raise ParseError(
                        "a line in the package list is not one package name"
                    )
                packages.append(following.strip())
            break
    return [
        HostFactObservation("reboot_required", True),
        HostFactObservation("reboot_packages", packages),
    ]

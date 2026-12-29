"""Enabled repositories (plugins 212053, Amazon Linux, and 149983, Red Hat Enterprise Linux) (tenable-tap#121).

The output lists the package repositories enabled on the host. ``enabled_repositories`` is the list of lines under a
heading that names repositories and ends in a colon, each one repository id, up to the first blank line after the first,
as printed. A heading with no line under it is an observed empty list.

Fail closed: no such heading, or a line under it that is not one repository id, fails the parse.
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import HostFactObservation, ParseError

PLUGIN_IDS = ("212053", "149983")
PARSER_VERSION = "1"

_HEADING = re.compile(r"\brepositor(?:y|ies)\b.*:[ \t]*$", re.IGNORECASE)
_REPOSITORY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]*$")


def parse(finding: dict[str, Any]) -> list[HostFactObservation]:
    lines = finding["plugin_text"].splitlines()
    for number, line in enumerate(lines):
        if not _HEADING.search(line):
            continue
        names: list[str] = []
        for following in lines[number + 1 :]:
            token = following.strip()
            if not token:
                if names:
                    break
                continue
            if not _REPOSITORY.match(token):
                raise ParseError(
                    "a line in the repository list is not one repository id"
                )
            names.append(token)
        return [HostFactObservation("enabled_repositories", names)]
    raise ParseError("no enabled repositories heading")

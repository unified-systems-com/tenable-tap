"""Time of Last System Startup (plugin 56468): the host's most recent boot, as its login history prints it (tenable-tap#120).

The output holds lines from the host's login history: ``reboot   system boot  <kernel> <start time> ...``, most recent
first. The first such line is ``last_boot_text``, stripped, as printed. It is never turned into a datetime: login history
prints no year, so any year would be a guess.

Fail closed: output with no ``reboot  system boot`` line fails the parse.
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import HostFactObservation, ParseError

PLUGIN_IDS = ("56468",)
PARSER_VERSION = "1"

_BOOT = re.compile(r"^[ \t]*reboot[ \t]+system boot[ \t]+\S.*$", re.MULTILINE)


def parse(finding: dict[str, Any]) -> list[HostFactObservation]:
    found = _BOOT.search(finding["plugin_text"])
    if found is None:
        raise ParseError("no reboot system boot line")
    return [HostFactObservation("last_boot_text", found.group(0).strip())]

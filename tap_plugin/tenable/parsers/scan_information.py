"""Nessus Scan Information (plugin 19506): whether the scan ran with credentials, its scan type and the plugin feed (tenable-tap#120).

The output is a heading, ``Information about this scan :``, then one ``<Label> : <value>`` line per setting, in the shape
of Tenable's public sample output. Three are read:

- ``Credentialed checks`` becomes ``scan_credentialed``: True when the value is ``yes``, or ``yes, as '<account>' via
  <protocol>``, False when it is ``no``. The account is never read or copied;
- ``Scan type`` becomes ``scan_type``, as printed, when it is a short run of words (``Normal``, ``Agent``);
- ``Plugin feed version`` becomes ``plugin_feed_version``, as printed, when it is digits.

The scan name, the policy name and every other line are left unread. A host whose result says it was not credentialed is
the one whose missing findings cannot be trusted, which is why the first fact is kept.

Fail closed: every label is read only below the heading. No heading, no ``Credentialed checks`` line below it, more than
one, or a value that is neither ``yes`` nor ``no`` fails the parse; nothing is guessed. ``Scan type`` and ``Plugin feed
version`` are None when their line is absent or empty; two lines of either, or a value of another form, fail rather than
copy free text (AI review on #130).
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import HostFactObservation, ParseError

PLUGIN_IDS = ("19506",)
PARSER_VERSION = "1"

_HEADING = re.compile(r"^[ \t]*Information about this scan[ \t]*:[ \t]*$", re.MULTILINE)
_CREDENTIALED = re.compile(
    r"^[ \t]*Credentialed checks[ \t]*:[ \t]*(.*?)[ \t]*$", re.MULTILINE | re.IGNORECASE
)
_SCAN_TYPE = re.compile(
    r"^[ \t]*Scan type[ \t]*:[ \t]*(.*?)[ \t]*$", re.MULTILINE | re.IGNORECASE
)
_FEED = re.compile(
    r"^[ \t]*Plugin feed version[ \t]*:[ \t]*(.*?)[ \t]*$", re.MULTILINE | re.IGNORECASE
)
#: ``yes`` alone, or Tenable's public form ``yes, as '<account>' via <protocol>``; any other suffix is not read as yes
#: (AI review on #130, round 3): ``yes, but authentication failed`` must never become a credentialed scan.
_YES = re.compile(r"^yes(?:, as '[^'\n]*' via [A-Za-z0-9_-]+)?$", re.IGNORECASE)
_SCAN_TYPE_FORM = re.compile(r"^[A-Za-z][A-Za-z -]{0,39}$")
_FEED_FORM = re.compile(r"^\d+$")


def _at_most_one(
    pattern: re.Pattern[str], form: re.Pattern[str], text: str, what: str
) -> str | None:
    found = pattern.findall(text)
    if len(found) > 1:
        raise ParseError(f"more than one {what} line")
    value = (found[0] or None) if found else None
    if value is not None and not form.match(value):
        raise ParseError(f"the {what} value is not of the expected form")
    return value


def parse(finding: dict[str, Any]) -> list[HostFactObservation]:
    heading = _HEADING.search(finding["plugin_text"])
    if heading is None:
        raise ParseError("no scan information heading")
    # Only what follows the heading is the scan's settings: a label above it is no part of them (AI review on #130).
    text = finding["plugin_text"][heading.end() :]
    credentialed = _CREDENTIALED.findall(text)
    if len(credentialed) != 1:
        raise ParseError("not exactly one credentialed checks line")
    value = credentialed[0]
    if _YES.match(value):
        scan_credentialed = True
    elif value.lower() == "no":
        scan_credentialed = False
    else:
        raise ParseError("the credentialed checks value is neither yes nor no")
    return [
        HostFactObservation("scan_credentialed", scan_credentialed),
        HostFactObservation(
            "scan_type", _at_most_one(_SCAN_TYPE, _SCAN_TYPE_FORM, text, "scan type")
        ),
        HostFactObservation(
            "plugin_feed_version",
            _at_most_one(_FEED, _FEED_FORM, text, "plugin feed version"),
        ),
    ]

"""Ubuntu Pro Subscription Detection (plugin 198218): whether the host is attached, and its enabled services (tenable-tap#121).

The output says whether the host is attached to an Ubuntu Pro subscription, and lists the services enabled on it
(extended security maintenance, FIPS updates, livepatch). Two members are read:

- ``ubuntu_pro_attached``: True from a line that says the host is attached, False from one that says it is not attached;
- ``ubuntu_pro_services``: the lines under a heading that names services and ends in a colon, each one service name
  token, up to the first blank line after the first; None when no such heading is printed.

Nothing else is read. One field of the output carries an account-like number, and it is never read or copied; the facts
carry no evidence line.

Fail closed: no line that says attached or not attached, lines that say both, a services heading that does not say its
services are enabled (or says disabled, available or not enabled), or a service line that is not one service name fails
the parse.
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import HostFactObservation, ParseError

PLUGIN_IDS = ("198218",)
PARSER_VERSION = "1"

_NOT_ATTACHED = re.compile(r"\b(?:is )?not attached\b", re.IGNORECASE)
_ATTACHED = re.compile(r"\bis attached\b", re.IGNORECASE)
_SERVICES = re.compile(r"\bservices?\b.*:[ \t]*$", re.IGNORECASE)
_SERVICE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
#: A services heading must say its services are enabled; disabled or available services are another list (AI review on #133).
_ENABLED = re.compile(r"\benabled\b", re.IGNORECASE)
_OTHER_LIST = re.compile(r"\b(?:disabled|available|not enabled)\b", re.IGNORECASE)


def parse(finding: dict[str, Any]) -> list[HostFactObservation]:
    lines = finding["plugin_text"].splitlines()
    not_attached = any(_NOT_ATTACHED.search(line) for line in lines)
    attached = any(
        _ATTACHED.search(line) and not _NOT_ATTACHED.search(line) for line in lines
    )
    if attached == not_attached:
        raise ParseError("not exactly one of attached or not attached")
    services = None
    for number, line in enumerate(lines):
        if _SERVICES.search(line):
            if _OTHER_LIST.search(line) or not _ENABLED.search(line):
                raise ParseError("a services heading that is not of enabled services")
            services = []
            for following in lines[number + 1 :]:
                token = following.strip()
                if not token:
                    if services:
                        break
                    continue
                if not _SERVICE.match(token):
                    raise ParseError(
                        "a line in the service list is not one service name"
                    )
                services.append(token)
            break
    return [
        HostFactObservation("ubuntu_pro_attached", attached),
        HostFactObservation("ubuntu_pro_services", services),
    ]

"""Service Detection (plugin 22964): the service Tenable says is listening on the result's port.

The output is one sentence naming the service ("A web server is running on this port.", optionally
"through TLSv1.2"), or, for a TLS layer alone, "A TLSv1.2 server answered on this port." The service is
kept as written between the article and the verb. It carries no package information, so a match yields
no package observation. Documented from Tenable's plugin page, not observed (req-tenable-observed-program).
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import ParseError, ServiceObservation

PLUGIN_IDS = ("22964",)
PARSER_VERSION = "1"

_SENTENCE = re.compile(r"^(An? (.+?) (?:is running|answered) on this port(?: through \S+?)?\.)\s*$", re.MULTILINE)


def parse(finding: dict[str, Any]) -> list[ServiceObservation]:
    match = _SENTENCE.search(finding["plugin_text"])
    if match is None:
        raise ParseError("no service sentence")
    return [ServiceObservation(service_name=match.group(2), evidence=match.group(1))]

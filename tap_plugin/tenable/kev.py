"""Whether a plugin is on CISA's Known Exploited Vulnerabilities list, as its own xrefs say (req-tenable-plugin-10).

Tenable names a plugin's cross-references in ``xrefs``; one of them is ``CISA-KNOWN-EXPLOITED`` when a CVE the plugin
checks is on the list. The maintainer ruled (Q149 a, 2026-12-15) that anyone running Tenable should be enriching to
get KEV, and a field check found the reference on 20 of 2129 plugins (A69). This plugin reads the reference only; it
fetches no KEV list of its own. Imported by the collector; it imports no model.
"""

from __future__ import annotations

import re

#: The reference type as Tenable names it in ``xrefs``.
REFERENCE = "CISA-KNOWN-EXPLOITED"

# The type in a reference's type position: at the start of the xrefs or after a comma, followed by its ``#`` value,
# a comma or the end. The same text inside another reference's value (a URL, say) is not this reference, and a longer
# type that merely starts with it is not this one.
_TOKEN = re.compile(rf"(?:^|,)\s*{re.escape(REFERENCE)}\s*(?=#|,|$)")


def known_exploited(xrefs: str | None) -> str | None:
    """``"true"`` when the xrefs name the reference, ``"false"`` when they do not, None when there are none to read.

    A plugin whose own read failed holds no xrefs (``req-tenable-plugin-4``), so its answer is unobserved, not
    ``"false"``; so is a read that returned no ``xrefs`` field. An empty ``xrefs`` was returned and names nothing.
    """
    if xrefs is None:
        return None
    return "true" if _TOKEN.search(xrefs) else "false"

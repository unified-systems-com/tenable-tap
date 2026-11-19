"""The shared ``cm:`` parser: one configuration audit check result's elements, as written (req-tenable-compliance-results-2).

Security Center returns a compliance check's result, policy value and actual value inside the plugin
output as ``cm:compliance-*`` elements, not as structured fields. Each documented element is read into
its own column exactly as written, entities and whitespace included; an element that is absent is
``None``. No result vocabulary is imposed. MITRE's ``nessus-to-hdf`` converter is the reference design
for which elements exist; the element format is documented, not observed.
"""

from __future__ import annotations

import re

from tap_plugin.tenable.models.compliance_result import CM_ELEMENTS

PARSER_ID = "compliance"
PARSER_VERSION = "1"

_ELEMENT = re.compile(r"<cm:compliance-([a-z-]+)>(.*?)</cm:compliance-\1>", re.DOTALL)
_DOCUMENTED = {element.replace("_", "-"): element for element in CM_ELEMENTS}


def parse(text: str | None) -> dict[str, str | None] | None:
    """The ``cm_`` columns read from one result's plugin output, or None when it holds no documented element.

    The first occurrence of an element is the one stored; an undocumented element is ignored.
    """
    found: dict[str, str] = {}
    for name, value in _ELEMENT.findall(text or ""):
        element = _DOCUMENTED.get(name)
        if element is not None and element not in found:
            found[element] = value
    if not found:
        return None
    return {f"cm_{element}": found.get(element) for element in CM_ELEMENTS}

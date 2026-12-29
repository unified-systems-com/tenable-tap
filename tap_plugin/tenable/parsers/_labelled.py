"""What the labelled-item parsers share: Tenable's ``  Label : value`` item line and the product named by a plugin's CPE."""

from __future__ import annotations

import re

#: One labelled item: indented, a label of letters and spaces, a colon, the value. Prose lines are not items.
ITEM = re.compile(
    r"^[ \t]+(?P<label>[A-Za-z][A-Za-z ]{0,40}?)[ \t]*:[ \t]?(?P<value>.*?)[ \t]*$"
)
#: One application CPE, cut to vendor and product.
_CPE = re.compile(r"^cpe:/a:([^:\s]+):([^:\s]+)")


def label_of(match: re.Match[str]) -> str:
    """An item's label as read: lower case, single spaces."""
    return " ".join(match.group("label").lower().split())


def product(cpe: str | None) -> str | None:
    """``cpe:/a:<vendor>:<product>`` when the plugin names exactly one application CPE, else None (TENABLE-2 D3)."""
    found = {
        m.group(0)
        for m in (_CPE.match(part.strip()) for part in re.split(r"[\s,]+", cpe or ""))
        if m
    }
    return found.pop() if len(found) == 1 else None

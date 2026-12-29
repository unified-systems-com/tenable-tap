"""A product found at a path, outside any package manager: its path, installed version and fixed version (TENABLE-2).

Tenable's version-check plugins report a product they found on disk in one labelled form, one item per line inside
the plugin output: ``Path : <where>``, ``Installed version : <version>``, ``Fixed version : <version>``, sometimes with
other labelled lines (a URL, a version source, a note, a ``Potential Vulnerability`` item as the web-server checks
print on the field, A61) and prose; those are left unread. Several installs are several blocks, each starting at
its ``Path``. The product sits inside another product's tree (a web server bundled with an application), so it is no
package of a package manager, and the observation carries no ecosystem: it is stored on the finding and links nothing
(owner ruling Q90, TENABLE-2 D1). The product is named only from the plugin's CPE (D3): exactly one application CPE
gives ``cpe:/a:<vendor>:<product>``; none, several, or an unread plugin give none, never a guess from the path.

Registered by family (D2), starting with the family the field showed: the web-server checks. A finding of that family
whose output is not in this form is ``parser_failed``, never read past (req-tenable-parsers-7).

Some checks label the installed version ``Reported version`` instead (tenable-tap#118). It is read as the installed
version from a list of known labels, ``INSTALLED_LABELS``; a label outside that list is never taken for a version, and a
block that names the installed version under two labels has two and fails.

Fail closed: every block that names a version needs exactly one installed version and one ``Fixed version``, each
with a value, and at most one ``Path``; output with no such block fails.
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import PackageObservation, ParseError

PLUGIN_IDS: tuple[str, ...] = ()
FAMILIES = ("Web Servers",)
PARSER_VERSION = "2"

#: One labelled item: indented, a label of letters and spaces, a colon, the value. Prose lines are not items.
_ITEM = re.compile(r"^[ \t]+(?P<label>[A-Za-z][A-Za-z ]{0,40}?)[ \t]*:[ \t]?(?P<value>.*?)[ \t]*$")
_PATH, _INSTALLED, _FIXED = "path", "installed version", "fixed version"
#: Every label a check prints the installed version under, as read (lower case, single spaces) (tenable-tap#118).
INSTALLED_LABELS = (_INSTALLED, "reported version")
#: One application CPE, cut to vendor and product.
_CPE = re.compile(r"^cpe:/a:([^:\s]+):([^:\s]+)")


def product(cpe: str | None) -> str | None:
    """``cpe:/a:<vendor>:<product>`` when the plugin names exactly one application CPE, else None (D3)."""
    found = {m.group(0) for m in (_CPE.match(part.strip()) for part in re.split(r"[\s,]+", cpe or "")) if m}
    return found.pop() if len(found) == 1 else None


def _blocks(text: str) -> list[list[tuple[str, str, str]]]:
    """The output's labelled items, grouped into one block per install: a ``Path`` starts a new block."""
    blocks: list[list[tuple[str, str, str]]] = [[]]
    for line in text.splitlines():
        item = _ITEM.match(line)
        if item is None:
            continue
        label = " ".join(item.group("label").lower().split())
        if label in INSTALLED_LABELS:
            label = _INSTALLED
        if label == _PATH and any(name == _PATH for name, _v, _l in blocks[-1]):
            blocks.append([])
        elif label in (_INSTALLED, _FIXED) and any(name == label for name, _v, _l in blocks[-1]) and not any(name == _PATH for name, _v, _l in blocks[-1]):
            # No paths at all: a repeated version item starts the next install.
            blocks.append([])
        blocks[-1].append((label, item.group("value"), line.strip()))
    return [b for b in blocks if b]


def parse(finding: dict[str, Any]) -> list[PackageObservation]:
    blocks = _blocks(finding["plugin_text"])
    named = product(finding.get("cpe"))
    out = []
    for block in blocks:
        values: dict[str, list[str]] = {}
        for label, value, _line in block:
            values.setdefault(label, []).append(value)
        if not any(label in values for label in (_INSTALLED, _FIXED)):
            if _PATH in values:
                raise ParseError("a path item names no installed version or fixed version")
            continue
        for label in (_INSTALLED, _FIXED):
            if len(values.get(label, ())) != 1:
                raise ParseError(f"a block does not have exactly one {label} item")
            if not values[label][0]:
                raise ParseError(f"the {label} item has no value")
        if len(values.get(_PATH, ())) > 1:
            raise ParseError("a block has more than one path item")
        path = values.get(_PATH, [None])[0] or None
        evidence = "\n".join(line for label, _v, line in block if label in (_PATH, _INSTALLED, _FIXED))
        out.append(PackageObservation(None, named, None, values[_INSTALLED][0], path, values[_FIXED][0], evidence))
    if not out:
        raise ParseError("no installed version and fixed version items")
    return out


def match_shape(text: str) -> str:
    """How many installs the output names, or ``no match: <why>``; the reason names no value."""
    try:
        found = parse({"plugin_text": text})
    except ParseError as exc:
        return f"no match: {exc}"
    with_path = sum(1 for o in found if o.installed_path)
    return f"installed product: {len(found)} install(s), {with_path} with a path"

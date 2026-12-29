"""Python Installed Packages (plugin 164122): each package's name, version and path (tenable-tap#121).

The output is a count line, then one block of labelled items per package: ``name``, ``version`` and ``path``, read by the
labelled-item rule (``_labelled.ITEM``) without regard to case. A block starts at ``name``. Each package is a package
observation with ecosystem ``pypi`` and its path as ``installed_path``: the path tells the system interpreter apart from
an application's own environment.

The observations are unkeyed, so they link no ``computing_core`` package yet: a ``pypi`` key needs the package name
normalized as every other writer normalizes it, which is agreed in tenable-tap#132 before anything is linked.

Fail closed: no count line before the first block, an item this parser reads before the first ``name``, a block without
exactly one ``name``, ``version`` and ``path`` with values, a count line that does not match the number of blocks, more
than one count line, or output with no block fails the parse. Other labelled items are left unread.
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import PackageObservation, ParseError
from tap_plugin.tenable.parsers._labelled import ITEM, label_of

PLUGIN_IDS = ("164122",)
PARSER_VERSION = "1"

_NAME, _VERSION, _PATH = "name", "version", "path"
_READ = (_NAME, _VERSION, _PATH)
#: The count line: a prose line naming a number of packages.
_COUNT = re.compile(r"\b(\d+)\s+(?:[A-Za-z]+\s+){0,2}packages?\b", re.IGNORECASE)


def parse(finding: dict[str, Any]) -> list[PackageObservation]:
    blocks: list[list[tuple[str, str, str]]] = []
    counted = None
    for line in finding["plugin_text"].splitlines():
        item = ITEM.match(line)
        if item is None:
            count = _COUNT.search(line)
            if count is not None:
                if counted is not None:
                    raise ParseError("more than one count line")
                if blocks:
                    raise ParseError("the count line comes after a package")
                counted = int(count.group(1))
            continue
        label = label_of(item)
        if label not in _READ:
            continue
        if label == _NAME:
            blocks.append([])
        elif not blocks:
            raise ParseError(f"a {label} item comes before the first name")
        blocks[-1].append((label, item.group("value"), line.strip()))
    if not blocks:
        raise ParseError("no name item")
    # The count is the completeness check, so it is required (AI review on #133).
    if counted is None:
        raise ParseError("no count line")
    if counted != len(blocks):
        raise ParseError("the count line does not match the number of packages")
    out = []
    for block in blocks:
        values: dict[str, list[str]] = {}
        for label, value, _line in block:
            values.setdefault(label, []).append(value)
        for label in _READ:
            if len(values.get(label, ())) != 1 or not values[label][0]:
                raise ParseError(
                    f"a block does not have exactly one {label} item with a value"
                )
        evidence = "\n".join(line for _label, _value, line in block)
        out.append(
            PackageObservation(
                "pypi",
                None,
                values[_NAME][0],
                values[_VERSION][0],
                values[_PATH][0],
                None,
                evidence,
            )
        )
    return out

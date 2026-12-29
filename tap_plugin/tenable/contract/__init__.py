"""Hand-written response schemas: no response becomes a node without passing them (req-tenable-response-contract).

Security Center publishes no contract file, so these are written from Tenable's documented examples and
say so in their own description (req-tenable-response-contract-5). ``validate`` checks one response
member against one schema and returns the first problem as text, never raising for what the instance did.
"""

from __future__ import annotations

import json
from functools import cache
from pathlib import Path
from typing import Any

import jsonschema

HERE = Path(__file__).resolve().parent
NAMES = ("analysis", "plugin")

#: The plugin members a failed check on still rejects the whole record (owner ruling Q405, 2026-12-28): what its key,
#: its family edge, its kind (finding or compliance) and its CVEs rest on, and the CVSS scores and vectors the neutral
#: vulnerability's score is taken from, where dropping the v3 score would fall back to v2 and report another score.
#: Any other member that fails is dropped and named, and the rest of the record is kept.
PINNED: dict[str, frozenset[str]] = {
    "plugin": frozenset({"id", "family", "type", "cve", "cvssV3BaseScore", "cvssV3Vector", "baseScore", "cvssVector"}),
}


@cache
def schema(name: str) -> dict[str, Any]:
    if name not in NAMES:
        raise KeyError(name)
    return json.loads((HERE / f"{name}.schema.json").read_text(encoding="utf-8"))


def validate(name: str, response: Any) -> str | None:
    """None when ``response`` passes the named schema, otherwise the first problem, naming its path."""
    errors = sorted(jsonschema.Draft202012Validator(schema(name)).iter_errors(response), key=lambda e: list(e.absolute_path))
    if not errors:
        return None
    first = errors[0]
    where = "/".join(str(p) for p in first.absolute_path) or "(top)"
    # The value is never echoed: instance text may carry anything.
    return f"{name}: {where}: fails {first.validator!r}"


def partition(name: str, response: Any) -> tuple[str | None, dict[str, str]]:
    """``(problem, invalid)`` for one response under the named schema: a problem rejects it whole, ``invalid`` drops members.

    The problem is the first failure at the top level or on a member in ``PINNED``; otherwise each other member that
    fails is named with its first failure, as ``validate`` names one, never with its value (owner ruling Q405).
    """
    errors = sorted(jsonschema.Draft202012Validator(schema(name)).iter_errors(response), key=lambda e: list(e.absolute_path))
    pinned = PINNED.get(name, frozenset())
    invalid: dict[str, str] = {}
    for error in errors:
        path = [str(p) for p in error.absolute_path]
        text = f"{name}: {'/'.join(path) or '(top)'}: fails {error.validator!r}"
        if not path or path[0] in pinned:
            return text, {}
        invalid.setdefault(path[0], text)
    return None, invalid

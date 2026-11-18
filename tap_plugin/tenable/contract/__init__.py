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

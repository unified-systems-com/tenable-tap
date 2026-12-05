"""Values written into another plugin's columns, measured against those columns as they stand (req-tenable-response-contract-9).

Tenable states no length for anything it returns, but the vocabularies this plugin writes into (computing_core's
package, compliance_core's vulnerability record and neutral finding) bound some of their columns. A value too long
for one is never sent, because the batch would be refused, and never dropped quietly: each one is recorded here
and the run warns FOREIGN_VALUE_TOO_LONG and counts it (owner ruling 2026-12-04, tenable Q91a). The bounds are read
from the owning model at run time, so this plugin restates no other plugin's length.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

SKIPPED, CUT = "skipped", "cut"


@dataclass(frozen=True, order=True)
class TooLong:
    """One value that did not fit another plugin's column, and what was done with it."""

    entity_type: str
    field: str
    length: int
    bound: int
    action: str
    #: The head of the value's sha256, so the value can be found in Security Center's record without storing it here.
    digest: str


def bound(entity_type: str, field: str) -> int | None:
    """The column's length as its owning model declares it today, or None when it has none."""
    from tap_grid.registry import get_model_class

    return get_model_class(entity_type)._meta.get_field(field).max_length


def _record(value: str, entity_type: str, field: str, limit: int, action: str, misses: set[TooLong] | None) -> None:
    if misses is not None:
        misses.add(TooLong(entity_type, field, len(value), limit, action, hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]))


def fits(value: str, entity_type: str, field: str, misses: set[TooLong] | None = None) -> bool:
    """Whether the value fits the column; a value that does not is recorded as skipped."""
    limit = bound(entity_type, field)
    if limit is None or len(value) <= limit:
        return True
    _record(value, entity_type, field, limit, SKIPPED, misses)
    return False


def cut(value: str, entity_type: str, field: str, misses: set[TooLong] | None = None) -> str:
    """The value, cut to the column when it is longer; a cut is recorded. Only for text that is no one's key."""
    limit = bound(entity_type, field)
    if limit is None or len(value) <= limit:
        return value
    _record(value, entity_type, field, limit, CUT, misses)
    return value[:limit]

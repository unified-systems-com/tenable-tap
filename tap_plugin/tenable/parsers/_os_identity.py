"""A host's operating system from Tenable's OS identification plugins, and which reading is the authority (tenable-tap#101).

Not a parser (private, so the registry does not take it for one): the two parsers (``os_identification``, plugin 11936; ``os_fingerprints``, plugin 209654) build their
observations here, and the collector asks :func:`choose` which one, if any, names the host's distribution.

Neither plugin prints the os-release ``ID`` or ``VERSION_ID``. Each prints a display name, mapped by the patterns in
``os_names.json`` (data, with a source per pattern, read once from this package and cached: the parsers' only read,
and of their own data, never of the host or the network) to the os-release ``ID`` and, where the name gives one, ``VERSION_ID``,
spelled as qualys-tap spells it so two scanners key one operating system alike.

The authority (``AUTHORITATIVE_METHODS``, ``AUTHORITATIVE_CONFIDENCE``): a reading names the host's distribution only when
it names exactly one operating system, at confidence 100, by a method that reads the host itself
(``LinuxDistribution``, which reads the release files over a credentialed login, or ``uname``), and the name maps to an
os-release ID. Tenable documents confidence 100 for exactly these direct methods; every network fingerprint (SinFP, HTTP,
SMB, ...) scores below it and is a guess, kept for audit and never used to key anything. 11936's reading is Tenable's
single best answer, so it is tried first; 209654 lists every candidate, and one of its blocks is used only when 11936 has
no authoritative reading and exactly one distinct operating system meets the bar among its blocks. Two different
authoritative readings for one host name none (:class:`Choice` ``conflict``).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

from tap_plugin.tenable.parsers import OsObservation, ParseError

#: The plugin ids, strongest first: OS Identification, then OS Fingerprints Detected.
OS_IDENTIFICATION, OS_FINGERPRINTS = "11936", "209654"
OS_PLUGIN_IDS = (OS_IDENTIFICATION, OS_FINGERPRINTS)
AUTHORITATIVE_CONFIDENCE = 100
#: Compared case-insensitively. Spellings from public sample output (LinuxDistribution) and Tenable's documentation
#: (uname); the ledger entry ``osid-authoritative-methods`` records that neither has been seen on an instance.
AUTHORITATIVE_METHODS = frozenset({"linuxdistribution", "uname"})

_DATA = Path(__file__).with_name("os_names.json")

_NAME = re.compile(r"^\s*Remote operating system\s*:(.*)$", re.IGNORECASE)
_CONFIDENCE = re.compile(r"^\s*Confidence level\s*:\s*(\d+)\s*$", re.IGNORECASE)
CONFIDENCE_LABEL = re.compile(r"^\s*Confidence level\s*:", re.IGNORECASE)
METHOD = re.compile(r"^\s*Method\s*:(.*)$", re.IGNORECASE)
NAME = _NAME


def read_block(lines: list[str], start: int) -> tuple[list[str], int, str, int]:
    """(names, confidence, method, index after the method line) of the reading whose name line is ``lines[start]``.

    The names are the value on that line and each line straight after it, up to one ``Confidence level`` line holding a
    whole number, then one ``Method`` line with a value; anything else is a ``ParseError``.
    """
    first = _NAME.match(lines[start])
    if first is None:
        raise ParseError("no operating system line")
    names = [first.group(1).strip()] if first.group(1).strip() else []
    index = start + 1
    while index < len(lines) and not CONFIDENCE_LABEL.match(lines[index]):
        if not lines[index].strip():
            raise ParseError(
                "a blank line between the operating system and its confidence"
            )
        names.append(lines[index].strip())
        index += 1
    if not names:
        raise ParseError("an operating system line with no name")
    confidence = _CONFIDENCE.match(lines[index]) if index < len(lines) else None
    if confidence is None:
        raise ParseError("no whole-number confidence after the operating system")
    method = METHOD.match(lines[index + 1]) if index + 1 < len(lines) else None
    if method is None or not method.group(1).strip():
        raise ParseError("no method after the confidence")
    value = int(confidence.group(1))
    if value > AUTHORITATIVE_CONFIDENCE:
        raise ParseError("a confidence above 100")
    return names, value, method.group(1).strip(), index + 2


@dataclass(frozen=True)
class Distribution:
    os_id: str
    ecosystem: str
    release_tag: str | None
    names: tuple[tuple[re.Pattern[str], str | None], ...]


@cache
def _table() -> tuple[tuple[re.Pattern[str], ...], tuple[Distribution, ...]]:
    """The prefixes and distributions of ``os_names.json``; its schema is checked by a test, its shape here."""
    data = json.loads(_DATA.read_text(encoding="utf-8"))
    prefixes = tuple(
        re.compile(entry["pattern"], re.IGNORECASE) for entry in data["prefixes"]
    )
    distributions = tuple(
        Distribution(
            entry["os_id"],
            entry["ecosystem"],
            entry["release_tag"],
            tuple(
                (re.compile(name["pattern"], re.IGNORECASE), name["version"])
                for name in entry["names"]
            ),
        )
        for entry in data["distributions"]
    )
    return prefixes, distributions


def distributions() -> dict[str, Distribution]:
    """Each distribution the data file names, by os-release ID."""
    return {d.os_id: d for d in _table()[1]}


def read_name(name: str) -> tuple[str | None, str | None]:
    """(os-release ID, VERSION_ID) a display name gives; (ID, None) when it names no version; (None, None) when no pattern matches."""
    prefixes, table = _table()
    text = name.strip()
    for prefix in prefixes:
        found = prefix.match(text)
        if found:
            text = text[found.end() :]
            break
    for distribution in table:
        for pattern, template in distribution.names:
            found = pattern.match(text)
            if found:
                return distribution.os_id, (
                    found.expand(template) if template is not None else None
                )
    return None, None


def observation(
    names: list[str],
    confidence: int | None,
    method: str | None,
    plugin_id: str,
    evidence: str,
) -> OsObservation:
    """One reading, mapped and judged against the authority bar."""
    os_id, version_id = read_name(names[0]) if len(names) == 1 else (None, None)
    authoritative = (
        os_id is not None
        and confidence == AUTHORITATIVE_CONFIDENCE
        and method is not None
        and method.strip().lower() in AUTHORITATIVE_METHODS
    )
    return OsObservation(
        tuple(names),
        confidence,
        method,
        os_id,
        version_id,
        authoritative,
        plugin_id,
        evidence,
    )


@dataclass(frozen=True)
class Choice:
    """The host's distribution as the authority names it: ``chosen`` or nothing; ``conflict`` when authorities disagree."""

    chosen: OsObservation | None
    conflict: bool = False


def choose(readings: list[OsObservation]) -> Choice:
    """The authoritative reading among one host's current 11936 and 209654 readings, 11936 first."""
    for plugin_id in (OS_IDENTIFICATION, OS_FINGERPRINTS):
        found = {
            (o.os_id, o.version_id): o
            for o in readings
            if o.plugin_id == plugin_id and o.authoritative
        }
        if len(found) > 1:
            return Choice(None, conflict=True)
        if found:
            return Choice(next(iter(found.values())))
    return Choice(None)


def as_host_os(chosen: OsObservation | dict[str, Any] | None) -> dict[str, Any] | None:
    """What the package parser is told about the host: the os-release ID, VERSION_ID and where they came from."""
    if chosen is None:
        return None
    if isinstance(chosen, dict):
        return chosen
    return {
        "os_id": chosen.os_id,
        "version_id": chosen.version_id,
        "source": chosen.source(),
    }

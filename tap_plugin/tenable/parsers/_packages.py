"""What the distribution package parsers share: pairing an installed line with the fixed line after it."""

from __future__ import annotations

import re
from collections.abc import Callable

from tap_plugin.tenable.parsers import PackageObservation, ParseError

#: (name, version, unambiguous) from one package string as the output writes it, or None when it cannot be split.
Splitter = Callable[[str], tuple[str, str, bool] | None]


def pairs(
    text: str, installed: re.Pattern[str], fixed: re.Pattern[str], ecosystem: str, split: Splitter, distro: str | None, *, empty_ok: bool = False
) -> list[PackageObservation]:
    """One observation per installed line, with the fixed version from the next fixed line when one follows it.

    ``distro`` is the distribution the plugin's family names, or None when the family names none this parser knows.
    ``empty_ok`` lets a caller that reads another form beside this one take no installed line as none, not a failure.
    """
    lines = text.splitlines()
    out = []
    for number, line in enumerate(lines):
        match = installed.match(line)
        if match is None:
            continue
        parts = split(match.group(1))
        if parts is None:
            raise ParseError("an installed package that cannot be split")
        name, version, unambiguous = parts
        evidence = [line]
        fixed_version = None
        following = lines[number + 1] if number + 1 < len(lines) else ""
        fixed_match = fixed.match(following)
        if fixed_match is not None:
            evidence.append(following)
            fixed_parts = split(fixed_match.group(1))
            fixed_version = fixed_parts[1] if fixed_parts is not None and fixed_parts[0] == name else fixed_match.group(1)
        out.append(PackageObservation(ecosystem, None, name, version, None, fixed_version, "\n".join(evidence), unambiguous, distro))
    if not out and not empty_ok:
        raise ParseError("no installed package line")
    return out

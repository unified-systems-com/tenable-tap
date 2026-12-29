"""Installed-product detection: each install a "... Installed (Linux)" plugin found, its path, version and owner (tenable-tap#119).

These plugins report a product found on the host (OpenSSL, libcurl, curl, xz, libgcrypt, containerd, Kubernetes, Vim,
nginx), one block of labelled items per install: ``Path``, ``Version``, and on some plugins ``Associated Package`` (the
package that owns the file) and ``Managed by OS`` (``True`` or ``False``). Some print a count line first (``... detected
<n> installs ...``). The labels are known from stored results, described without their values; the line layout is
Tenable's labelled-item form, as the version-check plugins print it (``_labelled.ITEM``), matched without regard to case.

Each install is an observation with no ecosystem, so it links no package: the product is named only from the plugin's
CPE, as ``installed_product`` names it (TENABLE-2 D3). ``Managed by OS`` and the owning package tell whether an operating
system update can fix the install. ``Associated Package`` is kept as printed and links nothing: its form is not known.
``Version : unknown`` is a version Tenable could not read: ``version`` is None and ``version_state`` is ``unknown``.

Registered by plugin id, the nine plugins named above only; others of the kind are read once each is seen.

Fail closed: a block starts at ``Path``, and an item this parser reads before the first ``Path`` fails; each block needs
exactly one ``Path`` and one ``Version``, each with a value, and at most one ``Associated Package`` and ``Managed by OS``;
``Managed by OS`` must be ``True`` or ``False``; a count line must match the number of blocks; output with no block fails.
Other labelled items are left unread.
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import PackageObservation, ParseError
from tap_plugin.tenable.parsers._labelled import ITEM, label_of, product

#: OpenSSL, libcurl, curl, xz, libgcrypt, containerd, Kubernetes, Vim and nginx installed-product detection (Linux).
PLUGIN_IDS = (
    "168007",
    "182848",
    "182774",
    "192709",
    "151883",
    "237414",
    "112063",
    "189731",
    "136340",
)
PARSER_VERSION = "1"

_PATH, _VERSION, _OWNER, _MANAGED = (
    "path",
    "version",
    "associated package",
    "managed by os",
)
_READ = (_PATH, _VERSION, _OWNER, _MANAGED)
#: The count line some plugins print before the blocks: a prose line naming how many installs were detected.
_COUNT = re.compile(r"\bdetected\s+(\d+)\s+install", re.IGNORECASE)
_MANAGED_VALUES = {"true": True, "false": False}


def _blocks(text: str) -> tuple[list[list[tuple[str, str, str]]], int | None]:
    """One block of read items per install, each starting at its ``Path``, and the count line's number if any."""
    blocks: list[list[tuple[str, str, str]]] = []
    counted = None
    for line in text.splitlines():
        item = ITEM.match(line)
        if item is None:
            count = _COUNT.search(line)
            if count is not None:
                if counted is not None:
                    raise ParseError("more than one count line")
                counted = int(count.group(1))
            continue
        label = label_of(item)
        if label not in _READ:
            continue
        if label == _PATH:
            blocks.append([])
        elif not blocks:
            raise ParseError(f"a {label} item comes before the first path")
        blocks[-1].append((label, item.group("value"), line.strip()))
    return blocks, counted


def _one(values: dict[str, list[str]], label: str, *, required: bool) -> str | None:
    found = values.get(label, [])
    if len(found) > 1 or (required and len(found) != 1):
        raise ParseError(
            f"a block does not have {'exactly' if required else 'at most'} one {label} item"
        )
    if found and not found[0]:
        raise ParseError(f"the {label} item has no value")
    return found[0] if found else None


def parse(finding: dict[str, Any]) -> list[PackageObservation]:
    blocks, counted = _blocks(finding["plugin_text"])
    if not blocks:
        raise ParseError("no path item")
    if counted is not None and counted != len(blocks):
        raise ParseError("the count line does not match the number of installs")
    named = product(finding.get("cpe"))
    out = []
    for block in blocks:
        values: dict[str, list[str]] = {}
        for label, value, _line in block:
            values.setdefault(label, []).append(value)
        path = _one(values, _PATH, required=True)
        version = _one(values, _VERSION, required=True)
        owner = _one(values, _OWNER, required=False)
        managed_text = _one(values, _MANAGED, required=False)
        managed = None
        if managed_text is not None:
            if managed_text.lower() not in _MANAGED_VALUES:
                raise ParseError("the managed by os item is neither True nor False")
            managed = _MANAGED_VALUES[managed_text.lower()]
        unknown = version is not None and version.lower() == "unknown"
        evidence = "\n".join(line for _label, _value, line in block)
        out.append(
            PackageObservation(
                None,
                named,
                None,
                None if unknown else version,
                path,
                None,
                evidence,
                associated_package=owner,
                managed_by_os=managed,
                version_state="unknown" if unknown else None,
            )
        )
    return out

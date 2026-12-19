"""Software Enumeration (SSH), plugin 22869: every package the host's package manager lists (Q278a, 2026-12-18).

Documented from public fixtures, not observed: no real output of 22869 has been recorded from an instance. The shape
below is taken from public example files and the parsers that read them (openctemio/ctis PR 112, tofchaliss/themis
PR 216, LimberDuck/nfa-plugin-software-enumeration) and from Tenable's plugin page. Each format claim is an entry in
the observation ledger (``swenum-*`` in ``observe_assumptions.json``), so a field run settles or contradicts it.

The output opens with one banner, ``Here is the list of packages installed on the remote <OS> system :``, then one
package per line, sometimes indented by two spaces. The banner's OS name chooses the line format and the package's
``distro`` (the os-release ID its key needs, ``req-tenable-package-link-5``), from ``OPERATING_SYSTEMS`` only; an OS
name not listed there is ``parser_failed``, never a guess. The three line formats:

- RPM: pipe-separated; field 1 is name-version-release, with or without an architecture suffix, split as the RPM
  local checks split it (``rpm_packages.split``); field 2 starts with the epoch, ``(none)`` or an integer, alone or
  followed by the install date after a space (the two public fixtures disagree, so both are read). The epoch is kept
  in the evidence only, as ``rpm -q`` reports the version without it. ``gpg-pubkey`` entries are signing keys, not
  packages, and are skipped.
- dpkg: ``dpkg -l`` columns, status, name, version (epoch kept as dpkg reports it), architecture, description. Only
  ``ii`` (installed) is a package; any other status, ``rc`` (removed, configuration left) among them, is not
  installed and is skipped. A multi-arch ``name:<arch>`` drops ``:<arch>`` when it is the line's architecture. The
  ``dpkg -l`` header lines are not packages.
- apk: ``name-version-r<N>``, one token per line.

A line in none of these forms, or any text before the banner, is counted, never dropped silently: the count is returned as ``LinesNotRead`` and the
collector sums it into the run report's ``package_lines_not_read`` counter. No limit on the number of packages.
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import (
    LinesNotRead,
    PackageObservation,
    ParseError,
    deb_packages,
    rpm_packages,
)

PLUGIN_IDS = ("22869",)
PARSER_VERSION = "1"

RPM, DPKG, APK = "rpm", "dpkg", "apk"

#: Each OS name the banner may carry that this parser reads: the line format and the distribution's os-release ID.
#: Only the names the public fixtures show. ``Red Hat Linux`` naming ``rhel`` is a documented claim (``swenum-os-names``).
OPERATING_SYSTEMS: dict[str, tuple[str, str]] = {
    "Red Hat Linux": (RPM, "rhel"),
    "Ubuntu Linux": (DPKG, "ubuntu"),
    "Debian Linux": (DPKG, "debian"),
    "Alpine Linux": (APK, "alpine"),
}
#: The ecosystem (purl type) each line format writes.
ECOSYSTEMS = {RPM: "rpm", DPKG: "deb", APK: "apk"}

_BANNER = re.compile(
    r"^\s*Here is the list of packages installed on the remote (?P<os>.+?) system\s*:\s*$"
)
_RPM_EPOCH = re.compile(r"^(?:\(none\)|\d+)(?:\s.*)?$")
_DPKG = re.compile(
    r"^(?P<status>[a-zA-Z]{2,3})\s+(?P<name>\S+)\s+(?P<version>\S+)\s+(?P<arch>\S+)(?:\s+.*)?$"
)
_DPKG_HEADER = re.compile(r"^(?:Desired=|\|[ /]|\|\|/|\+\+\+-)")
_APK = re.compile(r"^(?P<name>\S+)-(?P<version>[0-9][^\s-]*)-(?P<release>r\d+)$")


def banner(text: str) -> tuple[int, str]:
    """The banner's line number and OS name; the output must carry exactly one banner."""
    found = [
        (number, match.group("os"))
        for number, match in (
            (n, _BANNER.match(line)) for n, line in enumerate(text.splitlines())
        )
        if match
    ]
    if len(found) != 1:
        raise ParseError("the output does not carry exactly one package list banner")
    return found[0]


def _rpm(line: str) -> tuple[str, str, bool] | None:
    """(name, version, unambiguous), ``("gpg-pubkey", "", False)`` for a signing key, or None when the line is not read."""
    fields = line.split("|")
    if len(fields) < 2 or not _RPM_EPOCH.match(fields[1].strip()):
        return None
    parts = rpm_packages.split(fields[0].strip())
    if parts is None:
        return None
    if parts[0] == "gpg-pubkey":
        return "gpg-pubkey", "", False
    return parts


def _dpkg(line: str) -> tuple[str, str, bool] | None | bool:
    """(name, version, unambiguous) for an installed package, False for a header or a package not installed, None when not read."""
    if _DPKG_HEADER.match(line):
        return False
    match = _DPKG.match(line)
    if match is None:
        return None
    name, arch = match.group("name"), match.group("arch")
    if name.endswith(f":{arch}"):
        name = name.removesuffix(f":{arch}")
    parts = deb_packages.split(f"{name}_{match.group('version')}")
    if parts is None:
        return None
    return parts if match.group("status") == "ii" else False


def _apk(line: str) -> tuple[str, str, bool] | None:
    match = _APK.match(line)
    if match is None:
        return None
    return (
        match.group("name"),
        f"{match.group('version')}-{match.group('release')}",
        True,
    )


def parse(finding: dict[str, Any]) -> list[PackageObservation | LinesNotRead]:
    text = finding["plugin_text"]
    start, os_name = banner(text)
    if os_name not in OPERATING_SYSTEMS:
        raise ParseError(
            "the banner names an operating system whose package list this parser does not read"
        )
    line_format, distro = OPERATING_SYSTEMS[os_name]
    ecosystem = ECOSYSTEMS[line_format]
    out: list[PackageObservation | LinesNotRead] = []
    lines = text.splitlines()
    # Any text before the banner is not a package line the parser read: counted, never skipped silently (AI review on #102).
    not_read = sum(1 for line in lines[:start] if line.strip())
    for raw in lines[start + 1 :]:
        line = raw.strip()
        if not line:
            continue
        parts = (
            _rpm(line)
            if line_format == RPM
            else _dpkg(line)
            if line_format == DPKG
            else _apk(line)
        )
        if parts is None:
            not_read += 1
            continue
        if parts is False or parts[0] == "gpg-pubkey":
            continue
        name, version, unambiguous = parts
        out.append(
            PackageObservation(
                ecosystem, None, name, version, None, None, line, unambiguous, distro
            )
        )
    out.append(LinesNotRead(not_read))
    return out


def classify(text: str) -> dict[str, Any]:
    """What the observation command reports about one output: the format, counts and whether the OS name is known; no value."""
    try:
        _start, os_name = banner(text)
    except ParseError:
        return {"banner": False}
    if os_name not in OPERATING_SYSTEMS:
        return {"banner": True, "os_known": False}
    found = parse({"plugin_text": text})
    packages = sum(1 for o in found if isinstance(o, PackageObservation))
    unread = sum(o.count for o in found if isinstance(o, LinesNotRead))
    return {
        "banner": True,
        "os_known": True,
        "format": OPERATING_SYSTEMS[os_name][0],
        "packages": packages,
        "lines_not_read": unread,
    }


def match_shape(text: str) -> str:
    """How the output reads, or ``no match: <why>``; names the format and counts, never a package or the OS name."""
    shape = classify(text)
    if not shape["banner"]:
        return "no match: no single package list banner"
    if not shape["os_known"]:
        return "no match: an operating system this parser does not read"
    return f"software enumeration ({shape['format']}): {shape['packages']} package(s), {shape['lines_not_read']} line(s) not read"

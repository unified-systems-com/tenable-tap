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

An empty list prints ``There are no packages installed on the remote <OS> system.`` in place of the banner: an observed-empty
result, never ``parser_failed`` (tenable-tap#105).

Where the banner's OS name comes from (tenable-tap#105). The plugin chooses the name from the knowledge-base key the scanner
filled, through a fixed table, so a name is per package-manager family, not per distribution. In the plugin's public 1.34 text
(2022) ``Red Hat Linux`` is printed for every host whose packages were read into the RedHat key, which Oracle Linux, Fedora
and Scientific Linux hosts share, and ``Debian Linux`` for Ubuntu and the other Debian derivatives; later versions (1.36,
2025: "Include missing distros", Tenable's changelog for 22869) print ``Ubuntu Linux`` too, as the fixtures and a field run
show. A name printed for more than one distribution therefore keys its distribution only when the list itself confirms it
(``CONFIRMED_BY``); otherwise each package is read and stored with no distribution, so no key, and the collector counts it.
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import (
    DistroDecision,
    LinesNotRead,
    PackageObservation,
    ParseError,
    deb_packages,
    rpm_packages,
)
from tap_plugin.tenable.parsers import _os_identity as os_identity

PLUGIN_IDS = ("22869",)
PARSER_VERSION = "3"

RPM, DPKG, APK = "rpm", "dpkg", "apk"

#: Each OS name the banner may carry that this parser reads: the line format and the distribution's os-release ID. The first
#: four are the names the public fixtures show. The rest are the names the plugin's public 1.34 text prints for one
#: distribution's own knowledge-base key, read by the same ``rpm -qa`` query as every RPM key, for an ecosystem computing_core
#: keys; ``Amazon Linux AMI`` is the older plugin text's name for the same key (1.23). A field run on 0.3.24 showed
#: ``Amazon Linux`` with RPM lines (tenable-tap#105). Each is a claim the observation ledger settles (``swenum-os-*``).
OPERATING_SYSTEMS: dict[str, tuple[str, str]] = {
    "Red Hat Linux": (RPM, "rhel"),
    "Ubuntu Linux": (DPKG, "ubuntu"),
    "Debian Linux": (DPKG, "debian"),
    "Alpine Linux": (APK, "alpine"),
    "Amazon Linux": (RPM, "amzn"),
    "Amazon Linux AMI": (RPM, "amzn"),
    "CentOS Linux": (RPM, "centos"),
    "Rocky Linux": (RPM, "rocky"),
    "Alma Linux": (RPM, "almalinux"),
    "VMware PhotonOS": (RPM, "photon"),
    "EulerOS": (RPM, "euleros"),
}
#: The observation-ledger entry that settles each banner name added after the first four.
OS_ENTRIES: dict[str, str] = {
    "Amazon Linux": "swenum-os-amazon",
    "Amazon Linux AMI": "swenum-os-amazon",
    "CentOS Linux": "swenum-os-centos",
    "Rocky Linux": "swenum-os-rocky",
    "Alma Linux": "swenum-os-alma",
    "VMware PhotonOS": "swenum-os-photon",
    "EulerOS": "swenum-os-euleros",
}

#: Release-package name prefixes of the other distributions the ``Red Hat Linux`` name is printed for, or that rebuild RHEL;
#: a prefix, so a variant (``oraclelinux-release-el8``) counts too (AI review on #107).
_NOT_RHEL_RELEASES = (
    "oraclelinux-release",
    "fedora-release",
    "sl-release",
    "centos-release",
    "centos-linux-release",
    "centos-stream-release",
    "rocky-release",
    "almalinux-release",
)
#: Red Hat's release package: ``redhat-release`` (RHEL 8 and later) or its RHEL 7 variants.
_RHEL_RELEASES = frozenset(
    {
        "redhat-release",
        "redhat-release-server",
        "redhat-release-workstation",
        "redhat-release-client",
        "redhat-release-computenode",
    }
)
_POINT_RELEASE = re.compile(r"\d+u\d+")


def _el_tag(release: str) -> bool:
    """The release's last dot-separated part is an RHEL tag: ``el<N>``, optionally ``_<minor>`` parts (``0.5.el9``,
    ``6.el7_9``). A ``.fc``, ``.amzn`` or other tag is not RHEL's. Plain string checks: no backtracking regex."""
    tag = release.rsplit(".", 1)[-1]
    return tag.startswith("el") and all(part.isdigit() for part in tag[2:].split("_"))


def _debian_base_files(version: str) -> bool:
    """Debian's own ``base-files`` version: the release number in digits and dots, with a ``+deb<N>u<M>`` point-release
    suffix on a stable release (``12.4+deb12u7``). Ubuntu's carries ``ubuntu`` (``13ubuntu10.1``); a derivative that
    rebuilds it adds its own marker or an epoch, and is not confirmed."""
    number, marked, point = version.partition("+deb")
    if marked and not _POINT_RELEASE.fullmatch(point):
        return False
    return all(part.isdigit() for part in number.split("."))


def _rhel_confirmed(packages: list[tuple[str, str]]) -> bool:
    """The list holds Red Hat's release package (``redhat-release``, or its RHEL 7 variants) with an RHEL
    release tag, and no other RPM distribution's release package. ``rpm -q redhat-release`` is how Red Hat documents
    reading a host's RHEL release; Oracle Linux, Fedora, Scientific Linux and the rebuilds each ship their own."""
    if any(name.startswith(_NOT_RHEL_RELEASES) for name, _version in packages):
        return False
    return any(name in _RHEL_RELEASES and _el_tag(version.rsplit("-", 1)[-1]) for name, version in packages)


def _debian_confirmed(packages: list[tuple[str, str]]) -> bool:
    """The list holds ``base-files`` at a Debian version (``_debian_base_files``); an Ubuntu or derivative build is not one."""
    return any(name == "base-files" and _debian_base_files(version) for name, version in packages)


#: Banner names printed for more than one distribution: the named distribution is keyed only when the list confirms it.
CONFIRMED_BY = {"Red Hat Linux": _rhel_confirmed, "Debian Linux": _debian_confirmed}
#: The observation-ledger entry that settles each confirmation rule.
CONFIRM_ENTRIES = {"Red Hat Linux": "swenum-rhel-confirmed", "Debian Linux": "swenum-debian-confirmed"}
#: The ecosystem (purl type) each line format writes.
ECOSYSTEMS = {RPM: "rpm", DPKG: "deb", APK: "apk"}

_BANNER = re.compile(
    r"^\s*Here is the list of packages installed on the remote (?P<os>.+?) system\s*:\s*$"
)
_EMPTY = re.compile(r"^\s*There are no packages installed on the remote (?P<os>.+?) system\.\s*$")
_RPM_EPOCH = re.compile(r"^(?:\(none\)|\d+)(?:\s.*)?$")
_DPKG = re.compile(
    r"^(?P<status>[a-zA-Z]{2,3})\s+(?P<name>\S+)\s+(?P<version>\S+)\s+(?P<arch>\S+)(?:\s+.*)?$"
)
_DPKG_HEADER = re.compile(r"^(?:Desired=|\|[ /]|\|\|/|\+\+\+-)")
_APK = re.compile(r"^(?P<name>[^\s/]+)-(?P<version>[0-9][^\s-]*)-(?P<release>r\d+)$")


def empty_list(text: str) -> str | None:
    """The OS name when the whole output is the plugin's empty-list sentence, else None."""
    lines = [line for line in text.splitlines() if line.strip()]
    match = _EMPTY.match(lines[0]) if len(lines) == 1 else None
    return match.group("os") if match else None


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


#: Each line format's reader, in the order a tie is reported.
_READERS = {RPM: _rpm, DPKG: _dpkg, APK: _apk}


def detect(lines: list[str], named: str | None = None) -> str | None:
    """The line format that reads the most of these lines; None when none reads any or two read as many.

    The format is the lines' own: rpm lines are pipe-separated with an epoch field, dpkg lines carry ``dpkg -l``'s status
    and columns, apk lines are one ``name-version-r<N>`` token, and no line reads as two of them in practice. ``named`` is
    the format the banner's known OS name declares: it settles only a list no format reads (every line is then counted
    as not read) or a tie it is part of, never overrides a clear reading. A line the chosen format does not read is
    counted, as always.
    """
    counts = {fmt: sum(1 for line in lines if reader(line) is not None) for fmt, reader in _READERS.items()}
    best = max(counts.values())
    winners = [fmt for fmt, count in counts.items() if count == best]
    if best and len(winners) == 1:
        return winners[0]
    return named if named in winners else None


def _carries_tag(read: list[tuple[str, str, bool, str]], tag: str) -> bool:
    """Some package's release names the distribution's own build tag (``el8_9``, ``amzn2023``, ``fc40``)."""
    for _name, version, _u, _l in read:
        parts = version.rsplit("-", 1)[-1].split(".")
        if any(part.startswith(tag) and part[len(tag) : len(tag) + 1].isdigit() for part in parts):
            return True
    return False


def _decide(
    host_os: dict[str, Any] | None, banner_distro: str | None, line_format: str, read: list[tuple[str, str, bool, str]]
) -> tuple[str | None, DistroDecision]:
    """The list's distribution and where it came from (tenable-tap#101).

    The host's authoritative OS reading is the authority; the banner and the release tags only cross-check it, and each
    that disagrees is named. Lines of another ecosystem than the host's distribution key nothing. With no authoritative
    reading, the banner's confirmed distribution is the declared fallback (owner ruling Q285 a), counted apart.
    """
    if host_os and host_os.get("os_id"):
        os_id = host_os["os_id"]
        known = os_identity.distributions().get(os_id)
        if known is None or known.ecosystem != ECOSYSTEMS[line_format]:
            return None, DistroDecision("none", ("ecosystem",))
        disagreements: list[str] = []
        if banner_distro is not None and banner_distro != os_id:
            disagreements.append("banner")
        if known.release_tag and line_format == RPM and read and not _carries_tag(read, known.release_tag):
            disagreements.append("release_tag")
        return os_id, DistroDecision("host_os", tuple(disagreements))
    if banner_distro is not None:
        return banner_distro, DistroDecision("banner")
    return None, DistroDecision("none")


def parse(finding: dict[str, Any]) -> list[PackageObservation | LinesNotRead | DistroDecision]:
    text = finding["plugin_text"]
    if empty_list(text) is not None:
        # Observed empty, whatever the OS: there is nothing to key (tenable-tap#105).
        return [LinesNotRead(0)]
    start, os_name = banner(text)
    lines = text.splitlines()
    body = [line.strip() for line in lines[start + 1 :] if line.strip()]
    # Any text before the banner is not a package line the parser read: counted, never skipped silently (AI review on #102).
    not_read = sum(1 for line in lines[:start] if line.strip())
    if not body:
        return [LinesNotRead(not_read)]
    named = OPERATING_SYSTEMS.get(os_name)
    line_format = detect(body, named[0] if named else None)
    if line_format is None:
        raise ParseError("no line format reads the list's lines unambiguously")
    read: list[tuple[str, str, bool, str]] = []
    for line in body:
        parts = _READERS[line_format](line)
        if parts is None:
            not_read += 1
            continue
        if parts is False or parts[0] == "gpg-pubkey":
            continue
        name, version, unambiguous = parts
        read.append((name, version, unambiguous, line))
    # The banner's distribution: only a name the table holds, for the format the lines are, and confirmed by the list where
    # the name is printed for more than one distribution.
    banner_distro = named[1] if named is not None and named[0] == line_format else None
    confirm = CONFIRMED_BY.get(os_name)
    if banner_distro is not None and confirm is not None and not confirm([(name, version) for name, version, _u, _l in read]):
        banner_distro = None
    distro, decision = _decide(finding.get("host_os"), banner_distro, line_format, read)
    ecosystem = ECOSYSTEMS[line_format]
    out: list[PackageObservation | LinesNotRead | DistroDecision] = [
        PackageObservation(ecosystem, None, name, version, None, None, line, unambiguous, distro)
        for name, version, unambiguous, line in read
    ]
    out.append(LinesNotRead(not_read))
    out.append(decision)
    return out


def classify(text: str, host_os: dict[str, Any] | None = None) -> dict[str, Any]:
    """What the observation command reports about one output: the format, counts, whether the OS name is known, and how the
    distribution was decided given ``host_os``; no value."""
    empty_os = empty_list(text)
    if empty_os is not None:
        return {"banner": True, "empty": True, "os_known": empty_os in OPERATING_SYSTEMS, "format": None, "os_entry": OS_ENTRIES.get(empty_os), "confirm_entry": None, "packages": 0, "lines_not_read": 0, "decision": None}
    try:
        start, os_name = banner(text)
    except ParseError:
        return {"banner": False}
    body = [line.strip() for line in text.splitlines()[start + 1 :] if line.strip()]
    shape: dict[str, Any] = {"banner": True, "empty": False, "os_known": os_name in OPERATING_SYSTEMS, "os_entry": OS_ENTRIES.get(os_name), "confirm_entry": CONFIRM_ENTRIES.get(os_name)}
    try:
        found = parse({"plugin_text": text, "host_os": host_os})
    except ParseError:
        return {**shape, "format": None, "packages": 0, "lines_not_read": 0, "confirmed": False, "banner_distro": None, "decision": None}
    observed = [o for o in found if isinstance(o, PackageObservation)]
    decisions = [o for o in found if isinstance(o, DistroDecision)]
    alone = [o for o in parse({"plugin_text": text}) if isinstance(o, PackageObservation)] if host_os else observed
    return {
        **shape,
        "format": detect(body, OPERATING_SYSTEMS[os_name][0] if os_name in OPERATING_SYSTEMS else None) if body else "empty",
        "packages": len(observed),
        "lines_not_read": sum(o.count for o in found if isinstance(o, LinesNotRead)),
        # What the banner alone keys: the fallback's distribution, so the ledger can hold it against the host's OS.
        "banner_distro": alone[0].distro if alone else None,
        "confirmed": bool(alone) and all(o.distro is not None for o in alone),
        "decision": decisions[0] if decisions else None,
    }


def match_shape(text: str) -> str:
    """How the output reads, or ``no match: <why>``; names the format and counts, never a package or the OS name."""
    shape = classify(text)
    if shape.get("empty"):
        return "software enumeration: an empty package list"
    if not shape["banner"]:
        return "no match: no single package list banner"
    if shape["format"] is None:
        return "no match: no line format reads the list"
    if shape["format"] == "empty":
        return "software enumeration: a banner with no package lines"
    return f"software enumeration ({shape['format']}): {shape['packages']} package(s), {shape['lines_not_read']} line(s) not read"

"""RPM-based local security checks: ``Remote package installed : <nvr>`` then ``Should be : <nvr>``.

The package string is name-version-release (``openssl-1.0.2k-19.el7``), optionally with an architecture
suffix. It splits from the right, as rpm does: the last two hyphen-separated parts are the version and
release, the rest is the name. A known architecture suffix is dropped, since architecture is not part of a
package's key. An epoch (``1:1.0.2k``) is kept but makes the mapping ambiguous, because ``rpm -q`` reports
the version without it and the grid's version is the manager's. Documented from Tenable's plugin pages, not
observed (Q61, ruled 2026-11-19).

The plugin's family names the distribution that built the package, and it becomes the package's ``distro``, the
distribution's os-release ID (owner ruling Q95, 2026-12-13): ``openssl-3.0.7-27`` from Red Hat and from Rocky are
different builds.

Kernel checks print a second form when the fixed kernel is installed and only the running one is older
(tenable-tap#118): per kernel package, ``Installed package <nvr> is greater than <nvr>.``, then ``However, according
to uname -r, the current running kernel level is <version>.``, then ``This system requires a reboot to begin using the
patched kernel level.`` One observation per group: the installed version, the fixed version, the running version, and a
``reboot`` remedy only when the reboot sentence closes the group. It is never keyed: the installed package is the fixed
one, and the output does not name the running kernel's package, so no package link is vouched for. A result may carry
both forms, and both are read. Fail closed: a ``greater than`` line with no running-kernel line after it, a running-kernel
line with no ``greater than`` line before it, or a line in either form that does not split, fails the parse.
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import PackageObservation, ParseError
from tap_plugin.tenable.parsers._packages import pairs

#: Each family this parser reads, and the os-release ID of the one distribution it names.
DISTROS = {
    "Red Hat Local Security Checks": "rhel",
    "CentOS Local Security Checks": "centos",
    "Oracle Linux Local Security Checks": "ol",
    "Amazon Linux Local Security Checks": "amzn",
    "Rocky Linux Local Security Checks": "rocky",
    "Alma Linux Local Security Checks": "almalinux",
    "Fedora Local Security Checks": "fedora",
}
FAMILIES = tuple(DISTROS)
PARSER_VERSION = "3"

_INSTALLED = re.compile(r"^\s*Remote package installed\s*:\s*(\S+)\s*$")
_FIXED = re.compile(r"^\s*Should be\s*:\s*(\S+)\s*$")
_GREATER = re.compile(r"^\s*Installed package\s+(\S+)\s+is greater than\s+(\S+?)\.?\s*$")
_RUNNING = re.compile(r"^\s*However, according to uname -r, the current running kernel level is\s+(\S+?)\.?\s*$")
_REBOOT = re.compile(r"^\s*This system requires a reboot to begin using the patched kernel level\.?\s*$")
#: Any line that starts either half of the reboot-pending form, however malformed: each must match its pattern exactly.
_GREATER_LIKE = re.compile(r"^\s*Installed package\s+\S+\s+is greater", re.IGNORECASE)
_RUNNING_LIKE = re.compile(r"running kernel level is", re.IGNORECASE)
_ARCHES = (".x86_64", ".noarch", ".i686", ".i386", ".aarch64", ".ppc64le", ".s390x", ".src")


def split(package: str) -> tuple[str, str, bool] | None:
    for arch in _ARCHES:
        if package.endswith(arch):
            package = package.removesuffix(arch)
            break
    parts = package.rsplit("-", 2)
    if len(parts) != 3 or not all(parts):
        return None
    name, version, release = parts
    return name, f"{version}-{release}", ":" not in version


def reboot_pending(text: str, distro: str | None) -> list[PackageObservation]:
    """One observation per reboot-pending group: installed, fixed and running versions, never keyed."""
    lines = text.splitlines()
    out = []
    for number, line in enumerate(lines):
        if _RUNNING_LIKE.search(line) and not (number and _GREATER.match(lines[number - 1])):
            raise ParseError("a running-kernel line does not follow an installed-is-greater line")
        if not _GREATER_LIKE.match(line):
            continue
        greater = _GREATER.match(line)
        if greater is None:
            raise ParseError("an installed-is-greater line is not of the expected shape")
        following = lines[number + 1] if number + 1 < len(lines) else ""
        running = _RUNNING.match(following)
        if running is None:
            raise ParseError("an installed-is-greater line has no running-kernel line after it")
        installed, fixed = split(greater.group(1)), split(greater.group(2))
        if installed is None or fixed is None or installed[0] != fixed[0]:
            raise ParseError("an installed-is-greater line does not name one package at two versions")
        evidence = [line, following]
        after = lines[number + 2] if number + 2 < len(lines) else ""
        remedy = None
        if _REBOOT.match(after):
            evidence.append(after)
            remedy = "reboot"
        out.append(PackageObservation("rpm", None, installed[0], installed[1], None, fixed[1], "\n".join(evidence), False, distro, running.group(1), remedy))
    return out


def parse(finding: dict[str, Any]) -> list[PackageObservation]:
    distro = DISTROS.get(finding.get("family") or "")
    found = pairs(finding["plugin_text"], _INSTALLED, _FIXED, "rpm", split, distro, empty_ok=True) + reboot_pending(finding["plugin_text"], distro)
    if not found:
        raise ParseError("no installed package line")
    return found

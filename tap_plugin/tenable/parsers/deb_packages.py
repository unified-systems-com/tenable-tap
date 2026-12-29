"""Debian and Ubuntu local security checks: the installed and fixed package lines.

Ubuntu checks write ``  - Installed package : libssl1.1_1.1.1f-1ubuntu2.16`` then ``  - Fixed package     :
...``; Debian checks write ``Remote package installed : openssl_1.1.1n-0+deb11u3`` then ``Should be : ...``.
The package string is ``<name>_<version>``, the form dpkg names a binary package by, so it splits at the
first underscore (a Debian package name holds none) into a ``deb`` package with the version exactly as dpkg
reports it, epoch included. Documented from Tenable's plugin pages, not observed (Q61, ruled 2026-11-19).

The plugin's family names the distribution that built the package, and it becomes the package's ``distro``, the
distribution's os-release ID (owner ruling Q95, 2026-12-13): a package name at one version is a different build
on Debian and on Ubuntu.

Ubuntu kernel checks print another form (tenable-tap#118): the one sentence ``Running Kernel level
of <running> does not meet the minimum fixed level of <fixed> for this advisory.``, with no package line. It is read as
one observation with the running and fixed kernel levels and no package name, so it is never keyed. The output names no
installed kernel, so the remedy stays None: whether a reboot or a new kernel fixes it is not observed here. A result may
carry both forms, and both are read; a line naming the running kernel level in any other shape fails the parse.
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import PackageObservation, ParseError
from tap_plugin.tenable.parsers._packages import pairs

#: Each family this parser reads, and the os-release ID of the one distribution it names.
DISTROS = {"Ubuntu Local Security Checks": "ubuntu", "Debian Local Security Checks": "debian"}
FAMILIES = tuple(DISTROS)
PARSER_VERSION = "3"

_INSTALLED = re.compile(r"^\s*(?:-\s*Installed package|Remote package installed)\s*:\s*(\S+)\s*$")
_FIXED = re.compile(r"^\s*(?:-\s*Fixed package|Should be)\s*:\s*(\S+)\s*$")
_NAME = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")
_RUNNING = re.compile(r"^\s*Running Kernel level of\s+(\S+)\s+does not meet the minimum fixed level of\s+(\S+?)\s+for this advisory\.?\s*$")
_RUNNING_LIKE = re.compile(r"Running Kernel level", re.IGNORECASE)


def split(package: str) -> tuple[str, str, bool] | None:
    name, sep, version = package.partition("_")
    if not sep or not version or "_" in version or not _NAME.match(name):
        return None
    return name, version, True


def running_kernel(text: str, distro: str | None) -> list[PackageObservation]:
    """One observation per running-kernel sentence: the running and fixed levels, no package, never keyed."""
    out = []
    for line in text.splitlines():
        if not _RUNNING_LIKE.search(line):
            continue
        match = _RUNNING.match(line)
        if match is None:
            raise ParseError("a running-kernel line is not of the expected shape")
        out.append(PackageObservation("deb", None, None, None, None, match.group(2), line.strip(), False, distro, match.group(1)))
    return out


def parse(finding: dict[str, Any]) -> list[PackageObservation]:
    distro = DISTROS.get(finding.get("family") or "")
    found = pairs(finding["plugin_text"], _INSTALLED, _FIXED, "deb", split, distro, empty_ok=True) + running_kernel(finding["plugin_text"], distro)
    if not found:
        raise ParseError("no installed package line")
    return found

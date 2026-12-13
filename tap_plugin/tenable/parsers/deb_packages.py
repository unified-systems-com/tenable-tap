"""Debian and Ubuntu local security checks: the installed and fixed package lines.

Ubuntu checks write ``  - Installed package : libssl1.1_1.1.1f-1ubuntu2.16`` then ``  - Fixed package     :
...``; Debian checks write ``Remote package installed : openssl_1.1.1n-0+deb11u3`` then ``Should be : ...``.
The package string is ``<name>_<version>``, the form dpkg names a binary package by, so it splits at the
first underscore (a Debian package name holds none) into a ``deb`` package with the version exactly as dpkg
reports it, epoch included. Documented from Tenable's plugin pages, not observed (Q61, ruled 2026-11-19).

The plugin's family names the distribution that built the package, and it becomes the package's ``distro``, the
distribution's os-release ID (owner ruling Q95, 2026-12-13): a package name at one version is a different build
on Debian and on Ubuntu.
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import PackageObservation
from tap_plugin.tenable.parsers._packages import pairs

#: Each family this parser reads, and the os-release ID of the one distribution it names.
DISTROS = {"Ubuntu Local Security Checks": "ubuntu", "Debian Local Security Checks": "debian"}
FAMILIES = tuple(DISTROS)
PARSER_VERSION = "2"

_INSTALLED = re.compile(r"^\s*(?:-\s*Installed package|Remote package installed)\s*:\s*(\S+)\s*$")
_FIXED = re.compile(r"^\s*(?:-\s*Fixed package|Should be)\s*:\s*(\S+)\s*$")
_NAME = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")


def split(package: str) -> tuple[str, str, bool] | None:
    name, sep, version = package.partition("_")
    if not sep or not version or "_" in version or not _NAME.match(name):
        return None
    return name, version, True


def parse(finding: dict[str, Any]) -> list[PackageObservation]:
    return pairs(finding["plugin_text"], _INSTALLED, _FIXED, "deb", split, DISTROS.get(finding.get("family") or ""))

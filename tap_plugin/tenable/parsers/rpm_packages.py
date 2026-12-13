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
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import PackageObservation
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
PARSER_VERSION = "2"

_INSTALLED = re.compile(r"^\s*Remote package installed\s*:\s*(\S+)\s*$")
_FIXED = re.compile(r"^\s*Should be\s*:\s*(\S+)\s*$")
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


def parse(finding: dict[str, Any]) -> list[PackageObservation]:
    return pairs(finding["plugin_text"], _INSTALLED, _FIXED, "rpm", split, DISTROS.get(finding.get("family") or ""))

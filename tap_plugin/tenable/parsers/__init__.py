"""Parsers that read Tenable plugin output into stored observations (req-tenable-parsers).

One module per output format, registered by name in ``REGISTERED``. Each declares the plugins it reads,
explicitly: ``PLUGIN_IDS`` (a tuple of plugin ids) and ``FAMILIES`` (a tuple of plugin family names as
the plugin read returns them), because one output shape (a distribution's local package checks) is shared
by thousands of plugin ids (ruled 2026-11-19, Q61b). A plugin id is matched before its family, and a test
fails when a module and the registry disagree or two modules claim one plugin id or family
(req-tenable-parsers-1). A parser is a pure function ``parse(finding) -> list`` of observations, with no
I/O. It receives the finding's fields with the plugin output's ``<plugin_output>`` wrapper removed (the
stored text keeps it) and the plugin's ``cpe``, and raises ``ParseError`` when the output does not match.

Every finding gets exactly one parse state (req-tenable-parsers-2): ``parsed`` (its parser ran; an empty
list is an observed result), ``no_parser`` (never "no package"; also when the plugin was not read, so its
family is unknown), ``parser_failed`` (counted; the raw text is kept; nothing raises past the finding), or
``not_applicable`` (the registry says the plugin carries no package information). Parsing edits no stored
Tenable field. The parser's id and version are stored beside the state as ``<module>/<version>``.

The shared ``cm:`` parser for compliance results (``compliance.py``) reads every compliance plugin by type,
so it is not in this registry.
"""

from __future__ import annotations

import importlib
import re
from dataclasses import asdict, dataclass, field
from functools import cache
from types import ModuleType
from typing import Any

#: Every per-plugin parser module, by module name.
REGISTERED = (
    "service_detection",
    "deb_packages",
    "rpm_packages",
    "aws_instance_metadata",
    "installed_product",
    "installed_inventory",
    "scan_information",
    "local_checks",
    "restart_required",
    "last_boot",
    "ubuntu_pro",
    "enabled_repositories",
    "python_packages",
    "software_enumeration",
    "os_identification",
    "os_fingerprints",
)

#: Plugins known to carry no package information, each with why (documented, not observed). 19506, Nessus Scan
#: Information, left this list for ``scan_information`` (tenable-tap#120).
NOT_APPLICABLE: dict[str, str] = {}

PARSED, NO_PARSER, PARSER_FAILED, NOT_APPLICABLE_STATE = "parsed", "no_parser", "parser_failed", "not_applicable"
_PURL_TYPE = re.compile(r"^[a-z][a-z0-9.+-]{0,31}$")
_WRAPPER = re.compile(r"\A\s*<plugin_output>(.*)</plugin_output>\s*\Z", re.DOTALL)


class ParseError(Exception):
    """The plugin output did not match what the parser reads."""


class HostCommandsFailed(ParseError):
    """The output shows the scanned host could not run the plugin's commands, so it proves nothing (tenable-tap#118).

    ``CAUSE`` is carried onto the parse result, so the run can count this cause apart from an output of another shape.
    """

    CAUSE = "host_commands_failed"


@dataclass(frozen=True)
class PackageObservation:
    """A package the output names. ``mapping_unambiguous`` is set only when ecosystem, name and version identify one package.

    ``distro`` is the distribution that built a distribution package, as its os-release ID (``ubuntu``, ``rhel``), when the
    parser can prove it: today from the plugin's family, which names one distribution (owner ruling Q95, 2026-12-13).
    None when nothing proves it, and then the package has no key.

    ``running_version`` is the running kernel's version when a kernel check compares it rather than an installed package,
    and ``remedy`` is ``"reboot"`` only when the output itself says a reboot applies the fix; each is None when the output
    does not say (tenable-tap#118). Neither is inferred.

    ``associated_package`` is the package an install's file belongs to, as printed, and ``managed_by_os`` whether the
    operating system's package manager owns it; ``version_state`` is ``"unknown"`` when the output printed the version as
    unknown, so ``version`` is None and a reader can tell that from no version line at all (tenable-tap#119).
    """

    ecosystem: str | None
    product: str | None
    name: str | None
    version: str | None
    installed_path: str | None
    fixed_version: str | None
    evidence: str | None
    mapping_unambiguous: bool = False
    distro: str | None = None
    running_version: str | None = None
    remedy: str | None = None
    associated_package: str | None = None
    managed_by_os: bool | None = None
    version_state: str | None = None

    def package_key(self, misses: set[Any] | None = None) -> dict[str, str] | None:
        """The computing_core package key, only when the parser vouches for it and supplies every part (req-tenable-package-link-1).

        The distribution is part of the key (req-tenable-package-link-5): a package with no proven distribution, or one
        computing_core's own rule refuses beside its ecosystem, gets no key, so no package and no edge.
        """
        if not (self.mapping_unambiguous and self.ecosystem and self.name and self.version):
            return None
        if not _PURL_TYPE.match(self.ecosystem):
            return None
        # computing_core's rule, imported so the two can never disagree (Q98a).
        from tap_plugin.computing_core.package_identity import distro_problem

        if distro_problem(self.ecosystem, self.distro) is not None:
            return None
        from tap_plugin.tenable import foreign

        # computing_core's columns as they stand: a key it would refuse is no key, so the batch is never refused for
        # it, and each part too long is recorded so the run warns (req-tenable-response-contract-9).
        name_fits = foreign.fits(self.name, "computing_core__package", "name", misses)
        version_fits = foreign.fits(self.version, "computing_core__package", "version", misses)
        if name_fits and version_fits:
            return {"ecosystem": self.ecosystem, "distro": str(self.distro), "name": self.name, "version": self.version}
        return None


@dataclass(frozen=True)
class ServiceObservation:
    """A service the output says is listening on the result's port (req-tenable-observed-program)."""

    service_name: str
    evidence: str




@dataclass(frozen=True)
class HostFactObservation:
    """One fact the output states about the scanned host, by its observed host field name (tenable-tap#120).

    It carries no evidence line: the lines these facts come from can name an account, a scan or a policy, and none of
    that is copied. The finding keeps the raw text, as it keeps every output.
    """

    name: str
    value: Any


@dataclass(frozen=True)
class InstanceObservation:
    """The cloud instance the output says the host is (req-tenable-observed-host-2): its EC2 instance id, and its image id
    when the same output names one that agrees (tenable-tap#120), else None."""

    instance_id: str
    evidence: str
    image_id: str | None = None


@dataclass(frozen=True)
class OsObservation:
    """One reading of a host's operating system by Tenable's OS identification plugins (tenable-tap#101, ``os_identity``).

    ``names`` as printed (several mean Tenable could not choose); ``os_id`` and ``version_id`` the os-release ``ID`` and
    ``VERSION_ID`` the one name maps to, each None when it does not; ``authoritative`` when the reading meets the bar that
    lets it name the host's distribution.
    """

    names: tuple[str, ...]
    confidence: int | None
    method: str | None
    os_id: str | None
    version_id: str | None
    authoritative: bool
    plugin_id: str
    evidence: str

    def source(self) -> str:
        """Where the reading came from, as stored on the observed host: plugin, method and confidence."""
        return f"{self.plugin_id} {self.method} {self.confidence}"


@dataclass(frozen=True)
class DistroDecision:
    """Where a package list's distribution came from (tenable-tap#101): ``host_os``, the ``banner`` fallback, or ``none``.

    ``disagreements`` names each cross-check that did not agree with the host's operating system: ``banner`` (the banner's
    confirmed distribution is another), ``release_tag`` (no package carries the distribution's release tag) or
    ``ecosystem`` (the lines are another ecosystem's, so nothing is keyed).
    """

    source: str
    disagreements: tuple[str, ...] = ()


@dataclass(frozen=True)
class LinesNotRead:
    """How many lines of a package list the parser could not read (Q278a): counted on the run, never dropped silently."""

    count: int


@dataclass(frozen=True)
class Parsed:
    state: str
    packages: list[PackageObservation] | None
    services: list[ServiceObservation]
    version: str | None
    instances: list[InstanceObservation] = field(default_factory=list)
    #: Lines a line-counting parser could not read; None when the parser does not count lines (most do not).
    lines_not_read: int | None = None
    #: The host's operating system as the OS identification parsers read it (tenable-tap#101).
    systems: list[OsObservation] = field(default_factory=list)
    #: Where a package list's distribution came from; None for every parser but the package list's.
    distro: DistroDecision | None = None
    #: Why a ``parser_failed`` finding failed, when the parser names a cause the run counts (``HostCommandsFailed.CAUSE``).
    cause: str | None = None
    #: Facts the output states about the scanned host, for its observed host (tenable-tap#120).
    facts: list[HostFactObservation] = field(default_factory=list)

    def stored(self) -> list[dict[str, Any]] | None:
        """``package_observations`` as stored: a list when a parser ran, ``None`` otherwise.

        The members in ``_ONLY_WHEN_SET`` are stored only on an observation that carries them, so every other observation
        is stored as before and a full package list grows by nothing (tenable-tap#118, #119).
        """
        if self.packages is None:
            return None
        return [{k: v for k, v in asdict(p).items() if k not in _ONLY_WHEN_SET or v is not None} for p in self.packages]


#: Observation members stored only when set (``Parsed.stored``).
_ONLY_WHEN_SET = frozenset({"running_version", "remedy", "associated_package", "managed_by_os", "version_state"})


@dataclass(frozen=True)
class Registry:
    by_plugin: dict[str, ModuleType]
    by_family: dict[str, ModuleType]

    def find(self, plugin_id: str, family: str | None) -> ModuleType | None:
        return self.by_plugin.get(plugin_id) or (self.by_family.get(family) if family else None)


@cache
def registry() -> Registry:
    """Parser modules by the plugin ids and family names each declares; a claim made twice is an error."""
    by_plugin: dict[str, ModuleType] = {}
    by_family: dict[str, ModuleType] = {}
    for name in REGISTERED:
        module = importlib.import_module(f"{__name__}.{name}")
        for table, claims in ((by_plugin, getattr(module, "PLUGIN_IDS", ())), (by_family, getattr(module, "FAMILIES", ()))):
            for claim in claims:
                if claim in table:
                    raise ValueError(f"{claim!r} is claimed by two parsers")
                table[claim] = module
    return Registry(by_plugin, by_family)


def parser_id(module: ModuleType) -> str:
    return f"{module.__name__.rsplit('.', 1)[-1]}/{module.PARSER_VERSION}"


def unwrap(text: str | None) -> str:
    match = _WRAPPER.match(text or "")
    return match.group(1) if match else (text or "")


def parse(fields: dict[str, Any], cpe: str | None, family: str | None = None, host_os: dict[str, Any] | None = None) -> Parsed:
    """One finding's parse result; never raises. ``family`` is the plugin's family name, None when unread. ``host_os`` is the
    host's operating system as its authoritative OS reading names it (``os_identity``), None when none does."""
    plugin_id = fields["plugin_id"]
    if plugin_id in NOT_APPLICABLE:
        return Parsed(NOT_APPLICABLE_STATE, None, [], None)
    module = registry().find(plugin_id, family)
    if module is None:
        return Parsed(NO_PARSER, None, [], None)
    finding = {"plugin_id": plugin_id, "plugin_text": unwrap(fields.get("plugin_text")), "cpe": cpe, "port": fields.get("port"), "protocol": fields.get("protocol"), "family": family, "host_os": host_os}
    try:
        found = module.parse(finding)
    except Exception as exc:  # noqa: BLE001 — a parser that does not match, or breaks, fails this finding only (req-tenable-parsers-7)
        return Parsed(PARSER_FAILED, None, [], parser_id(module), cause=getattr(exc, "CAUSE", None))
    packages = [o for o in found if isinstance(o, PackageObservation)]
    services = [o for o in found if isinstance(o, ServiceObservation)]
    instances = [o for o in found if isinstance(o, InstanceObservation)]
    counted = [o.count for o in found if isinstance(o, LinesNotRead)]
    systems = [o for o in found if isinstance(o, OsObservation)]
    decisions = [o for o in found if isinstance(o, DistroDecision)]
    facts = [o for o in found if isinstance(o, HostFactObservation)]
    return Parsed(
        PARSED,
        packages,
        services,
        parser_id(module),
        instances,
        sum(counted) if counted else None,
        systems,
        decisions[0] if decisions else None,
        facts=facts,
    )

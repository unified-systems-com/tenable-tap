"""The Tenable credential envelopes and run settings: validation, instance identity, discovery.

Each Security Center instance has one main envelope (scope ``tenable``, kind ``tenable_sc_credential``)
and, optionally, one administrator envelope (kind ``tenable_sc_admin_credential``) used only for
the inventory reads (req-tenable-connection). An envelope holds only what reaching the instance needs;
what a run reads is its run configuration's settings (req-tenable-run-configuration), validated here
by :func:`settings_from` and attached with :meth:`Credential.with_settings`. This module is the
consumer-side check the secrets spec leaves to the consumer (``req-tap-cares-secrets-validation``).

It imports no Django and no ``tap_*`` app beyond core's settings-free ``tap.runtime_secrets``, so
the observation command can run from a bare checkout. The keys live only in :class:`Keys`, whose
``repr`` omits them, and no message built here contains a value.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import jsonschema
from tap.runtime_secrets import RuntimeSecretError, SecretEnvelope, load_secret_envelope
from tap.secret_naming import SECRET_EXAMPLE_SUFFIX, SECRET_SUFFIX

from tap_plugin.tenable.identity import canonical_root, instance_name_problem

SCOPE = "tenable"
KIND = "tenable_sc_credential"
ADMIN_KIND = "tenable_sc_admin_credential"
SCHEMAS = Path(__file__).resolve().parent / "schemas"
SCHEMA_PATH = SCHEMAS / f"{KIND}.schema.json"
ADMIN_SCHEMA_PATH = SCHEMAS / f"{ADMIN_KIND}.schema.json"
SETTINGS_SCHEMA_PATH = SCHEMAS / "tenable_settings.schema.json"

# What replaces a key found in text an instance returned. The first candidate that contains no
# form of a key is used, so a key can never survive inside its own marker.
REDACTED = "[REDACTED:credential]"
_MARKERS = (REDACTED, "[redacted]", "[#]", "#", "█", "")


class SettingsError(Exception):
    """A run configuration's settings cannot be used. The message names where, never a value."""


@dataclass(frozen=True)
class Settings:
    """What one run configuration says a run reads (req-tenable-run-configuration)."""

    network_name: str
    scope: dict[str, Any]
    scan_result_window_days: int
    feed_stale_days: int
    detail_concurrency: int
    #: Owner ruling (2026-12-03): optional, 25 when absent; the one run setting with a default.
    batch_max_hosts: int = 25


#: The host count per findings batch when a configuration does not state one (owner ruling, 2026-12-03).
DEFAULT_BATCH_MAX_HOSTS = 25


def credential_schema() -> dict[str, Any]:
    """The main envelope's data schema, which the collector declares for its configurations' secret_ref (SECRET_KINDS)."""
    return _schema(SCHEMA_PATH)


def settings_schema() -> dict[str, Any]:
    """The run configuration's settings schema, as the collector declares it (CONFIG_SCHEMA)."""
    return _schema(SETTINGS_SCHEMA_PATH)


def settings_from(data: Any) -> Settings:
    """Validate a configuration's settings and build :class:`Settings`; raises SettingsError."""
    try:
        jsonschema.validate(data, settings_schema())
    except jsonschema.ValidationError as exc:
        where = "/".join(str(p) for p in exc.absolute_path) or "(settings)"
        raise SettingsError(f"the settings do not match the tenable settings schema at {where} ({exc.validator})") from None
    return Settings(
        network_name=data["network_name"],
        scope=dict(data["scope"]),
        scan_result_window_days=data["scan_result_window_days"],
        feed_stale_days=data["feed_stale_days"],
        detail_concurrency=data["detail_concurrency"],
        batch_max_hosts=data.get("batch_max_hosts", DEFAULT_BATCH_MAX_HOSTS),
    )


class CredentialError(Exception):
    """An envelope cannot be used. The message names ``tenable:<key>`` and a reason, never a value."""

    def __init__(self, qualified: str, reason: str) -> None:
        super().__init__(f"{qualified}: {reason}")
        self.qualified = qualified
        self.reason = reason


@dataclass(frozen=True)
class Keys:
    """A Security Center API key pair. ``repr`` shows neither key."""

    _access: str = field(repr=False)
    _secret: str = field(repr=False)

    def __repr__(self) -> str:
        return "Keys(<redacted>)"

    @property
    def header(self) -> str:
        """The X-APIKey header value Security Center reads (5.13 and later)."""
        return f"accessKey={self._access}; secretKey={self._secret}"

    @property
    def access_key(self) -> str:
        return self._access

    @property
    def secret_key(self) -> str:
        return self._secret

    def _forms(self) -> tuple[str, ...]:
        """Every form a key is sent in, longest first, so a redaction takes the whole form."""
        forms = {self._access, self._secret, self.header}
        return tuple(sorted((f for f in forms if f), key=len, reverse=True))

    def _marker(self) -> str:
        forms = self._forms()
        return next((m for m in _MARKERS if not any(f in m for f in forms)), "")

    def redact(self, text: str) -> tuple[str, int]:
        """Replace every form of either key in ``text``; returns the text and how many were replaced."""
        marker, count = self._marker(), 0
        for form in self._forms():
            count += text.count(form)
            text = text.replace(form, marker)
        return text, count

    def redact_bytes(self, data: bytes) -> tuple[bytes, int]:
        marker, count = self._marker().encode("utf-8"), 0
        for form in (f.encode("utf-8") for f in self._forms()):
            count += data.count(form)
            data = data.replace(form, marker)
        return data, count


@dataclass(frozen=True)
class AdminCredential:
    """A validated administrator envelope, for the inventory reads only (req-tenable-connection-11)."""

    qualified: str
    #: Where the console is reached: the canonical root of ``base_url`` (identity.canonical_root). Not identity.
    api_root: str
    for_key: str
    ssl_verify: bool
    ca_bundle: str | None
    keys: Keys = field(repr=False)

    @property
    def verify(self) -> bool | str:
        """What ``requests`` is given for certificate verification."""
        return (self.ca_bundle or True) if self.ssl_verify else False

    def __repr__(self) -> str:
        return f"AdminCredential(qualified={self.qualified!r}, api_root={self.api_root!r})"


@dataclass(frozen=True)
class Credential:
    """One validated Security Center instance: where it is and how to reach it, and once a run's
    settings are attached (:meth:`with_settings`), what to read."""

    qualified: str
    key: str
    #: The operator's name for the console, from the envelope: its identity on the grid (tenable-tap#53; owner
    #: ruling 2026-12-06: one envelope is one instance, so every configuration using it shares the name).
    instance_name: str
    #: Where the console is reached: the canonical root of ``base_url`` (identity.canonical_root). Not identity:
    #: one console reached at a second address is still one console (tenable-tap#53).
    api_root: str
    ssl_verify: bool
    ca_bundle: str | None
    keys: Keys = field(repr=False)
    admin: AdminCredential | None = None
    settings: Settings | None = None

    def _settings(self) -> Settings:
        if self.settings is None:
            raise SettingsError(f"{self.qualified}: no run settings are attached")
        return self.settings

    @property
    def instance_key(self) -> str:
        """The console's identity on the grid: the envelope's ``instance_name``, never its address (tenable-tap#53)."""
        return self.instance_name

    @property
    def network_name(self) -> str:
        return self._settings().network_name

    @property
    def scope(self) -> dict[str, Any]:
        return self._settings().scope

    @property
    def scan_result_window_days(self) -> int:
        return self._settings().scan_result_window_days

    @property
    def feed_stale_days(self) -> int:
        return self._settings().feed_stale_days

    @property
    def detail_concurrency(self) -> int:
        return self._settings().detail_concurrency

    @property
    def batch_max_hosts(self) -> int:
        return self._settings().batch_max_hosts

    @property
    def plaintext(self) -> bool:
        """Whether this instance is read over plain http (req-tenable-connection-9)."""
        return self.api_root.startswith("http://")

    @property
    def verify(self) -> bool | str:
        """What ``requests`` is given for certificate verification."""
        return (self.ca_bundle or True) if self.ssl_verify else False

    def warnings(self) -> list[str]:
        """The run warnings this envelope's settings imply, before any request."""
        out = []
        if self.plaintext:
            out.append("PLAINTEXT_TRANSPORT")
        if not self.ssl_verify or (self.admin is not None and not self.admin.ssl_verify):
            out.append("TLS_VERIFICATION_DISABLED")
        return out

    def redact(self, text: str) -> tuple[str, int]:
        """Redact both envelopes' keys from ``text``."""
        text, count = self.keys.redact(text)
        if self.admin is not None:
            text, more = self.admin.keys.redact(text)
            count += more
        return text, count

    def redact_bytes(self, data: bytes) -> tuple[bytes, int]:
        data, count = self.keys.redact_bytes(data)
        if self.admin is not None:
            data, more = self.admin.keys.redact_bytes(data)
            count += more
        return data, count

    def with_admin(self, admin: AdminCredential | None) -> Credential:
        return replace(self, admin=admin)

    def with_settings(self, settings: Settings) -> Credential:
        return replace(self, settings=settings)

    def __repr__(self) -> str:
        return f"Credential(qualified={self.qualified!r}, instance_name={self.instance_name!r}, api_root={self.api_root!r}, admin={self.admin is not None})"


def _schema(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _schema_reason(kind: str, exc: jsonschema.ValidationError) -> str:
    """Where the data failed the schema, without the offending value."""
    where = "/".join(str(p) for p in exc.absolute_path) or "(data)"
    return f"data does not match the {kind} schema at {where} ({exc.validator})"


def _validated(envelope: SecretEnvelope, kind: str, schema_path: Path) -> tuple[dict[str, Any], str]:
    """Check scope, kind and schema, and derive the API root; returns the data and the root."""
    # Named under this plugin's scope, never the envelope's own scope field, which may be anything.
    qualified = f"{SCOPE}:{envelope.key}"
    if envelope.scope != SCOPE:
        # Never echo the value: an envelope's metadata is operator-written and unvalidated here.
        raise CredentialError(qualified, f"scope is not {SCOPE!r}")
    if envelope.kind != kind:
        raise CredentialError(qualified, f"kind is not {kind!r}")
    data = dict(envelope.data)
    try:
        jsonschema.validate(data, _schema(schema_path))
    except jsonschema.ValidationError as exc:
        raise CredentialError(qualified, _schema_reason(kind, exc)) from None
    try:
        api_root = canonical_root(data["base_url"])
    except ValueError as exc:
        raise CredentialError(qualified, str(exc)) from None
    return data, api_root


def credential_from_envelope(envelope: SecretEnvelope) -> Credential:
    """Validate one main envelope and build its :class:`Credential`.

    Raises CredentialError naming ``tenable:<key>`` and a reason. The reason never contains a value.
    """
    data, api_root = _validated(envelope, KIND, SCHEMA_PATH)
    # The schema's pattern admits a name ending in a newline (a regex `$` matches before one), so the one name
    # check the nodes use decides here too, before any request (AI review round 3 on #54).
    problem = instance_name_problem(data["instance_name"])
    if problem is not None:
        raise CredentialError(envelope.qualified, problem)
    return Credential(
        qualified=envelope.qualified,
        key=envelope.key,
        instance_name=data["instance_name"],
        api_root=api_root,
        ssl_verify=data.get("ssl_verify", True),
        ca_bundle=data.get("ca_bundle"),
        keys=Keys(data["access_key"], data["secret_key"]),
    )


def admin_from_envelope(envelope: SecretEnvelope) -> AdminCredential:
    """Validate one administrator envelope and build its :class:`AdminCredential`."""
    data, api_root = _validated(envelope, ADMIN_KIND, ADMIN_SCHEMA_PATH)
    return AdminCredential(
        qualified=envelope.qualified,
        api_root=api_root,
        for_key=data["for_key"],
        ssl_verify=data.get("ssl_verify", True),
        ca_bundle=data.get("ca_bundle"),
        keys=Keys(data["access_key"], data["secret_key"]),
    )


def _pair(main: list[Credential], admins: list[AdminCredential], errors: list[CredentialError]) -> list[Credential]:
    """Attach each administrator envelope to the main envelope it names; refuse what does not fit."""
    by_key = {c.key: c for c in main}
    claimed: dict[str, list[AdminCredential]] = {}
    for admin in admins:
        target = by_key.get(admin.for_key)
        if target is None:
            # The unmatched value is never echoed: a mis-authored envelope can carry a key there,
            # and discovery errors print before any credential redactor exists.
            errors.append(CredentialError(admin.qualified, f"its for_key names no usable {KIND} envelope (the value is not shown)"))
        elif admin.api_root != target.api_root:
            errors.append(CredentialError(admin.qualified, f"resolves to a different address from {target.qualified}"))
        else:
            claimed.setdefault(admin.for_key, []).append(admin)
    out = []
    for credential in main:
        candidates = claimed.get(credential.key, [])
        if len(candidates) > 1:
            names = " and ".join(a.qualified for a in candidates)
            errors.extend(CredentialError(a.qualified, f"more than one administrator envelope serves {credential.qualified} ({names})") for a in candidates)
            out.append(credential)
        else:
            out.append(credential.with_admin(candidates[0] if candidates else None))
    return out


def pair_one(main: Credential, admins: list[AdminCredential]) -> tuple[Credential, list[CredentialError]]:
    """``main`` with the administrator envelope whose ``for_key`` names it, if exactly one fits.

    An administrator envelope pointing elsewhere is not this configuration's concern and is ignored.
    """
    errors: list[CredentialError] = []
    paired = _pair([main], [a for a in admins if a.for_key == main.key], errors)
    return paired[0], errors


def discover(root: Path) -> tuple[list[Credential], list[CredentialError]]:
    """Every usable instance in scope ``tenable`` under ``root``, and every envelope that is not usable.

    A malformed envelope fails only itself. Two main envelopes that name the same instance are both
    refused, naming both (req-tenable-connection-6). An administrator envelope is attached
    to the main envelope its ``for_key`` names, and is refused when it resolves to another address
    (req-tenable-connection-11). Example templates (``*.secret.example.json``) are never read.
    """
    main: list[Credential] = []
    admins: list[AdminCredential] = []
    errors: list[CredentialError] = []
    if not root.is_dir():
        return main, [CredentialError(SCOPE, f"secrets root {root} is not a directory")]
    for path in sorted(root.rglob(f"*{SECRET_SUFFIX}")):
        if path.name.endswith(SECRET_EXAMPLE_SUFFIX):
            continue
        try:
            envelope = load_secret_envelope(path)
        except RuntimeSecretError:
            # A file we cannot read as an envelope may or may not be ours; report it by name only.
            errors.append(CredentialError(f"{SCOPE}:{path.name[: -len(SECRET_SUFFIX)]}", "file is not a readable secret envelope"))
            continue
        if envelope.scope != SCOPE:
            continue
        try:
            if envelope.kind == ADMIN_KIND:
                admins.append(admin_from_envelope(envelope))
            else:
                main.append(credential_from_envelope(envelope))
        except CredentialError as exc:
            errors.append(exc)
    by_instance: dict[str, list[Credential]] = {}
    for credential in main:
        by_instance.setdefault(credential.instance_name, []).append(credential)
    kept: list[Credential] = []
    for credentials in by_instance.values():
        if len(credentials) == 1:
            kept.append(credentials[0])
            continue
        names = " and ".join(c.qualified for c in credentials)
        errors.extend(CredentialError(c.qualified, f"same instance as the other envelopes ({names})") for c in credentials)
    return _pair(kept, admins, errors), errors

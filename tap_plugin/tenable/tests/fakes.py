"""Test doubles for the Tenable transport: a fake adapter and envelope builders. No socket is opened."""

from __future__ import annotations

import io
import json
from http.client import HTTPMessage
from types import SimpleNamespace
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

import requests
from requests.adapters import BaseAdapter

from tap_plugin.tenable.credential import Credential, credential_from_envelope, settings_from

ACCESS = "accessKEY0123456789abcdef"
SECRET = "secretKEY0123456789abcdef"
ADMIN_ACCESS = "adminACCESS0123456789abc"
ADMIN_SECRET = "adminSECRET0123456789abc"
BASE = "https://sc.example:443"


def ok(payload: Any, status: int = 200, headers: dict[str, str] | None = None) -> tuple[int, bytes, dict[str, str]]:
    """A Security Center envelope around ``payload``."""
    body = json.dumps({"type": "regular", "response": payload, "error_code": 0, "error_msg": "", "warnings": [], "timestamp": 0}).encode()
    return status, body, {"content-type": "application/json", **(headers or {})}


def raw(status: int, body: bytes | str = b"", headers: dict[str, str] | None = None) -> tuple[int, bytes, dict[str, str]]:
    return status, body.encode() if isinstance(body, str) else body, {"content-type": "application/json", **(headers or {})}


SYSTEM = ok({"version": "6.4.0", "buildID": "202401010000", "uuid": "abc"})


@dataclass
class Sent:
    method: str
    path: str
    params: dict[str, str]
    body: Any
    headers: dict[str, str]
    timeout: Any = None


@dataclass
class FakeAdapter(BaseAdapter):
    """Answers by (method, path); each route is a list of replies used in order (the last repeats) or a callable."""

    routes: dict[tuple[str, str], Any] = field(default_factory=dict)
    sent: list[Sent] = field(default_factory=list)
    raise_on: dict[tuple[str, str], list[Exception]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        super().__init__()
        self.routes.setdefault(("GET", "/rest/system"), [SYSTEM])

    def send(self, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:  # type: ignore[override]
        parts = urlsplit(str(request.url))
        body = json.loads(request.body) if request.body else None
        sent = Sent(str(request.method), parts.path, dict(parse_qsl(parts.query)), body, dict(request.headers), kwargs.get("timeout"))
        self.sent.append(sent)
        key = (str(request.method), parts.path)
        pending = self.raise_on.get(key)
        if pending:
            raise pending.pop(0)
        route = self.routes.get(key)
        if route is None:
            reply = raw(404, json.dumps({"error_code": 404, "error_msg": "not found"}))
        elif callable(route):
            reply = route(sent)
        else:
            reply = route.pop(0) if len(route) > 1 else route[0]
        status, content, headers = reply
        response = requests.Response()
        response.status_code = status
        response.headers.update(headers)
        response.raw = io.BytesIO(content)
        # What requests' cookie extraction reads, so a Set-Cookie here reaches the session's jar as
        # it would from a real server.
        message = HTTPMessage()
        for name, value in headers.items():
            message[name] = value
        response.raw._original_response = SimpleNamespace(msg=message)  # type: ignore[attr-defined]
        response.url = str(request.url)
        response.request = request
        return response

    def close(self) -> None:
        pass

    def paths(self) -> list[str]:
        return [f"{s.method} {s.path}" for s in self.sent]


#: What a run reads lives in its run configuration's settings, not the envelope (req-tenable-run-configuration).
#: Tests still describe an instance in one dict; ``envelope_payload`` splits it, keeping these here by key.
SETTINGS_FIELDS = ("network_name", "scope", "scan_result_window_days", "feed_stale_days", "detail_concurrency")
DEFAULT_SETTINGS: dict[str, Any] = {"network_name": "corp", "scope": {}, "scan_result_window_days": 30, "feed_stale_days": 7, "detail_concurrency": 4}
_SETTINGS: dict[str, dict[str, Any]] = {}


def instance_name_for(key: str) -> str:
    """The console name a test envelope ``key`` carries: distinct per key, and never the key itself, which core's
    secret masker hides wherever it appears in a report."""
    return f"Security Center {key.rsplit('-', 1)[-1]}"


def envelope_payload(key: str = "sc-one", **data: Any) -> dict[str, Any]:
    """The envelope of one instance; any settings among ``data`` are kept for :func:`settings_for` ``key``."""
    settings = {**DEFAULT_SETTINGS, **{k: v for k, v in data.items() if k in SETTINGS_FIELDS}}
    _SETTINGS[key] = settings
    # Each envelope names its own console unless the test says otherwise (tenable-tap#53).
    base = {"instance_name": instance_name_for(key), "base_url": BASE, "access_key": ACCESS, "secret_key": SECRET}
    base.update({k: v for k, v in data.items() if k not in SETTINGS_FIELDS})
    return {"scope": "tenable", "key": key, "kind": "tenable_sc_credential", "description": "test envelope", "data": {k: v for k, v in base.items() if v is not None}}


def settings_for(key: str = "sc-one") -> dict[str, Any]:
    """The settings of the run configuration that names envelope ``key``."""
    return json.loads(json.dumps(_SETTINGS.get(key, DEFAULT_SETTINGS)))


def run_config(key: str = "sc-one", *, settings: dict[str, Any] | None = None) -> Any:
    """The CollectorConfig a run of the configuration naming ``tenable:<key>`` receives."""
    import uuid

    from tap_cares.collectors import CollectorConfig

    return CollectorConfig(
        collector_entity_id=uuid.uuid4(),
        collection_job_entity_id=uuid.uuid4(),
        # One configuration per envelope key, stable across a test's runs: the credential-view baseline is kept per
        # configuration on the console node (owner ruling ID5).
        run_configuration_entity_id=uuid.uuid5(uuid.NAMESPACE_URL, f"tenable-test-configuration:{key}"),
        run_configuration_history_id=1,
        run_configuration_version=1,
        settings=settings_for(key) if settings is None else settings,
        secret_ref=f"tenable:{key}",
    )


def run_collector(cls: Any, key: str = "sc-one", *, settings: dict[str, Any] | None = None, reject: Any = None) -> Any:
    """Run ``cls`` against core's own collection context, as a job would, importing its batch directly.

    The collector is returned with ``ctx`` set, so a test reads the report afterwards; a run that raises
    leaves it in ``LAST``. The runs of one test are one observation series: core's previous good run of
    the series is the last run here that concluded ``complete`` (req-tap-cares-runconfig-series).
    """
    from unittest import mock

    from tap_cares.run_context import CollectionContext
    from tap_grid.grift import grift_import

    from tap_cares.run_configuration import check_declaration

    # Core checks the collector's declaration before a run, which also declares its secret kind's x-tap-instance
    # fields; confirm_instance reads the instance name through them (owner ruling IR5).
    check_declaration(cls)
    config = run_config(key, settings=settings)
    collector = cls(config)
    collector.ctx = CollectionContext(config, collector_class=cls, registry_key="tenable:tenable", run=None)

    SUBMITTED.clear()

    def submit(document: Any, **_: Any) -> Any:
        SUBMITTED.append(document)
        if reject is not None and reject(document):
            # A batch the test has GRIFT refuse: nothing of it is imported (req-tenable-layered-batches).
            refusal = SimpleNamespace(code="refused_by_test", message="refused by the test")
            return SimpleNamespace(errors=[refusal], imported_batches=[], skipped_batches=[])
        imported = grift_import(_stamped(document, config.collection_job_entity_id))
        assert not imported.errors, imported.errors
        return imported

    collector.ctx.submit_grift = submit
    LAST[0] = collector
    previous = next((job for k, job in reversed(SERIES) if k == key), None)
    with mock.patch("tap_cares.run_record.previous_series_job", lambda *_: SimpleNamespace(entity_id=previous) if previous else None):
        cls.run(collector, collector.ctx)
    if sealed(collector).conclusion == "complete":
        SERIES.append((key, config.collection_job_entity_id))
    return collector


def _stamped(document: Any, run_id: Any) -> Any:
    """``document`` with core's run stamp on each run-minted node, as a run's import path would stamp it.

    This harness imports outside any run, where core stamps nothing and a run-minted node must state its
    ``tap_run_id`` (req-tap-cares-run-id-17). The collector never sends it (core is the one source of the run's
    id, req-tap-cares-run-id-11), so the harness adds the job's id here, on a copy: ``SUBMITTED`` keeps what the
    collector sent. A run of tap's real path (``_run_collection``) is stamped by core itself.
    """
    import copy

    from tap_cares.runs import is_run_minted
    from tap_grid.registry import get_model_class

    stamped = copy.deepcopy(document)
    for container in stamped.get("batches", []):
        for envelope in container.get("nodes", []):
            if is_run_minted(get_model_class(envelope["entity"]["entity_type"])):
                envelope["node"].setdefault("tap_run_id", str(run_id))
    return stamped


#: The GRIFT documents the last run_collector call submitted, in order.
SUBMITTED: list[Any] = []

#: (envelope key, collection job id) of each run in this test that concluded complete, oldest first.
SERIES: list[tuple[str, Any]] = []

LAST: list[Any] = [None]


def codes(collector: Any, level: str = "warn") -> set[str]:
    """The message codes a run reported at ``level``."""
    return {e["message_code"] for e in collector.ctx.report.entries(level)}


def sealed(collector: Any, *, raised: bool = False) -> Any:
    """The report core would store for this run: its conclusion, scopes, counts and diagnostics (core's own seal)."""
    from tap_cares.run_report import seal

    return seal(collector.ctx.report, raised=raised)


def scopes(collector: Any, *, raised: bool = False) -> dict[tuple[str, str], tuple[str, str]]:
    """Each declared scope's (status, reason) in the sealed report."""
    return {(s["kind"], s["key"]): (s["status"], s.get("reason", "")) for s in sealed(collector, raised=raised).report["scopes"]}


def install_secrets(monkeypatch: Any, root: Path, module: Any = None) -> None:
    """Load the envelopes written under ``root`` into core's secret registry, as core's loader would at boot.

    The registry is restored when the test ends. ``module`` is accepted for older call sites and unused.
    """
    from tap.runtime_secrets import load_secret_envelope
    from tap.secret_naming import SECRET_SUFFIX
    from tap_cares.secrets.models import Secret, SecretRef
    from tap_cares.secrets.registry import secret_registry

    loaded: dict[str, Any] = {}
    for path in sorted(root.glob(f"*{SECRET_SUFFIX}")):
        env = load_secret_envelope(path)
        loaded[env.key] = Secret(ref=SecretRef(scope=env.scope, key=env.key), kind=env.kind, description=env.description, data=env.data, metadata=env.metadata, source_path=path)
    monkeypatch.setattr(secret_registry, "_data", {**{s: dict(d) for s, d in secret_registry._data.items()}, "tenable": loaded})


def with_authority(monkeypatch: Any, value: bool) -> None:
    """Give the runs of a test this effective reconcile authority, the value core's run context reports.

    From tap 0.10 the collector reads ``ctx.reconcile_authority`` (the Collector's switch and its run
    configuration's, both on) and never a node; a context with no run behind it reports False.
    """
    from tap_cares.run_context import CollectionContext

    monkeypatch.setattr(CollectionContext, "reconcile_authority", property(lambda self: value))


def stored_configuration(key: str = "sc-one") -> Any:
    """The run configuration on the grid that names ``tenable:<key>``, created on first use, for tap's real
    collection path (req-tap-cares-runconfig-series: one configuration is one series)."""
    from tap_cares.models import RunConfiguration
    from tap_cares.services.run_configuration import create_run_configuration

    existing = RunConfiguration.objects.filter(name=f"tenable {key}").first()
    if existing is not None:
        return existing
    # The configuration's switch is on, so the operator's (arm_reconcile) decides whether a run has authority.
    # tenable spends no reconcile budget: no falsifier, and its withdrawals are the read's own (UPGRADE-0.10).
    return create_run_configuration(
        component="tenable:tenable",
        name=f"tenable {key}",
        settings=settings_for(key),
        secret_ref=f"tenable:{key}",
        reconcile_authority=True,
        reconcile_budget=0,
    )


def admin_payload(key: str = "sc-one-admin", for_key: str = "sc-one", **data: Any) -> dict[str, Any]:
    base = {"base_url": BASE, "access_key": ADMIN_ACCESS, "secret_key": ADMIN_SECRET, "for_key": for_key}
    base.update(data)
    return {"scope": "tenable", "key": key, "kind": "tenable_sc_admin_credential", "description": "test admin envelope", "data": base}


def write_envelope(root: Path, payload: dict[str, Any]) -> Path:
    path = root / f"{payload['key']}.secret.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)
    return path


def credential(**data: Any) -> Credential:
    from tap.runtime_secrets import parse_secret_envelope

    payload = envelope_payload(**data)
    found = credential_from_envelope(parse_secret_envelope(payload, Path(f"/nonexistent/{payload['key']}.secret.json")))
    return found.with_settings(settings_from(settings_for(payload["key"])))


def no_sleep() -> Callable[[float], None]:
    slept: list[float] = []

    def sleep(seconds: float) -> None:
        slept.append(seconds)

    sleep.slept = slept  # type: ignore[attr-defined]
    return sleep

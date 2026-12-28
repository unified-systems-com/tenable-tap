"""Read one Security Center instance and record what it returns, in a fixed order (req-tenable-observe).

This is an instrument, not the collector. It reads only through the guarded transport's allowlist
and writes nothing to the grid. By default it saves SHAPES only: for each response, the status, the
names of headers that cannot carry a credential, and the field names, types and counts, with no
values. A JSON object key shaped like a field name is kept as received, because seeing the
instance's real field names is the point; so a key that is itself instance data (a short host name
used as a map key) would be kept too. Keys of any other shape are counted, never kept. The file is
owner-only and never written inside a repository (ruled 2026-11-13, Q57a). ``--record-bodies`` also saves each body, parsed and written back out so that no escaped
spelling survives, with either key replaced wherever it appears, under an owner-only directory
outside any repository. The report prints shapes, counts, statuses and the
assumptions ledger. It never prints a body, a key, or a host or asset name: an instance is named by
its envelope key, and its address appears only in the owner-only ``shapes.json``.

    python -m tap_plugin.tenable.observe --list
    python -m tap_plugin.tenable.observe --key <envelope key> [--record-bodies] [--dry-run]

A step whose prerequisite is missing is recorded as *not read* with the reason, never as empty.
"""

from __future__ import annotations

import argparse
import contextvars
import io
import ipaddress
import json
import os
import re
import sys
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO, cast

from requests.adapters import BaseAdapter

from tap_plugin.tenable import analysis, compat, parsers
from tap_plugin.tenable import scope as scope_module
from tap_plugin.tenable import probe as probe_module
from tap_plugin.tenable.credential import Credential, SettingsError, discover, settings_from
from tap_plugin.tenable.identity import HOST_UNIQUENESS_COLUMNS
from tap_plugin.tenable.parsers import software_enumeration
from tap_plugin.tenable.parsers import _os_identity as os_identity
from tap_plugin.tenable.transport import ADMIN, ALLOWLIST, ReadFailed, Reply, SecurityCenterClient

LEDGER_PATH = Path(__file__).resolve().parent / "observe_assumptions.json"
RECORDINGS_DIRNAME = ".tenable-recordings"
PAGE = 50
SHAPE_ITEMS = 200
SETTLED, CONTRADICTED, NOT_REACHED = "settled", "contradicted", "not reached"

# The tools whose field names (never values) the report lists.
FIELD_TOOLS = ("sumip", "listservices", "listos", "listsoftware")


@dataclass
class Line:
    step: str
    operation: str
    status: str
    elapsed_ms: int | None = None
    records: int | None = None
    note: str = ""


@dataclass
class Context:
    credential: Credential
    client: SecurityCenterClient
    admin: SecurityCenterClient | None
    out_dir: Path | None
    record_bodies: bool
    lines: list[Line] = field(default_factory=list)
    shapes: dict[str, Any] = field(default_factory=dict)
    ledger: dict[str, tuple[str, str]] = field(default_factory=dict)
    operations_read: dict[str, str] = field(default_factory=dict)
    plugin_rank: list[tuple[str, int]] = field(default_factory=list)
    filter_names: list[str] = field(default_factory=list)
    uniqueness: dict[str, Counter[str]] = field(default_factory=dict)
    redactions: int = 0
    counter: int = 0
    probe: probe_module.Probe | None = None
    scope: scope_module.Scope = field(default_factory=lambda: scope_module.build({}))


#: The run's key redaction, applied by ``safe`` before it truncates, so a key cut at the limit
#: cannot leave a fragment that the final redaction of the report would no longer match.
_redact: contextvars.ContextVar[Callable[[str], tuple[str, int]] | None] = contextvars.ContextVar("tenable_observe_redact", default=None)


def safe(text: Any, limit: int = 160) -> str:
    """Printable characters only, keys replaced, bounded: nothing an instance returns can reach the terminal raw."""
    text = str(text)
    redact = _redact.get()
    if redact is not None:
        text = redact(text)[0]
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in text)
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 3] + "..."


#: What a field name looks like. Text the instance chooses (an object key, a hostUniqueness list,
#: a data format) is printed or saved only when it has this shape: a hostname or address has dots
#: or colons, an asset name has spaces, so neither survives as a "field name".
_FIELD_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
OTHER_KEYS = "<keys that are not field names>"
NOT_A_FIELD = "<not a field name>"


def field_name(text: Any) -> str:
    """``text`` when it looks like a field name, otherwise a placeholder (req-tenable-observe-3)."""
    return str(text) if _FIELD_NAME.match(str(text)) else NOT_A_FIELD


#: The names the report may print where the instance chooses the text. Anything else is counted,
#: never printed: a dotless host name passes a field-name test, so the report goes by lists.
KNOWN_FEEDS = frozenset({"active", "passive", "compliance", "sc", "lce"})
KNOWN_FORMATS = probe_module.READ_FORMATS | frozenset(probe_module.SKIPPED_FORMATS)
EXPECTED_FILTERS = frozenset({"repositoryIDs", "pluginID", "port", "protocol", "severity", "familyID", "exploitAvailable", "cveID", "asset", "recastRiskStatus", "lastSeen"})


def known_only(names: Any, known: frozenset[str] | set[str]) -> str:
    """The names in ``known``, in order, and a count of the rest; nothing outside ``known`` is printed."""
    names = [str(n).strip() for n in names]
    kept = [n for n in names if n in known]
    other = len(names) - len(kept)
    return ", ".join(kept + ([f"{other} other"] if other else [])) or "none"


def version_text(version: Any) -> str:
    """A version as its dotted number only, never the free text around it."""
    parsed = compat.version_tuple(version)
    return ".".join(str(p) for p in parsed) if parsed else "unreadable"


def _shape_object(items: Any, depth: int, into: dict[str, Any]) -> None:
    """Shape an object's members into ``into``; keys that are not field names are counted, never kept."""
    other, other_shape = 0, None
    for k, v in items:
        if _FIELD_NAME.match(str(k)):
            into.setdefault(str(k), shape(v, depth + 1))
        else:
            other += 1
            other_shape = other_shape or shape(v, depth + 1)
    if other:
        previous = into.get(OTHER_KEYS, {"count": 0})
        into[OTHER_KEYS] = {"count": previous["count"] + other, "value": previous.get("value") or other_shape}


def shape(value: Any, depth: int = 0) -> Any:
    """The structure of a JSON value with every value removed: field names, types and list lengths."""
    if depth > 12:
        return "..."
    if isinstance(value, dict):
        out_object: dict[str, Any] = {}
        _shape_object(value.items(), depth, out_object)
        return out_object
    if isinstance(value, list):
        merged: dict[str, Any] = {}
        kinds: set[str] = set()
        for item in value[:SHAPE_ITEMS]:
            if isinstance(item, dict):
                _shape_object(item.items(), depth, merged)
            else:
                kinds.add(type(item).__name__)
        out: dict[str, Any] = {"list": len(value)}
        if merged:
            out["items"] = merged
        if kinds:
            out["item_types"] = sorted(kinds)
        return out
    return type(value).__name__


def write_private(path: Path, text: str) -> None:
    """Create ``path`` owner-only from the first byte."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)


def _is_bare_repository(path: Path) -> bool:
    """Whether ``path`` is itself a bare git repository: no ``.git`` entry, but a HEAD file beside objects/ and refs/."""
    return (path / "HEAD").is_file() and (path / "objects").is_dir() and (path / "refs").is_dir()


def _inside_repository(path: Path) -> bool:
    """Whether ``path`` or a parent is a git repository, a working tree's or a bare one (AI review on PR 7, round 4)."""
    return any((parent / ".git").exists() or _is_bare_repository(parent) for parent in (path, *path.parents))


def _out_dir(credential: Credential, root: Path | None) -> Path:
    """An owner-only directory for this run, refused inside any git repository (req-tenable-observe-2, -7)."""
    home = root or Path.home()
    # The root the operator names is not followed through a link either (AI review on PR 7); a link
    # further up is followed, and the resolved path is what is checked against every repository.
    if root is not None and root.is_symlink():
        raise SystemExit(f"refusing to record through a symbolic link: {root}")
    base = home / RECORDINGS_DIRNAME
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    slug = re.sub(r"[^a-z0-9]+", "-", credential.key.lower()).strip("-")[:40] or "instance"
    # A symlinked base would be checked where it points from, not where it writes: refuse it, and
    # check the resolved path, so no link anywhere above it can lead the recordings into a repository.
    if base.is_symlink():
        raise SystemExit(f"refusing to record through a symbolic link: {base}")
    if _inside_repository(base.resolve()):
        raise SystemExit(f"refusing to record inside a git repository: {base}")
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(base, 0o700)
    # Two runs in one second share a stamp; the second takes the next free suffix.
    for n in range(1, 100):
        out = base / (f"{slug}-{stamp}" if n == 1 else f"{slug}-{stamp}-{n}")
        try:
            out.mkdir(mode=0o700)
            break
        except FileExistsError:
            continue
    else:
        raise SystemExit(f"refusing to record: no free run directory under {base}")
    if _inside_repository(out.resolve()):
        out.rmdir()
        raise SystemExit(f"refusing to record inside a git repository: {base}")
    return out


#: The typeFields members the collector stores; every other member of an asset list's typeFields (an LDAP-query
#: list's query, and any server or credential reference it carries) is replaced before a body is recorded (tenable-tap#111).
ASSET_LIST_STORED_MEMBERS = frozenset({"definedIPs", "definedDNSNames", "rules", "combinations"})
NOT_RECORDED = "<not recorded>"


def _recordable(operation: str, data: Any) -> Any:
    """``data`` as it may be written by --record-bodies. In an asset list read, every ``typeFields`` object at any depth
    keeps only the members the collector stores, the others named but their values replaced, so the record shows the
    shape and holds no LDAP material whatever envelope the read arrives in. Every other read is unchanged."""
    if operation != "asset_list":
        return data
    return _scrub_type_fields(data)


def _scrub_type_fields(value: Any) -> Any:
    if isinstance(value, list):
        return [_scrub_type_fields(item) for item in value]
    if not isinstance(value, dict):
        return value
    out = {}
    for key, member in value.items():
        if key == "typeFields" and isinstance(member, dict):
            out[key] = {k: (_scrub_type_fields(v) if k in ASSET_LIST_STORED_MEMBERS else NOT_RECORDED) for k, v in member.items()}
        elif key == "typeFields" and member is not None:
            out[key] = NOT_RECORDED
        else:
            out[key] = _scrub_type_fields(member)
    return out


def _save(ctx: Context, step: str, reply: Reply | None, failure: ReadFailed | None) -> None:
    """Record one response's shape, and with --record-bodies its redacted body."""
    ctx.counter += 1
    record: dict[str, Any] = {"step": step}
    if reply is not None:
        record.update(status=reply.status, operation=reply.operation, header_names=sorted(reply.headers), shape=shape(reply.data))
    else:
        record.update(status=failure.status if failure else None, failed=safe(str(failure).split(": ", 1)[-1]) if failure else None)
    ctx.shapes[f"{ctx.counter:03d}-{step}"] = record
    if ctx.out_dir is None:
        return
    if ctx.record_bodies and reply is not None:
        # The parsed body, written back out, not the raw bytes: JSON can spell a key with escapes
        # (\u0061ccess...) that a byte replacement misses and a later parse rebuilds.
        body, count = ctx.credential.redact(json.dumps(_recordable(reply.operation, reply.data), indent=1, ensure_ascii=False))
        ctx.redactions += count
        write_private(ctx.out_dir / f"{ctx.counter:03d}-{re.sub(r'[^a-z0-9]+', '-', step.lower())}.json", body)


def fetch(ctx: Context, step: str, operation: str, *, client: SecurityCenterClient | None = None, path_id: str | None = None, params: dict[str, str] | None = None) -> Reply | None:
    """One GET; a failure is a not-read line, never an empty answer."""
    client = client or ctx.client
    try:
        reply = client.get(operation, path_id=path_id, params=params)
    except ReadFailed as exc:
        reason = "refused (not visible to this credential)" if exc.refused else safe(str(exc).split(": ", 1)[-1])
        ctx.lines.append(Line(step, operation, "not read", note=reason))
        ctx.operations_read.setdefault(operation, f"not read: {reason}")
        _save(ctx, step, None, exc)
        return None
    records = len(reply.response) if isinstance(reply.response, list) else None
    ctx.lines.append(Line(step, operation, f"HTTP {reply.status}", reply.elapsed_ms, records))
    ctx.operations_read[operation] = "read"
    _save(ctx, step, reply, None)
    return reply


def unapplied_scope(credential: Credential) -> list[str]:
    """The envelope's narrowing scope options this command does not apply: those with no Security Center filter.

    The collector applies them to what it reads (``exclude_plugin_ids``); this command cannot, so a
    saved body could hold what they exclude. ``max_records`` is a safety bound, not a narrowing.
    """
    return sorted(k for k in credential.scope if k in scope_module.BY_NAME and scope_module.BY_NAME[k].filter_name is None and scope_module.BY_NAME[k].kind != scope_module.SAFETY)


def scoped_repository_ids(ctx: Context) -> list[str] | None:
    """The envelope's ``repository_ids`` scope, or None when it names none."""
    ids = ctx.credential.scope.get("repository_ids")
    return [str(i) for i in ids] if ids else None


def query(ctx: Context, step: str, body: dict[str, Any]) -> tuple[Reply | None, ReadFailed | None]:
    """One analysis query; returns the reply or the failure, and records either.

    Every query here carries the envelope's scope filters, the same ones the collector sends
    (req-tenable-scope; ruled 2026-11-13, Q56b). A filter the step already sets for itself (one
    repository, a probe of the lastSeen form) is left as the step wrote it.
    """
    filters = body["query"]["filters"]
    ids = scoped_repository_ids(ctx)
    if ids is not None:
        named = [f for f in filters if f.get("filterName") == "repositoryIDs"]
        outside = sorted({v for f in named for v in str(f.get("value", "")).split(",") if v and v not in ids})
        if outside:
            # A caller's own repository filter is checked, not trusted (AI review on PR 7).
            exc = ReadFailed(f"{step}: names a repository outside the envelope's repository_ids scope")
            ctx.lines.append(Line(step, "analysis", "not read", note="outside the envelope's repository_ids scope"))
            return None, exc
    present = {f.get("filterName") for f in filters}
    filters[0:0] = [f for f in ctx.scope.filters if f["filterName"] not in present]
    try:
        reply = ctx.client.analysis(body)
    except ReadFailed as exc:
        ctx.lines.append(Line(step, "analysis", "not read", note="refused" if exc.refused else safe(str(exc).split(": ", 1)[-1])))
        _save(ctx, step, None, exc)
        return None, exc
    results = reply.response.get("results") if isinstance(reply.response, dict) else None
    ctx.lines.append(Line(step, "analysis", f"HTTP {reply.status}", reply.elapsed_ms, len(results) if isinstance(results, list) else None))
    ctx.operations_read["analysis"] = "read"
    _save(ctx, step, reply, None)
    return reply, None


def total_of(reply: Reply | None) -> int | None:
    """The response's totalRecords as a count, or None when it is absent or not a count (pyTenable: not always sent)."""
    response = reply.response if reply is not None else None
    total = response.get("totalRecords") if isinstance(response, dict) else None
    return int(total) if isinstance(total, (int, str)) and str(total).isdigit() else None


def results_of(reply: Reply | None) -> list[dict[str, Any]]:
    response = reply.response if reply is not None else None
    results = response.get("results") if isinstance(response, dict) else None
    return [r for r in results if isinstance(r, dict)] if isinstance(results, list) else []


def mark(ctx: Context, assumption: str, verdict: str, note: str = "") -> None:
    ctx.ledger[assumption] = (verdict, note)


def repo_filter(repository_id: str) -> dict[str, Any]:
    return analysis.flt("repositoryIDs", repository_id)


class _RecordingClient:
    """The probe's view of the client: each read it makes is saved like any other step's."""

    def __init__(self, ctx: Context) -> None:
        self._ctx = ctx

    @property
    def version(self) -> str | None:
        return self._ctx.client.version

    def get(self, name: str, path_id: str | None = None, params: dict[str, str] | None = None) -> Reply:
        try:
            reply = self._ctx.client.get(name, path_id=path_id, params=params)
        except ReadFailed as exc:
            _save(self._ctx, f"probe {name}", None, exc)
            raise
        _save(self._ctx, f"probe {name}", reply, None)
        return reply


def step_probe(ctx: Context) -> bool:
    try:
        ctx.probe = probe_module.run(cast(SecurityCenterClient, _RecordingClient(ctx)), ctx.credential, now=time.time())
    except probe_module.ProbeError as exc:
        ctx.lines.append(Line("probe", "repository_list", "not read", note=safe(exc)))
        return False
    for name in ("system", "status", "current_user", "current_organization", "feed"):
        ctx.operations_read[name] = f"not read: {ctx.probe.not_read[name]}" if name in ctx.probe.not_read else "read"
    ctx.operations_read["repository_list"] = "read"
    ctx.lines.append(Line("probe", "probe", "done", note=f"version {version_text(ctx.probe.version)} ({ctx.probe.verdict}); {len(ctx.probe.repositories)} repositories"))
    feed = ctx.probe.feed or {}
    if "feed" in ctx.probe.not_read:
        mark(ctx, "feed-shape", NOT_REACHED, "feed not read")
    elif all(feed.get(k, {}).get("update_time") for k in ("active", "passive")):
        mark(ctx, "feed-shape", SETTLED)
    else:
        mark(ctx, "feed-shape", CONTRADICTED, f"feed entries: {known_only(sorted(feed), KNOWN_FEEDS)}")
    lifetimes = ("activeVulnsLifetime", "passiveVulnsLifetime", "complianceVulnsLifetime", "mitigatedVulnsLifetime")
    if ctx.probe.repositories:
        present = all(all(name in r.fields for name in lifetimes) for r in ctx.probe.repositories)
        mark(ctx, "repository-lifetimes", SETTLED if present else CONTRADICTED)
    mark(ctx, "director-detection", NOT_REACHED, "no documented signal in the probe's reads; needs a recording from such a deployment")
    return True


def step_findings(ctx: Context) -> None:
    """A first page per readable repository: identity fields, presence of documented fields, the output wrapper."""
    assert ctx.probe is not None
    version = ctx.probe.version
    pages = 0
    seen_fields: Counter[str] = Counter()
    wrapper = Counter[bool]()
    compliance = False
    with_uuid: set[tuple[str, str, str]] = set()
    without_uuid: set[tuple[str, str, str]] = set()
    scoped = scoped_repository_ids(ctx)
    for repo in ctx.probe.repositories:
        if scoped is not None and repo.id not in scoped:
            ctx.lines.append(Line(f"findings repo {repo.id}", "analysis", "not read", note="outside the envelope's repository_ids scope"))
            continue
        if repo.treatment != "read":
            ctx.lines.append(Line(f"findings repo {repo.id}", "analysis", "not read", note=repo.reason or repo.treatment))
            continue
        reply, _ = query(ctx, f"findings repo {repo.id}", analysis.body("vulndetails", "cumulative", start=0, end=PAGE, filters=[repo_filter(repo.id)], version=version))
        records = results_of(reply)
        if reply is None:
            continue
        pages += 1
        total = reply.response.get("totalRecords") if isinstance(reply.response, dict) else None
        if total is not None and str(total).isdigit() and int(total) > PAGE:
            mark(ctx, "paging-offsets", SETTLED if len(records) <= PAGE else CONTRADICTED, f"asked for {PAGE}, got {len(records)} of {total}")
        lists = ctx.uniqueness.setdefault(f"{repo.data_format}", Counter())
        for record in records:
            seen_fields.update(record.keys())
            hu = record.get("hostUniqueness", record.get("uniqueness"))
            lists[str(hu)] += 1
            text = record.get("pluginText")
            if isinstance(text, str) and text:
                wrapper[text.lstrip().startswith("<plugin_output>")] += 1
                compliance = compliance or "<cm:compliance-" in text
            socket = (str(record.get("pluginID")), str(record.get("port")), str(record.get("ip")))
            (with_uuid if record.get("hostUUID") else without_uuid).add(socket)
    if pages == 0:
        for name in ("host-uniqueness", "host-uniqueness-per-format", "last-mitigated", "vuln-uuid", "cve-on-finding", "plugin-output-wrapper", "agent-uuid-field", "host-uuid-stability"):
            mark(ctx, name, NOT_REACHED, "no repository page was read")
        return
    known = set(HOST_UNIQUENESS_COLUMNS)
    names = {n.strip() for lists in ctx.uniqueness.values() for hu in lists for n in hu.split(",") if n.strip() and hu != "None"}
    missing = sum(c for lists in ctx.uniqueness.values() for hu, c in lists.items() if hu == "None")
    mark(ctx, "host-uniqueness", SETTLED if not missing and names <= known else CONTRADICTED, f"lists seen: {sum(len(v) for v in ctx.uniqueness.values())}; unknown names: {len(names - known)}; records without a list: {missing}")
    mark(ctx, "host-uniqueness-per-format", SETTLED if all(len(v) <= 1 for v in ctx.uniqueness.values()) else CONTRADICTED, "; ".join(f"{known_only([fmt], KNOWN_FORMATS)}: {' | '.join(safe(known_only(k.split(','), known), 80) for k in v)}" for fmt, v in ctx.uniqueness.items()))
    agent_lists = ctx.uniqueness.get("agent")
    if agent_lists:
        mark(ctx, "agent-uuid-field", SETTLED if all("uuid" in hu.split(",") and "agentUUID" not in hu for hu in agent_lists) else CONTRADICTED)
    else:
        mark(ctx, "agent-uuid-field", NOT_REACHED, "no agent repository read")
    for assumption, keys in (("last-mitigated", ("lastMitigated",)), ("vuln-uuid", ("vulnUUID", "vulnUniqueness")), ("cve-on-finding", ("cve",))):
        mark(ctx, assumption, SETTLED if all(seen_fields[k] for k in keys) else CONTRADICTED, ", ".join(f"{k} on {seen_fields[k]} records" for k in keys))
    if wrapper:
        mark(ctx, "plugin-output-wrapper", SETTLED if not wrapper[False] else CONTRADICTED, f"wrapped {wrapper[True]}, unwrapped {wrapper[False]}")
    else:
        mark(ctx, "plugin-output-wrapper", NOT_REACHED, "no record carried pluginText")
    if compliance:
        mark(ctx, "compliance-elements", SETTLED)
    else:
        mark(ctx, "compliance-elements", NOT_REACHED, "no compliance result in the first pages")
    both = with_uuid & without_uuid
    mark(ctx, "host-uuid-stability", CONTRADICTED if both else SETTLED, f"{len(both)} plugin/port/ip triples seen both ways in the first pages")


def step_filters(ctx: Context) -> None:
    """The valid filter names (a known-bad filter is refused with the list), the lastSeen format and the wasVuln filter."""
    assert ctx.probe is not None
    version = ctx.probe.version
    _, failure = query(ctx, "valid filter names", analysis.body("vulndetails", "cumulative", start=0, end=1, filters=[analysis.flt("tapProbeUnknownFilter", "1")], version=version))
    # The names are Security Center's vocabulary, not instance data; the message itself is not printed.
    found = re.search(r"valid filters:\s*([A-Za-z0-9_, ]+)", (failure.error_msg or "") if failure is not None else "")
    ctx.filter_names = sorted({field_name(n.strip()) for n in found.group(1).split(",") if n.strip()}) if found else []
    if ctx.filter_names:
        missing = EXPECTED_FILTERS - set(ctx.filter_names)
        mark(ctx, "valid-filter-names", SETTLED if not missing else CONTRADICTED, f"missing: {', '.join(sorted(missing)) or 'none'}")
    else:
        mark(ctx, "valid-filter-names", NOT_REACHED, "the refusal did not list filter names in a form this command reads; see the saved shape")
    _, failure = query(ctx, "lastSeen documented form", analysis.body("vulndetails", "cumulative", start=0, end=1, filters=[analysis.flt("lastSeen", "0:30")], version=version))
    mark(ctx, "lastseen-format", SETTLED if failure is None else CONTRADICTED)
    _ip_filter(ctx, version)
    parsed = compat.version_tuple(version)
    if parsed is None or parsed < analysis.WAS_FILTER_FROM:
        mark(ctx, "wasvuln-filter", NOT_REACHED, "version below 6.2 or unreadable: the filter is not sent")
    else:
        ok = any(line.operation == "analysis" and line.status.startswith("HTTP") for line in ctx.lines)
        mark(ctx, "wasvuln-filter", SETTLED if ok else NOT_REACHED, "every cumulative query above carried it")
    mark(ctx, "accepted-default", NOT_REACHED, "the transport sends acceptRiskStatus=all on every query (req-tenable-transport-9), so the default cannot be observed; compare in the query UI")


Address = ipaddress.IPv4Address | ipaddress.IPv6Address


def _ip_filter(ctx: Context, version: Any) -> None:
    """Whether the ip filter takes the forms a host rule declared server_side sends (req-tenable-scope-10; tenable Q93, 155b).

    One page is read unfiltered as the baseline. Its first address is asked for as a host-length block and as a
    one-address range: each is settled only when the query is accepted, every record it returns is on that address,
    and every result the baseline holds for it came back. A rule sends its values comma-joined, so with a second
    address on the page the list form ``<first>/<host length>,<second>-<second>`` is asked for with ``=`` and with
    ``!=``, and judged by the records and by totalRecords against each address's own total (AI review on #94, rounds 1
    and 2: a filter that drops records would hide findings still open). No address is ever printed.
    """
    reply, _ = query(ctx, "ip filter baseline", analysis.body("vulndetails", "cumulative", start=0, end=PAGE, version=version))
    baseline, baseline_total = results_of(reply), total_of(reply)
    addresses = list(dict.fromkeys(a for a in (_ip(r) for r in baseline) if a is not None))
    if not addresses:
        for name in IP_FORMS:
            mark(ctx, name, NOT_REACHED, "no record with a readable ip to ask for")
        return
    first = addresses[0]
    totals: dict[Address, int | None] = {}
    forms = {"ip-filter-cidr": _block(first), "ip-filter-range": f"{first}-{first}"}
    for name, value in forms.items():
        reply, failure = query(ctx, f"{name} form", analysis.body("vulndetails", "cumulative", start=0, end=PAGE, filters=[analysis.flt("ip", value)], version=version))
        if name == "ip-filter-cidr":
            totals[first] = total_of(reply) if failure is None else None
        mark(ctx, name, *_judge_in(baseline, {first}, results_of(reply), failure))
    if len(addresses) < 2:
        for name in ("ip-filter-list", "ip-filter-not"):
            mark(ctx, name, NOT_REACHED, "the unfiltered page holds one address, and the list form needs two")
        return
    second = addresses[1]
    reply, failure = query(ctx, "ip filter second address", analysis.body("vulndetails", "cumulative", start=0, end=PAGE, filters=[analysis.flt("ip", _block(second))], version=version))
    totals[second] = total_of(reply) if failure is None else None
    both = f"{_block(first)},{second}-{second}"
    reply, failure = query(ctx, "ip-filter-list form", analysis.body("vulndetails", "cumulative", start=0, end=PAGE, filters=[analysis.flt("ip", both)], version=version))
    verdict = _judge_in(baseline, {first, second}, results_of(reply), failure)
    if verdict[0] == SETTLED:
        verdict = _judge_total(total_of(reply), totals[first], totals[second], lambda a, b: a + b, verdict)
    mark(ctx, "ip-filter-list", *verdict)
    reply, failure = query(ctx, "ip-filter-not form", analysis.body("vulndetails", "cumulative", start=0, end=PAGE, filters=[analysis.flt("ip", both, "!=")], version=version))
    records = results_of(reply)
    excluded = sum(_ip(r) in (first, second) for r in records)
    if failure is not None:
        mark(ctx, "ip-filter-not", CONTRADICTED, "the filter was refused")
        return
    if excluded:
        mark(ctx, "ip-filter-not", CONTRADICTED, f"accepted, but {excluded} of {len(records)} records carry an excluded address")
        return
    if len(baseline) == baseline_total:
        expected = Counter(_result_key(r) for r in baseline if _ip(r) not in (first, second))
        missing = sum((expected - Counter(_result_key(r) for r in records)).values())
        if missing:
            mark(ctx, "ip-filter-not", CONTRADICTED, f"accepted, but {missing} of the {expected.total()} other results the unfiltered page holds did not come back")
            return
    whole = baseline_total
    mark(ctx, "ip-filter-not", *_judge_total(total_of(reply), totals[first], totals[second], lambda a, b: None if whole is None else whole - a - b, (SETTLED, f"{len(records)} record(s) on the page, none on an excluded address")))


#: The ledger entries the ip filter check settles, in the order it marks them.
IP_FORMS = ("ip-filter-cidr", "ip-filter-range", "ip-filter-list", "ip-filter-not")


def _block(address: Address) -> str:
    return f"{address}/{address.max_prefixlen}"


def _judge_in(baseline: list[dict[str, Any]], asked: set[Address], records: list[dict[str, Any]], failure: ReadFailed | None) -> tuple[str, str]:
    """An ``=`` form's verdict: accepted, nothing off the asked addresses, and every baseline result for them back."""
    # A multiset over the result's whole identity as returned, so two results sharing plugin, port and protocol (in two
    # repositories, or repeated) are both expected back (AI review on #47).
    expected = Counter(_result_key(r) for r in baseline if _ip(r) in asked)
    others = sum(_ip(r) not in asked for r in records)
    missing = sum((expected - Counter(_result_key(r) for r in records)).values())
    if failure is not None:
        return CONTRADICTED, "the filter was refused"
    if others:
        return CONTRADICTED, f"accepted, but {others} of {len(records)} records carry another address"
    if missing:
        return CONTRADICTED, f"accepted, but {missing} of the {expected.total()} results the unfiltered page holds for the asked addresses did not come back"
    return SETTLED, f"{len(records)} record(s), all on the asked addresses, including all {expected.total()} the unfiltered page holds for them"


def _judge_total(total: int | None, first: int | None, second: int | None, want: Callable[[int, int], int | None], passed: tuple[str, str]) -> tuple[str, str]:
    """A list form's verdict by totalRecords: what the filter reports against what each address's own total implies."""
    expected = want(first, second) if first is not None and second is not None else None
    if total is None or expected is None:
        return NOT_REACHED, "totalRecords was not returned on every query, so completeness cannot be shown"
    if total != expected:
        return CONTRADICTED, f"accepted, but it reports {total} records where the addresses' own totals imply {expected}"
    return passed[0], f"{passed[1]}; {total} reported, as the addresses' own totals imply"


def _ip(record: dict[str, Any]) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """A record's ip as an address, so differently spelled forms of one address compare equal."""
    try:
        return ipaddress.ip_address(str(record.get("ip")).strip())
    except ValueError:
        return None


def _result_key(record: dict[str, Any]) -> tuple[str, ...]:
    repository = record.get("repository")
    repository_id = repository.get("id") if isinstance(repository, dict) else record.get("repositoryID")
    return (str(repository_id), str(record.get("pluginID")), str(record.get("port")), str(record.get("protocol")), str(record.get("hostUUID")), str(record.get("uuid")))


def step_rank(ctx: Context) -> None:
    """Plugin ids ranked by result count, so the first parsers follow the data (req-tenable-observe-6)."""
    assert ctx.probe is not None
    reply, _ = query(ctx, "rank plugins", analysis.body("sumid", "cumulative", start=0, end=200, version=ctx.probe.version))
    ranked = []
    for record in results_of(reply):
        plugin_id, total = record.get("pluginID"), record.get("total")
        if str(plugin_id).isdigit() and str(total).isdigit():
            ranked.append((str(plugin_id), int(total)))
    ctx.plugin_rank = sorted(ranked, key=lambda p: -p[1])[:25]


def step_tools(ctx: Context) -> None:
    """Field names of the host summary and the service, OS and software list tools."""
    assert ctx.probe is not None
    for tool in FIELD_TOOLS:
        reply, _ = query(ctx, f"tool {tool}", analysis.body(tool, "cumulative", start=0, end=5, version=ctx.probe.version))
        if tool == "sumip":
            fields = set().union(*(r.keys() for r in results_of(reply))) if results_of(reply) else set()
            wanted = {"lastAuthRun", "lastUnauthRun", "osCPE"}
            if reply is None or not fields:
                mark(ctx, "host-summary-fields", NOT_REACHED, "sumip returned no record")
            else:
                mark(ctx, "host-summary-fields", SETTLED if wanted <= fields else CONTRADICTED, f"missing: {', '.join(sorted(wanted - fields)) or 'none'}")


def step_plugins(ctx: Context) -> None:
    fetch(ctx, "plugin list page", "plugin_list", params={"startOffset": "0", "endOffset": "10"})
    sample = ctx.plugin_rank[0][0] if ctx.plugin_rank else None
    if sample is None:
        ctx.lines.append(Line("plugin detail", "plugin", "not read", note="no plugin id to sample"))
        ctx.operations_read.setdefault("plugin", "not read: no plugin id to sample")
        mark(ctx, "check-type", NOT_REACHED, "no plugin read")
    else:
        reply = fetch(ctx, "plugin detail", "plugin", path_id=sample)
        data = reply.response if reply is not None else None
        if isinstance(data, dict):
            mark(ctx, "check-type", SETTLED if data.get("checkType") not in (None, "") else CONTRADICTED, "checkType present" if data.get("checkType") else "checkType empty or absent on the sampled plugin")
        else:
            mark(ctx, "check-type", NOT_REACHED, "plugin read failed")
    fetch(ctx, "plugin families", "plugin_family_list")


def step_scans(ctx: Context) -> None:
    now = int(time.time())
    start = now - ctx.credential.scan_result_window_days * 86400
    reply = fetch(ctx, "scan results", "scan_result_list", params={"startTime": str(start), "endTime": str(now)})
    scans = reply.response if reply is not None else None
    items = (scans.get("usable") or scans.get("manageable") or []) if isinstance(scans, dict) else scans if isinstance(scans, list) else []
    finished = [s for s in items if isinstance(s, dict) and str(s.get("id", "")).isdigit() and str(s.get("importStatus", "")).lower() == "finished"]
    if not finished:
        ctx.operations_read.setdefault("scan_result", "not read: no finished scan result in the window")
        mark(ctx, "individual-view", NOT_REACHED, "no finished scan result in the window")
        mark(ctx, "scan-detail-scanners", NOT_REACHED, "no finished scan result in the window")
        return
    newest = max(finished, key=lambda s: int(str(s.get("finishTime", "0")) or 0) if str(s.get("finishTime", "0")).isdigit() else 0)
    scan_id = str(newest["id"])
    detail = fetch(ctx, "scan result detail", "scan_result", path_id=scan_id)
    progress = detail.response.get("progress") if detail is not None and isinstance(detail.response, dict) else None
    mark(ctx, "scan-detail-scanners", SETTLED if isinstance(progress, dict) and "scanners" in progress else (NOT_REACHED if detail is None else CONTRADICTED))
    assert ctx.probe is not None
    reply2, failure = query(ctx, "individual view", analysis.body("vulndetails", "individual", start=0, end=PAGE, version=ctx.probe.version, scan_result_id=scan_id))
    mark(ctx, "individual-view", SETTLED if reply2 is not None else CONTRADICTED, "" if failure is None else safe(str(failure).split(": ", 1)[-1]))


#: Which typeFields member each asset-list type's definition is documented under (tenable-tap#111).
ASSET_LIST_MEMBERS = {"static": "definedIPs", "dnsname": "definedDNSNames", "dynamic": "rules", "combination": "combinations"}


def _mark_asset_list_type_fields(ctx: Context, reply: Reply | None) -> None:
    """Settle ``assetlist-typefields`` from the list read: per documented type, how many lists carried their member under
    ``typeFields``, counts and type names only, never a value or a list name."""
    response = reply.response if reply is not None else None
    if isinstance(response, dict) and any(k in response for k in ("usable", "manageable")):
        unique = {str(r.get("id")): r for r in [*(response.get("manageable") or []), *(response.get("usable") or [])] if isinstance(r, dict)}
        records: list[dict[str, Any]] | None = list(unique.values())
    else:
        records = [r for r in response if isinstance(r, dict)] if isinstance(response, list) else None
    if records is None:
        mark(ctx, "assetlist-typefields", NOT_REACHED, "the asset list read was not read or was not a list")
        return
    seen: dict[str, list[int]] = {}
    for record in records:
        member = ASSET_LIST_MEMBERS.get(str(record.get("type")))
        if member is None:
            continue
        type_fields = record.get("typeFields")
        counts = seen.setdefault(str(record["type"]), [0, 0])
        counts[0] += 1
        counts[1] += isinstance(type_fields, dict) and type_fields.get(member) not in (None, "")
    if not seen:
        mark(ctx, "assetlist-typefields", NOT_REACHED, "no static, DNS-name, dynamic or combination list was returned")
        return
    note = ", ".join(f"{kind} {carried}/{total}" for kind, (total, carried) in sorted(seen.items()))
    mark(ctx, "assetlist-typefields", SETTLED if all(carried == total for total, carried in seen.values()) else CONTRADICTED, f"lists carrying their member under typeFields: {note}")


def step_inventory(ctx: Context) -> None:
    for step, operation in (("accept-risk rules", "accept_risk_rule_list"), ("recast-risk rules", "recast_risk_rule_list")):
        fetch(ctx, step, operation)
    _mark_asset_list_type_fields(ctx, fetch(ctx, "asset lists", "asset_list"))
    main_scanners = fetch(ctx, "scanners (main credential)", "scanner_list")
    fetch(ctx, "passive scanners (main credential)", "passive_scanner_list")
    fetch(ctx, "zones (main credential)", "zone_list")
    items = main_scanners.response if main_scanners is not None else None
    if isinstance(items, list):
        widths = {len(s) for s in items if isinstance(s, dict)}
        mark(ctx, "scanner-org-view", SETTLED if not items or max(widths, default=0) <= 6 else CONTRADICTED, f"{len(items)} scanners, field counts {sorted(widths)}")
    else:
        mark(ctx, "scanner-org-view", NOT_REACHED, "the main credential's scanner list was not read")
    if ctx.admin is None:
        ctx.operations_read.setdefault("organization_list", "not read: no administrator envelope")
        return
    for step, operation in (("scanners (admin)", "scanner_list"), ("passive scanners (admin)", "passive_scanner_list"), ("zones (admin)", "zone_list"), ("organizations (admin)", "organization_list")):
        fetch(ctx, step, operation, client=ctx.admin)


#: The ledger entries the software enumeration step settles, each with the line format it checks (None: not a line format).
SOFTWARE_ENUMERATION_ENTRIES = {"swenum-banner": None, "swenum-os-names": None, "swenum-rpm-lines": "rpm", "swenum-dpkg-lines": "dpkg", "swenum-apk-lines": "apk"}
#: The entries that settle each banner name added after the first four, each confirmation rule, and the empty-list sentence.
SOFTWARE_ENUMERATION_OS_ENTRIES = tuple(sorted(set(software_enumeration.OS_ENTRIES.values())))
SOFTWARE_ENUMERATION_CONFIRM_ENTRIES = tuple(sorted(software_enumeration.CONFIRM_ENTRIES.values()))
SOFTWARE_ENUMERATION_EMPTY_ENTRY = "swenum-empty-list"
CONFIRM_RHEL, CONFIRM_DEBIAN = software_enumeration.CONFIRM_ENTRIES["Red Hat Linux"], software_enumeration.CONFIRM_ENTRIES["Debian Linux"]


#: The ledger entries the OS identification readings settle (tenable-tap#101).
OS_IDENTIFICATION_ENTRIES = ("osid-11936-shape", "osid-209654-shape", "osid-names", "osid-authoritative-methods")


def _host_of(record: dict[str, Any]) -> tuple[str, ...]:
    """Which host a record is about, within its repository, for joining one host's results here: never printed."""
    return tuple(str(record.get(name) or "") for name in ("hostUUID", "uuid", "ip", "dnsName"))


def _plugin_page(ctx: Context, repo: Any, plugin_id: str, label: str) -> list[tuple[tuple[str, ...], str]]:
    """``(host, unwrapped output)`` for the first page of one plugin's current results in one repository."""
    assert ctx.probe is not None
    body = analysis.body("vulndetails", "cumulative", start=0, end=PAGE, filters=[repo_filter(repo.id), analysis.flt("pluginID", plugin_id)], version=ctx.probe.version)
    reply, _ = query(ctx, f"{label} repo {repo.id}", body)
    return [(_host_of(r), parsers.unwrap(r["pluginText"])) for r in results_of(reply) if isinstance(r.get("pluginText"), str) and r["pluginText"]]


def step_software_enumeration(ctx: Context) -> None:
    """Plugin 22869's output against the parser's documented formats (req-tenable-parsers-11), and each host's OS readings
    (plugins 11936 and 209654, tenable-tap#101) against theirs and against the banner: counts only, never a package, an OS
    name or a host."""
    assert ctx.probe is not None
    scoped = scoped_repository_ids(ctx)
    shapes: list[dict[str, Any]] = []
    #: Per OS plugin: outputs read, outputs that failed to parse; names that mapped to no os-release ID; and the 22869
    #: hosts with and without an authoritative reading.
    os_counts = {"11936": [0, 0], "209654": [0, 0]}
    unmapped = authoritative_hosts = unidentified_hosts = 0
    for repo in ctx.probe.repositories:
        if repo.treatment != "read" or (scoped is not None and repo.id not in scoped):
            continue
        readings: dict[tuple[str, ...], list[Any]] = {}
        for plugin_id, label in (("11936", "os identification"), ("209654", "os fingerprints")):
            for host, text in _plugin_page(ctx, repo, plugin_id, label):
                parsed = parsers.parse({"plugin_id": plugin_id, "plugin_text": text}, None, None)
                os_counts[plugin_id][0] += 1
                if parsed.state != parsers.PARSED:
                    os_counts[plugin_id][1] += 1
                    continue
                unmapped += sum(1 for o in parsed.systems if len(o.names) == 1 and o.os_id is None)
                readings.setdefault(host, []).extend(parsed.systems)
        for host, text in _plugin_page(ctx, repo, software_enumeration.PLUGIN_IDS[0], "software enumeration"):
            chosen = os_identity.choose(readings.get(host, [])).chosen
            authoritative_hosts += chosen is not None
            unidentified_hosts += chosen is None
            shape = software_enumeration.classify(text, os_identity.as_host_os(chosen))
            shape["host_os_id"] = chosen.os_id if chosen is not None else None
            shapes.append(shape)
    _mark_os_identification(ctx, os_counts, unmapped, authoritative_hosts, unidentified_hosts)
    if not shapes:
        for name in (*SOFTWARE_ENUMERATION_ENTRIES, *SOFTWARE_ENUMERATION_OS_ENTRIES, *SOFTWARE_ENUMERATION_CONFIRM_ENTRIES, SOFTWARE_ENUMERATION_EMPTY_ENTRY):
            mark(ctx, name, NOT_REACHED, "no 22869 result with output in the first page of any readable repository")
        return
    bannered = [s for s in shapes if s["banner"]]
    mark(ctx, "swenum-banner", SETTLED if len(bannered) == len(shapes) else CONTRADICTED, f"{len(shapes) - len(bannered)} of {len(shapes)} outputs without exactly one banner")
    known = [s for s in bannered if s["os_known"]]
    if bannered:
        mark(ctx, "swenum-os-names", SETTLED if len(known) == len(bannered) else CONTRADICTED, f"{len(bannered) - len(known)} of {len(bannered)} banners name an operating system the table does not hold")
    else:
        mark(ctx, "swenum-os-names", NOT_REACHED, "no output carried a banner")
    for name, line_format in SOFTWARE_ENUMERATION_ENTRIES.items():
        if line_format is None:
            continue
        of_format = [s for s in bannered if s.get("format") == line_format]
        if not of_format:
            mark(ctx, name, NOT_REACHED, f"no {line_format} output")
            continue
        unread = sum(s["lines_not_read"] for s in of_format)
        packages = sum(s["packages"] for s in of_format)
        mark(ctx, name, SETTLED if unread == 0 else CONTRADICTED, f"{len(of_format)} output(s), {packages} package(s), {unread} line(s) not read")
    _mark_software_enumeration_names(ctx, known, shapes)


def _mark_os_identification(ctx: Context, os_counts: dict[str, list[int]], unmapped: int, authoritative: int, unidentified: int) -> None:
    """The OS readings' shapes, their names and whether the hosts with a package list carry an authoritative one."""
    for plugin_id, entry in (("11936", "osid-11936-shape"), ("209654", "osid-209654-shape")):
        read, failed = os_counts[plugin_id]
        if not read:
            mark(ctx, entry, NOT_REACHED, f"no {plugin_id} result with output in the first page of any readable repository")
        else:
            mark(ctx, entry, SETTLED if failed == 0 else CONTRADICTED, f"{failed} of {read} output(s) did not read")
    read = sum(r for r, _f in os_counts.values())
    if read:
        mark(ctx, "osid-names", SETTLED if unmapped == 0 else CONTRADICTED, f"{unmapped} single name(s) mapped to no os-release ID")
    else:
        mark(ctx, "osid-names", NOT_REACHED, "no OS reading was read")
    if authoritative + unidentified:
        mark(ctx, "osid-authoritative-methods", SETTLED if unidentified == 0 else CONTRADICTED, f"{unidentified} of {authoritative + unidentified} host(s) with a package list have no authoritative OS reading")
    else:
        mark(ctx, "osid-authoritative-methods", NOT_REACHED, "no 22869 result to hold against")


def _mark_software_enumeration_names(ctx: Context, known: list[dict[str, Any]], shapes: list[dict[str, Any]]) -> None:
    """The added banner names, the confirmation rules and the empty-list sentence (tenable-tap#105), each held against the
    host's own authoritative OS reading where it has one (tenable-tap#101): counts only.

    A banner entry settles only when its lines read and every list whose host has an authoritative reading names that
    host's distribution; with no such host it is not reached, whatever its lines did. A confirmation rule settles only
    when, for every list whose host has a reading, it confirmed exactly when the host is that distribution.
    """
    for entry in SOFTWARE_ENUMERATION_OS_ENTRIES:
        named = [s for s in known if s.get("os_entry") == entry and not s.get("empty")]
        unread = sum(s["lines_not_read"] for s in named)
        compared = [s for s in named if s.get("host_os_id") and s.get("banner_distro")]
        disagree = sum(1 for s in compared if s["banner_distro"] != s["host_os_id"])
        if not named:
            mark(ctx, entry, NOT_REACHED, "no output with this banner name")
        elif unread or disagree:
            mark(ctx, entry, CONTRADICTED, f"{len(named)} output(s), {unread} line(s) not read, {disagree} of {len(compared)} named another distribution than the host's OS reading")
        elif not compared:
            mark(ctx, entry, NOT_REACHED, f"{len(named)} output(s) read, but no host had an authoritative OS reading to hold the name against")
        else:
            mark(ctx, entry, SETTLED, f"{len(compared)} output(s) named the host's own distribution")
    for entry, os_id in ((CONFIRM_RHEL, "rhel"), (CONFIRM_DEBIAN, "debian")):
        named = [s for s in known if s.get("confirm_entry") == entry and s["packages"]]
        compared = [s for s in named if s.get("host_os_id")]
        wrong = sum(1 for s in compared if s["confirmed"] != (s["host_os_id"] == os_id))
        if not compared:
            mark(ctx, entry, NOT_REACHED, f"{len(named)} non-empty output(s) with this banner name, none on a host with an authoritative OS reading")
        else:
            mark(ctx, entry, SETTLED if wrong == 0 else CONTRADICTED, f"{wrong} of {len(compared)} list(s) confirmed when the host is another distribution, or not when it is this one")
    empties = sum(1 for s in shapes if s.get("empty"))
    mark(ctx, SOFTWARE_ENUMERATION_EMPTY_ENTRY, SETTLED if empties else NOT_REACHED, f"{empties} empty list(s)")


def account_for_every_operation(ctx: Context) -> None:
    """Every allowlisted operation is listed as read or not read, with the reason (req-tenable-observe-9)."""
    for op in ALLOWLIST:
        ctx.operations_read.setdefault(op.name, "not read: no step reached it")


def finish_ledger(ctx: Context) -> list[dict[str, str]]:
    ledger = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
    mark(ctx, "hosts-paging", NOT_REACHED, "/hosts is not read in v0 (req-tenable-host-assets)")
    out = []
    for entry in ledger["assumptions"]:
        verdict, note = ctx.ledger.get(entry["id"], (NOT_REACHED, "no step reached it"))
        out.append({"id": entry["id"], "acid": entry["acid"], "verdict": verdict, "note": note})
    return out


def render(ctx: Context, ledger: list[dict[str, str]], stdout: TextIO) -> None:
    w = stdout.write
    w(f"Tenable observation of {safe(ctx.credential.qualified)}\n")
    for warning in ctx.credential.warnings():
        w(f"  WARNING {warning}\n")
    if ctx.probe is not None:
        w(f"  version {version_text(ctx.probe.version)} verdict {ctx.probe.verdict}; warnings: {', '.join(ctx.probe.warnings) or 'none'}\n")
    applied = sorted(name for name in ctx.scope.options if scope_module.BY_NAME[name].filter_name)
    w(f"  scope: {', '.join(applied) if applied else 'none: every repository the credential sees'}\n")
    client_side = sorted(name for name in ctx.scope.options if not scope_module.BY_NAME[name].filter_name)
    if client_side:
        w(f"  WARNING scope options applied by the collector, not by this command: {', '.join(client_side)}\n")
    if ctx.scope.assumed:
        w(f"  NOTE filter formats not yet observed (see each step's status): {', '.join(ctx.scope.assumed)}\n")
    w("\nSteps\n")
    for line in ctx.lines:
        extra = f" records={line.records}" if line.records is not None else ""
        timing = f" {line.elapsed_ms}ms" if line.elapsed_ms is not None else ""
        w(f"  {safe(line.step, 48):48} {line.operation:24} {safe(line.status, 12):12}{timing}{extra} {safe(line.note)}\n")
    w("\nOperations\n")
    for name, status in sorted(ctx.operations_read.items()):
        w(f"  {name:24} {safe(status)}\n")
    w("\nhostUniqueness lists by repository format\n")
    for fmt, lists in ctx.uniqueness.items():
        for hu, count in lists.items():
            w(f"  {known_only([fmt], KNOWN_FORMATS)[:12]:12} {safe(known_only(hu.split(','), set(HOST_UNIQUENESS_COLUMNS)), 60):60} {count}\n")
    w("\nPlugins by result count (top 25)\n")
    for plugin_id, total in ctx.plugin_rank:
        w(f"  {safe(plugin_id, 12):12} {total}\n")
    if ctx.filter_names:
        w(f"\nValid filter names ({len(ctx.filter_names)}; the full list is in shapes.json): {known_only(ctx.filter_names, EXPECTED_FILTERS)}\n")
    w("\nAssumptions ledger\n")
    for entry in ledger:
        w(f"  {entry['id']:28} {entry['verdict']:13} {entry['acid']:40} {safe(entry['note'])}\n")
    if ctx.out_dir is not None:
        w(f"\nShapes saved to {ctx.out_dir}\n")
        if ctx.record_bodies:
            w(f"Raw bodies saved there too ({ctx.redactions} key replacements). They can hold credentials from plugin output: delete them when done.\n")


def plan(credential: Credential, stdout: TextIO) -> None:
    """What a run would read, sending nothing (req-tenable-observe-5)."""
    stdout.write(f"Would observe {safe(credential.qualified)}; administrator envelope: {'yes' if credential.admin else 'no'}\n")
    for warning in credential.warnings():
        stdout.write(f"  WARNING {warning}\n")
    for op in ALLOWLIST:
        roles = "/".join(sorted(op.roles))
        stdout.write(f"  {op.method:4} {op.path:28} {op.name:24} {roles}\n")


def run(
    credential: Credential,
    *,
    record_bodies: bool = False,
    out_root: Path | None = None,
    save: bool = True,
    transport: BaseAdapter | None = None,
    sleep: Callable[[float], None] | None = None,
    stdout: TextIO | None = None,
) -> Context:
    stdout = stdout or sys.stdout
    try:
        applied_scope = scope_module.build(credential.scope)
    except scope_module.ScopeError as exc:
        # Before any client exists: a scope that cannot be applied never widens to everything.
        raise SystemExit(f"refusing to observe {safe(credential.qualified)}: {safe(exc)}") from None
    kwargs: dict[str, Any] = {"transport": transport}
    if sleep is not None:
        kwargs["sleep"] = sleep
    client = SecurityCenterClient(credential, **kwargs)
    admin = SecurityCenterClient(credential, role=ADMIN, **kwargs) if credential.admin is not None else None
    out_dir = _out_dir(credential, out_root) if save else None
    ctx = Context(credential, client, admin, out_dir, record_bodies, scope=applied_scope)
    token = _redact.set(credential.redact)
    try:
        _observe(ctx)
        account_for_every_operation(ctx)
        ledger = finish_ledger(ctx)
        # Both outputs carry text the instance chose (versions, field names, notes), so either key is
        # replaced in them as written, not only in saved bodies (req-tenable-observe-3).
        if out_dir is not None:
            shapes, _ = credential.redact(json.dumps({"instance_key": credential.instance_key, "responses": ctx.shapes, "filter_names": ctx.filter_names, "ledger": ledger}, indent=2))
            write_private(out_dir / "shapes.json", shapes)
        report = io.StringIO()
        render(ctx, ledger, report)
        stdout.write(credential.redact(report.getvalue())[0])
    finally:
        _redact.reset(token)
    return ctx


def _observe(ctx: Context) -> None:
    """The steps, in order; the clients are closed whatever happens."""
    try:
        if step_probe(ctx):
            step_findings(ctx)
            step_filters(ctx)
            step_rank(ctx)
            step_tools(ctx)
            step_software_enumeration(ctx)
            step_plugins(ctx)
            step_scans(ctx)
            step_inventory(ctx)
    finally:
        ctx.client.close()
        if ctx.admin is not None:
            ctx.admin.close()


def _settings_file(path: Path) -> Path | None:
    """The settings file the operator named, resolved; None when it is a link, missing, not a regular file, or
    outside the operator's home directory and the current directory.

    The path is the operator's own argument, read only as JSON settings, but it is still checked like the
    recordings root: the name given is not followed through a link, and only a regular file is read.
    """
    if path.is_symlink():
        return None
    resolved = Path(os.path.realpath(path))
    # Only under the operator's own places: the home directory or where the command was run (Sonar S8707 on #25).
    bases = [Path(os.path.realpath(Path.home())), Path(os.path.realpath(Path.cwd()))]
    if not any(resolved.is_relative_to(base) for base in bases):
        return None
    return resolved if resolved.is_file() else None


def main(argv: list[str] | None = None, *, stdout: TextIO | None = None, out_root: Path | None = None, secrets: Path | None = None, transport: BaseAdapter | None = None, sleep: Callable[[float], None] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tap_plugin.tenable.observe", description=__doc__.split("\n\n")[0] if __doc__ else None)
    parser.add_argument("--list", action="store_true", help="list the envelopes in scope tenable and exit; sends nothing")
    parser.add_argument("--key", help="the envelope key to observe")
    parser.add_argument("--dry-run", action="store_true", help="print the plan and send nothing")
    parser.add_argument("--record-bodies", action="store_true", help="also save raw bodies (keys replaced); they can hold credentials from plugin output")
    parser.add_argument(
        "--settings",
        type=Path,
        help="a JSON file holding the run configuration's settings for this instance (network_name, scope, the windows); required to observe, since the envelope holds none of them",
    )
    args = parser.parse_args(argv)
    stdout = stdout or sys.stdout
    if secrets is None:
        from tap.secrets_root import resolve

        resolved = resolve()
        if resolved is None:
            # No default root is assumed: the operator names it (tenable-tap#106).
            stdout.write("refused: TAP_SECRETS_ROOT is not set; nothing was read or sent\n")
            return 2
        secrets = Path(resolved)
    credentials, errors = discover(secrets)
    for error in errors:
        stdout.write(f"unusable: {safe(error)}\n")
    if args.list:
        for c in credentials:
            stdout.write(f"{safe(c.key)}  admin={'yes' if c.admin else 'no'}\n")
        return 0
    chosen = [c for c in credentials if c.key == args.key]
    if not chosen:
        stdout.write("no usable envelope with that key (use --list)\n")
        return 2
    if args.settings is None:
        # Nothing is assumed: what to read is stated, as a run configuration states it (req-tenable-run-configuration).
        stdout.write("refused: --settings names the run configuration's settings for this instance; nothing was sent\n")
        return 2
    settings_path = _settings_file(args.settings)
    if settings_path is None:
        stdout.write("refused: --settings must name a regular file under your home or the current directory, not a link; nothing was sent\n")
        return 2
    try:
        settings = settings_from(json.loads(settings_path.read_text(encoding="utf-8")))
    except (OSError, ValueError, SettingsError) as exc:
        # The settings carry no secret, but the message still names only where they failed.
        stdout.write(f"refused: the settings file cannot be used ({type(exc).__name__}: {safe(exc) if isinstance(exc, SettingsError) else 'unreadable or not JSON'}); nothing was sent\n")
        return 2
    chosen = [chosen[0].with_settings(settings)]
    if args.dry_run:
        plan(chosen[0], stdout)
        return 0
    unapplied = unapplied_scope(chosen[0])
    if unapplied:
        # Said before any request: these options narrow what the collector keeps, not what this command reads.
        stdout.write(f"WARNING scope options not applied by this command: {', '.join(unapplied)}\n")
        if args.record_bodies:
            # A saved body could hold findings the envelope's scope excludes (AI review on PR 7).
            stdout.write("refused: --record-bodies needs every narrowing scope option applied as a filter; observe without it\n")
            return 2
    run(chosen[0], record_bodies=args.record_bodies, out_root=out_root, transport=transport, sleep=sleep, stdout=stdout)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

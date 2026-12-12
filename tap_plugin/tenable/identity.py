"""Identity derivations shared by the Tenable models and the collector.

Every key part a model stores is derived here, once, so a model can check that its stored key says
what its stored columns say (req-grid-entity-natural-key: a key rests only on facts the model
carries). Nothing here does I/O.

Spec: specs/spec-tenable-v0.md (req-tenable-scanner-run-2, req-tenable-connection-5,
req-tenable-findings-1, -11, -12).
"""

from __future__ import annotations

import hashlib
import json
import unicodedata
from collections.abc import Mapping
from urllib.parse import urlsplit

#: The default port for each scheme a Security Center root may use.
DEFAULT_PORTS = {"https": 443, "http": 80}

#: An EC2 instance id as AWS issues it: ``i-`` and 8 or 17 lower-case hex digits, the same shape computing_core's
#: aws-ec2 host convention and aws_core's host writer accept, so tenable never keys a host aws_core would refuse to
#: meet (req-tenable-observed-host-2). Anything else is not an instance id, and no host is written for it.
EC2_INSTANCE_ID_PATTERN = r"^i-[0-9a-f]{8}(?:[0-9a-f]{9})?$"

#: Free text from Tenable is kept whole up to this many UTF-8 bytes (req-tenable-findings-10, -13).
FREE_TEXT_CEILING_BYTES = 4 * 1024 * 1024

#: The hostUniqueness names a host key may be built from, and the stored column each one reads
#: (req-tenable-findings-12). `uuid` is the agent UUID, stored as `agent_uuid`.
HOST_UNIQUENESS_COLUMNS = {
    "repositoryID": "repository_id",
    "ip": "ip",
    "dnsName": "dns_name",
    "netbiosName": "netbios_name",
    "macAddress": "mac_address",
    "uuid": "agent_uuid",
    "hostUUID": "host_uuid",
}


class UnkeyableError(ValueError):
    """A record that cannot be given a key: it is counted and not stored (req-tenable-findings-3)."""


def canonical_root(base_url: str) -> str:
    """The canonical root of a Security Center base URL, which is the instance key.

    The scheme and host are lower-cased, the port is always written (the scheme's default when
    omitted), and the path is kept as configured without a trailing slash, so one console has one
    key however its URL is spelled. A spelling that could name the same console another way is
    refused rather than guessed at: userinfo, a query or a fragment, a scheme other than http or
    https, port 0, a host with a trailing dot, and a path with empty, `.`, `..` or percent-encoded
    segments (req-tenable-connection-5). The key is ASCII: an internationalised host is written in its IDNA form,
    and a non-ASCII path is refused.
    """
    parts = urlsplit(base_url)
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise ValueError("base_url scheme must be http or https")
    if parts.username is not None or parts.password is not None:
        raise ValueError("base_url must not carry userinfo")
    if parts.query or parts.fragment:
        raise ValueError("base_url must not carry a query or fragment")
    host = (parts.hostname or "").lower()
    if not host:
        raise ValueError("base_url must name a host")
    # The key is ASCII, so an index over it and a Security Center id is sized in bytes it can rely on (tenable Q94,
    # identity.KEY_MAX): an internationalised host is written in its ASCII (IDNA) form, and a path must be ASCII.
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise ValueError("base_url host is not a valid internationalised domain name") from None
    if not parts.path.isascii():
        raise ValueError("base_url path must be ASCII")
    if host.endswith("."):
        raise ValueError("base_url host must not end with a dot")
    segments = parts.path.rstrip("/").split("/")[1:]
    if any(segment in ("", ".", "..") for segment in segments) or "%" in parts.path:
        raise ValueError("base_url path must not hold empty, dot or percent-encoded segments")
    if parts.port == 0:
        raise ValueError("base_url port must not be 0")
    port = DEFAULT_PORTS[scheme] if parts.port is None else parts.port
    if ":" in host:
        host = f"[{host}]"
    return f"{scheme}://{host}:{port}{parts.path.rstrip('/')}"


def _sha256_of(value: object) -> str:
    return hashlib.sha256(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def uniqueness_names(host_uniqueness: str | None) -> list[str]:
    """The sorted, de-duplicated names of a hostUniqueness list, refused when empty or unknown."""
    names = sorted({name.strip() for name in (host_uniqueness or "").split(",") if name.strip()})
    if not names:
        raise UnkeyableError("hostUniqueness is empty")
    unknown = [name for name in names if name not in HOST_UNIQUENESS_COLUMNS]
    if unknown:
        raise UnkeyableError(f"hostUniqueness names unknown fields: {', '.join(unknown)}")
    return names


def host_key(host_uniqueness: str | None, columns: Mapping[str, str | None]) -> str:
    """The observed host's key: the sha256 of the named fields' values, with the repository always in.

    `columns` maps stored column names (`repository_id`, `ip`, ...) to their values. Every field the
    list names must be present and non-empty, and the repository id is hashed in whether or not
    the list names it, so equal addresses in two repositories never become one host.
    """
    names = set(uniqueness_names(host_uniqueness)) | {"repositoryID"}
    pairs = []
    for name in sorted(names):
        value = columns.get(HOST_UNIQUENESS_COLUMNS[name])
        if value is None or value == "":
            raise UnkeyableError(f"hostUniqueness names {name}, which the record does not carry")
        pairs.append([name, value])
    return _sha256_of(pairs)


def assertion_key(repository_id: str, host_key_value: str, plugin_id: str, port: str, protocol: str) -> str:
    """A result's key: the sha256 of `[repository_id, host_key, plugin_id, port, protocol]`."""
    parts = [repository_id, host_key_value, plugin_id, port, protocol]
    if any(part is None or part == "" for part in parts):
        raise UnkeyableError("an assertion key part is missing")
    return _sha256_of(parts)


#: What a cut key value carries between its kept head and the digest of the whole value.
#: The longest Security Center id, port or protocol a key column holds before it is cut (tenable Q94). Pinned, so the
#: same value cuts the same way in every release; a test checks every tenable index can hold it at four bytes a
#: character (PostgreSQL's btree refuses an entry over 2704 bytes), and a schema change that breaks that must move
#: this constant, and rekey, on purpose. 194 is the observed program's index budget: two of these beside the
#: 1024-character instance key and the 64-character host key.
KEY_MAX = 194
#: The longest instance name (the credential envelope's ``instance_name``, which is every node's ``instance_key``;
#: tenable-tap#53). The name is the operator's, not Tenable's, so this is TAP's own bound, derived rather than chosen:
#: the key budgets above hold 1024 bytes for the instance key, and 256 characters are at most 1024 bytes in UTF-8.
INSTANCE_NAME_MAX = 256
#: The longest indexed host fact (ip, dns_name, host_uuid, agent_uuid) before it is cut; each sits alone in its index,
#: so (2704 - 64) / 4. A DNS name is at most 253 octets (RFC 1035), so no valid one is ever cut. Pinned like KEY_MAX.
HOST_FACT_MAX = 660

KEY_CUT_MARK = "~"
_KEY_CUT_DIGEST = 16


def instance_name_problem(value: object) -> str | None:
    """Why ``value`` cannot be an instance name, or None when it can: a string of 1 to INSTANCE_NAME_MAX
    characters with no control character (Unicode category Cc: C0, DEL and C1), as the envelope schema says."""
    if not isinstance(value, str) or not value:
        return "the instance name is empty"
    if len(value) > INSTANCE_NAME_MAX:
        return f"the instance name is longer than {INSTANCE_NAME_MAX} characters"
    if any(unicodedata.category(c) == "Cc" for c in value):
        return "the instance name holds a control character"
    return None


def fit_key(value: str, bound: int) -> str:
    """A key value that fits a bounded column: unchanged when it fits, else its head, ``~`` and hex of its sha256.

    The digest is 16 hex, or half the column on a narrower one; every key column tenable cuts is 32, so 16 hex.

    Tenable documents no length for anything it returns (owner ruling 2026-12-03: hashed truncation for key
    columns). The digest keeps two long values that share a head from becoming one key, and the same value
    always cuts the same way, so a node is found again run to run. The caller names the cut field in the
    node's ``truncated_fields`` and warns.
    """
    if len(value) <= bound:
        return value
    if bound < 4:
        raise ValueError(f"a key column of {bound} characters is too narrow to cut with a digest")
    size = min(_KEY_CUT_DIGEST, bound // 2)
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:size]
    return f"{value[: bound - len(KEY_CUT_MARK) - size]}{KEY_CUT_MARK}{digest}"


def neutral_key(instance_key: str, host_key_value: str, cve: str) -> str:
    """The neutral finding's source key: the sha256 of `[instance_key, host_key, cve]` (req-tenable-neutral-1)."""
    return _sha256_of([instance_key, host_key_value, cve])


def text_within_ceiling(value: str | None) -> bool:
    """Whether free text fits the ceiling; null is unobserved and always fits."""
    return value is None or len(value.encode("utf-8")) <= FREE_TEXT_CEILING_BYTES

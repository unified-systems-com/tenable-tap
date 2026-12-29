"""JSON Schema fragments the Tenable models share.

Security Center returns almost every scalar as a string ("true", "0", "1699999999"), and the
models store them as returned (req-tenable-response-contract-2), so most fields are a string or
null: null when Tenable did not report the field, the string when it did.
"""

from typing import Any

from tap_plugin.tenable.identity import EC2_INSTANCE_ID_PATTERN, HOST_FACT_MAX, KEY_MAX

STR = {"type": "string", "minLength": 1}
STR_OR_NULL = {"type": ["string", "null"]}
OBJECT_OR_NULL = {"type": ["object", "null"]}
#: A Security Center id, port or protocol in a key column: unbounded text, capped at the index-safe length the
#: collector cuts at, so any other writer is refused cleanly instead of in the index (tenable Q94).
KEY_STR = {"type": "string", "minLength": 1, "maxLength": KEY_MAX}
#: An indexed host fact (ip, dns_name, host_uuid, agent_uuid), capped the same way (tenable Q94).
HOST_FACT_STR_OR_NULL = {"type": ["string", "null"], "maxLength": HOST_FACT_MAX}
ARRAY_OR_NULL = {"type": ["array", "null"]}

#: A record Tenable may stop reporting (req-tenable-states-7).
STATEMENT_STATE = {"type": ["string", "null"], "enum": ["current", "withdrawn", None]}

#: A result's state and how it was resolved (req-tenable-states-3, -6, -8).
RESULT_STATE = {"type": ["string", "null"], "enum": ["current", "resolved", None]}
RESOLUTION_SOURCE = {
    "type": ["string", "null"],
    "enum": ["tenable_mitigated", "not_reported", "aged_out", "identity_changed", None],
}

#: Exactly one parse state per result (req-tenable-parsers).
PARSE_STATE = {"type": ["string", "null"], "enum": ["parsed", "no_parser", "parser_failed", "not_applicable", None]}

#: Where a result was observed from (req-tenable-repository-2).
OBSERVATION_PATH = {"type": ["string", "null"], "enum": ["network", "on_board", "passive", None]}

#: An EC2 instance id a parser proved, or null when none is proven (req-tenable-observed-host-2).
EC2_INSTANCE_ID_OR_NULL = {"type": ["string", "null"], "pattern": EC2_INSTANCE_ID_PATTERN}
#: An EC2 image id in the shape AWS issues (ami- and 8 or 17 lower-case hex), or null (tenable-tap#120).
EC2_IMAGE_ID_OR_NULL = {"type": ["string", "null"], "pattern": r"^ami-[0-9a-f]{8}(?:[0-9a-f]{9})?$"}
BOOL_OR_NULL = {"type": ["boolean", "null"]}
#: An os-release ID as computing_core accepts one (package_identity.DISTRO_PATTERN), or null (tenable-tap#101).
OS_RELEASE_ID_OR_NULL = {"type": ["string", "null"], "pattern": r"^[a-z0-9][a-z0-9._-]*$"}

SHA256_HEX = {"type": "string", "pattern": "^[0-9a-f]{64}$"}


def validated(crud_schema: dict[str, Any]) -> dict[str, Any]:
    """Every CRUD field validated against its own schema."""
    return {name: {"validation": "jsonschema", "schema": schema} for name, schema in crud_schema.items()}

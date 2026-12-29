"""The version links of the tenable plugin's types (``req-grid-entity-model-version`` rules 9 to 17).

Read by ``tap_grid.version_links``. A step takes what one record asserts at version N and returns it at
N+1, and never imports a model. Every chain starts at 1, the version each type had at the 0.6.0
compatibility floor (tenable's ``0001_baseline``).

Version 2 of each type below is the slice 2 build on tap's run report. No edge joins a run to its
console or to what it read any more (owner ruling 2026-11-25, tenable-tap#18), so
``RUN_OF_SECURITY_CENTER__tenable`` and ``LAST_SEEN_IN_RUN__tenable`` left the edge rules of every
type that named them; the slice also added ``DETAILS_COMPLIANCE_FINDING__tenable`` to the finding.
Nothing a node record asserts changes, except the scan run's, whose run status moved to its job's
report (req-tenable-run-report).

Version 3 of each type (version 2 of the plugin, which had no version before) drops the lengths assumed on
values as returned: Tenable documents none, and a plugin name past 512 characters refused a whole batch
(job 44, 2026-12-03). Every vendor column neither keyed nor indexed became unbounded text, the host facts a
host key hashes became unbounded too, and every type gained ``truncated_fields``, where a key value cut with
a digest to fit its column is named (req-tenable-response-contract-8). Each version-2 record fits version 3
unchanged: a column only widened, and the new field is unobserved.
"""

from __future__ import annotations

import json
from typing import Any

from tap_grid.version_links import RecordRefused, Step, TypeLinks

_RUN_EDGES = (
    "no released tenable wrote RUN_OF_SECURITY_CENTER__tenable or LAST_SEEN_IN_RUN__tenable (only the unreleased "
    "slice 2 collector did), and the owner ruled on 2026-11-25 that a run gets no edges to its console or its results"
)

#: The scan run's version-1 fields that held how the run went; version 2 keeps that in the job's report.
_SCAN_RUN_STATUS = ("scopes_read", "scopes_not_read", "warnings", "counters")


def _same(record: dict[str, Any]) -> dict[str, Any]:
    """A step where the record carries over unchanged: only edge rules moved (to 2), or columns only widened (to 3)."""
    return dict(record)


def _scan_run_2(record: dict[str, Any]) -> dict[str, Any]:
    """scan_run 1 -> 2: the run-status fields drop; ``repositories_visible`` is new and stays unobserved."""
    return {key: value for key, value in record.items() if key not in _SCAN_RUN_STATUS}


#: WORKAROUND(unified-systems-com/tap#1594): core reads CharField -> TextField as narrowing, so a step that only
#: widens has to say it may refuse. It refuses nothing: every version-2 value fits the unbounded column.
_WIDENED = "none: CharField to TextField only widens; declared because core reads any type change as narrowing (unified-systems-com/tap#1594)"


def _widened() -> Step:
    return Step(_same, may_refuse=_WIDENED)


def _console() -> TypeLinks:
    """Version 4: keyed by the operator's instance name, with api_root and install_uuid unobserved (tenable-tap#53).
    Version 5: credential_views, the per-configuration drift baseline (owner ruling ID5), unobserved on a version-4 record.

    A version-3 record carries over unchanged: its instance_key stays what it was, and a key that was an address is
    still a valid instance name, so nothing is refused. Such rows are reloaded rather than renamed (pre-users rule).
    """
    return TypeLinks({2: Step(_same, tightens_edges=_RUN_EDGES), 3: _widened(), 4: Step(_same), 5: Step(_same)})


def _keys_widened() -> TypeLinks:
    """Version 4: the Security Center id, port and protocol columns are unbounded text (tenable Q94)."""
    return TypeLinks({2: Step(_same, tightens_edges=_RUN_EDGES), 3: _widened(), 4: _widened()})


#: The types whose key columns hold a Security Center id, port or protocol as returned (asset_list too: its chain,
#: below, extends this one).
_KEYED = (
    "scanner",
    "scan_zone",
    "plugin_family",
    "repository",
    "scan_result",
    "observed_host",
    "observed_program",
    "finding",
    "compliance_result",
    "accept_risk_rule",
    "recast_risk_rule",
)

def _observed_host() -> TypeLinks:
    """Version 5: ``ec2_instance_id`` and the ``TRACKS_HOST__tenable`` edge rule (tenable-tap#60). A version-4 record
    carries over unchanged: the new field is unobserved, and the new edge rule only admits an edge none had.
    Version 6: ``os_id``, ``os_version_id`` and ``os_identified_by``, the host's operating system as its authoritative OS
    reading names it (tenable-tap#101). A version-5 record carries over unchanged: the new fields are unobserved.
    Version 7: the host facts its current results state: ``ec2_image_id``, ``scan_credentialed``, ``scan_type``,
    ``plugin_feed_version``, ``local_checks_available``, ``reboot_required``, ``reboot_packages`` and ``last_boot_text``
    (tenable-tap#120). A version-6 record carries over unchanged: the new fields are unobserved until the next run.
    Version 8: ``ubuntu_pro_attached``, ``ubuntu_pro_services`` and ``enabled_repositories`` (tenable-tap#121). A
    version-7 record carries over unchanged: the new fields are unobserved until the next run."""
    return TypeLinks({**_keys_widened().links, 5: Step(_same), 6: Step(_same), 7: Step(_same), 8: Step(_same)})


def _asset_list_5(record: dict[str, Any]) -> dict[str, Any]:
    """asset_list 4 -> 5: ``rules`` and ``combinations`` were the returned value as JSON text and are now that value.

    ``defined_ranges`` and ``defined_dns_name_list`` are new and stay unobserved until the next read. Version 4 read
    these fields from the top level of the list response, where Security Center leaves them empty (tenable-tap#111), so
    a stored value is expected to be null; a text value that is not a JSON object is refused rather than guessed at.
    """
    out = dict(record)
    for name in ("rules", "combinations"):
        value = out.get(name)
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except ValueError:
                raise RecordRefused(f"{name} is not JSON text") from None
            if not isinstance(value, dict):
                raise RecordRefused(f"{name} is JSON text but not an object")
            out[name] = value
    return out


#: Why a version-4 asset list may be refused on its way to 5.
_ASSET_LIST_TREES = "a rules or combinations value that is not a JSON object's text cannot become the tree the column now holds"


def _asset_list() -> TypeLinks:
    """Version 5: the definition from ``typeFields``, its trees as JSON data and its entries as lists (tenable-tap#111)."""
    return TypeLinks({**_keys_widened().links, 5: Step(_asset_list_5, may_refuse=_ASSET_LIST_TREES)})


def _plugin() -> TypeLinks:
    """Version 4: ``read_state`` names why a plugin was not read (read_failed, ceiling_exceeded, invalid_reply) and
    ``read_detail`` what is known of it (req-tenable-plugin-9). A version-3 record carries over unchanged: its
    ``not_read`` stays valid, and the new field is unobserved.
    Version 5: ``cisa_known_exploited``, whether the plugin's ``xrefs`` name CISA's Known Exploited Vulnerabilities list
    (req-tenable-plugin-10). A version-4 record carries over unchanged and the new field is unobserved until the next
    run, which reads and rewrites every plugin it sees. It is not derived here from the stored xrefs: a step that
    changes a stored row opens a batch, and core's apply_version cannot open one at 0.7.1 (its batch spine is gated on
    the ambient caller context, which ``authorized`` does not set), so the derivation would fail every upgrade of a
    grid that holds plugins.
    Version 6: ``vpr_context`` is JSON, as Security Center returns it, and ``invalid_fields`` names a member a read dropped
    (tenable-tap#116, owner ruling Q405). See ``_plugin_6``."""
    return TypeLinks({2: _widened(), 3: _widened(), 4: Step(_same), 5: Step(_same), 6: Step(_plugin_6, may_refuse=_PLUGIN_VPR)})


def _plugin_6(record: dict[str, Any]) -> dict[str, Any]:
    """plugin 5 -> 6: ``vpr_context`` was text and is now the list Security Center returns; ``invalid_fields`` is new.

    Version 5 refused every reply whose ``vprContext`` was not a string, and the replies observed carry null or a list,
    so a stored value is expected to be null. Text that is a JSON list's becomes that list; any other text is refused
    rather than guessed at. ``invalid_fields`` stays unobserved until the next read.
    """
    out = dict(record)
    value = out.get("vpr_context")
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            raise RecordRefused("vpr_context is not JSON text") from None
        if not isinstance(value, list):
            raise RecordRefused("vpr_context is JSON text but not a list")
        out["vpr_context"] = value
    return out


#: Why a version-5 plugin may be refused on its way to 6.
_PLUGIN_VPR = "a vpr_context value that is not a JSON list's text cannot become the list the column now holds"


LINKS: dict[str, TypeLinks] = {
    "tenable__tenable_security_center": _console(),
    **{f"tenable__tenable_{slug}": _keys_widened() for slug in _KEYED},
    "tenable__tenable_observed_host": _observed_host(),
    "tenable__tenable_scan_run": TypeLinks({2: Step(_scan_run_2, drops=_SCAN_RUN_STATUS, tightens_edges=_RUN_EDGES), 3: _widened()}),
    "tenable__tenable_plugin": _plugin(),
    "tenable__tenable_asset_list": _asset_list(),
}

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
"""

from __future__ import annotations

from typing import Any

from tap_grid.version_links import Step, TypeLinks

_RUN_EDGES = (
    "no released tenable wrote RUN_OF_SECURITY_CENTER__tenable or LAST_SEEN_IN_RUN__tenable (only the unreleased "
    "slice 2 collector did), and the owner ruled on 2026-11-25 that a run gets no edges to its console or its results"
)

#: The scan run's version-1 fields that held how the run went; version 2 keeps that in the job's report.
_SCAN_RUN_STATUS = ("scopes_read", "scopes_not_read", "warnings", "counters")


def _same(record: dict[str, Any]) -> dict[str, Any]:
    """Version 1 to 2 where only edge rules moved: the record carries over unchanged."""
    return dict(record)


def _scan_run_2(record: dict[str, Any]) -> dict[str, Any]:
    """scan_run 1 -> 2: the run-status fields drop; ``repositories_visible`` is new and stays unobserved."""
    return {key: value for key, value in record.items() if key not in _SCAN_RUN_STATUS}


def _edges_only() -> TypeLinks:
    return TypeLinks({2: Step(_same, tightens_edges=_RUN_EDGES)})


LINKS: dict[str, TypeLinks] = {
    **{
        f"tenable__tenable_{slug}": _edges_only()
        for slug in (
            "security_center",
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
            "asset_list",
        )
    },
    "tenable__tenable_scan_run": TypeLinks({2: Step(_scan_run_2, drops=_SCAN_RUN_STATUS, tightens_edges=_RUN_EDGES)}),
}

# tenable-tap

TAP plugin that reads Tenable Security Center (on-prem first) and holds what it knows on the grid as Tenable
returns it: every plugin result (vulnerability, informational and configuration audit), the plugins and
families behind them, the hosts and services Tenable observed, its consoles, scanners, zones, repositories,
scans, asset lists and risk rules, and per plugin whatever package information its output carries.

**Status: the collector is built through findings, compliance results, the neutral finding and the parser
registry; nothing has been run against a real Security Center.** The 15 Tenable-owned node types and 23 edge types exist, with their
migration and tests. The transport, credential envelopes, probe, observation command and collector are tested
against fixtures only: a run reads the console, its inventory, both views of every readable repository, and
writes findings, compliance results, observed hosts and programs, plugins, resolution, `compliance_core`'s
neutral finding and the vulnerability records its CVEs name. Every finding is parsed by its plugin's registered
parser; the Debian/Ubuntu and RPM package parsers link findings to `computing_core` packages, created when
absent, and `computing_core` network facts are not built yet. Every field and behaviour in the spec is documented or designed, not observed, and no
requirement reaches `Implemented` before a recorded response replaces its assumptions.

## What it owns, and will own

- Tenable-owned nodes holding Tenable's fields unchanged: the Security Center console, its scanners and scan
  zones, scan runs, repositories, scan results, plugins and plugin families, findings and compliance results,
  observed hosts and programs, accept-risk and recast-risk rules, and asset lists. Linked to
  `compliance_core`'s vulnerability and `computing_core`'s package, address, port and interface only where
  the link is exact; a package a parser vouches for is created with its key fields when absent.
- `compliance_core`'s neutral finding, one per observed host and CVE, beside Tenable's own results, so the
  shared vulnerability page sees Tenable's exposure; the shared vulnerability record is created when absent
  and given Tenable's CVSS score where it has none (`req-tenable-neutral`).
- A read-only collector for Security Center's REST API, using pyTenable behind a guarded transport that
  permits an enumerated list of operations, pins the fields of every read, and never mutates Tenable
  (`req-tenable-transport`). It is meant to run with reconcile authority on (`req-tenable-run-links`): from tap 0.10
  that is two switches, the Collector armed by an operator (`manage.py arm_reconcile`) and the run
  configuration's `reconcile_authority` true. A run without both warns `RECONCILE_NOT_ARMED`.
- A per-plugin parser directory that extracts package information from a result's plugin output
  (`req-tenable-parsers`), so which plugins can be read is an explicit, countable list.
- Scope filters, recorded on every run, that never turn "filtered out", "aged out" or "not visible to this
  credential" into "fixed" (`req-tenable-scope`, `req-tenable-states`).

## What lives elsewhere

- Mapping Tenable status onto VDR factors: the VDR plugins.
- Reading Tenable beside other scanners (severity scales, house mappings): a later layer. In `compliance_core`
  this plugin writes only the neutral finding and the absent vulnerability record (`req-tenable-neutral`).
- Joining Tenable's observed hosts to other sources' hosts: the reconciler (Backlog).
- Asset-list membership, Tenable's console-wide host store, per-scan `.nessus` enrichment and the Tenable VM
  (cloud) transport: Backlog requirements in the spec.
- Pages and panels: none in v0.

## Supported versions

Generated from `tap_plugin/tenable/compat/upstream.json` (`req-tenable-upstream-versions-5`); a test fails
when this table and the file differ. A run records one verdict against it: observed, documented-only, outside
(a warning; the run continues) or unreadable. Below Security Center 5.13 there are no API keys, and the run
ends with an error.

<!-- upstream-versions:begin -->
| Product | Supported | Evidence |
| --- | --- | --- |
| Tenable Security Center | `>=5.13,<6.10` | documented |
| pyTenable | `==26.10.1` | documented |
<!-- upstream-versions:end -->

## Observing an instance

Before the collector reads an instance, point the observation command at it. It reads through the same
allowlist, writes nothing to the grid, and saves response shapes (field names, types and counts, no values)
under `~/.tenable-recordings/`, owner-only and refused inside a git repository:

    python -m tap_plugin.tenable.observe --list
    python -m tap_plugin.tenable.observe --key <envelope key> --dry-run
    python -m tap_plugin.tenable.observe --key <envelope key> [--record-bodies]

`--record-bodies` also saves each body with the keys replaced. Plugin output can still hold credentials from
the scanned hosts, so delete the bodies when done. The report marks each assumption in
`observe_assumptions.json` settled, contradicted or not reached (`req-tenable-observe`).

## Checking the instance-metadata parser in the field

The parser that reads EC2 instance ids from plugins 90191 (Unix) and 90427 (Windows) was built from Tenable's
published plugin source, not from real output, because none is public. After the collector has run against a
Security Center with agent-scanned EC2 hosts, run this on the TAP instance as a user who holds `grid.read`:

    python manage.py tenable_instance_metadata_check --as <username>

Add `--instance <instance name>` to report one Security Center. It reads the grid and writes nothing. Paste
its output, as it is, into a new issue on this repository titled "instance-metadata field check". Every value
(instance and account ids, addresses, host names) is replaced by a placeholder naming its kind, and the command
refuses to print anything if a value it read would appear (`req-tenable-instance-metadata-check`).

The same command shows the stored output of any other plugin, the same way:

    python manage.py tenable_instance_metadata_check --as <username> --family "Web Servers"
    python manage.py tenable_instance_metadata_check --as <username> --plugin <plugin id>

Each option can be repeated. For each plugin it prints the result count and parse states. For each distinct output
shape it prints which parser shape matches it today and the structure, with every value a placeholder. Use it to
check a parser against your Security Center, such as the `installed_product` parser for the web-server version checks,
and paste the output into an issue (`req-tenable-instance-metadata-check-4`).

## Upgrading

**tap 0.10 (BREAKING).** This release needs tap 0.10.0-rc.3 or later (rc.2 refused a vendor name past 255 characters). 0.10 starts on a fresh grid, so
Tenable data from an earlier grid is collected again, not carried over.

- Every tenable collector configuration declares `reconcile_authority` and `reconcile_budget`. Leaving either out is
  refused, and no default is filled in. tenable spends no reconcile budget, so `0` changes nothing.
- A run retires a finding's moved package or neutral-carrier edge only with reconcile authority, which takes two
  switches, both on: an operator arms the collector (`manage.py arm_reconcile <collector_registry> --on --as <operator>`),
  and the configuration declares `reconcile_authority: true`. Declare it `true` on a configuration meant to keep its
  links and counts right: only armed collector runs retire a stale link, because 0.10 has no action-run reconcile.
- A run without authority warns `RECONCILE_NOT_ARMED` and leaves the old links beside the new ones.
- tenable seeds no configuration of its own. Whether a deployment's configuration is armed, and its budget, are the
  deployment owner's to set.
- The scan run is run-minted: it carries core's `tap_run_id` (the collection job's id) in place of its own `run_id`,
  and `cares.run.inspect` lists it under its run.

**Each Security Center is named, not addressed (tenable-tap#53).** Every `tenable_sc_credential` envelope now
needs `instance_name`: your name for the Security Center. It is the console's identity on the grid and part of
every Tenable node's key, so changing it later starts a new console, and every configuration that uses the
envelope shares it. `base_url` is only where the console is reached: one console reached through a proxy at a
second address stays one console, and the run warns `INSTANCE_ADDRESS_CHANGED`. An envelope without
`instance_name` is refused, naming the field, until you add it; no name is invented. Tenable data collected
before this release is keyed by address, so reload it rather than renaming it.

**A changed install UUID is refused (core, tap v0.7.1).** Each run confirms Security Center's install UUID with core.
If it differs from the one recorded for this `instance_name`, core ends the run misconfigured and writes nothing. When
the change is expected (a reinstall or restore), acknowledge it:
`manage.py acknowledge_instance_id tenable_sc_credential <instance_name> --id <new uuid> --as <username> --reason "<why>"`
(`req-tap-cares-secrets-instance-8`). If it is another Security Center, give it its own `instance_name`.

## Read first

`specs/spec-tenable-v0.md`: identity, philosophy, every requirement with acceptance criteria, and the model
and edge catalog.

## Standing it up

Plugins are developed against a TAP session:
`spawn-session.sh <label> --from 'git+https://github.com/unified-systems-com/tenable-tap@<rev>#ci' --dev-plugins tenable`,
or, before a tag carries what you need, `--boot-file <checkout>/tap_plugin/tenable/boot/ci.boot.json --dev-plugins tenable`.
Inside the session's `web` container, validate with
`/app/.venv/bin/python -m tap_plugins.validate_plugin /app/_dev-plugins/tenable --repo --strict`
and run the suite with `uv run pytest _dev-plugins/tenable/tap_plugin/tenable/tests -n0`.

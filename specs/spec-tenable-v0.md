# Tenable Plugin Specification

**A read-only collector for Tenable Security Center (on-prem first) that on a schedule reads every plugin result Tenable holds (vulnerability findings, configuration audit results and informational results), the plugin metadata behind them, the hosts and services Tenable observed, the scans it ran, its repositories, its accept-risk and recast-risk rules and its own record of what it mitigated. It writes them to the grid as Tenable-owned nodes in Tenable's own shape, with per-plugin parsers that extract what ties a result to a host, service or package, and it links them to the shared `computing_core` nodes for what it can state as fact (an address on a network, a port on that address, a DNS name, an interface's MAC), so a vulnerability detection and response implementation can read what Tenable knows without going to Tenable.**

## Plugin Identity

| Field | Value |
| --- | --- |
| Slug | `tenable` |
| Display name | TAP Tenable |
| Description | A read-only collector for Tenable Security Center that lands every plugin result, the plugins behind them, Tenable's observed hosts and services, scans, repositories, risk rules and mitigation record on the grid, linked to shared addresses, ports, DNS names and interfaces. |
| Kind | Leaf plugin: writes `compliance_core`'s neutral finding, one per observed host and CVE, and creates the shared vulnerability record when the grid holds none (`req-tenable-neutral`) and writes or links `computing_core` facts (IP address, port, DNS name, network interface) and the package (by edge, only when a parser's result is unambiguous, creating it with its key fields when the grid holds none); read by VDR plugins through the grid, with no import. |

**Default dimensions.**

| Key | Value | Why |
| --- | --- | --- |
| `tenable.area` | `run` on Security Center, scanner, scan-zone, scan-run, scan-result and repository nodes; `finding` on finding and compliance-result nodes; `plugin` on plugin and plugin-family nodes; `observation` on observed-host and observed-program nodes; `risk` on accept-risk rule, recast-risk rule and asset-list nodes | Lets a page or Search group the Tenable-specific nodes without listing types. The key is namespaced by this vocabulary, which only this plugin gives meaning. |
| `tenable.instance` | The console's instance key, the envelope's `instance_name`, on every Tenable-owned node | Says which Security Center a node came from without a traversal. It is the key itself: the operator's name for the console, never its address, so one console reached at a second address keeps one value (tenable-tap#53). Its value differs per console, so it cannot be a type default: the collector stamps it on every write from the node's `instance_key`, and the collector's tests assert it on all fifteen types. Stamped only on types this plugin owns. The `compliance_core` and `computing_core` nodes this plugin links to keep their owners' dimensions and receive none from here. |
| `tenable.scan_result` | The newest scan result whose `individual` view returned the node, on findings, compliance results, observed hosts and observed programs; open values, declared and seeded by this plugin | Which scan last saw a result, without an edge per result onto one scan-result node (`req-tenable-scan-result-5`). Not a default: stamped per node by the run, and absent until a scan in the window has returned the node. |

All three are declared in `tap_plugin/tenable/grift/dimension.grift.json`, listed as the manifest's `[grift] dimension` bundle, with fixed node ids: since tap PR 1196, a write refuses a dimension no seed declares. `tenable.area` is bounded to its five values; the other two are open. None is usable in a natural key, because identity uses the `instance_key` and id columns. `computing_core`'s dimensions (`tap.computing.network_name`, `tap.computing.host`) are declared by `computing_core` and never here.

## Philosophy

Tenable already does the hard part: it scans, matches plugins and scores what it finds. A vulnerability detection and response implementation needs those answers on the grid, next to everything else the grid knows, with their provenance. This plugin carries them across. It does not scan, does not decide what a finding means for any compliance factor, and never changes Tenable. It carries Tenable's data as Tenable returns it and does not interpret, consolidate or judge it: no severity scale, risk model or mapping is applied. How an organisation reads Tenable beside its other scanners is a later layer.

Nine consequences shape v0:

1. **Never mutates Tenable.** Security Center's only read path for findings is `POST /analysis`, so "GET only" cannot be the rule. The rule is that the transport permits an enumerated list of method-and-path pairs (the analysis query and plain GET reads) and refuses everything else, so the credential can be a read-only role and a bug here cannot change Tenable.
2. **Tenable's data in Tenable's shape; link, never merge.** The Security Center, its scanners and zones, scan run, finding and plugin are Tenable-owned nodes. The shared vulnerability and the package are other plugins' nodes, reached by edge. Nothing Tenable says is written into a record another producer shares. One exception, ruled by the maintainer on 2026-11-17: beside its own results Tenable also writes `compliance_core`'s neutral finding, one per observed host and CVE, creates the shared vulnerability record a CVE names when the grid holds none, and gives a record with no CVSS score the one Tenable's plugin carries (`req-tenable-neutral`). On 2026-11-19 (Q62) the maintainer extended it to `computing_core`'s package: one a parser vouches for is created with its key fields only when the grid holds none (`req-tenable-package-link`). It changes nothing else on a record another producer shares.
3. **Three states, never two.** A scope that could not be read, a scope the instance does not offer, a plugin with no parser, and a parser that failed are each recorded as such and never as clean or as "no package". A fact nothing observed is `null`. A run resolves only what that run read.
4. **A filter changes what "read" means.** Every run records the exact filter it applied. A finding resolves only when a read that included it in scope no longer reports it; a window filter (a recency window) excludes findings that are still open, so a run using one never resolves anything.
5. **The package is a per-plugin fact.** Security Center gives a CPE that belongs to the plugin and free-text plugin output that belongs to the finding; the installed package, version and path live only in that text, in a shape that differs by plugin. So extraction is one parser per plugin, as an explicit, countable, testable list, and a plugin without one is recorded as having none, never as having no package.
6. **There is no vendor contract file.** Security Center publishes no OpenAPI file, so the extract-and-drift machinery of sibling collectors has nothing to reduce from. Responses are validated against schemas written from the vendor's documented examples, marked *documented* until a recorded response replaces them.
7. **The supported versions are data.** Which upstream versions the plugin is known to work with, and on what evidence, is a committed file the probe reads, not prose.
8. **Facts on shared nodes, observations on Tenable's.** What a result establishes as fact (this address on the configured network answered, this port on it was open, this host carries this DNS name or this MAC) is written to or linked with the shared `computing_core` node, from any result that reports it, network or on-board. What Tenable infers or records about it (the service behind a port, an OS guess, a host as Tenable tracks it) is an observation on a Tenable-owned node: `tenable__observed_host`, `tenable__observed_program`. Observations link to facts and never pretend to be them. Matching Tenable's view to other sources' (an EC2 instance, an agent's process list) is a reconciler's job, outside this collector.
9. **Everything Tenable returns, in its own types.** A plugin result is a finding unless it is a configuration audit check, which is a compliance result. Repositories, scan results and risk rules are nodes of their own, because each is a record Tenable keeps and a reader asks about directly ("which hosts had an authenticated scan", "which findings sit under an accepted risk"). Severity is never a collection filter by default; informational results are collected like any other.

**Prior art, and what it changed.** Surveyed 2026-11-06 from documentation and package metadata, not by running against an instance. `pyTenable`'s `tenable.sc.analysis` (documented in its source and docs) supplied the read path (one analysis endpoint, a `tool` per view, offset paging, filters per tool) and the client we build on; it defaults `ssl_verify` to false and its session login is a POST to `/token`, so we always pass verification explicitly and reach only the key-auth path. Tenable's own API reference supplied the request body, the example finding fields, the separate `/plugin` objects and the `x-apikey` header (keys need Security Center 5.13 or later). Tenable VM's findings export (a POST job with polled status and chunks) shows the cloud transport is a different wire behind the same vocabulary, which is why cloud is a Backlog requirement. `anchore-tap` (this organisation) supplied the structure this plugin inherits: findings keyed by what they assert, resolve only what was read, three states, operator settings never read from user-editable nodes, a per-run probe, and provenance markers. On supported-version declaration, Grafana's `grafanaDependency` and Elastic's `conditions.kibana.version` showed a declared range checked by tooling (and Grafana's plugin that shipped an open-ended range and failed to load on a newer release showed why a range must not hard-enforce); Home Assistant keeps upstream firmware requirements in documentation and warns, which we adopt as the posture. No source declares evidence level beside a range; that is ours. Cartography's Tenable module (read 2026-11-06; it targets Tenable VM, not Security Center) supplied one structural lesson: it links CVEs from plugins, not findings, after a plugin naming hundreds of CVEs reported per host multiplied edges and made a graph index reject the write.

**Prior art, second survey (2026-11-12), and what it changed.** Read from each project's source and Tenable's documentation, not run. Tenable's integration guide for Security Center (developer.tenable.com, `sc-integrations`) recommends `vulndetails` for results and `sumip` for hosts, pages of 2,000 to 10,000, incremental pulls on `lastSeen` and `lastMitigated`, and gives the finding identity as the record's host-uniqueness fields plus plugin, port and protocol; the Elastic `tenable_sc` integration and the Splunk add-on both build identity from the record's own `uniqueness` lists, which is why `host_key` now follows `hostUniqueness`. The Splunk add-on reads the patched view on every run and marks those results fixed, while Elastic reads only the cumulative view and is still building a latest-state view, which is why this plugin reads both and puts Tenable's mitigation first. DefectDojo put plugin output into its de-duplication hash and had to remove it (issues 8417, 11994), and the Splunk add-on replaces oversized plugin output with a stub; plugin output stays out of every key here and is stored whole. Tenable's audit-file documentation says Security Center gives each audit check its own plugin id above 1,000,000, while Nessus reports checks under shared per-audit plugins, which is why compliance results have their own type keyed like findings. pyTenable's `analysis.vulns()` adds a filter valid only from Security Center 6.2 (pyTenable issue 828), which is why the collector builds analysis bodies itself. No maintained library parses Tenable plugin output (pyTenable, nessus-file-reader, faraday-plugins, DefectDojo's parsers, python-libnessus and go-nessus were checked); MITRE's `nessus-to-hdf` is the reference for audit elements.

**Provenance markers.** *Documented* (read from Tenable's API reference pages, pyTenable's source and docs and PyPI metadata, 2026-11-06): every endpoint, field and header named below. *Designed* (this document): every node, edge, key, filter, parser rule and verdict. *Observed*: nothing. No Security Center has been called. Every parser, field mapping, filter value format and "works on version X" claim is provisional until a recorded response from a real instance replaces it, and no requirement below reaches `Implemented` on a documented claim alone.

## Goals

| # | Name | Description |
| --- | --- | --- |
| 1 | Everything Tenable Knows About A Finding | Findings and the plugin metadata behind them reach the grid with Tenable's fields as returned. |
| 2 | Never Mutates Tenable | Only an enumerated list of read operations can leave the client; a read-only credential is enough. |
| 3 | Never Clean By Omission | A scope not read, a plugin with no parser and a parser that failed are recorded as such; unobserved facts are `null`. |
| 4 | Package Association Per Plugin | Whatever ties a finding to a package, software or application is extracted by one parser per plugin and kept beside the raw text. |
| 5 | Down-Select At The Source | Filters narrow what is read, with the filter recorded and resolution made safe by construction. |
| 6 | Know What Is Supported | The upstream versions and the evidence for each are a committed file the run checks and reports against. |
| 7 | Tenable's Shape, Linked | Tenable's data is stored as Tenable returns it in Tenable-owned nodes, linked to the shared nodes it concerns; no interpretation is applied. |
| 8 | Standard Pages, No Custom Surface | The plugin ships four pages built only from tap_web's standard panels over Gryphon searches (`req-tenable-pages`); no panel type, template, stylesheet or script of its own. Until 2026-12-13 this goal read "backend only, no page or panel ships"; the maintainer asked for pages like anchore's on that date. |
| 9 | Facts Apart From Observations | Shared `computing_core` nodes receive only facts; Tenable's inferences live on Tenable-owned observation nodes linked to them. |
| 10 | Everything Tenable Holds | Every plugin result, the scans, repositories, risk rules and mitigation record reach the grid, each in a type that fits it. |

## Requirements

| RID | Name | Status | Notes |
| --- | --- | --- | --- |
| req-tenable-connection | [Connection And Credential](#connection-and-credential) | In Development | One operator-owned secret envelope per Security Center instance; TLS verification on unless the operator turns it off, and every run that does says so |
| req-tenable-run-configuration | [Run Configuration](#run-configuration) | In Development | One run configuration per Security Center: its `secret_ref` names that instance's envelope, and its settings say what a run reads; nothing is filled in from silence |
| req-tenable-run-report | [Run Report](#run-report) | In Development | The run reports through core's context: the console's inventory and each repository in scope are its scopes; warnings are diagnostics, counters component counts; the run node holds no run status |
| req-tenable-layered-batches | [Layered Batches](#layered-batches) | In Development | A run reads the whole console, then writes it as layered GRIFT batches: inventory, reference data, one batch per repository, the run node; a rejected repository batch loses that repository only |
| req-tenable-transport | [The Guarded Transport](#the-guarded-transport) | In Development | pyTenable's `TenableSC` over a session whose `send` permits only an enumerated list of operations; API keys only |
| req-tenable-probe | [Probe And Provenance](#probe-and-provenance) | In Development | Version, status and repositories read first and recorded on the run |
| req-tenable-upstream-versions | [Supported Upstream Versions](#supported-upstream-versions) | In Development | A committed file of supported ranges with an evidence level each; the probe's verdict is warn, or error below a hard floor |
| req-tenable-response-contract | [Response Contract](#response-contract) | In Development | Hand-written schemas from documented examples, validated before any node is written |
| req-tenable-states | [Three States And Resolution](#three-states-and-resolution) | In Development | Not read is never clean; null is unobserved; a run resolves only what it read; aged-out, view changes and identity changes never look like fixes; statements are withdrawn |
| req-tenable-scope | [Scope Filters](#scope-filters) | In Development | Server-side filters in the run configuration's settings; scope filters versus window filters; the filter recorded on the run |
| req-tenable-scanner-run | [Security Center And Scan Run](#security-center-and-scan-run) | In Development | The console and each collection, with the probe, filter, TLS and credential identity; the counters and warnings are the run report's |
| req-tenable-scanners-zones | [Scanners And Scan Zones](#scanners-and-scan-zones) | In Development | The scan engines a console manages and their zones, read as optional inventory, with an optional admin envelope |
| req-tenable-plugin | [Plugin Metadata](#plugin-metadata) | In Development | A Tenable-owned node per plugin from `GET /plugin/{id}` |
| req-tenable-plugin-family | [Plugin Families](#plugin-families) | In Development | A node per plugin family, linked from its plugins |
| req-tenable-findings | [Findings](#findings) | In Development | A node per non-audit plugin result, keyed by what it asserts, with Tenable's fields and full plugin output as returned |
| req-tenable-compliance-results | [Compliance Results](#compliance-results) | In Development | A node per configuration audit check result, with the `cm:` elements parsed out of the plugin output beside the raw text |
| req-tenable-mitigation | [Tenable's Mitigation Record](#tenables-mitigation-record) | In Development | The patched view read every run; Tenable's mitigation is the primary resolved signal, not-reported-in-a-clean-read the fallback |
| req-tenable-repository | [Repositories](#repositories) | In Development | A node per repository, carrying the data format that marks agent data |
| req-tenable-scan-result | [Scan Results](#scan-results) | In Development | A node per scan Tenable ran, from the scan-result list |
| req-tenable-observed-host | [Observed Hosts](#observed-hosts) | In Development | A node per host as Tenable tracks it, keyed by the record's own host-uniqueness fields, with Tenable's per-host scan facts |
| req-tenable-observed-program | [Observed Programs](#observed-programs) | In Development | A node per service Tenable detected on a host's port, from a service-detection parser |
| req-tenable-risk-rules | [Risk Rules](#risk-rules) | In Development | A node per accept-risk and recast-risk rule, linked to the plugin and repository it covers |
| req-tenable-asset-lists | [Asset Lists](#asset-lists) | In Development | A node per asset list with its definition as returned; membership is backlog |
| req-tenable-shared-facts | [Shared Facts](#shared-facts) | In Development | Addresses and ports written to or linked in `computing_core`, from any result that reports them; DNS names and interfaces wait for their `computing_core` types |
| req-tenable-neutral | [The Neutral Finding](#the-neutral-finding) | In Development | `compliance_core`'s neutral finding per observed host and CVE, carried by the package or the observed host, concerning the shared vulnerability record, which is created when absent and given Tenable's CVSS where it has none |
| req-tenable-vulnerability-link | [Shared Vulnerability Link](#shared-vulnerability-link) | In Development | One edge per CVE from the plugin, never from the finding, only to an existing `compliance_core` vulnerability with that exact id |
| req-tenable-parsers | [Per-Plugin Package Parsers](#per-plugin-package-parsers) | In Development | One parser module per plugin, a registry, four parse states, a fixture and a test each |
| req-tenable-package-link | [Package Link](#package-link) | In Development | An edge to a `computing_core` package only when a parser's result is unambiguous |
| req-tenable-observe | [The Observation Command](#the-observation-command) | In Development | A read-only command that records what an instance returns so shapes are observed before they are parsed |
| req-tenable-instance-metadata-check | [The Instance-Metadata Field Check](#the-instance-metadata-field-check) | In Development | A grid read a field operator runs to show which instance-metadata shape their 90191 and 90427 output matches, with no value printed |
| req-tenable-fips | [FIPS Posture](#fips-posture) | Proposed | Declared from what the validator reports; no `cryptography` extra |
| req-tenable-event-time | [Event Time](#event-time) | In Development | Each type's own time on core's event-time spine, read from Security Center's epoch text through one plugin reader; the stored values stay as returned |
| req-tenable-pages | [The Standard Pages](#the-standard-pages) | Implemented | Four pages over the plugin's own data: vulnerabilities, hosts, one host, collection health |
| req-tenable-finding-cve-narrowing | Finding-Level CVE Narrowing | Backlog | Only if a recording shows Security Center reports a host-specific subset of a plugin's CVEs, or a plugin's CVE list differs by host or by configuration, write `ABOUT_VULNERABILITY__tenable` from the finding for just those CVEs; not built unless a need is found |
| req-tenable-software-enumeration | Host Software Enumeration | Backlog | The `listsoftware` tool parsed into `computing_core` host-package data, as another per-plugin-style parser; plugin 22869's per-host package list is read now by `req-tenable-parsers-11` |
| req-tenable-cloud | Tenable VM Transport | Backlog | The cloud findings export (a POST job, a status poll, chunk downloads) as a second transport behind the same vocabulary |
| req-tenable-scope-from-grid | Scope From A Grid Query | Backlog | A run selects its hosts from the grid, such as the addresses of aws_core's EC2 instances in one account, through a stored Search or Gryphon query named in the settings, recorded with the hosts it resolved to; needs a way for a run to read a query's result before reading Security Center. Ruled 2026-12-04 (Q92b): Security Center asset lists until then |
| req-tenable-scopes-list | Named Scopes Per Envelope | Backlog | A list of named filter sets per instance, each read and resolved independently |
| req-tenable-drift | Vendor Contract Drift Check | Backlog | A scheduled comparison against a vendor contract file, if Tenable publishes one for Security Center |
| req-tenable-nessus-download | Per-Scan `.nessus` Enrichment | Backlog | Download each new scan result as `.nessus` (`POST /rest/scanResult/{id}/download`, `downloadType` `v2`), read with pyTenable's `NessusReportv2`, for the service name per port, each plugin's remote or local type and host properties; possibly a separate collector; links observations to the scan results that saw them |
| req-tenable-host-assets | Console-Wide Host Assets | Backlog | Read `/rest/hosts` (5.20 and later) once a recording shows whether its UUID equals the analysis `hostUUID`; it would be the console-wide host that per-repository observed hosts point at, never merged with them |
| req-tenable-reconciler | Cross-Source Reconciliation | Backlog | Linking Tenable's observations to other sources' nodes (an EC2 instance, an agent-reported program) by evidence-carrying edges, never merges; a separate library collectors pull in; EC2 hosts are linked by `req-tenable-observed-host-2`, not here |
| req-tenable-product-parsers | Product And Version Parsers | Backlog | Parsers for the banner plugins (web server, SSH server and similar) that fill an observed program's product, version and CPE |
| req-tenable-asset-list-membership | Asset-List Membership | Backlog | Which hosts an asset list holds, per run, by a filtered query per list; membership is recomputed by Security Center, so edges would move each run |
| req-tenable-multi-org | Several Organisations Per Console | Backlog | One main envelope per organisation on one console, each with its own resolution scope, sharing the console's node |
| req-tenable-nongoals | [v0 Non-Goals](#v0-non-goals) | Proposed | What this plugin deliberately does not do, and who owns it |

### Connection And Credential
----
RID: `req-tenable-connection`

Status: `In Development`

How the collector knows which Security Center to read and how to authenticate. The base URL, the keys and the TLS settings live together in one operator-owned secret envelope per instance, never in a field on a grid node: whoever can edit a node must not be able to point a credential at another host. What a run reads (the network name, the scope filter, the windows) is its run configuration's settings (`req-tenable-run-configuration`; owner ruling 2026-11-27: an envelope holds only what a liveness check needs). A configuration is a grid node, so narrowing what a run reads is an edit to it; every edit is a new revision, each run records the revision it ran and the filter it applied (`req-tenable-scope-2`), and a narrowed view is therefore visible, never quiet.

#### Implementation

The secret is a plugin secret: its consumer is the Tenable collector, so the envelope's scope is `tenable`, its key is chosen by the operator to name the instance, and the file is `<key>.secret.json` under the secrets root, never in a repository. Its kind is `tenable_sc_credential`, a kind this plugin owns: the collector validates `data` against `tap_plugin/tenable/schemas/tenable_sc_credential.schema.json` (strict, a `description` on the top level and every field) with `require_secret_kind` before any request. `data` holds:

- `instance_name`: the operator's name for the Security Center (tenable-tap#53). It is the instance's identity and the value of every Tenable node's `instance_key`, so changing it starts a new instance; `base_url` is only where the instance is reached. Required, 1 to 256 characters with no control character (Unicode category `Cc`: C0, DEL and C1): 256 is TAP's own bound, not a vendor's, derived from the 1024 bytes the key indexes hold for the instance key at four bytes a character (`req-tenable-response-contract-8`). Marked `"x-tap-secret": false`, because it appears in run reports and on every node. It lives in the envelope because one envelope is one instance, so every configuration using it shares the name and none can give it another (owner ruling 2026-12-06, amending the 2026-11-27 rule that the envelope holds only liveness settings, for the instance's identity).
- `base_url`: the Security Center root, such as `https://sc.example:443`. `http://` or `https://` exactly as written, and the client never changes it. Required. An `http://` URL sends the API keys and every response across the network unencrypted, so each run that uses one records a `PLAINTEXT_TRANSPORT` warning on the scan run and the observation command prints one; the address is where the console is reached, not part of its key (`req-tenable-scanner-run-7`).
- `access_key`, `secret_key`: the API keys of a Security Center user with API-key authentication enabled. Required.
- `ssl_verify`: boolean, optional, default `true`. `false` is honoured, because the operator knows the network, and every run it applies to records a `TLS_VERIFICATION_DISABLED` warning on the scan run and the observation command prints one.
- `ca_bundle`: the absolute path of a PEM file on the host, never its contents. Optional.
- An optional second envelope per console, kind `tenable_sc_admin_credential` (schema `tap_plugin/tenable/schemas/tenable_sc_admin_credential.schema.json`, strict, every field described), holds an administrator's API keys with the same `base_url`, `ssl_verify` and `ca_bundle` fields and names the main envelope's key in `for_key`. It is used only for the inventory reads an organisation user cannot make in full (`GET /rest/scanner`, `/rest/passivescanner`, `/rest/zone`, `/rest/organization`; documented: an organisation user sees only its organisation's agent-capable scanners, with five fields, and `/organization` is admin-only). It never sends an analysis query or any read the main envelope makes. The one shared path is pyTenable's construction-time version check, `GET /rest/system`, which carries no key; the transport admits it for the administrator client only when it carries none, and refuses an authenticated one. Both envelopes must yield the same API root, or the admin envelope is refused. Absent, those reads fall back to what the main credential can see, recorded as not visible to this credential (`req-tenable-scanners-zones`). Ruled 2026-11-12 (Q51). Whether an administrator can run analysis at all is undocumented (inferred not); the separation holds either way.

The envelope's description states the least-privilege shape: a read-only role whose reach is limited to the repositories to be read. A run reads the one envelope its configuration names, and the administrator envelope whose `for_key` names that one, if any; each envelope yields one Security Center node whose key is the envelope's `instance_name` (`req-tenable-scanner-run-2`); the canonical root of `base_url` is recorded on it as `api_root`, where it was last reached. An envelope that fails validation fails only its own run, naming `tenable:<key>`. These credentials have no scannable shape, so no `CredentialPattern` and no entropy rule is added; protection rests on the envelope layer, the leak guard, `.gitignore` and redaction: the keys reach pyTenable as constructor arguments, no object holding them shows them in its `__repr__`, and no log line, scan-run field or exception carries a value.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-connection-1 | Settings Are Not Nodes | In Development | No node type declares an API key, base URL or TLS setting, and the collector reads no connection setting from the grid; what a run reads comes only from its pinned run configuration revision (`req-tenable-run-configuration`). The console's `api_root` records where it was last reached; it is written from the envelope and never read back to decide where to connect. | Ruled 2026-11-12 (Q47c). The key held the root until tenable-tap#53; it now holds the operator's name (`req-tenable-scanner-run-2`). |
| req-tenable-connection-2 | Secret Never Echoed | In Development | The keys are absent from logs, scan-run properties and exception text, including when a request fails, and from every `__repr__`. | A test fails a request and searches all of them. |
| req-tenable-connection-3 | Verification On By Default | In Development | `ssl_verify` defaults to `true` and the client always passes it explicitly; an absent field never reaches pyTenable's own default of false. | |
| req-tenable-connection-4 | Disabled Verification Is Recorded | In Development | A run with `ssl_verify: false` records `TLS_VERIFICATION_DISABLED` on its scan run. | The operator's choice, stated and warned. |
| req-tenable-connection-5 | Strict Base URL | In Development | A `base_url` with userinfo, a query or a fragment, port 0, a host with a trailing dot, or a path with empty, `.`, `..` or percent-encoded segments is refused before any request; host and scheme are lower-cased, an internationalised host is written in its ASCII (IDNA) form and a non-ASCII path is refused, the port is written explicitly and the path is preserved without a trailing slash, so one address has one ASCII API root however its URL is spelled. The root is not identity (`req-tenable-scanner-run-7`). | Ruled 2026-11-12 (Q47a, Q48a). |
| req-tenable-connection-6 | Several Envelopes May Name One Instance | In Development | Several main envelopes may name one `instance_name`, one per account, told apart by their descriptions, and none is refused for sharing a name; core checks that envelopes sharing a name agree on the address and the per-instance settings (owner ruling IR5, 2026-12-07). One organisation's credential per console is a v0 limit; reading several organisations on one console is `req-tenable-multi-org`. | Admin envelopes are counted separately (`-11`). |
| req-tenable-connection-7 | Strict Credential Schema | In Development | The `tenable_sc_credential` schema is strict, with no field missing and every field described; a wrong kind or shape fails that instance's run before any request, naming `tenable:<key>` and never a value. | |
| req-tenable-connection-8 | Undetectability Is Recorded | In Development | The spec states these credentials have no scannable shape; a test asserts no `CredentialPattern` was added. | Silence would look like coverage. |
| req-tenable-connection-9 | Plaintext Is Recorded | In Development | A run whose `base_url` is `http://` records `PLAINTEXT_TRANSPORT` on its scan run, the observation command prints it, and any other scheme is refused before any request. | An HTTP-only instance on an isolated network is the operator's call; it is stated and warned, never silent. |
| req-tenable-connection-10 | Network Is Declared | In Development | `network_name` is a required, non-empty setting of the run configuration; a configuration without it is refused, and a run of one fails before any request. Its value is recorded on the Security Center node. | Facts from an instance with no declared network would land on a guessed one. |
| req-tenable-connection-11 | Admin Envelope Is Inventory Only | In Development | An admin envelope is used only for the scanner, passive-scanner, zone and organization reads, never for analysis or any read the main envelope makes; one whose API root differs from its `for_key` envelope's is refused, naming both keys and no value. A test sends an analysis query through the admin client and expects a refusal. | Ruled 2026-11-12 (Q51a). |
| req-tenable-connection-12 | The Envelope Names Its Instance | In Development | `instance_name` is required in the `tenable_sc_credential` envelope and nowhere else: an envelope without one, or with an empty name, one past 256 characters or one holding a control character, is refused before any request, and the settings schema refuses the field. It is the instance's identity (`req-tenable-scanner-run-2`), declared not secret so reports can name it. | Owner ruling 2026-12-06 (anchore Q57, for both collectors); tenable-tap#53. No released configuration ever held the name, so no migration step is needed. |

### Run Configuration
----
RID: `req-tenable-run-configuration`

Status: `In Development`

Since tap 0.6 every collector run has a run configuration (`req-tap-cares-runconfig`): a grid node holding validated settings and the `scope:key` of the envelope it uses. The Tenable collector is configurable. One configuration reads one Security Center: its `secret_ref` names that instance's `tenable_sc_credential` envelope, and its settings say what each run reads. A second console is a second configuration, and a run reads only its own.

#### Implementation

The collector declares `CONFIG_SCHEMA` = `tap_plugin/tenable/schemas/tenable_settings.schema.json` (version 1; strict, every field described, `$id` set), `SECRET_KINDS` = `{"tenable_sc_credential": <its data schema>}`, `OVERLAP_WITHIN_CONFIGURATION = False` (two runs of one configuration write the same console's nodes) and `OVERLAP_ACROSS_CONFIGURATIONS = False` (core does not keep `secret_ref` unique, so two configurations can name one envelope, and two runs of one console would write the same natural keys at once; runs of this collector never overlap). Every setting is required, so nothing is filled in from silence (owner rule: explicit over silent defaults):

- `network_name`: the network the instance's results come from, as a value of `computing_core`'s `tap.computing.network_name` dimension (for example `corp`, or `Internet` for public addresses). It is the network every private address and port fact from this instance is written on (`req-tenable-shared-facts`); a public address is on `Internet`, as `computing_core` keys every public address (`req-computing-core-ip-6`), whether the result came from a network scan or an agent, because it names where the results were gathered, not where the scanner sits. An instance whose results span several networks is not supported in v0, and the plugin cannot detect one: the operator's declaration is trusted, and a wrong one would place overlapping private addresses from another network on this one. That risk is accepted for v0 by the plugin owner (2026-11-12). A deployment that also runs qualys should use the same network names qualys is configured with, so the two plugins' facts meet on one network.
- `scope`: the filter object of `req-tenable-scope`; `{}` reads everything the credential can see.
- `scan_result_window_days`: how far back the scan-result list is read (`req-tenable-scan-result`), from 1 to 3650.
- `feed_stale_days`: how old the active or passive plugin feed may be before the run records `FEED_STALE` (`req-tenable-probe-5`), from 1 to 365.

At run start core resolves `secret_ref`, checks its kind and validates its data (`req-tap-cares-runconfig-credential`), and hands the collector the settings of the pinned revision. The collector validates the settings again with the same schema, builds the credential from the envelope, and attaches the administrator envelope whose `for_key` names the configuration's envelope, if exactly one does (`req-tenable-connection-11`); one that cannot serve it is reported as `CREDENTIAL_REFUSED` and the run goes on with the main credential's view. The self-test reads nothing remote: it reports whether the envelope is loaded and valid and the settings and scope usable. The observation command takes the same settings from a file (`req-tenable-observe`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-run-configuration-1 | Every Setting Stated | In Development | The settings schema requires `network_name`, `scope`, `scan_result_window_days`, `feed_stale_days` and `detail_concurrency`, admits the optional `batch_max_hosts` (25 when absent, by owner ruling: the one setting with a default, `req-tenable-layered-batches-5`), and refuses any other field; a configuration missing one, or with an invalid value, is refused naming where and never a value, and the envelope schema holds none of them. | |
| req-tenable-run-configuration-2 | One Console Per Configuration | In Development | A run reads only the instance its configuration's `secret_ref` names; an envelope the configuration does not name is never read, and two consoles are two configurations and two runs. | |
| req-tenable-run-configuration-3 | Admin Envelope By Its Own Declaration | In Development | The administrator envelope is the one whose `for_key` names the configuration's envelope; none is inferred, and one that names another envelope is ignored. | |
| req-tenable-run-configuration-4 | Declarations Complete | In Development | The collector class passes core's run-configuration declaration check (schema, version, both overlap flags, secret kinds). | |
| req-tenable-run-configuration-5 | Detail Reads At A Stated Concurrency | In Development | A run sends up to `detail_concurrency` (1 to 16, required, no default) single-id detail reads at once: scan-result details and plugin details. Each concurrent read uses its own client, and a client returns to the pool only when its request has ended, so no more than that many requests are ever in flight, even when some outlive their ceiling. Once no client comes free within the ceiling, a read is sent only if a client is free at that moment, in that call and in later ones, until some client comes free, and a client still busy when the run ends is closed as its request ends. Replies are applied in id order, so a run's batch is the same at every value. | Ruled 2026-12-03 (tenable Q79a, b). 5,667 one-at-a-time lookups took 42 of a 51-minute read through an access proxy. |
| req-tenable-run-configuration-6 | An Older Configuration Is Not Filled In | In Development | Settings schema version 2 added `detail_concurrency`. Its 1-to-2 migration step changes nothing, so a version-1 configuration fails the schema naming that field and refuses to run until its operator sets it; no value is supplied for it. | `req-tap-cares-runconfig-schema-migration`: never defaults silently filled. |
| req-tenable-run-configuration-8 | Version 4 Adds The Host-Group Rule | In Development | Settings schema version 4 adds the host-group rule to `scope.hosts` and `scope.exclude_hosts` (`req-tenable-scope-12`). Each rule list is a `oneOf` with one branch per field, discriminated by `field` as a const, so each field takes only its own matches; the host-group branch takes `groups` in place of `values`. Every version-3 setting is valid at version 4, so the 3-to-4 step is the identity. | tenable-tap#61 (TENABLE-1 part b). Core refuses a `oneOf` with no shared const discriminator. |
| req-tenable-run-configuration-9 | Version 5 Makes An Ip Rule Declare Server Side | Implemented | Settings schema version 5 adds the required `server_side` boolean to the `ip` rule of `scope.hosts` and `scope.exclude_hosts` (`req-tenable-scope-10`). Core's form-safe schema subset has no conditional keywords, so the declaration lives on the rule, which makes it required exactly when an `ip` rule exists. The 4-to-5 step changes nothing: a version-4 `ip` rule fails the schema at that rule and its configuration refuses to run until its operator declares it; a configuration with no `ip` rule is valid at 5 unchanged. | TENABLE-6; owner ruling 155a (2026-12-15). As `req-tenable-run-configuration-6`: no value is filled in. |
| req-tenable-run-configuration-7 | Version 3 Adds An Optional Exclusion | In Development | Settings schema version 3 added the optional `scope.exclude_hosts` (`req-tenable-scope-11`). Every version-2 setting is valid at version 3, so the 2-to-3 step is the identity and a version-2 configuration runs unchanged after core writes it as a version-3 revision. | tenable-tap#61 (TENABLE-1), owner ruling 2026-12-11. |

### Layered Batches
----
RID: `req-tenable-layered-batches`

Status: `In Development`

A run reads the whole console first, then writes it as several GRIFT batches, lowest dependency first. Ruled 2026-12-03 (tenable Q83 a–c). Until then a run submitted one batch: about 600,000 envelopes for a 30-repository console. One bad value refused all of it (tenable-tap#29, #31), and an import of that size died out of memory at about 8 GB.

#### Implementation

Everything that spans repositories is final before the first write, because the whole console is read first. That covers a plugin's CVE union and disagreement (`req-tenable-plugin-7`), and a repository's host uniqueness list (`req-tenable-findings-12`). So every batch writes whole rows, and none comes back to amend an earlier one. The batches, in order:

| Batch | Holds |
| --- | --- |
| `inventory` | the console, repositories, scanners, zones, plugin families, scan results, risk rules, asset lists |
| `reference` | plugins, the vulnerability records they name, and the packages a parser resolved that the grid does not hold, which any repository's findings may share |
| `findings, repository <id>[, hosts part k of n]` | per repository read, in id order, batches of at most `batch_max_hosts` whole hosts in host-key order (`-5`). Each holds everything about its hosts: the observed hosts and programs, findings and compliance results, the stored findings resolved by absence, neutral findings, and the package claims |
| `run` | the run's scan-run node |

An edge rides in the batch of its latest endpoint, so it never points at a node a later batch writes. An endpoint that an earlier batch wrote is named by its natural key, which GRIFT resolves against the batch and then the grid (`req-grid-import-grift-edge-endpoints`). A batch-local ref never crosses a batch. A claim rides with the node it anchors on.

A batch is submitted with `on_rejection: return`, and the collector reports a refusal itself as the `GRIFT_BATCH_REJECTED` error diagnostic, naming the layer and the repository:
- A rejected repository batch loses that repository only. Its resolution and neutral findings are in the same batch, so it resolves nothing by absence in that run, and its scope fails. The other repositories land.
- A rejected `inventory` or `reference` batch stops the run, because every later batch points at it, and nothing further is submitted. Its scopes still end: every repository with a batch to write fails, every repository fails when the inventory was refused, and a refused inventory leaves the console partial.
- A rejected `run` batch fails the run after its scopes are ended. The run node is what the next run compares against, so a run without it is not one a later run can build on.

The inventory batch holds exactly the types the inventory manifest reads plus the console's node. A node type no layer names is refused before anything is written, never defaulted to a layer (owner ruling Q85c, tenable Q84). A repository read with nothing to write has no batch, and counts as landed once the inventory batch, which holds its repository node, has landed. A claim rides with the node it anchors on, and one whose anchor the run did not write is refused, not parked in another batch. Every edge a claim covers (its type, in its direction, at its anchor) must ride in the claim's batch, and a run where one would not is refused before anything is written. Whatever stops the write, the scopes end from the batches that landed: a repository whose batch did not land fails, and an inventory that did not land leaves the console partial. A host key is one repository's (`req-tenable-findings-12`), and one written for two repositories is refused.

The summary says how many batches landed and which repositories were rejected.

Cost, measured on the 2% synthetic run of `/home/george/grift-profile/`, which is about 10,000 envelopes and one repository: 80.6 s as one batch, and about 105 s layered, one run each. A per-phase profile of the same corpus (the make-it-fast session, core 1f69dada, 2026-12-03) did not reproduce that difference: one layered run took 77 s, against 68.7 s and 74.5 s for two single-batch runs. One layered run can't show its own spread, so the cost of layering is unsettled rather than proven nil, but it is not the 25 s a single comparison suggested. A key endpoint costs about 0.8 ms, and the time is per-row writes and history, mostly Python CPU, linear in size at about 7.5 ms per envelope. The read stays in memory, as before. What is bounded is the documents and the importer's working set, one batch at a time: each layer is released once it is submitted. The time is the importer's (`unified-systems-com/tap#1173` handoff, make-it-fast's profile).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-layered-batches-1 | Lowest Dependency First | In Development | A run over two repositories submits `inventory`, `reference`, `findings, repository 1`, `findings, repository 2`, `run`, in that order. | |
| req-tenable-layered-batches-2 | No Ref Crosses A Batch | In Development | In every batch each edge's ref endpoints name nodes of that batch. An endpoint an earlier batch wrote is named by its natural key, and an edge whose key endpoint a later batch writes moves to that batch. | A risk rule's plugin edge moves to `reference`. |
| req-tenable-layered-batches-3 | A Rejected Repository Loses Only Itself | In Development | When one repository's batch is refused, its scope fails, `GRIFT_BATCH_REJECTED` is reported, its stored findings stay current, its neutral findings stay open, and the other repository resolves and lands. | Ruled Q83c. |
| req-tenable-layered-batches-5 | Host Batches Within A Repository | In Development | With `batch_max_hosts` N, a repository with more than N hosts is written as batches of N whole hosts in host-key order. Every node about a host (its findings, programs, resolved stored findings and neutral findings) rides in that host's batch. A refused host batch loses its hosts only: their stored findings stay current, and the repository's scope is partial (`host_batch_rejected`), counted in `host_batches_rejected`. The setting is optional, 1 to 10,000, and 25 when absent. | Owner ruling 2026-12-03: host count rather than envelope count; the one run setting with a default. A neutral finding carries no host field, so the collector records its host by ref. |
| req-tenable-layered-batches-4 | A Rejected Lower Layer Stops The Run | In Development | A refused `reference` batch raises, and no findings batch is submitted. A refused `run` batch raises once the scopes are ended. | |

### Run Report
----
RID: `req-tenable-run-report`

Status: `In Development`

How a run went is one report on its collection job, built through core's context and sealed by core (`req-tap-cares-run-report`, `-conclusion`, `-diagnostics`). The collector reports only through `ctx.report`; it writes no run status of its own on a node (`req-tap-cares-run-extensions`). Its one extension block is `tenable.scope_dropped` (version 2, which adds the optional per-group-rule counts of `req-tenable-scope-12` to version 1; schema `collectors/tenable_collector/scope_dropped.schema.json`, registered at `ready()`): what the scope left out after the read (`req-tenable-scope-13`).

#### Implementation

A run declares its scopes once it has probed the instance, when it knows the repositories: one `console` scope (key `inventory`) for the console's inventory and probe reads, and one `repository` scope per repository in scope, keyed by its id. The console scope's key is fixed because a run reads one console, and because the envelope key is a string value of an envelope, which core's sanitizer masks wherever it appears in a report (`req-tap-cares-run-report-6`). `instance_name` and `base_url` are declared not secret (owner ruling IR7, 2026-12-07) and appear unmasked. A run whose settings or envelope cannot be used declares no scopes and raises; a run whose probe fails declares only the console scope and ends it `failed` / `probe_failed`.

Each scope ends from what the run read:

| Scope | `complete` | `partial` | `failed` | `not_attempted` |
| --- | --- | --- | --- | --- |
| console | every inventory list and probe read succeeded; a list read through the main credential's narrowed view (no administrator envelope), or a scanner, passive scanner or zone list refused to the credential (`req-tenable-scanners-zones-6`), counts, with its `INVENTORY_NOT_VISIBLE` warning, since a warning alone never makes a run partial (`req-tap-cares-run-conclusion-6`) | an inventory or probe read failed (`inventory_not_read`), or the console's address or this configuration's credential view changed (`identity_drift`, `req-tenable-scanner-run-7`) | the probe failed (`probe_failed`) | |
| repository | both views read whole | one view read whole (`view_not_read`, the reasons in the message) | neither view read whole (`view_not_read`) | its format is one the plugin does not read (the probe's treatment as the reason) |

Core derives the conclusion: every scope complete makes the run `complete`; anything less makes it `partial` or `failed`. Only a `complete` run is a later run's previous run (`req-tap-cares-runconfig-series`), and only a `complete` run reconciles, so a finding's moved package or neutral-carrier edge retires only after a run that read everything it was asked to.

The warnings of the `req-tenable-scanner-run` table are warning diagnostics, one per code with the credential named, and its counters are component counts (`ctx.report.count`). The summary is the run's one-line account (`<credential>: n read, m not read, k node(s)`). The run node's `run_id` is the collection job's entity id, so a reader reaches the job, its report and its configuration from the node without an edge, and the previous run's scan-run node is found from core's previous good job of the series.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-run-report-1 | Console And Repositories Are Scopes | In Development | A run that probes its instance declares the console scope and one scope per repository in scope, and ends each by the table above; a run against a console that answers no analysis query ends its repositories `failed` and concludes `partial`. | |
| req-tenable-run-report-2 | No Identifier Masked | In Development | No scope key in a sealed report is a masked value; a test seals a run with an administrator envelope present and finds the console scope keyed `inventory` and no instance URL in the scopes. | |
| req-tenable-run-report-3 | Run Keyed By Its Job | In Development | The scan run's `run_id` is the collection job's entity id, and the previous run is the scan run of the series' previous good job. | |
| req-tenable-run-report-4 | No Run Status On The Node | In Development | The scan run declares no warnings, counters or scopes-read field; every warning and counter a run emits is a row of the `req-tenable-scanner-run` table and is in the sealed report. | |

### The Guarded Transport
----
RID: `req-tenable-transport`

Status: `In Development`

How requests leave the plugin. pyTenable's `TenableSC` is the client; every request it makes passes through a `requests.Session` subclass the plugin supplies, and that subclass decides what may be sent.

#### Implementation

The dependency is `pytenable==X.Y.Z` pinned exactly in `pyproject.toml` (a range is a defect), with no extra: the `pkcs12` and `all` extras pull in `cryptography`, whose wheels bundle their own OpenSSL (`req-tenable-fips`). `TenableSC(url=…, access_key=…, secret_key=…, ssl_verify=…, session=<guarded session>)` is the only construction. The guard is in `Session.send`, so remounting an adapter does not bypass it, and the client does not expose its session. `send` refuses before anything is sent: any URL outside the configured root; any redirect; any override of verification, client certificate or proxies; and any method-and-path pair not on the allowlist:

- `POST /rest/analysis`, whose body has `type: "vuln"` and no other type, and never `/rest/analysis/download`;
- `GET /rest/plugin` and `GET /rest/plugin/{id}`;
- `GET /rest/scanResult` (the list, with `fields`), and never `/rest/scanResult/{id}/download` in v0 (`req-tenable-nessus-download` is Backlog and would add it by a spec change);
- `GET /rest/acceptRiskRule` and `GET /rest/recastRiskRule` (the lists, with `fields`);
- the system and status reads pyTenable and the probe make (`GET /rest/system`, `GET /rest/status`, `GET /rest/repository`), each listed by name;
- for the administrator envelope only (`req-tenable-connection-11`): `GET /rest/organization`, and the scanner, passive-scanner and zone reads above; each operation names the roles that may send it, and `send` refuses one sent under another;
- the identity and freshness reads of the probe: `GET /rest/currentUser`, `GET /rest/currentOrganization`, `GET /rest/feed`;
- the inventory reads: `GET /rest/scanner`, `GET /rest/passivescanner`, `GET /rest/zone` (`req-tenable-scanners-zones`), `GET /rest/pluginFamily` (`req-tenable-plugin-family`), `GET /rest/asset` (`req-tenable-asset-lists`), and `GET /rest/scanResult/{id}` for the scanners that ran a scan (`req-tenable-scan-result`).

Every GET on the list that accepts `fields` pins one exact value, written in the allowlist beside its path, and `send` refuses a GET to that path whose `fields` parameter is absent or differs. `GET /rest/system`, `GET /rest/status` and `GET /rest/feed` take no `fields` parameter, and `send` refuses one sent to them. Any other parameter is refused unless the allowlist names it, as a pinned value or as a free digits-only value (paging offsets, scan-result times). Documented: `scanner` and `passivescanner` return `username`, `password`, `cert`, `accessKey` and `secretKey`, and `currentUser` returns `password` and `fingerprint`, when `fields` is omitted or broad; pinning keeps a code change from widening a read into secret fields. The pinned lists never name those fields. Every analysis body carries `acceptRiskStatus=all` in its filters: documented, a query with no `acceptRiskStatus` filter excludes accepted results, which would hide every accepted finding and make accepting a risk in Tenable look like a fix (ruled 2026-11-12, Q49a). The scan-result list is read with `timeCompareField=finishTime` so the window is on finish time (documented default: `createdTime`). Responses are bounded before parsing: a response larger than 64 MiB, JSON nested deeper than 64 levels, or a body containing `NaN` or `Infinity` is refused and recorded as not read, and each read has a total time ceiling beside the retry bound.

Analysis bodies are built by the collector and sent through the client's request method, not through pyTenable's `analysis.vulns()`: that helper adds an implicit `wasVuln=excludeWas` filter to every cumulative query, a filter Security Center accepts only from 6.2, which would make every read fail on 5.13 to 6.1. The collector adds `wasVuln=excludeWas` itself, and only when the probed version is 6.2 or later, so web-application findings stay out of v0 without breaking older instances.

Authentication is by API keys only (`X-APIKey: accessKey=…; secretKey=…`, Security Center 5.13 or later). pyTenable's session login is `POST /token`, which is not on the allowlist, so that path is unreachable; a Security Center older than 5.13 is not supported (`req-tenable-upstream-versions`). The allowlist is the plugin's one definition of "read", and a change to it is a spec change.

Retries are the plugin's, not pyTenable's: the client is built with `retries=0`, pyTenable's retry and error maps are emptied so it never sleeps on `Retry-After` itself, and its error hook is replaced so it never logs a response body. A refusal is a 401, or a 403 whose `error_code` is not `146`; Security Center answers 403 with `146` for an invalid parameter or filter, which is a bad request and is never recorded as "not visible to this credential". The error message Security Center returns is kept on the failure with both keys replaced and its length bounded, and is never part of a printed message.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-transport-1 | Allowlist At The Transport | In Development | Every request passes through one `send` that refuses any method-and-path pair not on the list; `POST /token`, `DELETE`, `PATCH`, an aliased method and a request from another module are each refused. | Negative tests for each; a source scan is only secondary. |
| req-tenable-transport-2 | Analysis Is Query-Only | In Development | A `POST /rest/analysis` with a body type other than `vuln` is refused, and `/rest/analysis/download` is never reachable. | |
| req-tenable-transport-3 | Bound To The Root | In Development | A request to any other host, port, scheme or path root is refused, and so is any redirect, before a second request. | The session holds the keys. |
| req-tenable-transport-4 | Bounded Retries | In Development | Retries are limited in count and total time and honour `Retry-After`; exhaustion is a recorded failure, never an empty result. | Ties to `req-tenable-states`. |
| req-tenable-transport-5 | Exact Pin, No Crypto Extra | In Development | `pyproject.toml` pins `pytenable` with `==` and names no extra; a test asserts both. | |
| req-tenable-transport-6 | Verification Cannot Be Overridden | In Development | A per-request `verify`, `cert` or `proxies` override is refused by `send`; the CA bundle is applied on the session by the plugin only. | Whether pyTenable honours a session-level `verify` is unobserved; a test settles it. |
| req-tenable-transport-7 | No Implicit Filters | In Development | Analysis bodies are built by the plugin; `wasVuln=excludeWas` is sent only to Security Center 6.2 or later, and a test asserts no pyTenable helper adds a filter the plugin did not set. | pyTenable issue 828. |
| req-tenable-transport-8 | Fields Pinned Per Read | In Development | Every allowlisted GET that accepts `fields` carries exactly its pinned value, and one that does not accept it carries none; a request without it, with another value or with an unlisted parameter is refused before it is sent; a test asserts no pinned list names `password`, `username`, `cert`, `accessKey`, `secretKey`, `fingerprint` or `encryptionPassword`. | Ruled 2026-11-12 (C15). |
| req-tenable-transport-9 | Accepted Results Always Read | In Development | Every analysis body carries `acceptRiskStatus=all`; a test fails a body without it. Whether the default excludes accepted results through the API is confirmed by the observation command. | Ruled 2026-11-12 (Q49a). Documented for the query UI. |
| req-tenable-transport-10 | Bounded Input | In Development | A response over the size ceiling, over the depth ceiling or carrying `NaN`/`Infinity` is refused and recorded as not read, never partly stored; a read past its time ceiling is a recorded failure. | Anchore's input limits. |
| req-tenable-transport-11 | Listed Tools And Filters Only | In Development | An analysis body whose query `tool` is not one of `vulndetails`, `sumid`, `sumip`, `listservices`, `listos`, `listsoftware`, or that carries a filter whose name is not one of `acceptRiskStatus`, `wasVuln`, `tapProbeUnknownFilter`, `ip` (an `ip` rule declared `server_side`, and the observation command's check of its CIDR, range and `!=` forms, `req-tenable-scope-10`), or one of the scope filters of `req-tenable-scope` (`repositoryIDs`, `pluginID`, `port`, `protocol`, `asset`, `severity`, `familyID`, `exploitAvailable`, `cveID`, `recastRiskStatus`, `lastSeen`), is refused before it is sent, and the refusal does not echo the name. A change that sends another tool or filter adds it to this list and to the transport's in the same change. | From the third AI review of PR 7 (Q71a). `tapProbeUnknownFilter` is the observation command's deliberately unknown name (req-tenable-observe). |

### Probe And Provenance
----
RID: `req-tenable-probe`

Status: `In Development`

Before reading data, the collector asks the instance what it is and which repositories its credential can see, and records the answer on the scan run, so a finding can be judged against the data behind it.

#### Implementation

Reads the system and status endpoints and the repository list (`req-tenable-transport`), each optional except the repository list the scope walk needs. It also reads `GET /rest/currentUser` (pinned to the user's id, role, organisation and group, never a name or contact detail), `GET /rest/currentOrganization` (the organisation's id and its zones, readable without admin) and `GET /rest/feed` (the plugin feed's update times; an active or passive feed older than the envelope's `feed_stale_days`, or one Security Center itself flags stale, records `FEED_STALE`). The credential's identity and the set of repositories it can see are recorded on the run; when either differs from the previous run's, nothing resolves by absence in that run (`req-tenable-states`). A Security Center managed by Tenable Director, or a Tenable Enclave Security deployment, whose identity reads take another shape (documented: `/mgmt/*` and `/tes/*`), is detected by the probe and the run ends before any data read, recorded as unsupported in v0. Recorded on the scan run: the base URL host, the reported Security Center version, the repositories (id, name, `dataFormat`) and the verdict of `req-tenable-upstream-versions`, each `null` when the instance did not answer. An unreadable version is `null` and never a pass. Each repository becomes a node (`req-tenable-repository`). Repositories whose `dataFormat` is `IPv4`, `IPv6`, `agent` or `universal` are read; `mobile` repositories are not read in v0 and are listed as not read with that reason. A repository with any other `dataFormat` is recorded as read-with-unknown-format and its results are not stored (`req-tenable-probe-6`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-probe-1 | Probe Before Data | In Development | The probe completes before any finding is read, and its results are on the scan run. | |
| req-tenable-probe-2 | A Refused Probe Is Null | In Development | An optional probe read the instance refuses leaves its field `null` and the run continues. | |
| req-tenable-probe-3 | Repository List Is Required | In Development | A run that cannot read the repository list ends before any scope is read, recorded as an error. | |
| req-tenable-probe-4 | Credential Identity Recorded | In Development | The run records the credential's user id, role, organisation id and group id and the repositories it can see, and never a user name or contact detail. The view is kept on the console node per run configuration (`credential_views`), and a change from that configuration's last view is identity drift (`req-tenable-scanner-run-7`): the run resolves nothing by absence, withdraws nothing and ends partial, and the next run compares with this one (owner ruling ID5, 2026-12-07). | Ruled 2026-11-12 (Q49c). An admin narrowing the group would otherwise look like a fix. |
| req-tenable-probe-5 | Feed Freshness | In Development | The plugin feed's update times are recorded on the run, and a feed older than the configured threshold records `FEED_STALE`; a feed read refused is `null`, never fresh. | Anchore's `FEED_STALE`. |
| req-tenable-probe-6 | Unknown Data Format | In Development | A repository whose `dataFormat` is not `IPv4`, `IPv6`, `agent`, `universal` or `mobile` is recorded as read-with-unknown-format; its results are not stored and nothing in it resolves. | Separate from unkeyable entries (`req-tenable-findings-3`). |
| req-tenable-probe-7 | Unsupported Deployments Refused | Proposed | A Director-managed or Enclave Security deployment detected by the probe ends the run before any data read, recorded as unsupported. | v0 targets a plain Security Center. Not built: no documented signal in the probe's reads tells such a deployment apart, so detection waits on a recording from one (observation ledger `director-detection`). |

### Supported Upstream Versions
----
RID: `req-tenable-upstream-versions`

Status: `In Development`

Which upstream versions this plugin is known to work with, and on what evidence, as a committed data file. The manifest has no field for this (it rejects unknown keys, and its only compatibility field is `requires_tap`), so the plugin carries it; a core manifest field is a separate proposal, and this file is shaped so it can move there unchanged.

#### Implementation

`tap_plugin/tenable/compat/upstream.json`, with a JSON Schema and a `description` on the top level and every entry. Each entry has `product` (`tenable_security_center`, `pytenable`), `supported` (a bounded version specifier, never open-ended), `evidence` (`documented`, `designed` or `observed`), `note`, and for `observed` the date and the recorded response it rests on. The seed entries are Security Center `>=5.13,<N` with evidence `documented` (API keys need 5.13, per pyTenable's own version check and Tenable's API-key page; the upper bound is the highest version the documentation describes) and `pytenable` at the exact pinned version. After the probe reads the instance version, the collector records one verdict on the scan run:

- **observed**: inside a range whose evidence is `observed`;
- **documented-only**: inside a range whose evidence is `documented` or `designed`, never seen;
- **outside**: above or between ranges, or below the soft bound; a warning, and the run continues, because every response is still validated (`req-tenable-response-contract`);
- **unreadable**: no version obtained; recorded as such and never a pass.

A version below the hard floor (no API-key authentication, so the credential cannot work at all) is an error that ends the run. The README table and any version text in this spec are generated from the file, never hand-copied.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-upstream-versions-1 | Data, Schema-Validated | In Development | The file validates against its schema, every entry has a `description`, and a specifier with no upper bound is rejected. | Grafana's open-ended range failed on a newer release. |
| req-tenable-upstream-versions-2 | Evidence Cannot Be Claimed | In Development | An entry with evidence `observed` names a date and a recorded response; a test rejects one that does not. | We are blind; nothing starts observed. |
| req-tenable-upstream-versions-3 | Four-State Verdict | In Development | The scan run carries exactly one of observed, documented-only, outside, unreadable. | Three states, never two. |
| req-tenable-upstream-versions-4 | Warn, Do Not Refuse | In Development | An outside version is a recorded warning and the run continues; only a version below the hard floor is an error. | |
| req-tenable-upstream-versions-5 | Derived Once | In Development | The README table is generated from the file, and a test fails when they differ. | |

### Response Contract
----
RID: `req-tenable-response-contract`

Status: `In Development`

Security Center publishes no contract file, so there is no extract to generate and no vendor file to drift against. In its place, schemas written by hand from the documented examples, and a rule that no response becomes a node without passing them.

#### Implementation

`tap_plugin/tenable/contract/analysis.schema.json` and `plugin.schema.json`, with a `description` on the top level and every entry. They describe the documented envelope (`type`, `response.results`, `totalRecords`, `returnedRecords`, `error_code`, `error_msg`) and the documented finding and plugin fields. Most scalar values are JSON strings, including ports and epoch timestamps, and the schemas say so. A field the schemas do not name is tolerated and not stored; a missing required key field fails that repository's scope (`req-tenable-findings-3`). Paging does not trust `totalRecords`, which pyTenable notes is not always returned: a page shorter than the requested size ends the walk, a page equal to the cap is recorded as possibly truncated, and the record ceiling of `req-tenable-scope` is a recorded stop. Recorded responses from a real instance, once they exist, are committed (trimmed and reviewed) beside the schemas as fixtures and replace the assumed shapes.

The schemas tolerate the documented changes across the supported range (Tenable's release notes):

| Version | Change the schemas tolerate |
| --- | --- |
| 5.13 | `uniqueness` renamed `hostUniqueness`; read either |
| 5.14 | both `uniqueness` and `hostUniqueness` returned; `hostUniqueness` wins |
| 5.21 | `uuid` and `type` added inside nested repository, plugin, user and organization objects; never required below 5.21 |
| 5.22 | `/system` `version` shown only when authenticated |
| 6.0 | `repository.dataFormat` added inside scan and scan-result objects |
| 6.7 | every repository behaves as universal, so `hostUniqueness` becomes `repositoryID,hostUUID` and `vulnUniqueness` becomes `repositoryID,vulnUUID` (`req-tenable-states-8`) |
| 6.8 | `vpr2Score` added |
| 6.9 | licence fields leave `/system` |

Four request shapes disagree between Tenable's documentation and pyTenable, and the collector trusts neither until the observation command has settled each on the instance: where analysis paging offsets go (request root in the documentation, inside `query` in pyTenable); whether `wasVuln` is a root parameter (documentation, which says the default includes web-application results) or a filter (pyTenable, valid from 6.2); the `lastSeen` value format (`<minDaysBack>:<maxDaysBack>` in the documentation, epoch ranges in Elastic's integration); and the paging flag for `/hosts` (not read in v0). The documented form is built first and the observed one replaces it.

Values are stored on Tenable-owned nodes as returned. Times stay as returned too: core's event-time spine reads them through this plugin's reader, which converts nothing in the stored field (`req-tenable-event-time`). The one conversion this plugin makes is when it writes or links a shared `computing_core` fact (`req-tenable-shared-facts`): the port becomes the integer `port_number` and the protocol the lower-case `transport` that `computing_core` keys by, and an address is written in canonical form; the value as returned stays on Tenable's own node beside it.

**No length is assumed for what Tenable returns.** Tenable's API documentation gives no maximum length for any field it returns (Plugin, Analysis, Repository, Scan Result, Asset, Scanner, Scan Zone and Accept Risk Rule pages, read 2026-12-03), so every Tenable-owned column holding a value as returned is unbounded text. Two runs taught this: a plugin name past 255 characters (issue 08, v0.2.1) and past 512 (job 44, 2026-12-03, v0.3.3) each refused a whole batch. The only columns that keep a length are the ones this plugin derives (`instance_key`, the sha256 keys, states and enumerations). The key columns that hold a Security Center id, port or protocol as returned (the inventory ids, the plugin's `plugin_id`, a result's `repository_id`, `plugin_id`, `port` and `protocol`, and the program's `transport` and `port_number`) are unbounded text, because Security Center documents no length for any of them (owner ruling 2026-12-05, Q94); so are the host facts a host key hashes (`ip`, `dns_name`, `host_uuid`, `agent_uuid`, Q90b). Every one stays indexed. The one limit left on them is the index: PostgreSQL's btree refuses an entry over 2704 bytes, so a value is cut only past a length every tenable index over it can hold. The lengths are pinned, so a value always cuts the same way from release to release: `identity.KEY_MAX`, 194 characters, for the ids, ports and protocols (the observed program's natural-key index holds two beside the 1024-character instance key and the 64-character host key: (2704 − 64 − 1024 − 64) / (4 × 2)), and `identity.HOST_FACT_MAX`, 660 characters, for the indexed host facts, each alone in its index ((2704 − 64) / 4), so no valid DNS name (at most 253 octets) is ever cut. Unindexed host facts are never cut. The instance key is the envelope's `instance_name`, at most 256 characters (`identity.INSTANCE_NAME_MAX`), so at most the 1024 bytes the budgets hold for it at four bytes a character (tenable-tap#53). A test holds both lengths to every tenable index and unique constraint at four bytes a character, and another inserts values at both lengths into PostgreSQL; a schema change that breaks either must move a constant, and rekey, on purpose. Each schema caps these fields at the same lengths, so a write that does not come through the collector is refused cleanly instead of failing in the index. One length for every id, port and protocol keeps a value cut the same way in every type that holds it. A key value past it is never refused and never cut plainly: it is stored as its head, `~` and the first 16 hex of the sha256 of the whole value, so the same value always cuts the same way and two honest values sharing a head stay two keys (owner ruling 2026-12-03, Q90a). The field is named in the node's `truncated_fields`, and the run warns `KEY_VALUE_CUT` once per value with the entity type, field, stored value and full length, so the cut can be traced to the record Security Center returned.

**Another plugin's columns.** Some values go into columns another plugin owns and bounds: `computing_core`'s package `name` and `version`, and `compliance_core`'s vulnerability `vuln_id` and `cvss_vector` and neutral finding `name`. Their lengths are read from the owning model at run time, never restated here. A value too long for one is never sent, because the batch would be refused, and never dropped quietly (owner ruling 2026-12-04, Q91a). A key or fact is skipped: a too-long package name or version gives no package and no edge, a too-long CVE id gives no record, no edge and no neutral finding, and a too-long vector leaves the record's vector empty while the score is still written. The neutral finding's display name, which is no one's key, is cut to the column. Each such value is recorded once, and the run warns `FOREIGN_VALUE_TOO_LONG` with the entity type, field, full length, the column's length, whether it was skipped or cut, and the head of the value's sha256 so it can be found in Security Center's record; `foreign_values_too_long` counts them.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-response-contract-1 | Validate Before Write | In Development | Every analysis and plugin response is validated before any node is written; a required scope that fails is an error and an optional one is recorded as not read. | |
| req-tenable-response-contract-2 | Strings Stay Strings | Proposed | Values documented as strings are stored on Tenable-owned nodes as strings and never coerced; the only conversion is the one stated for shared facts, and the raw value stays beside it. A test writes port `"443"` and protocol `"TCP"` and finds them unchanged on the finding and as `443`/`tcp` on the shared port. | A coercion would be interpretation. |
| req-tenable-response-contract-3 | Paging Does Not Trust The Total | In Development | The walk ends on a short page, never on `totalRecords` alone, and a full-cap page at the ceiling is recorded as possibly truncated. | |
| req-tenable-response-contract-4 | No Network In The Suite | Proposed | The plugin's tests open no socket; the client is exercised against fixtures. | The `ci` record excludes network access. |
| req-tenable-response-contract-5 | Documented, Not Observed | Proposed | The schemas and fixtures carry a provenance note stating they derive from documented examples, until replaced by recordings. | |
| req-tenable-response-contract-6 | Version Drift Tolerated | Proposed | A fixture per row of the version table validates: a 5.13 response with `uniqueness` only, one with nested objects lacking `uuid`, one without `vpr2Score`. | Documented changes; no instance observed. |
| req-tenable-response-contract-7 | Disputed Shapes Settled By Observation | Proposed | The paging offset placement, `wasVuln` form, `lastSeen` format and `/hosts` paging flag are each listed as open in the observation command's assumptions ledger until a recording settles them. | Documentation and pyTenable disagree. |
| req-tenable-response-contract-9 | Too Long For Another Plugin Is Warned | In Development | A value longer than another plugin's column, measured against that plugin's model at run time, is skipped (a key or fact) or cut (a display name), never sent whole and never dropped quietly; the run warns `FOREIGN_VALUE_TOO_LONG` once per value and counts `foreign_values_too_long`. Tests cover a CVE id, a CVSS vector and a package name past their columns. | Ruled 2026-12-04 (Q91a). |
| req-tenable-response-contract-8 | No Assumed Lengths | In Development | Every column holding a value as returned is unbounded, the key columns included (Q94); a key value past its pinned index-safe length (`identity.KEY_MAX`, `identity.HOST_FACT_MAX`) is stored as its head, `~` and 16 hex of its digest, named in `truncated_fields`, warned `KEY_VALUE_CUT` and counted in `key_values_cut`, and the batch is not refused. | Tenable documents no lengths (2026-12-03). |

### Three States And Resolution
----
RID: `req-tenable-states`

Status: `In Development`

How the collector records absence. Every place absence can occur has three outcomes, and the plugin keeps them apart.

#### Implementation

A repository the credential cannot read, a call that failed after its retries, a page that failed validation and a scope the filter made incomplete are each recorded as *not read* on the scan run with the reason, never as zero findings. A field nothing observed is `null`; an observed-empty list is `[]`; an observed empty string stays `""`. The unit of reading, and so of resolution, is one repository: each is read with its own query, so "read successfully" has a precise meaning. A finding or compliance result resolves in one of two ways, and records which. Primarily, when Tenable's own patched view reports it mitigated (`req-tenable-mitigation`): Tenable counts a result mitigated only when its host, plugin and port were in a scan's scope and absent from the result, and a local check only when authentication succeeded, which is a better test than ours. As a fallback, when its repository was read successfully by the same instance in a run whose filter put it in scope, it no longer appears in the cumulative view, and the patched view of the same repository was also read successfully; a repository not read keeps whatever it had (`req-tenable-scope`). Nothing is deleted: a result no longer reported is `resolved`, and a returning one is reopened. Three more rules keep disappearance from looking like a fix (ruled 2026-11-12, Q49 and Q50):

- **Aged out.** Each repository keeps data only for its lifetimes (`activeVulnsLifetime`, `passiveVulnsLifetime`, `complianceVulnsLifetime`, `mitigatedVulnsLifetime`, documented), which the repository node stores. A result that would resolve by absence but whose `last_seen` is older than now minus its applicable lifetime resolves with `resolution_source: aged_out`, never `not_reported`: Tenable dropped it, nobody showed it fixed.
- **The credential's view changed.** A run in which the credential's role, organisation, group or visible repositories differ from the view its run configuration last recorded on the console node resolves nothing by absence and ends partial (`req-tenable-probe-4`, `req-tenable-scanner-run-7`).
- **Identity changed.** A repository whose `hostUniqueness` list changed resolves nothing by absence in that run (`req-tenable-findings-12`). On the first clean run after the change, the findings and compliance results still stored under the old list resolve with `resolution_source: identity_changed`, because the new keys now carry them. Documented: from Security Center 6.7 every repository behaves as universal, so every IPv4 repository changes its list once on upgrade.

Non-result records carry `state` too. Accept-risk and recast-risk rules, repositories, scanners, scan zones and asset lists are `current` while a successful read reports them and become `withdrawn` when a successful, complete read of their list no longer does; a withdrawn rule is not an assertion a consumer may rely on. Observed hosts and observed programs carry no `state`: like Anchore's runtime nodes, they keep only when they were last seen, which is core's `last_observed_batch_id` on their entity. Scan results outside the window are never withdrawn, because the window is a filter, not a statement that the scan is gone. The plugin node carries no `state`, because Tenable plugins are metadata and not assertions.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-states-1 | Not Read Is Not Clean | In Development | A repository not read in a run produces no resolved findings and is listed as not read on the run. | |
| req-tenable-states-2 | Null Is Unobserved | Proposed | A field the response did not carry is `null`, never `""`, `0` or `false`. | |
| req-tenable-states-3 | Resolve Only What Was Read | In Development | A result resolves only when Tenable's patched view reports it mitigated, or when its repository's cumulative and patched views were both read successfully by the same instance in a run whose scope included it and it is no longer reported; `resolution_source` records `tenable_mitigated`, `not_reported`, `aged_out` or `identity_changed`. | Tenable's record first, ours as fallback. |
| req-tenable-states-4 | Truncation Blocks Resolution | In Development | A repository read that ended at the record ceiling or on a validation failure resolves nothing. | |
| req-tenable-states-5 | Nothing Is Deleted | In Development | A finding no longer reported is rewritten as `resolved`, with every other field as it was; a returning one is reopened. | |
| req-tenable-states-6 | Aged Out Is Not Fixed | In Development | A result absent from both views whose `last_seen` is older than its repository's applicable lifetime resolves as `aged_out`, never `not_reported`; a test covers one just inside and one just outside the lifetime. | Ruled 2026-11-12 (Q49b). |
| req-tenable-states-7 | Withdrawn Statements | Proposed | A risk rule, repository, scanner, scan zone or asset list a successful complete read no longer reports becomes `withdrawn`, and one that returns becomes `current`; a failed or partial read withdraws nothing. Observed hosts and programs carry no `state`. | Ruled 2026-11-12 (Q49d). Anchore's `withdrawn`. |
| req-tenable-states-8 | Identity Change Resolves The Old Keys | In Development | After a repository's `hostUniqueness` list changes, the change run resolves nothing by absence there, and the next clean run resolves every result still stored under the old list with `identity_changed`; a test simulates the 6.7 switch from `repositoryID,ip,dnsName` to `repositoryID,hostUUID`. | Ruled 2026-11-12 (Q50a). |

### Scope Filters
----
RID: `req-tenable-scope`

Status: `In Development`

Down-selecting what a run gathers. A filter changes what "read" means, so it can never turn "filtered out" into "fixed": every run records the exact filter it applied, and the options are divided into scope filters, which resolution can reason about, and window filters, which it cannot.

#### Implementation

The `scope` object of the run configuration's settings (`req-tenable-run-configuration`). Every option is applied server-side in the analysis `query.filters`, so a narrow filter bounds the read as well as the stored data. The kind column is what resolution may rely on. A **scope** filter names a component of the finding's key (repository, plugin, port, protocol), which cannot change without being a different finding, so a stored finding can be tested against it without error. A **non-resolving** filter narrows the read but names either a fact the finding does not store (asset-list membership lives in Security Center, and a `patched` read is a different set from the current one) or a mutable attribute (severity, exploit availability, risk status, CVE, plugin family): upstream can change such a value while the key stays the same, so a finding that dropped out of the filter would be compared with its stale stored value and wrongly marked resolved. A **window** filter excludes findings that are still open. The filter names and value formats are documented only and are probed by the observation command (a bad filter name returns the valid list, per pyTenable).

| Option | Security Center filter | Kind |
| --- | --- | --- |
| `repository_ids` | `repositoryIDs` | scope |
| `asset_ids` | `asset` | non-resolving |
| `min_severity` | `severity` (0 informational to 4 critical); unset by default, so informational results are collected | non-resolving |
| `plugin_ids` | `pluginID` | scope |
| `plugin_families` | `familyID` | non-resolving |
| `exclude_plugin_ids` | not confirmed; client-side unless Security Center supports exclusion | scope |
| `hosts` | a host selector applied by the collector to each record after the read; an `ip` rule declared `server_side` is also sent as `ip` with `=` (`req-tenable-scope-10`) | scope, only for findings whose host key holds every field it selects on |
| `exclude_hosts` | the same rules, leaving out a host that satisfies any one, applied by the collector after the read; an `ip` rule declared `server_side` is also sent as `ip` with `!=` | scope, only for findings whose host key holds every field it names |
| a `host_group` rule in either list | none: resolved from the grid at run start to the observed hosts that track a group member (`req-tenable-scope-12`) | scope for every finding: it matches on `host_key` |
| `ports`, `protocols` | `port`, `protocol` | scope |
| `exploit_available` | `exploitAvailable` | non-resolving |
| `has_cve` | `cveID` | non-resolving |
| `recast_risk_status` | `recastRiskStatus` (`recast` or `notRecast`); `acceptRiskStatus` is not an option, because every query carries `acceptRiskStatus=all` (`req-tenable-transport-9`) | non-resolving |
| `last_seen_within` | `lastSeen` | **window** |
| `max_records` | a ceiling per repository | safety |

Every run reads both the cumulative and the patched view of each repository with the same filter (`req-tenable-mitigation`), so `source` is not an option. A scope filter is checked against the key components the finding stores (repository, plugin, port, protocol), so the collector knows whether a stored finding was in scope and resolves only those. A filtered run that uses a mutable-attribute filter adds and updates findings but resolves none; the way to resolve is a run without such a filter, which an operator can schedule less often. A run that applies a window filter or a non-resolving filter is **incremental**, is recorded as such with the filter that made it so, and resolves nothing; only a run with scope filters alone, or none, resolves. Fail closed: a filter whose kind is not stated in this table is treated as non-resolving. An unknown option, an invalid value or a filter Security Center rejects refuses the run before any read and never widens it to everything. Saved Security Center queries (`query_id`) are not supported: their contents are not visible to the plugin, so it could not record the scope or say what is safe to resolve.

The mapping lives in `tap_plugin/tenable/scope.py` as a table: each option's filter name, operator, value encoder, kind, and whether its value format is documented or assumed. Lists of ids are sent comma-separated. `min_severity` sends every level from it up to 4. `protocols` names are sent as IP protocol numbers (`tcp` 6, `udp` 17, `icmp` 1). `asset_ids` takes one asset list per run, sent as `{"id": …}` with the `~` operator (assumed). `has_cve` supports only `true`, sent as `cveID=*` (assumed). `exclude_plugin_ids` is applied to records after the read, because server-side exclusion is not documented.

**Host selector.** `hosts` reloads chosen hosts and their findings: a list of rules, each `{field, match, values}`, every rule must hold and any value satisfies a rule. Fields are the host fields every result carries, as stored: `ip` (match `exact`, `cidr` or `range` as `low-high`, comparing addresses), `dns_name`, `netbios_name`, `mac_address`, `operating_system` (`exact` or `wildcard`, where `*` is any run of characters, `?` one character and everything else, brackets included, is literal; ignoring case), `host_uuid` and `agent_uuid` (`exact`, ignoring case). A host without the field never satisfies the rule. The collector applies it to each record after the read and before anything is keyed into the batch, so results on other hosts are read but neither written nor resolved. It is applied client-side on purpose: resolution relies on the selector meaning exactly what the stored finding can be tested against, and Security Center's own filter forms are documented, not observed; a server-side `ip` filter narrows the read, never replaces the client-side test.

**Narrowing the read by address.** Every `ip` rule declares `server_side`, `true` or `false`, with no default (owner ruling 155a, 2026-12-15, on TENABLE-6: a pull scoped to one network read the whole repository). A rule declared `true` is also sent as Security Center's `ip` filter, its values comma-joined as written (an address, a CIDR block, or a range as `low-high`), with `=` from `hosts` and `!=` from `exclude_hosts`, on both the cumulative and the patched read. Tenable's API reference (`security-center/api/Query.htm`) documents `ip` with `=` and `!=` and a comma-separated list of addresses; its user guide's Address filter documents ranges and CIDR blocks; the observation command checks the CIDR, range and `!=` forms on the instance (`ip-filter-cidr`, `ip-filter-range`, `ip-filter-not`). One `ip` filter goes in a query, because the documentation does not say how two combine: the first `hosts` rule declared `true`, else the first `exclude_hosts` rule declared `true`. Either reads a superset of what the rules keep, so the client-side test still decides every record, and resolution is unchanged (tenable Q93). The scan run's `applied_filter` records the filter sent and, under `server_side`, every host rule's disposition (`sent`, `server_side false`, `no server-side filter for this field`, or `one ip filter per query`); a rule declared `true` that was not sent is warned on the run as `SCOPE_IP_RULE_NOT_SENT`, naming the option and the rule's position, never a value. A stored finding is in scope only when every field the rules select on is part of its host key (its `host_uniqueness`): an `ip` rule covers findings in an ip-keyed repository, but in a repository keyed by `hostUUID` the address can move while the host keeps its key, so those findings were not tested by the read and keep what they had. `operating_system` is in no host key, so a rule on it never resolves anything. Hosts by cloud account: Security Center stores no account field, so a run reaches an AWS account's hosts through a Security Center dynamic asset list whose rule matches the AWS instance-metadata plugin's output, applied with `asset_ids` (non-resolving), or later by selecting from the grid (`req-tenable-scope-from-grid`). Ruled 2026-12-04 (tenable Q92). The scan run records which formats were assumed, and the observation command reports whether Security Center accepted them.

**Excluding hosts.** `exclude_hosts` takes the same rules, fields and matches as `hosts` and leaves out a host that satisfies **any one** of its rules: alone it reads everything except those hosts, and with `hosts` a host is kept when it satisfies every `hosts` rule and no `exclude_hosts` rule. It is a separate list, not a per-rule flag, so every version-2 configuration stays valid (owner ruling 2026-12-11, TENABLE-1 A1). It is applied after the read like `hosts`, so an excluded host is read and not written. A stored finding is covered only when every field the exclusion names is part of its host key and its stored values satisfy no exclude rule: an excluded ip-keyed host's DNS name can change while it keeps its key, so a DNS-name exclusion tests nothing in an ip-keyed repository, and those findings keep what they had. **What the scope dropped** is on the run report as the `tenable.scope_dropped` block, counts only (owner ruling C1): per configured host rule, in order with `hosts` first, the distinct hosts and the result records it left out, with a rule that left out nothing listed at zero; the distinct hosts and records in total; and the records `exclude_plugin_ids` left out, counted before the host rules so no record is counted twice. A host is counted against one rule, the first `hosts` rule it fails or else the first `exclude_hosts` rule it satisfies. No host key or value is recorded.

**Host groups.** A rule in `hosts` or `exclude_hosts` may name `computing_core` host groups instead of values: `{"field": "host_group", "match": "member", "groups": [{"host_group_type": "...", "stable_id": "..."}]}`, where each group is named by its key exactly as the grid holds it (tenable names no group type, so the rule is cloud-agnostic). A host satisfies it when it is an observed host that tracks a member of any named group, by host identity rather than address (owner ruling Q63, 2026-12-12): the member is a `computing_core__host`, and an observed host tracks it when its current 90191 result in this read proves that host's EC2 instance id (`req-tenable-observed-host-2`). A stored `TRACKS_HOST__tenable` edge never admits a host: an excluded host's newer proof is not written, so a stored link can be stale, and trusting it would let a member through on a later run (AI review on #65). It only strengthens an exclusion: on `exclude_hosts`, a host this read does not place whose stored link names a member is also left out, so a member absent from the read keeps its stored findings rather than having them resolved by absence. The run resolves the rule at its start: every named group is read from the grid with its live members (hosts with a live `MEMBER_OF_HOST_GROUP__computing_core` edge to it), and a group the grid does not hold live refuses the run before any read, naming the rule and the group's position, never its key (ruling B1). After the read and before any result is written, the rule becomes the set of this console's observed-host keys that track a member, and from then on it matches on `host_key`. That is every result's own key, so the rule is a scope filter for every stored finding, and a member's stored findings resolve by absence like any other's (ruling B3, simplified by host identity). A member no observed host on this console tracks is unlinked, and is reported according to the list the rule is in (ruling B2, refined by Q66 on 2026-12-12):
- in `hosts`, the run warns `SCOPE_GROUP_MEMBER_UNLINKED` and counts it;
- in `exclude_hosts`, the run is refused, writing nothing, when the read also holds a host whose EC2 instance id is unproven (no single id proven by a 90191 or 90427 result in this read), because that host could be the member under another identity; otherwise it warns and counts. A member with no host in the read has no records to leak. While such a member is unlinked, the exclusion resolves stored findings by absence only on hosts this read proves: a stored host the read does not prove, such as a historical host never linked or one absent from the read, could be that member, so its findings keep what they had (follow-up to #65, AI review round 4).
A `host_group` rule with `exclude_plugin_ids` naming 90191 or 90427 is refused before any read, because the rule could not see the proofs. The run report's `tenable.scope_dropped` block (version 2) gains `groups`, one entry per group rule, as counts only (ruling C1): its members, the observed hosts linked to them, the members unlinked, and the hosts in the read with no proven instance id.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-scope-1 | Filter In The Configuration | In Development | The filter is read only from the run's pinned configuration revision, the one its collection job records, and never from the envelope or any other node. | Owner ruling 2026-11-27: run settings are the configuration's. |
| req-tenable-scope-2 | Filter Recorded On The Run | In Development | The scan run records the canonical filter exactly as applied and whether the run was incremental. | |
| req-tenable-scope-3 | Window And Non-Resolving Never Infer | In Development | A run using `last_seen_within`, `asset_ids`, `min_severity`, `exploit_available`, `has_cve`, `recast_risk_status` or `plugin_families` resolves no result by absence (`not_reported`), and is recorded as incremental with the filter responsible; Tenable's own mitigation statements still apply (`req-tenable-mitigation-5`). | A filter of unknown kind is non-resolving. |
| req-tenable-scope-4 | Scope Resolves Only In Scope | In Development | With scope filters alone, a finding resolves only if its stored key components satisfy every filter; a filter over a mutable attribute or an unstored fact cannot be a scope filter. | A finding outside the filter keeps what it had. |
| req-tenable-scope-5 | Invalid Filter Refuses | In Development | An unknown option, a bad value or a rejected filter ends the run before any read; it never falls back to an unfiltered read. | |
| req-tenable-scope-6 | Ceiling Is A Recorded Stop | In Development | Reaching `max_records` records the repository as possibly truncated and resolves nothing in it. | Ties to `req-tenable-states-4`. |
| req-tenable-scope-7 | No Saved Queries | In Development | A `query_id` option is refused as unsupported. | The scope would be invisible. |
| req-tenable-scope-8 | Host Selector | In Development | With `hosts` set, only results on hosts that satisfy every rule are written; the rules are recorded on the scan run under `client_side`, a rule a field cannot take is refused by the settings schema, and a value that cannot be applied (a bad address, network or range) refuses the run before any read without echoing the value. | Ruled 2026-12-04 (Q92a). |
| req-tenable-scope-9 | Host Selector Resolves Only On Host-Key Fields | In Development | A stored finding is covered by `hosts` only when every selected field is part of its host key and its stored values satisfy the rules; a finding outside that is not resolved by the run's absence. A test reloads one ip-keyed host and resolves only its finding, and a test with a `hostUUID`-keyed host resolves nothing. | The `req-tenable-scope-4` test, applied per finding. |
| req-tenable-scope-10 | Server-Side Ip Narrowing By Declaration | Implemented | Every `ip` rule in `hosts` or `exclude_hosts` declares `server_side`, and one that does not is refused before any read, naming the option and rule and never a value; no other field takes it. The first `hosts` rule declared `true` is sent as `ip` with `=` and its values comma-joined, else the first `exclude_hosts` rule declared `true` as `ip` with `!=`, on every finding read; one `ip` filter per query. The client-side test stays the authority for what is written and resolved. The scan run records each host rule's disposition, and each rule declared `true` but not sent warns `SCOPE_IP_RULE_NOT_SENT`. The observation command checks the CIDR, range, multi-value list and `!=` forms with observed addresses and never prints them (`req-tenable-observe`, tenable-tap#95). Tests cover each form and operator, the one-filter rule, a declaration missing or not boolean, a run's reads carrying the filter, and a console that ignores the filter still writing only the selected hosts. | TENABLE-6. Ruled 2026-12-04 (tenable Q93: yes after an observed run) and 2026-12-15 (155a: the operator declares it per configuration, required whenever an `ip` rule exists; 155b: build, including the `!=` check). Implemented, and the merge, waited on the field run A70 settling all four of `ip-filter-cidr`, `ip-filter-range`, `ip-filter-list` and `ip-filter-not`; A70 (2026-12-15, on 0.3.21) returned all four settled; the `!=` check requires the filtered total to equal the unfiltered total less the excluded addresses', and every other result back when one page holds them all (AI review on #94, #95). |
| req-tenable-scope-11 | Excluding Hosts | In Development | With `exclude_hosts` set, results on a host that satisfies any one of its rules are not written, alone or with `hosts`; the rules are recorded on the scan run under `client_side`, take the same fields and matches as `hosts`, and a value that cannot be applied refuses the run before any read, naming `scope.exclude_hosts` and never the value. A stored finding is covered only when every field the exclusion names is part of its host key and its stored values satisfy no exclude rule. A test excludes one ip-keyed host and resolves only the host it did not exclude, leaving a hostUUID-keyed host as it was. | tenable-tap#61 (TENABLE-1), owner ruling 2026-12-11 (A1). |
| req-tenable-scope-12 | Host Groups By Host Identity | In Development | A `hosts` or `exclude_hosts` rule may name `computing_core` host groups (`field` `host_group`, `match` `member`, `groups` of `host_group_type` and `stable_id`). A host satisfies it when it tracks a live member of a named group: by the EC2 instance id its current 90191 result proves in this read; a stored `TRACKS_HOST__tenable` edge never admits a host, since an excluded host's newer proof is not written, and on `exclude_hosts` it also leaves out a host the read does not place, so an absent member's stored findings are kept. A named group the grid does not hold live refuses the run before any read, naming the rule and group position, never the key. The rule then matches on `host_key`, so it covers every stored finding. An unlinked member warns `SCOPE_GROUP_MEMBER_UNLINKED` and is counted, except in `exclude_hosts` when the read holds a host with no proven instance id, which refuses the run and writes nothing. While an `exclude_hosts` group rule has an unlinked member, only hosts this read proves may resolve stored findings by absence. `exclude_plugin_ids` naming 90191 or 90427 beside a group rule is refused. The report's `tenable.scope_dropped` block, version 2, counts each group rule's members, linked hosts, unlinked members and unproven hosts. Tests cover exclude and include, a host whose proof is not in the read being unproven even with a stored link, an absent member's stored findings kept on exclude, a missing group, a retired group, a group of another type with the same id, a retired member, both outcomes of an unlinked member on exclude, a never-linked historical host's findings kept while a member is unlinked, and include's warning. | tenable-tap#61 (TENABLE-1 part b); owner rulings B1-B3 (Q57, 2026-12-11), Q63 (host identity through tenable-tap#60) and Q66 "refine" (2026-12-12). The proofs come from a parser whose fixture is not yet observed (`req-tenable-observed-host-2`). |
| req-tenable-scope-13 | What The Scope Dropped | In Development | Every run's report carries the `tenable.scope_dropped` block: per configured host rule its distinct hosts and records left out (zero when none), the totals, and the records `exclude_plugin_ids` left out; counts only, no host key or value; each host counted against one rule. A run with no host rules reports empty rules and zeros. | tenable-tap#61 (TENABLE-1), owner ruling 2026-12-11 (C1). |

### Security Center And Scan Run
----
RID: `req-tenable-scanner-run`

Status: `In Development`

The record of which instance was read and what each collection did.

#### Implementation

- `tenable_security_center` (`tenable.area: run`): one per Security Center instance (the console; the scan engines it manages are `tenable_scanner`, `req-tenable-scanners-zones`), with `instance_key` the envelope's `instance_name` (tenable-tap#53). `api_root` records where it was last reached: the canonical root of `base_url` (lower-cased scheme and host, the port, the path as configured). `install_uuid` records the `uuid` `GET /rest/system` returned: the API page shows the field without defining it, and Tenable's licensing guide names an install UUID per installation, but no page ties the two or says the value survives a reinstall or restore, so it is never keyed on (searched 2026-12-06, IR6). It is confirmed with core each run (`ctx.confirm_instance`), which refuses a changed one until an operator acknowledges it (owner ruling ID6, 2026-12-07); the node keeps the last one reported as a record only. `credential_views` keeps each run configuration's last credential view, the drift baseline (ID5). `platform` is `security_center` (`vulnerability_management` is reserved for `req-tenable-cloud`). The reported version and the configuration's `network_name` are facts on the Security Center node, not part of its key; repositories are their own nodes (`req-tenable-repository`). Facts the probe needs from the previous run are added with the collector, which names them (ruled 2026-11-12, Q47b).
- `tenable_scan_run` (`tenable.area: run`): one per collection, keyed `(instance_key, run_id)` with `run_id` the entity id of the collection job the run is (`req-tenable-run-report-3`; `KEYLESS` would mint a node per reference). It carries the probe results, the version verdict, the credential identity, the repositories the credential could see (`repositories_visible`, which the next run compares to detect a changed view), and the applied filter and incremental flag. How the run went is its job's report (`req-tenable-run-report`): each repository read or not is a report scope, and the counters and warning codes below, the one place they are defined, are the report's component counts and warning diagnostics:

| Counter or warning | Meaning | Blocks resolution | Source |
| --- | --- | --- | --- |
| `PLAINTEXT_TRANSPORT` | `base_url` is `http://` | no | `req-tenable-connection-9` |
| `TLS_VERIFICATION_DISABLED` | `ssl_verify: false` | no | `req-tenable-connection-4` |
| `VERSION_OUTSIDE` / `VERSION_UNREADABLE` | the version verdict | no | `req-tenable-upstream-versions-3` |
| `FEED_STALE` | the plugin feed is older than the threshold | no | `req-tenable-probe-5` |
| `CREDENTIAL_VIEW_CHANGED` | role, organisation, group or visible repositories changed from this configuration's last view | yes, all repositories, for this run; it also withdraws nothing, claims nothing complete and ends partial (`identity_drift`) | `req-tenable-probe-4`, `req-tenable-scanner-run-7` |
| `HOST_UNIQUENESS_CHANGED` | a repository's list changed, or one read holds more than one list | yes, that repository | `req-tenable-findings-12` |
| `RECONCILE_NOT_ARMED` | the run lacks reconcile authority | no, but a package or neutral-carrier edge a finding no longer claims stays beside its replacement | `req-grid-reconcile-edge-authority-9` |
| `INVENTORY_NOT_VISIBLE` | a scanner, zone or organisation read was refused or narrowed | no | `req-tenable-scanners-zones-4` |
| `KEY_VALUE_CUT` | a key value was longer than its column and was cut with a digest | no | `req-tenable-response-contract-8` |
| `FOREIGN_VALUE_TOO_LONG` | a value was longer than another plugin's column and was skipped or cut | no | `req-tenable-response-contract-9` |
| `SCOPE_GROUP_MEMBER_UNLINKED` | a host-group rule has a member no observed host on this console tracks; on `exclude_hosts` with an unproven host in the read the run is refused instead | no | `req-tenable-scope-12` |
| `INSTANCE_ADDRESS_CHANGED` | this instance name was last read at another API root | yes, all repositories, for this run; it also withdraws nothing, claims nothing complete and ends partial (`identity_drift`) | `req-tenable-scanner-run-7` |
| parse-state counts | parsed, no parser, failed, not applicable | no | `req-tenable-scanner-run-3` |
| `entries_not_stored` | unkeyable or invalid results | yes, that repository | `req-tenable-findings-3` |
| `duplicate_assertions` | two results in one read with one `assertion_key` | no | `req-tenable-scanner-run-5` |
| `fields_truncated` | free text cut at the ceiling | no | `req-tenable-findings-10` |
| `key_values_cut` | key values cut with a digest to fit their column | no | `req-tenable-response-contract-8` |
| `foreign_values_too_long` | values too long for another plugin's column, skipped or cut | no | `req-tenable-response-contract-9` |
| `facts_refused` | distinct addresses and ports `computing_core` would refuse | no | `req-tenable-shared-facts-3` |
| `scope_group_members_unlinked` | host-group members no observed host on this console tracks (`SCOPE_GROUP_MEMBER_UNLINKED` warns beside it) | no | `req-tenable-scope-12` |
| `ec2_instance_conflicts` | observed hosts whose current 90191 or 90427 results name two EC2 instance ids; neither is linked and an earlier link is retired | no | `req-tenable-observed-host-2` |
| `cve_disagreements` | one plugin, several `cve` strings | yes, every repository holding a finding of that plugin | `req-tenable-plugin-7` |
| `possibly_truncated` | a page at the cap or the record ceiling | yes, that repository | `req-tenable-states-4` |
| `plugins_not_read` | plugin reads that failed | no | `req-tenable-plugin-4` |
| `plugin_reads_failed` | plugin reads that did not succeed (HTTP error or no answer) | no | `req-tenable-plugin-9` |
| `plugin_reads_over_ceiling` | plugin reads that ran past the per-read ceiling | no | `req-tenable-plugin-9` |
| `plugin_replies_invalid` | plugin replies that failed the plugin schema | no | `req-tenable-plugin-9` |
| `host_batches_rejected` | host batches of a repository that GRIFT refused | that repository's refused hosts | `req-tenable-layered-batches-5` |
| `scan_result_details_reused` | finished scan results whose stored scanner edges were kept without a detail read | no | `req-tenable-scan-result-6` |
| `unknown_format` | repositories of an unknown `dataFormat` | yes, that repository | `req-tenable-probe-6` |
| `package_lines_not_read` | package-list lines a line-counting parser could not read, recorded whenever one ran, zero included | no | `req-tenable-parsers-11` |
| `package_lists_distro_from_host_os` | parsed 22869 lists whose distribution came from the host's authoritative OS reading; recorded when one or more | no | `req-tenable-parsers-11` |
| `package_lists_distro_from_banner` | parsed 22869 lists whose distribution came from the banner fallback (no authoritative OS reading); recorded when one or more | no | `req-tenable-parsers-11` |
| `package_lists_distro_from_none` | parsed 22869 lists that key no distribution; recorded when one or more | no | `req-tenable-parsers-11` |
| `package_distro_disagreements` | 22869 lists whose banner or release tags disagree with the host's OS reading, or whose lines are another ecosystem's; recorded when one or more | no | `req-tenable-parsers-11` |
| `os_identification_conflicts` | hosts whose current OS readings name two different operating systems, so none; recorded when one or more | no | `req-tenable-parsers-12` |
| `os_version_unread` | EC2-proven hosts whose OS reading names no `VERSION_ID`, so no operating system node is written; recorded when one or more | no | `req-tenable-parsers-12` |
| `packages_without_distro` | distribution-package observations whose distribution nothing proved (a 22869 banner name more than one distribution prints, not confirmed by the list), stored with no key; recorded when one or more | no | `req-tenable-parsers-11` |
| `asset_list_operands_unresolved` | combination-tree operands that name no asset list the same read returned (not visible to the credential, gone, or naming no list), so no edge; recorded when one or more | no | `req-tenable-asset-lists-5` |
| `package_observations_over_ceiling` | findings whose parsed observations, from any package parser, exceed the free-text ceiling, recorded `parser_failed` | no | `req-tenable-parsers-11` |
- No edge joins a run to its console or to what it read (owner ruling 2026-11-25, tenable-tap#18): the run is keyed by `instance_key`, and when an observation was last read is core's `last_observed_batch_id` on its entity. The run itself holds no list of what it saw.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-scanner-run-1 | Run Names What It Read | In Development | The scan run carries the instance host, reported version, visible repositories, filter and verdict; its job's report carries the warnings and which repositories were read. | |
| req-tenable-scanner-run-2 | Distinct Names Are Distinct Consoles | In Development | A different `instance_name` yields a different console and nothing else does: the same address under another name is another console. A test asserts it, and that the key carries no credential. | Until tenable-tap#53 the key was the canonical root, so a second address of one console was a second console. |
| req-tenable-scanner-run-3 | Counts By Parse State | Proposed | The run's report records how many findings were parsed, had no parser, failed to parse or were not applicable. | The visible measure of parser coverage. |
| req-tenable-scanner-run-4 | One Table Of Counters | In Development | Every counter and warning the collector emits is in the table above, and a test fails when the code emits one not listed or the table lists one never emitted. | Anchore's run accounting. |
| req-tenable-scanner-run-5 | Duplicates Counted | In Development | Two results in one read with one `assertion_key` store one finding and count one duplicate. | |
| req-tenable-scanner-run-6 | No Edge Joins Two Consoles | In Development | Every edge between two Tenable nodes joins nodes with the same `instance_key`; the collector builds each run's edges from one console's nodes only and refuses any other, and a test writes two consoles and asserts no edge crosses them. | The grid constrains edge endpoint types, not values; this plugin is the only writer of its edges, so the collector is where the rule is enforced; the owner ruled 2026-11-12 (Q54a) to keep it there until the grid can declare it. WORKAROUND(unified-systems-com/tap#1187): a grid-level same-scope edge declaration would replace it. |
| req-tenable-scanner-run-7 | One Console However Reached | In Development | One `instance_name` reached at another host, port or scheme is one console: no node is minted again, and `api_root` moves to where it was reached. Identity drift is compared against the last-seen values on the console node, never the previous complete run, so a hold lasts exactly one run (owner ruling ID5, 2026-12-07). It covers two changes. A run whose console was last reached at another API root warns `INSTANCE_ADDRESS_CHANGED`. A run whose configuration's credential view differs from the one that configuration last recorded warns `CREDENTIAL_VIEW_CHANGED`; each configuration keeps its own view, because several envelopes may read one console (IR5). Either change holds that run's standing scope while everything read is still written (IR4 and ID3): it resolves nothing by absence in any repository, withdraws no inventory, sends every edge claim as `partial`, and ends the console scope `partial` with reason `identity_drift`. A different install UUID is not drift: the collector confirms the UUID with core (`ctx.confirm_instance`) before any batch, and core refuses a changed one as misconfigured, writing nothing, until an operator runs `manage.py acknowledge_instance_id` (ID6, `req-tap-cares-secrets-instance-8`). The plugin keeps no install-UUID comparison of its own, and a probe that reports no UUID confirms nothing. The envelope schema marks `instance_name` `x-tap-instance: name` and `base_url` `x-tap-instance: address`, so core checks that envelopes sharing a name agree (IR5). Every Tenable type refuses an empty instance name, one past 256 characters, and one holding a control character. | tenable-tap#53, after anchore-tap#106 (a second address through a Teleport app proxy, 2026-12-05). |

### Scanners And Scan Zones
----
RID: `req-tenable-scanners-zones`

Status: `In Development`

The scan engines a Security Center manages, and the zones that group them. One console commonly drives several Nessus scanners, Nessus Managers and passive scanners, so the console and its engines are separate nodes. Ruled 2026-11-12 (Q48).

#### Implementation

- `tenable_scanner` (`tenable.area: run`), key `(instance_key, scanner_kind, scanner_id)`, where `scanner_kind` is `active` for an entry of `GET /rest/scanner` and `passive` for one of `GET /rest/passivescanner`, because the two lists number their ids separately. It carries, as returned under pinned `fields`: `id`, `name`, `description`, `ip`, `port`, `status`, `enabled`, `version`, `type`, `agentCapable`, `loadedPluginSet`, `numScans`, `numHosts`, and Nessus's own `serverUUID`, stored and not keyed (an administrator re-adding a scanner gets a new id, inferred). Never `username`, `password`, `cert`, `accessKey` or `secretKey`. Plus `state` (`req-tenable-states-7`). Edges: `MANAGED_BY_SECURITY_CENTER__tenable` to the console; `IN_SCAN_ZONE__tenable` to each zone it belongs to.
- `tenable_scan_zone` (`tenable.area: run`), key `(instance_key, zone_id)`, from `GET /rest/zone` (or the zones `GET /rest/currentOrganization` returns, when that is all the credential can see): `id`, `uuid` (stored, not keyed), `name`, `description`, `ipList` (the ranges, as returned), `createdTime`, `modifiedTime`, and `state`.
- `RUN_BY_SCANNER__tenable`: scan result to each scanner its detail record names (`req-tenable-scan-result-4`).

These reads are optional probe data. Documented: an organisation user's `GET /rest/scanner` returns only its organisation's agent-capable scanners with five fields, and full scanner and zone data is an administrator's view; the optional admin envelope (`req-tenable-connection`) supplies it. A read that is refused or narrowed records `INVENTORY_NOT_VISIBLE` with the endpoint, and the absence of a scanner from a narrowed list is recorded as not visible to this credential, never as no scanner, and withdraws nothing. A zone's ranges are stored as Tenable returns them; mapping a zone to a `computing_core` network is not done in v0, and per-zone network configuration is the likely answer to consoles whose results span several networks.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-scanners-zones-1 | Console And Engines Apart | In Development | One console with three scanners yields one `tenable_security_center` and three `tenable_scanner` nodes, each with a `MANAGED_BY_SECURITY_CENTER__tenable` edge. | |
| req-tenable-scanners-zones-2 | Kind In The Key | In Development | An active and a passive scanner with the same id are two nodes. | The two lists number ids separately (documented). |
| req-tenable-scanners-zones-3 | No Secret Fields | In Development | No scanner or zone node has a field for a username, password, certificate or API key, and the pinned `fields` names none. | `req-tenable-transport-8`. |
| req-tenable-scanners-zones-4 | Not Visible Is Not None | In Development | A refused or narrowed inventory read records `INVENTORY_NOT_VISIBLE` and withdraws no scanner or zone; a test runs the organisation-user shape and asserts nothing withdrawn. | Ruled 2026-11-12 (Q51b). |
| req-tenable-scanners-zones-6 | Refused Is Not Visible, Not A Gap | In Development | A scanner, passive scanner or zone list the credential is refused (HTTP 401 or 403) ends the console scope `complete`, with `INVENTORY_NOT_VISIBLE` and nothing withdrawn, as a narrowed read does; any other failure of that list ends it `partial` (`inventory_not_read`). Tests cover both. | Owner ruling Q89, 2026-12-13 (TENABLE-5 D1): a run on a credential that cannot see one optional list no longer concludes partial the way a run that lost findings does. No setting names lists to skip (D2 not approved). |
| req-tenable-scanners-zones-5 | Zone Membership As Edges | In Development | A scanner's zones are `IN_SCAN_ZONE__tenable` edges, not a stored list alone. | |

### Plugin Metadata
----
RID: `req-tenable-plugin`

Status: `In Development`

What Tenable says about the plugin that produced a finding, held once and linked from every finding it produced.

#### Implementation

`tenable_plugin` (`tenable.area: plugin`), natural key `(instance_key, plugin_id)`, so two instances' feeds never share a node. Read from `GET /rest/plugin/{id}` for each distinct `pluginID` the run saw, with the fields named in the documented list: name, `description`, family (id, name, type), `cpe`, `xrefs`, `dependencies`, `requiredPorts`, `requiredUDPPorts`, `riskFactor`, `solution`, `seeAlso`, `synopsis`, `checkType`, the exploit fields, the CVSS, VPR and EPSS scores, the publication and modification dates, `modifiedTime`, `agent`, `seolDate`, `stigSeverity`, the CVSS vector strings, and `type` (documented values `active`, `passive`, `lce`, `compliance`, `custom`), each as returned, plus `cve`, the plugin's CVE string exactly as the findings that name the plugin return it. Security Center returns `cve` on each finding, but it describes the plugin, so it is held once here and not copied onto every host's finding: a cumulative operating-system update plugin names hundreds of CVEs and is reported once per affected host. A finding reaches its CVEs through its plugin. Whether Security Center returns a `cve` string on every finding at all, whether it can be switched off or varied by configuration, and whether it is the same for every finding of one plugin are all unobserved (`req-tenable-finding-cve-narrowing` is the Backlog response if a recording shows host-specific sets); if two findings of one plugin in a run disagree, the plugin keeps the first string read, and the scan run records the plugin id, the number of distinct strings seen and up to ten example assertion keys of the findings that differed, so the evidence is recoverable and a recording shows which findings carried which variant. The `cve` string and its vulnerability edges are refreshed whenever a run's findings carry a different string, independently of `pluginModDate`, which governs only the fields `GET /plugin/{id}` supplies. A plugin node is rewritten when its `pluginModDate` changes; the earlier version is kept as the grid keeps history. `ABOUT_PLUGIN__tenable`: finding to plugin. `IN_PLUGIN_FAMILY__tenable`: plugin to its family (`req-tenable-plugin-family`). The `cpe` is held here once, like the `cve` string, and on no finding: it describes the plugin's target, and a finding reaches it through its plugin; when findings of one plugin carry different `cpe` strings, the disagreement is recorded as for `cve`. A plugin whose `GET /plugin/{id}` read failed is still written from the fields its findings carry (`pluginID`, `pluginName`, `family`, `cpe`, `cve`), every field only the plugin read supplies is `null`, and the plugin is listed as not read; the CVE edges and the finding's plugin edge therefore never depend on that read.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-plugin-1 | One Node Per Plugin Per Scanner | In Development | Two findings from one plugin on one instance share one plugin node; the same plugin on two instances is two nodes. | |
| req-tenable-plugin-2 | Fields As Returned | Proposed | Plugin fields are stored as Tenable returns them, with no scale, mapping or selection. | |
| req-tenable-plugin-3 | Revised On Modification | Proposed | A changed `pluginModDate` revises the node; an unchanged plugin is not rewritten. | |
| req-tenable-plugin-4 | Unread Plugin Is Visible | In Development | A plugin that could not be read is listed as not read, is still written from its findings' fields with the rest `null`, and its findings and CVE edges are still written. | Three states: unread is not absent. |
| req-tenable-plugin-5 | CVEs Held Once | In Development | The plugin's `cve` string is stored on the plugin node and on no finding; a test asserts a finding has no CVE field and that two findings of one plugin share one CVE list. | Edge and storage multiplication by host count is the failure to avoid. |
| req-tenable-plugin-6 | CVE Refresh Is Independent | Proposed | A changed `cve` string revises the plugin's CVE list and its vulnerability edges even when `pluginModDate` is unchanged, and an unchanged string rewrites nothing; a test covers both. | The CVE string comes from findings, not from the plugin read. |
| req-tenable-plugin-7 | Disagreement Is Recoverable | Proposed | When findings of one plugin carry different `cve` strings, the scan run records the plugin id, the distinct count and up to ten example assertion keys; the plugin's `cve` holds every CVE id any of the strings names (the most common string's first, each once, joined with ", "), so every variant reaches its vulnerability records and neutral findings; and no repository holding a finding of that plugin resolves anything by absence in that run. Tests cover a plugin whose findings name two different CVEs. | Dropping the variants silently would hide a host-specific CVE set, and with the per-host CVE unknown, absence proves nothing. |
| req-tenable-plugin-8 | CPE Held Once | Proposed | The plugin's `cpe` is stored on the plugin node and on no finding; a test asserts a finding has no CPE field. | Same reasoning as `-5`. |
| req-tenable-plugin-9 | Why A Plugin Was Not Read | In Development | A plugin not read records why, as its `read_state`: `read_failed` (`read_detail` the HTTP status, or `no HTTP status`), `ceiling_exceeded`, or `invalid_reply` (`read_detail` the schema path and check that failed, never a value from the reply). The run counts each cause (`plugin_reads_failed`, `plugin_reads_over_ceiling`, `plugin_replies_invalid`) beside `plugins_not_read`, and its report carries the `tenable.plugins_not_read` block (schema `plugins_not_read.schema.json`), naming each unread plugin id with its cause and detail, empty when every plugin was read. An unread plugin is read again on the next run, as every plugin is; there is no retry within a run. Tests cover a failed read, an invalid reply, a ceiling and the empty block. | Owner ruling Q89, 2026-12-13 (TENABLE-3 D1, D3). `not_read` stays valid for plugins stored before the cause was recorded (plugin version 4). D2, reading a finding's own family when its plugin was not read, waits for a recording showing results carry it. |
| req-tenable-plugin-10 | CISA KEV From The Plugin's Xrefs | In Development | A read plugin's `cisa_known_exploited` is `true` when its `xrefs`, as returned, name `CISA-KNOWN-EXPLOITED` in a reference's type position (first, or after a comma, before its `#` value), never inside another reference's value, and `false` when they name none (an empty `xrefs` included); it is null when the plugin was not read or the read returned no `xrefs`, so an unread plugin never reads as not on the list. `xrefs` is still kept as returned. The plugin fetches no KEV list of its own. Plugin version 5; a version-4 record carries over unchanged with the field unobserved until the next run, which rewrites every plugin it sees. | `tests/test_kev.py`. Owner ruling Q149 a (2026-12-15): "anyone running tenable should be enriching to get kev". A Tenable install is expected to carry the reference; a field check found it on 20 of 2129 plugins (A69). Derived at read time rather than in the version step, because core's `apply_version` cannot open a batch at tap 0.7.1 (reported to the coordinator). |

### Plugin Families
----
RID: `req-tenable-plugin-family`

Status: `In Development`

Tenable groups plugins into families, and risk rules, scan policies and filters name families. Many plugins share one family, so it is its own node.

#### Implementation

`tenable_plugin_family` (`tenable.area: plugin`), key `(instance_key, family_id)`, from `GET /rest/pluginFamily` with pinned `fields` (`id`, `name`, `type`, `count`), as returned, and `state`. Each plugin links to its family by `IN_PLUGIN_FAMILY__tenable`. A family a plugin names that the list did not return is written from the plugin's own family fields.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-plugin-family-1 | One Node Per Family | Proposed | Two plugins of one family share one family node per instance. | |
| req-tenable-plugin-family-2 | Every Plugin Has Its Family | Proposed | Every plugin node with a family id has exactly one `IN_PLUGIN_FAMILY__tenable` edge. | |

### Findings
----
RID: `req-tenable-findings`

Status: `In Development`

How Security Center's plugin results, other than configuration audit checks (`req-tenable-compliance-results`), become Tenable-owned nodes, each holding what Tenable returned in the form it returned it: vulnerability results and informational results alike. Beside them the collector writes `compliance_core`'s neutral finding, one per observed host and CVE (`req-tenable-neutral`).

#### Implementation

`tenable_finding` (`tenable.area: finding`): one per assertion, for every result whose plugin is not of type `compliance` (when the plugin read failed, a result whose output carries a `cm:compliance-result` element is treated as a compliance result). Its natural key is `(instance_key, assertion_key)`, both non-null strings, because a null part is an unobserved hole and would mint a new node every run. `assertion_key` is the sha256 of the compact JSON array `[repository_id, host_key, plugin_id, port, protocol]`, a fixed 64 characters whatever the parts hold, as Anchore derives its package key. `host_key` is the observed host's key (`req-tenable-observed-host`), derived by one function from the record's own `hostUniqueness` field list, which is how Security Center itself says a host is told apart in that repository (for example `repositoryID,ip,dnsName` in an IPv4 repository, `repositoryID,hostUUID` in a universal one; Tenable documents the record's `uuid` field as the agent UUID, so an agent repository's list names `uuid`); the Elastic and Splunk integrations build identity the same way. The field list is stored as `host_uniqueness`, and the component columns (`repository_id`, `host_uuid`, `agent_uuid`, `ip`, `dns_name`, `plugin_id`, `port`, `protocol`) are stored and searchable beside the key; the model validates `host_key` and `assertion_key` against them, so no two stored copies can drift and the key rests only on facts the model carries. The function fails closed: the list must be non-empty and name only fields from a known set (`repositoryID`, `ip`, `dnsName`, `netbiosName`, `macAddress`, `uuid`, `hostUUID`); every named field must be present and non-null on the record (`repositoryID` taken from `repository.id`; the stored `agent_uuid` column is the record's `uuid`, and a list naming any other agent field, such as `agentUUID`, is unkeyable until a recording shows it and this set is extended by a spec change); duplicates are removed and the names sorted before hashing, so a reordered list yields the same key; and the repository id is always hashed in, whether or not the list names `repositoryID`, so equal IP, DNS or MAC values in two repositories never become one observed host. A host Security Center tracks in two repositories is therefore two observed hosts, joined, if ever, by the reconciler. Anything else makes the result unkeyable (`req-tenable-findings-3`). Each repository's list is recorded on the repository node, and a run in which a repository's list differs from the last run's records the change and resolves nothing in that repository by absence, because every host key in it moved. Whether Security Center guarantees the list is stable per repository is undocumented; the observation command reports the lists it sees. `macAddress` may appear in the list because it is Tenable's rule for telling its own hosts apart, and it then keys only the Tenable-owned observed host; whether a MAC is trusted as a shared fact is a separate rule (`req-tenable-shared-facts-5`). A result missing any component is not stored (`req-tenable-findings-3`), so no key is ever built over a hole. The reported `ip`, `dns_name`, `netbios_name`, `mac_address` and `operating_system` are stored beside it as returned. `port` and `protocol` are the strings Tenable returns, so `"0"` and `"TCP"` are observed values. The finding carries the fields that belong to the result on this host, as returned: `severity` (id, name; after any recast), `first_seen`, `last_seen` and `last_mitigated` as the epoch strings returned (`last_mitigated` is documented only as a filter name and appears in no documented example, so it is nullable and confirmed by observation), `accept_risk`, `recast_risk`, their rule comments, `has_been_mitigated`, Tenable's own result identifiers `vuln_uuid` and `vuln_uniqueness` (stored, never keyed: only 6.7 and later guarantee them; ruled 2026-11-12, Q50b), `acr_score` and `asset_exposure_score`, and the raw `plugin_text` in full up to the free-text ceiling below. What describes the plugin rather than the result (`risk_factor`, the base, temporal, VPR, CVSS v2, v3 and v4 scores and vector strings, EPSS, the exploit fields, `seol_date`, `stig_severity`, the family) is held once on the plugin node and reached through `ABOUT_PLUGIN__tenable`, for the same reason as the CVE and CPE strings (`req-tenable-plugin-5`, `-8`): it is the same on every host's result, and a copy per host is storage multiplied by host count. It also carries `state` (`current` or `resolved`, null when never observed), `resolution_source` (`req-tenable-states-3`), `observation_path` (`passive` when the plugin's `type` is `passive`, else `on_board` when the repository is `agent` format, else `network`, refined by the plugin's `checkType` once a recording shows what that field holds), and the parse result of `req-tenable-parsers`. When a run last read it is core's `last_observed_batch_id` on its entity; no edge joins it to a run (owner ruling 2026-11-25, tenable-tap#18).

Edges from a finding: `ABOUT_PLUGIN__tenable` to its plugin; `ABOUT_HOST__tenable` to its observed host; `ABOUT_PORT__tenable` to the shared port when the result names a port other than `"0"`, or `ABOUT_ADDRESS__tenable` to the shared address when it names an IP and no port (`req-tenable-shared-facts`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-findings-1 | Keyed By Assertion | In Development | A finding's key is the instance and an `assertion_key` derived from the repository, host, plugin, port and protocol, and never the run; two runs reporting the same assertion are one finding. | |
| req-tenable-findings-2 | Key Rests On Carried Facts | Proposed | `assertion_key` is validated against the stored component columns it derives from, and a row whose key disagrees is rejected; no key part is computed outside the model. | `req-grid-entity-natural-key`: nothing computed in the collector. |
| req-tenable-findings-3 | An Unkeyable Entry Is Counted | In Development | A result whose `hostUniqueness` list is unkeyable under `-12` (empty, naming an unknown field, or naming a field that is absent or null on the record), or that lacks `pluginID`, `port` or `protocol`, is not stored and is counted on the run; a read in which any entry was not stored resolves nothing in that repository. | Null is a hole, not an observed empty. |
| req-tenable-findings-4 | Fields As Returned | Proposed | Severity, scores, dates and flags are stored as Tenable returns them, with no enum, mapping, selection or coercion. | |
| req-tenable-findings-5 | Raw Evidence Kept | Proposed | The raw `plugin_text` is stored unmodified beside any parse result. | A parser fix means re-parse, not re-collect. |
| req-tenable-findings-6 | Scanner In The Key | Proposed | The same assertion from two instances is two findings, and resolution is scoped to one scanner. | |
| req-tenable-findings-7 | Key Is Never Null | Proposed | `instance_key` and `assertion_key` are non-null on every stored finding, and a test builds a finding from each component being absent and expects it not stored. | A null key part would mint a duplicate each run (`find_existing` treats it as a hole). |
| req-tenable-findings-8 | Host Identity Stability Is Open | Proposed | The spec records that a host first seen without a `hostUUID` and later with one would change its `host_key`; the observation command reports whether the same plugin, port and IP appears both ways, and the rule is settled from a recording, not designed around. | Unobserved; documented fields only. |
| req-tenable-findings-9 | Plugin Output Is Sensitive Evidence | Proposed | `plugin_text` is stored as returned, up to the ceiling of `req-tenable-findings-10`, and described in its `help_text` and the README as scanner output that can hold paths, configuration fragments or credentials; the plugin neither scans nor redacts it, and the grid's read authorization is what protects it. The same holds for a parser's `evidence` segment. | The same stance as Anchore's operator-authored VEX text. The grid has no per-field classification this plugin could set. |
| req-tenable-findings-10 | Plugin Output Kept Whole Up To A Recorded Ceiling | Proposed | `plugin_text` is stored in full in a text column with no fixed length, up to a ceiling of 4 MiB (4,194,304 bytes, UTF-8); a longer value is cut at the last whole character within the ceiling, its field is named in the result's `truncated_fields`, the run counts it, and the parse state is `parser_failed`. Tests store a value larger than any fixed column and below the ceiling and read it back unchanged, and store one above the ceiling and find the cut recorded. | Never silently lost (the Splunk add-on replaces large output with a stub), and never unbounded (a broken or hostile instance cannot bloat the grid). Ruled 2026-11-12. |
| req-tenable-findings-11 | Host Part From Host Uniqueness | Proposed | `host_key` is derived from the record's `hostUniqueness` fields and validated against the stored columns; a test covers an IPv4, a universal and an agent record. | Security Center's own identity rule per repository. |
| req-tenable-findings-12 | Host Uniqueness Fails Closed | In Development | An empty list, an unknown field name or a named field that is absent or null makes the result unkeyable; a reordered or duplicated list yields the same key; a repository whose list changed since the last run, or whose read holds more than one list (compared as sets of names), resolves nothing by absence in that run and keeps its stored list; a list without `repositoryID` still yields keys that differ by repository. Tests cover each. | Upstream data controls identity, so the input is checked before it can merge or split hosts. |
| req-tenable-findings-13 | One Ceiling For All Free Text | Proposed | The 4 MiB ceiling applies to every text and JSON column of every Tenable node (plugin output, the compliance result's `cm:` columns, risk-rule comments and host values, plugin descriptions and CVE strings, asset-list definitions, scan-result details, program evidence, the host summary), checked once on save by the shared node base; the collector cuts and records before writing. | One rule, so no text field is the unbounded one. |

### Shared Vulnerability Link
----
RID: `req-tenable-vulnerability-link`

Status: `In Development`

A plugin names CVEs; the grid has a shared vulnerability node. This plugin links to it, and since the maintainer's ruling of 2026-11-17 creates it when the grid holds none (`req-tenable-neutral`). The link is from the plugin, not the finding: one plugin is reported once per affected host, so a finding-level edge per CVE would multiply by the size of the fleet (Cartography's Tenable module moved its CVE edges from findings to plugins after a plugin naming hundreds of CVEs did exactly that).

#### Implementation

`ABOUT_VULNERABILITY__tenable`: plugin to `compliance_core__compliance_vulnerability`, one per CVE in the plugin's `cve` string (comma-separated, split exactly on the delimiter, an id the string repeats taken once, no other normalisation), to the record with exactly that `vuln_id`, compared exactly and case-sensitively, which `req-tenable-neutral` creates when the grid holds none; nothing else on a record it finds is changed, and no alias is resolved. A plugin with no CVE has no vulnerability edge and is stored all the same, and so are its findings. A finding reaches its vulnerabilities by traversal through `ABOUT_PLUGIN__tenable`; no edge to a vulnerability is ever written from a finding. `compliance_core` is a vocabulary dependency in `depends_on`, with a note.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-vulnerability-link-1 | Linked By Exact Id | In Development | The edge joins the plugin to the record with exactly the CVE's id, created when absent (`req-tenable-neutral-4`); a found record is changed only by the CVSS fill of `req-tenable-neutral-5`. | Until 2026-11-17 the plugin never created the record. |
| req-tenable-vulnerability-link-2 | One Edge Per CVE | In Development | A plugin with three CVEs has three edges, and a string naming one id twice has one edge to it; a CVE id longer than the record's `vuln_id` column gets no record and no edge and is still on the plugin's raw `cve`. | |
| req-tenable-vulnerability-link-3 | No Interpretation | In Development | No alias, case fold or format change is applied to a CVE id. | |
| req-tenable-vulnerability-link-4 | Not From The Finding | In Development | No edge to a vulnerability starts at a finding, and the number of vulnerability edges a run writes depends on the number of distinct plugins, not the number of findings. | A test with one plugin and many hosts counts the edges. |

### The Neutral Finding
----
RID: `req-tenable-neutral`

Status: `In Development`

A page that shows vulnerabilities from every scanner cannot read each scanner's own types. The shared vulnerability page reads `compliance_core`'s: a component carries a `compliance_finding`, the finding concerns a `compliance_vulnerability`, and that record's CVSS score, exploited-list flag and publication date drive its charts. Tenable's own finding type is invisible to it. The maintainer ruled on 2026-11-17 that a scanner writes the neutral finding beside its own, may create the shared vulnerability record when it is absent, and uses its own CVSS score where available (relayed by the anchore session; `req-anchore-neutral` is the same rule for Anchore). Tenable's scale changes one thing: a rollup plugin can name hundreds of CVEs on every host, so the unit is the host and the CVE, not the Tenable result (ruled 2026-11-17, Q60a).

Tenable's own finding stays the record of what Tenable said. The neutral finding is the exposure in the shape every scanner shares: this host has this CVE, according to Tenable.

#### Implementation

**One neutral finding per observed host and CVE.** For each CVE named by the plugin of a current Tenable finding on an observed host, one `compliance_core__compliance_finding`, keyed `(source, source_key)`: the source is `tenable`, and the source key is the SHA-256 digest of the console's `instance_key`, the observed host's `host_key` and the CVE id, a digest because the neutral key column holds 512 characters and `compliance_core` treats it as opaque. Two plugins naming one CVE on one host make one neutral finding, so the page counts the CVE once. Its status is `open` while any current Tenable finding on that host names the CVE, and `resolved` once none does in a run that may resolve the host's repository by absence (both views read completely, no incremental filter, the credential's view and host uniqueness unchanged, every entry keyed); a repository not read, or read partly, changes no status, and a stored finding outside the run's scope filters was not read, so it stays current and keeps the neutral finding open (`req-tenable-states`). A neutral finding is resolved only if the grid holds it. Its name says the CVE and the host, its summary the highest severity Tenable gave among the results naming it, and `first_detected_at` the earliest `firstSeen` among them.

**Edges.**

- `DETAILS_COMPLIANCE_FINDING__tenable` from each current Tenable finding whose plugin names the CVE to the neutral finding: many Tenable results can detail one neutral finding. The edge declares its identity as the pair of ends, so it is written once; it stays after its Tenable finding resolves, as the record of what detailed it.
- `CARRIES_COMPLIANCE_FINDING__compliance_core` to the neutral finding from the component that carries it: the `computing_core` package when a parser resolved one for a finding naming the CVE (`req-tenable-package-link`), otherwise the observed host (ruled 2026-11-17, Q60b; the same rule as Anchore's). That edge declares its identity as the pair of ends from `compliance_core` v0.8.13 (compliance-core-tap#91), so the same carrier sent every run is one edge. Because identity is the pair of ends, a carrier that changes (the observed host first, a package once a parser resolves one) would leave two. So each run sends one edge-authority claim per neutral finding it writes, inbound `CARRIES_COMPLIANCE_FINDING__compliance_core` at the neutral finding, and an armed run retires the old carrier (`req-grid-reconcile-edge-authority`). Only this plugin writes a neutral finding with source `tenable`, so the claim's scope holds only Tenable's carriers.
- `CONCERNS_COMPLIANCE_VULNERABILITY__compliance_core` from the neutral finding to the vulnerability record. Tenable reports no fixed version, so the edge carries neither `fixed_versions` nor `fix_state` (absent means not observed, as that edge defines it).

The neutral finding carries `compliance_core`'s dimensions and no `tenable.*` dimension.

**The vulnerability record.** For each CVE id a plugin names, the record is created when the grid holds none, with the id and nothing invented. Where the plugin carries a CVSS base score, it is written when the record is created and onto a held record with no score: the version 3 base score before the version 2 one, with its vector when the plugin carries one, the version the vector's `CVSS:` prefix names (else `3` or `2.0`, by which score it is), and `cvss_source` "NVD, as returned by Tenable". When several plugins name one CVE, the lowest plugin id with a score scores it. A record that already has a score is not touched, and nothing else on a found record ever changes; a fill sends the id, the score and the record's own dimensions as the grid holds them (`WORKAROUND(unified-systems-com/tap#1172)`). A CVE id longer than the record's `vuln_id` column gets no record, no edge and no neutral finding.

**Not written yet.** `compliance_core`'s scanner and scan-run types and their edges to a finding; provenance is reachable through `DETAILS_COMPLIANCE_FINDING__tenable` to Tenable's own finding, its run and its console.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-neutral-1 | One Per Host And CVE | In Development | Two plugins naming one CVE on one host yield one neutral finding with source `tenable`, joined by two `DETAILS_COMPLIANCE_FINDING__tenable` edges; a second run writes no second finding or edge. | Ruled 2026-11-17 (Q60a). |
| req-tenable-neutral-2 | Status Follows Tenable's Results | In Development | The neutral finding is `open` while any current Tenable finding on the host names the CVE and `resolved` once none does in a complete read of the host's repository; an unread or partly read repository changes nothing. | `req-tenable-states`. |
| req-tenable-neutral-3 | Carried By The Package Or The Host | In Development | The carrier is the package a parser resolved for a finding naming the CVE, else the observed host; the same carrier sent twice is one edge, and after an armed run a changed carrier leaves exactly one. | Ruled 2026-11-17 (Q60b). compliance-core-tap#91, fixed in v0.8.13. |
| req-tenable-neutral-4 | An Absent Record Is Created | In Development | A vulnerability record the grid does not hold is created with the CVE's exact id; an id longer than the record's `vuln_id` column gets none. | |
| req-tenable-neutral-5 | Tenable's Score Fills, Never Replaces | In Development | The plugin's CVSS v3 base score, else its v2, is written to a record it creates and to a held record with no score, leaving its other fields as they were; a scored record is not written. | |
| req-tenable-neutral-6 | No Tenable Dimension | In Development | The neutral finding carries no `tenable.*` dimension. | |
| req-tenable-neutral-8 | Found On Where It Was Found | In Development | Each open neutral finding has one `FOUND_ON_COMPLIANCE_TARGET__compliance_core` edge: to the `computing_core__host` keyed `(aws-ec2, <id>)` when its observed host's EC2 instance id is proven (by a current 90191 result in this run, else the id the observed host stores; a conflict this run proves none, `req-tenable-observed-host-2`), else to the observed host itself. An id whose host is neither live nor written by this run falls back to the observed host. A resolving run claims the edge complete at the neutral finding, so a finding moves when its host gains, changes or loses its proven instance. Tests cover no proof, proof, a retired stored host, a proof arriving, a run without proof keeping the stored instance, a new instance and a conflict. | Owner rulings Q7a and Q11a (2026-12-10): the edge is compliance_core's, wildcard target, no properties; a consumer falls back to its own reach when a finding has none. tenable-tap#60, PR 3 of 3. Needs compliance-core-tap 0.9.4 or later. |
| req-tenable-neutral-7 | Scanner And Run In The Neutral Shape | Backlog | Tenable's console and runs are also written as `compliance_core`'s scanner and scan-run types. | Not read by the shared page today. |

### Per-Plugin Package Parsers
----
RID: `req-tenable-parsers`

Status: `In Development`

What ties a finding to a package, software or application is not a structured field in Security Center: the plugin's CPE names the product the plugin targets, and the installed package, version and path appear only in the free-text plugin output, in a shape that differs by plugin. So the package association is one parser per plugin.

#### Implementation

`tap_plugin/tenable/parsers/` holds one module per output format. One output shape is shared by whole plugin families (thousands of Ubuntu checks print the same installed and fixed package lines), so a module declares the plugins it reads explicitly, as `PLUGIN_IDS` and as `FAMILIES` (family names as the plugin read returns them), and a plugin id is matched before its family (ruled 2026-11-19, Q61b). A plugin whose read failed has no known family, so its findings are `no_parser`. A parser is a pure function `parse(finding) -> list[PackageObservation]` with no I/O, where `finding` is the validated finding fields (`plugin_text`, `cpe`, `port`, `protocol`, the plugin id and the plugin's family name, null when unread). A `PackageObservation` has `ecosystem`, `product`, `name`, `version`, `installed_path`, `fixed_version`, `evidence`, `mapping_unambiguous` and `distro` (the distribution the parser proves, `req-tenable-package-link-5`), where every field but `mapping_unambiguous` is nullable and `mapping_unambiguous` is a boolean the parser sets true only when its `ecosystem`, `name` and `version` identify exactly one `computing_core` package (`req-tenable-package-link`); `evidence` is the exact segment of the plugin output the values were read from. A parser is registered by module name in `parsers.REGISTERED` and declares its `PARSER_VERSION`; a plugin id or family claimed by two modules is refused; plugins known to carry no package information are listed with a reason in `parsers.NOT_APPLICABLE`. The collector records, per finding, exactly one parse state:

- `parsed`: the plugin has a parser and it returned observations (an empty list is a recorded, observed result);
- `no_parser`: the plugin has none; **never "no package"**;
- `parser_failed`: the output did not match the parser; the raw text is kept and the failure is counted on the run;
- `not_applicable`: the plugin is known to carry no package information, by an explicit entry in the registry.

The observations, the state and the parser's id and version (`<module>/<version>`, in `parser_version`) are stored on the finding beside the raw text; a parser that yields no package, such as service detection, stores `[]`; parsing edits no stored Tenable field, so a parser improvement re-parses stored findings without re-collecting. Every parser ships with a fixture of real plugin output at `tests/fixtures/<module>.txt`, whose first line is `# fixture-evidence: documented (...)` or `# fixture-evidence: observed (...)`, and a test; because v0 is built blind, the first fixtures come from public plugin descriptions and examples and are marked *documented*, and a parser does not reach `Implemented` until a recorded response from a real instance replaces its fixture. The maintainer ruled on 2026-11-19 (Q61a) that the first package parsers are written now from documented output rather than after an observation report: `deb_packages` (Debian and Ubuntu local checks, `<name>_<version>` split at the first underscore, epoch kept as dpkg reports it) and `rpm_packages` (RPM-based local checks, name-version-release split from the right, a known architecture suffix dropped, an epoch making the mapping ambiguous because `rpm -q` reports the version without it). The observation command's report then shows which formats to add next. A third non-package parser, `aws_instance_metadata` (plugins 90191 and 90427), yields an `InstanceObservation` (the EC2 instance id and its evidence line) for `req-tenable-observed-host-2`; no real output of either plugin is public (searched again 2026-12-12), so its fixture is reconstructed from the published NASL source of 90191 (v1.47, which builds `    - <item>: <value>` lines) and marked documented and unverified until a field operator's output, shown by `req-tenable-instance-metadata-check`, replaces it (tenable-tap#60). It reads the variants that source and its v1.7 and v1.52 changes imply: `instance-id` and `instanceId` items naming the same id, a not-retrieved block of names only, and an EC2 instance ARN item (v1.52 reports one under an unpublished label), which must name the same id as an id item and alone proves nothing; 90427 is compiled and unpublished, and by the owner's best-guess ruling (A15, 2026-12-12) it is read by the same rules. Plugin 22869 (Software Enumeration (SSH)), each host's full package list, is read by `software_enumeration` (`req-tenable-parsers-11`, Q278a); the `listsoftware` tool (`req-tenable-software-enumeration`) stays a later parser of the same contract. The same registry holds the two non-package parsers v0 needs: the service-detection parser that yields observed programs (`req-tenable-observed-program`) and the shared `cm:` parser for compliance results (`req-tenable-compliance-results`), which reads every compliance plugin and so lives beside the registry, not in it. No third-party parsing library is used: none maintained parses Tenable plugin output (surveyed 2026-11-12), and pyTenable's `NessusReportv2` is reserved for `.nessus` files (`req-tenable-nessus-download`). The plugin text Security Center returns is wrapped in `<plugin_output>` tags (community reports, unobserved here); parsers receive it with the wrapper removed, and the stored text keeps it.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-parsers-1 | One Module Per Output Format | In Development | A parser module is registered by name and declares the plugin ids and families it reads; a test fails when a module exists that is not registered, the reverse, or two modules claim one plugin id or family. | Which plugins can be read is an explicit, countable list. |
| req-tenable-parsers-2 | Four Parse States | In Development | Every finding carries exactly one of `parsed`, `no_parser`, `parser_failed`, `not_applicable`; a test asserts no finding is left without one. | |
| req-tenable-parsers-3 | No Parser Is Not No Package | In Development | A finding whose plugin has no parser is recorded `no_parser`, with no observations and no claim about packages. | Three states. |
| req-tenable-parsers-4 | Pure And Fixtured | In Development | A parser performs no I/O and has a fixture and a test; a parser without either fails the suite. | |
| req-tenable-parsers-5 | Raw Text Unchanged | In Development | Parsing leaves `plugin_text` and every Tenable field as received. | |
| req-tenable-parsers-6 | Evidence Quoted | In Development | Each observation carries the exact output segment it came from. | A reviewer can check a parse by eye. |
| req-tenable-parsers-7 | Failure Is Counted | In Development | A parser that does not match is `parser_failed`, counted on the scan run, and never raises past the finding. | One bad plugin output must not stop a run. |
| req-tenable-parsers-8 | Fixtures Are Marked | In Development | A fixture states whether it is documented or observed; a parser with a documented fixture is not `Implemented`. | |
| req-tenable-parsers-10 | A Product At A Path | Implemented | The `installed_product` parser, registered for the `Web Servers` family, reads Tenable's labelled version-check form: one block per install, each with exactly one `Installed version` and one `Fixed version` and at most one `Path`. Each install is a package observation with no ecosystem, so it is stored on the finding and links no `computing_core` package. Its `product` is `cpe:/a:<vendor>:<product>` when the plugin names exactly one application CPE, and null otherwise; it is never taken from the path. Output not in that form is `parser_failed`. Tests cover the fixture, several installs, no path, the CPE rule and the failures. | Owner ruling Q90, 2026-12-13 (TENABLE-2: D1 reuse the package observation, D2 register by family, D3 CPE only). Observed on the field (A33, 2026-12-14): the field check (`req-tenable-instance-metadata-check-4`) on tenable 0.3.18 showed seven `Web Servers` plugins on one Security Center, 20 results each, all 140 `parsed` in one shape (one install with a path; `Path`, `Installed version`, `Fixed version` and one further labelled item, `Potential Vulnerability` (its label from the owner, A61), which the parser leaves unread), none cut at the size limit. The fixture now carries that shape, marked observed. A core node for software at a path is backlogged as tap#1918 (D4). |
| req-tenable-parsers-11 | A Host's Package List | In Development | The `software_enumeration` parser, registered for plugin 22869 (Software Enumeration (SSH)) whatever its family, reads an output that carries exactly one banner, `Here is the list of packages installed on the remote <OS> system :`. The line format is the lines' own: the format that reads the most lines (rpm, dpkg or apk), the banner's known OS name settling only a list none reads or a tie (tenable-tap#101); a list no format reads unambiguously is `parser_failed`. The package's `distro` is the host's operating system as its authoritative OS reading names it (`req-tenable-parsers-12`) when the lines are that distribution's ecosystem; lines of another ecosystem key nothing. The banner's distribution and the RPM release tags only cross-check it, and a list either disagrees with counts `package_distro_disagreements`. With no authoritative reading, the banner's OS name is the declared fallback (Q285 a), from a declared table only (`Red Hat Linux`: rpm, `rhel`; `Ubuntu Linux`: dpkg, `ubuntu`; `Debian Linux`: dpkg, `debian`; `Alpine Linux`: apk, `alpine`; `Amazon Linux` and the older `Amazon Linux AMI`: rpm, `amzn`; `CentOS Linux`: rpm, `centos`; `Rocky Linux`: rpm, `rocky`; `Alma Linux`: rpm, `almalinux`; `VMware PhotonOS`: rpm, `photon`; `EulerOS`: rpm, `euleros`); output with no banner or more than one is `parser_failed`; an OS name not in the table keys nothing by itself, never a guess. Each parsed list that names packages counts where its distribution came from (an empty list keys nothing, so counts none) as `package_lists_distro_from_host_os`, `_banner` or `_none`. The plugin chooses the name per package-manager family, not per distribution: `Red Hat Linux` is also printed for Oracle Linux, Fedora and Scientific Linux, and `Debian Linux` for Ubuntu and other derivatives. Those two names key their distribution only when the list confirms it: `rhel` when it holds `redhat-release` (or its RHEL 7 server, workstation, client or computenode variant) with a release whose last part is `el<N>[_<minor>]`, and no package whose name starts with another RPM distribution's release package (`oraclelinux-release`, `fedora-release`, `sl-release`, `centos-release`, `centos-linux-release`, `centos-stream-release`, `rocky-release`, `almalinux-release`); `debian` when it holds `base-files` at a Debian version (digits and dots, optionally `+deb<N>u<M>`). Otherwise every package is read and stored with no distribution, so no key and no edge, and the run counts it as `packages_without_distro`. The sentence `There are no packages installed on the remote <OS> system.`, alone, is an observed-empty result. Text not wrapped in `<plugin_output>` is read the same as wrapped text. Each line after the banner is one package: RPM `name-version-release[.arch]|<epoch>…` with the epoch `(none)` or an integer, alone or followed by the date after a space, split as `rpm_packages` splits it, the epoch kept in the evidence only and `gpg-pubkey` skipped; dpkg `dpkg -l` columns, only `ii` installed, other statuses and the `dpkg -l` header skipped, a `name:<arch>` suffix dropped when it is the line's architecture, split as `deb_packages` splits it; apk `name-version-r<N>`. Each package is a package observation (ecosystem `rpm`, `deb` or `apk`, no fixed version, the line as evidence) linked by `FOUND_IN_PACKAGE__tenable` as every package parser's is (`req-tenable-package-link`). Where the finding is current and parsed and its observed host is linked to a computing_core host by an EC2 instance id (this run's proof or the stored one, as `FOUND_ON` reads it, `req-tenable-observed-host-2`), the run also writes `INSTALLS_PACKAGE__computing_core` from that host to each listed package, once per package however many repositories observe the machine, with a `partial` claim on the host: a claim's scope is every live edge of its type at the anchor, whoever wrote it, so Tenable never retires an install, its own or another scanner's, until claims are scoped to their writer (unified-systems-com/tap#907); a host with no such link keeps its packages through `FOUND_IN_PACKAGE__tenable` alone. An edge between two facts the grid holds rides in the reference batch, and a partial claim on a host this run did not write rides with its edges (`req-tenable-layered-batches`). A line in none of these forms, and any non-blank text before the banner, is counted, and the run records the sum as `package_lines_not_read` whenever this parser ran, zero included, also when the finding then fails the ceiling below; no limit on the number of packages. A finding whose observations, from any package parser, would exceed the free-text ceiling with their evidence (a 22869 list of about 13,000 packages) is `parser_failed`, counted as `package_observations_over_ceiling`, so its host's batch still lands rather than being refused. The observation command reads one page of 22869 results per readable repository and settles `swenum-banner`, `swenum-os-names`, `swenum-rpm-lines`, `swenum-dpkg-lines`, `swenum-apk-lines`, one `swenum-os-*` entry per added name (the banner and its RPM lines only; the distribution an operator settles by os-release), `swenum-rhel-confirmed`, `swenum-debian-confirmed` and `swenum-empty-list` from counts, printing no package or OS name. Tests cover the fixture, both RPM epoch forms, dpkg statuses, headers and multi-arch, apk, counted unread lines, an unbounded list, each failure, the run counters, the observation step, and the installs from a proven host, idempotent across runs, absent without proof, and never retiring another writer's install or a package no longer listed. | Q278a (2026-12-18); INSTALLS_PACKAGE from a proven EC2 host, claimed partial, Q279a (2026-12-19). Documented from public fixtures, not observed: openctemio/ctis PR 112, tofchaliss/themis PR 216, LimberDuck/nfa-plugin-software-enumeration and Tenable's plugin page; no real output has been recorded, so it stays In Development until a field run settles the `swenum-*` entries. `Red Hat Linux` naming RHEL builds, not CentOS, Rocky or Alma, is a documented claim an operator checks by hand. Amazon Linux, the further names, the confirmation rules and the empty list, tenable-tap#105 (2026-12-19): the names are from the plugin's public 1.34 text and Tenable's 22869 changelog, the Amazon name also from a field run on 0.3.24; lists in a format this parser does not read (Gentoo, Slackware, FreeBSD, Solaris, AIX, HP-UX, Mac OS X, ESXi) are `parser_failed`; since tenable-tap#101 a banner name the table does not hold (`SuSE Linux`, `CBL-Mariner`) is read when its lines are a known format and keyed only by the host's own OS reading (`req-tenable-parsers-12`). The banner's OS name is never recorded as the host's OS; the host's OS is the reading's. |
| req-tenable-parsers-12 | A Host's Operating System | In Development | Two parsers read Tenable's OS identification plugins: `os_identification` for plugin 11936 (OS Identification, the single best reading) and `os_fingerprints` for plugin 209654 (OS Fingerprints Detected, every candidate, one block each). Each reading is `Remote operating system : <name>` with further names one per line, `Confidence level : <0-100>` and `Method : <method>`; anything else is `parser_failed`. A name maps to an os-release `ID` and, where it gives one, `VERSION_ID` only by the patterns in `parsers/os_names.json` (data with a schema, a source per pattern, after stripping the legacy `Linux Kernel <version> on ` prefix), spelled as qualys-tap spells them; a name no pattern matches gives nothing. A reading is authoritative only with exactly one name that maps, at confidence 100, by `LinuxDistribution` or `uname` (methods that read the host itself); a network fingerprint is never authoritative. The host's operating system is its current 11936 reading if authoritative, else the one operating system its authoritative 209654 blocks name; two different authoritative readings name none and count `os_identification_conflicts`. Each read parses these before any package list, so a 22869 list in the same read knows its host; the observed host keeps the reading in `os_id`, `os_version_id` and `os_identified_by` (cleared on a conflict), and a host this read gives no authoritative reading keeps what it stores. For an observed host linked to an EC2-proven computing_core host (`req-tenable-observed-host-2`), the run writes `computing_core__operating_system` keyed `(os_id, version_id, "")` and `RUNS_OPERATING_SYSTEM__computing_core` from the host, claimed `partial` as `INSTALLS_PACKAGE` is (unified-systems-com/tap#907); a reading with no `VERSION_ID` writes neither and counts `os_version_unread`, because computing_core's reserved unknown version needs a release whose core floor is above this plugin's. The observation command reads one page of each plugin per readable repository and settles `osid-11936-shape`, `osid-209654-shape`, `osid-names` and `osid-authoritative-methods` from counts. | tenable-tap#101; Q285 (2026-12-19): a, the banner fallback stays, counted; b, the operating system node in this change. Documented from Tenable's plugin pages, public sample output and Tenable's 2024 OS field normalization announcement, not observed; Tenable's plugin source is not used. |

### Package Link
----
RID: `req-tenable-package-link`

Status: `In Development`

Connecting an observation to the grid's package node, but only when that connection is a fact and not a guess.

#### Implementation

`FOUND_IN_PACKAGE__tenable`: finding to `computing_core__package`, written only when a parser's observation supplies exactly the ecosystem, distribution, name and version that `computing_core` keys a package by, and the parser declares that mapping unambiguous. The distribution is the os-release ID of the one distribution the plugin's family names (`Ubuntu Local Security Checks` is `ubuntu`, `Red Hat Local Security Checks` is `rhel`), because one package name at one version is a different build on each distribution (owner ruling Q95, 2026-12-13); the parser declares the map, and a family it does not map proves no distribution, so the package gets no key. Whether a distribution fits an ecosystem is `computing_core`'s rule, read from its `package_identity` module rather than restated here. Otherwise the observation stays on the finding and no edge is written. A package the grid does not hold is created with its ecosystem, distribution, name and version and `computing_core`'s default dimensions, nothing else (ruled 2026-11-19, Q62); a held package is never written. A key `computing_core` would refuse (an ecosystem that is not a package-URL type, a name or version longer than `computing_core`'s columns) gets no package and no edge, warned as `FOREIGN_VALUE_TOO_LONG` (`req-tenable-response-contract-9`), and the observation stays on the finding. A finding whose parser ran (state `parsed`) sends one edge-authority claim, outbound `FOUND_IN_PACKAGE__tenable` at the finding, so an armed run retires an edge to a version the latest output no longer names, as after an upgrade that is still vulnerable (ruled 2026-11-19, Q63a). Any other parse state sends none, and a finding resolved by absence is not parsed, so its last link stays as history. Tenable never asserts that a package is installed or uninstalled: an uninstall and a fixing update both arrive as the finding resolving, the package node is a release shared with other producers and is never retired, and installed state (software enumeration, `INSTALLS_PACKAGE__computing_core` from a `computing_core` host) stays in Backlog (ruled 2026-11-19, Q63b). Mapping a vendor product name onto an ecosystem is interpretation, so each parser states its own mapping, and the edge is never inferred from the plugin's CPE alone. `computing_core` is a vocabulary dependency in `depends_on`, with a note.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-package-link-1 | Unambiguous Or Not At All | In Development | An edge is written only when ecosystem, name and version are all supplied by the parser and the parser declares the mapping unambiguous; the package is created with those fields when the grid holds none. | |
| req-tenable-package-link-2 | Never From The CPE Alone | In Development | A plugin's CPE alone never produces a package edge. | The CPE names the plugin's target, not an installed version. |
| req-tenable-package-link-3 | Observation Stays On The Finding | In Development | A finding with an observation and no edge still carries the observation. | |
| req-tenable-package-link-4 | The Latest Output Wins | In Development | On an armed run, a finding whose parser ran keeps only the FOUND_IN_PACKAGE edges its latest output names; a finding not parsed this run keeps its edges. | Ruled 2026-11-19, Q63a. |
| req-tenable-package-link-5 | The Distribution Is Proven | In Development | A distribution package is keyed with the os-release ID of the one distribution its plugin's family names (`ubuntu`, `debian`, `rhel`, `centos`, `ol`, `amzn`, `rocky`, `almalinux`, `fedora`), stored on the observation as `distro`; a family the parser does not map, or a distribution `computing_core`'s `package_identity` rule refuses beside the ecosystem, gives no key, no package and no edge, and the observation stays on the finding. The first armed run after the change retires each finding's edge to the package keyed without a distribution, by -4. | Owner ruling Q95, 2026-12-13: "go for the single distro value". |

### Compliance Results
----
RID: `req-tenable-compliance-results`

Status: `In Development`

How configuration audit check results (a CIS or DISA benchmark check that passed, failed or warned) become Tenable-owned nodes. They mean something different from a vulnerability, carry different fields, and are read differently, so they have their own type.

#### Implementation

`tenable_compliance_result` (`tenable.area: finding`): one per audit check result, for every result whose plugin is of type `compliance`. Security Center assigns each audit check its own plugin id above 1,000,000, and those ids may differ between instances (documented, Tenable's audit-file pages), so the key is the finding's, `(instance_key, assertion_key)`, over the same components, and the plugin key's scanner part keeps two instances' ids apart. The result, policy value, actual value and the rest are not structured fields in Security Center; they are `cm:` elements inside the plugin output. One shared parser (`parsers/compliance.py`, registered for every compliance plugin) reads the documented elements: `cm:compliance-check-name`, `-check-id`, `-result`, `-actual-value`, `-policy-value`, `-audit-file`, `-benchmark-name`, `-benchmark-version`, `-benchmark-profile`, `-control-id`, `-functional-id`, `-informational-id`, `-full-id`, `-info`, `-reference`, `-see-also`, `-solution`, `-source` and `-error`, each stored as its own column as written (entities and whitespace included; the first occurrence when an element repeats), `null` when absent. Output with none of them has parse state `parser_failed`, never a pass. The raw `plugin_text`, severity as returned (Tenable maps Pass to Info, Warning to Medium, Fail to High), dates, state, resolution and parse state are stored as on a finding. MITRE's `nessus-to-hdf` converter (Apache-2.0) is the reference design for reading these elements, and its `compliance.nessus` fixture is the first documented fixture. Edges: `ABOUT_PLUGIN__tenable` and `ABOUT_HOST__tenable`, as on a finding. Mapping a result to a compliance control is not done here.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-compliance-results-1 | Own Type | In Development | A result whose plugin is of type `compliance` is a compliance result and never a finding; a test routes one of each. | |
| req-tenable-compliance-results-2 | Elements As Written | In Development | Each documented `cm:` element is stored in its own column exactly as written, `null` when absent, beside the raw text. | No result vocabulary is imposed. |
| req-tenable-compliance-results-3 | One Check, One Node | In Development | Two checks on one host are two nodes; a test fails if two checks with distinct plugin ids share a key. | Whether ids are per check is documented, not observed; a recording settles it. |
| req-tenable-compliance-results-4 | No Control Mapping | In Development | No compliance result is linked to a control or a `compliance_core` node by this plugin. | A later layer. |

### Tenable's Mitigation Record
----
RID: `req-tenable-mitigation`

Status: `In Development`

Security Center keeps its own record of what it found fixed. Reading it gives a resolution better grounded than ours, and Tenable's mitigation date.

#### Implementation

Every run reads, for each repository it reads, the patched view (`sourceType: patched`) with the same filter as the cumulative view, by the same paging and validation rules. A result in the patched view is written or updated with Tenable's mitigation fields (`last_mitigated`, `has_been_mitigated` as returned), `state: resolved` and `resolution_source: tenable_mitigated`; one never seen in the cumulative view is still written, as resolved. A result reported in both views in one run (Tenable mitigated it and a later scan found it again) is `current`. A repository whose patched read failed is listed as not read for resolution, and only `tenable_mitigated` resolutions from other repositories apply in that run. Precedence with filters: a result the patched view returns is resolved as `tenable_mitigated` in any run, filtered or not, because it is Tenable's positive statement about that result and not an inference from absence; a filter only narrows which such statements a run reads. The fail-closed rules of `req-tenable-scope` govern the `not_reported` fallback alone, which no incremental run applies.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-mitigation-1 | Both Views Every Run | Proposed | Each repository read is read in both the cumulative and the patched view with one filter, and the run records both reads' outcomes. | |
| req-tenable-mitigation-2 | Tenable's Record First | In Development | A result in the patched view is resolved with `resolution_source: tenable_mitigated` and Tenable's mitigation date. | |
| req-tenable-mitigation-3 | Current Wins | In Development | A result in both views in one run is `current`. | |
| req-tenable-mitigation-4 | Failed Patched Read Blocks Fallback | In Development | When a repository's patched read fails, no result in it resolves by the `not_reported` fallback. | |
| req-tenable-mitigation-5 | Positive Statement Under Any Filter | In Development | A result returned by the patched view in a run using `last_seen_within` or `min_severity` is resolved as `tenable_mitigated`, and no result in that run resolves as `not_reported`; a test covers both. | `req-tenable-scope-3` governs only the fallback. |

### Repositories
----
RID: `req-tenable-repository`

Status: `In Development`

A repository is the unit Security Center stores results in, the unit this plugin reads and resolves by, and the place the data format that tells agent data apart is declared.

#### Implementation

`tenable_repository` (`tenable.area: run`), key `(instance_key, repository_id)`, from the probe's `GET /rest/repository`: `id`, `uuid`, `name`, `description`, `type` (Local, Remote, Offline), `dataFormat` (`agent`, `IPv4`, `IPv6`, `mobile`, `universal`), `vulnCount`, `lastSyncTime`, `lastVulnUpdate` and the data lifetimes `activeVulnsLifetime`, `passiveVulnsLifetime`, `complianceVulnsLifetime` and `mitigatedVulnsLifetime` (documented), as returned; the `hostUniqueness` list last seen in it; and `state` (`req-tenable-states-7`). Edges: `HELD_BY_SECURITY_CENTER__tenable` to the Security Center. Observed hosts and scan results point at it (`RECORDED_IN_REPOSITORY__tenable`, `IMPORTED_INTO_REPOSITORY__tenable`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-repository-1 | One Node Per Repository | In Development | Each repository the credential can see is one node per scanner, rewritten when its fields change. | |
| req-tenable-repository-2 | Format Drives Path | In Development | A result's `observation_path` is `passive` when its plugin's type is `passive`, `on_board` when its repository is `agent` format, and `network` otherwise; a test covers all three. | Passive scanners observe traffic, not hosts they probe. |
| req-tenable-repository-3 | Lifetimes Kept | In Development | The repository stores its four data lifetimes as returned, `null` when absent, and `aged_out` reads them. | Ruled 2026-11-12 (Q49b). |

### Scan Results
----
RID: `req-tenable-scan-result`

Status: `In Development`

The scans Tenable ran: which, when, under what policy, and how much of the target they covered. This is a record Tenable keeps, not a scan definition, which stays out of scope.

#### Implementation

`tenable_scan_result` (`tenable.area: run`), key `(instance_key, scan_result_id)`, from `GET /rest/scanResult` with an explicit `fields` list, for results whose `finishTime` (or `startTime` while running) falls within `scan_result_window_days`: `id`, `name`, `description`, `status`, `initiator` (id only), `owner` (id only), `repository`, `scan` (id and name), `importStatus`, `importStart`, `importFinish`, `dataFormat`, `resultType`, `resultSource`, `running`, `errorDetails`, `importErrorDetails`, `totalIPs`, `scannedIPs`, `completedIPs`, `completedChecks`, `totalChecks`, `startTime`, `finishTime`, `scanDuration`, `agentScanUUID`, `details` (which names the policy), `downloadAvailable`, as returned; the list is read with `timeCompareField=finishTime`. No user's name or contact details are stored. Edges: `RESULT_OF_SECURITY_CENTER__tenable` to the Security Center, `IMPORTED_INTO_REPOSITORY__tenable` to the repository, and `RUN_BY_SCANNER__tenable` to each scanner its detail record names (`GET /rest/scanResult/{id}`, pinned fields; documented). Which scan last saw each result is a dimension, not an edge, because one scan can see tens of thousands of results and an edge per result would make the scan result a super-node (ruled 2026-11-12, Q53c). This plugin declares and seeds an open dimension `tenable.scan_result`, valued by the scan result's key (`<instance_key>#<scan_result_id>`, so two consoles' scan ids never collide). Each run reads, for every scan result in the window whose import finished, the `individual` view (`sourceType: individual`, the scan result's id, the same pinned body otherwise; documented) once, oldest first, and stamps each finding, compliance result, observed host and observed program it returns with that scan result, so the value is the newest scan that saw it. A dimension holds one value: earlier scans survive only in the node's history, and the dimension is filtered on, not traversed. An `individual` read that fails is listed as not read and changes no stamp; it never resolves anything, because the cumulative and patched views decide state. The `.nessus` step (`req-tenable-nessus-download`) adds what the file alone carries.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-scan-result-1 | Within The Window | In Development | Only scan results inside the window are read, and the window is recorded on the run. | |
| req-tenable-scan-result-2 | No Personal Data | In Development | Initiator and owner are stored as ids only. | |
| req-tenable-scan-result-3 | Status As Returned | Proposed | `status` and `importStatus` are stored as returned, with no enum. | The values are undocumented. |
| req-tenable-scan-result-4 | Scanners Named By The Detail | In Development | A scan result links to each scanner its detail record names, and a scanner not yet known is written from the fields the detail carries; a detail read refused leaves no edge and is counted. | Documented. |
| req-tenable-scan-result-6 | A Finished Result Is Read Once | In Development | A scan result Security Center lists as `Completed`, which the grid already holds as `Completed` with a live `RUN_BY_SCANNER__tenable` edge, has no detail read; its stored edges stay, and the run counts it in `scan_result_details_reused`. Any other result is read as in `-4`. | Ruled 2026-12-03 (tenable Q79c): a finished scan's scanners do not change. |
| req-tenable-scan-result-5 | Last Scan As A Dimension | In Development | Findings, compliance results, observed hosts and observed programs carry `tenable.scan_result`, the newest scan result in the window whose `individual` view returned them; a test reads two scans in order and expects the later one; a failed `individual` read changes no stamp and resolves nothing; no edge from a result to a scan result is written. | Ruled 2026-11-12 (Q53c): a dimension, to avoid a super-node. |

### Observed Hosts
----
RID: `req-tenable-observed-host`

Status: `In Development`

A host as Tenable tracks it. Tenable's notion of "a host" is its own construct, keyed its own way, so it is an observation and not a `computing_core` host; facts it reports about the host link to shared nodes.

#### Implementation

`tenable_observed_host` (`tenable.area: observation`), key `(instance_key, host_key)`, where `host_key` is derived from the record's `hostUniqueness` fields by the one function `req-tenable-findings` uses, so every result, its host and its programs agree. Written for every keyable result. It carries, as last reported: `host_uniqueness` and the component columns, `host_uuid`, `agent_uuid`, `ip`, `ips`, `dns_name`, `netbios_name` (stored here until a NetBIOS node exists), `mac_address`, `operating_system` (Tenable's guess, as returned), and the per-host facts of the host summary tool (`sumip`): the last authenticated and last unauthenticated scan times and the OS CPE, under the names the tool returns, which are undocumented and settled by the observation command. Security Center's records carry no cloud instance id (its Analysis and Hosts API pages, searched 2026-12-10, tenable-tap#60). The EC2 instance id appears only in the output of Nessus plugins 90191 (Unix) and 90427 (Windows), local checks that run on agents and credentialed scans when the instance metadata service is reachable. The parser reads both; 90427 has no public source or output, and is read by 90191's rules as the owner's best guess, to be verified in the field (A15, 2026-12-12; `req-tenable-instance-metadata-check`). When the `aws_instance_metadata` parser proves it from a current 90191 result, it is stored as `ec2_instance_id` and the host gains `TRACKS_HOST__tenable` to the `computing_core__host` keyed `(aws-ec2, <id>)`, the key aws_core writes for the same instance, so the two meet with no address (`req-tenable-observed-host-2`). Linking to `aws_core__aws_ec2_instance` is aws_core's `REPRESENTS_HOST__aws_core`, not tenable's. Edges: `RECORDED_IN_REPOSITORY__tenable` to the repository; to shared facts, `OBSERVED_AT_ADDRESS__tenable` (address), `REPORTS_DNS_NAME__tenable` (DNS name, once `computing_core__dns_name` exists) and `REPORTS_INTERFACE__tenable` (network interface by MAC), per `req-tenable-shared-facts`. The address edge is Tenable's to retire: when a later run reports a host at a different address, edge authority retires the old one. That applies only to hosts whose `host_key` does not include `ip` (universal and agent repositories, keyed by UUID). Where the repository's `hostUniqueness` names `ip` (IPv4 repositories), Security Center itself treats a host at a new address as a different host, so a new observed host is minted; the old one keeps its address edge, which stays true as history, and core's `last_observed_batch_id` shows when it was last reported. Joining the two is the reconciler's job, not this collector's.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-observed-host-1 | Same Key As Its Results | In Development | A finding's `host_key` equals its observed host's, for IPv4, universal and agent records. | |
| req-tenable-observed-host-2 | A computing_core Host Only On Proof | Implemented | The plugin writes a `computing_core__host` only when the `aws_instance_metadata` parser proves the host's EC2 instance id from a current 90191 or 90427 result (90427 by 90191's rules, the owner's best guess, A15), and only as its key: host type `aws-ec2` (the `tap.computing.host_type` dimension) and `stable_id` the id as reported, which must match `^i-[0-9a-f]{8}([0-9a-f]{9})?$` (8 or 17 hex digits, the shape aws_core accepts). A host the grid holds is named by key and never rewritten; one it lacks is created with the key alone, with `computing_core`'s default dimensions and no `tenable.*` dimension. The observed host stores the id in `ec2_instance_id` and links to the host by `TRACKS_HOST__tenable`, claimed `complete` on the observed host (partial in a drifted run), so a later run proving another id retires the old link. A run with no current proof sends no id and claims nothing, so the last id and link stay. Output that names no id, names two (an `instance-id` item, an `instanceId` item and an instance ARN, under whatever item label, must all agree; an ARN alone proves nothing), names one of another shape, or carries the plugin's own warning that the metadata appears to come from a proxy, is `parser_failed`; two different proven ids for one host prove neither and are counted (`ec2_instance_conflicts`): the id is cleared and the edge claimed with none, so a link an earlier run made is retired. Tests cover a created host, a held host left unrewritten, a host of another type sharing the id, no proof, two ids, a conflict after a link retiring it, two observed hosts on one instance, a changed id retiring the old link and a run without proof keeping it. | Owner ruling Q8a (2026-12-10, stackarmor_vdr RULING.md) lifted "never a computing_core host"; George chose this route for host groups on 2026-12-12 (Q63: "go for #3 we're working with tenable agent scans"). The field check on a live console (A27, 2026-12-13, tenable 0.3.14) showed every agent host's 90191 output failing under parser 2: its first item is an instance ARN under a label that is not letters and hyphens only. Parser 3 accepts an ARN item under any label of up to 64 characters holding no colon, still only as corroboration of the id items, and the fixture now has that observed structure with synthetic values. Verified in the field on v0.3.15 (A31, 2026-12-13): George, "all hosts show as linked to their ec2 instances after the 0.3.15 re-pull". 90427 has no public source or output; it is read as the owner's best guess (A15, 2026-12-12). |
| req-tenable-observed-host-3 | Moves Retire Edges | In Development | A UUID-keyed host reported at a new address gains the new address edge and loses the old one by edge authority; an IP-keyed host at a new address is a new observed host, and the old one's edge is left in place. A two-run test covers both. | IP-keyed identity is Security Center's own rule for IPv4 repositories. |
| req-tenable-observed-host-4 | Scan Coverage Kept | Proposed | The host summary's last authenticated and unauthenticated scan times are stored as returned, `null` when absent. | Whether a host had a credentialed scan is a FedRAMP question. |

### Observed Programs
----
RID: `req-tenable-observed-program`

Status: `In Development`

What Tenable thinks is listening on a host's port. A network scan infers the service; it does not see the program, so this is an observation, never a `computing_core` program.

#### Implementation

`tenable_observed_program` (`tenable.area: observation`), key `(instance_key, host_key, transport, port_number)`, where `transport` and `port_number` are the result's protocol and port as returned. Security Center's analysis records carry no service name, so a program is written only when a registered service-detection parser yields one: v0 registers a parser for Service Detection (plugin 22964), whose output names the service ("A web server is running on this port."). It carries `service_name`, `detecting_plugin_id` and the evidence segment; `product`, `version` and `cpe` are added with `req-tenable-product-parsers`, which fills them, and not before. Edges: `HOSTS_PROGRAM__tenable` from the observed host, and `OBSERVED_ON_PORT__tenable` to the shared port (`req-tenable-shared-facts`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-observed-program-1 | Parser Or Nothing | In Development | A program is written only from a registered service-detection parser's result; a port with no such result has no program. | No empty node per socket. |
| req-tenable-observed-program-2 | Never A computing_core Program | In Development | No `computing_core__program` is written by this plugin. | |
| req-tenable-observed-program-3 | Keyed By Host And Socket | In Development | Two services on two ports of one host are two programs; the same port on two hosts is two programs. | |

### Risk Rules
----
RID: `req-tenable-risk-rules`

Status: `In Development`

An operator's statement in Tenable that a result is accepted, or should be read at another severity. These are Tenable's deviation record, the counterpart of Anchore's VEX annotations, and a finding only carries a flag that one applied.

#### Implementation

`tenable_accept_risk_rule` and `tenable_recast_risk_rule` (`tenable.area: risk`), keys `(instance_key, rule_id)`, from `GET /rest/acceptRiskRule` and `GET /rest/recastRiskRule`: `id`, `repository`, `organization` (id), `user` (id only), `plugin`, `hostType`, `hostValue`, `port`, `protocol`, `expires` (`-1` when unset), `status`, `comments`, `createdTime` and `modifiedTime`, and on a recast rule `newSeverity` and `order`, as returned, plus `state` (`req-tenable-states-7`). A rule's `expires` is stored as returned; a consumer must compare it with the current time itself. `comments` is operator text and is stored as returned under the same stance as plugin output (`req-tenable-findings-9`). Edges: `COVERS_PLUGIN__tenable` to the plugin, `COVERS_REPOSITORY__tenable` to the repository, and, when `hostType` is `asset`, `COVERS_ASSET_LIST__tenable` to the asset list `hostValue` names (`req-tenable-asset-lists`). No edge to individual findings is written in v0, because a rule covering all hosts would fan out across the fleet; which findings a rule covers is the finding's own `accept_risk` or `recast_risk` flag.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-risk-rules-1 | Rules As Returned | In Development | Rule fields are stored as returned, with the user as an id only. | |
| req-tenable-risk-rules-2 | No Finding Fan-Out | Proposed | No edge runs from a rule to a finding. | |
| req-tenable-risk-rules-3 | Never Applied By This Plugin | Proposed | No rule changes a finding's state or severity here. | Tenable already applied it. |
| req-tenable-risk-rules-4 | Asset Scope Is An Edge | In Development | A rule whose `hostType` is `asset` links to that asset list; a rule naming an asset list not read records the edge as unwritten and counts it. | Ruled 2026-11-12 (Q53a). |

### Asset Lists
----
RID: `req-tenable-asset-lists`

Status: `In Development`

Security Center's named host groups. Risk rules, scans and groups refer to them, so a rule scoped to an asset list needs a node to point at. Ruled 2026-11-12 (Q53a): definitions now, membership later.

#### Implementation

`tenable_asset_list` (`tenable.area: risk`), key `(instance_key, asset_id)`, from `GET /rest/asset` with pinned `fields`: `id`, `uuid`, `name`, `description`, `type` (documented: `static`, `dynamic`, `combination`, `dnsname`, `ldapquery`, `watchlist`, among others), `typeFields`, `tags`, `createdTime`, `modifiedTime`, and `state`. The definition is under `typeFields`, not at the top level of the asset object, where Security Center leaves it empty (tenable-tap#111); Tenable's API page lists `typeFields` among the list read's fields and shows no response with the definition at the top level, so there is no top-level fallback. Four members are stored and nothing else of `typeFields`: `definedIPs` as returned (`defined_ips`) and as its entries (`defined_ranges`), `definedDNSNames` likewise (`defined_dns_names`, `defined_dns_name_list`), and `rules` and `combinations` as JSON data, not text. An entry list splits on commas and whitespace and keeps each entry as returned (an address, an `a-b` range or a CIDR block, IPv4 or IPv6), with no normalisation. An LDAP-query list's `typeFields` (its query, and any LDAP server or credential reference) is held while the run reads it and never stored; storing the query is a follow-up on tenable-tap#111. Each operand a combination tree names, at any depth, by `id` or else `uuid`, becomes `COMBINES_ASSET_LIST__tenable` from the combination list to that list when the same read returned it; an operand the read did not return, or one naming no list, gets no edge and counts `asset_list_operands_unresolved`. The edge is a reference, not containment. Every list read claims its outbound combination edges, `partial` when one of its operands went unresolved or the run drifted, so a tree that changes loses the operands it dropped and nothing is retired on what the read could not see. A response nested past the transport's depth ceiling (`req-tenable-transport-10`) is refused whole and recorded as not read; no list of it is stored partly. The observation command records, per list type, which of the four members the list read's `typeFields` carried (`assetlist-typefields`), counts only. Membership is not stored: Security Center recomputes it, so a membership edge would be a snapshot (`req-tenable-asset-list-membership`, Backlog). `COVERS_ASSET_LIST__tenable` from risk rules (`req-tenable-risk-rules-4`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-asset-lists-1 | Definition As Returned | Proposed | An asset list's type and definition fields are stored as returned, with no evaluation. | |
| req-tenable-asset-lists-2 | No Membership In v0 | Proposed | No edge from an asset list to a host or address is written. | Backlog. |
| req-tenable-asset-lists-3 | No Credentials Stored | Proposed | No asset-list field holds a bind credential or credential reference: of `typeFields` only `definedIPs`, `definedDNSNames`, `rules` and `combinations` are stored. | tenable-tap#111: `typeFields` is read whole, so an LDAP-query list's is held in memory during the run (Q192c: collectors keep out secrets, not data); a test feeds `ldap` and `password` keys and finds neither stored. |
| req-tenable-asset-lists-4 | Definition From typeFields | In Development | The definition comes from `typeFields`: the ranges and DNS names as returned and as entry lists, IPv4 and IPv6 alike, and the rule and combination trees as JSON data; a value at the top level of the asset object is not read. | tenable-tap#111. |
| req-tenable-asset-lists-5 | Combination Operands As Edges | In Development | A combination list has `COMBINES_ASSET_LIST__tenable` to each list its tree names that the same read returned, once per list; an operand it cannot resolve gets no edge and is counted, and the list's claim is then `partial`. | tenable-tap#111. |

### Shared Facts
----
RID: `req-tenable-shared-facts`

Status: `In Development`

What a result establishes as fact is written to, or linked with, the shared `computing_core` node, so Tenable's data meets every other source's at the same address, port, name or interface.

#### Implementation

Addresses and ports are built (owner ruling Q90, 2026-12-13, TENABLE-4b D1): `computing_core` now keys `ip_address` and `port` on the network dimension beside columns. DNS names wait for `computing_core__dns_name`, and interfaces for a host-keyed design, because `computing_core` now keys `network_interface` by its host and interface name, not by MAC (Q90, 4b D2). The network keys reference the network dimension node by its id, not its dotted name (a core ruling); this spec writes the dotted name `tap.computing.network_name` for readability. The configuration's `network_name` is a value of that dimension, and `computing_core`'s `network` node of the same name carries its ranges and description; this plugin writes no `network` node.

- `computing_core__ip_address`, key `tap.computing.network_name` plus `address`: from a result's `ip`, on `Internet` when the address is public (Python's `is_global`) and on the configuration's `network_name` otherwise, as `computing_core` keys addresses (`req-computing-core-ip-6`). Loopback, wildcard and link-local addresses, and a value that is not an address, are refused by `computing_core`, so no fact is written for them; each distinct refused value is counted once on the run, and its result is still stored.
- `computing_core__port`, key the address's plus `transport` and `port_number`: from a result whose port is not `"0"`. A port whose transport `computing_core` does not take (it takes `tcp`, `udp`, `sctp`) or whose number is not 1 to 65535 is refused and counted the same way; the finding then has no port edge.
- `computing_core__dns_name`, key `tap.computing.network_name` plus the canonical name: from a result's `dnsName`. This type does not exist in `computing_core` yet; it and `REPORTS_DNS_NAME__tenable` arrive with this requirement's build (the fourth PR), after the `computing_core` change that adds it.
- `computing_core__network_interface`, key `tap.computing.network_name` plus `mac_address`: from a result's `macAddress`. Which results carry a MAC that belongs to the host (and not to a router between it and the scanner) is unobserved, so these edges are written only for results whose path a recording shows to be trustworthy, and until then only from `agent` repositories.

Each finding claims both `ABOUT_PORT__tenable` and `ABOUT_ADDRESS__tenable`, each observed host `OBSERVED_AT_ADDRESS__tenable` and each program `OBSERVED_ON_PORT__tenable`, so a later armed run that reports them elsewhere retires the old edge by edge authority (`req-tenable-observed-host-3`); a fact refused this run sends no edge, so the old one retires too. The values sent are converted as `req-tenable-response-contract` states (integer `port_number`, lower-case `transport`, canonical address with IPv4-mapped IPv6 written as IPv4); Tenable's own node keeps the value as returned. Facts come from any result that reports them, network or on-board, because an agent's or a credentialed scan's report of its own address is as true as a network scan's. A fact node is written only with its key fields and is never rewritten when it already exists; shared nodes receive no Tenable dimension. Tenable's view of a fact is an edge from its own node (`ABOUT_PORT__tenable`, `ABOUT_ADDRESS__tenable`, `OBSERVED_AT_ADDRESS__tenable`, `OBSERVED_ON_PORT__tenable`, `REPORTS_DNS_NAME__tenable`, `REPORTS_INTERFACE__tenable`).

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-shared-facts-1 | Network From The Configuration | In Development | Every private address and port fact carries the run configuration's `network_name`, and every public one `Internet`; a finding with a port links its port, one with port `"0"` its address, an observed host its address and a program its port. | Public on `Internet` follows `req-computing-core-ip-6`. |
| req-tenable-shared-facts-2 | Written Bare, Never Rewritten | In Development | A fact node is created with only its key fields (and, for an address, its IP `version`, which `computing_core` would otherwise default to 4 and so get wrong for IPv6), and an existing one is not rewritten. | |
| req-tenable-shared-facts-3 | Refusals Counted | In Development | An address `computing_core` refuses is counted on the run and its result is still stored. | |
| req-tenable-shared-facts-4 | No Port Zero | In Development | A result with port `"0"` yields no port fact. | Port 0 marks a host-level result. |
| req-tenable-shared-facts-5 | MAC Only When Trustworthy | Backlog | An interface edge is written only from a result path the spec lists as carrying the host's own MAC. | Waits for a host-keyed interface design: `computing_core` keys `network_interface` by host and interface name (owner ruling Q90, 4b D2). |
| req-tenable-shared-facts-6 | Own Dimensions On Own Nodes | In Development | This plugin stamps its dimensions (`tenable.area`, `tenable.instance`) only on the types it owns; a test asserts no shared `computing_core` node it writes or links carries a `tenable.*` dimension. | Standing rule, ruled 2026-11-12, to be reviewed as the plugin is used. |
| req-tenable-shared-facts-7 | IPv4-Mapped Written As IPv4 | In Development | A result reporting `::ffff:10.0.0.5` writes or links the same address node as one reporting `10.0.0.5`. | Otherwise one address is two nodes. |

### The Observation Command
----
RID: `req-tenable-observe`

Status: `In Development`

An instrument for the first sessions against a real instance, and for any later one: it reads an instance through the guarded transport in a fixed order, records every raw response locally, and reports which assumptions the responses settled. It is not the collector and writes nothing to the grid. It exists so shapes are observed before they are parsed.

#### Implementation

`tap_plugin/tenable/observe.py`, run as `python -m tap_plugin.tenable.observe --list` to see the envelopes and `--key <key> --settings <file>` to observe one, where the file holds the settings of that instance's run configuration (`req-tenable-run-configuration`) and is required, since the envelope holds none (`--dry-run` prints the plan and sends nothing). Every analysis query it sends carries the settings' scope filters, built by the same module the collector uses (`tap_plugin/tenable/scope.py`), and a repository outside `scope.repository_ids` is listed as not read; a query's own `repositoryIDs` filter naming a repository outside that scope is refused, not trusted (AI review on PR 7). `exclude_plugin_ids` and `max_records`, which act on records after the read, are the collector's; the report names them when set, and while `exclude_plugin_ids` is set the command refuses `--record-bodies`, since a saved body could hold findings it excludes (the scope mapping arrived with the collector, as ruled 2026-11-13, Q56b). The report prints text the instance chooses (feed names, hostUniqueness lists, data formats, filter names) only from known lists, and the version as its dotted number; anything else is counted. `shapes.json` keeps an object key shaped like a field name as received, so a key that is itself instance data, such as a short host name used as a map key, is kept there; keys of any other shape are counted. That file is owner-only and never inside a repository, and the no-host rule of `req-tenable-observe-3` binds the report (ruled 2026-11-13, Q57a). It reads, through the allowlist only: the probe reads, the repository list, a first page of findings per repository, a sampled plugin's `GET /plugin/{id}`, the valid filter names (by sending a known-bad filter, which the allowlist permits as an ordinary analysis query), a ranked count of findings by plugin id so the first parsers are chosen from data, the field names (never values) returned by the host summary (`sumip`) and the service, OS and software list tools, the `hostUniqueness` lists seen per repository format, one compliance result's element names if the instance has any, whether results carry `checkType` values that distinguish remote from local checks, whether accepted results appear without an `acceptRiskStatus` filter, whether results carry `lastMitigated`, `vulnUUID` and `vulnUniqueness`, and the request shapes `req-tenable-response-contract-7` lists as disputed. By default a run saves **shapes only**: per response its status, the header names that cannot carry a credential, and the field names, types and counts, with every value of `pluginText` and of any host or asset field omitted. Saving raw bodies needs the explicit `--record-bodies` flag, because they can hold credentials the plugin output carried (`req-tenable-findings-9`); with it a response is saved as one JSON file with its body under a private directory outside any repository, the path is printed, and the report reminds the operator to delete it when done. The report prints shapes, counts and statuses, never a body, a key, or a host or asset name. Under `--record-bodies`, any value equal to a key in the envelope is replaced before the body is saved, and the replacements are counted. A step with a missing prerequisite is recorded as *not read* with the reason. The report ends with the assumptions ledger, `tap_plugin/tenable/observe_assumptions.json`, one entry per open assumption this spec names (each with the ACID that depends on it), marking each settled, contradicted or not reached by this run. Recordings are never committed; a fixture is committed only after the operator has reviewed a trimmed copy.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-observe-1 | Only The Allowlist | In Development | Every request passes the transport's allowlist; a path outside it is refused before any request. | |
| req-tenable-observe-2 | Local And Private | In Development | Recordings are written outside any repository, judged on the resolved path; the recordings directory and a root the operator names are never symbolic links (a link above them is followed, and the resolved path is what is judged), with owner-only permissions, and nothing is written to the grid. | The repository is public. |
| req-tenable-observe-3 | Nothing Sensitive Printed; Shapes By Default | In Development | The report and recordings contain no key in any form, and the report contains no body, hostname, IP or asset name; text from an instance is stripped of non-printable characters and bounded before printing. Without `--record-bodies`, nothing saved holds a `pluginText` value or a host or asset name. | |
| req-tenable-observe-4 | Not Read Is Recorded | In Development | A step that cannot run is recorded as not read with the reason, never as empty. | |
| req-tenable-observe-5 | Dry Run Sends Nothing | In Development | `--dry-run` and `--list` send no request. | |
| req-tenable-observe-6 | Ranks Plugins For Parsers | In Development | The report ranks plugin ids by finding count so parsers are written for what the instance actually returns. | |
| req-tenable-observe-7 | Raw Bodies Are Opt-In | In Development | Raw bodies are saved only under `--record-bodies`, in an owner-only directory the command refuses to create inside a repository, with the path printed and a deletion reminder; a fixture is committed only from a trimmed copy the operator has reviewed. | Raw plugin output can carry credentials. |
| req-tenable-observe-8 | Echoed Keys Replaced | In Development | Under `--record-bodies`, a response echoing either key has it replaced before saving, and the report counts replacements; a test feeds an echoing fixture. | Anchore's `observe-3`. |
| req-tenable-observe-9 | Every Operation Accounted For | In Development | The report lists every allowlisted operation as read or not read with the reason; a test fails when the allowlist gains an operation the command does not account for. | Anchore's `observe-6`. |
| req-tenable-observe-10 | Assumptions Ledger | In Development | The ledger file lists every open assumption with its dependent ACID, and the report marks each settled, contradicted or not reached. | Makes "observed" checkable. |

### The Instance-Metadata Field Check
----
RID: `req-tenable-instance-metadata-check`

Status: `In Development`

No real output of plugin 90191 or 90427 is public (searched 2026-11-12 and again 2026-12-12: Tenable's plugin pages and changelogs, its API documentation, GitHub code, community and blog posts), so the `aws_instance_metadata` parser reads the shapes the published NASL source of 90191 builds and the owner's best guess for the rest (A15, 2026-12-12: "take your best guess for how it works, then we'll run it in the field to verify ... generate a test script that we can run to confirm on hosts that have the plugin installed ... we can file their findings as an issue"). This check is that script: a field operator runs it on an instance where tenable-tap has collected, and pastes its output into a new issue.

#### Implementation

`manage.py tenable_instance_metadata_check --as <username> [--instance <instance name>]`, shipped in the wheel (`tap_plugin/tenable/management/commands/`, logic in `tap_plugin/tenable/instance_metadata_check.py`). It runs as the named user, who must hold `grid.read`, reads the stored observed hosts and the stored 90191 and 90427 results through the models' default managers, and writes nothing. Per console (numbered, never named) it prints the counts of observed hosts, agent hosts (an `agent_uuid` is stored), hosts with 90191 and with 90427 output, hosts linked to an EC2 instance (`ec2_instance_id` stored), hosts with output but unlinked, and agent hosts with neither output, and the results per shape matched. Hosts whose output, shape, fields and link state agree form one group, printed once with its host count; each group shows, per result: the plugin, its stored plugin version as a dotted number, the result state, the stored parse state, the shape the installed parser matches today (or `no match: <why>`, a fixed reason), the names of the result fields Security Center returned (read back through the collector's own field map), the `hostUniqueness` list, the fields cut at the size limit, and the output's structure. The structure keeps every line, its leading whitespace, bullets, separators and blank lines; an item label is kept only when it is on the fixed list of AWS identity-document keys and metadata categories, else printed as its case shape (`<label:camelCase>`); a word on a non-item line is kept only when it is on a fixed word list; every value becomes a placeholder naming its kind (`<instance-id>`, `<12-digits>`, `<ipv4>`, `<arn>`, `<region>`, `<dotted-name>`, `<word>`, ...).

| ACID | Title | Status | Criteria | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-instance-metadata-check-1 | Safe To Paste As It Is | In Development | The output names no host, console, address, id or other value an instance chose: labels and words only from fixed lists, field names only in field-name shape, everything else a placeholder; before printing, the report is checked for every identifying value it read (the console name, addresses, names, UUIDs, instance ids, host keys) and refused, printing nothing, if one appears. The reader must hold `grid.read`. A test feeds real-looking values (instance, account, AMI and VPC ids, an ARN, private and public addresses, MAC, internal and corporate host names, a host name as an unknown label and in prose) and asserts none appears; another asserts the refusal. | Owner ruling A15 via atc2, 2026-12-12: "Its output must be safe to paste into a GitHub issue as-is". |
| req-tenable-instance-metadata-check-2 | The Structure Of The Output | In Development | Line order, leading whitespace (a tab shown as `<tab>`), bullets, the spacing around item separators and blank lines are kept exactly, so an indentation or order difference from the parser's shapes shows; trailing whitespace is dropped and words on a prose line are rejoined by single spaces. | |
| req-tenable-instance-metadata-check-3 | Which Shape Matched | In Development | Each result shows the shape the installed parser matches, or `no match:` with the parser's fixed reason, and the counts tell linked, unlinked and no-plugin hosts apart. | |
| req-tenable-instance-metadata-check-4 | Any Plugin's Shape | Implemented | `--plugin <id>` and `--family <name>` (each repeatable) report the stored results of those plugins instead. For each plugin they show the result count, the parse states and whether it was selected by a requested family; no family name is printed, the operator's own included, because a console's family names are its data. For each distinct shape they show the count, the shape the registered parser reads today (or that none does) and the structure with every value a placeholder. The same safety holds as `-1`: labels and words from fixed lists, every labelled value as its kind (versions and paths, Unix, Windows and UNC, as `<version>` and `<path>`), and a leak check refuses the report if an identifying value it read would print. A non-digit plugin id is refused. | Owner ruling Q90, 2026-12-13 (TENABLE-2 D5): verify the version-check form, and any other plugin's form, the way A15 verified 90191. Run on the field with `--family` (A33, 2026-12-14, tenable 0.3.18): seven plugins reported, no family name printed, every value a placeholder. |

### FIPS Posture
----
RID: `req-tenable-fips`

Status: `Proposed`

The plugin is built to be usable in a FIPS-mode deployment, so its crypto posture is checked and not assumed.

#### Implementation

The runtime dependencies are `pytenable` and its base requirements, which at the surveyed version (26.10.1) are pure Python or reach TLS through `requests` and the system OpenSSL; the `pkcs12` and `all` extras, which add `cryptography` and its bundled OpenSSL, are never installed. `[fips]` in the manifest declares what `validate_plugin --strict`'s `crypto-providers` check reports, which this spec does not predict; whether `pydantic`'s compiled core or any other transitive dependency is reported is unobserved. The plugin runs no third-party binary.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-fips-1 | Declared From The Validator | Proposed | The `[fips]` table matches what `crypto-providers` reports at strict level, with a `reason` when `uses-nonvalidated`. | |
| req-tenable-fips-2 | No Bundled-OpenSSL Extra | Proposed | No dependency or extra that bundles its own OpenSSL is declared. | Ties to `req-tenable-transport-5`. |

### Event Time
----
RID: `req-tenable-event-time`

Status: `In Development`

Core's event time (`req-grid-entity-event-time` in `tap_grid/specs/spec-grid-entity.md`, tap 0.4.7 and later) puts when a thing happened or held in the world on the entity row, so one window search covers every type. Every model states which of its fields says so, or that it has none.

Security Center sends every time as a count of seconds since 1970, as a string, and this plugin stores it exactly as sent (`req-tenable-response-contract`). Core's rule 22 keeps that form in the model; a declaration names a reader function that core calls with the stored value whenever it derives the spine (rules 23 to 28, ruled 2026-11-22 on Issue# 1284 - tap). No collector converts a time, and no field changes.

#### Implementation

`tap_plugin/tenable/event_time.py`: `from_tenable_epoch`, named by every declaration by its import path (`TENABLE_EPOCH`). It returns nothing for `-1` and `0`, which Security Center sends for a time it does not have (`expires` on a rule that never expires, `finishTime` on a scan still running), and hands every other value to core's `from_epoch_seconds`, which reads `-1` and `0` as real instants on purpose. It is pure. A value core's reader refuses is an unreadable value: no event time for the row, a warning, and the write goes on.

| Type | Declaration | Why |
| --- | --- | --- |
| `tenable_finding`, `tenable_compliance_result` | `Interval(start="first_seen", kind="first_seen")`, no end | Core declares a finding at its creation (rule 13); `firstSeen` is Tenable's nearest. `lastSeen` is the latest sighting, not an end (rule 7). `lastMitigated` would be a stated end, but a reader sees one value, and whether Security Center keeps it on a finding that returns is unobserved (`req-tenable-mitigation`); until a recording shows it, the interval stays open. |
| `tenable_plugin` | `Moment("plugin_pub_date", "published")` | The plugin's own publication. `pluginModDate` is the last edit, which rule 13 excludes. |
| `tenable_scan_result` | `Interval(start="start_time", end="finish_time", kind="occurred")` | The scan's run; a running scan's unset finish leaves it open. |
| `tenable_accept_risk_rule`, `tenable_recast_risk_rule` | `Interval(start="created_time", end="expires", kind="created")` | `expires` is the end Security Center states; `-1` (never) leaves it open. |
| `tenable_asset_list`, `tenable_scan_zone` | `Interval(start="created_time", kind="created")` | Long-lived objects from their creation (rule 8); no end is stated. |
| `tenable_security_center`, `tenable_scanner`, `tenable_plugin_family`, `tenable_observed_host`, `tenable_observed_program`, `tenable_repository`, `tenable_scan_run` | `NO_EVENT_TIME` | No world time is stored: a repository holds only sync times, and the scan run's times are collection time, which is never declared (rule 13). |

No edge type declares one: none carries properties. Changing what `from_tenable_epoch` returns changes what stored spine values mean with no change of definition, so it raises each declaring type's version by hand and runs core's re-derive pass (rule 28); `tenable.model_versions.json` records each type's definition.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-event-time-1 | Every Type Declares | In Development | Each of the fifteen node types declares the event time in the table above or `NO_EVENT_TIME`; plugin validation passes with `TAP_REQUIRE_EVENT_TIME_DECLARATION=1`. | `TestTheDeclarations`. |
| req-tenable-event-time-2 | Unset Is No Time | In Development | The reader reads an epoch string as that instant in UTC, returns nothing for `-1` and `0` as text or number, and raises on a value that is not a count. | `TestTheReader`; seeded: with no markers, seven tests fail. |
| req-tenable-event-time-3 | The Field Stays As Sent | In Development | For each timed type, a stored epoch string sets `event_start` to that instant at precision `second` and the `tap.time` kind, and the field still holds the string; an unset start leaves no event time. | `TestOnTheSpine`. |
| req-tenable-event-time-4 | Only A Stated End | In Development | A finding with a later `last_seen` stays open; a risk rule ends at `expires` and stays open at `-1`; a scan result with an unset finish stays open. | `TestOnTheSpine`. |

### The Standard Pages
----
RID: `req-tenable-pages`

Status: `Implemented`

A stack with this plugin and no page plugin had nowhere to see what was collected. On 2026-12-13 the maintainer, having seen anchore-tap's standard pages, asked for the Tenable collector to have something similar. These pages read this plugin's own nodes, so they work on a stack that has only this plugin's dependencies. They are modelled on anchore-tap's `req-anchore-pages` and follow its rules.

`grift/pages.grift.json`, registered as the `pages` bundle. One batch (v0.3.0): 4 pages, 31 panels, 20 searches. Every panel is a tap_web standard type (`table_panel`, `stat_card_panel`, `chart`, `text_panel`, `html`); every search is Gryphon. The plugin adds no Python, template, stylesheet or script for them.

| Page | Slug | Kind | Job |
| --- | --- | --- | --- |
| Tenable Vulnerabilities | `/tenable` | board | Someone deciding what to patch sees what Tenable currently reports: open results by host as a chart, each host by severity, by known-exploited result and by fix, then by plugin, then by host and port, and opens a host. |
| Tenable Hosts | `/tenable/hosts` | board | Someone checking coverage sees every host Tenable tracks and which carry open results. |
| Tenable Host | `/tenable/host?host=` | profile | Someone who picked a host sees Tenable's record of it and every result on it, current and resolved, Info included. |
| Tenable Collection Health | `/tenable/health` | board | Someone asking whether to trust the other three sees every run, whether a filter narrowed it, the console version it met, and the consoles read. |

#### Design

- **Summary tiles.** Vulnerabilities: open (rated Low or above), Critical or High, exploit available, resolved. Hosts: hosts. Health: runs, incremental runs, version not observed. The host profile has no tiles: a count of 0 for a host outside the run's scope would read as clean.
- **Info is left out of the boards.** The vulnerabilities page counts and lists results rated Low or above, and says so; Info results are scan facts rather than things to fix. The host profile shows every result, Info included.
- **Exploit available is Tenable's own flag.** The card and column read the plugin's `exploitAvailable` and say that it is not CISA's Known Exploited Vulnerabilities list.
- **CISA KEV comes from the plugin's own xrefs (2026-12-15, Q149 a).** Anyone running Tenable is expected to carry the `CISA-KNOWN-EXPLOITED` reference in plugin xrefs ("anyone running tenable should be enriching to get kev"; a field check found it on 20 of 2129 plugins, A69). What To Fix has a CISA KEV column read from the plugin's `cisa_known_exploited` (`req-tenable-plugin-10`): yes, no, or blank where the plugin was not read or returned no xrefs. Under each host by severity, a Known Exploited By Host table gives one row per host and severity with how many current results rated Low or above have a plugin on the list. Gryphon has no conditional count, so a KEV count cannot sit as a column on the host-and-severity rows; the KEV-only grouped table is what it can express, under the same `WORKAROUND(unified-systems-com/tap#1973)`. There is no KEV tile.
- **Open results by host (2026-12-15, maintainer request).** Under the tiles, full width, a `chart` panel draws one bar per host stacked by severity (Critical, High, Medium, Low in that order, coloured by the severity tokens), from one search returning host, severity and count, pivoted by the chart's `series_by`. A host is labelled by its name on the grid (DNS name, else IP), so hosts that share a name share a bar. The chart's own row cap is the platform default; the plugin sets none.
- **Each host by severity, and by fix (2026-12-15, maintainer request, Q149 b).** Two tables follow the chart: one row per host and severity with a count, and one row per host and plugin solution text with a count, each ordered by host so a host's rows sit together, the host linking to its profile. The maintainer asked for one row per host with a column per severity and the host's fixes in one cell; Gryphon has no conditional count, pivot or `collect()`, and the table's `group_by` groups by fixed prefix rules rather than by a value, so the long ordered rows are the interim, tagged `WORKAROUND(unified-systems-com/tap#1973)` on their tests in `tests/test_pages.py` and replaced when that lands. Solution text is written by the `plaintext` formatter.
- **The plugin and result tables always page (Q149 c).** `show_all_rows: false` leaves out the Rows selector's `All` entry, so What To Fix and Where It Is stay paged at the 25-row default.
- **Severity columns sort by rank**, with the table's `severityRank` sorter, not alphabetically. (v0.1.0 named a `number` sorter the table schema does not accept; v0.2.0 removes it.)
- **A row of What To Fix is a plugin and a severity.** Its count is of results, one per host and port, because Gryphon v0 has no `COUNT(DISTINCT)`; the meaning line says so.
- **Three states.** A host or plugin the run configuration excluded is not read, so it has no rows, which the meaning lines say; a resolved result says whether Tenable mitigated it or a complete read stopped returning it; Risk Accepted and Recast show Tenable's own rules.
- **Links.** A host's name opens the host page by its entity id; a run links to its collection job, whose report holds what the scope left out. An `html` panel at the top of every page links the three boards.
- **Dates** come from each node's event time on the core spine (`req-tenable-event-time`), so the standard table's date formatter reads them.

#### What these pages do not do

- **No fixed version.** Tenable states the fixed version inside each result's output, which `package_observations` holds as a list on the finding. Gryphon refuses an index step inside the `data` lane ("only dot-steps are supported in v1") and a dot-step into a list reads null, so no table can show it; that is a missing Gryphon capability, reported rather than built. The plugin's solution text is shown instead.
- **No patch-publication date.** Tenable's `patchPubDate` is epoch-second text and is not the plugin's event time, so the standard table cannot show it as a date.
- **No scope-dropped counts.** What the run's scope left out (`tenable.scope_dropped`) is in the run's report, not on a node; the health page says so and links each run's collection job.
- **No distinct host counts per plugin**, for the `COUNT(DISTINCT)` reason above.
- **No sort from the search on plain traversal tables.** Gryphon refuses `ORDER BY` on a traversal's plain rows (it accepts it on an aggregate, which the host tables use), so those tables arrive unsorted and the reader sorts by a column.
- **No compliance results, scan results, risk rules or asset lists yet.** The data is on the grid; the pages for it are not written.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-pages-1 | Four Pages | Implemented | The bundle defines exactly the four pages above at those slugs and registers as `pages`; the host page is not discoverable. | `tests/test_pages.py::TestBundle`. |
| req-tenable-pages-2 | Standard Panels Only | Implemented | Every panel is a tap_web standard type; each table, tile and chart reads exactly one search and shows only fields that search returns; every table and chart config validates against its panel's schema; every search is read by a panel; no tile claims CISA KEV. | `::TestBundle`. Before v0.3.0 no panel named KEV at all; `req-tenable-pages-7` now lets a column and a table claim it from the plugin's xrefs. |
| req-tenable-pages-3 | Own Vocabulary | Implemented | Every search names only `tenable__` and `computing_core__` types. | `::TestBundle`. |
| req-tenable-pages-4 | The Searches Run | Implemented | Imported through the real importer over a grid the collector filled, every search executes; Info is left out of the board counts; current and resolved results are counted apart; an unknown host is no rows, not an error. | `::TestSearchesOnACollectedGrid`. |
| req-tenable-pages-6 | Hosts On The Board | Implemented | The vulnerabilities page shows, under its tiles, a full-width chart of open results per host stacked by severity, then one table of host and severity counts and one of host and solution counts, both ordered by host; solution text is plain text; the plugin and result tables never offer `All`. | `::TestBundle`, `::TestSearchesOnACollectedGrid`. Maintainer request 2026-12-15 and Q149 b, c. |
| req-tenable-pages-7 | CISA KEV From Xrefs | Implemented | What To Fix shows a CISA KEV column read from the plugin's `cisa_known_exploited`; the vulnerabilities page shows, after each host by severity, one row per host and severity with how many current results rated Low or above have a plugin on the list, ordered by host and linking the host; every panel that claims KEV reads `cisa_known_exploited`, the exploit card still says it is not CISA KEV, and no tile claims KEV. | `::TestBundle::test_kev_is_claimed_only_from_the_plugins_xrefs`, `::TestSearchesOnACollectedGrid`. Owner ruling Q149 a, 2026-12-15. |
| req-tenable-pages-5 | Rendered | In Development | Each page renders in a browser with its rows and no console error. | On 2026-12-13 each page's server HTML rendered with its panels and no error, and every search returned its rows against a dev stack filled with invented data through the collector. A browser screenshot is not yet taken: the host lacks Chromium's system libraries. |

### v0 Non-Goals
----
RID: `req-tenable-nongoals`

Status: `Proposed`

What this plugin deliberately does not do, and who owns it.

#### Implementation

- **No severity or risk mapping, and no cross-scanner consolidation.** A later layer, after Tenable's data is on the grid.
- **No mapping to compliance or VDR factors.** The VDR plugins own that.
- **No writes to Security Center**: no launching or editing scans, accepting or recasting risk, asset edits or user management. The transport refuses them.
- **No session or token login, and no Security Center older than 5.13.**
- **No saved queries and no CSV download.** `req-tenable-scope-7`; the JSON path carries structure.
- **No custom page surface.** The standard pages (`req-tenable-pages`) use only tap_web's standard panels; a panel type, template, stylesheet or script of this plugin's own would be its own requirement.
- **No scheduling or credential minting.** The grid's collector scheduling and the operator own them.
- **No Tenable users, groups, roles or scan definitions as nodes.** Users and groups hold personal data (names, contact details, and a group's asset reach, which the run records only as an id); scan results, scanners and zones are nodes (`req-tenable-scan-result`, `req-tenable-scanners-zones`) because they record what Tenable did and with what.
- **Deliberately not read:** credentials (`/credential`; even with secrets masked they carry account names and vault settings), tickets (deprecated in Security Center 6.9), report definitions and reports (`encryptionPassword` field, and their content derives from results already read), scan policies and audit files as configuration, alerts, and the Director (`/mgmt/*`) and Enclave Security (`/tes/*`) APIs, whose deployments the probe refuses (`req-tenable-probe-7`).
- **One organisation per console in v0.** A second organisation's credential on the same console is `req-tenable-multi-org`.
- **Tenable's console-wide host store (`/rest/hosts`) is not read in v0** (ruled 2026-11-12, Q53b): it holds one record per machine across the console, while an observed host is per repository, and whether its UUID equals the analysis `hostUUID` is undocumented; its exposure scores already arrive on each finding. Revisited when a recording shows the UUID relation (`req-tenable-host-assets`, Backlog).
- **No event (LCE), mobile, user or web-application data**, and none of the summary tools that only aggregate results by plugin, severity or CVE, which can be derived from the results on the grid.
- **No cross-source reconciliation.** Linking Tenable's observations to other sources' nodes is `req-tenable-reconciler`.
- **The `dcom` axis is not adopted in v0.** No type is stamped and the plugin does not depend on `dcom`; sibling collectors do not either. Adopting it later is a manifest dependency and a stamping change, and it is the operator's call, not this plugin's default.
- **Backlog, not non-goals:** finding-level CVE narrowing (conditional on a recording showing a need), host software enumeration, product and version parsers, per-scan `.nessus` enrichment, cross-source reconciliation, the cloud transport, named scopes, a vendor drift check, asset-list membership and several organisations per console.

#### Acceptance Criteria

| ACID | Title | Status | Description | Notes |
| --- | --- | --- | --- | --- |
| req-tenable-nongoals-1 | No Write Path Exists | Proposed | A test asserts that no allowlist entry sends a mutating operation. | |
| req-tenable-nongoals-2 | No Custom Panel Type | Proposed | The manifest declares no panel type; pages are data over standard panels. | Until 2026-12-13 this read "No Page Ships"; superseded by `req-tenable-pages`. |

## Model catalog

Design-time. Superseded by the manifest when the owning requirement is `Implemented`.

| Model | Entity type | Category | Rationale |
| --- | --- | --- | --- |
| Tenable Security Center | `tenable__tenable_security_center` | run | One per console, keyed by the operator's `instance_name`; where it was last reached, its last reported install UUID, each configuration's credential view, its reported version and `network_name` are facts on it, not in its key. |
| Tenable Scanner | `tenable__tenable_scanner` | run | A scan engine the console manages, active or passive; inventory, read optionally. |
| Tenable Scan Zone | `tenable__tenable_scan_zone` | run | A group of scanners and the ranges they cover. |
| Tenable Scan Run | `tenable__tenable_scan_run` | run | Keyed `(instance_key, run_id)`, the id minted once per run, so every edge in the run's batch resolves to one node. |
| Tenable Plugin | `tenable__tenable_plugin` | plugin | Its own node, because many findings share one plugin and the plugin changes on its own schedule. |
| Tenable Plugin Family | `tenable__tenable_plugin_family` | plugin | Many plugins share one; rules and policies name it. |
| Tenable Finding | `tenable__tenable_finding` | finding | One per non-audit plugin result; a package is never copied from here into a shared record. |
| Tenable Compliance Result | `tenable__tenable_compliance_result` | finding | One per audit check result; its `cm:` elements are columns. |
| Tenable Repository | `tenable__tenable_repository` | run | The unit of reading and resolution; its data format marks agent data. |
| Tenable Scan Result | `tenable__tenable_scan_result` | run | A scan Tenable ran, not a scan definition. |
| Tenable Observed Host | `tenable__tenable_observed_host` | observation | A host as Tenable tracks it, keyed by the record's host-uniqueness fields; an observation, linked to a `computing_core` host only when an EC2 instance id is proven (`req-tenable-observed-host-2`). |
| Tenable Observed Program | `tenable__tenable_observed_program` | observation | A service Tenable detected on a host's port; never a `computing_core` program. |
| Tenable Accept Risk Rule | `tenable__tenable_accept_risk_rule` | risk | Tenable's accepted-risk statement. |
| Tenable Recast Risk Rule | `tenable__tenable_recast_risk_rule` | risk | Tenable's severity-recast statement. |
| Tenable Asset List | `tenable__tenable_asset_list` | risk | A named host group and its definition; membership is backlog. |

## Edge types

Design-time. Superseded by the manifest when the owning requirement is `Implemented`.

| Edge | From → To | Properties | Rationale |
| --- | --- | --- | --- |
| `MANAGED_BY_SECURITY_CENTER__tenable` | scanner → Security Center | none | Which console manages an engine. |
| `IN_SCAN_ZONE__tenable` | scanner → scan zone | none | A scanner's zone memberships. |
| `RUN_BY_SCANNER__tenable` | scan result → scanner | none | The engines that ran a scan, from its detail record. |
| `IN_PLUGIN_FAMILY__tenable` | plugin → plugin family | none | A plugin's family. |
| `COVERS_ASSET_LIST__tenable` | accept-risk rule, recast-risk rule → asset list | none | A rule scoped to an asset list. |
| `ABOUT_PLUGIN__tenable` | finding, compliance result → plugin | none | The plugin behind a finding, and the finding's route to its CVEs. A plugin reaches its Security Center through its key, so no plugin-to-console edge in v0. |
| `ABOUT_VULNERABILITY__tenable` | plugin → `compliance_core__compliance_vulnerability` | none | From the plugin, not the finding, so edges scale with plugins and not hosts. The record is created when absent (`req-tenable-neutral`); vocabulary dependency. |
| `FOUND_ON_COMPLIANCE_TARGET__compliance_core` (compliance_core's) | neutral finding → `computing_core__host` `(aws-ec2, id)` when proven, else the observed host | none | Where the finding was found (`req-tenable-neutral-8`); claimed complete by a resolving run so it moves with the host's proven instance. |
| `DETAILS_COMPLIANCE_FINDING__tenable` | finding → `compliance_core__compliance_finding` | none | Each Tenable finding whose plugin names a CVE, to the one neutral finding for that host and CVE (`req-tenable-neutral`). |
| `FOUND_IN_PACKAGE__tenable` | finding → `computing_core__package` | none | Written only when a parser's result is unambiguous; vocabulary dependency. |
| `ABOUT_HOST__tenable` | finding, compliance result → observed host | none | The host a result concerns. |
| `ABOUT_PORT__tenable` | finding → `computing_core__port` | none | When the result names a port other than `"0"`. |
| `ABOUT_ADDRESS__tenable` | finding → `computing_core__ip_address` | none | When the result names an IP and no port. |
| `HELD_BY_SECURITY_CENTER__tenable` | repository → Security Center | none | Which console holds a repository. |
| `RESULT_OF_SECURITY_CENTER__tenable` | scan result → Security Center | none | Which console ran a scan. |
| `IMPORTED_INTO_REPOSITORY__tenable` | scan result → repository | none | Where a scan's results went. |
| `RECORDED_IN_REPOSITORY__tenable` | observed host → repository | none | Where Tenable records the host. |
| `OBSERVED_AT_ADDRESS__tenable` | observed host → `computing_core__ip_address` | none | Tenable owns it and retires it when the host moves. |
| `REPORTS_DNS_NAME__tenable` | observed host → `computing_core__dns_name` | none | The name Tenable reports for the host. Pending: the target type does not exist yet; built with `req-tenable-shared-facts`. |
| `REPORTS_INTERFACE__tenable` | observed host → `computing_core__network_interface` | none | Only from result paths whose MAC belongs to the host. |
| `TRACKS_HOST__tenable` | observed host → `computing_core__host` | none | The EC2 host a 90191 or 90427 result proves, keyed `(aws-ec2, <instance id>)`; Tenable's to retire by edge authority when a later run proves another id (`req-tenable-observed-host-2`). Mirrors `TRACKS_HOST__qualys`; vocabulary dependency. |
| `HOSTS_PROGRAM__tenable` | observed host → observed program | none | The services Tenable detected on the host. |
| `OBSERVED_ON_PORT__tenable` | observed program → `computing_core__port` | none | The socket the service was seen on. |
| `COVERS_PLUGIN__tenable` | accept-risk rule, recast-risk rule → plugin | none | The plugin a rule applies to. |
| `COVERS_REPOSITORY__tenable` | accept-risk rule, recast-risk rule → repository | none | The repository a rule applies to. |

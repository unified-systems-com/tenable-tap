"""The field check for the instance-metadata parser: what the grid holds for 90191 and 90427, with no value (req-tenable-instance-metadata-check).

The ``aws_instance_metadata`` parser was built from published plugin source and public examples, not from output this
project has seen (tenable-tap#60). This check lets an operator show what their Security Center really returns without
sending any of it: it reads the stored results and hosts the collector wrote, and prints for each distinct shape how
many hosts share it, whether 90191 or 90427 output is present, which parser shape matched (or why none did), the
output's structure with every value replaced by a placeholder naming its kind, the names of the result fields Security
Center returned, the ``hostUniqueness`` list, and the counts of linked, unlinked and no-plugin hosts.

Nothing an instance chose is printed unless it is on a fixed list: labels and words come from ``LABELS`` and ``WORDS``,
field names must look like field names (``observe.field_name``), and anything else becomes a placeholder such as
``<instance-id>`` or ``<text>``. Hosts and consoles are numbered, never named. Before printing, the report is checked
against every identifying value it read (addresses, names, ids, the console's name) and refused if any appears.

    manage.py tenable_instance_metadata_check --as <username> [--instance <instance name>]
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from tap_plugin.tenable import parsers
from tap_plugin.tenable.parsers import aws_instance_metadata

#: The instance-metadata plugins: 90191 reads the Unix metadata service, 90427 the Windows one.
PLUGIN_IDS = ("90191", "90427")

#: Item labels printed as they are: the EC2 instance identity document's keys and the metadata service's category
#: names (AWS "Instance metadata categories" and "Instance identity documents"), plus labels the plugin's published
#: source and public examples print. A label not on this list is printed as its shape only.
LABELS = frozenset(
    {
        # The identity document.
        "accountId", "architecture", "availabilityZone", "availabilityZoneId", "billingProducts", "devpayProductCodes",
        "imageId", "instanceId", "instanceType", "kernelId", "marketplaceProductCodes", "pendingTime", "privateIp",
        "ramdiskId", "region", "version",
        # Metadata categories.
        "ami-id", "ami-launch-index", "ami-manifest-path", "ancestor-ami-ids", "autoscaling", "block-device-mapping",
        "events", "hostname", "iam", "identity-credentials", "instance-action", "instance-id", "instance-life-cycle",
        "instance-type", "ipv6", "kernel-id", "local-hostname", "local-ipv4", "mac", "metrics", "network", "placement",
        "availability-zone", "availability-zone-id", "group-name", "host-id", "partition-number", "product-codes",
        "public-hostname", "public-ipv4", "public-keys", "ramdisk-id", "reservation-id", "security-groups", "services",
        "domain", "partition", "spot", "tags", "instance", "vpc-id", "subnet-id", "interface-id", "owner-id",
        "security-group-ids", "subnet-ipv4-cidr-block", "vpc-ipv4-cidr-block", "vpc-ipv4-cidr-blocks", "device-number",
        "local-ipv4s", "public-ipv4s", "ipv4-associations", "ipv6s", "instance-arn", "arn", "instanceArn",
        # Spellings public examples and plugin sources show.
        "Instance ID", "Account ID", "Region", "Availability Zone", "Instance Type", "Image ID", "Private IP",
        "Hostname", "Local Hostname", "Local IPv4", "Public IPv4", "MAC", "VPC ID", "Subnet ID",
        # The labelled form of Tenable's version checks (TENABLE-2), for --plugin and --family.
        "Path", "Installed version", "Fixed version", "URL", "Version source", "Version", "Note",
    }
)

#: Words printed as they are on a line that is not an item: the plugin's own headings and warnings, as its published
#: source builds them, and common English. Any other word is printed as a placeholder.
_WORD_LIST = """
    a about access account accessible all an and any api appears are as at attempt attempted available aws be because
    been but by can cannot could data did document does ec2 enumerate enumerated error errors failed following for
    found from get had has have host host's however identity if imds imdsv1 imdsv2 in information instance into is it
    item items its may metadata more no not note of on one only or other possible proxy reachable received reported
    request response retrieve retrieved returned scan seem seems service since some suggests task that the these this
    those to token unable using via was web were which with while would you your
    following: retrieve: items: api: retrieved:
    """
WORDS = frozenset(_WORD_LIST.split())

#: A dotted version number with an optional suffix, such as 2.4.49 or 1.1.1f-1ubuntu2 (TENABLE-2).
_VERSION_TEXT = re.compile(r"^\d+(?:\.\d+)+[0-9A-Za-z.+~_:-]*$")
#: A Windows path: a drive letter with either slash, or a UNC share (AI review on #79, Grok).
_WINDOWS_PATH = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")
_FIELD_SHAPE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_BULLET = re.compile(r"^(?P<indent>[ \t]*)(?P<bullet>[-*+•])(?P<gap>[ \t]*)(?P<rest>.*)$")
_PAIR = re.compile(r"^(?P<label>[^:=]{1,64}?)(?P<before>[ \t]*)(?P<sep>[:=])(?P<after>[ \t]*)(?P<value>.*)$")
_TOKEN_EDGE = re.compile(r"^(?P<lead>[(\['\"]*)(?P<core>.*?)(?P<trail>[)\]'\".,;:!?]*)$")
_INSTANCE = re.compile(r"^i-[0-9a-f]{8}(?:[0-9a-f]{9})?$")
_INSTANCE_LIKE = re.compile(r"^i-[0-9A-Za-z]+$")
_AWS_RESOURCE = re.compile(r"^(ami|aki|ari|vpc|subnet|sg|eni|vol|snap|igw|rtb|r|eipalloc|lt|pl|acl|nat)-[0-9a-f]+$")
_ACCOUNT = re.compile(r"^\d{12}$")
_REGION = re.compile(r"^[a-z]{2}(?:-gov|-iso[a-z]*)?-[a-z]+-\d+$")
_ZONE = re.compile(r"^[a-z]{2}(?:-gov|-iso[a-z]*)?-[a-z]+-\d+[a-z]$")
_ZONE_ID = re.compile(r"^[a-z]{3,4}\d+-az\d+$")
_MAC = re.compile(r"^[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ][0-9:.]+Z?)?$")
_NUMBER = re.compile(r"^[+-]?\d+(?:\.\d+)?$")
_VERSION = re.compile(r"^(?:\$Revision: )?(\d+(?:\.\d+){0,3})(?: \$)?$")
_CASE_SHAPES = (
    (re.compile(r"^[a-z]+(?:[A-Z][a-z0-9]*)+$"), "camelCase"),
    (re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)+$"), "kebab-case"),
    (re.compile(r"^[a-z0-9]+(?:_[a-z0-9]+)+$"), "snake_case"),
    (re.compile(r"^[a-z]+$"), "lowercase"),
    (re.compile(r"^[A-Z][a-z]+(?: [A-Z]?[a-z]+)*$"), "Title Words"),
)


def kind_of(value: str) -> str:
    """A placeholder naming what kind of value ``value`` is, never any of its characters."""
    text = value.strip()
    if not text:
        return ""
    if _INSTANCE.match(text):
        return "<instance-id>"
    if _INSTANCE_LIKE.match(text):
        return "<instance-id-like>"
    resource = _AWS_RESOURCE.match(text)
    if resource:
        return f"<{resource.group(1)}-id>"
    if text.startswith("arn:"):
        return "<arn>"
    if _ACCOUNT.match(text):
        return "<12-digits>"
    if _ZONE.match(text):
        return "<availability-zone>"
    if _REGION.match(text):
        return "<region>"
    if _ZONE_ID.match(text):
        return "<zone-id>"
    if _MAC.match(text):
        return "<mac>"
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        pass
    else:
        return f"<ipv{address.version}>"
    if "/" in text:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            pass
        else:
            return f"<ipv{network.version}-cidr>"
    if _DATE.match(text):
        return "<date>"
    if _NUMBER.match(text):
        return "<number>"
    if _VERSION_TEXT.match(text):
        return "<version>"
    if text.startswith("/") or _WINDOWS_PATH.match(text):
        return "<path>"
    if text[0] in "{[":
        return "<json>"
    if "." in text and " " not in text:
        return "<dotted-name>"
    if " " in text:
        return "<text>"
    return "<word>"


def label_of(label: str) -> str:
    """``label`` when it is a known item label, else its case shape."""
    text = label.strip()
    if text in LABELS:
        return text
    for pattern, shape in _CASE_SHAPES:
        if pattern.match(text):
            return f"<label:{shape}>"
    return "<label:other>"


def _word(token: str) -> str:
    edge = _TOKEN_EDGE.match(token)
    lead, core, trail = (edge.group("lead"), edge.group("core"), edge.group("trail")) if edge else ("", token, "")
    if not core:
        return "".join(ch for ch in token if ch in "()[].,;:!?'\"") or "<word>"
    if core.lower() in WORDS:
        return f"{lead}{core}{trail}"
    return f"{lead}{kind_of(core)}{trail}"


def _indent(text: str) -> str:
    return text.replace("\t", "<tab>")


def skeleton(plugin_text: str | None) -> list[str]:
    """The output's structure, line by line, with every value replaced by a placeholder (req-tenable-instance-metadata-check-2).

    Leading whitespace, bullets, separators and blank lines are kept exactly, so whitespace and order differences show.
    """
    lines = []
    for raw in parsers.unwrap(plugin_text).splitlines():
        line = raw.rstrip()
        if not line.strip():
            lines.append("")
            continue
        bullet = _BULLET.match(line)
        if bullet:
            head = f"{_indent(bullet.group('indent'))}{bullet.group('bullet')}{bullet.group('gap')}"
            rest = bullet.group("rest")
        else:
            stripped = line.lstrip()
            head, rest = _indent(line[: len(line) - len(stripped)]), stripped
        pair = _PAIR.match(rest)
        if pair and (bullet or pair.group("label").strip() in LABELS):
            value = pair.group("value")
            shown = kind_of(value) if value.strip() else ""
            lines.append(f"{head}{label_of(pair.group('label'))}{pair.group('before')}{pair.group('sep')}{pair.group('after') if shown else ''}{shown}")
        elif bullet and " " not in rest.strip():
            lines.append(f"{head}{label_of(rest)}")
        else:
            lines.append(head + " ".join(_word(token) for token in rest.split()))
    return lines


def field_names(text: Iterable[str]) -> list[str]:
    """Each name as given when it looks like a field name, else one placeholder."""
    return [name if _FIELD_SHAPE.match(name) else "<not a field name>" for name in text]


def uniqueness_names(value: str | None) -> list[str]:
    """Each hostUniqueness name that is a known Security Center host field, else one placeholder (AI review on #70, round 4)."""
    from tap_plugin.tenable.identity import HOST_UNIQUENESS_COLUMNS

    names = [n.strip() for n in (value or "").split(",") if n.strip()]
    return [name if name in HOST_UNIQUENESS_COLUMNS else "<other field name>" for name in names]


def plugin_version(value: str | None) -> str:
    if value is None:
        return "not stored"
    match = _VERSION.match(value.strip())
    return match.group(1) if match else "<not a version number>"


def shape(plugin_id: str, plugin_text: str | None, truncated: bool) -> str:
    """Which parser shape the output matches today, or why none does (req-tenable-instance-metadata-check-3)."""
    if truncated:
        return "no match: output cut at the size limit"
    module = parsers.registry().find(plugin_id, None)
    if module is None:
        return "no parser for this plugin"
    return aws_instance_metadata.match_shape(parsers.unwrap(plugin_text))


@dataclass
class Output:
    plugin_id: str
    state: str
    parse_state: str | None
    shape: str
    skeleton: tuple[str, ...]
    fields: tuple[str, ...]
    host_uniqueness: tuple[str, ...]
    truncated: tuple[str, ...]
    plugin_version: str

    def key(self) -> tuple[Any, ...]:
        return (self.plugin_id, self.state, self.parse_state, self.shape, self.skeleton, self.fields, self.host_uniqueness, self.truncated, self.plugin_version)


@dataclass
class Console:
    hosts: int = 0
    agent_hosts: int = 0
    linked: int = 0
    with_output: Counter[str] = field(default_factory=Counter)
    unlinked_with_output: int = 0
    agent_without_output: int = 0
    shapes: Counter[str] = field(default_factory=Counter)
    groups: Counter[tuple[Any, ...]] = field(default_factory=Counter)
    examples: dict[tuple[Any, ...], tuple[bool, bool, tuple[Output, ...]]] = field(default_factory=dict)


#: The result columns read back to Security Center's field names; the same map the collector writes them by.
def _finding_fields() -> dict[str, str]:
    from tap_plugin.tenable.collectors.tenable_collector.results import FINDING_FIELDS

    return FINDING_FIELDS


#: Columns whose values identify a host or console; the printed report is refused if any of their values appears in it.
IDENTIFYING = ("instance_key", "ip", "ips", "dns_name", "netbios_name", "mac_address", "host_uuid", "agent_uuid", "ec2_instance_id", "repository_id", "host_key")


def _output(row: Any, versions: dict[tuple[str, str], str | None]) -> Output:
    names = _finding_fields()
    present = sorted(theirs for ours, theirs in names.items() if getattr(row, ours, None) not in (None, ""))
    truncated = tuple(field_names(row.truncated_fields or ()))
    uniqueness = tuple(uniqueness_names(row.host_uniqueness))
    return Output(
        plugin_id=row.plugin_id,
        state=row.state,
        parse_state=row.parse_state,
        shape=shape(row.plugin_id, row.plugin_text, "plugin_text" in (row.truncated_fields or ())),
        skeleton=tuple(skeleton(row.plugin_text)),
        fields=tuple(field_names(present)),
        host_uniqueness=uniqueness,
        truncated=truncated,
        plugin_version=plugin_version(versions.get((row.instance_key, row.plugin_id))),
    )


def gather(instance_key: str | None = None) -> tuple[list[Console], set[str]]:
    """Read the stored hosts and 90191/90427 results, per console; with the identifying values seen, for the leak check.

    Reads through the models' default managers, which exclude retired rows and need a bound actor.
    """
    from tap_plugin.tenable.models import TenableFinding, TenableObservedHost, TenablePlugin

    hosts = TenableObservedHost.objects.all()
    findings = TenableFinding.objects.filter(plugin_id__in=PLUGIN_IDS)
    plugins = TenablePlugin.objects.filter(plugin_id__in=PLUGIN_IDS)
    if instance_key is not None:
        hosts, findings, plugins = hosts.filter(instance_key=instance_key), findings.filter(instance_key=instance_key), plugins.filter(instance_key=instance_key)
    versions = {(p.instance_key, p.plugin_id): p.version for p in plugins}
    seen: set[str] = set()
    outputs: dict[tuple[str, str], list[Any]] = {}
    for row in findings:
        outputs.setdefault((row.instance_key, row.host_key), []).append(row)
        seen.update(str(getattr(row, name)) for name in IDENTIFYING if getattr(row, name, None))
    consoles: dict[str, Console] = {}
    for host in hosts.order_by("instance_key", "host_key"):
        seen.update(str(getattr(host, name)) for name in IDENTIFYING if getattr(host, name, None))
        console = consoles.setdefault(host.instance_key, Console())
        console.hosts += 1
        agent = bool(host.agent_uuid)
        linked = bool(host.ec2_instance_id)
        console.agent_hosts += agent
        console.linked += linked
        rows = outputs.get((host.instance_key, host.host_key), [])
        if not rows:
            console.agent_without_output += agent
            if not agent:
                continue
        built = tuple(sorted((_output(r, versions) for r in rows), key=Output.key))
        for plugin_id in {o.plugin_id for o in built}:
            console.with_output[plugin_id] += 1
        if built and not linked:
            console.unlinked_with_output += 1
        for output in built:
            console.shapes[f"{output.plugin_id} {output.state}: {output.shape}"] += 1
        group = (agent, linked, tuple(o.key() for o in built))
        console.groups[group] += 1
        console.examples.setdefault(group, (agent, linked, built))
    return [consoles[name] for name in sorted(consoles)], {s for s in seen if len(s) >= 3}


def _lines(consoles: list[Console], package_version: str) -> list[str]:
    out = [
        "## tenable-tap instance-metadata check",
        "",
        f"tenable-tap {package_version}, parser `{parsers.parser_id(aws_instance_metadata)}`, plugins {', '.join(PLUGIN_IDS)}.",
        "Every value is a placeholder naming its kind; hosts and consoles are numbered, never named.",
    ]
    if not consoles:
        out += ["", "No observed hosts are stored. Run the collector first, then run this check again."]
    for number, console in enumerate(consoles, 1):
        out += [
            "",
            f"### Console {number}",
            "",
            "| Count | Hosts |",
            "| --- | --- |",
            f"| observed hosts | {console.hosts} |",
            f"| agent hosts | {console.agent_hosts} |",
            *(f"| hosts with {plugin_id} output | {console.with_output.get(plugin_id, 0)} |" for plugin_id in PLUGIN_IDS),
            f"| linked to an EC2 instance | {console.linked} |",
            f"| with output but unlinked | {console.unlinked_with_output} |",
            f"| agent hosts with no 90191 or 90427 output | {console.agent_without_output} |",
            "",
            "| Output | Shape matched today | Results |",
            "| --- | --- | --- |",
            *(f"| {name.split(':', 1)[0]} | {name.split(': ', 1)[1]} | {count} |" for name, count in sorted(console.shapes.items())),
        ]
        for index, (group, count) in enumerate(console.groups.most_common(), 1):
            agent, linked, built = console.examples[group]
            out += ["", f"#### Shape group {index}: {count} host{'s' if count != 1 else ''}, {'agent' if agent else 'not agent'}, {'linked' if linked else 'unlinked'}"]
            if not built:
                out += ["", "No 90191 or 90427 output stored."]
            for output in built:
                out += [
                    "",
                    f"- plugin {output.plugin_id} (version {output.plugin_version}), state {output.state}, stored parse state {output.parse_state or 'none'}",
                    f"- shape matched today: {output.shape}",
                    f"- fields returned: {', '.join(output.fields) or 'none'}",
                    f"- hostUniqueness: {','.join(output.host_uniqueness) or 'none'}",
                    f"- fields cut at the size limit: {', '.join(output.truncated) or 'none'}",
                    "",
                    "```text",
                    *output.skeleton,
                    "```",
                ]
    return out


class Leak(Exception):
    """The report would print a value it read; it is refused rather than printed."""


def report(consoles: list[Console], seen: set[str], package_version: str) -> str:
    """The Markdown report, safe to paste into a GitHub issue as it is (req-tenable-instance-metadata-check-1)."""
    text = "\n".join(_lines(consoles, package_version)) + "\n"
    # Case-folded: a kept word may carry an identifier in another capitalization (AI review on #70, Codex).
    folded = text.casefold()
    found = [value for value in seen if value.casefold() in folded]
    if found:
        raise Leak(f"the report would print {len(found)} identifying value(s); nothing was printed")
    return text


# --- Any plugin's stored output, for --plugin and --family (owner ruling Q90, TENABLE-2 D5) ---------------------------


def output_shape(plugin_id: str, family: str | None, plugin_text: str | None, truncated: bool) -> str:
    """Which shape the registered parser reads today, or why none does; a parser without ``match_shape`` says only whether it reads it."""
    if truncated:
        return "no match: output cut at the size limit"
    module = parsers.registry().find(plugin_id, family)
    if module is None:
        return "no parser for this plugin"
    text = parsers.unwrap(plugin_text)
    if hasattr(module, "match_shape"):
        return module.match_shape(text)
    try:
        module.parse({"plugin_id": plugin_id, "plugin_text": text, "cpe": None, "port": None, "protocol": None})
    except Exception:  # noqa: BLE001 — any failure is a no-match here, as in the collector (req-tenable-parsers-7)
        return "no match"
    return "matches"


@dataclass
class PluginOutputs:
    """One plugin's stored results on one console: how many, their parse states, and one group per distinct shape.

    ``family`` says only how the plugin was selected, never the family's name: a console's family names are its own
    data, and a custom one could name the customer (AI review on #79, Codex).
    """

    family: str
    results: int = 0
    states: Counter[str] = field(default_factory=Counter)
    groups: Counter[tuple[Any, ...]] = field(default_factory=Counter)


def _family_names(instance_key: str | None) -> dict[tuple[str, str], str]:
    """``{(instance_key, plugin_id): family name}`` from each plugin's live ``IN_PLUGIN_FAMILY__tenable`` edge."""
    from tap_grid.models import Edge

    from tap_plugin.tenable.models import TenablePlugin
    from tap_plugin.tenable.models.plugin_family import TenablePluginFamily

    plugins = TenablePlugin.objects.all()
    families = TenablePluginFamily.objects.all()
    if instance_key is not None:
        plugins, families = plugins.filter(instance_key=instance_key), families.filter(instance_key=instance_key)
    by_entity = {str(p.entity_id): (p.instance_key, p.plugin_id) for p in plugins}
    names = {str(f.entity_id): f.name for f in families}
    edges = Edge.objects.filter(edge_type="IN_PLUGIN_FAMILY__tenable", entity__deleted_at__isnull=True, from_entity_id__in=list(by_entity))
    return {by_entity[str(a)]: names[str(b)] for a, b in edges.values_list("from_entity_id", "to_entity_id") if str(b) in names and names[str(b)]}


def gather_plugins(plugin_ids: Iterable[str], families: Iterable[str], instance_key: str | None = None) -> tuple[dict[str, dict[str, PluginOutputs]], set[str]]:
    """Each console's stored results of the named plugins and of every plugin in the named families, grouped by shape."""
    from tap_plugin.tenable.models import TenableFinding

    wanted_ids, wanted_families = set(plugin_ids), set(families)
    family_of = _family_names(instance_key)
    keys = {key for key, name in family_of.items() if name in wanted_families}
    findings = TenableFinding.objects.all()
    if instance_key is not None:
        findings = findings.filter(instance_key=instance_key)
    ids = wanted_ids | {plugin_id for _console, plugin_id in keys}
    seen: set[str] = set()
    hosts_of: dict[str, set[str]] = {}
    consoles: dict[str, dict[str, PluginOutputs]] = {}
    for row in findings.filter(plugin_id__in=ids).order_by("instance_key", "plugin_id"):
        if row.plugin_id not in wanted_ids and (row.instance_key, row.plugin_id) not in keys:
            continue
        seen.update(str(getattr(row, name)) for name in IDENTIFYING if getattr(row, name, None))
        hosts_of.setdefault(row.instance_key, set()).add(row.host_key)
        family = family_of.get((row.instance_key, row.plugin_id))
        selected = "a requested family" if family in wanted_families else ("family not read" if family is None else "another family")
        outputs = consoles.setdefault(row.instance_key, {}).setdefault(row.plugin_id, PluginOutputs(selected))
        truncated = "plugin_text" in (row.truncated_fields or ())
        outputs.results += 1
        outputs.states[row.parse_state or "none"] += 1
        outputs.groups[(row.state, row.parse_state, output_shape(row.plugin_id, family, row.plugin_text, truncated), tuple(skeleton(row.plugin_text)), truncated)] += 1
    # The observed hosts these results are on: their identifying values too, as ``gather`` reads them (tenable-tap#80).
    from tap_plugin.tenable.models import TenableObservedHost

    for console, host_keys in hosts_of.items():
        for host in TenableObservedHost.objects.filter(instance_key=console, host_key__in=host_keys):
            seen.update(str(getattr(host, name)) for name in IDENTIFYING if getattr(host, name, None))
    return {name: consoles[name] for name in sorted(consoles)}, {v for v in seen if len(v) >= 3}


def _plugin_lines(consoles: dict[str, dict[str, PluginOutputs]], asked: str, package_version: str) -> list[str]:
    out = [
        "## tenable-tap plugin output check",
        "",
        f"tenable-tap {package_version}; {asked}.",
        "Every value is a placeholder naming its kind; consoles are numbered, never named.",
    ]
    if not consoles:
        out += ["", "No stored results of these plugins. Run the collector first, or check the plugin ids and family names."]
    for number, plugins in enumerate(consoles.values(), 1):
        out += ["", f"### Console {number}", "", "| Plugin | Family | Results | Parse states |", "| --- | --- | --- | --- |"]
        for plugin_id, outputs in sorted(plugins.items(), key=lambda item: int(item[0]) if item[0].isdigit() else 0):
            states = ", ".join(f"{state} {count}" for state, count in sorted(outputs.states.items()))
            out.append(f"| {plugin_id} | {outputs.family} | {outputs.results} | {states} |")
        for plugin_id, outputs in sorted(plugins.items(), key=lambda item: int(item[0]) if item[0].isdigit() else 0):
            for index, ((state, parse_state, matched, lines, truncated), count) in enumerate(outputs.groups.most_common(), 1):
                out += [
                    "",
                    f"#### Plugin {plugin_id}, shape group {index}: {count} result{'s' if count != 1 else ''}",
                    "",
                    f"- state {state}, stored parse state {parse_state or 'none'}",
                    f"- shape matched today: {matched}",
                    f"- output cut at the size limit: {'yes' if truncated else 'no'}",
                    "",
                    "```text",
                    *lines,
                    "```",
                ]
    return out


def plugin_report(consoles: dict[str, dict[str, PluginOutputs]], seen: set[str], asked: str, package_version: str) -> str:
    """The plugin output report, refused like ``report`` if any identifying value it read would appear."""
    text = "\n".join(_plugin_lines(consoles, asked, package_version)) + "\n"
    folded = text.casefold()
    found = [value for value in seen if value.casefold() in folded]
    if found:
        raise Leak(f"the report would print {len(found)} identifying value(s); nothing was printed")
    return text

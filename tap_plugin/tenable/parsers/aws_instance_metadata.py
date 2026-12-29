"""EC2 instance metadata (plugins 90191, Unix, and 90427, Windows): the instance id the host's own metadata service names.

No real output of either plugin has been seen, here or in public (searched again 2026-12-12: Tenable's plugin pages and
changelogs, Tenable's docs, GitHub code, community and blog posts; tenable-tap#60). The shapes read here are the ones the
published NASL source of 90191 builds (``enumerate_aws_ami_nix.nasl``, v1.47 of 2022-11-07 and v1.7, both on public
mirrors), the owner's best-guess ruling for the rest (A15, 2026-12-12: "take your best guess for how it works, then we'll
run it in the field to verify"), and ``manage.py tenable_instance_metadata_check`` shows a field operator which shape
their output matches (req-tenable-instance-metadata-check). From the v1.47 source:

- an ``It was possible to retrieve the following API items :`` heading, then one ``    - <item>: <value>`` line per item.
  The metadata paths print hyphenated (``instance-id``) and the identity document's keys camelCase (``instanceId``), so
  both can appear, naming the same id; item order is unspecified;
- then, when some items failed, a ``The following items could not be retrieved :`` heading and one ``    - <item>`` line
  per failed item, names only. A failed ``instance-id`` there is not a value and does not stop an ``instanceId`` above it;
- and, before the heading, a warning that the metadata "appears to be from a proxy" when its addresses match none
  collected from the host.

v1.52 (2026-09-28) also reports "the full ARN of EC2 instances" under a label nobody has published, so an
``arn:aws…:ec2:<region>:<account>:instance/<id>`` item in the retrieved items must name the same id as the id items, and
alone proves nothing. v1.7 printed item names without values, which proves nothing. 90427 is compiled and its output unpublished;
the best guess, per the owner's ruling, is that it reports through the same builder, so it is read by the same strict
rules and a different shape is simply unproven.

Fail-closed (req-tenable-observed-host-2):
- only ``instanceId`` and ``instance-id`` items and instance ARNs are read; every line naming such an item must be an item
  of exactly that shape, and every id the output carries must be the same, in the shape AWS issues
  (``identity.EC2_INSTANCE_ID_PATTERN``);
- items are read only after the retrieved-items heading, and a line naming the id before it fails the parse;
- the proxy warning means the id may be another machine's, so nothing is proven;
- no id, an id of another shape, or two ids is a ``ParseError``; an empty list never stands for "no id".

Once the instance id is proven, the image id is read from the same retrieved items: ``imageId`` and ``ami-id`` (both
are in the observed shape). Every such item must be exactly ``ami-<8 or 17 hex>`` and all must agree; otherwise, or when
none is printed, the image id is None. It never fails the parse: the instance id stays the one fact that must be proven
(tenable-tap#120).

When no id item is read and a retrieved item's value is a shell error (``sh: <n>: <message>``, such as ``sh: 1: Cannot fork``), the scanned host could not run the plugin's commands. The parse still fails, as a
``HostCommandsFailed`` that names that cause, so the run counts it apart from output of another shape (tenable-tap#118).
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import (
    HostCommandsFailed,
    InstanceObservation,
    ParseError,
)

PLUGIN_IDS = ("90191", "90427")
PARSER_VERSION = "5"

#: The pattern ``identity.EC2_INSTANCE_ID_PATTERN`` holds; repeated because a parser imports nothing outside the
#: parsers package (req-tenable-parsers-4). A test asserts the two agree.
INSTANCE_ID = re.compile(r"^i-[0-9a-f]{8}(?:[0-9a-f]{9})?$")
#: Any line that names an instance-id item, however malformed: each one must also match ``_ITEM`` exactly, so a malformed
#: item beside a good one fails the parse instead of being read past (AI review on #64, Codex).
_CANDIDATE = re.compile(r"^.*\b(?:instanceId|instance-id)\b.*$", re.MULTILINE)
_ITEM = re.compile(r"[ \t]*-[ \t]*(instanceId|instance-id)[ \t]*:[ \t]*(\S*)[ \t]*")
#: A failed item: its name only.
_FAILED_ITEM = re.compile(r"[ \t]*-[ \t]*(?:instanceId|instance-id)[ \t]*")
#: Any line naming an EC2 instance ARN, however malformed: each one must also be an item whose whole value is one complete
#: ARN (``_ARN_ITEM``), so an ARN in prose or a diagnostic is never proof (AI review on #70, Codex).
_ARN = re.compile(r"^.*arn:aws[a-z-]*:ec2:.*$", re.MULTILINE)
#: An item: a bullet, a label of up to 64 characters holding no colon, then its value. The ARN's label is not published
#: (v1.52), and the one a live console prints is neither letters nor hyphens only (field check, A27, 2026-12-13), so any
#: label is accepted; only the value is checked.
_ANY_ITEM = re.compile(r"[ \t]*-[ \t]*[^\s:][^:\n]{0,63}?[ \t]*:[ \t]*(\S+)[ \t]*")
#: A complete instance ARN: partition, region, 12-digit account, then the id, checked against ``INSTANCE_ID``.
_ARN_VALUE = re.compile(r"arn:aws(?:-[a-z]+)*:ec2:[a-z]{2}(?:-[a-z]+)+-\d+:\d{12}:instance/(\S*)")
#: An image id item, and the shape AWS issues image ids in.
_IMAGE_ITEM = re.compile(r"^[ \t]*-[ \t]*(?:imageId|ami-id)[ \t]*:[ \t]*(.*?)[ \t]*$", re.MULTILINE)
IMAGE_ID = re.compile(r"^ami-[0-9a-f]{8}(?:[0-9a-f]{9})?$")
#: A retrieved item whose value is a shell's error message: the host could not run the command that reads it.
_SHELL_ERROR = re.compile(r"^[ \t]*-[ \t]*[^\s:][^:\n]{0,63}?[ \t]*:[ \t]*sh: \d+: \S.*$", re.MULTILINE)
_PROXY = re.compile(r"appears to be from a proxy", re.IGNORECASE)
#: The heading the plugin writes before the items it retrieved; an item is read only after it, so a bullet elsewhere in
#: the output (a diagnostic, a changed shape) never counts as proof (AI review on #64, round 3).
_RETRIEVED = re.compile(r"^[ \t]*It was possible to retrieve the following API items[ \t]*:[ \t]*$", re.MULTILINE)
_NOT_RETRIEVED = re.compile(r"^[ \t]*The following items could not be retrieved[ \t]*:[ \t]*$", re.MULTILINE)

#: The shapes ``match_shape`` names, by what proved the id.
ITEMS, ITEMS_AND_ARN = "retrieved items: instance id item", "retrieved items: instance id item and instance ARN"


def image_id(text: str) -> str | None:
    """The one image id the retrieved items name, when every image id item is well formed and they agree; else None."""
    heading = _RETRIEVED.search(text)
    if heading is None:
        return None
    failed = _NOT_RETRIEVED.search(text, heading.end())
    found = set(_IMAGE_ITEM.findall(text, heading.end(), failed.start() if failed else len(text)))
    if len(found) != 1:
        return None
    (value,) = found
    return value if IMAGE_ID.match(value) else None


def _read(text: str) -> tuple[str, str, str]:
    """The id, its evidence line and the shape that proved it; ``ParseError`` naming why when nothing does."""
    if _PROXY.search(text):
        raise ParseError("the plugin reports the metadata may come from a proxy, not this host")
    heading = _RETRIEVED.search(text)
    if heading is None:
        raise ParseError("no retrieved-items heading")
    if _CANDIDATE.search(text, 0, heading.start()) or _ARN.search(text, 0, heading.start()):
        raise ParseError("a line naming the instance id comes before the retrieved-items heading")
    failed = _NOT_RETRIEVED.search(text, heading.end())
    end = failed.start() if failed else len(text)
    if failed:
        for line in _CANDIDATE.findall(text, failed.end()):
            if _FAILED_ITEM.fullmatch(line) is None:
                raise ParseError("a line naming the instance id after the not-retrieved heading is not a failed item")
        if _ARN.search(text, failed.end()):
            raise ParseError("an instance ARN comes after the not-retrieved heading")
    items = []
    for line in _CANDIDATE.findall(text, heading.end(), end):
        match = _ITEM.fullmatch(line)
        if match is None:
            raise ParseError("a line naming the instance id is not an item of the expected shape")
        items.append((line.strip(), match.group(2)))
    arns = []
    for line in _ARN.findall(text, heading.end(), end):
        item = _ANY_ITEM.fullmatch(line)
        if item is None:
            raise ParseError("a line naming an instance ARN is not an item")
        value = _ARN_VALUE.fullmatch(item.group(1))
        if value is None:
            raise ParseError("an instance ARN item's value is not one complete ARN")
        # The ARN's id joins the id items' ids: one that disagrees is a conflict, and the host proves nothing.
        arns.append((line.strip(), value.group(1)))
    if not items and not arns and _SHELL_ERROR.search(text, heading.end(), end):
        raise HostCommandsFailed("no instance id item; the host could not run the plugin's commands (a shell error in an item's value)")
    if not items:
        # An ARN under an unpublished label only corroborates an id item: alone, a label nobody has seen (a tag, a
        # diagnostic) could carry another instance's ARN (AI review on #70, Codex).
        raise ParseError("no instance id item" + (" (an instance ARN alone proves nothing)" if arns else ""))
    ids = {value for _evidence, value in items + arns}
    if len(ids) != 1:
        raise ParseError("the output names more than one instance id")
    instance_id = ids.pop()
    if not INSTANCE_ID.match(instance_id):
        raise ParseError("the instance id item is not an EC2 instance id")
    shape = ITEMS_AND_ARN if arns else ITEMS
    return instance_id, (items or arns)[0][0], shape


def parse(finding: dict[str, Any]) -> list[InstanceObservation]:
    instance_id, evidence, _shape = _read(finding["plugin_text"])
    return [InstanceObservation(instance_id=instance_id, evidence=evidence, image_id=image_id(finding["plugin_text"]))]


def match_shape(text: str) -> str:
    """The shape ``text`` matches, or ``no match: <why>``; the reason names no value (req-tenable-instance-metadata-check-3)."""
    try:
        return _read(text)[2]
    except ParseError as exc:
        return f"no match: {exc}"

"""EC2 instance metadata (plugin 90191, Unix): the instance id the host's own metadata service names.

Neither plugin's output is documented and no real output has been seen yet. The shape read here is the one the
published NASL source of 90191 (``enumerate_aws_ami_nix.nasl`` v1.47, 2022-11-07, a public mirror) builds: an
``It was possible to retrieve the following API items :`` heading, then one ``    - <item>: <value>`` line per item,
where the identity document's items are camelCase (``instanceId``) and the older metadata items hyphenated
(``instance-id``). 90427 (Windows) is a compiled plugin with no public source and is NOT read: an unobserved shape
must not decide a host's identity or a group scope (AI review on #65). TODO(tenable-tap#60): check 90191 against the
agent sample and mark the fixture observed; add 90427 only once a real 90427 output shows its shape.

Fail-closed (req-tenable-observed-host-2):
- only an ``instanceId`` or ``instance-id`` item is read, every line naming one must be an item of exactly that shape,
  and every one the output carries must be the same id, in the shape AWS issues (``identity.EC2_INSTANCE_ID_PATTERN``);
- items are read only after the plugin's "It was possible to retrieve the following API items :" heading, and a line
  naming the id before it fails the parse;
- the plugin's own warning that the metadata "appears to be from a proxy" (its addresses match none collected from
  the host) means the id may be another machine's, so nothing is proven;
- no item, an item of another shape, or two ids is a ``ParseError``; an empty list never stands for "no id".
"""

from __future__ import annotations

import re
from typing import Any

from tap_plugin.tenable.parsers import InstanceObservation, ParseError

PLUGIN_IDS = ("90191",)
PARSER_VERSION = "1"

#: The pattern ``identity.EC2_INSTANCE_ID_PATTERN`` holds; repeated because a parser imports nothing outside the
#: parsers package (req-tenable-parsers-4). A test asserts the two agree.
INSTANCE_ID = re.compile(r"^i-[0-9a-f]{8}(?:[0-9a-f]{9})?$")
#: Any line that names an instance-id item, however malformed: each one must also match ``_ITEM`` exactly, so a malformed
#: item beside a good one fails the parse instead of being read past (AI review on #64, Codex).
_CANDIDATE = re.compile(r"^.*\b(?:instanceId|instance-id)\b.*$", re.MULTILINE)
_ITEM = re.compile(r"[ \t]*-[ \t]*(instanceId|instance-id)[ \t]*:[ \t]*(\S*)[ \t]*")
_PROXY = re.compile(r"appears to be from a proxy", re.IGNORECASE)
#: The heading the plugin writes before the items it retrieved; an item is read only after it, so a bullet elsewhere in
#: the output (a diagnostic, a changed shape) never counts as proof (AI review on #64, round 3).
_RETRIEVED = re.compile(r"^[ \t]*It was possible to retrieve the following API items[ \t]*:[ \t]*$", re.MULTILINE)


def parse(finding: dict[str, Any]) -> list[InstanceObservation]:
    text = finding["plugin_text"]
    if _PROXY.search(text):
        raise ParseError("the plugin reports the metadata may come from a proxy, not this host")
    heading = _RETRIEVED.search(text)
    if heading is None:
        raise ParseError("no retrieved-items heading")
    if _CANDIDATE.search(text, 0, heading.start()):
        raise ParseError("a line naming the instance id comes before the retrieved-items heading")
    items = []
    for line in _CANDIDATE.findall(text, heading.end()):
        match = _ITEM.fullmatch(line)
        if match is None:
            raise ParseError("a line naming the instance id is not an item of the expected shape")
        items.append((line.strip(), match.group(2)))
    if not items:
        raise ParseError("no instance id item")
    ids = {value for _line, value in items}
    if len(ids) != 1:
        raise ParseError("the output names more than one instance id")
    instance_id = ids.pop()
    if not INSTANCE_ID.match(instance_id):
        raise ParseError("the instance id item is not an EC2 instance id")
    return [InstanceObservation(instance_id=instance_id, evidence=items[0][0])]

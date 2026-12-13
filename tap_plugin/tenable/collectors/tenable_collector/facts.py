"""The shared computing_core facts a result establishes: its address and its port (req-tenable-shared-facts).

What Tenable reports as an address that answered, or a port open on it, is a fact any source can state, so it is
written to (or linked with) computing_core's ``ip_address`` and ``port``, keyed as computing_core keys them:
``(tap.computing.network_name, address)`` and that plus ``(transport, port_number)``. Tenable's own nodes keep the
values as returned; only the shared key is converted (req-tenable-response-contract): the address in canonical form,
with an IPv4-mapped IPv6 address written as IPv4, the transport lower-case and the port an integer.

The network is computing_core's rule (req-computing-core-ip-6): ``Internet`` for every public address, the
configuration's ``network_name`` for any other. An address computing_core refuses (loopback, wildcard, link-local),
one that is not an address, and a port whose transport or number computing_core does not take, yield no fact and are
counted once per distinct value (``facts_refused``); the result is still stored.

A fact node is created with its key fields alone (an address also with its IP ``version``, which computing_core would
otherwise default to 4, wrong for IPv6) when the grid does not hold it, once per run, and one the grid holds
is named by key and never rewritten (req-tenable-shared-facts-2). Network interfaces are not written: computing_core
keys an interface by its host, not by MAC, so the MAC edge waits for a host-keyed design (owner ruling Q90, 4b D2).
Names are spelled here rather than imported, as in ``store``: no tenable module imports computing_core.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

IP_ADDRESS = "computing_core__ip_address"
PORT = "computing_core__port"
NETWORK_NAME = "tap.computing.network_name"
#: How the network is named in computing_core's natural keys: an identity dimension, not a column.
NETWORK_ENTRY = f"dimension:{NETWORK_NAME}"
#: The network every public address belongs to (req-computing-core-ip-6, -dimensions-5).
INTERNET = "Internet"
#: The transports computing_core's port takes.
TRANSPORTS = frozenset({"tcp", "udp", "sctp"})

AddressKey = tuple[str, str]
PortKey = tuple[str, str, str, int]


def canonical(value: Any) -> tuple[str, int] | None:
    """The address in the form computing_core stores, with its IP version, or None when computing_core would refuse it."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if address.is_loopback or address.is_unspecified or address.is_link_local:
        return None
    return str(address), address.version


@dataclass
class Facts:
    """The address and port facts one run links to, looked up on the grid once and created when absent."""

    network: str
    addresses: dict[AddressKey, int] = field(default_factory=dict)
    ports: set[PortKey] = field(default_factory=set)
    refused: set[tuple[str, str]] = field(default_factory=set)

    def address(self, value: Any) -> dict[str, str] | None:
        """The ``ip_address`` key for a reported address, or None (counted) when it yields no fact."""
        found = canonical(value)
        if found is None:
            if value not in (None, ""):
                self.refused.add(("address", str(value)))
            return None
        text, version = found
        network = INTERNET if ipaddress.ip_address(text).is_global else self.network
        self.addresses[(network, text)] = version
        return {NETWORK_ENTRY: network, "address": text}

    def port(self, ip: Any, protocol: Any, port: Any) -> dict[str, Any] | None:
        """The ``port`` key for a result's address, protocol and port, or None when it yields no port fact.

        Port ``"0"`` marks a host-level result and is no port (req-tenable-shared-facts-4); any other port whose transport
        or number computing_core does not take is counted. The address is linked on its own either way, by the caller.
        """
        if port in (None, "", "0"):
            return None
        address = self.address(ip)
        if address is None:
            return None
        transport = protocol.strip().lower() if isinstance(protocol, str) else ""
        number = int(port) if isinstance(port, str) and port.isdigit() else None
        if transport not in TRANSPORTS or number is None or not 0 < number <= 65535:
            self.refused.add(("port", f"{protocol}/{port}"))
            return None
        self.ports.add((address[NETWORK_ENTRY], address["address"], transport, number))
        return {**address, "transport": transport, "port_number": number}

    def nodes(self, held_addresses: set[AddressKey], held_ports: set[PortKey]) -> list[dict[str, Any]]:
        """Envelopes for the facts the grid does not hold: key fields, and an address's IP version (req-tenable-shared-facts-2)."""
        out: list[dict[str, Any]] = []
        for number, ((network, address), version) in enumerate(sorted(self.addresses.items())):
            if (network, address) not in held_addresses:
                out.append(_envelope(f"fact:address:{number}", IP_ADDRESS, address, {"address": address, "version": version}, network))
        for number, (network, address, transport, port) in enumerate(sorted(self.ports)):
            if (network, address, transport, port) not in held_ports:
                # The envelope's name must be the port's projected name, ":<number>/<transport>" (GRIFT checks it).
                out.append(_envelope(f"fact:port:{number}", PORT, f":{port}/{transport}", {"address": address, "transport": transport, "port_number": port}, network))
        return out


def _envelope(ref: str, entity_type: str, name: str, fields: dict[str, Any], network: str) -> dict[str, Any]:
    from tap_grid.registry import get_model_class

    dimensions = {**get_model_class(entity_type).DEFAULT_DIMENSIONS, NETWORK_NAME: network}
    return {"entity": {"ref": ref, "entity_type": entity_type, "name": name, "dimensions": dimensions}, "node": fields}

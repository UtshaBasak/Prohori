# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Which doors the router holds open for the internet (step 86c, ADR-0169).

Most home routers let any device ask them, without a password, to pass calls from the internet on
to it (UPnP). Cameras, games and malware use that, and few people ever see the list. This asks the
router for the list: one call into the local network ("is there a router that does this?"), then
questions to the router's own address. **Nothing is changed, and nothing goes to the internet.**

An answer counts only if it comes from the router Windows uses, and leads back to that address.
"""

import contextlib
import socket
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

#: Set by the tests: no unit test may ask a real network (R8).
ASK_BLOCKED = False
_CALL = ("239.255.255.250", 1900)
_KIND = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
_SERVICES = ("WANIPConnection", "WANPPPConnection")
WAIT_SECONDS = 3.0
MAX_ANSWER = 512 * 1024
MAX_DOORS = 200
_FORBIDDEN = ("<!DOCTYPE", "<!ENTITY")
#: Doors that lead to the control of a device, for the words of the answer.
SERIOUS = {
    21: "file transfer",
    22: "SSH",
    23: "Telnet",
    135: "Windows' own services",
    139: "file sharing",
    445: "file sharing",
    1433: "a database",
    3306: "a database",
    3389: "Remote Desktop",
    5432: "a database",
    5900: "remote control (VNC)",
    5985: "remote administration",
    5986: "remote administration",
}


class RouterError(Exception):
    """The router could not be asked, in words for the user."""


@dataclass(frozen=True)
class Door:
    """One rule of the router: calls to ``outside`` go to ``device`` at ``inside``."""

    outside: int
    protocol: str
    device: str
    inside: int
    words: str = ""
    enabled: bool = True

    @property
    def leads_to(self) -> str:
        return SERIOUS.get(self.inside, "") or SERIOUS.get(self.outside, "")


#: (address, data or ``None``, headers) -> the answer; raises ``OSError``.
Fetch = Callable[[str, bytes | None, dict[str, str]], bytes]


def find(router: str, wait: float = WAIT_SECONDS) -> str:
    """Where the router describes itself; empty when it does not take part."""
    if ASK_BLOCKED:
        msg = "tests must not ask a real network"
        raise AssertionError(msg)
    question = (
        f'M-SEARCH * HTTP/1.1\r\nHOST: {_CALL[0]}:{_CALL[1]}\r\nMAN: "ssdp:discover"\r\n'
        f"MX: 2\r\nST: {_KIND}\r\n\r\n"
    ).encode()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as asking:
        asking.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)  # not beyond this network
        asking.sendto(question, _CALL)
        end = time.monotonic() + wait
        while (left := end - time.monotonic()) > 0:
            asking.settimeout(left)
            with contextlib.suppress(OSError):
                answer, sender = asking.recvfrom(8192)
                place = place_in(answer, router) if sender[0] == router else ""
                if place:
                    return place
    return ""


def place_in(answer: bytes, router: str) -> str:
    """The address in an answer, if it leads to the router itself."""
    for line in answer.decode("latin-1").split("\r\n"):
        name, _, value = line.partition(":")
        if name.strip().lower() == "location":
            return value.strip() if _is_at(value.strip(), router) else ""
    return ""


def _is_at(address: str, router: str) -> bool:
    try:
        parts = urlsplit(address)
        return parts.scheme == "http" and parts.hostname == router and parts.username is None
    except ValueError:
        return False


def fetch(address: str, data: bytes | None, headers: dict[str, str]) -> bytes:
    """One question to the router over HTTP; no other address is followed."""
    if ASK_BLOCKED:
        msg = "tests must not ask a real network"
        raise AssertionError(msg)
    import httpx

    method = "GET" if data is None else "POST"
    try:
        with (
            httpx.Client(timeout=5, follow_redirects=False, trust_env=False) as client,
            client.stream(method, address, content=data, headers=headers) as answer,
        ):
            body = b""
            for part in answer.iter_bytes():
                body += part
                if len(body) > MAX_ANSWER:
                    msg = "the router's answer is too long"
                    raise OSError(msg)
            if answer.status_code not in {200, 500}:  # 500 carries "there is no such entry"
                msg = f"the router answered {answer.status_code}"
                raise OSError(msg)
            return body
    except httpx.HTTPError as error:
        msg = f"the router did not answer ({type(error).__name__})"
        raise OSError(msg) from None


def _tree(answer: bytes) -> ET.Element:
    """Read as UTF-8 whatever the answer says of itself, so that the check below sees all of it."""
    text = answer.decode("utf-8", "replace")
    upper = text.upper()
    if any(mark in upper for mark in _FORBIDDEN):
        msg = "the router's answer is not a plain one"
        raise RouterError(msg)
    try:
        return ET.fromstring(text)  # noqa: S314 - DOCTYPE and entities refused above
    except ET.ParseError:
        msg = "the router's answer cannot be read"
        raise RouterError(msg) from None


def _local(tag: str) -> str:
    return tag.rpartition("}")[2]


def _controls(description: bytes, place: str, router: str) -> Iterator[tuple[str, str]]:
    """(kind of service, where to ask it) for the connections to the internet."""
    for service in _tree(description).iter():
        if _local(service.tag) != "service":
            continue
        fields = {_local(child.tag): (child.text or "").strip() for child in service}
        kind, control = fields.get("serviceType", ""), fields.get("controlURL", "")
        address = urljoin(place, control)
        if any(name in kind for name in _SERVICES) and control and _is_at(address, router):
            yield kind, address


def doors(place: str, router: str, ask: Fetch = fetch) -> list[Door]:
    """Every door in the router's list. Raises :class:`RouterError`."""
    try:
        controls = list(_controls(ask(place, None, {}), place, router))
        found: list[Door] = []
        for kind, address in controls:
            for index in range(MAX_DOORS):
                door = _door(ask(address, *_question(kind, index)))
                if door is None:
                    break
                found.append(door)
    except OSError as error:
        raise RouterError(str(error)) from None
    if not controls:
        msg = "the router has no list of doors to show"
        raise RouterError(msg)
    return sorted(set(found), key=lambda d: (d.device, d.outside, d.protocol))


def _question(kind: str, index: int) -> tuple[bytes, dict[str, str]]:
    action = "GetGenericPortMappingEntry"
    safe = kind.replace("&", "").replace("<", "").replace('"', "")
    body = (
        '<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
        f'<u:{action} xmlns:u="{safe}"><NewPortMappingIndex>{index}</NewPortMappingIndex>'
        f"</u:{action}></s:Body></s:Envelope>"
    )
    headers = {"Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{safe}#{action}"'}
    return body.encode(), headers


def _door(answer: bytes) -> Door | None:
    fields = {_local(e.tag): (e.text or "").strip() for e in _tree(answer).iter()}
    if "NewExternalPort" not in fields:
        return None  # behind the last one
    try:
        return Door(
            int(fields["NewExternalPort"]),
            fields.get("NewProtocol", "")[:8].upper(),
            fields.get("NewInternalClient", "")[:64],
            int(fields.get("NewInternalPort") or 0),
            fields.get("NewPortMappingDescription", "")[:80],
            fields.get("NewEnabled", "1") not in {"0", "false"},
        )
    except ValueError:
        return None

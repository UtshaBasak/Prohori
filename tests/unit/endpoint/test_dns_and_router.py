# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Filtered names and the doors of the router (step 86c). No network is asked, no setting read."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prohori.cli import app
from prohori.endpoint import netstate, router
from prohori.endpoint.checkup import filtered_dns as names
from prohori.endpoint.lookback.places import Autostart, Place, Places
from prohori.endpoint.netstate import NetState
from prohori.endpoint.router import Door, RouterError, doors, place_in
from prohori.endpoint.service.startupwatch import _filtered_names

GUID = "{0E5D1A3C-1111-4222-8333-444455556666}"
ROUTER = "192.0.2.1"
PLACE = f"http://{ROUTER}:5000/rootDesc.xml"
runner = CliRunner(env={"COLUMNS": "200", "NO_COLOR": "1"})

# ---------------------------------------------------------------------- names


def _state(v4: str = "", v6: str = "", **doh: int) -> dict[str, object]:
    return {GUID: {"v4": v4, "v6": v6, "doh": {k.replace("_", "\\", 1): n for k, n in doh.items()}}}


def _on() -> dict[str, object]:
    flags = {f"Doh\\{server}": 1 for server in names.SERVERS4}
    return {GUID: {"v4": ",".join(names.SERVERS4), "v6": "", "doh": flags}}


def test_the_state_has_always_the_same_form() -> None:
    text = json.dumps(
        {GUID.lower(): {"v4": "192.0.2.53 192.0.2.54", "v6": None, "doh": {"Doh\\192.0.2.53": 1}}}
    )
    assert names.parse(text) == {
        GUID: {"v4": "192.0.2.53,192.0.2.54", "v6": "", "doh": {"Doh\\192.0.2.53": 1}}
    }
    assert names.parse("") == {}


def test_when_it_is_on() -> None:
    assert names.is_on(_on())
    assert not names.is_on({})
    assert not names.is_on(None)
    assert not names.is_on(_state(",".join(names.SERVERS4)))  # set, but not encrypted
    assert not names.is_on({**_on(), "{OTHER}": {"v4": "", "v6": "", "doh": {}}})


def test_when_it_is_as_before() -> None:
    before = _state("192.0.2.53")
    assert names.same(before, before)
    assert names.same({**before, "{NEW}": {"v4": "", "v6": "", "doh": {}}}, before)
    assert names.same({}, before)  # the adapter is gone
    assert not names.same(_on(), before)
    assert not names.same(None, before)


def test_a_card_without_addresses_is_left_out() -> None:
    """A card that lent itself to a virtual switch: setting its servers would fail."""
    for script in (names.READ, names.script_on()):
        assert "Get-NetIPInterface -InterfaceIndex $_.ifIndex" in script
    assert "Get-NetIPInterface" in names.script_back({GUID: {"v4": "", "v6": "", "doh": {}}})


def test_errors_of_powershell_are_readable() -> None:
    from prohori.endpoint.checkup.collect import plain_error

    said = (
        '#< CLIXML\n<Objs><S S="Error">no &lt;answer&gt;_x000D__x000A_</S><S S="Error">x</S></Objs>'
    )
    assert plain_error(said) == "no <answer>\nx"
    assert plain_error("as it is") == "as it is"


def test_the_scripts_say_what_they_shall() -> None:
    on = names.script_on()
    assert "'9.9.9.9', '149.112.112.112', '2620:fe::fe', '2620:fe::9'" in on
    assert on.index("DohFlags") < on.index("Set-DnsClientServerAddress") < on.index("Resolve-Dns")
    before = {
        GUID: {"v4": "192.0.2.53", "v6": "2001:db8::53", "doh": {"Doh\\9.9.9.9": 2}},
        "{0E5D1A3C-1111-4222-8333-444455557777}": {"v4": "", "v6": "", "doh": {}},
    }
    back = names.script_back(before)
    first, second = back.split("$g = ")[1:]
    assert "-ServerAddresses @('192.0.2.53', '2001:db8::53')" in first
    assert "-Name DohFlags -PropertyType QWord -Value 2" in first
    assert 'Doh\\9.9.9.9" -ErrorAction' not in first  # it was there before
    assert 'Doh\\149.112.112.112" -ErrorAction' in first
    assert "-ResetServerAddresses" in second
    assert "-ServerAddresses @(" not in second


@pytest.mark.parametrize(
    "before",
    [
        {"'; bad": {"v4": "", "v6": "", "doh": {}}},
        {GUID: {"v4": "1.1.1.1'); bad", "v6": "", "doh": {}}},
        {GUID: {"v4": "", "v6": "", "doh": {"Doh\\x$(bad)": 1}}},
        {GUID: {"v4": "", "v6": "", "doh": {"Elsewhere\\1.1.1.1": 1}}},
    ],
)
def test_nothing_but_addresses_gets_into_a_script(before: dict[str, dict[str, object]]) -> None:
    with pytest.raises(ValueError, match=r"."):
        names.script_back(before)


def test_our_own_servers_are_no_changed_setting() -> None:
    assert _filtered_names("9.9.9.9,149.112.112.112,2620:fe::fe,2620:fe::9")
    assert _filtered_names("9.9.9.9 149.112.112.112")
    assert not _filtered_names("9.9.9.9,192.0.2.66")
    assert not _filtered_names("")
    assert Places(settings=[Autostart(Place.BROWSING, "DNS servers x", "9.9.9.9")]).settings


# ---------------------------------------------------------------------- the router

DESCRIPTION = """<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceList><device><serviceList>
<service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
<controlURL>/other</controlURL></service>
<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<controlURL>%s</controlURL></service>
</serviceList></device></deviceList></device></root>"""
ENTRY = """<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
<u:GetGenericPortMappingEntryResponse xmlns:u="urn:x"><NewRemoteHost></NewRemoteHost>
<NewExternalPort>{0}</NewExternalPort><NewProtocol>tcp</NewProtocol>
<NewInternalPort>{1}</NewInternalPort><NewInternalClient>{2}</NewInternalClient>
<NewEnabled>{3}</NewEnabled><NewPortMappingDescription>{4}</NewPortMappingDescription>
</u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>"""
END = "<Envelope><Body><Fault><errorCode>713</errorCode></Fault></Body></Envelope>"


class Router:
    """Answers like a router with these doors."""

    def __init__(self, *entries: str, control: str = "/ctl/IPConn") -> None:
        self.entries, self.control = entries, control
        self.asked: list[str] = []

    def __call__(self, address: str, data: bytes | None, headers: dict[str, str]) -> bytes:
        self.asked.append(address)
        if data is None:
            return (DESCRIPTION % self.control).encode()
        assert headers["SOAPAction"].endswith('#GetGenericPortMappingEntry"')
        index = int(data.split(b"Index>")[1].split(b"<")[0])
        return (self.entries[index] if index < len(self.entries) else END).encode()


def test_the_doors_are_read() -> None:
    made = Router(
        ENTRY.format(33890, 3389, "192.0.2.20", 1, "remote"),
        ENTRY.format(8080, 80, "192.0.2.10", 0, "camera"),
    )
    assert doors(PLACE, ROUTER, made) == [
        Door(8080, "TCP", "192.0.2.10", 80, "camera", enabled=False),
        Door(33890, "TCP", "192.0.2.20", 3389, "remote"),
    ]
    assert set(made.asked) == {PLACE, f"http://{ROUTER}:5000/ctl/IPConn"}
    assert Door(33890, "TCP", "x", 3389).leads_to == "Remote Desktop"
    assert Door(50000, "TCP", "x", 50000).leads_to == ""


@pytest.mark.parametrize(
    "control", ["http://203.0.113.9/ctl", "//203.0.113.9/ctl", "https://192.0.2.1/ctl", ""]
)
def test_no_other_address_is_asked(control: str) -> None:
    made = Router(control=control)
    with pytest.raises(RouterError, match="no list of doors"):
        doors(PLACE, ROUTER, made)
    assert made.asked == [PLACE]


@pytest.mark.parametrize(
    "answer",
    [
        b"<!DOCTYPE x [<!ENTITY a 'b'>]><x/>",
        "<!DOCTYPE x><x/>".encode("utf-16"),
        b"not xml",
        b"",
    ],
)
def test_strange_answers_are_refused(answer: bytes) -> None:
    with pytest.raises(RouterError):
        doors(PLACE, ROUTER, lambda _a, _d, _h: answer)


def test_a_router_that_does_not_answer() -> None:
    def refuse(_address: str, _data: bytes | None, _headers: dict[str, str]) -> bytes:
        raise OSError("the router did not answer (ConnectTimeout)")

    with pytest.raises(RouterError, match="did not answer"):
        doors(PLACE, ROUTER, refuse)


def test_an_endless_list_ends(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(router, "MAX_DOORS", 5)
    entries = [ENTRY.format(1000 + n, 80, "192.0.2.10", 1, "") for n in range(50)]
    assert len(doors(PLACE, ROUTER, Router(*entries))) == 5
    assert doors(PLACE, ROUTER, Router(ENTRY.format("x", 80, "a", 1, ""))) == []


@pytest.mark.parametrize(
    ("location", "place"),
    [
        (PLACE, PLACE),
        ("http://203.0.113.9:80/x.xml", ""),
        ("https://192.0.2.1/x.xml", ""),
        ("http://me@192.0.2.1/x.xml", ""),
        ("http://[broken", ""),
    ],
)
def test_where_an_answer_leads(location: str, place: str) -> None:
    answer = f"HTTP/1.1 200 OK\r\nST: x\r\nLocation: {location}\r\n\r\n".encode()
    assert place_in(answer, ROUTER) == place
    assert place_in(b"HTTP/1.1 200 OK\r\n\r\n", ROUTER) == ""


def test_the_command(monkeypatch: pytest.MonkeyPatch) -> None:
    state = NetState(ROUTER)
    monkeypatch.setattr(netstate, "read", lambda _sid=None: state)
    monkeypatch.setattr(router, "find", lambda _router: "")
    result = runner.invoke(app, ["router"])
    assert result.exit_code == 0
    assert "UPnP is off" in result.output
    monkeypatch.setattr(router, "find", lambda _router: PLACE)
    found: list[Door] = []
    monkeypatch.setattr(router, "doors", lambda _place, _router: found)
    assert "holds no door open" in runner.invoke(app, ["router"]).output
    found += [
        Door(33890, "TCP", "127.0.0.1", 3389, "remote\x1b[2J"),
        Door(8080, "TCP", "192.0.2.10", 80, enabled=False),
    ]
    monkeypatch.setattr("prohori.cli.router._own_addresses", lambda: {"127.0.0.1"})
    result = runner.invoke(app, ["router"])
    assert result.exit_code == 3
    assert "TCP 33890 -> 127.0.0.1 (this PC), port 3389" in result.output
    assert "LOOK AT THIS: Remote Desktop" in result.output
    assert "(switched off)" in result.output
    assert "\x1b" not in result.output
    data = json.loads(runner.invoke(app, ["router", "-f", "json"]).stdout)
    assert data["doors"][0]["this_pc"] is True
    state = NetState()
    assert runner.invoke(app, ["router"]).exit_code == 2


def test_a_command_whose_router_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(_place: str, _router: str) -> list[Door]:
        raise RouterError("the router has no list of doors to show")

    monkeypatch.setattr(netstate, "read", lambda _sid=None: NetState(ROUTER))
    monkeypatch.setattr(router, "find", lambda _router: PLACE)
    monkeypatch.setattr(router, "doors", fail)
    result = runner.invoke(app, ["router"])
    assert result.exit_code == 2
    assert "no list of doors" in result.output


def test_tests_ask_no_real_network() -> None:
    for ask in (lambda: router.find(ROUTER), lambda: router.fetch(PLACE, None, {})):
        with pytest.raises(AssertionError, match="real network"):
            ask()


def test_the_guide_exists() -> None:
    text = (Path(__file__).parents[3] / "docs" / "CLI.md").read_text(encoding="utf-8")
    assert "## `prohori router`" in text

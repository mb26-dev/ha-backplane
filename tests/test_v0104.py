"""v0.10.4: CDP as LLDP fallback, MediaTek Wi-Fi interfaces, DSA conduit detection."""

import importlib
import json
import pathlib
import re
import shutil
import subprocess

import pytest

mibs = importlib.import_module("backplane.mibs")
const = importlib.import_module("backplane.const")

HARNESS = pathlib.Path(__file__).resolve().parent / "panel_harness.js"
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")


# ------------------------------------------------------------------ CDP (issues #14 / #15)

# Synthetic cdpCacheTable as a Cisco SG350 would report it (index ifIndex.deviceIndex).
# Names, addresses and serials are made up.
PORTS = {49: {"name": "gi1/0/1"}, 50: {"name": "gi1/0/2"}, 51: {"name": "gi1/0/3"}, 52: {"name": "gi1/0/4"}}


def cdp_fixture():
    return {
        "address_type": {(49, 1): 1, (50, 3): 1, (51, 7): 1, (52, 2): 20},
        "address": {
            (49, 1): bytes([10, 0, 0, 2]),
            (50, 3): bytes([10, 0, 0, 3]),
            (51, 7): bytes([10, 0, 0, 40]),
            (52, 2): bytes(16),
        },
        "device_id": {
            (49, 1): b"core-sw.example.lan",
            (50, 3): b"access-sw(FOC0000X0XX)",
            (51, 7): b"SEP001122334455",
            (52, 2): b"",
        },
        "device_port": {
            (49, 1): b"GigabitEthernet1/0/24",
            (50, 3): b"gi28",
            (51, 7): b"Port 1",
            (52, 2): b"",
        },
        "platform": {
            (49, 1): b"Cisco SG350-28 (PID:SG350-28-K9)-VSD",
            (50, 3): b"Cisco SG300-28 (PID:SRW2024-K9)-VSD",
            (51, 7): b"Cisco IP Phone 7841",
            (52, 2): b"",
        },
        "caps": {
            (49, 1): bytes([0, 0, 0, 0x28]),
            (50, 3): bytes([0, 0, 0, 0x08]),
            (51, 7): bytes([0, 0, 0x04, 0x90]),
        },
    }


def test_cdp_neighbours_from_cache_table():
    nbs = mibs.cdp_neighbours(cdp_fixture(), PORTS)
    assert nbs[49] == {
        "name": "core-sw.example.lan",
        "port": "GigabitEthernet1/0/24",
        "descr": "Cisco SG350-28 (PID:SG350-28-K9)-VSD",
        "proto": "cdp",
        "ip": "10.0.0.2",
        "switch": True,
        "offer": True,
    }
    # serial in brackets after the device id is dropped
    assert nbs[50]["name"] == "access-sw"
    assert nbs[50]["ip"] == "10.0.0.3" and nbs[50]["switch"] and nbs[50]["offer"]
    # phones are neighbours but never suggested as switches
    assert nbs[51]["switch"] is False and nbs[51]["offer"] is False
    # no name and no IPv4 address: nothing to show
    assert 52 not in nbs


def test_cdp_only_fills_ports_without_lldp():
    nbs = mibs.cdp_neighbours(cdp_fixture(), PORTS, skip={49, 51})
    assert set(nbs) == {50}


def test_cdp_ignores_unknown_ports_and_takes_first_entry_per_port():
    table = cdp_fixture()
    table["device_id"][(49, 5)] = b"second-entry"
    table["device_id"][(99, 1)] = b"not-a-front-port"
    nbs = mibs.cdp_neighbours(table, PORTS)
    assert nbs[49]["name"] == "core-sw.example.lan"
    assert 99 not in nbs


def test_cdp_without_capabilities_and_empty_table():
    table = cdp_fixture()
    table["caps"] = {}
    nbs = mibs.cdp_neighbours(table, PORTS)
    assert "switch" not in nbs[49] and "offer" not in nbs[49]
    assert mibs.cdp_neighbours({}, PORTS) == {}


def test_cdp_hostile_strings_stay_plain_text():
    table = {"device_id": {(49, 1): b"<img src=x>\x00\x07"}, "device_port": {(49, 1): bytes([0xFF, 0x41])}}
    nb = mibs.cdp_neighbours(table, PORTS)[49]
    assert nb["name"] == "<img src=x>"
    assert "\x07" not in nb["name"] and nb["port"].endswith("A")


def test_cdp_oids():
    assert const.CDP_ADDRESS == (1, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1, 4)
    assert const.CDP_DEVICE_ID[-1] == 6 and const.CDP_DEVICE_PORT[-1] == 7 and const.CDP_PLATFORM[-1] == 8


def port(i, name, nb=None):
    p = {"i": i, "n": name, "a": "", "k": "eth", "up": True, "adm": True, "spd": 1000, "in": 0, "out": 0}
    if nb:
        p["nb"] = nb
    return p


def render(ports):
    data = {"ports": ports, "config": {}, "part": 0, "item": {"entity": "sensor.demo"}}
    return subprocess.run(["node", str(HARNESS)], input=json.dumps(data), capture_output=True, text=True, check=True).stdout


@needs_node
def test_panel_names_cdp_neighbours_and_escapes_them():
    ports = [port(k, f"gi{k}") for k in range(1, 9)]
    ports[0]["nb"] = {"name": "core-sw", "port": "gi24", "proto": "cdp"}
    ports[1]["nb"] = {"name": "edge-sw", "port": "ge-0/0/1"}
    ports[2]["nb"] = {"name": "<b>x</b>", "port": "1", "proto": "cdp"}
    svg = render(ports)
    assert "CDP: core-sw (gi24)" in svg
    assert "LLDP: edge-sw (ge-0/0/1)" in svg
    assert "<b>x</b>" not in svg and "&lt;b&gt;x&lt;/b&gt;" in svg


# ------------------------------------------------------------------ routers without bp-ports


@pytest.mark.parametrize("name", ["ra0", "ra1", "rai0", "rax0", "apcli0", "apclii0", "apclix0"])
def test_mediatek_wifi_interfaces_are_hidden(name):
    assert re.match(const.AUTO_EXCLUDE, name, re.IGNORECASE)


@pytest.mark.parametrize("name", ["eth0", "eth1", "lan1", "wan", "port1", "rack1", "gi1/0/1"])
def test_real_ports_are_not_hidden(name):
    assert not re.match(const.AUTO_EXCLUDE, name, re.IGNORECASE)


MAC_A = bytes.fromhex("94833d000001")
MAC_B = bytes.fromhex("94833d000002")


def test_dsa_conduit_by_shared_mac():
    names = {2: "eth0", 3: "eth1", 4: "lan1", 5: "lan2", 6: "wan"}
    macs = {2: MAC_A, 3: MAC_B, 4: MAC_A, 5: MAC_A, 6: MAC_B}
    # wan shares eth1's MAC only because both are user-facing; eth0 carries the lan ports
    assert mibs.dsa_conduits(names, macs) == {2, 3}
    macs[6] = bytes.fromhex("94833d000003")
    assert mibs.dsa_conduits(names, macs) == {2}


def test_dsa_conduit_falls_back_to_lowest_eth():
    names = {7: "eth1", 6: "eth0", 8: "lan1", 9: "lan2", 10: "lan3", 11: "lan4", 12: "lan5"}
    assert mibs.dsa_conduits(names, {}) == {6}
    # MACs that do not match any user port do not hide the 2.5G eth1
    assert mibs.dsa_conduits(names, {6: MAC_A, 7: MAC_B, 8: bytes(6)}) == {6}


def test_no_dsa_ports_no_conduit():
    assert mibs.dsa_conduits({1: "eth0", 2: "eth1"}, {}) == set()
    assert mibs.dsa_conduits({1: "lan1", 2: "lan2"}, {}) == set()

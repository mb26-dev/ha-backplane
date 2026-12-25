"""v0.10.5: CDP neighbours show the system name instead of the device id."""

import importlib

mibs = importlib.import_module("backplane.mibs")
const = importlib.import_module("backplane.const")

PORTS = {75: {"name": "gi27"}, 76: {"name": "gi28"}}


def table(sys_name=None, device_id=b"001122334455"):
    # Shaped like a Cisco SG300/SG350 cdpCacheTable (issues #14 / #15), values made up.
    columns = {
        "address_type": {(76, 30): 1},
        "address": {(76, 30): bytes([192, 0, 2, 2])},
        "device_id": {(76, 30): device_id},
        "device_port": {(76, 30): b"gi26"},
        "platform": {(76, 30): b"Cisco SG350-28 (PID:SG350-28)-VSD"},
        "caps": {(76, 30): bytes([0, 0, 0, 0x29])},
    }
    if sys_name is not None:
        columns["sys_name"] = {(76, 30): sys_name}
    return columns


def test_cdp_prefers_system_name_over_bare_mac():
    assert mibs.cdp_neighbours(table(b"core-sw"), PORTS) == {
        76: {
            "name": "core-sw",
            "port": "gi26",
            "descr": "Cisco SG350-28 (PID:SG350-28)-VSD",
            "proto": "cdp",
            "ip": "192.0.2.2",
            "switch": True,
            "offer": True,
        }
    }


def test_cdp_falls_back_to_device_id():
    assert mibs.cdp_neighbours(table(), PORTS)[76]["name"] == "001122334455"
    assert mibs.cdp_neighbours(table(b""), PORTS)[76]["name"] == "001122334455"
    assert mibs.cdp_neighbours(table(b"", b"access-sw(FOC0000X0XX)"), PORTS)[76]["name"] == "access-sw"


def test_cdp_sys_name_oid():
    assert const.CDP_SYS_NAME == (1, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1, 17)

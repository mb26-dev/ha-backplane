"""EdgeSwitch cages from ENTITY line-card text, Windows LLDP hostnames (v0.9.7)."""

import importlib

mibs = importlib.import_module("backplane.mibs")


def test_module_port_layout_edgeswitch():
    assert mibs.module_port_layout("UBNT ES48 - 48 GE POE + 2 XE + 2 GE Ethernet Line Card") == (48, 4)
    assert mibs.module_port_layout("UBNT ES24 - 24 GE POE + 2 GE Ethernet Line Card") == (24, 2)
    assert mibs.module_port_layout("Broadcom BCM53344 - 24 GE + 4 GE Ethernet PoE Line Card") == (24, 4)


def test_module_port_layout_ignores_other_text():
    assert mibs.module_port_layout("UBNT EdgeSwitch 48-Port") is None
    assert mibs.module_port_layout("Slot: 0 Port: 49 10G - Level") is None
    assert mibs.module_port_layout("") is None
    assert mibs.module_port_layout(None) is None


def test_lldp_chassis_name_windows_hostname():
    assert mibs.lldp_chassis_name(7, b"DESK-PC") == "DESK-PC"
    assert mibs.lldp_chassis_name(7, "DESK-PC") == "DESK-PC"


def test_lldp_chassis_name_skips_macs_and_other_subtypes():
    assert mibs.lldp_chassis_name(4, b"DESK-PC") == ""
    assert mibs.lldp_chassis_name(7, bytes.fromhex("020000a1b2c3")) == ""
    assert mibs.lldp_chassis_name(None, None) == ""

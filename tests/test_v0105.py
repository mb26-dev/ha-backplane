"""v0.10.5: CDP system names, standby ports (Wake-on-LAN), unused trunks in the legend."""

import importlib
import json
import pathlib
import shutil
import subprocess

import pytest

mibs = importlib.import_module("backplane.mibs")
const = importlib.import_module("backplane.const")
health = importlib.import_module("backplane.health")

HARNESS = pathlib.Path(__file__).resolve().parent / "panel_harness.js"
ROOT = pathlib.Path(__file__).resolve().parent.parent
STANDBY_COLOR = "#9ecbf2"
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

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


# ------------------------------------------------------------------ standby ports (issue #12)


def test_switched_off_computer_is_standby_from_the_first_slow_poll():
    tracker = health.StandbyTracker()
    assert tracker.update(17, 0, 1000, 5e6) is False
    # the rate of the first slow poll still contains traffic from before the shutdown
    assert tracker.update(17, 30, 10, 2e6) is True
    assert tracker.update(17, 60, 10, 150) is True
    assert tracker.update(17, 90, 1000, 5e6) is False


def test_slow_link_with_traffic_is_not_standby():
    tracker = health.StandbyTracker()
    tracker.update(3, 0, 10, 0)
    assert tracker.update(3, 30, 10, 50_000) is False
    # quiet for a few minutes is still a slow link, quiet for longer is standby
    assert tracker.update(3, 600, 10, 0) is False
    assert tracker.update(3, 1000, 10, 0) is True


def test_standby_forgets_a_port_without_link_and_ignores_faster_links():
    tracker = health.StandbyTracker()
    tracker.update(3, 0, 10, 0)
    tracker.update(3, 30, 10, 50_000)
    assert tracker.update(3, 60, 0, 0) is False
    assert tracker.update(3, 90, 10, 0) is True
    assert tracker.update(4, 90, 100, 0) is False


def port(**extra):
    return {"i": 17, "n": "17", "a": "", "k": "eth", "up": True, "adm": True, "spd": 10, "in": 0, "out": 0, **extra}


def test_standby_does_not_lower_the_health_score():
    slow = health.evaluate({"ports": [port()]})
    assert slow["score"] == 98 and slow["findings"][0]["code"] == "slow_link"
    standby = health.evaluate({"ports": [port(sb=True, dup="half")]})
    assert standby == {"score": 100, "grade": "healthy", "findings": []}
    # everything else about the port still counts
    assert health.evaluate({"ports": [port(sb=True, err_h=900)]})["grade"] == "critical"


@needs_node
def test_panel_draws_standby_ports_without_the_slow_link_colour():
    def render(first):
        ports = [first] + [port(i=k, n=str(k), up=False, spd=0) for k in range(1, 8)]
        data = {"ports": ports, "config": {}, "part": 0, "item": {"entity": "sensor.demo"}}
        return subprocess.run(["node", str(HARNESS)], input=json.dumps(data), capture_output=True, text=True, check=True).stdout

    assert "#ff5252" in render(port())
    svg = render(port(sb=True))
    assert "#ff5252" not in svg and STANDBY_COLOR in svg
    assert "10 Mbit \u00b7 standby" in svg



def test_standby_colour_is_pale_blue_and_not_a_speed_colour():
    src = (ROOT / "custom_components/backplane/www/backplane-card.js").read_text(encoding="utf-8")
    assert f'const STANDBY_COLOR = "{STANDBY_COLOR}";' in src
    speeds = src.split("const SPEED_COLORS = [", 1)[1].split("];", 1)[0]
    assert STANDBY_COLOR not in speeds


# ---------------------------------------------------------------- issue #20: trunk with all links down

LAG_PORTS = {
    1: {"name": "1", "kind": "eth"},
    2: {"name": "2", "kind": "eth"},
    3: {"name": "3", "kind": "eth"},
    49: {"name": "LAG1", "kind": "lag"},
    50: {"name": "LAG2", "kind": "lag"},
}


def test_lag_keeps_last_members_when_all_links_are_down():
    memory = {}
    assert mibs.remember_lag_members({49: [2, 3]}, memory, LAG_PORTS) == {49: [2, 3]}
    # next discovery: the switch attaches no port to LAG1 any more
    assert mibs.remember_lag_members({}, memory, LAG_PORTS) == {49: [2, 3]}
    assert mibs.remember_lag_members({49: []}, memory, LAG_PORTS) == {49: [2, 3]}


def test_lag_memory_follows_new_membership_and_never_seen_groups_stay_empty():
    memory = {}
    mibs.remember_lag_members({49: [2, 3]}, memory, LAG_PORTS)
    assert mibs.remember_lag_members({49: [1]}, memory, LAG_PORTS) == {49: [1]}
    assert memory == {49: [1]}
    assert 50 not in mibs.remember_lag_members({}, memory, LAG_PORTS)


def test_lag_memory_drops_ports_that_moved_or_vanished():
    memory = {49: [2, 3], 99: [1]}
    merged = mibs.remember_lag_members({50: [3]}, memory, LAG_PORTS)
    assert merged == {50: [3], 49: [2]}
    ports = {k: v for k, v in LAG_PORTS.items() if k != 2}
    assert mibs.remember_lag_members({50: [3]}, dict(merged), ports) == {50: [3]}


# ---------------------------------------------------------------- recent changes (issue #23)

changes = importlib.import_module("backplane.changes")


def ports(**state):
    """Two members gi1/gi2 of Trk1 plus an access port gi3; state overrides (up, spd)."""
    base = {
        "gi1": (True, 1000),
        "gi2": (True, 1000),
        "gi3": (True, 1000),
        "Trk1": (True, 2000),
        "vlan1": (True, 1000),
    }
    base.update(state)
    out = []
    for name, (up, spd) in base.items():
        port = {"n": name, "a": "", "k": "eth", "up": up, "spd": spd if up else 0}
        if name in ("gi1", "gi2"):
            port["lag"] = "Trk1"
        if name == "Trk1":
            port["k"] = "lag"
        if name == "gi3":
            port["a"] = "office-ap"
        if name == "vlan1":
            port["virt"] = True
        out.append(port)
    return out


def test_changes_first_poll_is_baseline():
    log = changes.ChangeLog()
    assert log.observe(ports(gi3=(False, 0)), 1000) == []
    assert log.snapshot(1000) == []


def test_changes_link_and_speed():
    log = changes.ChangeLog()
    log.observe(ports(), 1000)
    found = log.observe(ports(gi3=(True, 100)), 1060)
    assert found == [{"t": 1060, "e": "speed", "p": "gi3", "o": 1000, "v": 100, "a": "office-ap"}]
    log.observe(ports(gi3=(False, 0)), 1120)
    log.observe(ports(gi3=(True, 1000)), 1180)
    snap = log.snapshot(1200)
    assert [c["e"] for c in snap] == ["up", "down", "speed"]
    assert snap[0]["v"] == 1000 and snap[1]["o"] == 100


def test_changes_group_member_and_trunk():
    log = changes.ChangeLog()
    log.observe(ports(), 1000)
    found = log.observe(ports(gi2=(False, 0), Trk1=(True, 1000)), 1060)
    assert found == [{"t": 1060, "e": "down", "p": "gi2", "o": 1000, "lag": "Trk1", "lo": 2000, "lv": 1000}]


def test_changes_trunk_alone_and_virtual_ports_ignored():
    log = changes.ChangeLog()
    log.observe(ports(), 1000)
    found = log.observe(ports(Trk1=(True, 1000), vlan1=(False, 0)), 1060)
    assert found == [{"t": 1060, "e": "speed", "p": "Trk1", "o": 2000, "v": 1000}]


def test_changes_outage_resets_baseline():
    log = changes.ChangeLog()
    log.observe(ports(), 1000)
    log.reset_baseline()
    # after a reboot some ports are still coming up: no event per port
    assert log.observe(ports(gi1=(False, 0), gi3=(False, 0)), 1300) == []
    assert log.observe(ports(gi3=(False, 0)), 1360)[0]["e"] == "up"


def test_changes_bounded_window_and_new_devices():
    log = changes.ChangeLog()
    log.observe(ports(), 0)
    for i in range(1, 140):
        log.observe(ports(gi3=(i % 2 == 0, 1000)), i * 60)
    assert len(log.items) == changes.MAX_CHANGES
    assert len(log.snapshot(140 * 60)) == changes.MAX_SHOWN
    log.new_device(140 * 60, "gi5", "02:00:00:00:00:01", "printer", "192.0.2.9")
    assert log.snapshot(140 * 60)[0] == {"t": 8400, "e": "new", "p": "gi5", "m": "02:00:00:00:00:01", "n": "printer", "ip": "192.0.2.9"}
    # older than 24 h drops out
    assert log.snapshot(140 * 60 + 25 * 3600) == []


def test_changes_restore_drops_junk():
    log = changes.ChangeLog()
    log.restore(
        [
            {"t": 900, "e": "down", "p": "gi1", "o": 1000},
            {"t": "x", "e": "down", "p": "gi1"},
            {"t": 950, "e": "boom", "p": "gi1"},
            {"t": 960, "e": "up"},
            "junk",
            {"t": 970, "e": "up", "p": "gi1", "v": "fast", "<b>": 1},
        ],
        1000,
    )
    assert log.items == [{"t": 900, "e": "down", "p": "gi1", "o": 1000}, {"t": 970, "e": "up", "p": "gi1"}]
    log.restore(None, 1000)
    assert len(log.items) == 2

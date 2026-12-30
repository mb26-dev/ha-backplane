"""v0.10.5 network map: VLAN overlay and filter, recent changes panel (issue #23)."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

HARNESS = Path(__file__).parent / "map_harness.js"
pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
NOW = 1_800_000_000
XSS = '<img src=x onerror="alert(1)">'


def port(i, n, up=True, spd=1000, **kw):
    p = {"i": i, "n": n, "k": kw.pop("k", "eth"), "up": up, "spd": spd if up else 0, "in": 0, "out": 0}
    p.update(kw)
    return p


def dev(name, ports, changes=None, outages=None, vlans=None):
    return {
        "state": "ok",
        "last_updated": "t",
        "attributes": {
            "backplane": True,
            "friendly_name": f"{name} Backplane",
            "system": {"name": name, "vlans": vlans or {}},
            "ports": ports,
            "conn": {"online": True, "down_now": 0, "outages": outages or []},
            "health": {"score": 100, "grade": "healthy", "findings": []},
            "changes": changes or [],
        },
    }


def states(core_changes=None, outages=None, vlan_names=None):
    return {
        "sensor.core_backplane": dev(
            "core-sw",
            [
                port(1, "1", vlan=1, tag=[10, 20], nb={"name": "access-sw", "port": "1"}),
                port(2, "2", vlan=30, mac_n=2),
                port(3, "3", vlan=20, a="office-ap", nb={"name": "ap-01", "port": "eth0", "ip": "192.0.2.5"}),
                port(4, "4", vlan=1, mac_n=1),
            ],
            changes=core_changes,
            outages=outages,
            vlans=vlan_names if vlan_names is not None else {"1": "default", "10": "Management", "20": "Clients", "30": "VLAN30"},
        ),
        "sensor.access_backplane": dev(
            "access-sw",
            [port(1, "1", vlan=1, tag=[10, 20], nb={"name": "core-sw", "port": "1"}), port(5, "5", vlan=20, mac_n=3)],
        ),
    }


CONFIG = {"entities": ["sensor.core_backplane", "sensor.access_backplane"]}


def run(st=None, **extra):
    data = json.dumps({"states": st or states(), "config": CONFIG, "now": NOW, **extra})
    out = subprocess.run(["node", str(HARNESS)], input=data, capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def edge(r, a, b):
    ids = {f"{a}|{b}", f"{b}|{a}"}
    return next(e for e in r["edges"] if e["id"] in ids)


def edge_svg(r, e):
    m = re.search(r'<g class="edge" data-edge="%s">(.*?)</g>(?=<g class="edge"|</g>)' % e["key"], r["svg"], re.S)
    return m.group(1)


def test_vlans_per_link_and_names():
    r = run()
    trunk = edge(r, "d:sensor.core_backplane", "d:sensor.access_backplane")
    assert trunk["vlanU"] == [1] and trunk["vlanT"] == [10, 20]
    ap = edge(r, "d:sensor.core_backplane", "x:192.0.2.5")
    assert ap["vlanU"] == [20] and ap["vlanT"] == []
    clients = edge(r, "d:sensor.core_backplane", "c:d:sensor.core_backplane")
    assert clients["vlanU"] == [1, 30]
    # names: trivial ones (VLAN30) dropped
    assert r["vlans"] == [
        {"id": 1, "name": "default"},
        {"id": 10, "name": "Management"},
        {"id": 20, "name": "Clients"},
        {"id": 30, "name": ""},
    ]
    assert sorted(r["nodeVlans"]["x:192.0.2.5"]) == [20]


def test_overlay_off_keeps_load_colours():
    r = run()
    assert r["vbar"] == ""
    assert "load &lt; 30 %" in r["legend"]
    assert "VLAN 1" not in r["svg"]


def test_overlay_stripes_and_legend():
    r = run(vlan=True)
    trunk = edge(r, "d:sensor.core_backplane", "d:sensor.access_backplane")
    svg = edge_svg(r, trunk)
    # three VLANs: three striped paths in the first three colours
    assert svg.count("stroke-dasharray=\"10 20\"") == 3
    for colour in ("#40c4ff", "#69f0ae", "#ffd740"):
        assert colour in svg
    assert "VLAN 1, 10, 20" in svg
    assert 'data-vlan="all"' in r["vbar"] and "10 &middot; Management" in r["vbar"]
    assert "untagged (PVID)" in r["legend"] and "load &lt; 30 %" not in r["legend"]


def test_overlay_filter_dims_other_links_and_nodes():
    r = run(vlan=True, vlanSel=10)
    trunk = edge(r, "d:sensor.core_backplane", "d:sensor.access_backplane")
    ap = edge(r, "d:sensor.core_backplane", "x:192.0.2.5")
    # VLAN 10 is tagged on the trunk: one dashed line in its colour
    assert 'stroke="#69f0ae"' in edge_svg(r, trunk) and 'stroke-dasharray="9 6"' in edge_svg(r, trunk)
    assert 'opacity=".14"' in edge_svg(r, ap)
    key = r["nodeKeys"]["x:192.0.2.5"]
    assert f'<g opacity=".25" class="node" data-node="{key}"' in r["svg"]
    assert 'class="vc on" data-vlan="10"' in r["vbar"]


def test_vlan_values_are_numbers_only():
    st = states(vlan_names={"20": XSS, "abc": "x"})
    st["sensor.core_backplane"]["attributes"]["ports"][1]["vlan"] = XSS
    st["sensor.core_backplane"]["attributes"]["ports"][0]["tag"] = ["10", "9999", XSS]
    r = run(st, vlan=True)
    assert [v["id"] for v in r["vlans"]] == [1, 10, 20]
    assert "<img" not in r["vbar"] and "&lt;img" in r["vbar"]
    assert "<img" not in r["svg"]


CHANGES = [
    {"t": NOW - 120, "e": "down", "p": "2", "o": 1000},
    {"t": NOW - 600, "e": "speed", "p": "3", "a": "office-ap", "o": 1000, "v": 100},
    {"t": NOW - 900, "e": "down", "p": "1", "o": 1000, "lag": "Trk1", "lo": 2000, "lv": 1000},
    {"t": NOW - 1200, "e": "new", "p": "4", "m": "02:00:00:00:00:09", "n": "printer"},
    {"t": NOW - 90000, "e": "up", "p": "2", "v": 1000},
    {"t": "soon", "e": "up", "p": "2"},
    {"t": NOW - 60, "e": "explode", "p": "2"},
]
OUTAGES = [[NOW - 3000, NOW - 2700, "down"], [NOW - 4000, NOW - 3940, "path"]]


def test_changes_panel_lists_newest_first():
    r = run(states(CHANGES, OUTAGES))
    side = r["side"]
    assert "Changes · 24 h" in side
    texts = re.findall(r'<span class="tx"><i[^>]*></i>(.*?)</span>', side)
    assert texts == [
        "2 went down",
        "3 (office-ap) now 100 Mbit, was 1 Gbit",
        "1 went down · Trk1 2 Gbit → 1 Gbit",
        "New device on 4: printer",
        "Offline for 5 min",
        "Path dropped for 1 min",
    ]


def test_changes_click_targets():
    r = run(states(CHANGES, OUTAGES))
    rows = re.findall(r'<div class="chg" (data-pick-(?:edge|node))="(\w+)"', r["side"])
    keys = {e["key"]: e["id"] for e in r["edges"]}
    nodes = {v: k for k, v in r["nodeKeys"].items()}
    # port 2 has only endpoints: the +N bubble; port 3 is the link to the AP; port 1 the trunk; outages the device
    assert nodes[rows[0][1]] == "c:d:sensor.core_backplane"
    assert keys[rows[1][1]] in ("d:sensor.core_backplane|x:192.0.2.5", "x:192.0.2.5|d:sensor.core_backplane")
    assert "d:sensor.access_backplane" in keys[rows[2][1]]
    assert nodes[rows[4][1]] == "d:sensor.core_backplane"


def test_changes_hidden_names_and_escaping():
    bad = [{"t": NOW - 60, "e": "new", "p": XSS, "m": "02:00:00:00:00:01", "n": XSS, "a": XSS}]
    r = run(states(bad))
    assert "<img" not in r["side"] and "&lt;img" in r["side"]
    r = run(states(CHANGES), anon=True)
    assert "printer" not in r["side"] and "office-ap" not in r["side"] and "core-sw" not in r["side"]
    assert "New device on 4" in r["side"]


def test_changes_empty_and_device_panel():
    r = run()
    assert "No changes in the last 24 h." in r["side"]
    r = run(states(CHANGES), sel={"type": "node", "id": "d:sensor.core_backplane"})
    assert "Changes · 24 h" in r["side"] and "2 went down" in r["side"]

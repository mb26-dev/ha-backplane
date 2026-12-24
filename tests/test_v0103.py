"""v0.10.3: TP-Link / OPNsense / MikroTik / Cisco SMB fixes, port order and label length."""

import asyncio
import json
import pathlib
import re
import shutil
import socket
import subprocess

import pytest

import importlib

coordinator = importlib.import_module("backplane.mibs")
hw = importlib.import_module("backplane.hardware")
reach = importlib.import_module("backplane.reach")
snmp = importlib.import_module("backplane.snmp")
from test_snmp import _response

HARNESS = pathlib.Path(__file__).resolve().parent / "panel_harness.js"
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")


# ------------------------------------------------------------------ transport


def _parse_request(data):
    _, message, _ = snmp._dec_tlv(data, 0)
    pos = 0
    _, _, pos = snmp._dec_tlv(message, pos)
    _, community, pos = snmp._dec_tlv(message, pos)
    pdu_type, pdu, _ = snmp._dec_tlv(message, pos)
    pos = 0
    _, raw, pos = snmp._dec_tlv(pdu, pos)
    request_id = int.from_bytes(raw, "big")
    _, _, pos = snmp._dec_tlv(pdu, pos)
    _, _, pos = snmp._dec_tlv(pdu, pos)
    _, vbl, _ = snmp._dec_tlv(pdu, pos)
    _, vb, _ = snmp._dec_tlv(vbl, 0)
    _, raw_oid, _ = snmp._dec_tlv(vb, 0)
    return community, pdu_type, request_id, snmp._dec_oid(raw_oid)


def test_reply_from_other_source_address_is_accepted_and_getnext_fallback():
    """Agent answers from another socket (other source) and drops GETBULK (issue #6)."""
    mib = {snmp.parse_oid(f"1.3.6.1.2.1.31.1.1.1.1.{i}"): (0x04, f"p{i}".encode()) for i in range(1, 6)}
    keys = sorted(mib)
    seen = []
    reply_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    reply_sock.bind(("127.0.0.1", 0))

    class Agent(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            community, pdu_type, request_id, oid = _parse_request(data)
            seen.append(pdu_type)
            if pdu_type == snmp.PDU_GETBULK:
                return  # silently dropped, like the TP-Link firmware
            following = [k for k in keys if k > oid]
            out = [(following[0], mib[following[0]])] if following else [(oid, (0x82, b""))]
            reply_sock.sendto(_response(community, request_id, out), addr)

    async def run():
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(Agent, local_addr=("127.0.0.1", 0))
        port = transport.get_extra_info("sockname")[1]
        client = snmp.SnmpClient("127.0.0.1", "public", port, timeout=0.3, retries=0)
        first = await client.walk(snmp.parse_oid("1.3.6.1.2.1.31.1.1.1.1"))
        bulk_after_first = seen.count(snmp.PDU_GETBULK)
        second = await client.walk(snmp.parse_oid("1.3.6.1.2.1.31.1.1.1.1"))
        client.close()
        transport.close()
        return first, second, bulk_after_first

    first, second, bulk = asyncio.run(run())
    reply_sock.close()
    assert len(first) == 5 and first[(5,)] == b"p5"
    assert second == first
    # GETBULK tried once, then remembered as unsupported for this client
    assert bulk == 1 and seen.count(snmp.PDU_GETBULK) == 1


def test_walk_timeout_still_raises_when_agent_is_dead():
    async def run():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        client = snmp.SnmpClient("127.0.0.1", "public", sock.getsockname()[1], timeout=0.2, retries=0)
        try:
            with pytest.raises(snmp.SnmpTimeout):
                await client.walk(snmp.parse_oid("1.3.6.1.2.1.2"))
        finally:
            client.close()
            sock.close()

    asyncio.run(run())


# ------------------------------------------------------------------ interfaces


@pytest.mark.parametrize(
    ("raw", "real"),
    [(1410, 10_000), (3525, 25_000), (1345, 40_000), (1215, 100_000), (1000, 1000), (2500, 2500), (0, 0), (None, 0)],
)
def test_wrapped_high_speed(raw, real):
    assert coordinator.fix_speed(raw) == real


def test_interface_name_filters():
    assert coordinator.VLAN_IF.match("Vlan-interface24")
    assert coordinator.VLAN_IF.match("Vlan10")
    assert not coordinator.VLAN_IF.match("gigabitEthernet 1/0/1")
    assert coordinator.VIRTUAL_NIC.match("vtnet0")
    assert not coordinator.VIRTUAL_NIC.match("igb0")


def test_descr_freebsd_and_opnsense():
    assert coordinator.parse_descr(
        "FreeBSD demo 15.1-RELEASE-p8 FreeBSD 15.1-RELEASE-p8 stable/26.7-n284369-650e2eeef125 SMP amd64"
    ) == ("OPNsense", "Firewall", "26.7")
    assert coordinator.parse_descr("FreeBSD demo 14.2-RELEASE FreeBSD 14.2-RELEASE GENERIC amd64")[0] == "FreeBSD"


def test_restore_drops_outage_that_ended_before_it_started():
    r = reach.Reachability()
    r.restore({"last_seen": 1797169104.0, "outages": [[1797169316, 1797169104, "path"], [1797160000, 1797160300, "down"], [1797169316, None]]}, 1797169400.0)
    assert r.outages == [[1797160000, 1797160300, "down"]]
    snap = r.snapshot(1797169400.0)
    assert snap["outages_24h"] == 1 and snap["down_24h"] == 300


# ------------------------------------------------------------------ hardware

MT = hw.MT_GAUGE


def _mt_table(rows):
    names = {(i,): name.encode() for i, name, _, _ in rows}
    units = {(i,): unit for i, _, _, unit in rows}
    values = {hw.MT_GAUGE_VALUE + (i,): value for i, _, value, _ in rows}
    return names, units, values


def test_mikrotik_gauge_table_crs317():
    rows = [
        (17, "cpu-temperature", 34, 1),
        (50, "sfp-temperature", 38, 1),
        (54, "fan-state", 0, 6),
        (7001, "fan1-speed", 2940, 2),
        (7002, "fan2-speed", 3015, 2),
        (7401, "psu1-state", 0, 6),
        (7402, "psu2-state", 1, 6),
    ]
    names, units, values = _mt_table(rows)
    specs = hw.mikrotik_specs(names, units, {})
    out = [hw.reading(s, values[s["oid"]]) for s in specs]
    by = {o["name"]: o for o in out}
    assert by["CPU temperature"]["value"] == 34 and by["CPU temperature"]["status"] == "good"
    assert by["SFP temperature"]["kind"] == "temp"
    assert by["Fan 1"]["value"] == 2940 and by["Fan 1"]["unit"] == "rpm"
    assert by["Fans"]["status"] == "good"
    assert by["PSU 1"]["status"] == "good" and by["PSU 1"]["kind"] == "psu"
    assert by["PSU 2"]["status"] == "bad"


def test_mikrotik_crs309_only_cpu_and_hot_warning():
    names, units, _values = _mt_table([(17, "cpu-temperature", 26, 1)])
    specs = hw.mikrotik_specs(names, units, {})
    assert len(specs) == 1
    assert hw.reading(specs[0], 80)["status"] == "warning"
    assert hw.reading(specs[0], 95)["status"] == "bad"


def test_mikrotik_scalar_fallback():
    scalars = {hw.MT_CPU_TEMP: 350, hw.MT_PSU1: 1, hw.MT_PSU2: 0, hw.MT_FAN1: 2940}
    specs = hw.mikrotik_specs({}, {}, scalars)
    out = {s["name"]: hw.reading(s, scalars[s["oid"]]) for s in specs}
    assert out["CPU temperature"]["value"] == 35.0
    assert out["PSU 1"]["status"] == "good" and out["PSU 2"]["status"] == "bad"
    assert out["Fan 1"]["value"] == 2940


def test_cisco_sg350_environment():
    fans = {(67109249 + i,): f"fan{i + 1}_unit1".encode() for i in range(6)}
    psus = {(67109185,): b"ps1_unit1", (67109186,): b"ps2_unit1"}
    temps = {(68420481,): 44, (68420482,): 46, (68420483,): 54}
    crit = {(68420481,): 77, (68420482,): 93, (68420483,): 108}
    warn = {(68420481,): 76, (68420482,): 88, (68420483,): 103}
    specs = hw.cisco_specs(fans, psus, temps, crit, warn)
    state = {**{hw.CISCO_FAN_STATE + k: 5 for k in fans}, hw.CISCO_PSU_STATE + (67109185,): 1, hw.CISCO_PSU_STATE + (67109186,): 5}
    state.update({hw.CISCO_TEMP_VALUE + k: v for k, v in temps.items()})
    out = [r for r in (hw.reading(s, state.get(s["oid"])) for s in specs) if r]
    names = [o["name"] for o in out]
    # fans not present and the empty PSU bay are hidden
    assert names == ["PSU 1", "Temperature 1", "Temperature 2", "Temperature 3"]
    assert out[0]["status"] == "good"
    assert out[1]["value"] == 44 and out[1]["max"] == 77 and out[1]["status"] == "good"
    assert hw.reading(specs[-3], 70)["status"] == "warning"
    assert hw.reading(specs[-3], 78)["status"] == "bad"


def test_cisco_sg300_without_environment():
    fans = {(67109249 + i,): f"fan{i + 1}_unit1".encode() for i in range(4)}
    specs = hw.cisco_specs(fans, {}, {}, {}, {})
    assert all(hw.reading(s, 5) is None for s in specs)


def test_firmware_fallback():
    assert hw.pick_firmware({(67109120,): b"2.3.5.63", (67109505,): b""}) == "2.3.5.63"
    assert hw.pick_firmware({(1,): b"", (2,): b"n/a"}) == ""


def test_health_names_hot_temperature():
    evaluate = importlib.import_module("backplane.health").evaluate

    data = {"sensors": [{"id": "mt17", "name": "CPU temperature", "kind": "temp", "value": 92, "unit": "\u00b0C", "status": "bad"}], "ports": []}
    texts = [f["text"] if "text" in f else str(f) for f in evaluate(data)["findings"]]
    assert any("CPU temperature at 92" in t for t in texts)


# ------------------------------------------------------------------ card


def port(i, name, up=True):
    return {"i": i, "n": name, "a": "", "k": "eth", "up": up, "adm": True, "spd": 1000, "in": 0, "out": 0}


def render(ports, config=None, part=0, item=None):
    data = {"ports": ports, "config": config or {}, "part": part, "item": item or {"entity": "sensor.demo"}}
    return subprocess.run(["node", str(HARNESS)], input=json.dumps(data), capture_output=True, text=True, check=True).stdout


def positions(svg):
    return {
        int(m.group(1)): (float(m.group(2)), float(m.group(3)))
        for m in re.finditer(r'data-port="(\d+)"[^>]*transform="translate\(([-\d.]+) ([-\d.]+)\)"', svg)
    }


@needs_node
def test_port_order_vertical_default():
    pos = positions(render([port(i, str(i)) for i in range(1, 25)]))
    assert pos[1][0] == pos[2][0] and pos[1][1] < pos[2][1]


@needs_node
@pytest.mark.parametrize("where", ["card", "entity"])
def test_port_order_horizontal(where):
    ports = [port(i, str(i)) for i in range(1, 25)]
    if where == "card":
        svg = render(ports, {"port_order": "horizontal"})
    else:
        svg = render(ports, item={"entity": "sensor.demo", "port_order": "horizontal"})
    pos = positions(svg)
    top = {i for i, (_, y) in pos.items() if y == pos[1][1]}
    assert top == set(range(1, 13))
    assert pos[13][0] == pos[1][0] and pos[13][1] > pos[1][1]
    assert pos[12][0] > pos[11][0]


@needs_node
def test_port_order_horizontal_phone_banks():
    ports = [port(i, str(i)) for i in range(1, 25)]
    cfg = {"port_order": "horizontal"}
    first = positions(render(ports, cfg, part=1))
    second = positions(render(ports, cfg, part=2))
    assert set(first) == set(range(1, 7)) | set(range(13, 19))
    assert set(second) == set(range(7, 13)) | set(range(19, 25))
    # each bank starts at the left edge again
    assert first[1][0] == second[7][0] and first[13][0] == second[19][0]
    assert first[13][1] > first[1][1]


@needs_node
def test_sfp_order_horizontal():
    ports = [port(i, str(i)) for i in range(1, 29)]
    pos = positions(render(ports, {"sfp_ports": 4, "sfp_order": "horizontal"}))
    assert pos[25][1] == pos[26][1] and pos[27][1] > pos[25][1]
    pos_v = positions(render(ports, {"sfp_ports": 4}))
    assert pos_v[25][0] == pos_v[26][0]


@needs_node
def test_mikrotik_short_names_and_label_length():
    ports = [port(1, "sfp-sfpplus12"), port(2, "qsfpplus1-1"), port(3, "sfp28-1"), port(4, "ether1-very-long-name")]
    svg = render(ports)
    labels = re.findall(r">([^<>]+)</text>\s*</g>", svg)
    assert "sfp+12" in labels and "qsfp+1-1" in labels and "sfp28-1" in labels
    assert "ether1-v\u2026" in labels
    # the full name stays in the tooltip
    assert "ether1-very-long-name" in svg
    long = render(ports, {"label_length": 16})
    assert "ether1-very-lon\u2026" in long
    assert 'font-size="10"' not in re.sub(r'<text[^>]*>SFP</text>', "", long.split("<title>")[-1])


# ------------------------------------------------------------------ issue #6 follow-up


@needs_node
def test_small_switch_has_no_bank_gap_and_unit_labels():
    ports = [port(49152 + k, f"gigabitEthernet 1/0/{k}") for k in range(1, 9)]
    svg = render(ports)
    xs = [x for _, (x, _) in sorted(positions(svg).items())]
    steps = {round(b - a) for a, b in zip(xs, xs[1:])}
    assert steps == {54}
    labels = re.findall(r">([^<>]+)</text>\s*</g>", svg)
    assert [str(k) for k in range(1, 9)] == [l for l in labels if l.isdigit()][:8]
    assert "gigabitEthernet 1/0/7" in svg


@needs_node
def test_stack_keeps_unit_in_label():
    ports = [port(1, "gigabitEthernet 1/0/1"), port(2, "gigabitEthernet 2/0/1")]
    labels = re.findall(r">([^<>]+)</text>\s*</g>", render(ports))
    assert "Gi 1/0/1" in labels and "Gi 2/0/1" in labels


# ------------------------------------------------------------------ issue #12 (Zyxel GS1900)


@needs_node
def test_plain_gigabitethernet_names_show_numbers():
    ports = [port(i, f"GigabitEthernet{i}") for i in range(1, 25)]
    labels = re.findall(r">([^<>]+)</text>\s*</g>", render(ports))
    assert [l for l in labels if l.isdigit()][:24] == [str(i) for i in range(1, 25)]
    assert "Gi 1" not in labels


@needs_node
def test_mixed_types_keep_prefix_when_numbers_clash():
    ports = [port(i, f"GigabitEthernet{i}") for i in range(1, 9)] + [port(100 + i, f"TenGigabitEthernet{i}") for i in range(1, 3)]
    labels = re.findall(r">([^<>]+)</text>\s*</g>", render(ports))
    assert "1" in labels and "Te 1" in labels and "Te 2" in labels


@needs_node
def test_port_order_vertical_bottom():
    ports = [port(i, str(i)) for i in range(1, 25)]
    pos = positions(render(ports, {"port_order": "vertical_bottom"}))
    assert pos[1][0] == pos[2][0] and pos[1][1] > pos[2][1]
    normal = positions(render(ports))
    assert normal[1][1] < normal[2][1]


@needs_node
def test_big_switch_keeps_banks_of_six():
    pos = positions(render([port(i, str(i)) for i in range(1, 25)]))
    assert pos[13][0] - pos[11][0] == 54 + 12


def test_mikrotik_psu_voltages_ccr2004():
    names, units, values = _mt_table([(7201, "psu1-voltage", 489, 3), (7202, "psu2-voltage", 464, 3), (7203, "psu3-voltage", 3, 3)])
    specs = hw.mikrotik_specs(names, units, {})
    out = [hw.reading(s, values[s["oid"]]) for s in specs]
    assert [(o["name"], o["value"], o["unit"], o["kind"], o["status"]) for o in out] == [
        ("PSU 1", 48.9, "V", "psu", "good"),
        ("PSU 2", 46.4, "V", "psu", "good"),
        ("PSU 3", 0.3, "V", "psu", "bad"),
    ]


def test_bp_ports_client_macs():
    rows = coordinator.parse_port_lines([
        "port|phy0-ap0|WiFi 2.4|copper|1|0|10|20|AA:BB:CC:00:00:01,aa-bb-cc-00-00-02,bogus,aa:bb:cc:00:00:01",
        "port|eth0|PoE|copper|1|1000|1|2",
    ])
    assert rows[0]["macs"] == ["aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"]
    assert rows[1]["macs"] == []


# ------------------------------------------------------------------ reconfigure must not leak secrets


def _flow_helpers():
    import ast

    src = (pathlib.Path(__file__).resolve().parent.parent / "custom_components/backplane/config_flow.py").read_text()
    tree = ast.parse(src)
    keep = [n for n in tree.body if (isinstance(n, ast.Assign) and any(getattr(t, "id", "") == "_SECRETS" for t in n.targets))
            or (isinstance(n, ast.FunctionDef) and n.name in ("_public", "_keep_secrets"))]
    ns = {"Any": object, "CONF_AUTH_PASSWORD": "auth_password", "CONF_PRIV_PASSWORD": "priv_password", "CONF_COMMUNITY": "community"}
    exec(compile(ast.Module(body=keep, type_ignores=[]), "config_flow", "exec"), ns)
    return ns


def test_reconfigure_hides_and_keeps_secrets():
    ns = _flow_helpers()
    stored = {"host": "10.0.0.2", "auth_password": "old-auth-1", "priv_password": "old-priv-1", "community": "c0mm"}
    assert ns["_public"](stored) == {"host": "10.0.0.2"}
    merged = ns["_keep_secrets"]({"host": "10.0.0.2", "auth_password": "", "priv_password": "new-priv-1"}, stored)
    assert merged["auth_password"] == "old-auth-1" and merged["priv_password"] == "new-priv-1" and merged["community"] == "c0mm"
    src = (pathlib.Path(__file__).resolve().parent.parent / "custom_components/backplane/config_flow.py").read_text()
    assert "defaults.get(CONF_AUTH_PASSWORD" not in src and "defaults.get(CONF_PRIV_PASSWORD" not in src


def test_mikrotik_ccr2004_passive_walk():
    # issue #9: CCR2004-16G-2S+PC, real walk incl. the legacy scalars next to the gauge table
    names, units, values = _mt_table([(17, "cpu-temperature", 43, 1), (7101, "board-temperature1", 34, 1),
                                      (7201, "psu1-voltage", 489, 3), (7202, "psu2-voltage", 463, 3)])
    scalars = {hw.MT_CPU_TEMP: 430, hw.MT_HEALTH + (14, 0): 1200}
    specs = hw.mikrotik_specs(names, units, scalars)
    out = [hw.reading(s, values[s["oid"]]) for s in specs]
    assert [(o["name"], o["value"], o["unit"]) for o in out] == [
        ("CPU temperature", 43, "°C"),
        ("Board temperature 1", 34, "°C"),
        ("PSU 1", 48.9, "V"),
        ("PSU 2", 46.3, "V"),
    ]
    assert all(o["status"] == "good" for o in out)


def test_mikrotik_crs309_only_cpu():
    names, units, values = _mt_table([(17, "cpu-temperature", 29, 1)])
    specs = hw.mikrotik_specs(names, units, {hw.MT_CPU_TEMP: 290})
    assert [s["name"] for s in specs] == ["CPU temperature"]


# ------------------------------------------------------------------ issues #16 / #17 (Zyxel GS1900-24E)


@needs_node
def test_port_label_alias_option():
    ports = [port(i, f"GigabitEthernet{i}") for i in range(1, 9)]
    ports[1]["a"] = "NAS uplink"
    ports[0]["a"] = ""
    labels = re.findall(r">([^<>]+)</text>\s*</g>", render(ports))
    assert "2" in labels and "NAS upl\u2026" not in labels
    alias = re.findall(r">([^<>]+)</text>\s*</g>", render(ports, {"port_label": "alias"}))
    assert "NAS upli\u2026" in alias and "1" in alias
    per_device = re.findall(r">([^<>]+)</text>\s*</g>", render(ports, {}, item={"entity": "sensor.demo", "port_label": "alias", "label_length": 12}))
    assert "NAS uplink" in per_device


def test_lacp_members_fallback():
    ports = {1: {"kind": "eth"}, 2: {"kind": "eth"}, 3: {"kind": "eth"}, 100: {"kind": "lag"}, 101: {"kind": "lag"}}
    attached = {(1,): 100, (2,): 100, (3,): 0, (4,): 100, (100,): 100, (5,): 999}
    assert coordinator.lacp_members(attached, ports, {}) == {100: [1, 2]}
    # ifStackTable already knew port 1: only the missing member is added
    assert coordinator.lacp_members(attached, ports, {100: [1]}) == {100: [2]}
    assert coordinator.lacp_members({}, ports, {}) == {}


def test_lag_speed_sums_active_members():
    assert coordinator.lag_speed(1000, [1000, 1000]) == 2000
    assert coordinator.lag_speed(2000, [1000, 0]) == 2000
    assert coordinator.lag_speed(0, []) == 0


# ------------------------------------------------------------------ issue #12 (Dell S6000 breakout)


def s6000(split=(24, 108, 116, 124)):
    """32 QSFP cages, numbered in steps of four; a split cage has four 10G ports."""
    out = []
    for base in range(0, 128, 4):
        if base in split:
            out += [port(1000 + base + k, f"TenGigabitEthernet 0/{base + k}") for k in range(4)]
        else:
            out.append(port(1000 + base, f"fortyGigE 0/{base}"))
    return out


@needs_node
@pytest.mark.parametrize("split", [(24, 108, 116, 124), (0, 4)])
def test_ftos_breakout_is_one_cage(split):
    svg = render(s6000(split))
    pos = positions(svg)
    assert len(pos) == 32 + 3 * len(split)  # every lane stays selectable
    base = 1000 + split[0]
    xs = [pos[base + k][0] for k in range(4)]
    assert xs == sorted(xs) and xs[3] - xs[0] < 46
    assert len({pos[base + k][1] for k in range(4)}) == 1
    # 16 columns, two rows, nothing else moved
    assert pos[1000 + 8][0] == pos[1000 + 12][0]
    labels = re.findall(r">(\d+)</text>", svg)
    assert labels == [str(n) for n in range(0, 128, 4)]


@needs_node
def test_all_cage_switch_accepts_sfp_order():
    for key in ("sfp_order", "port_order"):
        pos = positions(render(s6000(), {key: "vertical_bottom"}))
        assert pos[1000][0] == pos[1004][0] and pos[1000][1] > pos[1004][1]


@needs_node
def test_native_10g_ports_are_not_grouped():
    # S4810: 48x 10G in front of 4x 40G uses the same names
    ports = [port(i, f"TenGigabitEthernet 0/{i}") for i in range(48)] + [port(i, f"fortyGigE 0/{i}") for i in (48, 52, 56, 60)]
    pos = positions(render(ports))
    assert pos[4][0] - pos[2][0] == 54 and pos[0][0] == pos[1][0]
    # no 40G port at all
    pos = positions(render([port(i, f"TenGigabitEthernet 0/{i}") for i in range(24)]))
    assert pos[0][0] == pos[1][0]


@needs_node
def test_channel_suffix_breakout():
    ports = [port(i, f"et-0/0/{i}") for i in range(8)] + [port(20 + k, f"xe-0/0/8:{k}") for k in range(4)]
    svg = render(ports)
    pos = positions(svg)
    assert pos[23][0] - pos[20][0] < 46 and pos[23][1] == pos[20][1]
    assert ">xe-0/0/8</text>" in svg


@needs_node
def test_breakout_phone_banks_keep_every_lane():
    ports = s6000()
    first, second = positions(render(ports, part=1)), positions(render(ports, part=2))
    assert set(first) | set(second) == {p["i"] for p in ports} and not set(first) & set(second)


# ------------------------------------------------------------------ PoE units (issue #19)


def test_poe_watts_standard_agent_unchanged():
    assert coordinator.poe_watts(370, 42) == (370, 42)


def test_poe_watts_milliwatt_agent_scaled():
    # HPE OfficeConnect 1820 24G PoE+ (185 W) reports milliwatts
    assert coordinator.poe_watts(185000, 12345) == (185.0, 12.3)
    # values as reported by the 1820 walk (pethMainPsePower / ConsumptionPower)
    assert coordinator.poe_watts(200000, 45000) == (200.0, 45.0)


def test_poe_watts_missing_values():
    assert coordinator.poe_watts(None, None) == (0, 0)
    assert coordinator.poe_watts(185000, None) == (185.0, 0.0)


def test_poe_watts_large_real_budget_stays_watts():
    assert coordinator.poe_watts(7200, 3000) == (7200, 3000)

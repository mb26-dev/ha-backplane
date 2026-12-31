"""v0.10.6: devices behind dense access ports in the map's endpoint bubble (issue #24)."""

import importlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

mibs = importlib.import_module("backplane.mibs")
const = importlib.import_module("backplane.const")

HARNESS = Path(__file__).parent / "map_harness.js"
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
XSS = '<img src=x onerror="alert(1)">'
OWNER = "d:sensor.host_backplane"


def test_access_ports_list_more_devices_than_uplinks():
    assert const.MAX_MACS_PER_PORT == 8
    assert const.MAX_EDGE_MACS == 32
    assert mibs.mac_limit("eth", False, False) == const.MAX_EDGE_MACS
    assert mibs.mac_limit("eth", True, False) == const.MAX_MACS_PER_PORT
    assert mibs.mac_limit("eth", False, True) == const.MAX_MACS_PER_PORT
    assert mibs.mac_limit("lag", False, False) == const.MAX_MACS_PER_PORT
    assert mibs.mac_limit("sfp", False, False) == const.MAX_MACS_PER_PORT


def test_new_device_event_keeps_the_low_limit():
    src = (Path(__file__).parent.parent / "custom_components" / "backplane" / "coordinator.py").read_text()
    eligible = src[src.index("def _check_new_devices") : src.index("def _resolve_macs")]
    assert "len(macs) <= MAX_MACS_PER_PORT" in eligible


def macs(count, named=0):
    out = []
    for i in range(count):
        m = {"m": f"02:00:00:00:00:{i:02x}", "v": "Acme"}
        if i < named:
            m["n"] = f"vm-{i}"
            m["ip"] = f"192.0.2.{10 + i}"
        out.append(m)
    return out


def port(i, n, **kw):
    p = {"i": i, "n": n, "k": "eth", "up": True, "spd": 1000, "in": 0, "out": 0}
    p.update(kw)
    return p


def states(ports):
    return {
        "sensor.host_backplane": {
            "state": "ok",
            "last_updated": "t",
            "attributes": {
                "backplane": True,
                "friendly_name": "host Backplane",
                "system": {"name": "host-sw"},
                "ports": ports,
                "conn": {"online": True, "down_now": 0, "outages": []},
                "health": {"score": 100, "grade": "healthy", "findings": []},
                "changes": [],
            },
        }
    }


PORTS = [
    port(1, "1", a="ap-hall", mac_n=14, mac=macs(14, named=2)),
    port(2, "2", mac_n=40),
    port(3, "3", mac_n=1, mac=macs(1)),
]


def run(ports=None, **extra):
    data = {"states": states(ports or PORTS), "config": {"entities": ["sensor.host_backplane"]}, "now": 1_800_000_000}
    data["sel"] = {"type": "node", "id": f"c:{OWNER}"}
    data.update(extra)
    out = subprocess.run(["node", str(HARNESS)], input=json.dumps(data), capture_output=True, text=True, check=True).stdout
    return json.loads(out)


def rows(side):
    return re.findall(r'<div class="clrow clx"[^>]*>(.*?)</div>', side)


@needs_node
def test_rows_show_the_count_next_to_the_alias():
    r = run()
    bubble = next(n for n in r["nodes"] if n["kind"] == "clients")
    assert bubble["count"] == 55
    side = r["side"]
    assert "ap-hall · 14" in side
    assert "40 devices" in side
    assert "1 device" in side or "Acme" in side
    assert "02:00:00:00:00:00" not in side  # closed rows list nothing
    assert len(rows(side)) == 3


@needs_node
def test_open_row_lists_names_ips_and_vendor_macs():
    side = run(clOpen=[f"{OWNER}|1"])["side"]
    assert 'aria-expanded="true"' in side
    assert "vm-0" in side and "192.0.2.10" in side
    assert "Acme · 02:00:00:00:00:05" in side
    assert side.count('<div class="cli">') == 14


@needs_node
def test_open_row_without_list_says_too_many():
    side = run(clOpen=[f"{OWNER}|2"])["side"]
    assert "40 MAC addresses, too many to list" in side


@needs_node
def test_hide_names_shows_vendor_only():
    side = run(clOpen=[f"{OWNER}|1"], anon=True)["side"]
    assert "ap-hall" not in side
    assert "vm-0" not in side and "192.0.2.10" not in side and "02:00:00:00:00:05" not in side
    assert "Acme" in side
    assert "14 devices" in side


@needs_node
def test_device_texts_are_escaped():
    bad = [port(1, "1", a=XSS, mac_n=2, mac=[{"m": XSS, "n": XSS, "ip": XSS}, {"m": "02:00:00:00:00:01", "v": XSS}])]
    side = run(bad, clOpen=[f"{OWNER}|1"])["side"]
    assert "<img" not in side
    assert "&lt;img" in side


snmp = importlib.import_module("backplane.snmp")
SYS_DESCR = (1, 3, 6, 1, 2, 1, 1, 1, 0)
SYS_NAME = (1, 3, 6, 1, 2, 1, 1, 5, 0)
SYS_UPTIME = (1, 3, 6, 1, 2, 1, 1, 3, 0)


def _reply(community, request_id, varbinds):
    body = b"".join(snmp._tlv(0x30, snmp._enc_oid(oid) + snmp._tlv(tag, value)) for oid, (tag, value) in varbinds)
    pdu = snmp._tlv(0xA2, snmp._enc_int(request_id) + snmp._enc_int(0) + snmp._enc_int(0) + snmp._tlv(0x30, body))
    return snmp._tlv(0x30, snmp._enc_int(1) + snmp._tlv(0x04, community) + pdu)


def _single_oid_agent(mib, seen, answer_multi=False, dead=False):
    import asyncio

    class Agent(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, data, addr):
            _, message, _ = snmp._dec_tlv(data, 0)
            pos = 0
            _, _, pos = snmp._dec_tlv(message, pos)
            _, community, pos = snmp._dec_tlv(message, pos)
            _, pdu, _ = snmp._dec_tlv(message, pos)
            pos = 0
            _, raw, pos = snmp._dec_tlv(pdu, pos)
            _, _, pos = snmp._dec_tlv(pdu, pos)
            _, _, pos = snmp._dec_tlv(pdu, pos)
            _, vbl, _ = snmp._dec_tlv(pdu, pos)
            oids, p = [], 0
            while p < len(vbl):
                _, vb, p = snmp._dec_tlv(vbl, p)
                _, raw_oid, _ = snmp._dec_tlv(vb, 0)
                oids.append(snmp._dec_oid(raw_oid))
            seen.append(len(oids))
            if dead or (len(oids) > 1 and not answer_multi):
                return  # dropped, like the GWN7721 in issue #26
            out = [(o, mib.get(o, (0x81, b""))) for o in oids]
            self.transport.sendto(_reply(community, int.from_bytes(raw, "big"), out), addr)

    return Agent


def _run_get(agent, oids_list):
    import asyncio

    async def run():
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(agent, local_addr=("127.0.0.1", 0))
        port = transport.get_extra_info("sockname")[1]
        client = snmp.SnmpClient("127.0.0.1", "public", port, timeout=0.3, retries=0)
        try:
            results = []
            for oids in oids_list:
                try:
                    results.append(await client.get(oids))
                except snmp.SnmpTimeout:
                    results.append("timeout")
            return results, client._multi
        finally:
            client.close()
            transport.close()

    return asyncio.run(run())


MIB = {SYS_DESCR: (0x04, b"switch"), SYS_NAME: (0x04, b"sw1"), SYS_UPTIME: (0x43, (500).to_bytes(2, "big"))}


def test_agent_that_drops_multi_oid_gets_falls_back_to_one_oid():
    seen = []
    results, multi = _run_get(_single_oid_agent(MIB, seen), [[SYS_DESCR, SYS_NAME], [SYS_UPTIME, SYS_NAME]])
    assert results[0] == {SYS_DESCR: b"switch", SYS_NAME: b"sw1"}
    assert results[1] == {SYS_UPTIME: 500, SYS_NAME: b"sw1"}
    assert multi is False
    assert seen == [2, 1, 1, 1, 1]  # one dropped request, then one OID each, remembered


def test_multi_oid_agent_stays_on_batches():
    seen = []
    results, multi = _run_get(_single_oid_agent(MIB, seen, answer_multi=True), [[SYS_DESCR, SYS_NAME], [SYS_UPTIME, SYS_NAME]])
    assert results[1] == {SYS_UPTIME: 500, SYS_NAME: b"sw1"}
    assert multi is True
    assert seen == [2, 2]


def test_dead_agent_still_times_out():
    seen = []
    results, multi = _run_get(_single_oid_agent(MIB, seen, dead=True), [[SYS_DESCR, SYS_NAME]])
    assert results == ["timeout"]
    assert multi is None
    assert seen == [2, 1]

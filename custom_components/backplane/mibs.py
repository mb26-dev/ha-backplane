"""Small parsers for MIB values (no Home Assistant imports, unit-testable)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .const import (
    CDP_CAP_HOST,
    CDP_CAP_PHONE,
    CDP_CAP_ROUTER,
    CDP_CAP_SWITCH,
    LLDP_CAP_BRIDGE,
    LLDP_CAP_ROUTER,
    LLDP_CAP_TELEPHONE,
    LLDP_CAP_WLAN_AP,
    MAX_EDGE_MACS,
    MAX_MACS_PER_PORT,
    MIKROTIK_OPTICAL,
    XCVR_NO_LIGHT,
)

_OPTICAL_NAME = 2
_OPTICAL_WAVELENGTH = 5
_OPTICAL_TEMPERATURE = 6
_OPTICAL_TX_POWER = 9
_OPTICAL_RX_POWER = 10
_OPTICAL_MODULE_PRESENT = 13
_OPTICAL_PART_NUMBER = 14


def lldp_ipv4(suffix: tuple[int, ...]) -> str | None:
    """IPv4 address from an lldpRemManAddrTable index, if it is one."""
    # index: timeMark, localPort, remIndex, addrSubtype, addrLen, addr...
    if len(suffix) == 9 and suffix[3] == 1 and suffix[4] == 4:
        return ".".join(str(octet) for octet in suffix[5:9])
    return None


def sane_temperature(value: Any) -> int | float | None:
    """Return a plausible transceiver temperature in degC, None for sentinels.

    Some devices (MikroTik SwOS) report "no sensor" as -128, which arrives as
    the unsigned Gauge32 0xFFFFFF80 = 4294967168.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, int) and value >= 2**31:
        value -= 2**32
    if value <= -60 or value >= 150:
        return None
    return value


def xcvr_value(value: Any) -> float | None:
    """Convert a thousandths-unit transceiver reading, None when absent/dark."""
    if not isinstance(value, int):
        return None
    if value >= 2**31:
        value -= 2**32
    if value == XCVR_NO_LIGHT:
        return None
    return round(value / 1000, 2)


@dataclass(frozen=True)
class MikrotikOptic:
    """Discovered RouterOS optical row and its readable fields."""

    index: int
    label: str
    columns: tuple[int, ...]
    wavelength: int | None

    def poll_oids(self) -> list[tuple[int, ...]]:
        """Query only the columns implemented by the device."""
        return [MIKROTIK_OPTICAL + (column, self.index) for column in self.columns]

    def readings(self, values: dict[tuple[int, ...], Any]) -> dict[str, Any] | None:
        """Return the same temperature and power fields as the ProCurve poller."""
        row = {column: values.get(MIKROTIK_OPTICAL + (column, self.index)) for column in self.columns}
        if row.get(_OPTICAL_MODULE_PRESENT) == 0:
            return None
        temperature = sane_temperature(row.get(_OPTICAL_TEMPERATURE))
        tx = xcvr_value(row.get(_OPTICAL_TX_POWER))
        rx = xcvr_value(row.get(_OPTICAL_RX_POWER))
        if self.wavelength in (0, 65535):
            # Copper/DAC modules can report zero in unsupported optical columns.
            tx = None if tx == 0 else tx
            rx = None if rx == 0 else rx
        if temperature is None and tx is None and rx is None:
            # empty cage (SwOS keeps the row but every reading is a sentinel)
            return None
        return {
            "type": self.label,
            "t": temperature,
            "tx": tx,
            "rx": rx,
        }


def mikrotik_optics(
    table: dict[tuple[int, ...], Any], interfaces: dict[str, int],
) -> dict[int, MikrotikOptic]:
    """Map RouterOS optical rows to IF-MIB ports by interface name."""
    result: dict[int, MikrotikOptic] = {}
    for suffix, name in table.items():
        if len(suffix) != 2 or suffix[0] != _OPTICAL_NAME or not isinstance(name, bytes):
            continue
        index = suffix[1]
        if_index = interfaces.get(name.decode("utf-8", errors="replace").strip("\x00").strip())
        presence_key = (_OPTICAL_MODULE_PRESENT, index)
        if if_index is None or table.get(presence_key) == 0:
            continue
        metrics = tuple(
            column for column in (_OPTICAL_TEMPERATURE, _OPTICAL_TX_POWER, _OPTICAL_RX_POWER)
            if (column, index) in table
        )
        if not metrics:
            continue
        part = table.get((_OPTICAL_PART_NUMBER, index))
        label = part.decode("utf-8", errors="replace").strip("\x00").strip() if isinstance(part, bytes) else ""
        columns = metrics + ((_OPTICAL_MODULE_PRESENT,) if presence_key in table else ())
        result[if_index] = MikrotikOptic(
            index, label or "SFP", columns, table.get((_OPTICAL_WAVELENGTH, index)),
        )
    return result


def portlist(bitmap: Any) -> list[int]:
    """Bridge port numbers set in a Q-BRIDGE PortList (port 1 = MSB of octet 1)."""
    if not isinstance(bitmap, (bytes, bytearray)):
        return []
    ports = []
    for octet_index, octet in enumerate(bitmap):
        for bit in range(8):
            if octet & (0x80 >> bit):
                ports.append(octet_index * 8 + bit + 1)
    return ports


def vlan_membership(
    egress: dict[int, Any],
    untagged: dict[int, Any],
    bridge_to_if: dict[int, int],
) -> dict[int, dict[str, list[int]]]:
    """Per ifIndex the untagged ('u') and tagged ('t') VLAN IDs.

    ``egress``/``untagged`` map VLAN ID -> PortList bitmap. Bridge ports without
    a dot1dBasePortIfIndex entry are taken as ifIndex (common on small switches).
    """
    result: dict[int, dict[str, list[int]]] = {}
    for vid in sorted(egress):
        members = set(portlist(egress[vid]))
        plain = set(portlist(untagged.get(vid)))
        for bridge_port in sorted(members | plain):
            if_index = bridge_to_if.get(bridge_port, bridge_port)
            entry = result.setdefault(if_index, {"u": [], "t": []})
            key = "u" if bridge_port in plain else "t"
            if vid not in entry[key]:
                entry[key].append(vid)
    return result


def uptime_seconds(sys_ticks: Any, hr_ticks: Any) -> float | None:
    """Device uptime in seconds, preferring hrSystemUptime over sysUpTime.

    sysUpTime restarts with the SNMP agent (e.g. after ``snmpd`` is restarted on
    Linux/OpenWrt); hrSystemUptime counts since the host booted.
    """
    if isinstance(hr_ticks, int) and hr_ticks > 0:
        return hr_ticks / 100
    if isinstance(sys_ticks, int):
        return sys_ticks / 100
    return None


def lldp_is_switch(caps: Any) -> bool:
    """Bridge or router bit set in lldpRemSysCapEnabled."""
    return isinstance(caps, (bytes, bytearray)) and bool(caps) and bool(caps[0] & (LLDP_CAP_BRIDGE | LLDP_CAP_ROUTER))


def lldp_suggestable(caps: Any) -> bool:
    """Worth suggesting as a new Backplane device.

    Home routers and Wi-Fi repeaters (e.g. FRITZ!Box) announce bridge/router
    together with WLAN access point or telephone; real switches do not.
    """
    if not lldp_is_switch(caps):
        return False
    return not caps[0] & (LLDP_CAP_WLAN_AP | LLDP_CAP_TELEPHONE)


_MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")


def parse_port_lines(lines: list[str]) -> list[dict[str, Any]]:
    """Parse the output of the router-side ``bp-ports`` script.

    One line per physical port in front-panel order:
    ``port|<ifname or switchN:P>|<silk label>|<copper|sfp>|<link 1/0>|<speed Mbit>|<rx bytes>|<tx bytes>[|<macs>]``

    The optional 9th field lists the client MACs seen on that port (comma
    separated, e.g. Wi-Fi stations of an access point), because OpenWrt's
    snmpd has no BRIDGE-MIB forwarding table.
    """

    def num(value: str) -> int | None:
        value = value.strip()
        return int(value) if value.isdigit() else None

    ports = []
    for line in lines:
        parts = line.strip().split("|")
        if len(parts) < 5 or parts[0] != "port" or not parts[1] or not parts[2]:
            continue
        parts += [""] * (9 - len(parts))
        macs = []
        for raw in parts[8].split(","):
            mac = raw.strip().lower().replace("-", ":")
            if _MAC.fullmatch(mac) and mac not in macs:
                macs.append(mac)
        link = parts[4].strip()
        ports.append(
            {
                "ref": parts[1].strip(),
                "silk": parts[2].strip()[:24],
                "sfp": parts[3].strip().lower() == "sfp",
                "link": None if link == "" else link == "1",
                "speed": num(parts[5]),
                "rx": num(parts[6]),
                "tx": num(parts[7]),
                "macs": macs[:256],
            }
        )
    return ports


def extend_oid(base: tuple[int, ...], name: str) -> tuple[int, ...]:
    """OID prefix of an nsExtend table row for ``name`` (length-prefixed ASCII)."""
    return base + (len(name),) + tuple(name.encode("ascii"))


_MODULE_HEAD = re.compile(r"\b(\d+)\s*(?:x\s*)?(?:GE|GbE|Gig\w*)\b(?:\s*PoE\+?)?\s*\+(.+)$", re.I)
_MODULE_EXTRA = re.compile(r"(\d+)\s*(?:x\s*)?(?:XE|XG|GE|GbE|SFP\+?|SFP28|10G|25G|40G)\b", re.I)


def module_port_layout(descr: str) -> tuple[int, int] | None:
    """Copper and cage count from a line-card description.

    Broadcom FASTPATH based switches (Ubiquiti EdgeSwitch, Netgear, ...) describe
    the front panel as "48 GE POE + 2 XE + 2 GE": the ports after the copper
    block are SFP / SFP+ cages.
    """
    match = _MODULE_HEAD.search(descr or "")
    if not match:
        return None
    extra = sum(int(n) for n in _MODULE_EXTRA.findall(match.group(2)))
    if not extra:
        return None
    return int(match.group(1)), extra


def lldp_chassis_name(subtype: Any, chassis: Any) -> str:
    """Use a locally assigned chassis ID (Windows LLDP: the hostname) as name."""
    if subtype != 7 or not isinstance(chassis, (bytes, str)):
        return ""
    raw = chassis.encode() if isinstance(chassis, str) else chassis
    if not raw or not all(32 <= b < 127 for b in raw):
        return ""
    return raw.decode("ascii").strip()


# "Vlan-interface10" (TP-Link), "Vlan10", "vlan 10" L3 interfaces
VLAN_IF = re.compile(r"^vlan[-_ ]?(interface)?\s*\d+$", re.IGNORECASE)
VIRTUAL_NIC = re.compile(r"^(vtnet|vmx|virtio|ens\d+v|xn)\d*", re.IGNORECASE)
# 10G and faster links on 32-bit ifSpeed overflow; some agents (net-snmp on
# FreeBSD) then derive ifHighSpeed from the wrapped value: 10G -> 1410
_WRAPPED_SPEEDS = {
    int(((real * 1_000_000) % 2**32) // 1_000_000): real
    for real in (10_000, 25_000, 40_000, 50_000, 100_000, 200_000, 400_000)
}


def fix_speed(high_speed: Any) -> int:
    """ifHighSpeed in Mbit/s, corrected for agents that wrapped it through ifSpeed."""
    if not isinstance(high_speed, int):
        return 0
    return _WRAPPED_SPEEDS.get(high_speed, high_speed)


# Some agents (HPE OfficeConnect 1820, issue #19) report pethMainPsePower and
# pethMainPseConsumptionPower in milliwatts instead of watts. No PoE switch has a
# budget above 10 kW, so a larger value can only be milliwatts.
POE_MW_THRESHOLD = 10000


def poe_watts(budget: Any, used: Any) -> tuple[float, float]:
    """Return (budget, used) in watts, scaled down when the agent sends milliwatts."""
    budget = budget if isinstance(budget, int) else 0
    used = used if isinstance(used, int) else 0
    if budget > POE_MW_THRESHOLD:
        return round(budget / 1000, 1), round(used / 1000, 1)
    return budget, used


def parse_descr(descr: str) -> tuple[str, str, str]:
    """Return (manufacturer, model, firmware) from sysDescr."""
    firmware = ""
    match = re.search(r"revision\s+([\w.\-]+)", descr, re.IGNORECASE)
    if match:
        firmware = match.group(1)
    else:
        match = re.search(r"version\s+([\w.\-()]+)", descr, re.IGNORECASE)
        if match:
            firmware = match.group(1).rstrip(",")
    linux = re.match(r"^Linux\s+(\S+)\s+(\S+)", descr)
    if linux:
        return "Linux", "Router", linux.group(2)
    bsd = re.match(r"^FreeBSD\s+\S+\s+(\S+)", descr)
    if bsd:
        opn = re.search(r"\bstable/(\d{2}\.\d+)", descr)
        if opn:
            return "OPNsense", "Firewall", opn.group(1)
        return "FreeBSD", "Router", bsd.group(1)
    head = descr.split(",")[0].strip()
    manufacturer = head.split(" ")[0] if head else ""
    model = head
    # "HP J9773A 2530-24G-PoEP Switch" -> "2530-24G-PoEP"
    hp = re.match(r"^(HP|Aruba|HPE)\s+\w+\s+(.+?)(\s+Switch)?$", head)
    if hp:
        model = hp.group(2)
    return manufacturer, model, firmware


def lacp_members(
    attached: dict[tuple[int, ...], Any], ports: dict[int, dict[str, Any]], known: dict[int, list[int]]
) -> dict[int, list[int]]:
    """LAG membership from dot3adAggPortAttachedAggID (issue #17).

    Fallback for switches whose ifStackTable does not link trunk and members
    (Zyxel GS1900). Adds only ports that are not a member yet; zero, unknown
    aggregators and self references are ignored.
    """
    taken = {m for members in known.values() for m in members}
    found: dict[int, list[int]] = {}
    for suffix, agg in sorted(attached.items()):
        if not suffix or not isinstance(agg, int) or agg <= 0:
            continue
        member = suffix[0]
        if member == agg or member in taken:
            continue
        if ports.get(agg, {}).get("kind") != "lag" or ports.get(member, {}).get("kind") != "eth":
            continue
        found.setdefault(agg, [])
        if member not in found[agg]:
            found[agg].append(member)
    return found


def remember_lag_members(
    current: dict[int, list[int]], memory: dict[int, list[int]], ports: dict[int, dict[str, Any]]
) -> dict[int, list[int]]:
    """Keep the last known members of a trunk whose links are all down (issue #20).

    IEEE8023-LAG-MIB only attaches active ports, so a trunk loses its members
    when every link fails and would vanish from the legend. Members seen in an
    earlier discovery are kept while they are still ports of this switch.
    Updates ``memory`` in place and returns the merged membership.
    """
    merged = {agg: list(members) for agg, members in current.items() if members}
    taken = {m for members in merged.values() for m in members}
    for agg, members in memory.items():
        if agg in merged or ports.get(agg, {}).get("kind") != "lag":
            continue
        kept = [m for m in members if m not in taken and ports.get(m, {}).get("kind") == "eth"]
        if kept:
            merged[agg] = kept
            taken.update(kept)
    memory.clear()
    memory.update({agg: list(members) for agg, members in merged.items()})
    return merged


def lag_speed(lag_speed_mbit: int, member_speeds: list[int]) -> int:
    """Aggregate capacity: the sum of active members when the switch reports less."""
    total = sum(s for s in member_speeds if s > 0)
    return max(lag_speed_mbit, total)


# ---------------------------------------------------------------- CDP

_CDP_SERIAL = re.compile(r"\s*\([^()]*\)\s*$")


def _cdp_text(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", errors="replace")
    if value is None:
        return ""
    return "".join(ch for ch in str(value) if ch.isprintable()).strip("\x00").strip()


def cdp_caps(value: Any) -> int:
    """cdpCacheCapabilities (4 octets, big endian) as an integer bit mask."""
    if isinstance(value, (bytes, bytearray)) and 0 < len(value) <= 4:
        return int.from_bytes(bytes(value), "big")
    if isinstance(value, int):
        return value
    return 0


def cdp_ipv4(address_type: Any, address: Any) -> str | None:
    """cdpCacheAddress as dotted IPv4 (address type 1 = ip, or missing type)."""
    if address_type not in (None, 1):
        return None
    if isinstance(address, (bytes, bytearray)) and len(address) == 4:
        return ".".join(str(octet) for octet in bytes(address))
    return None


def cdp_neighbours(
    columns: dict[str, dict[tuple[int, ...], Any]],
    ports: dict[int, Any],
    skip: set[int] | frozenset[int] = frozenset(),
) -> dict[int, dict[str, Any]]:
    """Neighbours from CISCO-CDP-MIB cdpCacheTable, keyed by local ifIndex.

    ``columns`` maps "address_type", "address", "device_id", "device_port",
    "platform", "caps" and "sys_name" to their walked column (suffix
    ifIndex.deviceIndex). Cisco small business switches send their bare MAC as
    device id, so the system name is preferred and the device id is the fallback.
    Ports in ``skip`` already have an LLDP neighbour and are left alone; for a
    port with several CDP entries the lowest device index wins.
    """
    ids = columns.get("device_id") or {}
    out: dict[int, dict[str, Any]] = {}
    for suffix in sorted(set(ids) | set(columns.get("address") or {})):
        if len(suffix) != 2:
            continue
        if_index = suffix[0]
        if if_index not in ports or if_index in skip or if_index in out:
            continue
        name = _cdp_text((columns.get("sys_name") or {}).get(suffix)) or _CDP_SERIAL.sub(
            "", _cdp_text(ids.get(suffix))
        )
        ip = cdp_ipv4((columns.get("address_type") or {}).get(suffix), (columns.get("address") or {}).get(suffix))
        if not name and not ip:
            continue
        neighbour: dict[str, Any] = {
            "name": name,
            "port": _cdp_text((columns.get("device_port") or {}).get(suffix)),
            "descr": _cdp_text((columns.get("platform") or {}).get(suffix))[:120],
            "proto": "cdp",
        }
        if ip:
            neighbour["ip"] = ip
        raw_caps = (columns.get("caps") or {}).get(suffix)
        if raw_caps is not None:
            caps = cdp_caps(raw_caps)
            is_switch = bool(caps & (CDP_CAP_SWITCH | CDP_CAP_ROUTER))
            neighbour["switch"] = is_switch
            neighbour["offer"] = is_switch and not caps & (CDP_CAP_PHONE | CDP_CAP_HOST)
        out[if_index] = neighbour
    return out


# ---------------------------------------------------------------- DSA conduit

_ETH = re.compile(r"^eth(\d+)$")
DSA_PORT = re.compile(r"^(lan\d+|wan\d*)$")


def dsa_conduits(names: dict[int, str], macs: dict[int, Any]) -> set[int]:
    """ifIndexes of ethX conduits behind DSA switch ports (lanN / wan) on OpenWrt.

    A conduit shares its MAC address with the DSA user ports. When the MACs do
    not tell, the lowest ethX is taken as the conduit (eth0 on most routers),
    so a separate ethX port such as a 2.5G WAN stays visible.
    """
    dsa = [i for i, n in names.items() if DSA_PORT.match(n)]
    eths = {i: int(m.group(1)) for i, n in names.items() if (m := _ETH.match(n))}
    if not dsa or not eths:
        return set()

    def mac(index: int) -> bytes | None:
        value = macs.get(index)
        if isinstance(value, (bytes, bytearray)) and len(value) == 6 and any(value):
            return bytes(value)
        return None

    user_macs = {m for i in dsa if (m := mac(i))}
    shared = {i for i in eths if mac(i) and mac(i) in user_macs}
    if shared:
        return shared
    return {min(eths, key=lambda i: eths[i])}


def mac_limit(kind: str, lag_member: bool, switch_neighbour: bool) -> int:
    """How many MAC addresses a port may carry and still list its devices.

    Access ports (ethernet, not in a trunk, no switch seen over LLDP/CDP) list
    up to MAX_EDGE_MACS devices, e.g. a VM host or an AP without LLDP (issue
    #24). Everything else keeps MAX_MACS_PER_PORT, which is also the limit for
    the new-device event, so uplinks without LLDP stay quiet.
    """
    if kind == "eth" and not lag_member and not switch_neighbour:
        return MAX_EDGE_MACS
    return MAX_MACS_PER_PORT

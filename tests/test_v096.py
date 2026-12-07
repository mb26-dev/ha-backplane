"""SwOS sensor sentinels, CLI-style port names and cage detection (v0.9.6)."""

import importlib
import json
import pathlib
import shutil
import subprocess

import pytest

mibs = importlib.import_module("backplane.mibs")
const = importlib.import_module("backplane.const")
health = importlib.import_module("backplane.health")

CARD = pathlib.Path(__file__).resolve().parents[1] / "custom_components" / "backplane" / "www" / "backplane-card.js"


def test_sane_temperature_drops_sentinels():
    assert mibs.sane_temperature(4294967168) is None  # -128 as unsigned Gauge32
    assert mibs.sane_temperature(-128) is None
    assert mibs.sane_temperature(4294967295) == -1
    assert mibs.sane_temperature(42) == 42
    assert mibs.sane_temperature(None) is None
    assert mibs.sane_temperature(True) is None


def test_xcvr_value_handles_unsigned_no_light():
    assert mibs.xcvr_value(-99999999 + 2**32) is None
    assert mibs.xcvr_value(2**32 - 5840) == -5.84


def test_swos_empty_cage_is_ignored():
    table = {(2, 1): b"SFP", (6, 1): 4294967168, (9, 1): 0, (10, 1): 0}
    optics = mibs.mikrotik_optics(table, {"SFP": 6})
    base = const.MIKROTIK_OPTICAL
    values = {base + k: v for k, v in table.items()}
    for optic in optics.values():
        reading = optic.readings(values)
        assert reading is None or reading["t"] is None


def test_swos_sentinel_does_not_warn():
    port = {"n": "SFP", "k": "eth", "up": True, "spd": 1000, "in": 0, "out": 0, "ie": 0, "oe": 0,
            "sfp": {"type": "SFP", "t": 4294967168, "tx": None, "rx": None}}
    data = {"system": {"uptime": 864000, "cpu": 3}, "ports": [port], "poe": None, "sensors": [],
            "totals": {"in": 0, "out": 0, "up": 1, "total": 1}}
    assert not [f for f in health.evaluate(data)["findings"] if f["code"] == "sfp_hot"]


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_card_short_names_and_cages():
    src = CARD.read_text()
    start = src.index("// CLI-style short interface names")
    end = src.index("(p.spd || 0) >= 25000;") + len("(p.spd || 0) >= 25000;")
    script = src[start:end] + """
const out = {
  fo: shortPort("fortyGigE 0/0"),
  te: shortPort("TenGigabitEthernet 0/124"),
  gi: shortPort("GigabitEthernet1/0/1"),
  ma: shortPort("ManagementEthernet 0/0"),
  plain: shortPort("25"),
  label: panelLabel({ n: "TwentyFiveGigE 1/0/48" }),
  cageFo: isCagePort({ n: "fortyGigE 0/4", spd: 0 }),
  cageCopperTe: isCagePort({ n: "TenGigabitEthernet 1/1", a: "10GBase-T uplink", spd: 10000 }),
  cageGi: isCagePort({ n: "GigabitEthernet1/0/1", spd: 1000 }),
  cage25: isCagePort({ n: "sfp28-1", spd: 25000 }),
  clipped: clip("Dell Networking OS Operating System", 19),
};
console.log(JSON.stringify(out));
"""
    result = json.loads(subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout)
    assert result["fo"] == "Fo 0/0"
    assert result["te"] == "Te 0/124"
    assert result["gi"] == "Gi 1/0/1"
    assert result["ma"] == "Ma 0/0"
    assert result["plain"] == "25"
    assert result["label"] == "Tf 1/0/48"
    assert result["cageFo"] and result["cage25"]
    assert not result["cageCopperTe"] and not result["cageGi"]
    assert len(result["clipped"]) == 19 and result["clipped"].endswith("…")

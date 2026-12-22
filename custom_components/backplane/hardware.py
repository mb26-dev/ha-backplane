"""Vendor hardware health (temperatures, fans, power supplies) and firmware.

Pure helpers so the parsing can be tested against real walks:
- MikroTik: MIKROTIK-MIB mtxrGaugeTable plus the older health scalars
- Cisco small business (SG/SF/CBS): rlEnvMon fans, PSUs and temperatures, CPU
"""

from __future__ import annotations

import re
from typing import Any

Oid = tuple[int, ...]

ENT_PHYS_SOFTWARE_REV = (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 10)

# MikroTik
MT_HEALTH = (1, 3, 6, 1, 4, 1, 14988, 1, 1, 3)
MT_GAUGE = MT_HEALTH + (100, 1)
MT_GAUGE_NAME = MT_GAUGE + (2,)
MT_GAUGE_VALUE = MT_GAUGE + (3,)
MT_GAUGE_UNIT = MT_GAUGE + (4,)
MT_CPU_TEMP = MT_HEALTH + (11, 0)  # 0.1 degC
MT_PSU1 = MT_HEALTH + (15, 0)  # 1 = ok
MT_PSU2 = MT_HEALTH + (16, 0)
MT_FAN1 = MT_HEALTH + (17, 0)  # rpm
MT_FAN2 = MT_HEALTH + (18, 0)
MT_UNIT_CELSIUS = 1
MT_UNIT_RPM = 2
MT_UNIT_DECIVOLT = 3  # 0.1 V
MT_UNIT_STATUS = 6
# a supply below this is treated as failed / unplugged
MIN_SUPPLY_VOLT = 10.0

# Cisco small business (rl* MIBs below 1.3.6.1.4.1.9.6.1.101)
CISCO_SB = (1, 3, 6, 1, 4, 1, 9, 6, 1, 101)
CISCO_CPU_5S = CISCO_SB + (1, 7, 0)
CISCO_CPU_1M = CISCO_SB + (1, 8, 0)
CISCO_CPU_5M = CISCO_SB + (1, 9, 0)
CISCO_FIRMWARE = CISCO_SB + (2, 4, 0)
CISCO_FAN_DESCR = CISCO_SB + (83, 1, 1, 1, 2)
CISCO_FAN_STATE = CISCO_SB + (83, 1, 1, 1, 3)
CISCO_PSU_DESCR = CISCO_SB + (83, 1, 2, 1, 2)
CISCO_PSU_STATE = CISCO_SB + (83, 1, 2, 1, 3)
CISCO_TEMP_VALUE = CISCO_SB + (83, 2, 1, 1, 1, 4)
CISCO_TEMP_CRIT = CISCO_SB + (83, 3, 1, 2)
CISCO_TEMP_WARN = CISCO_SB + (83, 3, 1, 3)

# CISCO-ENVMON-MIB style states used by rlEnvMon
CISCO_STATES = {1: "good", 2: "warning", 3: "bad", 4: "bad", 5: "absent", 6: "bad"}

# defaults for temperatures without thresholds from the device
TEMP_LIMITS = {"cpu": (75, 90), "sfp": (70, 85), "default": (65, 80)}


def _text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace").strip("\x00 ").strip()
    return "" if value is None else str(value).strip()


def _pretty(name: str) -> str:
    """'cpu-temperature' -> 'CPU temperature', 'fan1-speed' -> 'Fan 1', 'ps1_unit1' -> 'PSU 1'."""
    n = name.strip()
    low = n.lower()
    for prefix, label in (("fan", "Fan"), ("psu", "PSU"), ("ps", "PSU")):
        if low.startswith(prefix) and low[len(prefix) : len(prefix) + 1].isdigit():
            num = ""
            for char in low[len(prefix) :]:
                if not char.isdigit():
                    break
                num += char
            return f"{label} {num}"
    if low == "fan-state":
        return "Fans"
    # 'cpu-temperature' -> 'CPU temperature', 'board-temperature1' -> 'Board temperature 1'
    match = re.fullmatch(r"(.+)-temperature(\d*)", n, re.IGNORECASE)
    if match:
        head, number = match.group(1), match.group(2)
        text = f"{head.upper() if len(head) <= 4 else head.capitalize()} temperature"
        return f"{text} {number}" if number else text
    return n.replace("-", " ").replace("_", " ").capitalize()


def _temp_limits(name: str) -> tuple[float, float]:
    low = name.lower()
    if "cpu" in low:
        return TEMP_LIMITS["cpu"]
    if "sfp" in low:
        return TEMP_LIMITS["sfp"]
    return TEMP_LIMITS["default"]


def temp_status(value: float, warn: float | None, crit: float | None) -> str:
    if crit is not None and value >= crit:
        return "bad"
    if warn is not None and value >= warn:
        return "warning"
    return "good"


def spec(key: str, name: str, kind: str, oid: Oid, mode: str, **extra: Any) -> dict[str, Any]:
    """One polled hardware reading."""
    return {"key": key, "name": name, "kind": kind, "oid": oid, "mode": mode, **extra}


# ---------------------------------------------------------------- MikroTik


def mikrotik_specs(names: dict[Oid, Any], units: dict[Oid, Any], scalars: dict[Oid, Any]) -> list[dict[str, Any]]:
    """Build hardware specs from the gauge table (names/units by index) or the old scalars."""
    specs: list[dict[str, Any]] = []
    for suffix, raw in sorted(names.items()):
        if not suffix:
            continue
        index = suffix[0]
        name = _text(raw)
        unit = units.get(suffix)
        oid = MT_GAUGE_VALUE + (index,)
        if unit == MT_UNIT_CELSIUS and "temperature" in name.lower():
            warn, crit = _temp_limits(name)
            specs.append(spec(f"mt{index}", _pretty(name), "temp", oid, "celsius", warn=warn, crit=crit))
        elif unit == MT_UNIT_RPM:
            specs.append(spec(f"mt{index}", _pretty(name), "fan", oid, "rpm"))
        elif unit == MT_UNIT_DECIVOLT and "voltage" in name.lower():
            kind = "psu" if name.lower().startswith("psu") else "volt"
            specs.append(spec(f"mt{index}", _pretty(name), kind, oid, "deci_volt"))
        elif unit == MT_UNIT_STATUS:
            kind = "psu" if name.lower().startswith("psu") else "fan" if "fan" in name.lower() else "status"
            specs.append(spec(f"mt{index}", _pretty(name), kind, oid, "mt_status"))
    if specs:
        return specs
    # RouterOS without the gauge table: classic scalars
    if isinstance(scalars.get(MT_CPU_TEMP), int):
        warn, crit = TEMP_LIMITS["cpu"]
        specs.append(spec("mt_cpu", "CPU temperature", "temp", MT_CPU_TEMP, "deci_celsius", warn=warn, crit=crit))
    for number, oid in ((1, MT_PSU1), (2, MT_PSU2)):
        if isinstance(scalars.get(oid), int):
            specs.append(spec(f"mt_psu{number}", f"PSU {number}", "psu", oid, "true_ok"))
    for number, oid in ((1, MT_FAN1), (2, MT_FAN2)):
        if isinstance(scalars.get(oid), int):
            specs.append(spec(f"mt_fan{number}", f"Fan {number}", "fan", oid, "rpm"))
    return specs


# ---------------------------------------------------------------- Cisco SMB


def cisco_specs(
    fan_names: dict[Oid, Any],
    psu_names: dict[Oid, Any],
    temps: dict[Oid, Any],
    crit: dict[Oid, Any],
    warn: dict[Oid, Any],
) -> list[dict[str, Any]]:
    specs: list[dict[str, Any]] = []
    for suffix, raw in sorted(psu_names.items()):
        specs.append(
            spec(f"cpsu{suffix[0]}", _pretty(_text(raw)), "psu", CISCO_PSU_STATE + suffix, "cisco_state")
        )
    for suffix, raw in sorted(fan_names.items()):
        specs.append(
            spec(f"cfan{suffix[0]}", _pretty(_text(raw)), "fan", CISCO_FAN_STATE + suffix, "cisco_state")
        )
    for number, suffix in enumerate(sorted(temps), start=1):
        high = crit.get(suffix)
        alarm = warn.get(suffix)
        crit_c = float(high) if isinstance(high, int) and high > 0 else None
        # the second threshold is the alarm (or its clear level); warn a bit earlier
        if crit_c is not None:
            base = float(alarm) if isinstance(alarm, int) and 0 < alarm <= crit_c else crit_c
            warn_c: float | None = base - 10
        else:
            warn_c, crit_c = TEMP_LIMITS["default"]
        name = "Temperature" if len(temps) == 1 else f"Temperature {number}"
        specs.append(
            spec(f"ctemp{suffix[0]}", name, "temp", CISCO_TEMP_VALUE + suffix, "celsius", warn=warn_c, crit=crit_c)
        )
    return specs


# ---------------------------------------------------------------- readings


def reading(item: dict[str, Any], raw: Any) -> dict[str, Any] | None:
    """Turn one polled value into a sensor entry for the card. None = hide."""
    if not isinstance(raw, int):
        return None
    mode = item["mode"]
    out: dict[str, Any] = {"id": item["key"], "name": item["name"], "kind": item["kind"]}
    if mode in ("celsius", "deci_celsius"):
        value = raw / 10 if mode == "deci_celsius" else float(raw)
        if value <= -50 or value >= 250:
            return None
        out["value"] = round(value, 1)
        out["unit"] = "\u00b0C"
        out["status"] = temp_status(value, item.get("warn"), item.get("crit"))
        if item.get("crit") is not None:
            out["max"] = item["crit"]
    elif mode == "deci_volt":
        volt = raw / 10
        if volt < 0 or volt > 1000:
            return None
        out["value"] = round(volt, 1)
        out["unit"] = "V"
        out["status"] = "good" if volt >= MIN_SUPPLY_VOLT or out["kind"] != "psu" else "bad"
    elif mode == "rpm":
        out["value"] = raw
        out["unit"] = "rpm"
        out["status"] = "good" if raw > 0 else "warning"
    elif mode == "mt_status":
        out["status"] = "good" if raw == 0 else "bad"
    elif mode == "true_ok":
        out["status"] = "good" if raw == 1 else "bad"
    elif mode == "cisco_state":
        state = CISCO_STATES.get(raw, "unknown")
        if state == "absent":
            return None
        out["status"] = state
    else:
        return None
    return out


def pick_firmware(soft_revs: dict[Oid, Any]) -> str:
    """First non-empty entPhysicalSoftwareRev (the chassis comes first)."""
    for _suffix, value in sorted(soft_revs.items()):
        text = _text(value)
        if text and text.lower() not in ("n/a", "none", "unknown"):
            return text
    return ""

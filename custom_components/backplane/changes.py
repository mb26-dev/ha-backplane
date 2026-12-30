"""Recent changes per device for the network map (issue #23), no Home Assistant imports.

Backplane compares two successful polls and keeps what changed: a port going
down or up, a new negotiated speed, a trunk getting slower or faster and new
devices in the MAC table. The first poll is the baseline. After the device was
unreachable the next poll is a new baseline, so a reboot shows up as one
outage (from the reachability tracker) instead of a down/up pair per port.
The time is when Backplane saw the change, not when it happened on the wire.
"""

from __future__ import annotations

from typing import Any

from .const import OUTAGE_WINDOW_S

MAX_CHANGES = 100  # kept per device
MAX_SHOWN = 50  # in the entity attributes (last 24 h, newest first)
KINDS = ("down", "up", "speed", "new")
_TEXT = ("p", "a", "lag", "m", "n", "ip")
_NUMBER = ("o", "v", "lo", "lv")


def _clean(item: Any) -> dict[str, Any] | None:
    """A stored or generated entry with known keys and plain types only."""
    if not isinstance(item, dict) or item.get("e") not in KINDS:
        return None
    t = item.get("t")
    if not isinstance(t, (int, float)) or isinstance(t, bool):
        return None
    out: dict[str, Any] = {"t": int(t), "e": item["e"]}
    for key in _TEXT:
        value = item.get(key)
        if isinstance(value, str) and value:
            out[key] = value[:64]
    for key in _NUMBER:
        value = item.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            out[key] = int(value)
    if out["e"] != "new" and "p" not in out:
        return None
    return out


class ChangeLog:
    """Bounded list of changes seen between two successful polls."""

    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []
        self._prev: dict[str, tuple[bool, int]] | None = None

    def reset_baseline(self) -> None:
        """The device was unreachable: the next poll is a new baseline."""
        self._prev = None

    def observe(self, ports: list[dict[str, Any]], now: float) -> list[dict[str, Any]]:
        """Compare the ports of a poll with the previous one; returns the new entries."""
        current: dict[str, tuple[bool, int]] = {}
        alias: dict[str, str] = {}
        trunk_of: dict[str, str] = {}
        kind: dict[str, str] = {}
        for port in ports:
            if port.get("k") not in ("eth", "lag") or port.get("virt"):
                continue
            name = str(port.get("n", ""))
            if not name:
                continue
            current[name] = (bool(port.get("up")), int(port.get("spd") or 0))
            alias[name] = str(port.get("a") or "")
            kind[name] = port["k"]
            if port.get("lag"):
                trunk_of[name] = str(port["lag"])
        previous = self._prev
        self._prev = current
        if previous is None:
            return []

        found: list[dict[str, Any]] = []
        trunks: dict[str, tuple[int, int]] = {}
        stamp = int(now)
        for name, (up, speed) in current.items():
            if name not in previous:
                continue
            was_up, was_speed = previous[name]
            old = was_speed if was_up else 0
            new = speed if up else 0
            if kind[name] == "lag":
                if old != new:
                    trunks[name] = (old, new)
                continue
            entry: dict[str, Any] | None = None
            if was_up != up:
                entry = {"t": stamp, "e": "up" if up else "down", "p": name}
                if up and speed:
                    entry["v"] = speed
                if not up and was_speed:
                    entry["o"] = was_speed
            elif up and was_speed and speed and was_speed != speed:
                entry = {"t": stamp, "e": "speed", "p": name, "o": was_speed, "v": speed}
            if entry is None:
                continue
            if alias[name] and alias[name] != name:
                entry["a"] = alias[name]
            if name in trunk_of:
                entry["lag"] = trunk_of[name]
            found.append(entry)

        # the trunk change belongs to the member change of the same poll
        for entry in found:
            trunk = entry.get("lag")
            if trunk in trunks and "lo" not in entry:
                entry["lo"], entry["lv"] = trunks.pop(trunk)
        for name, (old, new) in trunks.items():
            if old and new:
                entry = {"t": stamp, "e": "speed", "p": name, "o": old, "v": new}
            else:
                entry = {"t": stamp, "e": "up" if new else "down", "p": name}
                if new:
                    entry["v"] = new
                else:
                    entry["o"] = old
            if alias[name] and alias[name] != name:
                entry["a"] = alias[name]
            found.append(entry)

        for entry in found:
            self._add(entry, now)
        return found

    def new_device(self, now: float, port: str, mac: str, name: str | None, ip: str | None) -> None:
        entry: dict[str, Any] = {"t": int(now), "e": "new", "p": port, "m": mac}
        if name:
            entry["n"] = name
        if ip:
            entry["ip"] = ip
        self._add(entry, now)

    def _add(self, entry: dict[str, Any], now: float) -> None:
        clean = _clean(entry)
        if clean is None:
            return
        self.items.append(clean)
        self._prune(now)

    def _prune(self, now: float) -> None:
        cutoff = now - OUTAGE_WINDOW_S
        self.items = [i for i in self.items if i["t"] >= cutoff][-MAX_CHANGES:]

    def snapshot(self, now: float) -> list[dict[str, Any]]:
        """Changes of the last 24 h for the entity attributes, newest first."""
        cutoff = now - OUTAGE_WINDOW_S
        recent = [dict(i) for i in self.items if i["t"] >= cutoff]
        return list(reversed(recent))[:MAX_SHOWN]

    def to_list(self) -> list[dict[str, Any]]:
        return [dict(i) for i in self.items]

    def restore(self, stored: Any, now: float) -> None:
        if not isinstance(stored, list):
            return
        items = [c for c in (_clean(i) for i in stored) if c is not None]
        items.sort(key=lambda i: i["t"])
        self.items = items
        self._prune(now)

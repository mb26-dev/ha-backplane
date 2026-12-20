"""Reachability tracking and new-device detection (no Home Assistant imports)."""

from __future__ import annotations

from typing import Any

from .const import MAX_KNOWN_MACS, OUTAGE_WINDOW_S


# an outage counts as a network-path drop when the device booted at least this
# long before the outage started (sysUpTime kept counting through it)
BOOT_SLACK_S = 60
PATH = "path"
DOWN = "down"


class Reachability:
    """Tracks whether a device answers SNMP and its outages in the last 24 h.

    Each outage is ``[start, end, kind]``. When the device answers again, its
    boot time tells what happened: if it booted before the outage started, the
    device kept running and only the network path to it dropped (``path``),
    otherwise it restarted or lost power (``down``). Only ``down`` outages count
    as outages of the device; path drops are reported separately.
    """

    def __init__(self) -> None:
        self.online: bool | None = None
        self.last_seen: float | None = None
        self.since: float | None = None
        self.outages: list[list[Any]] = []

    def ok(self, now: float, boot_ts: float | None = None) -> None:
        """A poll succeeded. ``boot_ts`` is the device boot time from sysUpTime."""
        if self.online is False and self.outages and self.outages[-1][1] is None:
            self.outages[-1][1] = now
        if boot_ts is not None:
            self.classify(boot_ts)
        if self.online is not True:
            self.since = now
        self.online = True
        self.last_seen = now
        self._prune(now)

    def classify(self, boot_ts: float) -> None:
        """Mark closed, unclassified outages as path drops or device downtime."""
        for outage in self.outages:
            if outage[1] is None or outage[2] is not None:
                continue
            outage[2] = PATH if boot_ts <= outage[0] - BOOT_SLACK_S else DOWN

    def fail(self, now: float) -> None:
        """A poll failed (timeout, network or SNMP error)."""
        if self.online is not False:
            self.outages.append([now, None, None])
            self.since = now
        self.online = False
        self._prune(now)

    def _prune(self, now: float) -> None:
        cutoff = now - OUTAGE_WINDOW_S
        self.outages = [o for o in self.outages if o[1] is None or o[1] >= cutoff]

    def snapshot(self, now: float) -> dict[str, Any]:
        """State for the card, the entities and the health evaluation."""
        cutoff = now - OUTAGE_WINDOW_S
        down = path = 0.0
        n_down = n_path = 0
        for start, end, kind in self.outages:
            length = max(0.0, (end if end is not None else now) - max(start, cutoff))
            if kind == PATH:
                n_path += 1
                path += length
            else:
                n_down += 1
                down += length
        return {
            "online": self.online is not False,
            "last_seen": int(self.last_seen) if self.last_seen else None,
            "since": int(self.since) if self.since else None,
            "outages_24h": n_down,
            "down_24h": int(max(0.0, down)),
            "path_drops_24h": n_path,
            "path_down_24h": int(max(0.0, path)),
            "down_now": int(now - self.since) if self.online is False and self.since else 0,
            "outages": [
                [int(start), int(end) if end is not None else None, kind]
                for start, end, kind in self.outages[-10:]
            ],
        }

    def to_dict(self) -> dict[str, Any]:
        return {"last_seen": self.last_seen, "outages": self.outages}

    def restore(self, stored: dict[str, Any] | None, now: float) -> None:
        if not stored:
            return
        self.last_seen = stored.get("last_seen")
        outages = []
        for item in stored.get("outages") or []:
            if isinstance(item, list) and len(item) in (2, 3):
                start, end = item[0], item[1]
                kind = item[2] if len(item) == 3 and item[2] in (PATH, DOWN) else None
                if not isinstance(start, (int, float)):
                    continue
                # an outage still open at shutdown ends at the last stored contact;
                # that contact can be older than the outage start (the poll that
                # opened it failed during shutdown), and older versions stored such
                # entries with end < start: both are not real outages, drop them
                if end is None:
                    end = self.last_seen
                if not isinstance(end, (int, float)) or end <= start:
                    continue
                outages.append([start, end, kind])
        self.outages = outages
        self._prune(now)


def find_new_macs(
    known: dict[str, Any],
    fdb: dict[int, list[str]],
    eligible: set[int],
) -> list[tuple[int, str]]:
    """MACs not seen before that sit on an edge port (not an uplink or trunk)."""
    found = []
    for if_index in sorted(fdb):
        if if_index not in eligible:
            continue
        for mac in fdb[if_index]:
            if mac not in known:
                found.append((if_index, mac))
    return found


def remember_macs(
    known: dict[str, Any],
    fdb: dict[int, list[str]],
    port_names: dict[int, str],
    now: float,
) -> None:
    """Add every MAC of the table to ``known`` (keeps the newest MAX_KNOWN_MACS)."""
    for if_index, macs in fdb.items():
        for mac in macs:
            entry = known.get(mac)
            if entry is None:
                known[mac] = {"p": port_names.get(if_index, str(if_index)), "t": int(now), "s": int(now)}
            else:
                entry["s"] = int(now)
    if len(known) > MAX_KNOWN_MACS:
        oldest = sorted(known, key=lambda m: known[m].get("s", 0))
        for mac in oldest[: len(known) - MAX_KNOWN_MACS]:
            del known[mac]

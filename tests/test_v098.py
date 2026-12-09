"""Network path drops vs. real device outages (v0.9.8)."""

import importlib

reach = importlib.import_module("backplane.reach")
health = importlib.import_module("backplane.health")

DAY = 24 * 3600


def test_path_drop_when_device_kept_running():
    r = reach.Reachability()
    boot = 1_000_000.0
    r.ok(boot + DAY, boot)
    r.fail(boot + DAY + 100)
    r.ok(boot + DAY + 140, boot)
    snap = r.snapshot(boot + DAY + 200)
    assert snap["outages_24h"] == 0
    assert snap["down_24h"] == 0
    assert snap["path_drops_24h"] == 1
    assert snap["path_down_24h"] == 40
    assert snap["outages"][0][2] == "path"


def test_reboot_during_outage_counts_as_outage():
    r = reach.Reachability()
    t = 2_000_000.0
    r.ok(t, t - DAY)
    r.fail(t + 100)
    # device came back with a fresh boot inside the outage
    r.ok(t + 400, t + 300)
    snap = r.snapshot(t + 500)
    assert snap["outages_24h"] == 1
    assert snap["down_24h"] == 300
    assert snap["path_drops_24h"] == 0
    assert snap["outages"][0][2] == "down"


def test_restored_history_is_classified_on_next_poll():
    r = reach.Reachability()
    boot = 5_000_000.0
    stored = {"last_seen": boot + 900.0, "outages": [[boot + 500.0, boot + 540.0], [boot + 700.0, boot + 760.0]]}
    r.restore(stored, boot + 1000.0)
    assert r.snapshot(boot + 1000.0)["outages_24h"] == 2
    r.ok(boot + 1000.0, boot)
    snap = r.snapshot(boot + 1000.0)
    assert snap["outages_24h"] == 0
    assert snap["path_drops_24h"] == 2
    assert r.to_dict()["outages"][0][2] == "path"
    again = reach.Reachability()
    again.restore(r.to_dict(), boot + 1000.0)
    assert again.snapshot(boot + 1000.0)["path_drops_24h"] == 2


def test_path_drops_do_not_cost_health_score():
    data = {"system": {"uptime": 30 * DAY}, "conn": {"online": True, "outages_24h": 0, "path_drops_24h": 13, "path_down_24h": 720}}
    result = health.evaluate(data)
    codes = [f["code"] for f in result["findings"]]
    assert "outage" not in codes
    assert "path_drop" in codes
    assert result["score"] == 100

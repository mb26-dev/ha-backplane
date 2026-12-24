"""Card appearance options: presets, glow, theme variables, value sanitising (v0.9.9)."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

CARD = Path(__file__).parent.parent / "custom_components" / "backplane" / "www" / "backplane-card.js"


def _run(calls: dict) -> dict:
    src = CARD.read_text()
    start = src.index("// ------------------------------------------------------------ appearance")
    end = src.index("const STYLE = `")
    body = ",\n".join(f"{json.dumps(k)}: appearanceVars({json.dumps(v)})" for k, v in calls.items())
    script = src[start:end] + f"\nconsole.log(JSON.stringify({{{body}}}));\n"
    return json.loads(subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True).stdout)


def _vars(text: str) -> dict:
    return dict(part.split(":", 1) for part in text.split(";"))


pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")


def test_default_is_the_gold_look_and_themeable():
    v = _vars(_run({"d": {}})["d"])
    assert v["--_bp-a"] == "var(--backplane-accent-color, #ffd700)"
    assert v["--_bp-glow"] == "var(--backplane-box-shadow, 0 0 12px 2px var(--_bp-a))"
    assert v["--_bp-r"] == "var(--backplane-border-radius, 16px)"


def test_theme_and_minimal_presets():
    out = _run({"t": {"style": "theme"}, "m": {"style": "minimal"}})
    t, m = _vars(out["t"]), _vars(out["m"])
    assert "--primary-color" in t["--_bp-a"]
    assert "--ha-card-background" in t["--_bp-bg"]
    assert "--ha-card-box-shadow" in t["--_bp-glow"]
    assert m["--_bp-glow"] == "var(--backplane-box-shadow, none)"
    assert m["--_bp-bw"] == "var(--backplane-border-width, 0px)"


def test_glow_levels_and_custom_values():
    out = _run({
        "off": {"glow": False},
        "soft": {"glow": "soft"},
        "custom": {"style": "minimal", "glow_blur": 30, "glow_spread": 0, "glow_color": "#00e5ff"},
        "frame": {"accent_color": "#00e5ff", "border_width": 2, "border_radius": 4, "chassis_color": "#3a3f44"},
    })
    assert _vars(out["off"])["--_bp-glow"] == "none"
    assert _vars(out["soft"])["--_bp-glow"] == "0 10px 28px -12px rgba(212, 175, 55, 0.5), 0 0 16px 0 rgba(212, 175, 55, 0.22)"
    assert _vars(out["custom"])["--_bp-glow"] == "0 0 30px 0px #00e5ff"
    frame = _vars(out["frame"])
    assert frame["--_bp-a"] == "#00e5ff"
    assert frame["--_bp-bw"] == "2px" and frame["--_bp-r"] == "4px"
    assert frame["--_bp-ch"] == "#3a3f44"


def test_unsafe_values_are_ignored():
    out = _run({
        "x": {"accent_color": "red;} :host{display:none", "background": "\" onload=\"x", "border_width": "abc", "glow_color": "url(javascript:x)"},
        "rgb": {"accent_color": [0, 229, 255]},
    })
    x = _vars(out["x"])
    assert x["--_bp-a"] == "var(--backplane-accent-color, #ffd700)"
    assert x["--_bp-bg"].startswith("var(--backplane-background")
    assert x["--_bp-bw"].startswith("var(--backplane-border-width")
    assert "javascript" not in out["x"]
    assert _vars(out["rgb"])["--_bp-a"] == "rgb(0,229,255)"

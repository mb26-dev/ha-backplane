"""Manifest, integration, card and release badge must carry the same version."""

import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
COMP = ROOT / "custom_components" / "backplane"


def test_versions_match():
    manifest = json.loads((COMP / "manifest.json").read_text())["version"]
    const = re.search(r'^VERSION = "([^"]+)"', (COMP / "const.py").read_text(), re.M).group(1)
    card = re.search(r'const BP_VERSION = "([^"]+)"', (COMP / "www" / "backplane-card.js").read_text()).group(1)
    badge = re.search(r"release: v([0-9][^<\"]*)", (ROOT / ".github" / "badge-release.svg").read_text()).group(1)
    readme = re.search(r'alt="Release v([^"]+)"', (ROOT / "README.md").read_text()).group(1)
    assert manifest == const == card == badge == readme

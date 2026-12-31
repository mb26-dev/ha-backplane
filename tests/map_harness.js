// Loads backplane-card.js in node with a minimal DOM stub and prints the
// network map graph, layout and rendered SVG for the states given on stdin.
const fs = require("fs");
const path = require("path");
global.HTMLElement = class {};
global.customElements = { get: () => true, define: () => {} };
global.window = {};
const src = fs.readFileSync(path.join(__dirname, "..", "custom_components", "backplane", "www", "backplane-card.js"), "utf8");
const input = JSON.parse(fs.readFileSync(0, "utf8"));
const out = new Function("input", `${src}
  const hass = { states: input.states };
  const graph = buildMapGraph(hass, input.config);
  const lay = layoutMap(graph, input.config.layout || "vertical", {}, !!input.narrow);
  const map = new BackplaneMap();
  map._config = input.config;
  map._hass = hass;
  map._graph = graph;
  map._lay = lay;
  map._sel = input.sel || null;
  map._anon = input.anon == null ? null : input.anon;
  map._vlan = !!input.vlan;
  map._vlanSel = input.vlanSel == null ? null : input.vlanSel;
  map._now = input.now == null ? null : input.now;
  map._chgAll = !!input.chgAll;
  map._clOpen = new Set(input.clOpen || []);
  const svg = map._svgContent(lay);
  const side = map._sidePanel();
  const legend = map._legend();
  const vbar = map._vlanBar();
  return {
    nodes: [...graph.nodes.values()].map((n) => ({ id: n.id, kind: n.kind, name: n.name, site: n.site, up: n.up, count: n.count || 0, gateway: !!n.gateway })),
    edges: [...graph.edges.values()].map((e) => ({ id: e.id, key: e.key, kind: e.kind, trunk: !!e.trunk, count: e.count || 0, lag: e.lag || "", util: e.util, down: !!e.down, spd: e.spd || 0, vlanU: e.vlanU, vlanT: e.vlanT })),
    vlans: graph.vlans,
    nodeVlans: Object.fromEntries([...graph.nodes.values()].map((n) => [n.id, n.vlans])),
    nodeKeys: Object.fromEntries([...graph.nodes.values()].map((n) => [n.id, n.key])),
    legend,
    vbar,
    pos: lay.pos,
    frames: lay.frames.map((f) => ({ name: f.site.name, x: f.x, y: f.y, w: f.w, h: f.h })),
    svg,
    side,
  };
`).call(null, input);
process.stdout.write(JSON.stringify(out));

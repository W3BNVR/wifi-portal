/* netmap – panelen onder de boom: Docker (NAS), Zigbee, Thread/Matter en MQTT (Homey).
   Elk paneel hangt met een stippellijn aan de kaart van zijn host (NAS-kaart, Homey-kaart). */
"use strict";
const PC = {zigbee: "#E9C46A", thread: "#2fb8d6", mqtt: "#c58af9", docker: "#4f8cff", conn: "#c58af9", cfg: "#8b93a3"};
const MW = 168, MH = 44, PANEL_GAP = 80;

function miniCard(parent, o) {
  // o: {x,y,w,h,id,title,sub,lines[],icon,color,dashed,badge,kind,ref,reg}
  const w = o.w || MW, h = o.h || MH;
  const g = el("g", {class: `node card mini${o.dim ? " offline" : ""}`, "data-id": o.id}, parent);
  el("rect", {x: o.x, y: o.y, width: w, height: h, rx: 8, class: "card-box", stroke: o.color || C.muted, "stroke-dasharray": o.dashed ? "4 3" : null}, g);
  el("rect", {x: o.x, y: o.y, width: 5, height: h, rx: 2, fill: o.color || C.muted}, g);
  if (o.icon) icon(g, o.icon, o.x + 12, o.y + 12, 20);
  const tx = o.icon ? o.x + 40 : o.x + 14;
  const maxc = Math.floor((w - (tx - o.x) - 8) / 7.2);
  text(g, tx, o.y + 18, trunc(o.title, maxc), {class: "c-name"});
  if (o.sub) text(g, tx, o.y + 33, trunc(o.sub, Math.floor(maxc * 1.12)), {class: "c-sub"});
  (o.lines || []).forEach((l, i) => text(g, o.x + 12, o.y + 50 + i * 14, trunc(l, Math.floor((w - 20) / 6.3)), {class: "c-line"}));
  if (o.badge) {
    el("rect", {x: o.x + w - 34, y: o.y - 9, width: 30, height: 17, rx: 8.5, class: "hop-badge", fill: o.badgeColor || "#2b303b"}, g);
    text(g, o.x + w - 19, o.y + 3, o.badge, {class: "hop-text", "text-anchor": "middle"});
  }
  o.reg.nodes[o.id] = {g, kind: o.kind, ref: o.ref};
  return {x: o.x, y: o.y, w, h, cx: o.x + w / 2, bottom: o.y + h};
}

// eenvoudige boomindeling (kinderen in een rij onder de ouder)
function treeLayout(root, kids, w, h, gx, gy) {
  const pos = {};
  const width = id => Math.max(w, (kids[id] || []).reduce((a, k) => a + width(k), 0) + gx * Math.max(0, (kids[id] || []).length - 1));
  const place = (id, x0, y) => {
    const W = width(id);
    pos[id] = {x: x0 + W / 2 - w / 2, y};
    let x = x0 + (W - ((kids[id] || []).reduce((a, k) => a + width(k), 0) + gx * Math.max(0, (kids[id] || []).length - 1))) / 2;
    for (const k of kids[id] || []) { place(k, x, y + h + gy); x += width(k) + gx; }
  };
  place(root, 0, 0);
  let x2 = 0, y2 = 0;
  for (const p of Object.values(pos)) { x2 = Math.max(x2, p.x + w); y2 = Math.max(y2, p.y + h); }
  return {pos, w: x2, h: y2};
}

function panelBox(parent, x, y, w, h, title, sub, color) {
  el("rect", {x, y, width: w, height: h, rx: 14, class: "panel", stroke: color}, parent);
  text(parent, x + 18, y + 28, title, {class: "panel-title", fill: color});
  if (sub) text(parent, x + 18, y + 46, sub, {class: "panel-sub"});
}

/* -------------------------------------------------------------- Docker */
function layoutDocker(d) {
  const groups = new Map();
  for (const c of d.containers) {
    let key = c.netmode === "host" ? "host" : Object.keys(c.networks || {})[0] || c.netmode;
    groups.set(key, [...(groups.get(key) || []), c]);
  }
  // losse compose-netwerken met één container samenvoegen
  const merged = new Map(), solo = [];
  for (const [k, list] of groups) (list.length === 1 && k !== "bridge" && k !== "host" ? solo.push(...list) : merged.set(k, list));
  if (solo.length) merged.set("eigen netwerk per app", solo);
  const order = [...merged.keys()].sort((a, b) => (a === "host") - (b === "host") || merged.get(b).length - merged.get(a).length);
  const cardH = c => 50 + Math.min(4, extTargets(c).length) * 14;
  const out = [];
  let x = 0, y = 0, rowH = 0;
  const MAXW = 1900;
  for (const k of order) {
    const list = merged.get(k).sort((a, b) => a.name.localeCompare(b.name));
    const cols = Math.min(4, Math.max(1, Math.ceil(Math.sqrt(list.length * 1.3))));
    const rows = Math.ceil(list.length / cols);
    const rowHeights = [];
    list.forEach((c, i) => { const r = Math.floor(i / cols); rowHeights[r] = Math.max(rowHeights[r] || 0, cardH(c)); });
    const gw = cols * (MW + 14) + 24, gh = 44 + rowHeights.reduce((a, b) => a + b + 12, 0) + 10;
    if (x > 0 && x + gw > MAXW) { x = 0; y += rowH + 24; rowH = 0; }
    const cards = [];
    let cy = y + 44;
    for (let r = 0; r < rows; r++) {
      list.slice(r * cols, r * cols + cols).forEach((c, i) => cards.push({c, x: x + 12 + i * (MW + 14), y: cy, h: cardH(c)}));
      cy += rowHeights[r] + 12;
    }
    out.push({key: k, x, y, w: gw, h: gh, cards, subnet: (d.networks.find(n => n.name === k) || {}).subnet});
    x += gw + 20; rowH = Math.max(rowH, gh);
  }
  const W = Math.max(...out.map(g => g.x + g.w), 300), H = Math.max(...out.map(g => g.y + g.h), 80);
  return {groups: out, w: W, h: H};
}
function extTargets(c) { return (c.conns || []).filter(x => x.kind !== "container" && x.kind !== "host"); }
function connLabel(x) {
  const who = x.kind === "internet" ? `internet${x.count > 1 ? " (" + x.count + ")" : ""}` : (model?.nodes[x.target]?.ref?.name || x.name || x.target);
  return `${x.dir === "in" ? "←" : "→"} ${who}${x.service ? " · " + x.service : x.port ? " :" + x.port : ""}`;
}

/* -------------------------------------------------------------- hoofdfunctie */
function drawPanels(site, ex, gEdges, gNodes, reg) {
  const panels = [];
  const d = snap.docker, iot = snap.iot, mq = snap.mqtt;
  const hostMac = d?.host?.mac, homeyMac = iot?.hub?.client_mac || mq?.broker_mac;
  const inSite = mac => mac && site.clients.concat(site.devices).some(x => x.mac === mac);
  if (d && inSite(hostMac)) panels.push({kind: "docker", host: hostMac});
  if (iot?.zigbee && inSite(homeyMac)) panels.push({kind: "zigbee", host: homeyMac});
  if (iot?.thread && inSite(homeyMac)) panels.push({kind: "thread", host: homeyMac});
  if (inSite(homeyMac) && (mq || d)) panels.push({kind: "mqtt", host: mq?.broker_mac || homeyMac});
  if (typeof extraPanels === "function") panels.push(...extraPanels(site));
  if (!panels.length) return ex;

  let px = ex.x1, py = ex.y2 + 160 + panels.length * 14;
  const laneTop = ex.y2 + 40;
  let rowH = 0;
  const MAXW = Math.max(ex.x2 - ex.x1, 2400);
  panels.forEach((p, i) => {
    const L = ["acl", "expo", "ip"].includes(p.kind) ? layoutExtra(p) : p.kind === "docker" ? layoutDocker(d) : p.kind === "zigbee" ? zigbeeLayout(iot.zigbee) : p.kind === "thread" ? threadLayout(iot.thread, iot.matter) : mqttLayout(mq, d, homeyMac);
    const pw = L.w + 40, ph = L.h + 80;
    if (px > ex.x1 && px + pw - ex.x1 > MAXW) { px = ex.x1; py += rowH + PANEL_GAP; rowH = 0; }
    p.x = px; p.y = py; p.w = pw; p.h = ph; p.L = L;
    px += pw + PANEL_GAP; rowH = Math.max(rowH, ph);
  });
  // achtergrond (panelen, groepen) onder de lijnen leggen
  const gBg = el("g", {class: "panel-bg"});
  gEdges.parentNode.insertBefore(gBg, gEdges);
  const title = {docker: `Docker · ${d?.host?.label || "NAS"}`, zigbee: "Zigbee · Homey", thread: "Thread / Matter · Homey", mqtt: "MQTT · broker op Homey"};
  const col = {docker: PC.docker, zigbee: PC.zigbee, thread: PC.thread, mqtt: PC.mqtt};
  panels.forEach((p, i) => {
    const g = el("g", {class: "panel-g"}, gBg);
    const sub = ["acl", "expo", "ip"].includes(p.kind) ? "" : p.kind === "docker" ? `${d.containers.length} containers · ${d.containers.filter(c => c.conns.length).length} met live verbindingen (${d.samples} metingen)`
      : p.kind === "zigbee" ? `kanaal ${iot.zigbee.channel ?? "?"} · ${iot.zigbee.nodes.length} apparaten · ${iot.zigbee.nodes.filter(n => n.type === "router").length} routers`
        : p.kind === "thread" ? `${iot.thread.nodes.filter(n => n.type === "router").length} routers · ${iot.thread.nodes.filter(n => n.type === "child").length} slapende apparaten · ${iot.matter.length} Matter`
          : mq ? `${mq.sources.length} bronnen · ${mq.clients_connected ?? "?"} verbonden clients · ${mq.seconds}s geluisterd` : "nog niet ingesteld: alleen containers die verbonden zijn";
    const extra = ["acl", "expo", "ip"].includes(p.kind);
    panelBox(g, p.x, p.y, p.w, p.h, extra ? extraTitle(p) : title[p.kind], extra ? extraSub(p) : sub, extra ? LC[p.kind] : col[p.kind]);
    // verbinding host-kaart -> paneel (logisch: 'draait op')
    const hn = reg.nodes[p.host];
    if (hn?.g) {
      const b = hn.g.getBBox(), sx = b.x + b.width / 2 + (i - (panels.length - 1) / 2) * 6;
      const lane = laneTop + 20 + i * 14, tx = p.x + 60 + i * 8;
      const firstRow = p.y === panels[0].y;
      // panelen in een volgende rij: via de linkerkant erlangs, zodat de lijn niet door andere panelen loopt
      const d = firstRow ? `M${sx},${b.y + b.height} V${lane} H${tx} V${p.y}`
        : `M${sx},${b.y + b.height} V${lane} H${ex.x1 - 50 - i * 12} V${p.y - 30 - i * 6} H${tx} V${p.y}`;
      const path = el("path", {d, class: "edge host-link", stroke: col[p.kind] || LC[p.kind]}, gEdges);
      reg.edges.push({from: p.host, to: "panel:" + p.kind, els: [path]});
    }
    const ox = p.x + 20, oy = p.y + 62;
    if (p.kind === "docker") drawDocker(gNodes, gEdges, p.L, ox, oy, reg, p.host, gBg);
    else if (p.kind === "zigbee") drawMesh(gNodes, gEdges, p.L, ox, oy, reg, p.host, "zigbee");
    else if (p.kind === "thread") drawMesh(gNodes, gEdges, p.L, ox, oy, reg, p.host, "thread");
    else if (["acl", "expo", "ip"].includes(p.kind)) drawExtra(gNodes, gEdges, p, ox, oy, reg);
    else drawMqtt(gNodes, gEdges, p.L, ox, oy, reg, p.host);
    ex.y2 = Math.max(ex.y2, p.y + p.h); ex.x2 = Math.max(ex.x2, p.x + p.w);
  });
  if (panels.some(p => p.y !== panels[0].y)) ex.x1 -= 30 + panels.length * 12;  // ruimte voor de lijnen langs links
  return ex;
}

function drawDocker(gN, gE, L, ox, oy, reg, host, gBg) {
  const pos = {};
  for (const g of L.groups) {
    el("rect", {x: ox + g.x, y: oy + g.y, width: g.w, height: g.h, rx: 10, class: "dgroup"}, gBg);
    text(gBg, ox + g.x + 12, oy + g.y + 22, g.key === "host" ? "host-netwerk (deelt IP van de NAS)" : `${g.key}${g.subnet ? " · " + g.subnet : ""}`, {class: "dgroup-title"});
    for (const k of g.cards) {
      const c = k.c, ok = c.health ? c.health === "healthy" : c.state === "running";
      const ports = c.ports.slice(0, 3).map(p => `${p.pub}→${p.priv}`).join(" ") + (c.ports.length > 3 ? " …" : "");
      const id = "ct:" + c.name;
      const r = miniCard(gN, {x: ox + k.x, y: oy + k.y, h: k.h, id, title: c.name, sub: ports || (c.netmode === "host" ? "host-netwerk" : "geen gepubliceerde poorten"),
        icon: "server", color: ok ? "#3ccf8e" : c.state === "running" ? "#f5a524" : C.off,
        lines: extTargets(c).slice(0, 4).map(connLabel), kind: "container", ref: c, reg});
      pos[c.name] = r;
      reg.parent[id] = host;
      reg.edges.push({from: host, to: id, els: []});
    }
  }
  // container -> container (live = doorgetrokken, alleen config = gestippeld)
  const drawn = new Set();
  for (const g of L.groups) for (const {c} of g.cards) {
    const live = new Set(c.conns.filter(x => x.kind === "container").map(x => x.target));
    for (const t of new Set([...live, ...c.config_links])) {
      const A = pos[c.name], B = pos[t];
      if (!A || !B || drawn.has(c.name + ">" + t)) continue;
      drawn.add(c.name + ">" + t);
      const x = live.has(t) ? c.conns.find(y => y.target === t) : null;
      const [ax, ay, bx, by] = [A.cx, A.y + A.h / 2, B.cx, B.y + B.h / 2];
      const dx = Math.abs(bx - ax) < 40 ? 80 : 0;
      const p = el("path", {d: `M${ax},${ay} C${ax + dx + (bx - ax) / 3},${ay - 40} ${bx + dx - (bx - ax) / 3},${by - 40} ${bx},${by}`,
        class: `edge dlink${live.has(t) ? "" : " cfg"}`, "marker-end": "url(#arrow)"}, gE);
      if (x?.service) el("title", {}, p).textContent = `${c.name} → ${t} · ${x.service}`;
      reg.edges.push({from: "ct:" + c.name, to: "ct:" + t, els: [p]});
    }
    // uitgaand naar apparaten in de boom: alleen zichtbaar bij selectie
    for (const x of c.conns.filter(y => y.kind === "lan" && reg.nodes[y.target]?.g)) {
      const A = pos[c.name], b = reg.nodes[x.target].g.getBBox();
      const p = el("path", {d: `M${A.cx},${A.y} C${A.cx},${A.y - 200} ${b.x + b.width / 2},${b.y + b.height + 200} ${b.x + b.width / 2},${b.y + b.height}`, class: "edge xlink"}, gE);
      const from = x.dir === "in" ? x.target : "ct:" + c.name, to = x.dir === "in" ? "ct:" + c.name : x.target;
      reg.edges.push({from, to, els: [p], cross: true});
    }
  }
}

/* -------------------------------------------------------------- Zigbee / Thread */
function zigbeeLayout(z) {
  const kids = {"zb:0": []};
  for (const n of z.nodes) (kids["zb:" + n.parent] ??= []).push("zb:" + n.nwk);
  for (const k in kids) kids[k].sort((a, b) => (z.nodes.find(n => "zb:" + n.nwk === b)?.type === "router") - (z.nodes.find(n => "zb:" + n.nwk === a)?.type === "router"));
  const T = treeLayout("zb:0", kids, 156, MH, 14, 56);
  return {...T, kids, nodes: Object.fromEntries(z.nodes.map(n => ["zb:" + n.nwk, n])), root: "zb:0", kind: "zigbee"};
}
function threadLayout(t, matter) {
  const by = Object.fromEntries(t.nodes.map(n => ["th:" + n.rloc, n]));
  const root = t.border_router != null ? "th:" + t.border_router : "th:" + (t.nodes[0]?.rloc);
  const kids = {}, seen = new Set([root]), q = [root];
  while (q.length) {  // BFS-boom over de mesh (voor de indeling); alle mesh-links worden apart getekend
    const cur = q.shift();
    const nbr = [...(by[cur]?.links || []), ...t.nodes.filter(n => (n.links || []).some(l => "th:" + l.rloc === cur)).map(n => ({rloc: n.rloc, q: (n.links.find(l => "th:" + l.rloc === cur) || {}).q}))];
    for (const l of nbr.sort((a, b) => (b.q || 0) - (a.q || 0))) {
      const id = "th:" + l.rloc;
      if (by[id] && !seen.has(id)) { seen.add(id); (kids[cur] ??= []).push(id); q.push(id); }
    }
  }
  const lost = t.nodes.map(n => "th:" + n.rloc).filter(id => !seen.has(id));
  (kids[root] ??= []).push(...lost);
  const T = treeLayout(root, kids, 156, MH, 18, 62);
  const others = matter.filter(m => m.network !== "thread");
  return {...T, kids, nodes: by, root, kind: "thread", others, h: T.h + (others.length ? 70 + Math.ceil(others.length / 5) * (MH + 10) : 0),
    w: Math.max(T.w, others.length ? Math.min(5, others.length) * (156 + 12) : 0)};
}
function drawMesh(gN, gE, L, ox, oy, reg, host, kind) {
  const color = kind === "zigbee" ? PC.zigbee : PC.thread;
  const R = {};
  for (const [id, p] of Object.entries(L.pos)) {
    const n = L.nodes[id], isRoot = id === L.root;
    let title, sub, icn, badge = null;
    if (kind === "zigbee") {
      title = isRoot ? "Homey (coördinator)" : n.name;
      sub = isRoot ? "Zigbee-coördinator" : `${n.type === "router" ? "router" : n.type === "end" ? "eindapparaat" : "?"}${n.vendor ? " · " + n.vendor.replace(/^_TZ\w+/, "Tuya") : ""}`;
      icn = isRoot ? "home-signal" : n.type === "router" ? "plug-connected" : "cpu";
      if (!isRoot) badge = n.hops != null ? `${n.hops}h` : "?";
    } else {
      title = n.name || (n.type === "child" ? "slapend apparaat" : "Thread-router");
      sub = n.border_router ? "border router · leider" : n.type === "child" ? (n.candidates?.length ? "bv. " + n.candidates.join(" / ") : "slapend (SED)") : `router${n.matter ? " · Matter" : ""}`;
      icn = n.border_router ? "home-signal" : n.type === "child" ? "lock" : "plug-connected";
      if (!n.border_router) badge = n.hops != null ? `${n.hops}h` : "?";
    }
    R[id] = miniCard(gN, {x: ox + p.x, y: oy + p.y, w: 156, id, title, sub, icon: icn, color, badge, dashed: kind === "thread" && n.type === "child" && !n.name,
      kind: kind, ref: isRoot && kind === "zigbee" ? {root: true} : n, reg});
  }
  reg.parent[L.root] = host;
  reg.edges.push({from: host, to: L.root, els: []});
  if (kind === "zigbee") {
    for (const [par, ks] of Object.entries(L.kids)) for (const k of ks) {
      const A = R[par], B = R[k]; if (!A || !B) continue;
      const p = el("path", {d: `M${A.cx},${A.bottom} L${B.cx},${B.y}`, class: "edge radio", stroke: color}, gE);
      reg.edges.push({from: par, to: k, els: [p]}); reg.parent[k] = par;
    }
  } else {
    const done = new Set();
    for (const [id, n] of Object.entries(L.nodes)) for (const l of n.links || []) {
      const o = "th:" + l.rloc, key = [id, o].sort().join("|");
      if (!R[o] || done.has(key)) continue; done.add(key);
      const A = R[id], B = R[o];
      const up = A.y <= B.y ? [A, B] : [B, A];
      const p = el("path", {d: `M${up[0].cx},${up[0].bottom} L${up[1].cx},${up[1].y}`, class: "edge radio", stroke: color, "stroke-width": 0.8 + (l.q || 1) * 0.9, opacity: .35 + (l.q || 1) * .2}, gE);
      el("title", {}, p).textContent = `linkkwaliteit ${l.q ?? "?"} / 3`;
      reg.edges.push({from: id, to: o, els: [p]});
    }
    for (const [par, ks] of Object.entries(L.kids)) for (const k of ks) reg.parent[k] = par;
    if (L.others?.length) {
      const y0 = oy + (L.h - (70 + Math.ceil(L.others.length / 5) * (MH + 10))) + 40;
      text(gN, ox, y0 - 12, "Matter via wifi / ethernet", {class: "dgroup-title"});
      L.others.forEach((m, i) => miniCard(gN, {x: ox + (i % 5) * 168, y: y0 + Math.floor(i / 5) * (MH + 10), w: 156, id: "mt:" + i, title: m.name,
        sub: `${m.network && m.network !== "unknown" ? m.network : "wifi/ethernet"} · ${m.vendor || ""}`, icon: "plug-connected", color: PC.thread, dashed: true, kind: "matter", ref: m, reg}));
    }
  }
}

/* -------------------------------------------------------------- MQTT */
function mqttLayout(mq, d, homeyMac) {
  const srcs = (mq?.sources || []).filter(s => !s.root.startsWith("$"));
  const viaTcp = (d?.containers || []).filter(c => c.name !== "netmap" && c.conns.some(x => x.port === 1883 || x.port === 8883)).map(c => c.name);
  const items = [...srcs.map(s => ({kind: "src", s})), ...viaTcp.filter(n => !srcs.some(s => s.match?.target === n)).map(n => ({kind: "tcp", n}))];
  const cols = Math.min(6, Math.max(1, Math.ceil(Math.sqrt(items.length * 1.6))));
  const rows = Math.ceil(items.length / cols);
  return {items, cols, w: Math.max(cols * (MW + 14), mq ? 340 : 560), h: 90 + rows * (MH + 34) + (mq ? 0 : 40)};
}
function drawMqtt(gN, gE, L, ox, oy, reg, host) {
  const mq = snap.mqtt;
  const bx = ox + L.w / 2 - MW / 2;
  const B = miniCard(gN, {x: bx, y: oy, id: "mq:broker", title: "MQTT-broker", sub: mq ? mq.broker : "Homey :1883", icon: "home-signal", color: PC.mqtt, kind: "mqtt", ref: mq || {}, reg});
  reg.parent["mq:broker"] = host; reg.edges.push({from: host, to: "mq:broker", els: []});
  if (!mq) text(gN, ox, oy + L.h - 20, "Nog geen MQTT-account ingesteld: topics en apparaten volgen zodra dat er is.", {class: "panel-sub"});
  L.items.forEach((it, i) => {
    const x = ox + (i % L.cols) * (MW + 14), y = oy + 90 + Math.floor(i / L.cols) * (MH + 34);
    const id = it.kind === "src" ? "mq:" + it.s.root : "mq:tcp:" + it.n;
    const m = it.s?.match;
    const R = miniCard(gN, {x, y, id, title: it.kind === "src" ? it.s.root : it.n,
      sub: it.kind === "src" ? `${it.s.topics} topics${m ? " · " + m.name : ""}` : "container · verbonden met broker",
      icon: it.kind === "tcp" || m?.kind === "container" ? "server" : "cpu", color: PC.mqtt, kind: "mqttsrc", ref: it.s || {name: it.n}, reg});
    const p = el("path", {d: `M${R.cx},${R.y} L${B.cx},${B.bottom}`, class: "edge radio", stroke: PC.mqtt}, gE);
    reg.edges.push({from: id, to: "mq:broker", els: [p]}); reg.parent[id] = "mq:broker";
    // naar het echte apparaat / de container: alleen zichtbaar bij selectie
    const tgt = m ? (m.kind === "container" ? "ct:" + m.target : m.target) : it.kind === "tcp" ? "ct:" + it.n : null;
    if (tgt && reg.nodes[tgt]?.g) {
      const b = reg.nodes[tgt].g.getBBox();
      const xp = el("path", {d: `M${R.cx},${R.bottom} C${R.cx},${R.bottom + 160} ${b.x + b.width / 2},${b.y - 160} ${b.x + b.width / 2},${b.y}`, class: "edge xlink"}, gE);
      reg.edges.push({from: id, to: tgt, els: [xp], cross: true});
    }
  });
}

/* -------------------------------------------------------------- details */
function panelDetails(id, n) {
  const d = n.ref || {}, k = n.kind;
  const kv = rows => `<div class="kv">${rows.filter(r => r[1] != null && r[1] !== "").map(([a, b]) => `<div>${a}</div><div>${b}</div>`).join("")}</div>`;
  if (k === "container") {
    const links = d.conns.map(x => `<li>${esc(connLabel(x))}<small>${x.dir === "in" ? "inkomend" : "uitgaand"} · ${x.port ?? ""} · ${x.seen}/${snap.docker.samples} metingen</small></li>`).join("");
    return `<h3>${esc(d.name)}</h3><span class="pill ${d.health === "healthy" || (!d.health && d.state === "running") ? "ok" : "warn"}">${esc(d.health || d.state)}</span>`
      + kv([["Image", esc(d.image)], ["Netwerk", esc(d.netmode === "host" ? "host" : Object.entries(d.networks).map(([k, v]) => `${k} (${v})`).join(", "))],
        ["Poorten", esc(d.ports.map(p => `${p.pub}→${p.priv}/${p.proto}`).join(", ") || "-")], ["Compose-project", esc(d.project)],
        ["Verwijst naar (config)", esc(d.config_links.join(", "))]])
      + `<h4>Live verbindingen</h4><ul class="list">${links || "<li class=muted>geen gezien tijdens de metingen</li>"}</ul>`;
  }
  if (k === "zigbee") {
    if (d.root) return `<h3>Homey · Zigbee-coördinator</h3>` + kv([["Kanaal", snap.iot.zigbee.channel], ["PAN", snap.iot.zigbee.pan], ["Apparaten", snap.iot.zigbee.nodes.length]]);
    const nm = nwk => nwk === 0 ? "Homey" : (snap.iot.zigbee.nodes.find(x => x.nwk === nwk)?.name || nwk);
    return `<h3>${esc(d.name)}</h3><span class="pill">${d.type === "router" ? "router" : "eindapparaat"}</span>`
      + kv([["Hops", d.hops ?? "onbekend"], ["Route", esc(["Homey", ...(d.path || []).map(nm), d.name].join(" → "))], ["Model", esc(d.model)], ["Merk", esc(d.vendor)],
        ["NWK / IEEE", esc(`${d.nwk} / ${d.ieee || ""}`)], ["Verzonden", d.tx != null ? `${d.tx} (${d.tx_err} fout, ${d.tx ? Math.round(d.tx_err / d.tx * 1000) / 10 : 0}%)` : null], ["Laatst gezien", ago(d.last_seen)]]);
  }
  if (k === "thread") {
    const nm = r => snap.iot.thread.nodes.find(x => x.rloc === r)?.name || `router ${r}`;
    return `<h3>${esc(d.name || (d.type === "child" ? "Slapend apparaat" : "Thread-router"))}</h3><span class="pill">${d.border_router ? "border router" : d.type}</span>`
      + kv([["Hops", d.hops ?? "?"], ["RLOC16", d.rloc], ["Ext. adres", esc(d.ext)], ["Kandidaten", d.candidates ? esc(d.candidates.join(", ")) : null],
        ["Links", (d.links || []).map(l => `${esc(nm(l.rloc))} (kwaliteit ${l.q}/3)`).join("<br>")]]);
  }
  if (k === "matter") return `<h3>${esc(d.name)}</h3>` + kv([["Netwerk", esc(d.network)], ["Merk", esc(d.vendor)], ["Product", esc(d.product)], ["IP", esc(d.ip)]]);
  if (k === "mqtt") return `<h3>MQTT-broker</h3>` + kv([["Adres", esc(d.broker || "Homey :1883")], ["Verbonden clients", esc(d.clients_connected)], ["Bronnen", d.sources?.length],
    ["Containers verbonden", esc((d.docker_clients || []).join(", "))]]);
  if (k === "mqttsrc") return `<h3>${esc(d.root || d.name)}</h3>` + kv([["Topics", d.topics], ["Berichten", d.messages], ["Retained", d.retained], ["Gekoppeld aan", esc(d.match?.name)],
    ["Subtopics", esc((d.children || []).slice(0, 30).join(", "))]]);
  return "";
}

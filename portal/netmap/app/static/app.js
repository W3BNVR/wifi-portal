/* netmap frontend: per locatie één boom. Internet (wolk) > gateway > switch (met poorten) > apparaat/EAP > client.
   Bedraad = eigen rechte (haakse) lijn vanaf de eigen poort; wifi = schuine stippellijn vanaf de EAP. Kleur = VLAN. */
"use strict";
const $ = s => document.querySelector(s);
const NS = "http://www.w3.org/2000/svg";
const PALETTE = ["#5DCAA5", "#7F77DD", "#4f8cff", "#EF9F27", "#E8704A", "#D4537E", "#97C459", "#2fb8d6", "#c58af9", "#b4b2a9"];
const ICONS = ["router", "switch-horizontal", "access-point", "world", "building", "device-mobile", "device-laptop", "device-desktop", "camera",
  "device-tv", "device-tablet", "server", "printer", "device-speaker", "device-gamepad-2", "bulb", "device-watch", "plug-connected", "lock",
  "solar-panel", "car-garage", "robot", "cpu", "question-mark", "home-signal"];
// maten
const CARD_W = 172, CARD_H = 46, DEV_W = 200, DEV_H = 62, PORT_W = 21, PORT_ROW = 22;
const SIB_GAP = 26, LANE = 9, FAN_GAP = 64, WIFI_VGAP = 8, CLOUD_W = 240, CLOUD_H = 110;
const C = {bg: "#0f1115", card: "#1b2029", dev: "#232a37", line: "#7a8396", text: "#e6e9ef", muted: "#8b93a3", wan: "#4f8cff", vpn: "#E8704A", off: "#5b6270"};

let snap, diffData, snapList = [], vlanColor = {}, hiddenVlans = new Set(), selected = null;
let view = {x: 0, y: 0, k: 1}, model = null;

const api = (p, o) => fetch(p, o).then(r => r.ok ? r.json() : r.json().then(j => Promise.reject(j.msg || j.error || r.status)));
const esc = s => String(s ?? "").replace(/[&<>"]/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}[c]));
const trunc = (s, n) => { s = String(s ?? ""); return s.length > n ? s.slice(0, n - 1) + "…" : s; };
const fmtTs = ts => ts ? new Date(ts * 1000).toLocaleString("nl-NL", {dateStyle: "medium", timeStyle: "short"}) : "-";
const ago = ts => { if (!ts) return "-"; const d = Date.now() / 1000 - ts; return d < 3600 ? `${Math.round(d / 60)} min geleden` : d < 86400 ? `${Math.round(d / 3600)} uur geleden` : `${Math.round(d / 86400)} dagen geleden`; };
const bytes = b => { if (b == null) return "-"; const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; while (b >= 1024 && i < 4) { b /= 1024; i++; } return `${b.toFixed(i ? 1 : 0)} ${u[i]}`; };
const portNo = p => (p == null || p === "" ? 9999 : (parseInt(p, 10) || 9998));
const vcol = v => vlanColor[v ?? "unknown"] || C.muted;

function clientIcon(c) {
  const t = `${c.dtype || ""} ${c.category || ""} ${c.name || ""} ${c.vendor || ""}`.toLowerCase();
  const map = [[/doorbell|deurbel|ipc|camera/, "camera"], [/lock|slot|nuki/, "lock"], [/phone|mobile|pixel|iphone|android/, "device-mobile"],
    [/watch/, "device-watch"], [/tablet|tab\b|ipad|lenovo-tab|cozyla/, "device-tablet"], [/laptop|notebook|macbook/, "device-laptop"],
    [/desktop|computer|\bpc\b/, "device-desktop"], [/nas|server|storage|core -/, "server"], [/printer/, "printer"],
    [/media|tv|shield|chromecast|nvidia|apple tv|stream/, "device-tv"], [/speaker|sonos|audio|onkyo|receiver|jbl/, "device-speaker"],
    [/game|playstation|xbox/, "device-gamepad-2"], [/solar|apsystems|zonne|power system/, "solar-panel"],
    [/zaptec|charger|laadpaal/, "car-garage"], [/stofzuiger|vacuum|robot|roborock/, "robot"], [/sensor|watermeter|dongle|otgw|esp|zigbee|raspberry/, "cpu"],
    [/homey|hue|bridge|smart|iot|appliance|fan|oven|magnetron|delonghi|somfy|plug|withings/, "bulb"]];
  for (const [re, i] of map) if (re.test(t)) return i;
  return "plug-connected";
}
const infraIcon = t => ({gateway: "router", switch: "switch-horizontal", ap: "access-point"}[t] || "server");
// VLAN van een netwerkapparaat: het netwerk waar zijn IP in valt (meestal Management)
const ip2n = ip => (ip || "").split(".").reduce((a, o) => a * 256 + (+o || 0), 0);
function devVlan(site, d) {
  for (const n of site.networks) {
    const [net, bits] = String(n.subnet || "").split("/");
    if (!d.ip || !bits) continue;
    const span = 2 ** (32 - +bits);
    if (Math.floor(ip2n(d.ip) / span) === Math.floor(ip2n(net) / span)) return n.vlan;
  }
  return (site.networks.find(n => /manage/i.test(n.name)) || site.networks[0] || {}).vlan ?? "unknown";
}
const isHidden = c => hiddenVlans.has(String(c.vlan ?? "unknown")) || (!$("#t-offline").checked && !c.online);

/* ------------------------------------------------------------ svg helpers */
function el(tag, attrs = {}, parent) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) e.setAttribute(k, v);
  if (parent) parent.appendChild(e);
  return e;
}
function text(parent, x, y, s, attrs = {}) { const t = el("text", {x, y, ...attrs}, parent); t.textContent = s; return t; }
const icon = (parent, name, x, y, size) => el("use", {href: `#ic-${name}`, x, y, width: size, height: size}, parent);

async function loadIcons() {
  const defs = $("#defs");
  await Promise.all(ICONS.map(async n => {
    const src = await fetch(`static/icons/${n}.svg`).then(r => r.text());
    const doc = new DOMParser().parseFromString(src, "image/svg+xml").documentElement;
    const sym = el("symbol", {id: `ic-${n}`, viewBox: doc.getAttribute("viewBox") || "0 0 24 24", fill: "none", stroke: "#e6e9ef",
      "stroke-width": 1.8, "stroke-linecap": "round", "stroke-linejoin": "round"}, defs);
    [...doc.children].forEach(ch => sym.appendChild(document.importNode(ch, true)));
  }));
}

/* ------------------------------------------------------------ model + layout */
function buildModel(s) {
  const allVlans = new Set();
  s.sites.forEach(site => { site.networks.forEach(n => allVlans.add(n.vlan)); site.clients.forEach(c => c.vlan != null && allVlans.add(c.vlan)); });
  [...allVlans].sort((a, b) => a - b).forEach((v, i) => vlanColor[v] ??= PALETTE[i % PALETTE.length]);
  vlanColor.unknown = C.muted;
  const sites = [];
  for (const site of s.sites) {
    const devs = Object.fromEntries(site.devices.map(d => [d.mac, d]));
    const N = {};
    for (const d of site.devices) N[d.mac] = {id: d.mac, kind: "dev", ref: d, kids: [], wifi: [], port: d.parent_port, vlan: devVlan(site, d)};
    const roots = [];
    for (const d of site.devices) (d.parent && devs[d.parent] ? N[d.parent].kids : roots).push(N[d.mac]);
    const gw = roots.find(n => n.ref.type === "gateway") || roots[0];
    roots.filter(n => n !== gw).forEach(n => gw && gw.kids.push(n));
    const unknown = [];
    for (const c of site.clients) {
      if (isHidden(c)) continue;
      const p = c.parent && N[c.parent];
      if (!p) { unknown.push(c); continue; }
      if (c.wireless) p.wifi.push(c);
      else p.kids.push({id: c.mac, kind: "client", ref: c, kids: [], wifi: [], port: c.parent_port});
    }
    for (const n of Object.values(N)) {
      n.kids.sort((a, b) => portNo(a.port) - portNo(b.port) || (a.kind === "client") - (b.kind === "client") || String(a.ref.name).localeCompare(String(b.ref.name)));
      n.wifi.sort((a, b) => (a.vlan ?? 9999) - (b.vlan ?? 9999) || (b.online - a.online) || a.name.localeCompare(b.name));
    }
    unknown.sort((a, b) => (a.vlan ?? 9999) - (b.vlan ?? 9999) || a.name.localeCompare(b.name));
    sites.push({site, root: gw, unknown, N});
  }
  return sites;
}

function ownSize(n) {
  if (n.kind === "client") return [CARD_W, CARD_H];
  const ports = (n.ref.ports || []).filter(p => !p.wan);
  const w = Math.max(DEV_W, ports.length ? ports.length * PORT_W + 24 : 0);
  return [w, ports.length ? DEV_H + PORT_ROW : DEV_H];
}
function wifiBlock(n) {
  const k = n.wifi.length;
  if (!k) return {w: 0, h: 0, left: 0, right: 0};
  const right = Math.ceil(k / 2), left = k - right;
  const w = (left ? CARD_W + FAN_GAP : 0) + (right ? CARD_W + FAN_GAP : 0);
  return {w: Math.max(w, CARD_W + FAN_GAP), h: 26 + Math.max(left, right) * (CARD_H + WIFI_VGAP), left, right};
}
function measure(n) {
  const [ow, oh] = ownSize(n);
  n.ow = ow; n.oh = oh;
  n.wb = wifiBlock(n);
  const kw = n.kids.reduce((a, k) => a + measure(k), 0) + SIB_GAP * Math.max(0, n.kids.length - 1);
  // wifi naast de bedrade takken (rechts), zodat beide netjes onder het apparaat hangen
  const wifiW = n.wb.w ? n.wb.w + (n.kids.length ? SIB_GAP : 0) : 0;
  n.kidsW = kw;
  n.w = Math.max(ow, kw + wifiW);
  return n.w;
}
// apparaat boven zijn bedrade takken; zonder takken gecentreerd
const boxX = (n, x0) => n.kids.length && n.wb.w ? x0 + Math.max(0, (n.kidsW - n.ow) / 2) : x0 + (n.w - n.ow) / 2;
function place(n, x0, y0, out) {
  n.x = boxX(n, x0); n.y = y0;
  n.cx = n.x + n.ow / 2; n.bottom = n.y + n.oh;
  out.push(n);
  // aansluitpunten op de onderkant: eigen poortvakje, anders gelijkmatig verdeeld
  const ports = (n.ref.ports || []).filter(p => !p.wan);
  n.portX = {};
  ports.forEach((p, i) => { n.portX[String(p.port)] = n.x + 12 + (i + .5) * PORT_W; });
  const free = n.kids.filter(k => !(String(k.port) in n.portX));
  free.forEach((k, i) => { k.attach = n.x + n.ow * (i + 1) / (free.length + 1); });
  n.kids.forEach(k => { if (String(k.port) in n.portX) k.attach = n.portX[String(k.port)]; });
  // kinderen horizontaal
  const totalW = n.kidsW + (n.wb.w ? n.wb.w + (n.kids.length ? SIB_GAP : 0) : 0);
  let x = x0 + (n.w - totalW) / 2;
  const kx = [];
  for (const k of n.kids) { kx.push(x); x += k.w + SIB_GAP; }
  const wifiX = n.kids.length ? x : x0 + (n.w - n.wb.w) / 2;
  // banen: elke bedrade lijn een eigen horizontale baan, zodat lijnen elkaar nooit raken
  const centers = n.kids.map((k, i) => boxX(k, kx[i]) + k.ow / 2);
  const left = [], right = [];
  n.kids.forEach((k, i) => { const d = centers[i] - k.attach; if (d < -1) left.push(i); else if (d > 1) right.push(i); });
  const lane = {};
  left.forEach((i, j) => lane[i] = j);
  right.slice().reverse().forEach((i, j) => lane[i] = j);
  const lanes = Math.max(left.length, right.length);
  const kidsY = n.bottom + 22 + lanes * LANE + 26;
  n.kids.forEach((k, i) => {
    k.laneY = n.bottom + 22 + (lane[i] ?? 0) * LANE;
    place(k, kx[i], kidsY, out);
  });
  // wifi-clients in twee kolommen links/rechts van een middenas onder het apparaat
  n.wifiCards = [];
  if (n.wb.w) {
    const axis = n.kids.length ? wifiX + n.wb.w / 2 : n.cx;
    const y1 = n.bottom + 26 + (n.kids.length ? lanes * LANE + 26 : 0);
    let li = 0, ri = 0;
    n.wifi.forEach((c, i) => {
      const goLeft = n.wb.left && (i % 2 === 0 ? li < n.wb.left : ri >= n.wb.right);
      const row = goLeft ? li++ : ri++;
      const cx = goLeft ? axis - FAN_GAP - CARD_W : axis + FAN_GAP;
      n.wifiCards.push({c, x: cx, y: y1 + row * (CARD_H + WIFI_VGAP), side: goLeft ? "l" : "r"});
    });
    n.wifiAxis = axis;
  }
}
function extent(nodes) {
  let x1 = Infinity, y1 = Infinity, x2 = -Infinity, y2 = -Infinity;
  for (const n of nodes) {
    x1 = Math.min(x1, n.x); y1 = Math.min(y1, n.y); x2 = Math.max(x2, n.x + n.ow); y2 = Math.max(y2, n.y + n.oh);
    for (const w of n.wifiCards || []) { x1 = Math.min(x1, w.x); x2 = Math.max(x2, w.x + CARD_W); y2 = Math.max(y2, w.y + CARD_H); }
  }
  return {x1, y1, x2, y2};
}

/* ------------------------------------------------------------ tekenen */
function draw() {
  const root = $("#vp");
  root.innerHTML = "";
  const gEdges = el("g", {}, root), gNodes = el("g", {}, root);
  const reg = {nodes: {}, edges: [], parent: {}};
  const added = new Set((diffData?.added || []).map(x => x.mac));
  // alleen echte wijzigingen markeren (poort, AP, VLAN, IP, naam), niet alleen online/offline
  const changed = new Set((diffData?.changed || []).filter(x => Object.keys(x.changes).some(f => f !== "online")).map(x => x.mac));
  const diffCls = mac => !$("#t-diff").checked ? "" : added.has(mac) ? " new" : changed.has(mac) ? " changed" : "";
  const home = snap.docker?.host?.site || snap.sites.find(x => x.clients.some(c => c.mac === snap.iot?.hub?.client_mac))?.id;
  const sites = buildModel(snap).sort((a, b) => (b.site.id === home) - (a.site.id === home));
  let ox = 0;
  const clouds = {};

  for (const S of sites) {
    const {site, root: R} = S;
    const nV = (snap.tunnels || []).filter(t => t.site === site.id).length + (snap.remote_sites || []).filter(r => r.site === site.id).length;
    const cloudY = Math.max(20, (nV * 72 - CLOUD_H) / 2 + 10);
    const top = cloudY + CLOUD_H + 110;
    const nodes = [];
    if (R) { measure(R); place(R, ox, top, nodes); }
    let ex = nodes.length ? extent(nodes) : {x1: ox, y1: top, x2: ox + 400, y2: top + 200};
    // aansluiting onbekend: raster rechts naast de boom
    let ux = ex.x2 + 120;
    if (S.unknown.length) {
      const cols = Math.min(4, Math.ceil(Math.sqrt(S.unknown.length / 2)));
      const g = el("g", {class: "group"}, gNodes);
      text(g, ux, top - 18, `Aansluiting onbekend · ${S.unknown.length}`, {class: "grp-title"});
      text(g, ux, top - 2, "offline en nog nooit online gezien door netmap", {class: "grp-sub"});
      ex.x2 = Math.max(ex.x2, ux + 290);
      S.unknown.forEach((c, i) => {
        const x = ux + (i % cols) * (CARD_W + 12), y = top + 14 + Math.floor(i / cols) * (CARD_H + 10);
        drawCard(gNodes, c, x, y, reg, diffCls);
        ex.y2 = Math.max(ex.y2, y + CARD_H); ex.x2 = Math.max(ex.x2, x + CARD_W);
      });
    }
    // wolk + VPN's
    const gx = R ? R.cx : ox + 200;
    const cloud = {x: gx - CLOUD_W / 2, y: cloudY, cx: gx, cy: cloudY + CLOUD_H / 2};
    clouds[site.id] = cloud;
    drawCloud(gNodes, cloud, site);
    if (R) {
      const wanTxt = site.wan.map(w => `${w.name} · ${w.internet ? "internet ok" : "geen internet"}`).join(" / ") || "WAN";
      const p = el("path", {d: `M${R.cx},${R.y} V${cloud.y + CLOUD_H - 6}`, class: "edge wan"}, gEdges);
      const lt = text(gEdges, R.cx + 8, (R.y + cloud.y + CLOUD_H) / 2 + 4, wanTxt, {class: "edge-label wan-label"});
      reg.edges.push({from: "cloud:" + site.id, to: R.id, els: [p, lt]});
      reg.parent[R.id] = "cloud:" + site.id;
    }
    const vpns = [...(snap.tunnels || []).filter(t => t.site === site.id && t.kind !== "sdwan" && !(t.kind === "s2s" && t.remote_site)),
      ...(snap.remote_sites || []).filter(r => r.site === site.id).map(r => ({...r, kind: "remote", id: "remote:" + r.name}))];
    const VW = 240, VH = 58;
    let vx = vpns.length ? cloud.x + CLOUD_W + 110 + VW : cloud.x + CLOUD_W;
    vpns.forEach((t, i) => {
      const w = VW, h = VH, x = cloud.x + CLOUD_W + 110, y = cloud.cy - (vpns.length * (VH + 14) - 14) / 2 + i * (VH + 14);
      const on = t.kind === "remote" ? t.up !== false : t.enabled && t.up !== false;
      const g = el("g", {class: "node vpn" + (on ? "" : " off"), "data-id": t.id}, gNodes);
      el("rect", {x, y, width: w, height: h, rx: 10, class: "vpn-box"}, g);
      icon(g, t.kind === "remote" ? "building" : "lock", x + 12, y + 16, 24);
      text(g, x + 46, y + 23, trunc(t.name, 24), {class: "t-name"});
      const sub = t.kind === "c2s" ? `${t.proto} VPN-server · ${t.enabled ? (t.active_clients ?? 0) + " verbonden" : "uit"}`
        : t.kind === "c2s-client" ? `${t.proto} VPN-client · ${t.enabled ? "aan" : "uit"}`
          : t.kind === "remote" ? `${t.label || "tunnel"} · ${t.up === true ? "bereikbaar" : t.up === false ? "onbereikbaar" : "?"}`
            : `${t.proto} site-to-site · ${t.enabled ? (t.up === false ? "down" : "aan") : "uit"}`;
      text(g, x + 46, y + 40, sub, {class: "t-sub"});
      const p = el("path", {d: `M${cloud.x + CLOUD_W - 18},${cloud.cy} C${cloud.x + CLOUD_W + 40},${cloud.cy} ${x - 50},${y + h / 2} ${x},${y + h / 2}`,
        class: "edge tunnel" + (on ? "" : " off")}, gEdges);
      reg.nodes[t.id] = {g, kind: "vpn", ref: t};
      reg.edges.push({from: "cloud:" + site.id, to: t.id, els: [p]});
      reg.parent[t.id] = "cloud:" + site.id;
      ex.x2 = Math.max(ex.x2, x + w);
    });
    reg.nodes["cloud:" + site.id] = {g: null, kind: "internet", ref: site};

    // randen + onderlinge lijnen
    for (const n of nodes) {
      if (n.kind === "dev") drawDevice(gNodes, n, reg, diffCls); else drawCard(gNodes, n.ref, n.x, n.y, reg, diffCls);
      for (const k of n.kids) {
        const col = vcol(k.kind === "client" ? k.ref.vlan : k.vlan);
        const d = `M${k.attach},${n.bottom} V${k.laneY} H${k.cx} V${k.y}`;
        const p = el("path", {d, class: `edge wired ${k.kind === "dev" ? "trunk" : ""}${k.ref.online === false ? " offline" : ""}`, stroke: col}, gEdges);
        reg.edges.push({from: n.id, to: k.id, els: [p]});
        reg.parent[k.id] = n.id;
      }
      for (const w of n.wifiCards || []) {
        drawCard(gNodes, w.c, w.x, w.y, reg, diffCls);
        // startpunt over de onderkant verdeeld: bovenste kaart buitenaan, onderste het dichtst bij het midden -> lijnen kruisen nooit
        const tx = w.side === "l" ? w.x + CARD_W : w.x, ty = w.y + CARD_H / 2;
        const sideCards = n.wifiCards.filter(o => o.side === w.side), idx = sideCards.indexOf(w), m = sideCards.length;
        const half = n.ow / 2 - 14, f = m > 1 ? idx / (m - 1) : 1;
        const sx = w.side === "l" ? n.cx - 6 - half * (1 - f) * .9 : n.cx + 6 + half * (1 - f) * .9;
        const p = el("path", {d: `M${sx},${n.bottom} L${tx},${ty}`, class: `edge wifi${w.c.online ? "" : " offline"}`, stroke: vcol(w.c.vlan)}, gEdges);
        reg.edges.push({from: n.id, to: w.c.mac, els: [p]});
        reg.parent[w.c.mac] = n.id;
      }
    }
    // panelen: Docker, Zigbee, Thread/Matter, MQTT
    if (typeof drawPanels === "function") ex = drawPanels(site, ex, gEdges, gNodes, reg);
    // locatiekader
    const pad = 40;
    const frame = el("rect", {x: Math.min(ex.x1, cloud.x) - pad, y: -30, width: Math.max(ex.x2, vx) - Math.min(ex.x1, cloud.x) + pad * 2, height: ex.y2 + 30 + pad, rx: 18, class: "site-frame"});
    root.insertBefore(frame, root.firstChild);
    text(root, Math.min(ex.x1, cloud.x) - pad + 20, -42, `Locatie · ${site.name}`, {class: "site-title"});
    ox = Math.max(ex.x2, vx) + 260;
  }
  // SD-WAN en site-to-site tussen locaties: elke verbinding een eigen baan boven de locaties,
  // zodat lijnen naast elkaar lopen. Langere verbindingen liggen hoger; aan elke wolk krijgt elke lijn een eigen aansluitpunt.
  const model_tunnels = [], links = [];
  for (const t of snap.tunnels || []) {
    const pairs = t.kind === "sdwan" ? (t.members || []).slice(1).map(m => [t.members[0].site, m.site]) : t.remote_site ? [[t.site, t.remote_site]] : [];
    for (const [a, b] of pairs) if (clouds[a] && clouds[b] && a !== b) links.push({t, a, b, span: Math.abs(clouds[b].cx - clouds[a].cx)});
  }
  links.sort((x, y) => x.span - y.span || String(x.t.name).localeCompare(String(y.t.name)));
  const topY = Math.min(...Object.values(clouds).map(c => c.y)) - 70, LANE_GAP = 30;
  links.forEach((l, i) => l.lane = topY - i * LANE_GAP);
  // aansluitpunten per wolk: naar links gaande lijnen links (laag->hoog), naar rechts gaande rechts (hoog->laag)
  const ends = {};
  for (const l of links) {
    const goR = clouds[l.b].cx > clouds[l.a].cx;
    (ends[l.a] ??= []).push({l, side: "a", dir: goR ? "R" : "L"});
    (ends[l.b] ??= []).push({l, side: "b", dir: goR ? "L" : "R"});
  }
  for (const [sid, list] of Object.entries(ends)) {
    const L = list.filter(e => e.dir === "L").sort((x, y) => y.l.lane - x.l.lane);   // lage baan (grote y) eerst
    const R = list.filter(e => e.dir === "R").sort((x, y) => x.l.lane - y.l.lane);   // hoge baan eerst
    const ordered = [...L, ...R], c = clouds[sid], step = Math.min(18, (CLOUD_W - 60) / Math.max(1, ordered.length));
    ordered.forEach((e, k) => e.l[e.side + "x"] = c.cx + (k - (ordered.length - 1) / 2) * step);
  }
  for (const l of links) {
    const A = clouds[l.a], B = clouds[l.b], t = l.t, r = 10;
    const ax = l.ax, bx = l.bx, y = l.lane, dirx = Math.sign(bx - ax) || 1;
    const d = `M${ax},${A.y + 10} V${y + r} Q${ax},${y} ${ax + dirx * r},${y} H${bx - dirx * r} Q${bx},${y} ${bx},${y + r} V${B.y + 10}`;
    const p = el("path", {d, class: "edge tunnel" + (t.kind === "sdwan" ? " sdwan" : "") + (t.enabled === false ? " off" : "") + (t.up === false ? " down" : "")}, gEdges);
    const sa = snap.sites.find(x => x.id === l.a)?.name, sb = snap.sites.find(x => x.id === l.b)?.name;
    const LK = typeof linkOf === "function" ? linkOf(l.a, l.b) : null;
    const lbl = text(gEdges, (ax + bx) / 2, y - 7, `${t.kind === "sdwan" ? "SD-WAN " + t.name : t.proto + " " + t.name} · ${sa} ↔ ${sb}${t.enabled === false ? " (uit)" : t.up === false ? " (down)" : ""}${t.enabled === false ? "" : linkPingLabel(LK)}`,
      {class: "edge-label tunnel-label", "text-anchor": "middle"});
    model_tunnels.push({from: "cloud:" + l.a, to: "cloud:" + l.b, els: [p, lbl]});
    // klikbaar: details van de verbinding (ACL's van beide kanten, ping, gezien verkeer)
    const lid = "link:" + [l.a, l.b].sort().join("|");
    const hg = el("g", {class: "node linkhit", "data-id": lid}, gEdges);
    el("path", {d, class: "hit"}, hg);
    el("title", {}, hg).textContent = "Klik voor ACL's, ping en verkeer tussen deze locaties";
    reg.nodes[lid] ??= {g: hg, kind: "link", ref: LK};
    model_tunnels.push({from: lid, to: "cloud:" + l.a, els: [p, lbl]}, {from: lid, to: "cloud:" + l.b, els: []});
  }
  reg.edges.push(...model_tunnels);
  if (typeof applyLayerOverlays === "function") applyLayerOverlays(reg, gEdges);
  model = reg;
  if (selected && !reg.nodes[selected]) selected = null;
  if (selected) highlight(selected);
}

function drawCloud(parent, c, site) {
  const g = el("g", {class: "node cloud", "data-id": "cloud:" + site.id}, parent);
  const x = c.x, y = c.y, w = CLOUD_W, h = CLOUD_H;
  el("path", {class: "cloud-shape", d: `M${x + w * .22},${y + h * .92} C${x - w * .02},${y + h * .92} ${x - w * .02},${y + h * .5} ${x + w * .17},${y + h * .48}
    C${x + w * .14},${y + h * .12} ${x + w * .48},${y - h * .02} ${x + w * .56},${y + h * .26} C${x + w * .66},${y + h * .08} ${x + w * .9},${y + h * .16} ${x + w * .86},${y + h * .44}
    C${x + w * 1.04},${y + h * .46} ${x + w * 1.04},${y + h * .92} ${x + w * .8},${y + h * .92} Z`}, g);
  icon(g, "world", c.cx - 13, y + h * .34, 26);
  text(g, c.cx, y + h * .78, "Internet", {class: "t-name", "text-anchor": "middle"});
}
function drawDevice(parent, n, reg, diffCls) {
  const d = n.ref, g = el("g", {class: `node dev ${d.type}${d.online ? "" : " offline"}${diffCls(d.mac)}`, "data-id": n.id}, parent);
  el("rect", {x: n.x, y: n.y, width: n.ow, height: n.oh, rx: 10, class: "dev-box"}, g);
  icon(g, infraIcon(d.type), n.x + 12, n.y + 16, 30);
  text(g, n.x + 52, n.y + 26, trunc(d.name, Math.floor((n.ow - 60) / 7.4)), {class: "t-name"});
  text(g, n.x + 52, n.y + 44, trunc(`${d.model || ""}${d.ip ? " · " + d.ip : ""}`, Math.floor((n.ow - 60) / 6.2)), {class: "t-sub"});
  badge(g, n.x + n.ow - 10, n.y + 10, diffCls(d.mac));
  const ports = (d.ports || []).filter(p => !p.wan);
  if (ports.length) {
    const used = {};
    n.kids.forEach(k => used[String(k.port)] = vcol(k.kind === "client" ? k.ref.vlan : k.vlan));
    if (n.ref.own_port) used[String(n.ref.own_port)] = used[String(n.ref.own_port)] || vcol(n.vlan);  // eigen uplinkpoort
    ports.forEach((p, i) => {
      const px = n.x + 12 + i * PORT_W + 1.5, py = n.y + n.oh - PORT_ROW + 2;
      const col = used[String(p.port)];
      const r = el("rect", {x: px, y: py, width: PORT_W - 3, height: 15, rx: 3, "data-port": String(p.port), class: "port" + (p.up ? " up" : "") + (col ? " used" : ""),
        fill: col ? col + "44" : null, stroke: col || null}, g);
      el("title", {}, r).textContent = `Poort ${p.port}${p.name ? " · " + p.name : ""}${p.profile ? " · " + p.profile : ""}${p.pvid ? " · PVID " + p.pvid : ""}`;
      text(g, px + (PORT_W - 3) / 2, py + 11, String(p.port), {class: "port-no", "text-anchor": "middle"});
    });
  }
  reg.nodes[n.id] = {g, kind: "device", ref: d};
}
// klein bolletje rechtsboven: groen = nieuw, oranje = gewijzigd (de randkleur blijft altijd de VLAN-kleur)
function badge(g, x, y, cls) {
  if (!cls) return;
  const nieuw = cls.includes("new");
  const b = el("circle", {cx: x, cy: y, r: 5.5, class: "badge-dot", fill: nieuw ? "#3ccf8e" : "#f5a524"}, g);
  el("title", {}, b).textContent = nieuw ? "Nieuw sinds vorige scan" : "Gewijzigd sinds vorige scan";
}
function drawCard(parent, c, x, y, reg, diffCls) {
  const col = vcol(c.vlan);
  const g = el("g", {class: `node card${c.online ? "" : " offline"}${diffCls(c.mac)}`, "data-id": c.mac}, parent);
  el("rect", {x, y, width: CARD_W, height: CARD_H, rx: 8, class: "card-box", stroke: col}, g);
  el("rect", {x, y, width: 5, height: CARD_H, rx: 2, fill: col}, g);
  icon(g, clientIcon(c), x + 13, y + 13, 20);
  text(g, x + 42, y + 19, trunc(c.name, 17), {class: "c-name"});
  text(g, x + 42, y + 34, c.online ? (c.ip || (c.wireless ? c.ssid || "wifi" : "bedraad")) : `offline · ${ago(c.last_seen)}`, {class: "c-sub"});
  badge(g, x + CARD_W - 10, y + 10, diffCls(c.mac));
  reg.nodes[c.mac] = {g, kind: "client", ref: c};
}

/* ------------------------------------------------------------ selectie / pad */
function chain(id) { const ids = [id]; let cur = id, i = 0; while (model.parent[cur] && i++ < 30) { cur = model.parent[cur]; ids.push(cur); } return ids; }
function highlight(id) {
  const on = new Set(chain(id));
  for (const e of model.edges) if (e.to === id && !on.has(e.from)) on.add(e.from);
  model.edges.filter(e => e.from === id).forEach(e => on.add(e.to));
  $("#map").classList.add("focus");
  document.querySelectorAll(".hl").forEach(x => x.classList.remove("hl"));
  for (const k of on) model.nodes[k]?.g?.classList.add("hl");
  document.querySelectorAll(`.node.cloud`).forEach(g => on.has(g.dataset.id) && g.classList.add("hl"));
  for (const e of model.edges) if (on.has(e.to) && on.has(e.from)) e.els.forEach(x => x.classList.add("hl"));
}
function clearHl() { $("#map").classList.remove("focus"); document.querySelectorAll(".hl,.impact,.lost,.route").forEach(x => x.classList.remove("hl", "impact", "lost", "route")); }
function select(id) {
  selected = id; clearHl();
  if (!id) { renderSummary(); return; }
  highlight(id); showDetails(id); switchTab("details");
}
function focusId(id) {
  const n = model.nodes[id]; if (!n?.g) return;
  select(id);
  const b = n.g.getBBox(), r = $("#map").getBoundingClientRect();
  view.k = Math.max(view.k, .9);
  view.x = r.width / 2 - (b.x + b.width / 2) * view.k; view.y = r.height / 2 - (b.y + b.height / 2) * view.k;
  applyView();
}

/* ------------------------------------------------------------ pannen / zoomen */
function applyView() { $("#vp").setAttribute("transform", `translate(${view.x},${view.y}) scale(${view.k})`); }
function fit() {
  const b = $("#vp").getBBox(), r = $("#map").getBoundingClientRect();
  if (!b.width) return;
  view.k = Math.min(r.width / (b.width + 80), r.height / (b.height + 80), 1.2);
  view.x = (r.width - b.width * view.k) / 2 - b.x * view.k; view.y = (r.height - b.height * view.k) / 2 - b.y * view.k;
  applyView();
}
function initPanZoom() {
  const svg = $("#map");
  let drag = null;
  svg.addEventListener("wheel", e => {
    e.preventDefault();
    const r = svg.getBoundingClientRect(), mx = e.clientX - r.left, my = e.clientY - r.top;
    const k = Math.min(3, Math.max(.05, view.k * Math.exp(-e.deltaY * .0015)));
    view.x = mx - (mx - view.x) * k / view.k; view.y = my - (my - view.y) * k / view.k; view.k = k;
    applyView();
  }, {passive: false});
  svg.addEventListener("pointerdown", e => { drag = {x: e.clientX, y: e.clientY, vx: view.x, vy: view.y, moved: false}; svg.setPointerCapture(e.pointerId); });
  svg.addEventListener("pointermove", e => {
    if (!drag) return;
    const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
    if (Math.abs(dx) + Math.abs(dy) > 3) drag.moved = true;
    view.x = drag.vx + dx; view.y = drag.vy + dy; applyView();
  });
  svg.addEventListener("pointerup", e => {
    const d = drag; drag = null;
    if (d && !d.moved) {
      const g = document.elementFromPoint(e.clientX, e.clientY)?.closest(".node");
      if (g?.dataset.id) select(g.dataset.id); else select(null);
    }
  });
}

/* ------------------------------------------------------------ PNG-export */
async function exportPng() {
  const svg = $("#map"), b = $("#vp").getBBox(), pad = 40;
  const clone = svg.cloneNode(true);
  clone.querySelector("#vp").setAttribute("transform", `translate(${-b.x + pad},${-b.y + pad})`);
  clone.setAttribute("width", b.width + pad * 2); clone.setAttribute("height", b.height + pad * 2);
  clone.classList.remove("focus");
  clone.querySelectorAll(".hl").forEach(x => x.classList.remove("hl"));
  const css = el("style"); css.textContent = [...document.styleSheets].flatMap(s => { try { return [...s.cssRules].map(r => r.cssText); } catch { return []; } }).join("\n");
  clone.insertBefore(css, clone.firstChild);
  const bg = el("rect", {x: 0, y: 0, width: "100%", height: "100%", fill: C.bg}); clone.insertBefore(bg, css.nextSibling);
  const scale = Math.min(2, 12000 / Math.max(b.width, b.height));
  const url = URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(clone)], {type: "image/svg+xml"}));
  const img = new Image();
  await new Promise((ok, bad) => { img.onload = ok; img.onerror = bad; img.src = url; });
  const cv = document.createElement("canvas"); cv.width = (b.width + pad * 2) * scale; cv.height = (b.height + pad * 2) * scale;
  const ctx = cv.getContext("2d"); ctx.scale(scale, scale); ctx.drawImage(img, 0, 0);
  URL.revokeObjectURL(url);
  const a = document.createElement("a"); a.href = cv.toDataURL("image/png"); a.download = `netwerkkaart-${snap.id}.png`; a.click();
}

/* ------------------------------------------------------------ panelen */
function render(keepView) {
  draw();
  renderChips();
  if (!keepView) fit();
  if (!selected) renderSummary();
}
function renderChips() {
  const vl = new Map();
  for (const s of snap.sites) { for (const n of s.networks) { const k = String(n.vlan), nm = n.name.replace(/\(Default\)/, "").trim(); const cur = vl.get(k); if (!cur) vl.set(k, nm); else if (!cur.split(" / ").includes(nm)) vl.set(k, cur + " / " + nm); } for (const c of s.clients) if (c.vlan == null) vl.set("unknown", "Onbekend"); }
  const count = v => snap.sites.reduce((a, s) => a + s.clients.filter(c => String(c.vlan ?? "unknown") === v && ($("#t-offline").checked || c.online)).length, 0);
  $("#vlans").innerHTML = [...vl].map(([v, name]) => `<span class="chip${hiddenVlans.has(v) ? " off" : ""}" data-v="${v}" style="--c:${vlanColor[v] || vlanColor.unknown}"><i></i>${v === "unknown" ? "" : v + " · "}${esc(name)} <small>(${count(v)})</small></span>`).join("")
    + `<span class="chip" data-all="1" style="--c:#8b93a3">alles aan</span>`
    + (typeof layerChipsHtml === "function" ? layerChipsHtml() : "")
    + `<span class="legend"><svg width="34" height="10"><line x1="0" y1="5" x2="34" y2="5" stroke="#aab" stroke-width="2.2"/></svg> bedraad <svg width="34" height="10"><line x1="0" y1="9" x2="34" y2="1" stroke="#aab" stroke-width="1.6" stroke-dasharray="5 4"/></svg> wifi <svg width="34" height="10"><line x1="0" y1="5" x2="34" y2="5" stroke="${C.vpn}" stroke-width="2.5" stroke-dasharray="9 6"/></svg> VPN/tunnel · kleur = VLAN · <svg width="12" height="12"><circle cx="6" cy="6" r="5" fill="#3ccf8e"/></svg> nieuw <svg width="12" height="12"><circle cx="6" cy="6" r="5" fill="#f5a524"/></svg> gewijzigd</span>`;
  if (typeof bindLayerChips === "function") bindLayerChips();
  $("#vlans").querySelectorAll(".chip:not(.layer)").forEach(ch => ch.onclick = () => {
    if (ch.dataset.all) hiddenVlans.clear();
    else { const v = ch.dataset.v; hiddenVlans.has(v) ? hiddenVlans.delete(v) : hiddenVlans.add(v); }
    render(true);
  });
}
let collapsedSecs;
try { collapsedSecs = new Set(JSON.parse(localStorage.getItem("netmap.collapsed") || "[]")); } catch { collapsedSecs = new Set(); }
// inklapbaar blok in het detailpaneel; de stand wordt onthouden (per blok)
const sec = (key, title, meta, body) => `<details class="sec" data-k="${esc(key)}" ${collapsedSecs.has(key) ? "" : "open"}>
  <summary><h4>${title}</h4>${meta ? `<span class="secmeta">${meta}</span>` : ""}</summary>${body}</details>`;
function renderSummary() {
  const s = snap;
  let html = `<p class="muted">Klik op een apparaat, client of VPN voor details; het pad naar internet licht dan op. Slepen = verschuiven, scrollen = zoomen.</p>`;
  html += sec("scan", "Deze scan", esc(fmtTs(s.ts)), `<div class="kv"><div>Tijdstip</div><div>${fmtTs(s.ts)} (${esc(s.trigger || "")})</div>
    <div>Controller</div><div>${esc(s.controller?.name)} ${esc(s.controller?.version || "")}</div><div>Duur</div><div>${s.duration}s</div></div>`);
  for (const site of s.sites) {
    const on = site.clients.filter(c => c.online).length;
    const wanOk = site.wan.length && site.wan.some(w => w.internet), wanBad = site.wan.some(w => !w.internet);
    const meta = `${on} online <span class="pill ${wanOk ? (wanBad ? "warn" : "ok") : "bad"}">${wanOk ? (wanBad ? "WAN deels" : "internet") : "geen internet"}</span>`;
    html += sec("site:" + site.name, esc(site.name), meta, `<div class="kv"><div>Apparaten</div><div>${site.devices.length}</div><div>Clients</div><div>${on} online · ${site.clients.length - on} offline</div>
      <div>VLANs</div><div>${site.networks.length}</div><div>WAN</div><div>${site.wan.map(w => `${esc(w.name)} <span class="pill ${w.internet ? "ok" : "bad"}">${w.internet ? "internet" : "geen internet"}</span>`).join(" ") || "-"}</div></div>`);
  }
  const ts = [...(s.tunnels || []), ...(s.remote_sites || []).map(r => ({...r, kind: "remote"}))];
  if (ts.length) {
    let body = `<ul class="list">`;
    for (const t of ts) {
      const lbl = t.kind === "remote" ? (t.up ? "bereikbaar" : t.up === false ? "onbereikbaar" : "?") : t.kind === "sdwan" ? "SD-WAN" : `${t.proto} · ${t.enabled ? (t.up === false ? "down" : "aan") : "uit"}`;
      if (t.kind === "sdwan") { body += `<li><b>${esc(t.name)}</b> <span class="pill ${t.up === false ? "bad" : "ok"}">SD-WAN</span><small>${(t.members || []).map(m => `${esc(m.site_name)} (${m.role}${m.online ? "" : ", offline"})`).join(" ↔ ")}</small></li>`; continue; }
      if (t.kind === "s2s" && t.remote_site) { const rs = snap.sites.find(x => x.id === t.remote_site); const ls = snap.sites.find(x => x.id === t.site);
        body += `<li><b>${esc(t.name)}</b> <span class="pill ${t.enabled ? "ok" : ""}">${esc(t.proto)} · ${t.enabled ? "aan" : "uit"}</span><small>${esc(ls?.name)} → ${esc(rs?.name)}${t.remote_by === "naam" ? " (op naam)" : ""}</small></li>`; continue; }
      body += `<li data-id="${esc(t.id || "remote:" + t.name)}"><b>${esc(t.name)}</b> <span class="pill ${t.enabled || t.up ? "ok" : ""}">${esc(lbl)}</span><small>${esc({c2s: "VPN-server (client-to-site)", "c2s-client": "VPN-client", s2s: "site-to-site", sdwan: "SD-WAN-groep", remote: "externe locatie"}[t.kind] || "")}</small></li>`;
    }
    body += `</ul>`;
    const down = ts.filter(t => t.up === false || (t.kind !== "remote" && t.kind !== "sdwan" && !t.enabled)).length;
    html += sec("vpn", "VPN / SD-WAN", `${ts.length}${down ? ` · <span class="pill">${down} uit/down</span>` : ""}`, body);
  }
  html += `<p class="muted secall"><a href="#" data-sec="close">alles inklappen</a> · <a href="#" data-sec="open">alles uitklappen</a></p>`;
  $("#summary").innerHTML = html;
  $("#summary").querySelectorAll("li[data-id]").forEach(l => l.onclick = () => focusId(l.dataset.id));
  const save = () => { try { localStorage.setItem("netmap.collapsed", JSON.stringify([...collapsedSecs])); } catch { /* geen opslag */ } };
  $("#summary").querySelectorAll("details.sec").forEach(d => d.addEventListener("toggle", () => {
    d.open ? collapsedSecs.delete(d.dataset.k) : collapsedSecs.add(d.dataset.k); save(); }));
  $("#summary").querySelectorAll("[data-sec]").forEach(a => a.onclick = e => { e.preventDefault();
    $("#summary").querySelectorAll("details.sec").forEach(d => { d.open = a.dataset.sec === "open"; }); });
}
function showDetails(id) {
  const n = model.nodes[id]; if (!n) return;
  const d = n.ref || {}, k = n.kind;
  const kv = rows => `<div class="kv">${rows.filter(r => r[1] != null && r[1] !== "").map(([a, b]) => `<div>${a}</div><div>${b}</div>`).join("")}</div>`;
  const nameOf = mac => model.nodes[mac]?.ref?.name || mac;
  let html = "";
  if (k === "link") { $("#summary").innerHTML = linkDetails(d && d.a ? d : null); if (d && d.a) bindLinkTester(d); return; }
  if (["container", "zigbee", "thread", "matter", "mqtt", "mqttsrc"].includes(k)) { $("#summary").innerHTML = panelDetails(id, n); if (typeof appendInsight === "function") appendInsight(id, n); return; }
  if (["aclcell", "expo"].includes(k)) { $("#summary").innerHTML = layerDetails(id, n); return; }
  if (k === "client") {
    const ch = (diffData?.changed || []).find(x => x.mac === d.mac);
    html = `<h3>${esc(d.name)}</h3><span class="pill ${d.online ? "ok" : ""}">${d.online ? "online" : "offline"}</span> <span class="pill" style="background:${vcol(d.vlan)}33">VLAN ${esc(d.vlan ?? "?")}${d.network ? " · " + esc(d.network) : ""}</span>`
      + kv([["IP", esc(d.ip)], ["MAC", esc(d.mac)], ["Hostnaam", esc(d.host)], ["Type", esc([d.dtype, d.category].filter(Boolean).join(" / "))],
        ["Merk", esc(d.vendor)], ["Verbinding", d.wireless ? `wifi · ${esc(d.ssid || "")}` : "bedraad"],
        ["Aangesloten op", d.parent ? `${esc(nameOf(d.parent))}${d.parent_port ? " · poort " + esc(d.parent_port) : ""}` : "onbekend"],
        ["Signaal", d.rssi != null ? `${d.rssi} dBm (${d.signal ?? "?"}%)` : null], ["Uptime", d.uptime ? Math.round(d.uptime / 3600) + " uur" : null],
        ["Verkeer", d.traffic ? `↓ ${bytes(d.traffic[0])} · ↑ ${bytes(d.traffic[1])}` : null], ["Laatst gezien", d.online ? null : ago(d.last_seen)], ["Gast", d.guest ? "ja" : null]]);
    if (ch) html += `<h4>Gewijzigd sinds vorige scan</h4>` + kv(Object.entries(ch.changes).map(([f, [a, b]]) => [f, `${esc(a)} → ${esc(b)}`]));
  } else if (k === "device") {
    const site = snap.sites.find(s => s.devices.some(x => x.mac === d.mac));
    const onPort = {};
    for (const c of site.clients) if (c.parent === d.mac && c.parent_port) (onPort[c.parent_port] ??= []).push(c.name);
    for (const x of site.devices) if (x.parent === d.mac && x.parent_port) (onPort[x.parent_port] ??= []).push(x.name);
    const wifi = site.clients.filter(c => c.parent === d.mac && c.wireless);
    html = `<h3>${esc(d.name)}</h3><span class="pill ${d.online ? "ok" : "bad"}">${d.online ? "online" : "offline"}</span>`
      + kv([["Type", esc(d.type)], ["Model", esc(d.model)], ["IP", esc(d.ip)], ["MAC", esc(d.mac)], ["Firmware", esc(d.firmware)],
        ["Uplink", d.parent ? `${esc(nameOf(d.parent))}${d.parent_port ? " · poort " + esc(d.parent_port) : ""}${d.own_port ? " (eigen poort " + esc(d.own_port) + ")" : ""}${d.uplink_source === "override" ? " · handmatig" : ""}` : "-"],
        ["Wifi-clients", d.type === "ap" ? wifi.length : null], ["Radio", d.radio ? esc(Object.values(d.radio).join(" · ")) : null]]);
    if (d.ports?.length) {
      // wie zit er op welke poort: bekend van Omada, handmatig vastgelegd, of te kiezen uit apparaten zonder poort
      const attached = [...site.clients.filter(c => c.parent === d.mac && !c.wireless && c.online !== false), ...site.devices.filter(x => x.parent === d.mac)];
      const vOf = x => x.type ? devVlan(site, x) : x.vlan;
      const row = p => {
        const known = attached.filter(x => String(x.parent_port) === String(p.port));
        let who = known.map(x => {
          const how = x.port_source === "afgeleid" ? "afgeleid" : x.port_source === "vermoedelijk" ? "vermoedelijk" : x.port_source === "handmatig" ? "handmatig" : "";
          return `<span class="who" style="--c:${vcol(vOf(x))}" title="${esc(how ? how + (x.port_reason ? ": " + x.port_reason : "") : "volgens Omada")}">${esc(x.name)}${how ? ` <small>· ${how}</small>` : ""}</span>`;
        }).join(" ");
        if (p.wan) who = `<span class="who" style="--c:${C.wan}">Internet</span>`;
        else if (!who) who = `<small class="muted">${p.up ? "niets bekend" : "niet aangesloten"}</small>`;
        const sp = {1: "10M", 2: "100M", 3: "1G", 4: "2,5G", 5: "10G"}[p.speed];
        return `<div>${esc(p.port)} <span class="pill ${p.up ? "ok" : ""}">${p.wan ? "WAN" : p.up ? "up" : "down"}</span></div><div>${esc(p.name || "")}${p.profile ? " · " + esc(p.profile) : ""}${p.pvid ? " · PVID " + p.pvid : ""}${sp ? " · " + sp : ""}${p.sfp ? " · SFP" : ""}<br>${who}</div>`;
      };
      html += `<h4>Poorten</h4><div class="kv ports">` + d.ports.map(row).join("") + `</div>`;
      if (d.type === "gateway" && attached.some(x => x.port_source === "afgeleid" || x.port_source === "vermoedelijk"))
        html += `<p class="muted small">Omada geeft voor de gateway geen poort per apparaat door. netmap leidt het af uit de PVID van de poort, het VLAN van het apparaat, de linksnelheid en de SFP-poort. "vermoedelijk" = twee poorten passen even goed.</p>`;
    }
  } else if (k === "internet") {
    html = `<h3>Internet</h3>` + kv(d.wan.map(w => [esc(w.name), `${w.up ? "link up" : "link down"} · ${w.internet ? "internet ok" : "geen internet"}`]));
  } else if (k === "vpn") {
    const kindNl = {c2s: "VPN-server (client-to-site)", "c2s-client": "VPN-client", s2s: "Site-to-site VPN", remote: "Externe locatie"}[d.kind] || d.kind;
    html = `<h3>${esc(d.name)}</h3><span class="pill ${d.enabled || d.up ? "ok" : ""}">${d.kind === "remote" ? (d.up ? "bereikbaar" : "onbereikbaar") : d.enabled ? "aan" : "uit"}</span>`
      + kv([["Soort", esc(kindNl)], ["Protocol", esc(d.proto)], ["Poort", esc(d.port)], ["Tunnel-IP", esc(d.local_ip)], ["Via WAN", esc((d.wan || []).map(w => "WAN" + w).join(", "))],
        ["Verbonden clients", d.active_clients], ["Gegevens tegenpartij", esc(d.remote_gateway)], ["Subnets", esc((d.remote_subnets || d.subnets || []).join(", "))],
        ["Peers", d.peers ? d.peers.length : null], ["Hosts", d.hosts ? d.hosts.map(h => `${esc(h.name)} (${esc(h.ip)}) ${h.up ? "✓" : "✗"}${h.rtt ? " " + h.rtt.toFixed(0) + " ms" : ""}`).join("<br>") : null]]);
  }
  if ((k === "client" || k === "device") && typeof accessSection === "function") html += accessSection(d);
  $("#summary").innerHTML = html;
  if ((k === "client" || k === "device") && typeof bindTester === "function") bindTester(d);
  if (typeof appendInsight === "function" && ["client", "device"].includes(k)) appendInsight(id, n);
}
function renderChanges() {
  const d = diffData || {};
  const n = (d.added?.length || 0) + (d.removed?.length || 0) + (d.changed?.length || 0) + (d.tunnels?.length || 0);
  $("#n-changes").textContent = n || "";
  if (!d.from) { $("#tab-changes").innerHTML = `<p class="muted">Er is nog geen eerdere scan om mee te vergelijken.</p>`; return; }
  const li = (x, cls, extra = "") => `<li data-mac="${esc(x.mac)}"><span class="${cls}">${esc(x.name)}</span><small>${x.kind === "device" ? "apparaat" : "client"}${x.vlan != null ? " · VLAN " + esc(x.vlan) : ""}${extra}</small></li>`;
  let html = `<p class="muted">Vergeleken met ${fmtTs((snapList.find(s => s.id === d.from) || {}).ts)}</p>`;
  html += `<h4>Nieuw (${d.added.length})</h4><ul class="list">${d.added.map(x => li(x, "add")).join("") || "<li class=muted>-</li>"}</ul>`;
  html += `<h4>Verdwenen (${d.removed.length})</h4><ul class="list">${d.removed.map(x => li(x, "rem")).join("") || "<li class=muted>-</li>"}</ul>`;
  html += `<h4>Gewijzigd (${d.changed.length})</h4><ul class="list">${d.changed.map(x => li(x, "chg", "<br>" + Object.entries(x.changes).map(([f, [a, b]]) => `${esc(f)}: ${esc(a)} → ${esc(b)}`).join("<br>"))).join("") || "<li class=muted>-</li>"}</ul>`;
  if (d.tunnels.length) html += `<h4>Tunnels</h4><ul class="list">${d.tunnels.map(t => `<li>${esc(t.name)}<small>${esc(t.change)}</small></li>`).join("")}</ul>`;
  $("#tab-changes").innerHTML = html;
  $("#tab-changes").querySelectorAll("li[data-mac]").forEach(l => l.onclick = () => focusId(l.dataset.mac));
}
function renderNotes() {
  if (typeof renderFindings === "function") return renderFindings();
  const items = [...(snap.notices || []).map(t => `<div class="note">${esc(t)}</div>`), ...(snap.errors || []).map(t => `<div class="note err">${esc(t)}</div>`)];
  $("#n-notes").textContent = items.length || "";
  $("#tab-notes").innerHTML = items.join("") || `<p class="muted">Geen meldingen.</p>`;
}
function switchTab(t) {
  document.querySelectorAll(".tabs button").forEach(b => b.classList.toggle("on", b.dataset.tab === t));
  document.querySelectorAll(".tab").forEach(s => s.classList.toggle("on", s.id === "tab-" + t));
}

/* ------------------------------------------------------------ data laden */
async function loadList(selectId) {
  snapList = await api("api/snapshots");
  $("#snap").innerHTML = snapList.map(s => `<option value="${s.id}">${fmtTs(s.ts)} · ${s.online}/${s.clients} clients${s.trigger === "handmatig" ? " · handmatig" : ""}</option>`).join("");
  if (selectId) $("#snap").value = selectId;
  $("#empty").classList.toggle("hidden", snapList.length > 0);
}
async function loadSnap(id) {
  if (!id) return;
  [snap, diffData] = await Promise.all([api(`api/snapshot/${id}`), api(`api/diff?to=${id}`)]);
  selected = null; render(); renderChanges(); renderNotes();
  if (typeof renderTimeline === "function") renderTimeline();
}
async function refreshStatus() {
  const st = await api("api/status");
  $("#sync").disabled = st.running;
  $("#sync").textContent = st.running ? "Bezig met scannen…" : "Nu synchroniseren";
  $("#status").innerHTML = st.last_error ? `<span class="err">Laatste scan mislukt: ${esc(st.last_error)}</span>` : `Volgende automatische scan: ${new Date(st.next_run).toLocaleString("nl-NL", {weekday: "long", hour: "2-digit", minute: "2-digit"})}`;
  return st;
}
async function sync() {
  try { await api("api/sync", {method: "POST"}); } catch (e) { alert(e); }
  let st;
  do { await new Promise(r => setTimeout(r, 2000)); st = await refreshStatus(); } while (st.running);
  await loadList(); if (snapList[0]) { $("#snap").value = snapList[0].id; await loadSnap(snapList[0].id); }
  if (typeof loadHistory === "function") loadHistory();
}

/* ------------------------------------------------------------ instellingen */
async function openSettings() {
  const s = await api("api/settings");
  $("#s-day").value = String(s.schedule?.day || "zo").slice(0, 2);
  $("#s-time").value = s.schedule?.time || "03:30";
  const rest = {...s}; delete rest.schedule; delete rest.connections; delete rest.connections_info;  // koppelingen: via het formulier in de wifi-portal
  $("#s-json").value = JSON.stringify(rest, null, 2);
  $("#s-err").textContent = "";
  $("#settings").showModal();
}
async function saveSettings(ev) {
  ev.preventDefault();
  let rest;
  try { rest = JSON.parse($("#s-json").value || "{}"); } catch (e) { $("#s-err").textContent = "JSON klopt niet: " + e.message; return; }
  try {
    await api("api/settings", {method: "PUT", headers: {"Content-Type": "application/json"}, body: JSON.stringify({...rest, schedule: {day: $("#s-day").value, time: $("#s-time").value}})});
    $("#settings").close(); refreshStatus();
    if (confirm("Opgeslagen. Wil je nu opnieuw scannen zodat de wijzigingen zichtbaar worden?")) sync();
  } catch (e) { $("#s-err").textContent = e; }
}

/* ------------------------------------------------------------ start */
document.addEventListener("DOMContentLoaded", async () => {
  await loadIcons();
  initPanZoom();
  $("#sync").onclick = sync;
  $("#snap").onchange = e => loadSnap(e.target.value);
  $("#t-offline").onchange = () => snap && render(true);
  $("#t-diff").onchange = () => snap && render(true);
  $("#fit").onclick = fit;
  $("#png").onclick = () => exportPng().catch(e => alert("Exporteren mislukt: " + e));
  $("#settings-btn").onclick = openSettings;
  $("#s-save").onclick = saveSettings;
  document.querySelectorAll(".tabs button").forEach(b => b.onclick = () => switchTab(b.dataset.tab));
  $("#search").oninput = e => {
    const q = e.target.value.trim().toLowerCase();
    if (!model) return;
    document.querySelectorAll(".match").forEach(x => x.classList.remove("match"));
    if (q.length < 2) return;
    const hits = Object.entries(model.nodes).filter(([, n]) => n.g && [n.ref?.name, n.ref?.ip, n.ref?.mac, n.ref?.host].some(v => v && String(v).toLowerCase().includes(q)));
    hits.forEach(([, n]) => n.g.classList.add("match"));
    if (hits.length === 1) focusId(hits[0][0]);
  };
  $("#search").onkeydown = e => { if (e.key === "Enter") { const h = document.querySelector(".node.match"); if (h) focusId(h.dataset.id); } };
  await refreshStatus();
  await loadList();
  if (snapList[0]) await loadSnap(snapList[0].id);
  if (typeof loadHistory === "function") loadHistory();
  if (!snapList[0]) { const st = await refreshStatus(); if (st.running) sync(); }
  setInterval(refreshStatus, 60000);
  window.addEventListener("resize", () => snap && fit());
  // zijpaneel in-/uitklappen (stand onthouden); de kaart krijgt dan de volle breedte
  const setPanel = off => {
    document.body.classList.toggle("panel-off", off);
    const h = $("#panel-handle"); if (h) h.textContent = off ? "‹" : "›";
    const pw = $("#panel")?.getBoundingClientRect().width; if (!off && pw) document.body.style.setProperty("--panel-w", pw + "px");
    try { localStorage.setItem("netmap.panelOff", off ? "1" : "0"); } catch { /* geen opslag */ }
  };
  let panelOff = false; try { panelOff = localStorage.getItem("netmap.panelOff") === "1"; } catch { /* geen opslag */ }
  setPanel(panelOff);
  const togglePanel = () => { panelOff = !document.body.classList.contains("panel-off"); setPanel(panelOff); if (snap) fit(); };
  $("#panel-btn") && ($("#panel-btn").onclick = togglePanel);
  $("#panel-handle") && ($("#panel-handle").onclick = togglePanel);
});

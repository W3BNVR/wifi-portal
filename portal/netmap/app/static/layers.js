/* netmap – lagen: ACL's, blootstelling naar buiten, gezondheid en IP-beheer.
   Elke laag is aan/uit te zetten; de keuze wordt in de browser onthouden. */
"use strict";
const LAYERS = [["acl", "ACL's"], ["expo", "Blootstelling"], ["health", "Gezondheid"], ["ip", "IP-beheer"]];
const LC = {acl: "#5DCAA5", expo: "#ef5350", health: "#f5a524", ip: "#2fb8d6", allow: "#3ccf8e", deny: "#ef5350", reply: "#f5a524", same: "#3a4150", def: "#2f6b52"};
let layers = new Set();
try { layers = new Set(JSON.parse(localStorage.getItem("netmap.layers") || '["acl"]')); } catch { layers = new Set(["acl"]); }   // ACL-laag standaard aan
const saveLayers = () => { try { localStorage.setItem("netmap.layers", JSON.stringify([...layers])); } catch { /* */ } };

function layerChipsHtml() {
  return `<span class="muted" style="font-size:12px;margin-left:8px">Lagen:</span>` + LAYERS.map(([k, n]) =>
    `<span class="chip layer${layers.has(k) ? "" : " off"}" data-layer="${k}" style="--c:${LC[k]}"><i></i>${n}</span>`).join("");
}
function bindLayerChips() {
  document.querySelectorAll(".chip.layer").forEach(ch => ch.onclick = () => {
    const k = ch.dataset.layer; layers.has(k) ? layers.delete(k) : layers.add(k); saveLayers(); render(true);
  });
}

/* ------------------------------------------------------------------ evaluatie (zelfde logica als policy.py) */
const ip4 = s => { const p = String(s || "").split("."); return p.length === 4 ? p.reduce((a, o) => a * 256 + (+o), 0) : null; };
function inCidr(ip, cidr) {
  const [n, b] = String(cidr).split("/"); const a = ip4(ip), x = ip4(n);
  if (a == null || x == null) return false;
  const bits = b === undefined || b === "" ? 32 : +b;
  if (bits === 0) return true;
  const span = 2 ** (32 - bits);
  return Math.floor(a / span) === Math.floor(x / span);
}
const inAny = (ip, cidrs) => (cidrs || []).some(c => inCidr(ip, c));
const portOk = (ep, port) => !ep.ports?.length || port == null || port === "" || ep.ports.some(([a, b]) => a <= +port && +port <= b);
function evaluateJs(pol, src, dst, proto, port) {
  const sn = (pol.nets || []).find(n => inCidr(src, n.cidr)), dn = (pol.nets || []).find(n => inCidr(dst, n.cidr));
  if (sn && dn && sn.vlan === dn.vlan) return {verdict: "zelfde VLAN", allowed: true, why: "Zelfde VLAN: via de switch, niet langs de gateway-ACL's."};
  for (const r of pol.rules || []) {
    if (r.layer !== "gateway" || !r.enabled || !r.dirs.includes("LAN→LAN")) continue;
    if (!r.protos.includes("alles") && !r.protos.includes(proto)) continue;
    if (inAny(src, r.src.cidrs) && inAny(dst, r.dst.cidrs) && portOk(r.dst, port)) {
      const ok = r.action === "toestaan";
      return {verdict: ok ? "toegestaan" : r.new_only ? "alleen antwoordverkeer" : "geblokkeerd", allowed: ok, rule: r.index, why: `Regel ${r.index}: ${r.name}`};
    }
  }
  return {verdict: "toegestaan", allowed: true, why: "Geen regel van toepassing (standaard toegestaan)."};
}
const verdictColor = v => v.startsWith("toegestaan") || v.startsWith("zelfde") ? LC.allow : v.startsWith("alleen") ? LC.reply : LC.deny;
const siteOfMac = mac => snap.sites.find(s => s.devices.some(d => d.mac === mac) || s.clients.some(c => c.mac === mac));

/* ------------------------------------------------------------------ extra panelen per site */
function extraPanels(site) {
  const pol = site.policy; if (!pol) return [];
  const gw = site.devices.find(d => d.type === "gateway")?.mac;
  const out = [];
  if (layers.has("acl")) out.push({kind: "acl", host: gw, site});
  if (layers.has("expo")) out.push({kind: "expo", host: gw, site});
  if (layers.has("ip")) out.push({kind: "ip", host: gw, site});
  return out;
}
const CELL = 64, HEAD = 120;
function layoutExtra(p) {
  const pol = p.site.policy;
  if (p.kind === "acl") {
    const n = pol.matrix.vlans.length, ex = aclExceptions(p.site);
    return {w: Math.max(HEAD + n * CELL + 20, 560), h: HEAD - 40 + n * CELL + 40 + 24 + ex.length * 20, ex};
  }
  if (p.kind === "expo") { const items = expoItems(p.site); return {w: 640, h: 30 + items.length * 52, items}; }
  const nets = pol.nets || [];
  return {w: 640, h: 30 + nets.length * 44 + 60};
}
function extraTitle(p) {
  return {acl: `Toegang tussen VLANs · ${p.site.name}`, expo: `Van buitenaf bereikbaar · ${p.site.name}`, ip: `IP-beheer · ${p.site.name}`}[p.kind];
}
function extraSub(p) {
  const pol = p.site.policy;
  if (p.kind === "acl") return `${pol.rules.filter(r => r.layer === "gateway" && r.enabled).length} actieve gateway-regels · ${pol.rules.filter(r => r.portal).length} van de wifi-portal · rij = van, kolom = naar`;
  if (p.kind === "expo") return `UPnP ${pol.upnp ? "AAN" : "uit"} · ${pol.forwards.filter(f => f.enabled).length} actieve port forwards`;
  return `${pol.dhcp.leases || 0} DHCP-leases · ${(pol.reserved || []).length} reserveringen`;
}
function drawExtra(gN, gE, p, ox, oy, reg) {
  if (p.kind === "acl") return drawAclPanel(gN, p, ox, oy, reg);
  if (p.kind === "expo") return drawExpoPanel(gN, gE, p, ox, oy, reg);
  return drawIpPanel(gN, p, ox, oy, reg);
}

/* ---- ACL-matrix */
function aclExceptions(site) {
  return (site.policy.rules || []).filter(r => r.layer === "gateway" && r.enabled && r.dirs.includes("LAN→LAN") && (r.src.type !== "netwerk" || r.dst.type !== "netwerk"));
}
function drawAclPanel(g, p, ox, oy, reg) {
  const m = p.site.policy.matrix, n = m.vlans.length;
  m.vlans.forEach((v, i) => {
    text(g, ox + HEAD + i * CELL + CELL / 2, oy + 8, String(v.vlan), {class: "mx-head", "text-anchor": "middle"});
    text(g, ox + HEAD + i * CELL + CELL / 2, oy + 22, trunc(v.name.replace(/\(Default\)/, ""), 9), {class: "mx-sub", "text-anchor": "middle"});
    text(g, ox, oy + 50 + i * CELL + CELL / 2 - 4, `${v.vlan} · ${trunc(v.name.replace(/\(Default\)/, ""), 12)}`, {class: "mx-head"});
  });
  m.cells.forEach((row, i) => row.forEach((c, j) => {
    const x = ox + HEAD + j * CELL, y = oy + 34 + i * CELL;
    const col = c.verdict === "zelfde" ? LC.same : c.rule == null ? LC.def : verdictColor(c.verdict);
    const id = `acl:${p.site.id}:${m.vlans[i].vlan}:${m.vlans[j].vlan}`;
    const gg = el("g", {class: "node mx", "data-id": id}, g);
    el("rect", {x: x + 2, y: y + 2, width: CELL - 4, height: CELL - 4, rx: 6, fill: col, "fill-opacity": c.verdict === "zelfde" ? .5 : .28, stroke: col}, gg);
    const sym = c.verdict === "zelfde" ? "–" : c.verdict.startsWith("toegestaan") ? "✓" : c.verdict.startsWith("alleen") ? "↩" : "✕";
    text(gg, x + CELL / 2, y + 30, sym, {class: "mx-sym", "text-anchor": "middle"});
    if (c.rule != null || c.exceptions) text(gg, x + CELL / 2, y + 48, `${c.rule != null ? "#" + c.rule : "std"}${c.exceptions ? " +" + c.exceptions : ""}`, {class: "mx-sub", "text-anchor": "middle"});
    reg.nodes[id] = {g: gg, kind: "aclcell", ref: {site: p.site, from: m.vlans[i], to: m.vlans[j], cell: c}};
  }));
  const ly = oy + 34 + n * CELL + 22;
  text(g, ox, ly, "✓ toegestaan   ✕ geblokkeerd   ↩ alleen antwoordverkeer   std = geen regel (standaard toegestaan)   +n = uitzonderingen", {class: "mx-sub"});
  p.L.ex.forEach((r, i) => {
    const t = text(g, ox, ly + 22 + i * 20, `#${r.index} ${r.action === "toestaan" ? "✓" : "✕"} ${trunc(r.src.labels.join(", "), 28)} → ${trunc(r.dst.labels.join(", "), 28)} · ${r.protos.join("/")}${r.dst.ports?.length ? " :" + r.dst.ports.map(([a, b]) => a === b ? a : a + "-" + b).join(",") : ""}`,
      {class: "mx-rule", fill: r.action === "toestaan" ? LC.allow : LC.deny});
    el("title", {}, t).textContent = r.name;
  });
}

/* ---- blootstelling */
function expoItems(site) {
  const pol = site.policy, items = [];
  if (snap.exposure) {
    for (const c of snap.exposure.filter(c => c.site === site.id)) items.push({type: "chain", c});
  } else {
    for (const f of pol.forwards) items.push({type: "fwd", f});
    for (const t of (snap.tunnels || []).filter(t => t.site === site.id && t.kind === "c2s")) items.push({type: "vpn", t});
  }
  for (const r of pol.rules.filter(r => r.layer === "gateway" && r.dirs.includes("WAN in"))) items.push({type: "wanacl", r});
  if (!snap.exposure && snap.docker?.host?.site === site.id)
    for (const c of snap.docker.containers.filter(c => /cloudflared|tunnel/i.test(c.image + c.name))) items.push({type: "cf", c});
  return items;
}
function certTxt(cert) {
  if (!cert) return "";
  if (cert.error) return ` · TLS: ${cert.error}`;
  return ` · cert ${cert.subject || "?"} ${cert.days < 0 ? "VERLOPEN" : "nog " + cert.days + " d"}${cert.self_signed ? " (zelfondertekend)" : ""}`;
}
function chainTitle(c) {
  const t = c.target || {}, ct = c.container;
  const tgt = c.kind === "vpn" ? `${t.name || "gateway"} → LAN` : `${t.name || t.ip}${t.port ? ":" + t.port : ""}`;
  return c.kind === "tunnel" ? `${c.entry} → ${c.via}${ct ? " → " + ct.name + ":" + ct.port : c.service ? " → " + c.service : ""}`
    : `${c.name} · ${c.entry} → ${tgt}${ct ? " → " + ct.name + ":" + ct.port : ""}`;
}
function drawExpoPanel(g, gE, p, ox, oy, reg) {
  const cl = () => document.querySelector(`.node.cloud[data-id="cloud:${p.site.id}"]`)?.getBBox();
  const lineTo = (key, tip, limited) => {
    const b = reg.nodes[key]?.g?.getBBox(), c = cl();
    if (!b || !c) return;
    const path = el("path", {d: `M${c.x + 30},${c.y + c.height * .7} C${c.x - 160},${c.y + 200} ${b.x - 160},${b.y - 120} ${b.x},${b.y + b.height / 2}`,
      class: "edge expo-line" + (limited ? " limited" : "")}, gE);
    el("title", {}, path).textContent = tip;
    reg.edges.push({from: "cloud:" + p.site.id, to: key, els: [path]});
  };
  p.L.items.forEach((it, i) => {
    const y = oy + i * 52;
    let title, sub, color, dim = false, id = `expo:${p.site.id}:${i}`, icn = "lock";
    if (it.type === "chain") {
      const c = it.c; dim = !c.enabled; icn = c.kind === "vpn" ? "lock" : "world";
      const open = c.kind === "forward" && c.source === "heel internet";
      color = !c.enabled ? C.off : c.cert && (c.cert.days < 21) ? LC.deny : open ? LC.deny : LC.reply;
      title = chainTitle(c);
      sub = `${c.kind === "forward" && /[A-Z]/.test(c.proto || "") ? c.proto + " · " : ""}${c.enabled ? "aan" : "uit"} · ${c.source}${certTxt(c.cert)}${c.note ? " · " + c.note : ""}`;
      if (c.enabled) {
        const key = c.container && reg.nodes["ct:" + c.container.name]?.g ? "ct:" + c.container.name : c.target?.mac;
        if (key) lineTo(key, title, !open);
      }
    } else if (it.type === "fwd") {
      const f = it.f; dim = !f.enabled; color = f.enabled ? (f.any_source ? LC.deny : LC.reply) : C.off; icn = "world";
      const tgt = findByIp(p.site, f.ip);
      title = `${f.name} · WAN :${f.ext} → ${tgt ? tgt.name : f.ip}:${f.port}`;
      sub = `${f.proto} · ${f.enabled ? "aan" : "uit"} · ${f.any_source ? "vanaf heel internet" : "alleen vanaf " + f.limited.length + " adres(sen)"}`;
      if (f.enabled && tgt) lineTo(tgt.mac, title, !f.any_source);
    } else if (it.type === "vpn") {
      const t = it.t; color = t.enabled ? LC.reply : C.off; dim = !t.enabled;
      title = `${t.name} · ${t.proto}-server`; sub = `${t.enabled ? "aan" : "uit"}${t.port ? " · poort " + t.port : ""} · ${t.active_clients ?? 0} verbonden`;
    } else if (it.type === "wanacl") {
      const r = it.r; color = r.action === "toestaan" ? LC.reply : LC.allow; dim = !r.enabled;
      title = `ACL #${r.index}: ${r.name}`; sub = `WAN in · ${r.action} · van ${trunc(r.src.labels.join(", "), 40)}${r.enabled ? "" : " · uit"}`;
    } else {
      color = LC.reply; title = `${it.c.name} · Cloudflare-tunnel`; sub = "uitgaande tunnel: bereikbaar via Cloudflare, zonder open poort"; icn = "world";
    }
    miniCard(g, {x: ox, y, w: 600, h: 44, id, title: trunc(title, 78), sub: trunc(sub, 100), icon: icn, color, dashed: dim, dim, kind: "expo", ref: it, reg});
  });
  if (!p.L.items.length) text(g, ox, oy + 20, "Niets van buitenaf bereikbaar (geen port forwards, VPN-servers of WAN-regels).", {class: "panel-sub"});
}
function findByIp(site, ip) { return [...site.devices, ...site.clients].find(x => x.ip === ip); }

/* ---- IP-beheer */
function drawIpPanel(g, p, ox, oy, reg) {
  const pol = p.site.policy;
  (pol.nets || []).forEach((n, i) => {
    const y = oy + i * 44, pct = n.size ? n.used / n.size : 0, col = pct >= .8 ? LC.deny : pct >= .6 ? LC.reply : LC.allow;
    text(g, ox, y + 14, `VLAN ${n.vlan} · ${n.name.replace(/\(Default\)/, "")}`, {class: "c-name"});
    text(g, ox, y + 30, `${n.cidr} · ${n.used ?? "?"} van ${n.size ?? "?"} in gebruik`, {class: "c-sub"});
    el("rect", {x: ox + 300, y: y + 8, width: 280, height: 14, rx: 7, fill: "#232936"}, g);
    el("rect", {x: ox + 300, y: y + 8, width: Math.max(4, 280 * Math.min(1, pct)), height: 14, rx: 7, fill: col}, g);
    text(g, ox + 590, y + 20, `${Math.round(pct * 100)}%`, {class: "c-sub"});
  });
  const f = (snap.findings || []).filter(x => x.kind === "ip" && x.site === p.site.name);
  text(g, ox, oy + (pol.nets || []).length * 44 + 20, `${(pol.reserved || []).length} vaste DHCP-reserveringen · ${f.filter(x => x.sev === "alert").length} IP-conflicten · ${f.filter(x => x.sev === "info").length} apparaten in een ander VLAN dan hun naam`, {class: "panel-sub"});
}

/* ------------------------------------------------------------------ overlays op de boom */
function applyLayerOverlays(reg, gE) {
  for (const site of snap.sites) {
    const pol = site.policy; if (!pol) continue;
    if (layers.has("health")) healthOverlay(site, pol, reg);
    if (layers.has("acl")) aclOverlay(site, pol, reg, gE);
    if (layers.has("ip")) ipOverlay(site, reg);
  }
}
function healthOverlay(site, pol, reg) {
  const sp = {10: "#ef5350", 100: "#f5a524", 1000: "#3ccf8e", 2500: "#2fb8d6", 10000: "#2fb8d6"};
  for (const d of site.devices) {
    const g = reg.nodes[d.mac]?.g; if (!g) continue;
    const stats = pol.portstats[d.mac] || {};
    g.querySelectorAll("rect.port").forEach(r => {
      const s = stats[r.dataset.port]; if (!s) return;
      if (s.up && s.speed) { r.setAttribute("stroke", sp[s.speed] || "#8b93a3"); r.setAttribute("stroke-width", 2); }
      const t = r.querySelector("title");
      if (t) t.textContent += `\n${s.up ? (s.speed ? s.speed + " Mbit/s" : "up") + (s.duplex ? ", " + s.duplex + " duplex" : "") : "geen link"}${s.poe_w ? `\nPoE ${s.poe_w} W` : ""}${s.txr != null ? `\n↑ ${bytes(s.txr)}/s ↓ ${bytes(s.rxr)}/s` : ""}`;
    });
    const ch = pol.channels[d.mac];
    if (ch?.length) {
      const worst = ch.reduce((a, c) => (c.util || 0) > (a.util || 0) ? c : a, ch[0]);
      badgeOn(g, `${Math.round(worst.util || 0)}%`, (worst.util || 0) >= 70 ? LC.deny : (worst.util || 0) >= 50 ? LC.reply : LC.allow,
        ch.map(c => `${c.band} kanaal ${c.channel}: ${c.util}% bezet, ${c.clients} clients`).join("\n"));
    }
    const pb = pol.poe[d.mac];
    if (pb?.total) badgeOn(g, `PoE ${pb.used}/${pb.total}W`, pb.pct > 80 ? LC.deny : LC.allow, `PoE-budget ${pb.pct?.toFixed(0)}%`, -1);
  }
  for (const c of site.clients) {
    const g = reg.nodes[c.mac]?.g;
    if (g && c.wireless && c.rssi != null && c.online) badgeOn(g, `${c.rssi}`, c.rssi <= -75 ? LC.deny : c.rssi <= -67 ? LC.reply : LC.allow, `Signaal ${c.rssi} dBm`);
  }
  // bedrade lijnen dikker naarmate er meer verkeer over gaat
  for (const e of reg.edges) {
    const kid = [...site.devices, ...site.clients].find(x => x.mac === e.to), par = e.from;
    const s = kid && pol.portstats[par]?.[String(kid.parent_port)];
    if (s && (s.txr || s.rxr)) e.els.forEach(p => p.classList.contains("wired") && p.setAttribute("stroke-width", Math.min(9, 2 + Math.log10(1 + (s.txr + s.rxr) / 1000) * 1.6)));
  }
}
function badgeOn(g, txt, color, tip, slot = 0) {
  const b = g.querySelector("rect.card-box, rect.dev-box")?.getBBox(); if (!b) return;
  const w = 8 + txt.length * 6.4, x = slot === -1 ? b.x + 4 : b.x + b.width - w - 4, y = b.y + b.height - 2;
  const gg = el("g", {class: "lbadge"}, g);
  el("rect", {x, y: y - 7, width: w, height: 15, rx: 7.5, fill: color, "fill-opacity": .9}, gg);
  text(gg, x + w / 2, y + 4, txt, {class: "lbadge-t", "text-anchor": "middle"});
  if (tip) el("title", {}, gg).textContent = tip;
}
function aclOverlay(site, pol, reg, gE) {
  // uitzonderingen (IP-groepen) als pijl tussen de betrokken apparaten in de boom
  const all = [...site.devices, ...site.clients];
  for (const r of aclExceptions(site)) {
    const srcs = all.filter(x => x.ip && r.src.cidrs.some(c => c.endsWith("/32") && inCidr(x.ip, c)));
    const dsts = all.filter(x => x.ip && r.dst.cidrs.some(c => c.endsWith("/32") && inCidr(x.ip, c)));
    for (const s of srcs) for (const d of dsts) {
      const A = reg.nodes[s.mac]?.g?.getBBox(), B = reg.nodes[d.mac]?.g?.getBBox(); if (!A || !B) continue;
      const ax = A.x + A.width / 2, ay = A.y, bx = B.x + B.width / 2, by = B.y, top = Math.min(ay, by) - 90 - Math.abs(ax - bx) * .08;
      const col = r.action === "toestaan" ? LC.allow : LC.deny;
      const p = el("path", {d: `M${ax},${ay} C${ax},${top} ${bx},${top} ${bx},${by}`, class: "edge acl-line", stroke: col, "marker-end": "url(#arrow-acl)"}, gE);
      el("title", {}, p).textContent = `Regel ${r.index}: ${r.name}`;
      const lt = text(gE, (ax + bx) / 2, top + 18, `#${r.index} ${r.protos.join("/")}${r.dst.ports?.length ? " :" + r.dst.ports.map(([a, b]) => a === b ? a : a + "-" + b).join(",") : ""}`, {class: "edge-label acl-label", fill: col, "text-anchor": "middle"});
      reg.edges.push({from: s.mac, to: d.mac, els: [p, lt]});
    }
  }
}
function ipOverlay(site, reg) {
  const bad = new Map();
  for (const f of (snap.findings || []).filter(f => f.kind === "ip" && f.site === site.name)) for (const r of f.refs) bad.set(r, f);
  for (const [mac, f] of bad) { const g = reg.nodes[mac]?.g; if (g) badgeOn(g, f.sev === "alert" ? "IP!" : "VLAN?", f.sev === "alert" ? LC.deny : LC.reply, f.title + (f.detail ? "\n" + f.detail : ""), -1); }
  for (const mac of site.policy.reserved || []) { const g = reg.nodes[mac]?.g; if (g && !bad.has(mac)) badgeOn(g, "vast", LC.ip, "Vaste DHCP-reservering", -1); }
}

/* ------------------------------------------------------------------ details */
function accessSection(d) {
  // 'Mag dit apparaat naar …?' – per VLAN en een tester naar een willekeurig apparaat
  const site = siteOfMac(d.mac), pol = site?.policy;
  if (!pol || !d.ip) return "";
  // per VLAN: de VLAN-regels (zoals in de matrix); uitzonderingen voor dit apparaat staan eronder
  const m = pol.matrix, me = (pol.nets || []).find(n => inCidr(d.ip, n.cidr));
  const mi = me ? m.vlans.findIndex(v => v.vlan === me.vlan) : -1;
  const rows = mi < 0 ? "" : m.vlans.map((v, j) => {
    if (j === mi) return "";
    const out = m.cells[mi][j], back = m.cells[j][mi];
    const lbl = c => c.rule == null ? "toegestaan (std)" : c.verdict;
    return `<div>${esc(v.name.replace(/\(Default\)/, ""))}</div><div><span style="color:${verdictColor(out.verdict)}">→ ${esc(lbl(out))}</span> · <span style="color:${verdictColor(back.verdict)}">← ${esc(lbl(back))}</span></div>`;
  }).join("");
  const opts = [...site.devices, ...site.clients].filter(x => x.ip && x.mac !== d.mac && x.online !== false).sort((a, b) => a.name.localeCompare(b.name))
    .map(x => `<option value="${esc(x.ip)}">${esc(x.name)} (${esc(x.ip)})</option>`).join("");
  const mine = aclExceptions(site).filter(r => inAny(d.ip, r.src.cidrs.filter(c => c.endsWith("/32"))) || inAny(d.ip, r.dst.cidrs.filter(c => c.endsWith("/32"))));
  return `<h4>Toegang (ACL's)</h4><div class="kv">${rows}</div>`
    + (mine.length ? `<div class="small muted">Uitzonderingen: ${mine.map(r => `#${r.index} ${esc(r.name)}`).join("<br>")}</div>` : "")
    + `<h4>Mag ${esc(d.name)} naar …?</h4><div class="tester"><select id="t-dst">${opts}</select>
      <div class="row2"><select id="t-proto"><option>TCP</option><option>UDP</option><option>ICMP</option></select><input id="t-port" placeholder="poort" inputmode="numeric"></div>
      <div id="t-out" class="small"></div></div>`;
}
function bindTester(d) {
  const site = siteOfMac(d.mac), pol = site?.policy, out = document.getElementById("t-out");
  if (!out) return;
  const run = () => {
    const dst = document.getElementById("t-dst").value, proto = document.getElementById("t-proto").value, port = document.getElementById("t-port").value;
    const a = evaluateJs(pol, d.ip, dst, proto, port || null), b = evaluateJs(pol, dst, d.ip, proto, null);
    out.innerHTML = `<b style="color:${verdictColor(a.verdict)}">Heen: ${esc(a.verdict)}</b><br><span class="muted">${esc(a.why)}</span><br><b style="color:${verdictColor(b.verdict)}">Terug (nieuwe verbinding): ${esc(b.verdict)}</b><br><span class="muted">${esc(b.why)}</span>`;
  };
  ["t-dst", "t-proto", "t-port"].forEach(i => document.getElementById(i).oninput = run);
  run();
}
function layerDetails(id, n) {
  const d = n.ref || {}, kv = rows => `<div class="kv">${rows.filter(r => r[1] != null && r[1] !== "").map(([a, b]) => `<div>${a}</div><div>${b}</div>`).join("")}</div>`;
  if (n.kind === "aclcell") {
    const pol = d.site.policy, f = pol.nets.find(x => x.vlan === d.from.vlan), t = pol.nets.find(x => x.vlan === d.to.vlan);
    const rules = pol.rules.filter(r => r.layer === "gateway" && r.dirs.includes("LAN→LAN") && f && t &&
      (r.src.cidrs.some(c => inCidr(f.cidr.split("/")[0], c) || inCidr(c.split("/")[0], f.cidr))) && (r.dst.cidrs.some(c => inCidr(t.cidr.split("/")[0], c) || inCidr(c.split("/")[0], t.cidr))));
    return `<h3>${esc(d.from.name)} → ${esc(d.to.name)}</h3><span class="pill" style="background:${verdictColor(d.cell.verdict)}44">${esc(d.cell.verdict)}${d.cell.rule != null ? " · regel " + d.cell.rule : ""}</span>
      <h4>Regels die hier meespelen (volgorde = prioriteit)</h4><ul class="list">${rules.map(r => `<li><span style="color:${r.action === "toestaan" ? LC.allow : LC.deny}">#${r.index} ${esc(r.action)}${r.enabled ? "" : " (uit)"}</span><small>${esc(r.name)} · ${esc(r.protos.join("/"))}${r.new_only ? " · alleen nieuwe verbindingen" : ""}</small></li>`).join("") || "<li class=muted>geen: standaard toegestaan</li>"}</ul>`;
  }
  if (n.kind === "expo") {
    if (d.type === "fwd") { const f = d.f; return `<h3>${esc(f.name)}</h3>` + kv([["Status", f.enabled ? "aan" : "uit"], ["Extern", `WAN :${esc(f.ext)} (${esc(f.proto)})`], ["Naar", `${esc(f.ip)}:${esc(f.port)}`], ["Bron", f.any_source ? "heel internet" : esc(f.limited.join(", "))], ["DMZ", f.dmz ? "ja" : null]]); }
    if (d.type === "wanacl") { const r = d.r; return `<h3>ACL #${r.index}</h3>` + kv([["Naam", esc(r.name)], ["Actie", r.action], ["Status", r.enabled ? "aan" : "uit"], ["Van", esc(r.src.labels.join(", "))], ["Naar", esc(r.dst.labels.join(", "))], ["Protocol", esc(r.protos.join("/"))]]); }
    if (d.type === "chain") {
      const c = d.c, ct = c.cert;
      return `<h3>${esc(c.name)}</h3><span class="pill ${c.enabled ? "ok" : ""}">${c.enabled ? "aan" : "uit"}</span>`
        + `<ol class="list route"><li>Internet<small>${esc(c.source)}</small></li><li>${esc(c.entry)}<small>${esc(c.kind === "tunnel" ? "Cloudflare-tunnel, uitgaand opgebouwd" : c.kind === "vpn" ? "VPN-server op de gateway" : "port forward op de gateway")}</small></li>`
        + (c.via ? `<li>${esc(c.via)}<small>cloudflared-container${c.connected === false ? " · niet verbonden" : ""}</small></li>` : "")
        + `<li>${esc(c.target?.name || c.target?.ip || "?")}<small>${esc(c.target?.ip || "")}${c.target?.port ? ":" + esc(c.target.port) : ""}</small></li>`
        + (c.container ? `<li>${esc(c.container.name)}<small>container · poort ${esc(c.container.port)} · ${esc(c.container.image || "")}</small></li>` : "") + `</ol>`
        + (c.note ? `<p class="small muted">${esc(c.note)}</p>` : "")
        + (ct ? `<h4>Certificaat</h4>` + kv(ct.error ? [["TLS", esc(ct.error)]] : [["Naam", esc(ct.subject)], ["Uitgever", esc(ct.issuer)], ["Geldig tot", new Date(ct.not_after * 1000).toLocaleDateString("nl-NL") + ` (${ct.days} dagen)`], ["Namen", esc((ct.names || []).join(", "))], ["Zelfondertekend", ct.self_signed ? "ja" : null]]) : "");
    }
    if (d.type === "cf") return `<h3>${esc(d.c.name)}</h3><p class="muted">Cloudflare-tunnel: de container bouwt zelf een uitgaande verbinding op; er staat geen poort open op de gateway.</p>`;
    return `<h3>${esc(d.t.name)}</h3>` + kv([["Soort", "VPN-server"], ["Protocol", esc(d.t.proto)], ["Poort", esc(d.t.port)], ["Verbonden", d.t.active_clients]]);
  }
  return "";
}

/* ------------------------------------------------------------------ bevindingen-tab */
function renderFindings() {
  const f = snap.findings || [], notes = [...(snap.notices || []), ...(snap.errors || [])];
  const kinds = {new: "Nieuwe apparaten", acl: "ACL's", link: "Verbindingen tussen locaties", live: "Live verkeer vs ACL", expo: "Blootstelling", health: "Gezondheid", ip: "IP-beheer"};
  const icon = {alert: "⛔", warn: "⚠️", info: "ℹ️"};
  const n = f.filter(x => x.sev !== "info").length;
  $("#n-notes").textContent = n || (notes.length || "");
  let html = "";
  for (const [k, name] of Object.entries(kinds)) {
    const list = f.filter(x => x.kind === k); if (!list.length) continue;
    html += `<h4>${name} (${list.length})</h4><ul class="list">` + list.map((x, i) => `<li data-f="${f.indexOf(x)}" class="sev-${x.sev}"><span>${icon[x.sev]} ${esc(x.title)}</span><small>${esc(x.site)}${x.detail ? " · " + esc(x.detail) : ""}</small></li>`).join("") + `</ul>`;
  }
  if (notes.length) html += `<h4>Meldingen van de scan</h4>` + notes.map(t => `<div class="note">${esc(t)}</div>`).join("");
  $("#tab-notes").innerHTML = html || `<p class="muted">Geen bevindingen.</p>`;
  $("#tab-notes").querySelectorAll("li[data-f]").forEach(li => li.onclick = () => {
    const x = f[+li.dataset.f];
    for (const r of x.refs || []) { const id = model.nodes[r] ? r : model.nodes["ct:" + r] ? "ct:" + r : null; if (id) { focusId(id); break; } }
  });
}

/* netmap – inzicht: impact bij uitval, pad tussen twee apparaten, tijdlijn/geschiedenis
   en de verbindingen tussen locaties (SD-WAN: ACL's van beide kanten, ping, gezien verkeer). */
"use strict";
let hist = null, mode = null, playTimer = null;
const IC = {down: "#ef5350", lost: "#f5a524", route: "#ffd24a"};

/* ------------------------------------------------------------------ hulp */
const nodeName = id => {
  const n = model.nodes[id]; if (!n) return id;
  if (id.startsWith("cloud:")) return `Internet (${n.ref?.name})`;
  return n.ref?.name || n.ref?.root || (n.kind === "zigbee" && n.ref?.root ? "Homey Zigbee" : id);
};
const kindNl = n => ({device: {gateway: "gateway", switch: "switch", ap: "access point"}[n.ref?.type] || "apparaat", client: "client", container: "container",
  zigbee: "Zigbee", thread: "Thread", matter: "Matter", mqttsrc: "MQTT-bron", mqtt: "MQTT-broker", vpn: "VPN", internet: "internet"}[n.kind] || n.kind);
const siteOfNode = id => {
  for (const s of snap.sites) if (s.devices.some(d => d.mac === id) || s.clients.some(c => c.mac === id)) return s;
  const c = chain(id), cl = c.find(x => x.startsWith("cloud:"));
  return cl ? snap.sites.find(s => "cloud:" + s.id === cl) : null;
};
const ipOfNode = id => {
  const n = model.nodes[id]; if (!n) return null;
  if (n.kind === "container") return snap.docker?.host?.ip;
  return n.ref?.ip || null;
};
function clearMode() {
  mode = null;
  document.querySelectorAll(".impact,.lost,.route").forEach(x => x.classList.remove("impact", "lost", "route"));
}
function markSet(nodes, edges, cls, extra = {}) {
  clearHl(); $("#map").classList.add("focus");
  for (const k of nodes) { model.nodes[k]?.g?.classList.add("hl", cls); document.querySelector(`.node.cloud[data-id="${k}"]`)?.classList.add("hl"); }
  for (const [k, c] of Object.entries(extra)) model.nodes[k]?.g?.classList.add("hl", c);
  for (const e of model.edges) if (edges(e)) e.els.forEach(x => x.classList.add("hl", cls));
}

/* ------------------------------------------------------------------ 1. impact bij uitval */
function impactOf(id) {
  const down = new Set([id]);
  let grow = true;
  while (grow) {
    grow = false;
    for (const [k, p] of Object.entries(model.parent)) if (down.has(p) && !down.has(k) && !k.startsWith("cloud:")) { down.add(k); grow = true; }
    // gateway weg = internet en tunnels van die locatie weg
    for (const k of [...down]) if (model.nodes[k]?.ref?.type === "gateway") {
      const s = siteOfNode(k);
      for (const [v, p] of Object.entries(model.parent)) if (p === "cloud:" + s?.id && !down.has(v)) { down.add(v); grow = true; }
    }
  }
  const lost = new Map();
  const isDown = mac => down.has(mac) || down.has("ct:" + mac);
  for (const c of snap.docker?.containers || []) {
    const id2 = "ct:" + c.name; if (down.has(id2)) continue;
    const gone = c.conns.filter(x => (x.kind === "lan" && isDown(x.target)) || (x.kind === "container" && down.has("ct:" + x.target)));
    if (gone.length) lost.set(id2, `verliest verbinding met ${[...new Set(gone.map(x => x.name || x.target))].join(", ")}`);
    for (const t of c.config_links || []) if (down.has("ct:" + t) && !lost.has(id2)) lost.set(id2, `verwijst in zijn configuratie naar ${t}`);
  }
  for (const s of snap.mqtt?.sources || []) {
    const sid = "mq:" + s.root; if (down.has(sid)) continue;
    const m = s.match; if (m && (m.kind === "container" ? down.has("ct:" + m.target) : down.has(m.target))) lost.set(sid, `bron ${m.name} valt weg: geen MQTT-berichten meer`);
  }
  // apparaten die met een container praten die uitvalt
  for (const c of snap.docker?.containers || []) if (down.has("ct:" + c.name))
    for (const x of c.conns) if (x.kind === "lan" && x.dir === "in" && model.nodes[x.target] && !down.has(x.target) && !lost.has(x.target))
      lost.set(x.target, `gebruikt ${c.name}${x.service ? " (" + x.service + ")" : ""}`);
  // locaties die via een tunnel aan deze gateway hangen
  const tunnels = [];
  for (const k of down) if (model.nodes[k]?.ref?.type === "gateway") {
    const s = siteOfNode(k);
    for (const L of snap.links || []) if (L.a === s?.id || L.b === s?.id) tunnels.push(L);
  }
  return {down, lost, tunnels};
}
function showImpact(id) {
  const {down, lost, tunnels} = impactOf(id);
  mode = {type: "impact", id};
  const extra = Object.fromEntries([...lost.keys()].map(k => [k, "lost"]));
  markSet(down, e => down.has(e.from) && down.has(e.to), "impact", extra);
  model.nodes[id]?.g?.classList.add("hl");
  for (const e of model.edges) if (lost.has(e.from) && down.has(e.to) || lost.has(e.to) && down.has(e.from)) e.els.forEach(x => x.classList.add("hl", "lost"));
  const groups = {};
  for (const k of down) {
    if (k === id || k.startsWith("panel:")) continue;
    const n = model.nodes[k]; if (!n || !n.g) continue;
    (groups[kindNl(n)] ??= []).push(nodeName(k));
  }
  const order = ["switch", "access point", "apparaat", "client", "container", "Zigbee", "Thread", "Matter", "MQTT-broker", "MQTT-bron", "VPN"];
  const total = Object.values(groups).reduce((a, b) => a + b.length, 0);
  let html = `<div class="insight impact-box"><h4>Als ${esc(nodeName(id))} uitvalt</h4>
    <p><b style="color:${IC.down}">${total}</b> onderdelen vallen mee weg${lost.size ? `, <b style="color:${IC.lost}">${lost.size}</b> merken het` : ""}.</p>`;
  for (const g of order.filter(g => groups[g])) html += `<details${groups[g].length < 8 ? " open" : ""}><summary>${groups[g].length} × ${esc(g)}</summary><div class="small">${groups[g].sort().map(esc).join(", ")}</div></details>`;
  if (lost.size) html += `<h5 style="color:${IC.lost}">Merken het</h5><ul class="list">` + [...lost].map(([k, why]) => `<li data-go="${esc(k)}">${esc(nodeName(k))}<small>${esc(why)}</small></li>`).join("") + `</ul>`;
  if (tunnels.length) html += `<h5 style="color:${IC.lost}">Locatieverbindingen</h5><ul class="list">` + tunnels.map(L => `<li>${esc(L.a_name)} ↔ ${esc(L.b_name)}<small>${esc(L.tunnels.map(t => t.name).join(", "))} wordt onderbroken</small></li>`).join("") + `</ul>`;
  html += `<button class="small-btn" id="ins-stop">Stoppen</button></div>`;
  const box = document.getElementById("ins-out"); box.innerHTML = html;
  box.querySelectorAll("li[data-go]").forEach(li => li.onclick = () => focusId(li.dataset.go));
  document.getElementById("ins-stop").onclick = () => { clearMode(); select(id); };
  box.scrollIntoView({behavior: "smooth", block: "start"});
}

/* ------------------------------------------------------------------ 2. pad tussen twee apparaten */
function cloudLinks() {
  const out = [];
  for (const e of model.edges) if (e.from.startsWith("cloud:") && e.to.startsWith("cloud:")) out.push(e);
  return out;
}
function routeBetween(a, b) {
  const ca = chain(a), cb = chain(b);
  const common = ca.find(x => cb.includes(x));
  if (common) return {nodes: [...ca.slice(0, ca.indexOf(common) + 1), ...cb.slice(0, cb.indexOf(common)).reverse()], via: null};
  const A = ca[ca.length - 1], B = cb[cb.length - 1];
  if (!A?.startsWith("cloud:") || !B?.startsWith("cloud:")) return null;
  const L = cloudLinks(), has = (x, y) => L.find(e => (e.from === x && e.to === y) || (e.from === y && e.to === x));
  let mid = [];
  if (!has(A, B)) {  // hub-and-spoke: via de hub
    const hub = [...new Set(L.flatMap(e => [e.from, e.to]))].find(h => has(A, h) && has(h, B));
    if (!hub) return {nodes: [...ca, ...cb.reverse()], via: "internet"};
    mid = [hub];
  }
  return {nodes: [...ca, ...mid, ...[...cb].reverse()], via: "tunnel"};
}
function hopLabel(from, to) {
  // stap van 'from' naar 'to' op het pad; poort van het kind
  const kid = model.parent[from] === to ? from : model.parent[to] === from ? to : null;
  const r = kid && model.nodes[kid]?.ref;
  if (from.startsWith("cloud:") && to.startsWith("cloud:")) {
    const L = (snap.links || []).find(l => ["cloud:" + l.a, "cloud:" + l.b].includes(from) && ["cloud:" + l.a, "cloud:" + l.b].includes(to));
    return L ? `tunnel ${L.tunnels.map(t => t.name).join(" / ")}` : "tunnel";
  }
  if (!r) return "";
  if (r.wireless) return `wifi ${r.ssid || ""}`;
  if (r.parent_port) return `poort ${r.parent_port}`;
  if (model.nodes[kid]?.kind === "container") return "docker";
  if (["zigbee", "thread"].includes(model.nodes[kid]?.kind)) return "radio";
  return "";
}
function crossEvalJs(pa, pb, src, dst, proto, port) {
  const first = (pol, dirs) => (pol?.rules || []).find(r => r.layer === "gateway" && r.enabled && r.dirs.some(d => dirs.includes(d))
    && (r.protos.includes("alles") || r.protos.includes(proto)) && inAny(src, r.src.cidrs) && inAny(dst, r.dst.cidrs) && portOk(r.dst, port));
  const v = r => r.action === "toestaan" ? "toegestaan" : r.new_only ? "alleen antwoordverkeer" : "geblokkeerd";
  const steps = [];
  const o = first(pa, ["LAN→LAN", "LAN→WAN"]), i = first(pb, ["VPN in", "WAN in", "LAN→LAN"]);
  if (o) steps.push({where: "uitgaand", r: o, v: v(o)});
  if (i) steps.push({where: "inkomend", r: i, v: v(i)});
  const bad = steps.find(s => s.v !== "toegestaan");
  return {verdict: bad ? bad.v : "toegestaan", why: steps.length ? steps.map(s => `${s.where}: regel ${s.r.index} ${s.r.name} (${s.v})`).join("; ") : "Geen regel aan beide kanten (standaard toegestaan)."};
}
function showRoute(a, b) {
  const R = routeBetween(a, b);
  const out = document.getElementById("ins-route");
  if (!R) { out.innerHTML = `<p class="muted">Geen pad gevonden.</p>`; return; }
  mode = {type: "path", a, b};
  const on = new Set(R.nodes), pairs = new Set();
  for (let i = 0; i < R.nodes.length - 1; i++) { pairs.add(R.nodes[i] + "|" + R.nodes[i + 1]); pairs.add(R.nodes[i + 1] + "|" + R.nodes[i]); }
  markSet(on, e => pairs.has(e.from + "|" + e.to), "route");
  const hops = R.nodes.map((k, i) => {
    const lbl = i < R.nodes.length - 1 ? hopLabel(k, R.nodes[i + 1]) : "";
    return `<li data-go="${esc(k)}"><span>${esc(nodeName(k))}</span>${lbl ? `<small>↓ ${esc(lbl)}</small>` : ""}</li>`;
  }).join("");
  const sa = siteOfNode(a), sb = siteOfNode(b), ia = ipOfNode(a), ib = ipOfNode(b);
  const proto = document.getElementById("r-proto").value, port = document.getElementById("r-port").value || null;
  let acl = "";
  if (ia && ib && sa && sb) {
    const there = sa.id === sb.id ? evaluateJs(sa.policy, ia, ib, proto, port) : crossEvalJs(sa.policy, sb.policy, ia, ib, proto, port);
    const back = sa.id === sb.id ? evaluateJs(sa.policy, ib, ia, proto, null) : crossEvalJs(sb.policy, sa.policy, ib, ia, proto, null);
    acl = `<div class="small"><b style="color:${verdictColor(there.verdict)}">Heen: ${esc(there.verdict)}</b> <span class="muted">· ${esc(there.why)}</span><br>
      <b style="color:${verdictColor(back.verdict)}">Terug (nieuwe verbinding): ${esc(back.verdict)}</b> <span class="muted">· ${esc(back.why)}</span></div>`;
    if (ia === ib) acl = `<div class="small muted">Zelfde IP (container op dezelfde host): verkeer blijft op de NAS.</div>`;
  }
  const steps = R.nodes.filter(k => model.nodes[k]?.kind === "device" || k.startsWith("cloud:")).length;
  out.innerHTML = `<p class="small muted">${R.nodes.length - 1} stappen · ${steps} netwerkapparaten${R.via === "tunnel" ? " · via de locatieverbinding" : R.via === "internet" ? " · <b>geen tunnel tussen deze locaties</b>" : ""}</p>${acl}<ol class="list route">${hops}</ol>`;
  out.scrollIntoView({behavior: "smooth", block: "nearest"});
  out.querySelectorAll("li[data-go]").forEach(li => li.onclick = () => { const k = li.dataset.go; const n = model.nodes[k]; if (n?.g) { const b2 = n.g.getBBox(), r = $("#map").getBoundingClientRect(); view.x = r.width / 2 - (b2.x + b2.width / 2) * view.k; view.y = r.height / 2 - (b2.y + b2.height / 2) * view.k; applyView(); } });
}

/* ------------------------------------------------------------------ 6. geschiedenis */
async function loadHistory() { try { hist = await api("api/history"); } catch { hist = null; } renderTimeline(); }
function historySection(mac) {
  const h = hist?.macs?.[mac]; if (!h) return "";
  const d = ts => new Date(ts * 1000).toLocaleDateString("nl-NL", {day: "numeric", month: "short", year: "2-digit"});
  const list = (arr, f = x => x) => arr.length > 1 ? arr.slice().reverse().map(([t, v]) => `<div>${d(t)}</div><div>${esc(f(v))}</div>`).join("") : "";
  const total = hist.scans.length;
  return `<h4>Geschiedenis</h4><div class="kv"><div>Eerst gezien</div><div>${d(h.first)}${h.first <= hist.scans[0]?.ts ? " (of eerder)" : ""}</div><div>Laatst gezien</div><div>${h.last ? d(h.last) : "-"}</div>
    <div>Aanwezig</div><div>${h.seen} van ${total} scans</div></div>`
    + (h.ip.length > 1 ? `<h5>IP-adressen</h5><div class="kv">${list(h.ip)}</div>` : "")
    + (h.vlan.length > 1 ? `<h5>VLAN</h5><div class="kv">${list(h.vlan)}</div>` : "")
    + (h.link.length > 1 ? `<h5>Aangesloten op</h5><div class="kv">${list(h.link)}</div>` : "");
}
function renderTimeline() {
  const box = document.getElementById("timeline"); if (!box) return;
  const scans = hist?.scans || [];
  if (scans.length < 2 && snapList.length < 2) { box.classList.add("hidden"); return; }
  box.classList.remove("hidden");
  const W = 520, H = 46, pad = 10;
  const t0 = Math.min(...scans.map(s => s.ts), ...snapList.map(s => s.ts)), t1 = Math.max(...scans.map(s => s.ts), ...snapList.map(s => s.ts));
  const x = ts => pad + (t1 > t0 ? (ts - t0) / (t1 - t0) : .5) * (W - 2 * pad);
  const mx = Math.max(1, ...scans.map(s => s.online));
  const y = v => H - 8 - v / mx * (H - 20);
  const line = scans.map((s, i) => `${i ? "L" : "M"}${x(s.ts).toFixed(1)},${y(s.online).toFixed(1)}`).join(" ");
  const cur = snap?.id;
  const dots = snapList.map(s => `<circle class="tl-dot${s.id === cur ? " on" : ""}" data-id="${s.id}" cx="${x(s.ts)}" cy="${y(s.online)}" r="${s.id === cur ? 5 : 3.5}"><title>${fmtTs(s.ts)} · ${s.online} online</title></circle>`).join("");
  const news = scans.filter(s => s.new > 0).map(s => `<rect x="${x(s.ts) - 1}" y="2" width="2" height="8" fill="${IC.lost}"><title>${new Date(s.ts * 1000).toLocaleDateString("nl-NL")}: ${s.new} nieuw</title></rect>`).join("");
  const idx = snapList.findIndex(s => s.id === cur);
  box.innerHTML = `<button id="tl-prev" title="Oudere scan" ${idx >= snapList.length - 1 ? "disabled" : ""}>‹</button>
    <button id="tl-play" title="Afspelen">${playTimer ? "❚❚" : "▶"}</button>
    <svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}"><path d="${line}" class="tl-line"/>${news}${dots}</svg>
    <button id="tl-next" title="Nieuwere scan" ${idx <= 0 ? "disabled" : ""}>›</button>
    <div class="tl-info small"><b>${snap ? fmtTs(snap.ts) : ""}</b><br><span class="muted">${scans.length} scans · ${Object.keys(hist?.macs || {}).length} apparaten ooit gezien</span></div>`;
  box.querySelectorAll(".tl-dot").forEach(c => c.onclick = () => goSnap(c.dataset.id));
  document.getElementById("tl-prev").onclick = () => snapList[idx + 1] && goSnap(snapList[idx + 1].id);
  document.getElementById("tl-next").onclick = () => idx > 0 && goSnap(snapList[idx - 1].id);
  document.getElementById("tl-play").onclick = () => {
    if (playTimer) { clearInterval(playTimer); playTimer = null; renderTimeline(); return; }
    let i = snapList.length - 1; goSnap(snapList[i].id);
    playTimer = setInterval(() => { i--; if (i < 0) { clearInterval(playTimer); playTimer = null; renderTimeline(); return; } goSnap(snapList[i].id); }, 1800);
    renderTimeline();
  };
}
async function goSnap(id) { $("#snap").value = id; const keep = {...view}; await loadSnap(id); view = keep; applyView(); }

/* ------------------------------------------------------------------ verbindingen tussen locaties */
function linkOf(a, b) { return (snap.links || []).find(l => (l.a === a && l.b === b) || (l.a === b && l.b === a)); }
function pingTxt(p) {
  if (!p) return "niet gemeten";
  if (!p.up) return `<span style="color:${IC.down}">geen antwoord</span>`;
  return `${p.rtt?.toFixed(1)} ms${p.jitter != null ? ` · jitter ${p.jitter.toFixed(1)}` : ""}${p.loss ? ` · <span style="color:${p.loss >= 20 ? IC.down : IC.lost}">${p.loss}% verlies</span>` : " · 0% verlies"}`;
}
function linkPingLabel(L) {
  if (!L) return "";
  const side = L.from === L.a ? "b" : L.from === L.b ? "a" : null;
  const ps = side ? [L["ping_" + side]] : [L.ping_a, L.ping_b];
  const t = ps.filter(Boolean).map(p => p.up ? `${Math.round(p.rtt)} ms` : "✗").join(" / ");
  return t ? ` · ${t}` : "";
}
function crossMatrix(L, key) {
  const src = key === "ab" ? "a" : "b", dst = key === "ab" ? "b" : "a", M = L[key];
  if (!M) return `<p class="muted small">Geen ACL-gegevens voor een van beide locaties.</p>`;
  const ns = L["nets_" + src], nd = L["nets_" + dst];
  const cell = c => {
    const v = c.verdict, col = verdictColor(v === "alleen antwoord" ? "alleen" : v), sym = v === "toegestaan" ? "✓" : v === "alleen antwoord" ? "↩" : "✕";
    const tip = c.steps.length ? c.steps.map(s => `${s.side === src ? L[src + "_name"] + " (uit)" : L[dst + "_name"] + " (in)"}: #${s.rule} ${s.name} → ${s.verdict}`).join("\n") : "geen regel: standaard toegestaan";
    return `<td title="${esc(tip + (c.exceptions ? `\n+${c.exceptions} uitzondering(en) voor losse adressen` : ""))}" style="background:${col}${c.default ? "22" : "44"};color:${col}">${sym}${c.exceptions ? `<sup>+${c.exceptions}</sup>` : ""}</td>`;
  };
  return `<table class="xmx"><tr><th class="muted">${esc(L[src + "_name"])} ↓ / ${esc(L[dst + "_name"])} →</th>${nd.map(n => `<th>${esc(n.vlan)}<br><small>${esc(trunc(n.name, 10))}</small></th>`).join("")}</tr>`
    + ns.map((n, i) => `<tr><th>${esc(n.vlan)} <small>${esc(trunc(n.name, 12))}</small></th>${M[i].map(cell).join("")}</tr>`).join("") + `</table>`;
}
function linkDetails(L) {
  if (!L) return `<p class="muted">Geen gegevens over deze verbinding in deze scan (oudere scan?).</p>`;
  const kv = rows => `<div class="kv">${rows.filter(r => r[1] != null && r[1] !== "").map(([a, b]) => `<div>${a}</div><div>${b}</div>`).join("")}</div>`;
  const fromName = snap.sites.find(s => s.id === L.from)?.name || "NAS";
  let html = `<h3>${esc(L.a_name)} ↔ ${esc(L.b_name)}</h3>` + L.tunnels.map(t => `<span class="pill ${t.enabled === false ? "" : t.up === false ? "bad" : "ok"}">${esc(t.kind === "sdwan" ? "SD-WAN" : t.kind)} ${esc(t.name)}${t.enabled === false ? " · uit" : t.up === false ? " · down" : ""}</span>`).join(" ");
  html += `<h4>Ping vanaf de NAS (${esc(fromName)})</h4>` + kv([
    [`Gateway ${esc(L.a_name)}`, L.from === L.a ? "eigen locatie" : pingTxt(L.ping_a)], [`Gateway ${esc(L.b_name)}`, L.from === L.b ? "eigen locatie" : pingTxt(L.ping_b)],
    [L.sdwan_ip_a ? `SD-WAN ${esc(L.a_name)} (${esc(L.sdwan_ip_a)})` : null, L.sdwan_ip_a ? pingTxt(L.sdwan_ping_a) : null],
    [L.sdwan_ip_b ? `SD-WAN ${esc(L.b_name)} (${esc(L.sdwan_ip_b)})` : null, L.sdwan_ip_b ? pingTxt(L.sdwan_ping_b) : null]]);
  if (L.overlap.length) html += `<div class="note err">Overlappende subnets: ${L.overlap.map(([x, y]) => `${esc(x)} ↔ ${esc(y)}`).join(", ")}. Daartussen kan niet gerouteerd worden.</div>`;
  html += `<h4>${esc(L.a_name)} → ${esc(L.b_name)}</h4>${crossMatrix(L, "ab")}<h4>${esc(L.b_name)} → ${esc(L.a_name)}</h4>${crossMatrix(L, "ba")}
    <p class="small muted">✓ toegestaan · ↩ alleen antwoordverkeer · ✕ geblokkeerd · lichte kleur = geen regel (standaard). Telt de uitgaande regels (LAN→LAN/WAN) van de bron en de inkomende (WAN-in/VPN-in) van het doel; beweeg over een vak voor de regels.</p>`;
  html += `<h4>Gezien verkeer over deze verbinding</h4>` + (L.seen.length ? `<ul class="list">${L.seen.map(x => `<li ${x.mac ? `data-go="${esc(x.mac)}"` : ""}><span style="color:${x.verdict ? verdictColor(x.verdict === "alleen antwoord" ? "alleen" : x.verdict) : "inherit"}">${x.dir === "out" ? `${esc(x.container)} → ${esc(x.name)}` : `${esc(x.name)} → ${esc(x.container)}`} :${esc(x.port)}${x.service ? " " + esc(x.service) : ""}</span><small>${x.seen} metingen · ${esc(x.verdict || "?")}${x.steps?.length ? " · " + x.steps.map(s => `regel ${s.rule} ${s.name}`).join("; ") : ""}</small></li>`).join("")}</ul>`
    : `<p class="muted small">Geen live verbindingen gezien vanaf de containers op de NAS.</p>`);
  // tester
  const opts = side => snap.sites.find(s => s.id === L[side]).clients.concat(snap.sites.find(s => s.id === L[side]).devices).filter(x => x.ip && x.online !== false)
    .sort((a, b) => a.name.localeCompare(b.name)).map(x => `<option value="${esc(x.ip)}">${esc(x.name)} (${esc(x.ip)})</option>`).join("");
  html += `<h4>Mag … naar …?</h4><div class="tester"><select id="x-src"><optgroup label="${esc(L.a_name)}">${opts("a")}</optgroup><optgroup label="${esc(L.b_name)}">${opts("b")}</optgroup></select>
    <select id="x-dst"><optgroup label="${esc(L.b_name)}">${opts("b")}</optgroup><optgroup label="${esc(L.a_name)}">${opts("a")}</optgroup></select>
    <div class="row2"><select id="x-proto"><option>TCP</option><option>UDP</option><option>ICMP</option></select><input id="x-port" placeholder="poort" inputmode="numeric"></div><div id="x-out" class="small"></div></div>`;
  return html;
}
function bindLinkTester(L) {
  const out = document.getElementById("x-out"); if (!out) return;
  const siteOfIp = ip => [L.a, L.b].map(id => snap.sites.find(s => s.id === id)).find(s => s.clients.concat(s.devices).some(x => x.ip === ip));
  const run = () => {
    const src = document.getElementById("x-src").value, dst = document.getElementById("x-dst").value;
    const proto = document.getElementById("x-proto").value, port = document.getElementById("x-port").value || null;
    const sa = siteOfIp(src), sb = siteOfIp(dst);
    if (!sa || !sb) return;
    const r = sa.id === sb.id ? evaluateJs(sa.policy, src, dst, proto, port) : crossEvalJs(sa.policy, sb.policy, src, dst, proto, port);
    out.innerHTML = `<b style="color:${verdictColor(r.verdict)}">${esc(r.verdict)}</b><br><span class="muted">${sa.id === sb.id ? "binnen " + esc(sa.name) + ": " : ""}${esc(r.why)}</span>`;
  };
  ["x-src", "x-dst", "x-proto", "x-port"].forEach(i => document.getElementById(i).oninput = run);
  run();
  document.querySelectorAll("#summary li[data-go]").forEach(li => li.onclick = () => focusId(li.dataset.go));
}

/* ------------------------------------------------------------------ in het detailpaneel */
function appendInsight(id, n) {
  const box = document.createElement("div");
  const canImpact = ["device", "client", "container", "zigbee", "thread", "mqtt"].includes(n.kind) && !(n.kind === "zigbee" && n.ref?.root);
  const canRoute = ["device", "client", "container"].includes(n.kind);
  let html = "";
  if (n.kind === "client" || n.kind === "device") html += historySection(n.ref.mac);
  if (canImpact || canRoute) html += `<h4>Wat als …</h4><div class="row-btns">${canImpact ? `<button id="ins-impact" class="small-btn">Wat als dit uitvalt?</button>` : ""}</div><div id="ins-out"></div>`;
  if (canRoute) {
    const opts = Object.entries(model.nodes).filter(([k, x]) => k !== id && x.g && ["device", "client", "container"].includes(x.kind))
      .map(([k]) => [k, nodeName(k), siteOfNode(k)?.name || ""]).sort((a, b) => a[2].localeCompare(b[2]) || a[1].localeCompare(b[1]));
    const groups = {};
    for (const [k, nm, s] of opts) (groups[s] ??= []).push(`<option value="${esc(k)}">${esc(nm)}</option>`);
    html += `<h4>Pad naar …</h4><div class="tester"><select id="r-dst"><option value="">kies een apparaat of container</option>${Object.entries(groups).map(([s, o]) => `<optgroup label="${esc(s)}">${o.join("")}</optgroup>`).join("")}</select>
      <div class="row2"><select id="r-proto"><option>TCP</option><option>UDP</option><option>ICMP</option></select><input id="r-port" placeholder="poort" inputmode="numeric"></div><div id="ins-route"></div></div>`;
  }
  box.innerHTML = html;
  $("#summary").appendChild(box);
  document.getElementById("ins-impact")?.addEventListener("click", () => showImpact(id));
  const go = () => { const v = document.getElementById("r-dst").value; if (v) showRoute(id, v); };
  ["r-dst", "r-proto", "r-port"].forEach(i => document.getElementById(i)?.addEventListener("input", go));
}

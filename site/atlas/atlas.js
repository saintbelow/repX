import { showWindow } from "../desktop.js";
import { createGlobe } from "./globe.js";

const $ = id => document.getElementById(id);
const fmt = n => n.toLocaleString("en-US");
const names = new Intl.DisplayNames(["en"], { type: "region" });
const nameOf = code => code === "ZZ" ? "Unspecified country" : names.of(code) || code;
const sources = {
  sinkholes: {
    summary: "Infected devices observed contacting botnet sinkholes.",
    unit: "Reported IP addresses", labels: "Malware tags", interval: 300000,
    note: "Select a tag to map its reported IPs. The publisher’s top 100 tags can overlap.",
    coverage: "Shadowserver counts unique IPs contacting its IPv4 and IPv6 sinkholes each day. One device can use multiple IPs. Each marker represents a country or territory.",
    link: "https://dashboard.shadowserver.org/statistics/combined/map/?source=sinkhole%2Bsinkhole6",
  },
  controllers: {
    summary: "Botnet command-and-control endpoints by reported hosting country.",
    unit: "Reported endpoints", labels: "Botnet families", interval: 300000,
    note: "Select a family to filter reported controller endpoints.",
    coverage: "Feodo Tracker reports endpoints for selected botnets. Markers locate the hosting country. An observation can remain in the feed after the controller goes offline.",
    link: "https://feodotracker.abuse.ch/blocklist/",
  },
  claims: {
    summary: "Recent ransomware claims by group and reported victim country.",
    unit: "Published claims", labels: "Claiming groups", interval: 120000,
    note: "Select a group to show its claims in the publisher’s recent feed.",
    coverage: "Ransomware.live records groups’ published claims. A marker locates the reported victim country. The group name identifies the claimant, and each incident requires corroboration.",
    link: "https://www.ransomware.live/",
  },
  sensor: {
    summary: "Malware detections from your connected sensor over the past 15 minutes.",
    unit: "Sensor detections", labels: "Detected families", interval: 2000,
    note: "Select a family to filter detections in the current window.",
    coverage: "Your sensor supplies the family, observation time and country of the observed host. The collector reads complete events from the latest 2 MiB of its local log.",
    link: null,
  },
};
const globe = createGlobe($("earth"), code => select(code, false));
let centres = {}, layer = "sinkholes", selected = "", filter = "", rows = [], labels = {};
let snapshot, filtered, controller, timer, issue = "", loading = false;
const cached = new Map();

function status(text, state) {
  $("state").textContent = text;
  $("state").dataset.state = state;
}
function bindLayer() {
  const info = sources[layer];
  for (const b of document.querySelectorAll("[data-layer]")) b.setAttribute("aria-pressed", b.dataset.layer === layer);
  $("summary").textContent = info.summary; $("metric-label").textContent = info.unit;
  $("coverage").textContent = info.coverage; $("labels-heading").textContent = info.labels;
  $("labels-note").textContent = info.note; $("source-link").hidden = !info.link;
  if (info.link) $("source-link").href = info.link;
}
function select(code, locate) {
  selected = code;
  globe.select(code, locate);
  for (const b of $("countries").children) b.setAttribute("aria-current", b.dataset.code === code);
  const row = rows.find(r => r.code === code);
  const el = $("selection");
  el.replaceChildren();
  if (!row) { el.textContent = "Select a location to inspect its observations."; return; }
  const strong = document.createElement("b");
  strong.textContent = row.name;
  el.append(strong, " · " + fmt(row.count) + " " + sources[layer].unit.toLowerCase() + ".");
  if (row.leader) el.append(" Leading tag: " + row.leader + " (" + fmt(row.leaderCount) + " IPs).");
  if (row.detail) el.append(" " + row.detail);
  if (row.reportId) {
    const a = document.createElement("a");
    a.href = "https://www.ransomware.live/id/" + encodeURIComponent(row.reportId);
    a.textContent = "Latest publisher report ↗"; el.append(" ", a);
  }
  if (!row.coords) el.append(" Map coordinates unavailable.");
}
function listCountries() {
  const query = $("search").value.trim().toLowerCase();
  const list = $("countries"), scroll = list.scrollTop, active = document.activeElement?.dataset.code;
  list.replaceChildren();
  for (const r of rows) {
    if (query && !r.name.toLowerCase().includes(query) && !r.code.toLowerCase().includes(query)) continue;
    const b = document.createElement("button"), n = document.createElement("span");
    b.type = "button"; b.className = "fn-row country-row"; b.dataset.code = r.code;
    b.setAttribute("aria-current", r.code === selected);
    n.textContent = fmt(r.count);
    const title = document.createElement("span"); title.className = "fn-n"; title.textContent = r.name;
    n.className = "fn-sz"; b.append(title, n); b.onclick = () => select(r.code, true);
    list.append(b);
    if (active === r.code) b.focus({ preventScroll: true });
  }
  if (!list.children.length) list.textContent = query ? "No matching countries." : "No observations to display.";
  list.scrollTop = scroll;
}
function listLabels() {
  const box = $("labels"), active = document.activeElement?.dataset.label, scroll = box.scrollTop;
  box.replaceChildren();
  const pairs = Object.entries(labels).sort((a,b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  for (const [label, count] of pairs) {
    const b = document.createElement("button"), n = document.createElement("span");
    b.type = "button"; b.className = "fn-row"; b.dataset.label = label;
    b.setAttribute("aria-pressed", filter === label); b.setAttribute("aria-current", filter === label);
    n.className = "fn-sz"; n.textContent = fmt(count);
    const title = document.createElement("span"); title.className = "fn-n"; title.textContent = label;
    b.title = label; b.append(title, n);
    b.onclick = () => {
      filter = filter === label ? "" : label; selected = ""; filtered = null;
      if (layer === "sinkholes") refresh(); else render();
    };
    box.append(b);
    if (active === label) b.focus({ preventScroll: true });
  }
  box.scrollTop = scroll;
}
function render() {
  rows = []; labels = {};
  let timing = "", hasData = false, view = snapshot;
  if (layer === "sinkholes") {
    labels = snapshot?.tags || {};
    view = filter ? filtered : snapshot;
    if (view?.countries) {
      hasData = true;
      rows = view.countries.map(x => ({ code: x.country, count: x.count, leader: x.leader, leaderCount: x.leaderCount }));
      timing = "Observation day " + view.day + " UTC · Source checked hourly.";
      const publisher = new URL(sources.sinkholes.link);
      publisher.searchParams.set("date_range", "other_value");
      publisher.searchParams.set("day", view.day);
      if (filter) publisher.searchParams.set("tag", filter);
      $("source-link").href = publisher.href;
    }
  } else {
    const groups = new Map(), latest = new Map(), reports = new Map();
    const add = (code, label, count) => {
      if (!groups.has(code)) groups.set(code, new Map());
      const perCountry = groups.get(code);
      perCountry.set(label, (perCountry.get(label) || 0) + count);
    };
    if (layer === "controllers" && snapshot?.controllers) {
      hasData = true;
      for (const row of snapshot.controllers) {
        add(row.country, row.family, row.count);
        if ((!filter || filter === row.family) && row.day && (latest.get(row.country) || "") < row.day)
          latest.set(row.country, row.day);
      }
      const lastDay = [...latest.values()].sort().at(-1);
      timing = "Source checked hourly." + (lastDay ? " Latest observation " + lastDay + " UTC." : " No dated observations.");
      view = { ...snapshot, day: lastDay };
    }
    if (layer === "claims" && snapshot?.claims) {
      hasData = true;
      for (const claim of snapshot.claims) {
        add(claim.country, claim.group, 1);
        if (!latest.has(claim.country) && (!filter || claim.group === filter)) {
          latest.set(claim.country, claim.observed); reports.set(claim.country, claim.id);
        }
      }
      timing = "Feed checked every 2 minutes." + (snapshot.claims[0] ? " Latest discovery " + utc(snapshot.claims[0].observed) + "." : "");
    }
    if (layer === "sensor" && snapshot?.groups) {
      hasData = true;
      for (const [code, tags] of Object.entries(snapshot.groups))
        for (const [tag, count] of Object.entries(tags)) add(code, tag, count);
      timing = "Updates every 2 seconds." + (snapshot.latest ? " Latest detection " + utc(snapshot.latest) + "." : " No recent detections.");
      if (snapshot.invalid) timing += " Skipped malformed records: " + snapshot.invalid + ".";
      if (snapshot.bounded) timing += " The log exceeded the 2 MiB window.";
    }
    const totals = new Map();
    for (const [code, tags] of groups) {
      for (const [tag, count] of tags) totals.set(tag, (totals.get(tag) || 0) + count);
      const count = filter ? (tags.get(filter) || 0) : [...tags.values()].reduce((a,b) => a + b, 0);
      if (count) {
        const details = (filter ? [[filter,count]] : [...tags].sort((a,b) => b[1] - a[1])).map(([k,n]) => k + " (" + n + ")").join(", ");
        rows.push({ code, count, reportId: reports.get(code), detail: details + "." + (latest.has(code) ? (layer === "controllers" ? " Last observed " + latest.get(code) : " Latest discovery " + utc(latest.get(code))) + "." : "") });
      }
    }
    labels = Object.fromEntries(totals);
  }
  rows = rows.filter(r => r.count > 0).map(r => ({ ...r, name: nameOf(r.code), coords: centres[r.code] }))
    .sort((a,b) => b.count - a.count || a.name.localeCompare(b.name));
  if (!rows.some(r => r.code === selected)) selected = "";
  if (filter) $("metric-label").textContent = sources[layer].unit + " · " + filter;
  else $("metric-label").textContent = sources[layer].unit;
  $("metric").textContent = hasData ? fmt(rows.reduce((s,r) => s+r.count, 0)) : "—";
  $("country-count").textContent = hasData ? fmt(rows.length) : "—";
  if (view?.fetched) timing += " Retrieved " + utc(view.fetched) + ".";
  if (issue || view?.state === "cached") status(hasData ? "Cached · refresh failed" : "Feed unavailable", "cached");
  else if (view?.state === "unconfigured") {
    status("Sensor disconnected", "unconfigured");
    timing = "Set REPX_SENSOR_LOG to a Suricata eve.json or sensor JSONL file when starting the server.";
  } else if (view?.state === "unavailable") status("Feed unavailable", "unavailable");
  else if (hasData) {
    const observed = view.day ? view.day + "T00:00:00Z" : view.claims?.[0]?.observed;
    const old = observed && Date.now() - Date.parse(observed) > 3 * 86400000;
    status(old ? "Historical observations" : layer === "sensor" ? "Sensor connected" : layer === "claims" ? "Monitoring feed" : layer === "controllers" ? "Controller reports" : "Daily observations", old ? "cached" : "ready");
  } else status(loading ? "Connecting" : "Awaiting data", "pending");
  if (issue) timing += " " + issue;
  else if (view?.state === "unavailable") timing += layer === "sensor" ? " The server cannot read the configured log." : " Publisher data is unavailable. Retrying automatically.";
  $("timing").textContent = timing.trim();
  const unplaced = rows.filter(r => !r.coords).reduce((n,r) => n+r.count, 0);
  $("legend").textContent = "Marker size shows count" + (unplaced ? " · " + fmt(unplaced) + " unplaced" : "");
  globe.setMarkers(rows.filter(r => r.coords)); listCountries(); listLabels(); select(selected, false);
}
function utc(value) { return new Date(value).toISOString().slice(0,19).replace("T"," ") + " UTC"; }
async function get(key, signal) {
  const res = await fetch("/api/atlas/" + (key.startsWith("tag/") ? "tag/" + encodeURIComponent(key.slice(4)) : key), { cache: "no-store", signal });
  if (!res.ok) throw new Error("HTTP " + res.status);
  const value = await res.json();
  cached.set(key, value); return value;
}
async function refresh() {
  controller?.abort(); clearTimeout(timer);
  const request = new AbortController(); controller = request;
  const key = layer, tag = filter;
  loading = true; issue = ""; snapshot = cached.get(key); filtered = tag ? cached.get("tag/" + tag) : null; render();
  try {
    const base = await get(key, request.signal);
    if (request.signal.aborted) return;
    snapshot = base;
    if (key === "sinkholes" && tag) {
      if (base.tags && Object.hasOwn(base.tags, tag)) {
        const detail = await get("tag/" + tag, request.signal);
        if (request.signal.aborted) return;
        filtered = detail.day === base.day ? detail : { state: "unavailable" };
      } else { filter = ""; filtered = null; }
    }
  } catch {
    if (request.signal.aborted) return;
    issue = "Feed request failed. Use repx serve or site/serve.py and check the connection.";
  } finally {
    if (!request.signal.aborted) {
      loading = false; render();
      timer = setTimeout(() => { if (!document.hidden) refresh(); }, sources[layer].interval);
    }
  }
}
for (const b of document.querySelectorAll("[data-layer]")) b.onclick = () => {
  if (b.dataset.layer === layer) return;
  layer = b.dataset.layer; filter = ""; selected = ""; $("search").value = ""; bindLayer(); refresh();
};
$("search").oninput = listCountries;
for (const mode of ["globe","flat"]) $(mode).onclick = () => {
  globe.flat(mode === "flat");
  for (const other of ["globe","flat"]) {
    $(other).setAttribute("aria-pressed", other === mode);
    $(other).classList.toggle("ghost", other !== mode);
  }
};
$("in").onclick = () => globe.zoom(1.22); $("out").onclick = () => globe.zoom(1/1.22);
$("reset").onclick = () => globe.reset();
document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
document.querySelector('a[href="#atlas"][aria-current]').addEventListener("click", e => {
  e.preventDefault(); showWindow("atlas");
});
try { const res = await fetch("centres.json"); if (res.ok) centres = await res.json(); } catch { /* Counts still work without coordinates. */ }
bindLayer(); refresh();

// Copied from internal/web/index.html; unraid/tests/js_test.js fails when that file changes.
// Wrapped so nothing here replaces the webGui's own globals (its $ is jQuery).
(() => {
"use strict";
const root = document.getElementById("pq");
const $ = (id) => document.getElementById("pq-" + id);   // prefixed: the webGui owns the page
const api = (op, data, signal) => fetch("/plugins/pqcheck/api.php?op=" + op, data === undefined
  ? { cache: "no-store", signal }
  : { method: "POST", signal, body: new URLSearchParams({ csrf_token: root.dataset.csrf, body: JSON.stringify(data) }) });

const LABEL = { "PQ":"PQ", "PQ-NONSTD":"PQ (non-NIST)", "PQ-DRAFT":"PQ (draft)", "CLASSICAL":"Classical", "UNKNOWN":"Unknown", "ERROR":"Error" };
const COLOR = { "PQ":"var(--yes)", "PQ-NONSTD":"var(--accent)", "PQ-DRAFT":"var(--warn)", "CLASSICAL":"var(--no)", "UNKNOWN":"var(--warn)", "ERROR":"var(--dim)" };
const RANK = { "CLASSICAL":0, "PQ-DRAFT":1, "UNKNOWN":2, "ERROR":3, "PQ-NONSTD":4, "PQ":5 };

function icon(st) {
  const c = { "PQ":"#17bf0b", "PQ-NONSTD":"#0099ff", "PQ-DRAFT":"#ff8c2f", "CLASSICAL":"#e22828", "UNKNOWN":"#ff8c2f", "ERROR":"#808080" }[st] || "#808080";
  if (st === "PQ") return `<svg viewBox="0 0 20 20"><circle cx="10" cy="10" r="9" fill="${c}"/><path d="M5.8 10.2l2.8 2.8 5.6-5.8" fill="none" stroke="#161616" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"/></svg>`;
  if (st === "PQ-NONSTD") return `<svg viewBox="0 0 20 20"><circle cx="10" cy="10" r="8.2" fill="none" stroke="${c}" stroke-width="1.8"/><path d="M10 1.8a8.2 8.2 0 0 1 0 16.4z" fill="${c}"/></svg>`;
  if (st === "CLASSICAL") return `<svg viewBox="0 0 20 20"><circle cx="10" cy="10" r="9" fill="${c}"/><path d="M6.6 6.6l6.8 6.8M13.4 6.6l-6.8 6.8" stroke="#161616" stroke-width="2.3" stroke-linecap="round"/></svg>`;
  if (st === "ERROR") return `<svg viewBox="0 0 20 20"><circle cx="10" cy="10" r="8.2" fill="none" stroke="${c}" stroke-width="1.8"/><path d="M10 5.5v5.5" stroke="${c}" stroke-width="2.2" stroke-linecap="round"/><circle cx="10" cy="14.2" r="1.3" fill="${c}"/></svg>`;
  return `<svg viewBox="0 0 20 20"><path d="M10 2l8.5 15h-17z" fill="${c}"/><path d="M10 7.5v4.3" stroke="#161616" stroke-width="2" stroke-linecap="round"/><circle cx="10" cy="14.4" r="1.2" fill="#161616"/></svg>`;
}
root.querySelectorAll("[data-pq]").forEach(el => el.innerHTML = icon(el.dataset.pq));   // our own attribute: the webGui styles the "icon" one

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, c => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;" }[c]));

let results = [];          // finished, non-closed results
let view = 0;              // changes when the table starts showing a different scan
let wanted = 0;            // the latest saved scan asked for
let fixes = [], notes = [];
let filter = "all", query = "", fixSel = null;
let sortKey = "host", sortDir = 1;
let openKey = null;
let controller = null;
let meta = {};
let scanDone = false;      // a scan has completed (so "nothing found" is a real answer)

function key(r) { return r.target; }
function shortTarget(r) { return (r.host.includes(":") ? `[${r.host}]` : r.host) + ":" + r.port; }
function displayName(n) { return (n || "").replace(/\.(localdomain|localhost)$/i, ""); }
function kexText(r) { return r.negotiated ? r.negotiated.name : (r.software === "TLS 1.2 only" ? "TLS 1.2 only" : "–"); }
function prettySoftware(sw) {
  if (!sw || sw === "TLS 1.2 only") return "";
  const [name, ...rest] = sw.split(" ");
  const i = name.indexOf("_");
  if (i < 0) return sw;
  let prod = name.slice(0, i); const ver = name.slice(i + 1);
  if (prod.toLowerCase() === "dropbear") prod = "Dropbear";
  return prod + " " + ver + (rest.length ? " · " + rest.join(" ") : "");
}
function detailText(r) {
  if (r.error) return r.error;
  const p = [];
  const sw = prettySoftware(r.software); if (sw) p.push(sw);
  if (r.certificate) p.push("cert " + r.certificate.name);
  return p.join(" · ");
}
function ipKey(h) {
  const m = h.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  return m ? "0" + m.slice(1).map(x => x.padStart(3, "0")).join(".") : "1" + h.toLowerCase();
}
function cmp(a, b) {
  let x, y;
  switch (sortKey) {
    case "status": x = RANK[a.status] ?? 9; y = RANK[b.status] ?? 9; break;
    case "svc": x = a.protocol + String(a.port).padStart(5, "0"); y = b.protocol + String(b.port).padStart(5, "0"); break;
    case "kex": x = kexText(a); y = kexText(b); break;
    case "details": x = detailText(a); y = detailText(b); break;
    default: x = ipKey(a.host); y = ipKey(b.host);
  }
  if (x < y) return -sortDir; if (x > y) return sortDir;
  const ha = ipKey(a.host), hb = ipKey(b.host);
  if (ha !== hb) return ha < hb ? -1 : 1;
  return a.protocol === b.protocol ? a.port - b.port : (a.protocol < b.protocol ? -1 : 1);
}

function visible(r) {
  if (filter !== "all" && r.status !== filter) return false;
  if (fixSel && !fixSel.targets.includes(shortTarget(r))) return false;
  if (query) {
    const hay = [r.host, r.hostname, r.software, kexText(r), detailText(r), r.protocol + " " + r.port].join(" ").toLowerCase();
    if (!hay.includes(query)) return false;
  }
  return true;
}

function render(flashKey) {
  const rows = results.filter(visible).sort(cmp);
  const tb = $("rows");
  let html = "";
  for (const r of rows) {
    const k = key(r);
    const name = displayName(r.hostname);
    html += `<tr class="row${openKey === k ? " open" : ""}${flashKey === k ? " flash" : ""}" data-k="${esc(k)}">
      <td><span class="badge" style="color:${COLOR[r.status]}">${icon(r.status)}${esc(LABEL[r.status] || r.status)}</span></td>
      <td><div class="host">${esc(r.host)}</div>${name && name !== r.host ? `<div class="hostname">${esc(name)}</div>` : ""}</td>
      <td class="svc">${esc(r.protocol)} :${esc(r.port)}</td>
      <td class="kex">${esc(kexText(r))}</td>
      <td class="details${r.error ? " err" : ""}">${esc(detailText(r))}${needsName(r) ? retryHTML(r) : ""}</td></tr>`;
    if (openKey === k) html += `<tr class="more"><td colspan="5">${moreHTML(r)}</td></tr>`;
  }
  tb.innerHTML = html;
  $("table").style.display = results.length ? "" : "none";
  $("empty").style.display = results.length ? "none" : "";
  if (results.length && !rows.length) tb.innerHTML = `<tr><td colspan="5" class="muted" style="padding:28px;text-align:center">Nothing matches this filter.</td></tr>`;

  root.querySelectorAll("th").forEach(th => {
    th.querySelector(".arrow")?.remove();
    if (th.dataset.k === sortKey) th.insertAdjacentHTML("beforeend", `<span class="arrow">${sortDir > 0 ? "▲" : "▼"}</span>`);
  });
  renderCounts();
}

function needsName(r) { return r.protocol === "tls" && /requires a hostname|does not serve the hostname/.test(r.error || ""); }
function retryHTML(r) {
  return `<form class="retry" data-k="${esc(key(r))}"><input placeholder="e.g. app.example.com" spellcheck="false" autocomplete="off"><button class="btn">Try</button></form>`;
}

function moreHTML(r) {
  let h = "";
  if (r.negotiated) h += `<h4>A current client gets</h4><div class="algs"><span class="alg ${esc(r.negotiated.class)}">${esc(r.negotiated.name)}</span></div>`;
  if (r.offered && r.offered.length) h += `<h4>${r.protocol === "ssh" ? "Key exchanges the server offers" : "Key-exchange groups the server accepts"}</h4><div class="algs">${r.offered.map(a => `<span class="alg ${esc(a.class)}">${esc(a.name)}</span>`).join("")}</div>`;
  if (r.host_keys && r.host_keys.length) h += `<h4>Host keys</h4><div class="algs">${r.host_keys.map(a => `<span class="alg ${esc(a.class)}">${esc(a.name)}</span>`).join("")}</div>`;
  const kv = [];
  if (r.software) kv.push(`<b>${r.protocol === "ssh" ? "Server" : "Protocol"}:</b> ${esc(r.software)}`);
  if (r.certificate) kv.push(`<b>Certificate signature:</b> ${esc(r.certificate.name)} (${esc(r.certificate.class)})`);
  if (r.note) kv.push(`<b>Note:</b> ${esc(r.note)}`);
  if (r.error) kv.push(`<b>Error:</b> ${esc(r.error)}`);
  kv.push(`<b>Address:</b> ${esc(r.address)} · <b>checked in</b> ${esc(r.duration)}`);
  h += `<h4>Details</h4><div class="kv">${kv.join("<br>")}</div>`;
  return h;
}

function renderCounts() {
  const c = { all: results.length };
  for (const r of results) c[r.status] = (c[r.status] || 0) + 1;
  for (const k of ["all", "PQ", "PQ-NONSTD", "CLASSICAL", "ERROR"]) $("n-" + k).textContent = c[k] || 0;
  const checked = results.filter(r => r.status !== "ERROR").length;
  const pq = (c["PQ"] || 0) + (c["PQ-NONSTD"] || 0);
  if (!checked && !controller) {
    $("score").innerHTML = `<span style="color:var(--dim)">–</span><small>post-quantum</small>`;
    $("barfill").style.width = "0"; $("bar").classList.remove("has");
    $("counts").innerHTML = results.length ? `<span>${icon("ERROR")}${c["ERROR"]} ${c["ERROR"] > 1 ? "Errors" : "Error"}</span><span class="muted">nothing could be checked yet</span>` : `<span class="muted">${scanDone ? "No services found" : "No results yet"}</span>`;
  }
  if (checked) {
    const pct = Math.floor(pq * 100 / checked);
    $("score").innerHTML = `${pct}%<small>post-quantum</small>`;
    $("barfill").style.width = pct + "%";
    $("bar").classList.add("has");
    $("counts").innerHTML = ["PQ", "PQ-NONSTD", "PQ-DRAFT", "CLASSICAL", "UNKNOWN", "ERROR"].filter(s => c[s])
      .map(s => `<span>${icon(s)}${c[s]} ${esc(s === "ERROR" && c[s] > 1 ? "Errors" : LABEL[s])}</span>`).join("") + `<span class="muted">${pq} of ${checked} services</span>`;
  }
}

function renderFixes() {
  const order = { "CLASSICAL":0, "PQ-DRAFT":1, "UNKNOWN":2, "PQ-NONSTD":3, "ERROR":4 };
  const fx = [...fixes].sort((a, b) => (order[a.status] ?? 9) - (order[b.status] ?? 9));
  if (!fx.length) {
    $("fixes").innerHTML = `<div class="muted" style="font-size:13px">${results.length ? "Nothing to fix. Everything found is post-quantum." : (scanDone ? "No services found." : "Suggestions appear when the scan finishes. Click one to see the services it applies to.")}</div>`;
  } else {
    $("fixes").innerHTML = fx.map((f, i) => `<div class="fix${fixSel && fixSel.advice === f.advice ? " on" : ""}" data-i="${i}">${icon(f.status)}<div><div class="t">${esc(f.advice)}</div><div class="c">${esc(f.targets.length)} service${f.targets.length > 1 ? "s" : ""}</div></div></div>`).join("");
    $("fixes").querySelectorAll(".fix").forEach(el => el.onclick = () => {
      const f = fx[+el.dataset.i];
      fixSel = fixSel && fixSel.advice === f.advice ? null : f;
      showFixFilter(); renderFixes(); render();
    });
  }
  const certNote = results.some(r => r.certificate && r.certificate.class === "classical") ?
    ["RSA/ECDSA certificate signatures are expected: public CAs don't issue ML-DSA certificates yet."] : [];
  $("notes").innerHTML = [...notes, ...certNote].map(n => `<div class="note">${esc(n)}</div>`).join("");
}

function showFixFilter() {
  const el = $("fixfilter");
  if (!fixSel) { el.style.display = "none"; return; }
  el.style.display = "block";
  el.innerHTML = `Showing services for: <b>${esc(fixSel.advice)}</b><button class="btn" style="padding:3px 10px;font-size:12px" id="pq-clearfix">Clear</button>`;
  $("clearfix").onclick = () => { fixSel = null; showFixFilter(); renderFixes(); render(); };
}

// ---------- events ----------
$("toolbar").addEventListener("click", (e) => {
  const b = e.target.closest(".chip"); if (!b) return;
  filter = b.dataset.f;
  root.querySelectorAll(".chip").forEach(c => c.classList.toggle("on", c === b));
  render();
});
$("search").addEventListener("input", (e) => { query = e.target.value.trim().toLowerCase(); render(); });
root.querySelector("thead").addEventListener("click", (e) => {
  const th = e.target.closest("th"); if (!th) return;
  if (sortKey === th.dataset.k) sortDir = -sortDir; else { sortKey = th.dataset.k; sortDir = 1; }
  render();
});
$("rows").addEventListener("click", (e) => {
  if (e.target.closest(".retry")) return;
  const tr = e.target.closest("tr.row"); if (!tr) return;
  openKey = openKey === tr.dataset.k ? null : tr.dataset.k;
  render();
});

$("form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("err").textContent = "";
  results = []; fixes = []; notes = []; fixSel = null; openKey = null; scanDone = false; view++; wanted++;   // also drops a saved scan still loading
  showFixFilter(); renderFixes(); render();
  $("score").innerHTML = `<span style="color:var(--dim)">–</span><small>post-quantum</small>`; $("barfill").style.width = "0"; $("bar").classList.remove("has");
  $("counts").innerHTML = `<span class="muted">Scanning…</span>`;
  $("go").disabled = true; $("cancel").style.display = ""; $("csv").disabled = $("json").disabled = true;
  $("progress").style.display = "block"; $("progtext").style.display = "block";
  setProgress(0, 1, "Starting…");
  controller = new AbortController();
  const started = performance.now();
  let failed = false;
  try {
    const resp = await api("scan", { subnets: $("subnets").value, targets: $("targets").value }, controller.signal);
    if (!resp.ok) {
      const j = await resp.json().catch(() => ({}));
      throw new Error(j.error || ("HTTP " + resp.status));
    }
    const reader = resp.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl); buf = buf.slice(nl + 1);
        if (line.trim()) handle(JSON.parse(line));
      }
    }
  } catch (err) {
    failed = err.name !== "AbortError";
    if (failed) $("err").textContent = err.message.includes("Failed to fetch") ? "Lost the connection to the server." : err.message.replace(/; start it with --allow-public.*$/, ".");  // no such switch here
    else setProgress(1, 1, `Stopped after ${((performance.now() - started) / 1000).toFixed(1)} s. Showing what finished.`);
  } finally {
    $("go").disabled = false; $("cancel").style.display = "none";
    $("csv").disabled = $("json").disabled = !results.length;
    controller = null;
    if (failed && !results.length) {
      // Nothing was scanned: put the page back the way it was before Scan.
      $("progress").style.display = "none"; $("progtext").style.display = "none";
      $("counts").innerHTML = `<span class="muted">No results yet</span>`;
      $("fixes").innerHTML = `<div class="muted" style="font-size:13px">Suggestions appear when the scan finishes. Click one to see the services it applies to.</div>`;
      render();
    } else {
      renderFixes(); render();
    }
  }
});
$("cancel").onclick = () => controller && controller.abort();

// Retry one TLS service with a hostname (reverse proxies like Nginx Proxy
// Manager only answer for the sites they serve).
$("rows").addEventListener("submit", async (e) => {
  const form = e.target.closest(".retry"); if (!form) return;
  e.preventDefault();
  const name = form.querySelector("input").value.trim().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  if (!name) return;
  const old = results.find(r => key(r) === form.dataset.k); if (!old) return;
  const btn = form.querySelector("button"); btn.disabled = true; btn.textContent = "Checking…";
  const asked = view;
  const host = old.host.includes(":") ? `[${old.host}]` : old.host;
  try {
    const resp = await api("scan", { subnets: "", targets: `https://${host}:${old.port}?sni=${encodeURIComponent(name)}`, retry: true });
    if (!resp.ok) { const j = await resp.json().catch(() => ({})); throw new Error(j.error || ("HTTP " + resp.status)); }
    const text = await resp.text();
    if (asked !== view) return;
    for (const line of text.split("\n")) {
      if (!line.trim()) continue;
      const ev = JSON.parse(line);
      if (ev.type === "result") {
        const nr = ev.result;
        nr.hostname = name;
        if (!nr.note) nr.note = `checked as ${name}`;
        results = results.filter(r => key(r) !== form.dataset.k);
        results.push(nr);
        if (openKey === form.dataset.k) openKey = key(nr);
        await refreshFixes();
        render(key(nr));
      }
    }
  } catch (err) {
    $("err").textContent = err.message;
    btn.disabled = false; btn.textContent = "Try";
  }
});

// Recompute the fix list after a retry by asking the server, which owns the advice.
async function refreshFixes() {
  const asked = view;
  try {
    const resp = await api("fixes", results);
    if (resp.ok) { const j = await resp.json(); if (asked !== view) return; fixes = j.fixes || []; notes = j.notes || []; }
  } catch (_) {}
  renderFixes();
}

function setProgress(done, total, text) {
  $("progress").firstElementChild.style.width = (total ? Math.round(done * 100 / total) : 0) + "%";
  $("progtext").textContent = text;
}
function handle(ev) {
  if (ev.type === "start") setProgress(0, ev.total, `Checking ${ev.total} service${ev.total > 1 ? "s" : ""}…`);
  else if (ev.type === "progress") setProgress(ev.done, ev.total, `Checked ${ev.done} of ${ev.total}…`);
  else if (ev.type === "result") {
    results.push(ev.result);
    setProgress(ev.done, ev.total, `Checked ${ev.done} of ${ev.total}… found ${results.length} service${results.length > 1 ? "s" : ""}`);
    render(key(ev.result));
  } else if (ev.type === "done") {
    fixes = ev.fixes || []; notes = ev.notes || []; scanDone = true;
    setProgress(1, 1, `Done in ${(ev.elapsed_ms / 1000).toFixed(1)} s · found ${results.length} service${results.length === 1 ? "" : "s"} across ${ev.total} checks`);
    renderFixes();
  } else if (ev.type === "saved") {
    if (ev.ok) loadHistory();
    else $("histnote").textContent = "This scan was not saved. Is the array started and the history folder available?";
  } else if (ev.error) {
    $("err").textContent = ev.error;
  }
}

// ---------- export ----------
function download(name, type, text) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
const stamp = () => new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-");
$("json").onclick = () => {
  const summary = {}; results.forEach(r => summary[r.status] = (summary[r.status] || 0) + 1);
  download(`pqcheck-${stamp()}.json`, "application/json", JSON.stringify({
    tool: "pqcheck", version: meta.version, rules_version: meta.rules_version, generated: new Date().toISOString(),
    summary, fixes, results: [...results].sort(cmp) }, null, 2));
};
$("csv").onclick = () => {
  const q = (s) => `"${String(s ?? "").replace(/"/g, '""')}"`;
  const head = ["host", "hostname", "protocol", "port", "status", "key_exchange", "software", "certificate", "error"];
  const lines = [head.join(",")].concat([...results].sort(cmp).map(r => [r.host, r.hostname, r.protocol, r.port, r.status,
    r.negotiated ? r.negotiated.name : "", r.software, r.certificate ? r.certificate.name : "", r.error].map(q).join(",")));
  download(`pqcheck-${stamp()}.csv`, "text/csv", lines.join("\n") + "\n");
};

// ---------- history ----------
async function loadHistory(showLatest) {
  const resp = await api("history");
  if (!resp.ok) return;
  const j = await resp.json();
  $("histnote").textContent = !j.enabled ? "History is off."
    : !j.available ? "The history folder is not available. Is the array started?"
    : j.scans.length ? "" : "Finished scans are listed here.";
  $("history").innerHTML = j.scans.map(s => `<div class="fix" data-id="${esc(s.id)}" tabindex="0" role="button"><div>
    <div class="t">${esc(new Date(s.time).toLocaleString())}${s.source === "schedule" ? " · scheduled" : ""}</div>
    ${s.scope ? `<div class="c">${esc(s.scope)}</div>` : ""}
    <div class="c">${s.pct === null ? "–" : esc(s.pct) + "%"} post-quantum · ${esc(s.services)} service${s.services === 1 ? "" : "s"}</div></div></div>`).join("");
  if (showLatest && j.scans.length && !results.length) show(j.scans[0].id);
}
async function show(id) {
  if (controller) return;
  const mine = ++wanted;
  const resp = await api("record&id=" + encodeURIComponent(id));
  if (!resp.ok) return;
  const rec = await resp.json();
  if (controller || mine !== wanted) return;   // a scan or another click got there first
  view++;
  results = rec.results || []; fixes = rec.fixes || []; notes = rec.notes || [];
  scanDone = true; fixSel = null; openKey = null;
  $("progress").style.display = "none"; $("progtext").style.display = "block";
  $("progtext").textContent = "Saved scan from " + new Date(rec.time).toLocaleString();
  $("csv").disabled = $("json").disabled = !results.length;
  showFixFilter(); renderFixes(); render();
}
$("history").addEventListener("click", (e) => { const el = e.target.closest("[data-id]"); if (el) show(el.dataset.id); });
$("history").addEventListener("keydown", (e) => { if (e.key === "Enter") e.target.click(); });

// Leaving also ends a running scan, like any other link would.
$("back").onclick = () => (history.length > 1 ? history.back() : location.assign("/Tools"));

// ---------- start ----------
render(); renderFixes();
(async () => {
  try {
    const resp = await api("info");
    if (!resp.ok) throw new Error("HTTP " + resp.status);
    meta = await resp.json();
    $("ver").textContent = meta.version || "";
    if (meta.subnets && meta.subnets.length && !$("subnets").value) $("subnets").value = meta.subnets[0];
    await loadHistory(true);
  } catch (_) {
    $("err").textContent = "The pqcheck backend did not answer. Reload the page, or reinstall the plugin.";
  }
})();
})();

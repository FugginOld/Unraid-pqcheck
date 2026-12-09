// node unraid/tests/js_test.js
// Renders a hostile saved scan through the page script with a stub DOM, and
// pins the web UI page the script was copied from.
const fs = require("fs"), path = require("path"), assert = require("assert"), crypto = require("crypto");
const repo = path.join(__dirname, "../..");
const read = (f) => fs.readFileSync(path.join(repo, f), "utf8").replace(/\r\n/g, "\n");

const SOURCE_HASH = "c65e4426bbd372f7e868890afe88a690fc4f1db493504fc1fc0041cdda07ed5a";
assert.strictEqual(crypto.createHash("sha256").update(read("internal/web/index.html")).digest("hex"), SOURCE_HASH,
  "internal/web/index.html changed: port the change to pqcheck.js, then update this hash");

// Unraid's default-fonts.css draws a Docker whale in front of every [data-icon].
for (const f of ["pqcheck.js", "PostQuantumCheck.page"])
  assert.ok(!/data-icon|dataset\.icon/.test(read("unraid/source/usr/local/emhttp/plugins/pqcheck/" + f)), f + " uses data-icon");

// Every $("name") must have a matching element, in the page or in markup the script writes.
const page = read("unraid/source/usr/local/emhttp/plugins/pqcheck/PostQuantumCheck.page");
const script = read("unraid/source/usr/local/emhttp/plugins/pqcheck/pqcheck.js");
for (const [, id] of script.matchAll(/\$\("([\w-]+)"\)/g))
  assert.ok((page + script).includes(`id="pq-${id}"`), `$("${id}") has no element with id="pq-${id}"`);

const els = {};
function el(id) {
  return els[id] ||= { id, innerHTML: "", textContent: "", value: "", disabled: false, dataset: { csrf: "t" }, style: {},
    classList: { add() {}, remove() {}, toggle() {} }, firstElementChild: { style: {} }, on: {},
    addEventListener(t, f) { this.on[t] = f; }, querySelector: () => el("sub"),
    querySelectorAll(sel) {   // just enough for the "What to fix" items
      return sel === ".fix" ? (this.items = [...this.innerHTML.matchAll(/data-i="(\d+)"/g)].map((m) => ({ dataset: { i: m[1] } }))) : [];
    } };
}
// null for IDs nothing has declared, as a browser would answer.
const known = (id) => id === "pq" || page.includes(`id="${id}"`) || Object.values(els).some((e) => e.innerHTML.includes(`id="${id}"`));
global.document = { getElementById: (id) => (known(id) ? el(id) : null) };

const X = `"><img src=x onerror=alert(1)>`;
const alg = { name: X, class: X };
const record = { time: "2026-01-01T00:00:00Z", notes: [X], fixes: [{ status: X, advice: X, targets: { length: X, includes: () => true } }],
  results: [{ target: "t", host: X, hostname: X, address: X, protocol: X, port: X, status: X, software: X, duration: X, note: X,
    error: "", negotiated: alg, offered: [alg], host_keys: [alg], certificate: alg }] };
const replies = { info: { version: X, subnets: [X] }, history: { enabled: true, available: true, scans: [{ id: X, time: X, source: X, pct: X, services: X, scope: "scope-" + X }] }, record };
global.fetch = async (url) => ({ ok: true, json: async () => replies[url.match(/op=(\w+)/)[1]] });

new Function(read("unraid/source/usr/local/emhttp/plugins/pqcheck/pqcheck.js"))();

setTimeout(() => {
  // open the row so the detail view renders too
  el("pq-rows").on.click({ target: { closest: (s) => (s === "tr.row" ? { dataset: { k: "t" } } : null) } });
  assert.ok(el("pq-rows").innerHTML.includes("Key-exchange groups"), "detail row rendered");
  assert.ok(el("pq-history").innerHTML.includes("data-id"), "history rendered");
  assert.ok(el("pq-history").innerHTML.includes("scope-&quot;"), "scope shown, escaped");
  assert.ok(el("pq-fixes").innerHTML.includes("service"), "fixes rendered");
  for (const e of Object.values(els)) assert.ok(!e.innerHTML.includes("<img"), "unescaped markup in " + e.id + ": " + e.innerHTML.slice(0, 300));
  // Back: the previous page, or the Tools menu when this tab started here.
  let went = [];
  global.location = { assign: (u) => went.push(u) };
  global.history = { length: 3, back: () => went.push("back") };
  el("pq-back").onclick();
  global.history.length = 1;
  el("pq-back").onclick();
  assert.deepStrictEqual(went, ["back", "/Tools"], "back button");

  // "What to fix": clicking an item filters the table, Clear undoes it.
  record.results.push({ target: "u", host: "10.0.0.9", protocol: "tls", port: 443, status: "CLASSICAL" });
  record.fixes = [{ status: "CLASSICAL", advice: "upgrade it", targets: ["10.0.0.9:443"] }];
  el("pq-history").on.click({ target: { closest: () => ({ dataset: { id: "1" } }) } });
  setTimeout(() => {
    const rows = () => (el("pq-rows").innerHTML.match(/class="row/g) || []).length;
    assert.strictEqual(rows(), 2, "both rows before filtering");
    el("pq-fixes").items[0].onclick();
    assert.strictEqual(rows(), 1, "table filtered to the chosen fix");
    el("pq-clearfix").onclick();
    assert.strictEqual(rows(), 2, "Clear shows everything again");
    assert.strictEqual(el("pq-fixfilter").style.display, "none", "filter bar hidden");

    // "Try" a hostname: one unsaved re-check of that service, replacing its row.
    let sent;
    global.fetch = async (url, o) => {
      if (url.includes("op=fixes")) return { ok: true, json: async () => ({ fixes: [] }) };
      sent = JSON.parse(o.body.get("body"));
      return { ok: true, text: async () => JSON.stringify({ type: "result", result: { target: "v", host: "10.0.0.9", protocol: "tls", port: 443, status: "PQ" } }) + "\n" };
    };
    const form = { dataset: { k: "u" }, querySelector: (s) => (s === "input" ? { value: "https://app.lan/x" } : {}) };
    el("pq-rows").on.submit({ target: { closest: () => form }, preventDefault() {} });
    setTimeout(() => {
      assert.deepStrictEqual(sent, { subnets: "", targets: "https://10.0.0.9:443?sni=app.lan", retry: true });
      assert.ok(el("pq-rows").innerHTML.includes("app.lan") && rows() === 2, "row replaced with the re-check");
      lateReplies().then(() => console.log("js: all passed"));
    }, 50);
  }, 50);
}, 50);

// Replies that arrive after the table has moved on must not change it.
async function lateReplies() {
  const tick = () => new Promise((r) => setTimeout(r, 10));
  const scan = (name) => ({ time: "2026-01-01T00:00:00Z", fixes: [], results: [{ target: name, host: name, protocol: "tls", port: 443, status: "PQ" }] });
  const open = (id) => el("pq-history").on.click({ target: { closest: () => ({ dataset: { id } }) } });
  const held = {};
  global.fetch = (url) => new Promise((done) => {
    const id = (url.match(/id=(\w+)/) || url.match(/op=(\w+)/))[1];
    const line = (name) => JSON.stringify({ type: "result", done: 1, total: 1, result: scan(name).results[0] }) + "\n";
    const chunks = [new TextEncoder().encode(line("fresh"))];   // what a new scan streams
    held[id] = () => done({ ok: true, json: async () => scan(id), text: async () => line("stale-retry"),
      body: { getReader: () => ({ read: async () => (chunks.length ? { value: chunks.shift() } : { done: true }) }) } });
  });
  const shows = () => el("pq-rows").innerHTML;

  open("older"); open("newer");
  held.newer(); await tick(); held.older(); await tick();
  assert.ok(shows().includes("newer") && !shows().includes("older"), "the last click wins");

  const form = { dataset: { k: "newer" }, querySelector: (s) => (s === "input" ? { value: "app.lan" } : {}) };
  el("pq-rows").on.submit({ target: { closest: () => form }, preventDefault() {} });
  open("another"); held.another(); await tick(); held.scan(); await tick(); held.fixes?.(); await tick();
  assert.ok(!shows().includes("stale-retry"), "a late Try stays out of another scan");

  open("slow");
  el("pq-form").on.submit({ preventDefault() {} }); held.scan(); await tick();   // a new scan runs to the end
  held.slow(); await tick();
  assert.ok(shows().includes("fresh") && !shows().includes("slow"), "a late saved scan does not replace a newer one");

  global.fetch = async () => { throw new TypeError("Failed to fetch"); };
  el("pq-err").textContent = "";
  new Function(script)();
  await tick();
  assert.ok(el("pq-err").textContent.includes("did not answer"), "unreachable backend is reported at load");
}

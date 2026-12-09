// node unraid/tests/js_test.js
// Renders a hostile saved scan through the page script with a stub DOM, and
// pins the upstream page the script was copied from.
const fs = require("fs"), path = require("path"), assert = require("assert"), crypto = require("crypto");
const repo = path.join(__dirname, "../..");
const read = (f) => fs.readFileSync(path.join(repo, f), "utf8").replace(/\r\n/g, "\n");

const UPSTREAM = "c65e4426bbd372f7e868890afe88a690fc4f1db493504fc1fc0041cdda07ed5a";
assert.strictEqual(crypto.createHash("sha256").update(read("internal/web/index.html")).digest("hex"), UPSTREAM,
  "internal/web/index.html changed: port the change to pqcheck.js, then update this hash");

// Unraid's default-fonts.css draws a Docker whale in front of every [data-icon].
for (const f of ["pqcheck.js", "PostQuantumCheck.page"])
  assert.ok(!/data-icon|dataset\.icon/.test(read("unraid/source/usr/local/emhttp/plugins/pqcheck/" + f)), f + " uses data-icon");

const els = {};
function el(id) {
  return els[id] ||= { id, innerHTML: "", textContent: "", value: "", disabled: false, dataset: { csrf: "t" }, style: {},
    classList: { add() {}, remove() {}, toggle() {} }, firstElementChild: { style: {} }, on: {},
    addEventListener(t, f) { this.on[t] = f; }, querySelectorAll: () => [], querySelector: () => el("sub") };
}
global.document = { getElementById: el };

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
  console.log("js: all passed");
}, 50);

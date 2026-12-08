// Throwaway mockup builder: upstream index.html markup + JS, Unraid's real theme CSS, fake data.
const fs = require("fs"), path = require("path");
const [repo, cssDir, out] = process.argv.slice(2);
const src = fs.readFileSync(path.join(repo, "internal/web/index.html"), "utf8").replace(/\r\n/g, "\n");
const css = (n) => fs.readFileSync(path.join(cssDir, n + ".css"), "utf8");
const between = (a, b) => { const i = src.indexOf(a), j = src.indexOf(b, i); if (i < 0 || j < 0) throw new Error("missing " + a); return src.slice(i, j); };

// Same markup as the web UI, minus the throwaway-server chrome.
const empty = between('<div class="empty" id="empty">', "</section>").replace(/#5b9dff/g, "#ff8c2f");
const legend = between('<div style="display:grid;gap:10px;font-size:13px">', "</aside>").replace(/<\/div>\s*$/, "");
let js = between('"use strict";', "// ---------- session ----------");
for (const [a, b] of Object.entries({ "#4cc38a": "#17bf0b", "#5b9dff": "#0099ff", "#d9a441": "#ff8c2f", "#e5644d": "#e22828", "#6e6e6e": "#808080" })) js = js.split(a).join(b);

const style = `
#pq { --yes:#17bf0b; --no:#e22828; --warn:#ff8c2f; --accent:#ff8c2f; --dim:var(--alt-text-color); --muted:var(--alt-text-color);
  --mono:ui-monospace,"DejaVu Sans Mono",Menlo,Consolas,monospace; }
#pq * { box-sizing:border-box; }
#pq .muted, #pq .hint, #pq .note, #pq .progtext { color:var(--text-color); opacity:.7; }
#pq div.title { margin:0 0 1rem; }
#pq .scanbar { display:grid; grid-template-columns:320px 1fr auto; gap:2rem; align-items:start; padding:0 10px; }
#pq .field label { display:block; font-weight:bold; margin-bottom:4px; }
#pq .field input, #pq .field textarea { width:100%; font-family:var(--mono); }
#pq .field textarea { height:8rem; border:1px solid var(--textarea-border-color); resize:vertical; max-width:none; }
#pq .hint, #pq .note { font-size:1.15rem; margin-top:6px; }
#pq code { font-family:var(--mono); }
#pq .scanbtn { display:flex; flex-direction:column; padding-top:1rem; }
#pq .scanbtn button { margin:0 0 8px; min-width:120px; }
#pq .err { color:var(--no); margin:8px 10px 0; }
#pq .progress { height:3px; background:var(--table-border-color); margin:1rem 10px 0; display:none; }
#pq .progress > div { height:100%; width:0; background:linear-gradient(90deg,var(--brand-red),var(--brand-orange)); transition:width .2s; }
#pq .progtext { margin:4px 10px 0; display:none; }
#pq .layout { display:grid; grid-template-columns:minmax(0,1fr) 360px; gap:2rem; margin-top:2rem; align-items:start; }
#pq .toolbar { display:flex; flex-wrap:wrap; gap:1.6rem; align-items:center; padding:0 10px 8px; }
#pq button.chip { all:unset; cursor:pointer; font-weight:bold; text-transform:uppercase; letter-spacing:1px; font-size:1.1rem; padding:4px 0; border-bottom:2px solid transparent; opacity:.65; }
#pq button.chip.on { opacity:1; border-bottom-color:var(--brand-orange); }
#pq button.chip:focus-visible { outline:2px solid var(--brand-orange); }
#pq .toolbar .search { margin-left:auto; width:220px; }
#pq .fixfilter { display:none; padding:6px 10px; background:var(--shade-bg-color); }
#pq .fixfilter button { margin:0 0 0 1rem; }
#pq th { text-align:left; font-weight:normal; font-size:1.1rem; text-transform:uppercase; letter-spacing:1px; line-height:2.8rem; padding:0 8px; background:var(--table-header-background-color); border-bottom:1px solid var(--table-border-color); cursor:pointer; white-space:nowrap; user-select:none; }
#pq th .arrow { color:var(--brand-orange); margin-left:4px; }
#pq table.unraid tbody td { white-space:normal; height:3.4rem; line-height:1.5; padding:4px 8px; }
#pq tr.row { cursor:pointer; }
#pq tr.flash td { animation:pqflash 1.2s ease-out; }
@keyframes pqflash { from { background:rgba(255,140,47,.25); } }
#pq .badge { display:inline-flex; align-items:center; gap:6px; font-weight:bold; white-space:nowrap; }
#pq td .badge { color:var(--text-color) !important; }
#pq .badge svg, #pq .fix svg { width:15px; height:15px; flex:none; }
#pq .host, #pq .svc, #pq .kex { font-family:var(--mono); font-size:1.2rem; }
#pq .hostname { opacity:.6; font-size:1.15rem; }
#pq .details.err { color:var(--text-color); margin:0; font-style:italic; }
#pq tr.more td { padding:10px 18px 14px 40px; background:var(--shade-bg-color); }
#pq .more h4 { margin:8px 0 4px; font-size:1.1rem; text-transform:uppercase; letter-spacing:1px; }
#pq .algs { display:flex; flex-wrap:wrap; gap:6px; }
#pq .alg { font-family:var(--mono); font-size:1.15rem; padding:1px 8px; border:1px solid var(--border-color); border-radius:3px; }
#pq .alg.pq-nist { border-color:var(--yes); } #pq .alg.pq { border-color:#0099ff; } #pq .alg.pq-draft { border-color:var(--warn); }
#pq .retry { display:flex; gap:8px; margin-top:4px; align-items:center; font-style:normal; }
#pq .retry input { width:260px; font-family:var(--mono); color:var(--text-color); background:transparent; border:0; border-bottom:1px solid var(--input-border-color); }
.Theme--sidebar #menu .nav-item a { font-size:1rem; letter-spacing:0; padding:0 4px; text-transform:none; }
#pq .retry button { margin:0; }
#pq .empty { padding:48px 24px; text-align:center; }
#pq .empty svg { width:48px; height:48px; }
#pq .side .block { padding:0 10px; margin-bottom:2rem; }
#pq .side div.title { margin:0 -10px 1rem; }
#pq .score { font-size:3.8rem; font-weight:bold; line-height:1; }
#pq .score small { font-size:1.3rem; font-weight:normal; margin-left:8px; }
#pq .bar { height:8px; background:var(--usage-disk-background-color); margin:10px 0; }
#pq .bar.has { background:var(--no); }
#pq .bar > div { height:100%; width:0; background:var(--yes); transition:width .4s; }
#pq .counts { display:flex; flex-wrap:wrap; gap:6px 14px; }
#pq .counts span { display:inline-flex; gap:5px; align-items:center; }
#pq .counts svg { width:13px; height:13px; }
#pq .fix { display:flex; gap:8px; padding:8px 6px; cursor:pointer; border-bottom:1px solid var(--table-border-color); border-left:3px solid transparent; }
#pq .fix:hover { background:var(--hover-table-row-background-color); }
#pq .fix.on { border-left-color:var(--brand-orange); background:var(--shade-bg-color); }
#pq .fix .c { opacity:.6; font-size:1.15rem; }
#pq .exports { display:flex; } #pq .exports button { margin-top:0; }
@media (max-width:1100px) { #pq .layout, #pq .scanbar { grid-template-columns:1fr; } }
`;

const title = (icon, text, right = "") => `<div class="title"><span class="left"><b>${icon} ${text}</b></span>${right}</div>`;

const page = `
<div id="pq">
  ${title("&#128274;", "Post-Quantum Check", '<span class="muted" id="ver"></span>')}
  <form class="scanbar" id="form">
    <div class="field"><label for="subnets">Subnet to sweep:</label>
      <input type="text" id="subnets" placeholder="192.168.1.0/24" autocomplete="off" spellcheck="false">
      <div class="hint">Checks SSH (22) and HTTPS (443) on every address. Separate several with commas.</div></div>
    <div class="field"><label for="targets">Extra targets (optional, one per line):</label>
      <textarea id="targets" spellcheck="false" placeholder="https://proxmox.lan:8006&#10;ssh://nas.lan:2222&#10;https://10.0.0.5?sni=truenas.lan"></textarea>
      <div class="hint">Using <b>Tailscale</b> or <b>NetBird</b>? Paste the output of <code>tailscale status</code> or <code>netbird status -d</code> here and pqcheck checks every device on your mesh.</div></div>
    <div class="scanbtn"><button id="go" type="submit">Scan</button><button id="cancel" type="button" style="display:none">Stop</button></div>
  </form>
  <div class="err" id="err"></div>
  <div class="progress" id="progress"><div></div></div>
  <div class="progtext" id="progtext"></div>
  <div class="layout">
    <section>
      ${title("&#9776;", "Results")}
      <div class="toolbar" id="toolbar">
        <button class="chip on" data-f="all">All <span id="n-all">0</span></button>
        <button class="chip" data-f="PQ">PQ <span id="n-PQ">0</span></button>
        <button class="chip" data-f="PQ-NONSTD">PQ (non-NIST) <span id="n-PQ-NONSTD">0</span></button>
        <button class="chip" data-f="CLASSICAL">Classical <span id="n-CLASSICAL">0</span></button>
        <button class="chip" data-f="ERROR">Errors <span id="n-ERROR">0</span></button>
        <input type="text" class="search" id="search" placeholder="Filter hosts, software…" spellcheck="false">
      </div>
      <div class="fixfilter" id="fixfilter"></div>
      <table class="unraid" id="table" style="display:none"><thead><tr>
        <th data-k="status">Result</th><th data-k="host">Host</th><th data-k="svc">Service</th><th data-k="kex">Key exchange</th><th data-k="details">Details</th>
      </tr></thead><tbody id="rows"></tbody></table>
      ${empty}
    </section>
    <aside class="side">
      <div class="block">${title("&#9673;", "Score")}
        <div class="score" id="score">–<small>post-quantum</small></div>
        <div class="bar" id="bar"><div id="barfill"></div></div>
        <div class="counts" id="counts">No results yet</div></div>
      <div class="block">${title("&#128295;", "What to fix")}<div id="fixes"></div><div id="notes"></div></div>
      <div class="block">${title("&#11015;", "Export")}
        <div class="exports"><button id="csv" type="button" disabled>CSV</button><button id="json" type="button" disabled>JSON</button></div>
        <div class="note">Results are not saved. Export before you leave this page.</div></div>
      <div class="block">${title("&#9432;", "What the results mean")}${legend}</div>
    </aside>
  </div>
</div>`;

// Fake backend so the real page script runs unchanged.
const stub = `
const ML="ML-KEM needs OpenSSL 3.5+, BoringSSL/AWS-LC, or Go 1.24+ (recent Caddy/Traefik).";
const R=(host,hostname,protocol,port,status,kex,cls,software,cert,error)=>({target:protocol+"://"+host+":"+port,host,hostname,address:host+":"+port,protocol,port,status,duration:"42ms",software,error,
  negotiated:kex?{name:kex,class:cls}:null, offered:kex?[{name:kex,class:cls},{name:protocol==="ssh"?"curve25519-sha256":"x25519",class:"classical"}]:[], certificate:cert?{name:cert,class:"classical"}:null});
const DEMO=[
 R("192.168.1.10","tower.lan","ssh",22,"PQ","mlkem768x25519-sha256","pq-nist","OpenSSH_10.0"),
 R("192.168.1.10","tower.lan","tls",443,"CLASSICAL","x25519","classical","TLS 1.3","SHA256-RSA"),
 R("192.168.1.20","truenas.lan","ssh",22,"PQ-NONSTD","sntrup761x25519-sha512@openssh.com","pq","OpenSSH_9.2p1 Debian-2+deb12u5"),
 R("192.168.1.20","truenas.lan","tls",443,"CLASSICAL","x25519","classical","TLS 1.3","SHA256-RSA"),
 R("192.168.1.31","jellyfin.lan","tls",443,"PQ","X25519MLKEM768","pq-nist","TLS 1.3","ECDSA-SHA256"),
 R("192.168.1.32","immich.lan","tls",443,"PQ","X25519MLKEM768","pq-nist","TLS 1.3","ECDSA-SHA256"),
 R("192.168.1.40","npm.lan","tls",443,"ERROR","","","","","server requires a hostname")];
const FIX=[{status:"CLASSICAL",advice:"No ML-KEM. The server or proxy needs OpenSSL 3.5+, BoringSSL/AWS-LC, or Go 1.24+ (recent Caddy/Traefik).",targets:["192.168.1.10:443","192.168.1.20:443"]},
 {status:"PQ-NONSTD",advice:"Post-quantum via sntrup761, which is fine against harvest-now-decrypt-later. NIST ML-KEM needs OpenSSH 9.9+.",targets:["192.168.1.20:22"]}];
const instant=location.hash.includes("instant");
window.fetch=async(url,o)=>{
  if(url==="/api/fixes") return new Response(JSON.stringify({fixes:FIX}));
  const retry=JSON.parse(o.body).targets.includes("?sni=");
  const evs=retry?[{type:"result",result:R("192.168.1.40","","tls",443,"PQ","X25519MLKEM768","pq-nist","TLS 1.3","ECDSA-SHA256")}]
    :[{type:"start",total:508},...DEMO.map((result,i)=>({type:"result",result,done:(i+1)*70,total:508})),{type:"done",total:508,fixes:FIX,elapsed_ms:3400}];
  const enc=new TextEncoder();
  return new Response(new ReadableStream({async start(c){for(const e of evs){if(!instant)await new Promise(r=>setTimeout(r,250));c.enqueue(enc.encode(JSON.stringify(e)+"\\n"));}c.close();}}));
};`;

const boot = `
$("ver").textContent="v0.3.5"; $("subnets").value="192.168.1.0/24"; meta={version:"v0.3.5"};
render(); renderFixes();
const themeSel=document.getElementById("mk-theme");
function setTheme(t){ for(const n of ["black","white","gray","azure"]) document.getElementById("t-"+n).media = n===t?"all":"not all";
  document.body.classList.toggle("Theme--sidebar", t==="gray"||t==="azure"); themeSel.value=t; }
themeSel.onchange=()=>setTheme(themeSel.value);
setTheme((location.hash.match(/black|white|gray|azure/)||["black"])[0]);
document.getElementById("mk-empty").onclick=()=>{ location.hash="empty-"+themeSel.value; location.reload(); };
if(!location.hash.includes("empty")) $("form").requestSubmit();`;

const nav = ["Dashboard", "Main", "Shares", "Users", "Settings", "Plugins", "Docker", "VMs", "Apps", "Tools"]
  .map((n) => `<div class="nav-item${n === "Tools" ? " active" : ""}"><a>${n}</a></div>`).join("");

fs.writeFileSync(out, `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MOCKUP - pqcheck as an Unraid page</title>
<style>${css("default-color-palette")}</style>
${["black", "white", "gray", "azure"].map((t) => `<style id="t-${t}" media="${t === "black" ? "all" : "not all"}">${css(t)}</style>`).join("\n")}
<style>${css("default-base")}</style>
<style>html,body{font-family:"Clear Sans",clear-sans,"Segoe UI",Arial,sans-serif}${style}
#mk{position:fixed;right:12px;bottom:12px;z-index:200;background:#ffd324;color:#000;padding:8px 12px;border-radius:6px;display:flex;gap:10px;align-items:center;font-weight:bold}
#mk button{all:unset;cursor:pointer;text-decoration:underline}</style></head>
<body>
<div id="header"><div class="logo" style="font:bold 2.6rem/1 Arial;letter-spacing:4px;color:var(--brand-orange)">UNRAID</div><div style="padding-right:1.6rem;color:var(--header-text-color)">Tower &bull; 192.168.1.10</div></div>
<div id="menu"><div class="nav-tile">${nav}</div><div class="nav-tile right"></div></div>
<div id="displaybox">${page}</div>
<div id="mk">MOCKUP &middot; fake data <select id="mk-theme"><option>black</option><option>white</option><option>gray</option><option>azure</option></select><button id="mk-empty" type="button">first-visit view</button></div>
<script>${stub}</script>
<script>${js}${boot}</script>
</body></html>`);

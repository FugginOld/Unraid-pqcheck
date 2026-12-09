// Package web serves pqcheck's browser UI. It is meant to run briefly on a
// LAN host: one random access token per run, an idle shutdown, one scan at a
// time, and subnet sweeps limited to private address ranges by default.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FugginOld/Unraid-pqcheck/internal/probe"
	"github.com/FugginOld/Unraid-pqcheck/internal/report"
	"github.com/FugginOld/Unraid-pqcheck/internal/rules"
	"github.com/FugginOld/Unraid-pqcheck/internal/scan"
	"github.com/FugginOld/Unraid-pqcheck/internal/target"
)

//go:embed index.html
var indexHTML []byte

const cookieName = "pqcheck_session"

// Options configure the server.
type Options struct {
	Token       string        // access token; random if empty
	Idle        time.Duration // shut down after this long with no requests; 0 = never
	AllowPublic bool          // allow subnet sweeps of public address ranges
	Scan        scan.Options
	Version     string
	Rules       *rules.Rules
}

// Server is the web UI.
type Server struct {
	opt      Options
	token    string
	last     atomic.Int64 // unix nanos of last request
	scanning atomic.Bool
	failures atomic.Int64
	quit     chan string
	quitOnce sync.Once
}

// New creates a server, generating a token if none is set.
func New(opt Options) (*Server, error) {
	tok := opt.Token
	if tok == "" {
		var err error
		if tok, err = newCode(); err != nil {
			return nil, err
		}
	}
	s := &Server{opt: opt, token: tok, quit: make(chan string, 1)}
	s.touch()
	return s, nil
}

// Token is the access token for this run.
func (s *Server) Token() string { return s.token }

// codeAlphabet leaves out look-alikes (0/O, 1/I/L, U/V) so a code read off a
// screen can be typed back without mistakes.
const codeAlphabet = "ABCDEFGHJKMNPQRSTWXYZ23456789"

// newCode makes a 10-character access code shown as XXXXX-XXXXX (about 48
// bits), short enough to type by hand when a terminal mangles the link.
func newCode() (string, error) {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	out := make([]byte, 0, 11)
	for i, v := range b {
		if i == 5 {
			out = append(out, '-')
		}
		out = append(out, codeAlphabet[int(v)%len(codeAlphabet)])
	}
	return string(out), nil
}

// normalize makes codes compare the way people type them: any case, with or
// without the dash or spaces.
func normalize(code string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "", "\t", "").Replace(strings.TrimSpace(code)))
}

func (s *Server) touch() { s.last.Store(time.Now().UnixNano()) }

func (s *Server) stop(reason string) {
	s.quitOnce.Do(func() { s.quit <- reason })
}

// Serve runs until ctx ends, the idle timeout passes, or the page's Shut down
// button is pressed. It returns why it stopped.
func (s *Server) Serve(ctx context.Context, ln net.Listener) (string, error) {
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()

	var tick <-chan time.Time
	if s.opt.Idle > 0 {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		tick = t.C
	}
	reason := ""
loop:
	for {
		select {
		case <-ctx.Done():
			reason = "stopped"
			break loop
		case reason = <-s.quit:
			break loop
		case err := <-errc:
			return "", err
		case <-tick:
			idle := time.Since(time.Unix(0, s.last.Load()))
			if idle >= s.opt.Idle && !s.scanning.Load() {
				reason = fmt.Sprintf("no activity for %s", s.opt.Idle)
				break loop
			}
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	return reason, nil
}

// Handler is the HTTP handler (exported for tests).
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.page)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("GET /api/info", s.auth(s.info))
	mux.HandleFunc("POST /api/scan", s.auth(s.scan))
	mux.HandleFunc("POST /api/quit", s.auth(s.quitHandler))
	mux.HandleFunc("POST /api/fixes", s.auth(s.fixes))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.touch()
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) validToken(v string) bool {
	v = normalize(v)
	return v != "" && subtle.ConstantTimeCompare([]byte(v), []byte(normalize(s.token))) == 1
}

// checkCode validates a typed or linked code, slowing down repeated misses
// so the code can't be guessed by brute force.
func (s *Server) checkCode(v string) bool {
	if s.validToken(v) {
		return true
	}
	n := s.failures.Add(1)
	if n > 5 {
		time.Sleep(min(time.Duration(n-5)*250*time.Millisecond, 5*time.Second))
	}
	return false
}

func (s *Server) signIn(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: normalize(s.token), Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// login handles the access-code form on the sign-in page.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		loginPage(w, "")
		return
	}
	if !s.checkCode(r.PostForm.Get("code")) {
		loginPage(w, "That code doesn't match. Check the code printed in your terminal.")
		return
	}
	s.signIn(w, r)
}

func (s *Server) authed(r *http.Request) bool {
	c, err := r.Cookie(cookieName)
	return err == nil && s.validToken(c.Value)
}

func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	if t := r.URL.Query().Get("t"); t != "" {
		if !s.checkCode(t) {
			loginPage(w, "That link's code doesn't match this session. Enter the code printed in your terminal.")
			return
		}
		// Swap the code in the URL for a cookie so it doesn't sit in history.
		s.signIn(w, r)
		return
	}
	if !s.authed(r) {
		loginPage(w, "")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
	_, _ = w.Write(indexHTML)
}

func loginPage(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusUnauthorized)
	errHTML := ""
	if msg != "" {
		errHTML = `<p class="err">` + html.EscapeString(msg) + `</p>`
	}
	io.WriteString(w, `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>pqcheck</title>
<style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#161616;color:#fff;font:15px/1.5 Inter,system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif}
.box{background:#1f1f1f;border:1px solid #353535;border-radius:18px;padding:34px 36px;width:420px}
h1{margin:0 0 6px;font-size:22px}p{margin:0 0 18px;color:#9b9b9b}
input{width:100%;box-sizing:border-box;background:#141414;border:1px solid #474747;border-radius:10px;padding:12px 14px;color:#fff;font:600 20px ui-monospace,"DejaVu Sans Mono",Menlo,Consolas,monospace;letter-spacing:.12em;text-transform:uppercase;outline:none}
input:focus{border-color:#5b9dff}
button{margin-top:14px;width:100%;background:#5b9dff;border:0;border-radius:10px;padding:12px;font-weight:700;font-size:16px;font-family:inherit;color:#0b1220;cursor:pointer}
.err{color:#e5644d;margin:12px 0 0}
</style></head><body><form class="box" method="post" action="/login">
<h1>pqcheck</h1><p>Enter the access code printed in your terminal when pqcheck started.</p>
<input name="code" placeholder="XXXXX-XXXXX" autocomplete="off" autocapitalize="characters" spellcheck="false" autofocus>`+errHTML+`
<button type="submit">Open pqcheck</button></form></body></html>`)
}

// auth requires the session cookie, plus a custom header on POSTs so other
// sites can't submit forms here.
func (s *Server) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.authed(r) {
			httpError(w, http.StatusUnauthorized, "not signed in: open the link from your terminal")
			return
		}
		if r.Method == http.MethodPost && r.Header.Get("X-PQCheck") != "1" {
			httpError(w, http.StatusForbidden, "missing request header")
			return
		}
		h(w, r)
	}
}

func httpError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (s *Server) info(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"version":       s.opt.Version,
		"rules_version": s.opt.Rules.Version,
		"idle_seconds":  int(s.opt.Idle.Seconds()),
		"subnets":       LocalSubnets(),
		"allow_public":  s.opt.AllowPublic,
		"max_hosts":     target.MaxScanHosts,
	})
}

func (s *Server) quitHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, `{"ok":true}`)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	go func() {
		time.Sleep(200 * time.Millisecond)
		s.stop("shut down from the web page")
	}()
}

// fixes recomputes the advice list for a set of results the page holds
// (after a single service was re-checked).
func (s *Server) fixes(w http.ResponseWriter, r *http.Request) {
	var rs []probe.Result
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&rs); err != nil {
		httpError(w, http.StatusBadRequest, "bad request")
		return
	}
	report.Sort(rs)
	fx, notes := report.Fixes(rs)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"fixes": fx, "notes": notes})
}

type scanRequest struct {
	Subnets string `json:"subnets"`
	Targets string `json:"targets"`
}

// event is one line of the NDJSON stream sent while a scan runs.
type event struct {
	Type      string         `json:"type"`
	Total     int            `json:"total,omitempty"`
	Done      int            `json:"done,omitempty"`
	Result    *probe.Result  `json:"result,omitempty"`
	Fixes     []report.Fix   `json:"fixes,omitempty"`
	Notes     []string       `json:"notes,omitempty"`
	Summary   report.Summary `json:"summary,omitempty"`
	ElapsedMS int64          `json:"elapsed_ms,omitempty"`
	Error     string         `json:"error,omitempty"`
}

func (s *Server) scan(w http.ResponseWriter, r *http.Request) {
	var req scanRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req); err != nil {
		httpError(w, http.StatusBadRequest, "bad request")
		return
	}
	targets, err := s.parse(req)
	if err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(targets) == 0 {
		httpError(w, http.StatusBadRequest, "enter a subnet or at least one target")
		return
	}
	if !s.scanning.CompareAndSwap(false, true) {
		httpError(w, http.StatusConflict, "a scan is already running")
		return
	}
	defer s.scanning.Store(false)

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("X-Accel-Buffering", "no")
	flusher, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)
	send := func(e event) {
		_ = enc.Encode(e)
		if flusher != nil {
			flusher.Flush()
		}
	}

	start := time.Now()
	send(event{Type: "start", Total: len(targets)})
	done := 0
	opt := s.opt.Scan
	results := scan.Run(r.Context(), targets, opt, func(_ int, res probe.Result) {
		s.touch()
		done++
		if res.Status == probe.StatusClosed {
			if done%8 == 0 || done == len(targets) {
				send(event{Type: "progress", Done: done, Total: len(targets)})
			}
			return
		}
		send(event{Type: "result", Done: done, Total: len(targets), Result: &res})
	})
	var open []probe.Result
	for _, res := range results {
		if res.Status != probe.StatusClosed && res.Target != "" {
			open = append(open, res)
		}
	}
	report.Sort(open)
	fixes, notes := report.Fixes(open)
	send(event{Type: "done", Total: len(targets), Done: len(targets), Fixes: fixes, Notes: notes,
		Summary: report.Summarize(open), ElapsedMS: time.Since(start).Milliseconds()})
}

// parse turns the form's two boxes into targets, applying the public-range guard.
func (s *Server) parse(req scanRequest) ([]target.Target, error) {
	var out []target.Target
	for _, f := range strings.FieldsFunc(req.Subnets, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		pfx, err := netip.ParsePrefix(f)
		if err != nil {
			if a, err2 := netip.ParseAddr(f); err2 == nil {
				pfx = netip.PrefixFrom(a, a.BitLen())
			} else {
				return nil, fmt.Errorf("%q isn't a subnet; use something like 192.168.1.0/24", f)
			}
		}
		if !s.opt.AllowPublic && !privateRange(pfx) {
			return nil, fmt.Errorf("%s is a public address range. pqcheck's web UI only sweeps private (LAN) ranges; start it with --allow-public to change that", pfx)
		}
		ts, err := target.Scan(pfx.String())
		if err != nil {
			if cgnat.Contains(pfx.Masked().Addr()) {
				return nil, fmt.Errorf("%s is too big to sweep (%d addresses; the limit is %d). NetBird and Tailscale scatter peers across their whole range, so paste your peers' IPs into Extra targets instead. On a peer, run: netbird status -d | grep \"NetBird IP\"  or  tailscale status", pfx, 1<<(pfx.Addr().BitLen()-pfx.Bits()), target.MaxScanHosts)
			}
			return nil, fmt.Errorf("%s is too big to sweep (%d addresses; the limit is %d, a /20). Sweep a smaller range, or list the hosts in Extra targets", pfx, 1<<(pfx.Addr().BitLen()-pfx.Bits()), target.MaxScanHosts)
		}
		out = append(out, ts...)
	}
	ts, err := target.ParseFile(strings.NewReader(req.Targets))
	if err != nil {
		return nil, err
	}
	out = append(out, ts...)
	return target.Dedupe(out), nil
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10") // Tailscale and carrier-grade NAT

func privateRange(p netip.Prefix) bool {
	a := p.Masked().Addr()
	ok := func(a netip.Addr) bool {
		return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
	}
	if !ok(a) {
		return false
	}
	// the last address in the range must be private too (e.g. 10.0.0.0/7 is not)
	last := a
	bits := a.BitLen() - p.Bits()
	b := last.AsSlice()
	for i := len(b) - 1; i >= 0 && bits > 0; i-- {
		n := min(bits, 8)
		b[i] |= byte(1<<n - 1)
		bits -= n
	}
	last, _ = netip.AddrFromSlice(b)
	return ok(last)
}

// LocalSubnets guesses the LAN subnets of this machine, for the form's
// default value. Docker and other virtual interfaces are skipped, and big
// ranges are narrowed to the /24 around this host.
func LocalSubnets() []string {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || virtualIface(ifc.Name) {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.To4() == nil {
				continue
			}
			ip, _ := netip.AddrFromSlice(ipn.IP.To4())
			ones, _ := ipn.Mask.Size()
			if !ip.IsPrivate() {
				continue
			}
			if ones < 24 {
				ones = 24
			}
			p := netip.PrefixFrom(ip, ones).Masked().String()
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Strings(out)
	return out
}

func virtualIface(name string) bool {
	for _, p := range []string{"docker", "br-", "veth", "virbr", "vnet", "cni", "flannel", "cali", "kube", "lxc", "incus", "tailscale", "wt", "tun", "tap", "zt", "wg"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// PrimaryIP is the address other LAN machines most likely reach this host on.
func PrimaryIP() string {
	c, err := net.Dial("udp", "192.0.2.1:9") // no packet is sent for UDP "connect"
	if err == nil {
		defer c.Close()
		if a, ok := c.LocalAddr().(*net.UDPAddr); ok && !a.IP.IsLoopback() {
			return a.IP.String()
		}
	}
	return ""
}

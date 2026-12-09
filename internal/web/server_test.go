package web

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/FugginOld/Unraid-pqcheck/internal/rules"
	"github.com/FugginOld/Unraid-pqcheck/internal/scan"
)

func newTest(t *testing.T) (*Server, *httptest.Server, *http.Client) {
	t.Helper()
	r, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Options{Idle: time.Minute, Version: "test", Rules: r,
		Scan: scan.Options{Timeout: 2 * time.Second, Concurrency: 8, Rules: r}})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	return s, ts, &http.Client{Jar: jar}
}

func TestAccessCode(t *testing.T) {
	s, ts, c := newTest(t)
	if resp, _ := c.Get(ts.URL + "/"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no code: want 401, got %d", resp.StatusCode)
	}
	if resp, _ := c.Get(ts.URL + "/?t=wrong"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong code: want 401, got %d", resp.StatusCode)
	}
	resp, err := c.Get(ts.URL + "/?t=" + s.Token())
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("right code: want 200 after redirect, got %v %v", resp.StatusCode, err)
	}
	if resp.Request.URL.RawQuery != "" {
		t.Fatal("token should be removed from the URL after sign-in")
	}
	if resp, _ := c.Get(ts.URL + "/api/info"); resp.StatusCode != http.StatusOK {
		t.Fatalf("api with cookie: got %d", resp.StatusCode)
	}
}

func TestCodeForm(t *testing.T) {
	s, ts, c := newTest(t)
	if len(s.Token()) != 11 || s.Token()[5] != '-' {
		t.Fatalf("code format: %q", s.Token())
	}
	form := func(code string) *http.Response {
		resp, err := c.PostForm(ts.URL+"/login", map[string][]string{"code": {code}})
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	if resp := form("WRONG-CODE1"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong code: got %d", resp.StatusCode)
	}
	// typed in lower case, without the dash
	typed := strings.ToLower(strings.ReplaceAll(s.Token(), "-", ""))
	if resp := form(typed); resp.StatusCode != http.StatusOK || resp.Request.URL.Path != "/" {
		t.Fatalf("right code: got %d %s", resp.StatusCode, resp.Request.URL)
	}
	if resp, _ := c.Get(ts.URL + "/api/info"); resp.StatusCode != http.StatusOK {
		t.Fatalf("signed in via form: api got %d", resp.StatusCode)
	}
}

func signIn(t *testing.T, s *Server, ts *httptest.Server, c *http.Client) {
	t.Helper()
	if _, err := c.Get(ts.URL + "/?t=" + s.Token()); err != nil {
		t.Fatal(err)
	}
}

func post(c *http.Client, url, body string, header bool) *http.Response {
	req, _ := http.NewRequest("POST", url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if header {
		req.Header.Set("X-PQCheck", "1")
	}
	resp, err := c.Do(req)
	if err != nil {
		panic(err)
	}
	return resp
}

func TestPostNeedsHeader(t *testing.T) {
	s, ts, c := newTest(t)
	signIn(t, s, ts, c)
	if resp := post(c, ts.URL+"/api/scan", `{"targets":"ssh://127.0.0.1:1"}`, false); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("want 403 without header, got %d", resp.StatusCode)
	}
}

func TestPublicRangeRefused(t *testing.T) {
	s, ts, c := newTest(t)
	signIn(t, s, ts, c)
	resp := post(c, ts.URL+"/api/scan", `{"subnets":"8.8.8.0/24"}`, true)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("want 400 for a public range, got %d", resp.StatusCode)
	}
}

func TestPrivateRange(t *testing.T) {
	for in, want := range map[string]bool{
		"192.168.1.0/24": true, "10.0.0.0/8": true, "172.16.0.0/12": true, "100.64.0.0/10": true,
		"10.0.0.0/7": false, "8.8.8.0/24": false, "172.15.0.0/16": false, "fd00::/120": true,
	} {
		if got := privateRange(netip.MustParsePrefix(in)); got != want {
			t.Errorf("%s: got %v want %v", in, got, want)
		}
	}
}

func TestScanStreams(t *testing.T) {
	s, ts, c := newTest(t)
	signIn(t, s, ts, c)
	// A Go TLS server stands in for Caddy/Traefik: ML-KEM by default.
	pq := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	pq.TLS = &tls.Config{}
	pq.StartTLS()
	defer pq.Close()
	addr := strings.TrimPrefix(pq.URL, "https://")

	resp := post(c, ts.URL+"/api/scan", `{"targets":"https://`+addr+`\nssh://127.0.0.1:1"}`, true)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("scan: %d", resp.StatusCode)
	}
	var types []string
	var sawPQ bool
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var ev struct {
			Type   string `json:"type"`
			Result *struct {
				Status string `json:"status"`
			} `json:"result"`
		}
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		types = append(types, ev.Type)
		if ev.Result != nil && ev.Result.Status == "PQ" {
			sawPQ = true
		}
	}
	if types[0] != "start" || types[len(types)-1] != "done" || !sawPQ {
		t.Fatalf("events %v, sawPQ %v", types, sawPQ)
	}
}

package web

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func stdio(t *testing.T, op, in string) (int, string, string) {
	t.Helper()
	s, _, _ := newTest(t)
	var out bytes.Buffer
	code := s.Stdio(context.Background(), op, strings.NewReader(in), &out)
	status, body, _ := strings.Cut(out.String(), "\n")
	return code, status, body
}

func TestStdioScan(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "https://")
	code, status, body := stdio(t, "scan", `{"targets":"`+addr+`"}`)
	if code != 0 || status != "200" {
		t.Fatalf("code %d status %q body %s", code, status, body)
	}
	for _, want := range []string{`"type":"start"`, `"type":"result"`, `"type":"done"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %s in %s", want, body)
		}
	}
}

func TestStdioKeepsWebGuards(t *testing.T) {
	code, status, body := stdio(t, "scan", `{"subnets":"8.8.8.0/30"}`)
	if code != 1 || status != "400" || !strings.Contains(body, "public address range") {
		t.Fatalf("code %d status %q body %s", code, status, body)
	}
}

func TestStdioInfoAndFixes(t *testing.T) {
	if code, status, body := stdio(t, "info", ""); code != 0 || status != "200" || !strings.Contains(body, `"version":"test"`) {
		t.Fatalf("info: code %d status %q body %s", code, status, body)
	}
	if code, status, body := stdio(t, "fixes", "[]"); code != 0 || status != "200" || !strings.Contains(body, `"fixes"`) {
		t.Fatalf("fixes: code %d status %q body %s", code, status, body)
	}
}

func TestStdioUnknownOp(t *testing.T) {
	// "quit" is a real web route that must not be reachable this way.
	if code, status, _ := stdio(t, "quit", ""); code != 2 || status != "" {
		t.Fatalf("code %d status %q", code, status)
	}
}

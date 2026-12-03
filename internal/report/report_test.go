package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/serversathome/pqcheck/internal/probe"
)

func TestSortNumericIPs(t *testing.T) {
	rs := []probe.Result{
		{Host: "10.99.0.167", Protocol: "tls", Port: 443},
		{Host: "nas.lan", Protocol: "ssh", Port: 22},
		{Host: "10.99.0.15", Protocol: "tls", Port: 443},
		{Host: "10.99.0.167", Protocol: "ssh", Port: 22},
		{Host: "10.99.0.2", Protocol: "ssh", Port: 22},
	}
	Sort(rs)
	var got []string
	for _, r := range rs {
		got = append(got, r.Host+"/"+r.Protocol)
	}
	want := "10.99.0.2/ssh 10.99.0.15/tls 10.99.0.167/ssh 10.99.0.167/tls nas.lan/ssh"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %v", got)
	}
}

func TestFixesGroupSameAdvice(t *testing.T) {
	rs := []probe.Result{
		{Host: "a", Port: 443, Protocol: "tls", Status: probe.StatusClassical, Software: "TLS 1.3"},
		{Host: "b", Port: 443, Protocol: "tls", Status: probe.StatusClassical, Software: "TLS 1.3"},
		{Host: "c", Port: 22, Protocol: "ssh", Status: probe.StatusPQ},
	}
	fx, _ := Fixes(rs)
	if len(fx) != 1 || len(fx[0].Targets) != 2 {
		t.Fatalf("want one grouped fix with 2 targets, got %+v", fx)
	}
}

func TestNoColorHasNoEscapes(t *testing.T) {
	var b bytes.Buffer
	Human(&b, []probe.Result{{Host: "a", Port: 22, Protocol: "ssh", Status: probe.StatusClassical}}, Options{})
	if strings.Contains(b.String(), "\033[") {
		t.Fatal("escape codes without color")
	}
	if !strings.Contains(b.String(), "✘ CLASSICAL") {
		t.Fatal("missing symbol")
	}
}

func TestDisplayName(t *testing.T) {
	for in, want := range map[string]string{
		"U7-Lite.localdomain": "U7-Lite", "pbs.LocalDomain": "pbs", "nas.lan": "nas.lan", "localdomain": "localdomain", "": "",
	} {
		if got := displayName(in); got != want {
			t.Fatalf("%q: got %q want %q", in, got, want)
		}
	}
}

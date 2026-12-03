package target

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	cases := []struct {
		in   string
		want []string
		sni  string
	}{
		{"ssh://truenas.lan", []string{"ssh://truenas.lan:22"}, ""},
		{"ssh://10.0.0.5:2222", []string{"ssh://10.0.0.5:2222"}, ""},
		{"https://jellyfin.example.com/web", []string{"tls://jellyfin.example.com:443"}, "jellyfin.example.com"},
		{"https://10.0.0.9:8443?sni=app.example.com", []string{"tls://10.0.0.9:8443"}, "app.example.com"},
		{"10.0.0.5:22", []string{"ssh://10.0.0.5:22"}, ""},
		{"unifi.lan:8443", []string{"tls://unifi.lan:8443"}, "unifi.lan"},
		{"[::1]:443", []string{"tls://[::1]:443"}, ""},
		{"truenas.lan", []string{"ssh://truenas.lan:22", "tls://truenas.lan:443"}, ""},
	}
	for _, tc := range cases {
		ts, err := Parse(tc.in)
		if err != nil {
			t.Fatalf("%s: %v", tc.in, err)
		}
		var got []string
		for _, x := range ts {
			got = append(got, x.String())
		}
		if strings.Join(got, " ") != strings.Join(tc.want, " ") {
			t.Fatalf("%s: got %v want %v", tc.in, got, tc.want)
		}
		if tc.sni != "" && ts[0].SNI != tc.sni {
			t.Fatalf("%s: sni %q want %q", tc.in, ts[0].SNI, tc.sni)
		}
	}
	for _, bad := range []string{"ftp://x", "ssh://", "host:99999"} {
		if _, err := Parse(bad); err == nil {
			t.Fatalf("%s: expected error", bad)
		}
	}
}

func TestParseFile(t *testing.T) {
	ts, err := ParseFile(strings.NewReader("# homelab\nssh://a\n\nhttps://b # proxy\n"))
	if err != nil || len(ts) != 2 {
		t.Fatalf("got %v %v", ts, err)
	}
}

func TestScan(t *testing.T) {
	ts, err := Scan("192.168.1.0/30")
	if err != nil {
		t.Fatal(err)
	}
	if len(ts) != 4 { // .1 and .2, ssh+tls each
		t.Fatalf("got %d targets", len(ts))
	}
	if _, err := Scan("10.0.0.0/8"); err == nil {
		t.Fatal("expected /8 to be refused")
	}
}

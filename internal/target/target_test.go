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

const tailscaleOut = `100.101.102.103  laptop        evan@        linux   -
100.88.1.20      nas           evan@        linux   active; direct 192.168.1.5:41641, tx 1234 rx 5678
100.70.9.9       phone         evan@        iOS     offline
# Health check:
#     - some warning
`

const netbirdOut = `Peers detail:
 vps-1.netbird.cloud:
  NetBird IP: 100.84.201.160
  Public key: abc123=
  Status: Connected
  -- detail --
  Connection type: P2P
  ICE candidate endpoints (Local/Remote): 192.168.1.10:51820/203.0.113.5:51820
  Relay server address: rels://relay.netbird.io:443
 nas.netbird.cloud:
  NetBird IP: 100.84.10.20
  Status: Idle

OS: linux/amd64
Management: Connected to https://api.netbird.io:443
Relays:
  [stun:stun.netbird.io:3478] is Available
FQDN: truenas.netbird.cloud
NetBird IP: 100.84.10.5/16
Interface type: Kernel
Peers count: 1/2 Connected
`

func TestParseMeshOutput(t *testing.T) {
	for name, tc := range map[string]struct {
		in    string
		hosts map[string]string // ip -> name
	}{
		"tailscale": {tailscaleOut, map[string]string{"100.101.102.103": "laptop", "100.88.1.20": "nas", "100.70.9.9": "phone"}},
		"netbird":   {netbirdOut, map[string]string{"100.84.201.160": "vps-1", "100.84.10.20": "nas", "100.84.10.5": "truenas"}},
	} {
		ts, err := ParseFile(strings.NewReader(tc.in))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := map[string]string{}
		for _, x := range ts {
			got[x.Host] = x.Name
			if x.Host == "192.168.1.5" || x.Host == "203.0.113.5" || x.Host == "192.168.1.10" {
				t.Fatalf("%s: picked up a non-mesh address %s", name, x.Host)
			}
		}
		for _, x := range ts {
			if strings.ContainsAny(x.Host, " \t") {
				t.Fatalf("%s: a whole status line was taken as a host: %q", name, x.Host)
			}
		}
		if len(got) != len(tc.hosts) {
			t.Fatalf("%s: got %v", name, got)
		}
		for ip, n := range tc.hosts {
			if got[ip] != n {
				t.Fatalf("%s: %s named %q, want %q (all: %v)", name, ip, got[ip], n, got)
			}
		}
	}
}

func TestParseFileStillStrict(t *testing.T) {
	if _, err := ParseFile(strings.NewReader("ssh://ok.lan\nthis is not a target\n")); err == nil {
		t.Fatal("a typo in a plain target list should still be an error")
	}
}

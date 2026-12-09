package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/FugginOld/Unraid-pqcheck/internal/rules"
)

func testRules(t *testing.T) *rules.Rules {
	t.Helper()
	r, err := rules.Load("")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func opts(t *testing.T) Options { return Options{Timeout: 3 * time.Second, Rules: testRules(t)} }

// goTLSServer stands in for Caddy/Traefik, which use Go's TLS stack.
func goTLSServer(t *testing.T, curves []tls.CurveID) string {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	s.TLS = &tls.Config{CurvePreferences: curves}
	s.StartTLS()
	t.Cleanup(s.Close)
	return strings.TrimPrefix(s.URL, "https://")
}

func TestTLSGoDefaultIsPQ(t *testing.T) {
	addr := goTLSServer(t, nil) // Go 1.24+ defaults include X25519MLKEM768
	res := TLS(context.Background(), "tls://"+addr, addr, "", opts(t))
	if res.Status != StatusPQ || res.Negotiated == nil || res.Negotiated.Name != "X25519MLKEM768" {
		t.Fatalf("want PQ via X25519MLKEM768, got %+v", res)
	}
	if res.Certificate == nil || res.Certificate.Class != rules.Classical {
		t.Fatalf("want classical certificate, got %+v", res.Certificate)
	}
}

func TestTLSClassicalOnly(t *testing.T) {
	addr := goTLSServer(t, []tls.CurveID{tls.X25519, tls.CurveP256})
	res := TLS(context.Background(), "tls://"+addr, addr, "", opts(t))
	if res.Status != StatusClassical {
		t.Fatalf("want CLASSICAL, got %s (%s)", res.Status, res.Error)
	}
	if res.OffersClass(rules.PQNIST) {
		t.Fatal("classical server should not offer PQ groups")
	}
	if len(res.Offered) != 2 {
		t.Fatalf("want 2 groups enumerated, got %v", res.Offered)
	}
}

func TestTLSPlainHTTP(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer s.Close()
	addr := strings.TrimPrefix(s.URL, "http://")
	res := TLS(context.Background(), "tls://"+addr, addr, "", opts(t))
	if res.Status != StatusError || !strings.Contains(res.Error, "plain HTTP") {
		t.Fatalf("want plain HTTP error, got %s: %s", res.Status, res.Error)
	}
}

// fakeSSH serves a banner and a KEXINIT with the given kex list.
func fakeSSH(t *testing.T, banner string, kex []string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				io.WriteString(c, "a pre-banner line\r\n"+banner+"\r\n")
				var p bytes.Buffer
				p.WriteByte(20)
				p.Write(make([]byte, 16))
				lists := [][]string{kex, {"ssh-ed25519", "rsa-sha2-512"}, {"aes128-ctr"}, {"aes128-ctr"}, {"hmac-sha2-256"}, {"hmac-sha2-256"}, {"none"}, {"none"}, nil, nil}
				for _, l := range lists {
					s := strings.Join(l, ",")
					binary.Write(&p, binary.BigEndian, uint32(len(s)))
					p.WriteString(s)
				}
				p.Write([]byte{0, 0, 0, 0, 0})
				pad := 8 - (p.Len()+5)%8
				if pad < 4 {
					pad += 8
				}
				binary.Write(c, binary.BigEndian, uint32(p.Len()+pad+1))
				c.Write([]byte{byte(pad)})
				c.Write(p.Bytes())
				c.Write(make([]byte, pad))
				io.Copy(io.Discard, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestSSHVerdicts(t *testing.T) {
	cases := []struct {
		name string
		kex  []string
		want Status
		neg  string
	}{
		{"openssh10", []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "kex-strict-s-v00@openssh.com"}, StatusPQ, "mlkem768x25519-sha256"},
		{"truenas", []string{"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "ecdh-sha2-nistp256"}, StatusPQNonStd, "sntrup761x25519-sha512"},
		{"old", []string{"curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha1"}, StatusClassical, "curve25519-sha256@libssh.org"},
		{"server-prefers-classical", []string{"curve25519-sha256", "mlkem768x25519-sha256"}, StatusPQ, "mlkem768x25519-sha256"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := fakeSSH(t, "SSH-2.0-Test_1.0", tc.kex)
			res := SSH(context.Background(), "ssh://"+addr, addr, opts(t))
			if res.Status != tc.want || res.Negotiated == nil || res.Negotiated.Name != tc.neg {
				t.Fatalf("want %s via %s, got %+v", tc.want, tc.neg, res)
			}
			if res.Software != "Test_1.0" {
				t.Fatalf("banner: got %q", res.Software)
			}
			for _, a := range res.Offered {
				if strings.HasPrefix(a.Name, "kex-strict") {
					t.Fatal("marker algorithms should be hidden")
				}
			}
		})
	}
}

func TestSSHNotSSH(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer s.Close()
	addr := strings.TrimPrefix(s.URL, "http://")
	o := opts(t)
	o.Timeout = time.Second
	res := SSH(context.Background(), "ssh://"+addr, addr, o)
	if res.Status != StatusError {
		t.Fatalf("want ERROR, got %s", res.Status)
	}
}

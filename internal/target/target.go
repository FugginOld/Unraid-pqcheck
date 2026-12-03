// Package target turns user input (URLs, host:port, bare hosts, CIDRs)
// into concrete things to probe.
package target

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Target is one service to probe.
type Target struct {
	Proto string // "ssh" or "tls"
	Host  string
	Port  int
	SNI   string
	// Implicit is true when the user didn't name this exact service (a bare
	// host or a subnet scan). Closed ports on implicit targets are not errors.
	Implicit bool
}

// Addr is the dialable address.
func (t Target) Addr() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

// String is the canonical display form, e.g. ssh://truenas.lan:22.
func (t Target) String() string { return t.Proto + "://" + t.Addr() }

var defaultPort = map[string]int{"ssh": 22, "tls": 443}

var schemeProto = map[string]string{
	"ssh": "ssh", "sftp": "ssh",
	"https": "tls", "tls": "tls", "wss": "tls",
}

// Parse reads one target spec.
//
//	ssh://host[:port]        SSH
//	https://host[:port]/...  TLS (also tls://, wss://); add ?sni=name to override SNI
//	host:22                  SSH (port 22), anything else is treated as TLS
//	host                     both ssh://host:22 and https://host:443
func Parse(spec string) ([]Target, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	if strings.Contains(spec, "://") {
		u, err := url.Parse(spec)
		if err != nil {
			return nil, fmt.Errorf("bad target %q: %w", spec, err)
		}
		proto, ok := schemeProto[strings.ToLower(u.Scheme)]
		if strings.EqualFold(u.Scheme, "http") {
			return nil, fmt.Errorf("%s is plain http, which isn't encrypted, so there's no key exchange to check; if the service also serves TLS, use https://", spec)
		}
		if !ok {
			return nil, fmt.Errorf("bad target %q: unsupported scheme %q (use ssh://, https:// or tls://)", spec, u.Scheme)
		}
		host := u.Hostname()
		if host == "" {
			return nil, fmt.Errorf("bad target %q: missing host", spec)
		}
		port := defaultPort[proto]
		if p := u.Port(); p != "" {
			if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
				return nil, fmt.Errorf("bad target %q: bad port", spec)
			}
		}
		t := Target{Proto: proto, Host: host, Port: port}
		if proto == "tls" {
			t.SNI = sniFor(host)
			if s := u.Query().Get("sni"); s != "" {
				t.SNI = s
			}
		}
		return []Target{t}, nil
	}

	if host, p, err := net.SplitHostPort(spec); err == nil {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("bad target %q: bad port", spec)
		}
		if port == 22 {
			return []Target{{Proto: "ssh", Host: host, Port: port}}, nil
		}
		return []Target{{Proto: "tls", Host: host, Port: port, SNI: sniFor(host)}}, nil
	}

	host := strings.Trim(spec, "[]")
	return []Target{
		{Proto: "ssh", Host: host, Port: 22, Implicit: true},
		{Proto: "tls", Host: host, Port: 443, SNI: sniFor(host), Implicit: true},
	}, nil
}

// ParseFile reads one target per line; blank lines and # comments are skipped.
func ParseFile(r io.Reader) ([]Target, error) {
	var out []Target
	sc := bufio.NewScanner(r)
	line := 0
	for sc.Scan() {
		line++
		s := sc.Text()
		if i := strings.Index(s, "#"); i >= 0 {
			s = s[:i]
		}
		ts, err := Parse(s)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		out = append(out, ts...)
	}
	return out, sc.Err()
}

// MaxScanHosts caps subnet scans so a typo can't scan a /8.
const MaxScanHosts = 4096

// Scan expands a CIDR into ssh:22 and tls:443 targets for every host.
func Scan(cidr string) ([]Target, error) {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return nil, fmt.Errorf("bad subnet %q: %w", cidr, err)
	}
	pfx = pfx.Masked()
	bits := pfx.Addr().BitLen() - pfx.Bits()
	if bits > 12 {
		return nil, fmt.Errorf("subnet %s is too large to scan (max %d hosts, e.g. a /20)", cidr, MaxScanHosts)
	}
	var out []Target
	addr := pfx.Addr()
	n := 1 << bits
	for i := 0; i < n; i++ {
		// Skip network and broadcast addresses for IPv4 subnets larger than /31.
		skip := pfx.Addr().Is4() && bits >= 2 && (i == 0 || i == n-1)
		if !skip {
			h := addr.String()
			out = append(out,
				Target{Proto: "ssh", Host: h, Port: 22, Implicit: true},
				Target{Proto: "tls", Host: h, Port: 443, Implicit: true},
			)
		}
		addr = addr.Next()
	}
	return out, nil
}

// sniFor returns the SNI to send: the hostname, or nothing for IP literals.
func sniFor(host string) string {
	if _, err := netip.ParseAddr(host); err == nil {
		return ""
	}
	return host
}

// Dedupe removes repeated targets, keeping the first (explicit wins over implicit).
func Dedupe(ts []Target) []Target {
	seen := map[string]int{}
	var out []Target
	for _, t := range ts {
		k := t.String() + "|" + t.SNI
		if i, ok := seen[k]; ok {
			if !t.Implicit {
				out[i].Implicit = false
			}
			continue
		}
		seen[k] = len(out)
		out = append(out, t)
	}
	return out
}

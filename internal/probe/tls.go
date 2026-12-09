package probe

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/FugginOld/Unraid-pqcheck/internal/rules"
)

// The TLS probe sends a ClientHello that lists key-exchange groups but
// includes no key shares. A TLS 1.3 server must answer with a
// HelloRetryRequest naming the group it wants, which tells us what it
// supports without any cryptography on our side. Removing each selected
// group and asking again enumerates everything the server accepts, for
// any group ID listed in rules.json, including ones Go itself can't speak.

var hrrRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

type helloOutcome int

const (
	outcomeGroup helloOutcome = iota // TLS 1.3 server picked a group
	outcomeTLS12                     // server answered with TLS 1.2
	outcomeNone                      // server rejected every group offered
)

type helloResult struct {
	outcome helloOutcome
	group   uint16
}

// TLS probes a TLS service (HTTPS, or anything that starts with a TLS handshake).
func TLS(ctx context.Context, target, addr, sni string, opt Options) (res Result) {
	start := time.Now()
	res = Result{Target: target, Protocol: "tls", Address: addr}
	defer func() { res.Duration = time.Since(start).Round(time.Millisecond).String() }()
	r := opt.Rules

	// 1. What does a current browser-like client end up with?
	var clientIDs []uint16
	for _, name := range r.TLSClientGroups {
		if e, ok := r.TLSGroupByName(name); ok {
			clientIDs = append(clientIDs, e.ID)
		}
	}
	first, err := sendHello(ctx, addr, sni, clientIDs, opt.Timeout)
	var tried []string
	if errors.Is(err, errSNI) && sni == "" {
		// The server won't talk without a hostname (common for TrueNAS, and
		// for proxies set to reject unknown names). Try the IP's reverse DNS.
		tried = reverseNames(ctx, addr)
		for _, name := range tried {
			if f, e := sendHello(ctx, addr, name, clientIDs, opt.Timeout); e == nil {
				first, err, sni = f, nil, name
				res.Note = "server requires a hostname; used " + name + " from reverse DNS"
				break
			}
		}
	}
	if err != nil {
		res.Status, res.Error = StatusError, err.Error()
		if errors.Is(err, errSNI) {
			switch {
			case sni == "" && len(tried) == 0:
				res.Error = "server requires a hostname and this IP has no reverse DNS: add ?sni=<hostname> or a DNS record"
			case sni == "":
				res.Error = "server requires a hostname and rejected " + strings.Join(tried, ", ") + " (from reverse DNS): add ?sni=<hostname>"
			default:
				res.Error = "server does not serve the hostname " + sni
			}
		}
		return res
	}

	switch first.outcome {
	case outcomeTLS12:
		res.Software = "TLS 1.2 only"
		res.Status = StatusClassical
		res.Note = "server does not support TLS 1.3, which post-quantum key exchange requires"
	case outcomeNone:
		res.Software = "TLS 1.3"
		res.Note = "server accepted none of the groups a modern browser offers"
	case outcomeGroup:
		res.Software = "TLS 1.3"
		e := r.TLSGroupByID(first.group)
		res.Negotiated = &Algorithm{Name: e.Name, Class: e.Class}
		res.Status = StatusFromClass(e.Class)
	}

	// 2. Enumerate every group in the rules that the server accepts.
	if first.outcome != outcomeTLS12 {
		remaining := make([]uint16, 0, len(r.TLSGroups))
		for _, g := range r.TLSGroups {
			remaining = append(remaining, g.ID)
		}
		best := rules.Unknown
		for len(remaining) > 0 {
			hr, err := sendHello(ctx, addr, sni, remaining, opt.Timeout)
			if err != nil || hr.outcome != outcomeGroup {
				break
			}
			e := r.TLSGroupByID(hr.group)
			res.Offered = append(res.Offered, Algorithm{Name: e.Name, Class: e.Class})
			if e.Class.Rank() < best.Rank() {
				best = e.Class
			}
			remaining = without(remaining, hr.group)
		}
		if res.Negotiated == nil {
			res.Status = StatusFromClass(best)
			if len(res.Offered) == 0 {
				res.Status = StatusError
				res.Error = "server accepted none of the key-exchange groups pqcheck knows"
			}
		}
	}

	// 3. Certificate signature. Not verified: this is an inventory tool and
	// homelab certificates are often self-signed. TLS 1.3 uses pqcheck's own
	// minimal reader so ML-DSA certificates are visible; Go's stack is the
	// fallback (and the only option for TLS 1.2, where certs are in the clear).
	var cert []byte
	if first.outcome != outcomeTLS12 {
		cert, err = fetchCertTLS13(ctx, addr, sni, opt.Timeout)
	}
	if cert == nil {
		cert, err = fetchCert(ctx, addr, sni, opt.Timeout)
	}
	if err == nil && cert != nil {
		e := classifyCert(cert, r)
		res.Certificate = &Algorithm{Name: e.Name, Class: e.Class}
	}
	return res
}

var errSNI = errors.New("server rejected the hostname (SNI)")

// reverseNames returns hostnames for an IP address via reverse DNS.
func reverseNames(ctx context.Context, addr string) []string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || net.ParseIP(host) == nil {
		return nil
	}
	lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	names, err := net.DefaultResolver.LookupAddr(lctx, host)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(names))
	for _, n := range names {
		if n = strings.TrimSuffix(n, "."); n != "" {
			out = append(out, n)
		}
	}
	if len(out) > 3 {
		out = out[:3]
	}
	return out
}

func without(ids []uint16, id uint16) []uint16 {
	out := ids[:0:0]
	for _, v := range ids {
		if v != id {
			out = append(out, v)
		}
	}
	return out
}

func sendHello(ctx context.Context, addr, sni string, groups []uint16, timeout time.Duration) (helloResult, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return helloResult{}, errors.New(connError(err))
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write(buildClientHello(sni, groups)); err != nil {
		return helloResult{}, fmt.Errorf("sending ClientHello: %w", err)
	}
	return readServerHello(conn)
}

func u16(b *bytes.Buffer, v int) { _ = binary.Write(b, binary.BigEndian, uint16(v)) }

func ext(b *bytes.Buffer, typ int, data []byte) {
	u16(b, typ)
	u16(b, len(data))
	b.Write(data)
}

func buildClientHello(sni string, groups []uint16) []byte {
	var exts bytes.Buffer

	if sni != "" {
		var s bytes.Buffer
		u16(&s, len(sni)+3)
		s.WriteByte(0) // host_name
		u16(&s, len(sni))
		s.WriteString(sni)
		ext(&exts, 0x0000, s.Bytes())
	}

	var g bytes.Buffer
	u16(&g, len(groups)*2)
	for _, id := range groups {
		u16(&g, int(id))
	}
	ext(&exts, 0x000a, g.Bytes())          // supported_groups
	ext(&exts, 0x000b, []byte{0x01, 0x00}) // ec_point_formats (for TLS 1.2 servers)
	sigs := []uint16{0x0904, 0x0905, 0x0906, 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201}
	var sa bytes.Buffer
	u16(&sa, len(sigs)*2)
	for _, s := range sigs {
		u16(&sa, int(s))
	}
	ext(&exts, 0x000d, sa.Bytes())                           // signature_algorithms
	ext(&exts, 0x002b, []byte{0x04, 0x03, 0x04, 0x03, 0x03}) // supported_versions: 1.3, 1.2
	ext(&exts, 0x002d, []byte{0x01, 0x01})                   // psk_key_exchange_modes
	ext(&exts, 0x0033, []byte{0x00, 0x00})                   // key_share: empty, forces HelloRetryRequest
	ext(&exts, 0xff01, []byte{0x00})                         // renegotiation_info

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	body.Write(random)
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	body.WriteByte(32)
	body.Write(sid)
	suites := []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009c, 0x009d}
	u16(&body, len(suites)*2)
	for _, s := range suites {
		u16(&body, int(s))
	}
	body.Write([]byte{0x01, 0x00}) // compression: null
	u16(&body, exts.Len())
	body.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	n := body.Len()
	hs.Write([]byte{byte(n >> 16), byte(n >> 8), byte(n)})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	u16(&rec, hs.Len())
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func readServerHello(r io.Reader) (helloResult, error) {
	var hs []byte
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if len(hs) == 0 && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
				// Some servers just hang up when no group matches.
				return helloResult{outcome: outcomeNone}, nil
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				return helloResult{}, errors.New("no TLS response (is this a TLS port?)")
			}
			return helloResult{}, fmt.Errorf("reading ServerHello: %w", err)
		}
		typ := hdr[0]
		if bytes.HasPrefix(hdr[:], []byte("HTTP")) {
			return helloResult{}, errors.New("plain HTTP on this port, not TLS")
		}
		if typ != 0x15 && typ != 0x16 {
			return helloResult{}, fmt.Errorf("not a TLS service (got %q)", printable(hdr[:]))
		}
		n := int(binary.BigEndian.Uint16(hdr[3:5]))
		if n > 1<<15 {
			return helloResult{}, errors.New("not a TLS service (bad record length)")
		}
		data := make([]byte, n)
		if _, err := io.ReadFull(r, data); err != nil {
			return helloResult{}, fmt.Errorf("reading ServerHello: %w", err)
		}
		switch typ {
		case 0x15: // alert
			if len(data) >= 2 {
				switch data[1] {
				case 40, 47, 71, 70: // handshake_failure, illegal_parameter, insufficient_security, protocol_version
					return helloResult{outcome: outcomeNone}, nil
				case 112: // unrecognized_name
					if data[0] == 1 { // warning level: the handshake continues
						continue
					}
					return helloResult{}, errSNI
				}
				return helloResult{}, fmt.Errorf("server sent TLS alert %d", data[1])
			}
			return helloResult{}, errors.New("server sent a malformed alert")
		case 0x16:
			hs = append(hs, data...)
			if len(hs) >= 4 {
				mlen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
				if len(hs) >= 4+mlen {
					if hs[0] != 0x02 {
						return helloResult{}, fmt.Errorf("unexpected handshake message %d", hs[0])
					}
					return parseServerHello(hs[4 : 4+mlen])
				}
			}
		}
	}
}

func printable(b []byte) string {
	out := make([]byte, len(b))
	for i, c := range b {
		if c < 32 || c > 126 {
			c = '.'
		}
		out[i] = c
	}
	return string(out)
}

func parseServerHello(b []byte) (helloResult, error) {
	bad := errors.New("malformed ServerHello")
	if len(b) < 2+32+1 {
		return helloResult{}, bad
	}
	isHRR := bytes.Equal(b[2:34], hrrRandom)
	p := b[34:]
	sidLen := int(p[0])
	if len(p) < 1+sidLen+3 {
		return helloResult{}, bad
	}
	p = p[1+sidLen+3:] // session id, cipher suite, compression
	if len(p) < 2 {
		return helloResult{outcome: outcomeTLS12}, nil // no extensions: TLS 1.2
	}
	extLen := int(binary.BigEndian.Uint16(p))
	p = p[2:]
	if len(p) < extLen {
		return helloResult{}, bad
	}
	p = p[:extLen]

	var version uint16 = 0x0303
	var group uint16
	haveGroup := false
	for len(p) >= 4 {
		typ := binary.BigEndian.Uint16(p)
		n := int(binary.BigEndian.Uint16(p[2:]))
		if len(p) < 4+n {
			return helloResult{}, bad
		}
		data := p[4 : 4+n]
		switch typ {
		case 0x002b:
			if n == 2 {
				version = binary.BigEndian.Uint16(data)
			}
		case 0x0033:
			if n >= 2 {
				group = binary.BigEndian.Uint16(data)
				haveGroup = true
			}
		}
		p = p[4+n:]
	}
	if version != 0x0304 {
		return helloResult{outcome: outcomeTLS12}, nil
	}
	if !haveGroup {
		return helloResult{}, errors.New("TLS 1.3 server did not name a key-exchange group")
	}
	_ = isHRR // a non-HRR ServerHello with a group is unexpected but still tells us the group
	return helloResult{outcome: outcomeGroup, group: group}, nil
}

func fetchCert(ctx context.Context, addr, sni string, timeout time.Duration) ([]byte, error) {
	// Capture the raw leaf certificate as soon as it arrives. Go 1.24 can't
	// complete a handshake with ML-DSA certificates, but it hands us the
	// certificate before it gives up, which is all we need.
	var leaf []byte
	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config: &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: true, // inventory only; we inspect the cert, we don't trust it
			MinVersion:         tls.VersionTLS12,
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) > 0 {
					leaf = raw[0]
				}
				return nil
			},
		},
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c, err := d.DialContext(cctx, "tcp", addr)
	if err == nil {
		c.Close()
	}
	if leaf != nil {
		return leaf, nil
	}
	if err == nil {
		err = errors.New("no certificate")
	}
	return nil, err
}

func classifyCert(der []byte, r *rules.Rules) rules.Entry {
	name := ""
	if cert, err := x509.ParseCertificate(der); err == nil && cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		name = cert.SignatureAlgorithm.String()
	}
	oid := ""
	var raw struct {
		TBS asn1.RawValue
		Alg pkix.AlgorithmIdentifier
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &raw); err == nil {
		oid = raw.Alg.Algorithm.String()
	}
	e := r.CertSignature(name, oid)
	if name == "" {
		if e.Class == rules.Unknown {
			e.Name = "OID " + oid
		}
		return e // e.g. ML-DSA, which Go doesn't name yet: use the rules' name
	}
	e.Name = name
	return e
}

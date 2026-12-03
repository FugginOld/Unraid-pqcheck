package probe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"time"
)

// fetchCertTLS13 reads a server's leaf certificate with a minimal TLS 1.3
// client: it advertises every signature algorithm (including ML-DSA and
// SLH-DSA), completes the key exchange, and decrypts the handshake only far
// enough to read the Certificate message. It never finishes the handshake or
// sends data, and it does not verify anything.
//
// This lets pqcheck see post-quantum certificates that Go's own TLS stack
// can't negotiate yet.
func fetchCertTLS13(ctx context.Context, addr, sni string, timeout time.Duration) ([]byte, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	p, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	record, hello := buildCertHello(sni, x.PublicKey().Bytes(), p.PublicKey().Bytes())
	if _, err := conn.Write(record); err != nil {
		return nil, err
	}

	rr := &recordReader{r: bufio.NewReader(conn)}
	sh, err := rr.handshakeMessage()
	if err != nil {
		return nil, err
	}
	if len(sh) < 4 || sh[0] != 0x02 {
		return nil, errors.New("expected ServerHello")
	}
	group, share, suite, err := serverHelloShare(sh[4:])
	if err != nil {
		return nil, err
	}
	if suite != 0x1301 {
		return nil, fmt.Errorf("server chose cipher suite 0x%04x", suite)
	}

	var priv *ecdh.PrivateKey
	switch group {
	case 0x001d:
		priv = x
	case 0x0017:
		priv = p
	default:
		return nil, fmt.Errorf("server chose group 0x%04x", group)
	}
	peer, err := priv.Curve().NewPublicKey(share)
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(peer)
	if err != nil {
		return nil, err
	}

	// TLS 1.3 key schedule (RFC 8446 7.1) up to the server handshake keys.
	zeros := make([]byte, 32)
	early := hkdfExtract(zeros, zeros)
	empty := sha256.Sum256(nil)
	derived := expandLabel(early, "derived", empty[:], 32)
	hs := hkdfExtract(derived, shared)
	th := sha256.New()
	th.Write(hello)
	th.Write(sh)
	secret := expandLabel(hs, "s hs traffic", th.Sum(nil), 32)
	key := expandLabel(secret, "key", nil, 16)
	iv := expandLabel(secret, "iv", nil, 12)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	rr.aead, rr.iv = aead, iv

	for i := 0; i < 6; i++ {
		msg, err := rr.handshakeMessage()
		if err != nil {
			return nil, err
		}
		switch msg[0] {
		case 8, 13: // EncryptedExtensions, CertificateRequest
			continue
		case 11: // Certificate
			return firstCert(msg[4:])
		default:
			return nil, fmt.Errorf("no certificate (got handshake message %d)", msg[0])
		}
	}
	return nil, errors.New("no certificate")
}

func buildCertHello(sni string, x25519Pub, p256Pub []byte) (record, handshake []byte) {
	var exts bytes.Buffer
	if sni != "" {
		var s bytes.Buffer
		u16(&s, len(sni)+3)
		s.WriteByte(0)
		u16(&s, len(sni))
		s.WriteString(sni)
		ext(&exts, 0x0000, s.Bytes())
	}
	ext(&exts, 0x000a, []byte{0x00, 0x04, 0x00, 0x1d, 0x00, 0x17}) // x25519, secp256r1
	// Every signature algorithm a server might pick its certificate by,
	// including ML-DSA (0x0904-6) and SLH-DSA (0x0911-0x091c).
	sigs := []uint16{0x0904, 0x0905, 0x0906,
		0x0911, 0x0912, 0x0913, 0x0914, 0x0915, 0x0916, 0x0917, 0x0918, 0x0919, 0x091a, 0x091b, 0x091c,
		0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808, 0x0809, 0x080a, 0x080b,
		0x0401, 0x0501, 0x0601, 0x0203, 0x0201}
	var sa bytes.Buffer
	u16(&sa, len(sigs)*2)
	for _, s := range sigs {
		u16(&sa, int(s))
	}
	ext(&exts, 0x000d, sa.Bytes())
	ext(&exts, 0x002b, []byte{0x02, 0x03, 0x04}) // TLS 1.3 only
	ext(&exts, 0x002d, []byte{0x01, 0x01})
	var ks bytes.Buffer
	u16(&ks, 4+len(x25519Pub)+4+len(p256Pub))
	u16(&ks, 0x001d)
	u16(&ks, len(x25519Pub))
	ks.Write(x25519Pub)
	u16(&ks, 0x0017)
	u16(&ks, len(p256Pub))
	ks.Write(p256Pub)
	ext(&exts, 0x0033, ks.Bytes())

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	body.Write(random)
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	body.WriteByte(32)
	body.Write(sid)
	body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // TLS_AES_128_GCM_SHA256 (mandatory to implement)
	body.Write([]byte{0x01, 0x00})
	u16(&body, exts.Len())
	body.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01)
	n := body.Len()
	hs.Write([]byte{byte(n >> 16), byte(n >> 8), byte(n)})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	u16(&rec, hs.Len())
	rec.Write(hs.Bytes())
	return rec.Bytes(), hs.Bytes()
}

func serverHelloShare(b []byte) (group uint16, share []byte, suite uint16, err error) {
	bad := errors.New("malformed ServerHello")
	if len(b) < 35 {
		return 0, nil, 0, bad
	}
	if bytes.Equal(b[2:34], hrrRandom) {
		return 0, nil, 0, errors.New("server asked for a different key share")
	}
	p := b[34:]
	sid := int(p[0])
	if len(p) < 1+sid+3+2 {
		return 0, nil, 0, bad
	}
	suite = binary.BigEndian.Uint16(p[1+sid:])
	p = p[1+sid+3:]
	n := int(binary.BigEndian.Uint16(p))
	p = p[2:]
	if len(p) < n {
		return 0, nil, 0, bad
	}
	p = p[:n]
	for len(p) >= 4 {
		typ := binary.BigEndian.Uint16(p)
		l := int(binary.BigEndian.Uint16(p[2:]))
		if len(p) < 4+l {
			return 0, nil, 0, bad
		}
		if typ == 0x0033 && l >= 4 {
			d := p[4 : 4+l]
			group = binary.BigEndian.Uint16(d)
			kl := int(binary.BigEndian.Uint16(d[2:]))
			if len(d) < 4+kl {
				return 0, nil, 0, bad
			}
			return group, d[4 : 4+kl], suite, nil
		}
		p = p[4+l:]
	}
	return 0, nil, 0, errors.New("server did not complete a TLS 1.3 key exchange")
}

func firstCert(b []byte) ([]byte, error) {
	bad := errors.New("malformed Certificate message")
	if len(b) < 1 {
		return nil, bad
	}
	ctxLen := int(b[0])
	b = b[1:]
	if len(b) < ctxLen+3+3 {
		return nil, bad
	}
	b = b[ctxLen+3:] // skip context and list length
	n := int(b[0])<<16 | int(b[1])<<8 | int(b[2])
	if len(b) < 3+n || n == 0 {
		return nil, bad
	}
	return b[3 : 3+n], nil
}

// recordReader reassembles handshake messages from TLS records, decrypting
// them once handshake keys are set.
type recordReader struct {
	r    *bufio.Reader
	aead cipher.AEAD
	iv   []byte
	seq  uint64
	buf  []byte
}

func (rr *recordReader) handshakeMessage() ([]byte, error) {
	for {
		if len(rr.buf) >= 4 {
			n := int(rr.buf[1])<<16 | int(rr.buf[2])<<8 | int(rr.buf[3])
			if len(rr.buf) >= 4+n {
				msg := rr.buf[:4+n]
				rr.buf = rr.buf[4+n:]
				return msg, nil
			}
		}
		var hdr [5]byte
		if _, err := io.ReadFull(rr.r, hdr[:]); err != nil {
			return nil, err
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if n > 1<<15 {
			return nil, errors.New("record too large")
		}
		data := make([]byte, n)
		if _, err := io.ReadFull(rr.r, data); err != nil {
			return nil, err
		}
		switch hdr[0] {
		case 0x14: // change_cipher_spec (compatibility mode), ignore
			continue
		case 0x15:
			if len(data) == 2 {
				return nil, fmt.Errorf("server sent TLS alert %d", data[1])
			}
			return nil, errors.New("server sent an alert")
		case 0x16:
			rr.buf = append(rr.buf, data...)
		case 0x17:
			if rr.aead == nil {
				return nil, errors.New("unexpected encrypted record")
			}
			nonce := make([]byte, 12)
			copy(nonce, rr.iv)
			for i := 0; i < 8; i++ {
				nonce[4+i] ^= byte(rr.seq >> (56 - 8*i))
			}
			rr.seq++
			pt, err := rr.aead.Open(nil, nonce, data, hdr[:])
			if err != nil {
				return nil, errors.New("could not decrypt handshake")
			}
			i := len(pt) - 1
			for i >= 0 && pt[i] == 0 {
				i--
			}
			if i < 0 || pt[i] != 0x16 {
				return nil, errors.New("unexpected encrypted content")
			}
			rr.buf = append(rr.buf, pt[:i]...)
		default:
			return nil, fmt.Errorf("unexpected record type %d", hdr[0])
		}
	}
}

func hkdfExtract(salt, ikm []byte) []byte {
	m := hmac.New(sha256.New, salt)
	m.Write(ikm)
	return m.Sum(nil)
}

func hkdfExpand(prk, info []byte, length int) []byte {
	var out, prev []byte
	var h hash.Hash
	for i := byte(1); len(out) < length; i++ {
		h = hmac.New(sha256.New, prk)
		h.Write(prev)
		h.Write(info)
		h.Write([]byte{i})
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}

func expandLabel(secret []byte, label string, context []byte, length int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full)+len(context))
	info = append(info, byte(length>>8), byte(length), byte(len(full)))
	info = append(info, full...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	return hkdfExpand(secret, info, length)
}

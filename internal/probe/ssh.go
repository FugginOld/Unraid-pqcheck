package probe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/FugginOld/Unraid-pqcheck/internal/rules"
)

const clientBanner = "SSH-2.0-pqcheck\r\n"

// sshKexInit holds the algorithm lists from a server's SSH_MSG_KEXINIT.
type sshKexInit struct {
	Kex     []string
	HostKey []string
}

// SSH connects to an SSH server, reads its banner and the algorithm list it
// sends in the clear before authentication, then disconnects. It never logs in.
func SSH(ctx context.Context, target, addr string, opt Options) (res Result) {
	start := time.Now()
	res = Result{Target: target, Protocol: "ssh", Address: addr}
	defer func() { res.Duration = time.Since(start).Round(time.Millisecond).String() }()

	d := net.Dialer{Timeout: opt.Timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		res.Status, res.Error = StatusError, connError(err)
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(opt.Timeout))

	banner, kex, err := readSSHServer(conn)
	res.Software = banner
	if err != nil {
		res.Status, res.Error = StatusError, err.Error()
		return res
	}
	classifySSH(&res, kex, opt.Rules)
	return res
}

func classifySSH(res *Result, kex *sshKexInit, r *rules.Rules) {
	offered := map[string]bool{}
	best := rules.Unknown
	for _, name := range kex.Kex {
		e := r.ClassifySSHKex(name)
		if e.Class == rules.Marker {
			continue
		}
		offered[name] = true
		res.Offered = append(res.Offered, Algorithm{Name: name, Class: e.Class})
		if e.Class.Rank() < best.Rank() {
			best = e.Class
		}
	}
	for _, name := range kex.HostKey {
		res.HostKeys = append(res.HostKeys, Algorithm{Name: name, Class: r.ClassifySSHHostKey(name).Class})
	}

	// SSH picks the first algorithm in the *client's* list that the server
	// also supports, so predict what a current OpenSSH client would get.
	for _, name := range r.SSHClientOrder {
		if offered[name] {
			e := r.ClassifySSHKex(name)
			res.Negotiated = &Algorithm{Name: name, Class: e.Class}
			res.Status = StatusFromClass(e.Class)
			return
		}
	}
	// No overlap with the modern client list: judge by the best thing offered.
	res.Status = StatusFromClass(best)
	res.Note = "no key exchange in common with a current OpenSSH client"
}

func readSSHServer(conn io.ReadWriter) (string, *sshKexInit, error) {
	br := bufio.NewReader(conn)

	// Servers may send other lines before the identification string (RFC 4253 4.2).
	var banner string
	for i := 0; i < 32; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			if errors.Is(err, io.EOF) && line == "" {
				return "", nil, errors.New("connection closed before SSH banner (not SSH, or blocked by the server)")
			}
			if line == "" {
				return "", nil, fmt.Errorf("reading banner: %w", err)
			}
		}
		line = strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(line, "SSH-") {
			banner = line
			break
		}
	}
	if banner == "" {
		return "", nil, errors.New("no SSH banner received (is this an SSH port?)")
	}
	software := strings.TrimPrefix(strings.TrimPrefix(banner, "SSH-2.0-"), "SSH-1.99-")

	if _, err := io.WriteString(conn, clientBanner); err != nil {
		return software, nil, fmt.Errorf("sending banner: %w", err)
	}

	// Read binary packets until KEXINIT (message 20). Unencrypted at this stage.
	for i := 0; i < 4; i++ {
		payload, err := readSSHPacket(br)
		if err != nil {
			return software, nil, err
		}
		if len(payload) > 0 && payload[0] == 20 {
			k, err := parseKexInit(payload)
			return software, k, err
		}
	}
	return software, nil, errors.New("server did not send its algorithm list")
}

func readSSHPacket(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("reading algorithm list: %w", err)
	}
	length := binary.BigEndian.Uint32(hdr[:4])
	padding := uint32(hdr[4])
	if length < padding+1 || length > 256*1024 {
		return nil, fmt.Errorf("malformed SSH packet (length %d)", length)
	}
	body := make([]byte, length-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, fmt.Errorf("reading algorithm list: %w", err)
	}
	return body[:len(body)-int(padding)], nil
}

func parseKexInit(p []byte) (*sshKexInit, error) {
	// byte 20, 16-byte cookie, then name-lists.
	if len(p) < 17 {
		return nil, errors.New("short KEXINIT")
	}
	p = p[17:]
	lists := make([][]string, 0, 10)
	for i := 0; i < 10; i++ {
		if len(p) < 4 {
			return nil, errors.New("truncated KEXINIT")
		}
		n := binary.BigEndian.Uint32(p)
		p = p[4:]
		if uint32(len(p)) < n {
			return nil, errors.New("truncated KEXINIT name-list")
		}
		var names []string
		if n > 0 {
			names = strings.Split(string(p[:n]), ",")
		}
		lists = append(lists, names)
		p = p[n:]
	}
	return &sshKexInit{Kex: lists[0], HostKey: lists[1]}, nil
}

func connError(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timed out connecting"
	}
	s := err.Error()
	switch {
	case strings.Contains(s, "connection refused"):
		return "connection refused (nothing listening)"
	case strings.Contains(s, "no such host"):
		return "hostname did not resolve"
	}
	return s
}

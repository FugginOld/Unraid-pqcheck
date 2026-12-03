// Package report renders probe results as a table or JSON.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/serversathome/pqcheck/internal/probe"
	"github.com/serversathome/pqcheck/internal/rules"
)

// Summary counts results by status.
type Summary map[probe.Status]int

// Summarize counts statuses.
func Summarize(rs []probe.Result) Summary {
	s := Summary{}
	for _, r := range rs {
		s[r.Status]++
	}
	return s
}

// JSON writes a machine-readable report.
func JSON(w io.Writer, rs []probe.Result, toolVersion, rulesVersion string) error {
	doc := struct {
		Tool         string         `json:"tool"`
		Version      string         `json:"version"`
		RulesVersion string         `json:"rules_version"`
		Generated    string         `json:"generated"`
		Summary      Summary        `json:"summary"`
		Results      []probe.Result `json:"results"`
	}{"pqcheck", toolVersion, rulesVersion, time.Now().UTC().Format(time.RFC3339), Summarize(rs), rs}
	if doc.Results == nil {
		doc.Results = []probe.Result{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

const (
	reset  = "\033[0m"
	bold   = "\033[1m"
	dim    = "\033[2m"
	red    = "\033[31m"
	green  = "\033[32m"
	yellow = "\033[33m"
	cyan   = "\033[36m"
)

var statusLabel = map[probe.Status]string{
	probe.StatusPQ:        "PQ",
	probe.StatusPQNonStd:  "PQ (non-NIST)",
	probe.StatusPQDraft:   "PQ (draft)",
	probe.StatusClassical: "CLASSICAL",
	probe.StatusUnknown:   "UNKNOWN",
	probe.StatusError:     "ERROR",
	probe.StatusClosed:    "CLOSED",
}

var statusColor = map[probe.Status]string{
	probe.StatusPQ:        green,
	probe.StatusPQNonStd:  cyan,
	probe.StatusPQDraft:   yellow,
	probe.StatusClassical: red,
	probe.StatusUnknown:   yellow,
	probe.StatusError:     dim,
	probe.StatusClosed:    dim,
}

// TableOptions control the human-readable output.
type TableOptions struct {
	Color   bool
	Verbose bool
}

// Table writes the human-readable report.
func Table(w io.Writer, rs []probe.Result, opt TableOptions) {
	c := func(code, s string) string {
		if !opt.Color || code == "" {
			return s
		}
		return code + s + reset
	}

	headers := []string{"TARGET", "RESULT", "KEY EXCHANGE", "DETAILS"}
	rows := make([][]string, 0, len(rs))
	for _, r := range rs {
		rows = append(rows, []string{r.Target, statusLabel[r.Status], kexCell(r), detailCell(r)})
	}
	width := make([]int, len(headers))
	for i, h := range headers {
		width[i] = utf8.RuneCountInString(h)
	}
	for _, row := range rows {
		for i, cell := range row[:3] {
			if n := utf8.RuneCountInString(cell); n > width[i] {
				width[i] = n
			}
		}
	}
	pad := func(s string, n int) string { return s + strings.Repeat(" ", max(0, n-utf8.RuneCountInString(s))) }

	fmt.Fprintln(w, c(bold, pad(headers[0], width[0])+"  "+pad(headers[1], width[1])+"  "+pad(headers[2], width[2])+"  "+headers[3]))
	for i, row := range rows {
		r := rs[i]
		fmt.Fprintln(w, pad(row[0], width[0])+"  "+c(statusColor[r.Status], pad(row[1], width[1]))+"  "+pad(row[2], width[2])+"  "+c(dim, row[3]))
		if opt.Verbose {
			indent := strings.Repeat(" ", 4)
			if len(r.Offered) > 0 {
				fmt.Fprintln(w, c(dim, indent+"offers:    "+algList(r.Offered)))
			}
			if len(r.HostKeys) > 0 {
				fmt.Fprintln(w, c(dim, indent+"host keys: "+algList(r.HostKeys)))
			}
		}
	}

	if hints := Hints(rs); len(hints) > 0 {
		fmt.Fprintln(w)
		for _, h := range hints {
			fmt.Fprintln(w, c(dim, "• ")+h)
		}
	}

	s := Summarize(rs)
	fmt.Fprintln(w)
	parts := []string{}
	for _, st := range []probe.Status{probe.StatusPQ, probe.StatusPQNonStd, probe.StatusPQDraft, probe.StatusClassical, probe.StatusUnknown, probe.StatusError, probe.StatusClosed} {
		if s[st] > 0 {
			parts = append(parts, c(statusColor[st], fmt.Sprintf("%d %s", s[st], statusLabel[st])))
		}
	}
	fmt.Fprintf(w, "%d checked: %s\n", len(rs), strings.Join(parts, ", "))
}

func kexCell(r probe.Result) string {
	if r.Status == probe.StatusError || r.Status == probe.StatusClosed {
		return "-"
	}
	if r.Negotiated != nil {
		return r.Negotiated.Name
	}
	return "-"
}

func detailCell(r probe.Result) string {
	if r.Error != "" {
		return r.Error
	}
	parts := []string{}
	if r.Software != "" {
		parts = append(parts, r.Software)
	}
	if r.Certificate != nil {
		parts = append(parts, "cert "+r.Certificate.Name)
	}
	return strings.Join(parts, " · ")
}

func algList(as []probe.Algorithm) string {
	s := make([]string, len(as))
	for i, a := range as {
		s[i] = a.Name + " (" + string(a.Class) + ")"
	}
	return strings.Join(s, ", ")
}

// Hints explains what to do about each non-PQ result, one line per finding.
func Hints(rs []probe.Result) []string {
	var out []string
	classicalCert := false
	for _, r := range rs {
		if r.Certificate != nil && r.Certificate.Class == rules.Classical {
			classicalCert = true
		}
		if r.Note != "" && r.Status != probe.StatusClassical {
			out = append(out, r.Target+": "+r.Note)
		}
		switch {
		case r.Protocol == "ssh" && r.Status == probe.StatusPQNonStd:
			out = append(out, r.Target+": post-quantum via sntrup761 (fine for harvest-now-decrypt-later). NIST ML-KEM needs OpenSSH 9.9+.")
		case r.Protocol == "ssh" && r.Status == probe.StatusClassical:
			sw := strings.ToLower(r.Software)
			if strings.Contains(sw, "dropbear") {
				out = append(out, r.Target+": Dropbear without post-quantum key exchange; check for a firmware update.")
			} else {
				out = append(out, r.Target+": no post-quantum key exchange. OpenSSH 9.0+ adds sntrup761, 9.9+ adds ML-KEM.")
			}
		case r.Protocol == "tls" && r.Status == probe.StatusClassical && r.OffersClass(rules.PQNIST):
			out = append(out, r.Target+": server supports ML-KEM but prefers a classical group; put X25519MLKEM768 first in its group list.")
		case r.Protocol == "tls" && r.Status == probe.StatusClassical && r.Note != "":
			out = append(out, r.Target+": "+r.Note+".")
		case r.Protocol == "tls" && r.Status == probe.StatusClassical:
			out = append(out, r.Target+": no ML-KEM. The server or proxy needs OpenSSL 3.5+, BoringSSL/AWS-LC, or Go 1.24+ (recent Caddy/Traefik).")
		case r.Status == probe.StatusPQDraft:
			out = append(out, r.Target+": only pre-standard Kyber, which clients are dropping; update to get ML-KEM.")
		}
	}
	if classicalCert {
		out = append(out, "RSA/ECDSA certificate signatures are expected: public CAs don't issue ML-DSA certificates yet.")
	}
	return out
}

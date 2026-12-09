// Package report renders probe results for people (grouped by host, or a
// flat table) and for machines (JSON).
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/FugginOld/Unraid-pqcheck/internal/probe"
	"github.com/FugginOld/Unraid-pqcheck/internal/rules"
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

// Sort orders results by host (IPs numerically, then names), then SSH before
// TLS, then port, so a host's services sit together.
func Sort(rs []probe.Result) {
	sort.SliceStable(rs, func(i, j int) bool {
		a, b := rs[i], rs[j]
		if a.Host != b.Host {
			return hostLess(a.Host, b.Host)
		}
		if a.Protocol != b.Protocol {
			return a.Protocol < b.Protocol // "ssh" < "tls"
		}
		return a.Port < b.Port
	})
}

func hostLess(a, b string) bool {
	ia, ea := netip.ParseAddr(a)
	ib, eb := netip.ParseAddr(b)
	switch {
	case ea == nil && eb == nil:
		return ia.Less(ib)
	case ea == nil:
		return true // IPs before names
	case eb == nil:
		return false
	}
	return a < b
}

// ---- styling ----

type style struct{ color bool }

const (
	reset  = "\033[0m"
	bold   = "\033[1m"
	dim    = "\033[2m"
	red    = "\033[31m"
	green  = "\033[32m"
	yellow = "\033[33m"
	cyan   = "\033[36m"
)

func (s style) c(code, text string) string {
	if !s.color || code == "" || text == "" {
		return text
	}
	return code + text + reset
}

type look struct {
	icon, label, color string
}

// Symbols carry the meaning when there's no color (Docker without -t, logs).
var looks = map[probe.Status]look{
	probe.StatusPQ:        {"✔", "PQ", green},
	probe.StatusPQNonStd:  {"◐", "PQ (non-NIST)", cyan},
	probe.StatusPQDraft:   {"▲", "PQ (draft)", yellow},
	probe.StatusClassical: {"✘", "CLASSICAL", red},
	probe.StatusUnknown:   {"?", "UNKNOWN", yellow},
	probe.StatusError:     {"!", "ERROR", dim},
	probe.StatusClosed:    {"·", "CLOSED", dim},
}

func badge(s style, st probe.Status, width int) string {
	l := looks[st]
	return s.c(l.color, pad(l.icon+" "+l.label, width))
}

func pad(s string, n int) string {
	return s + strings.Repeat(" ", max(0, n-utf8.RuneCountInString(s)))
}

// Options control the human-readable output.
type Options struct {
	Color   bool
	Verbose bool
	Flat    bool // one row per service instead of grouping by host
	Version string
	Elapsed time.Duration
}

// Human writes the report for a person to read.
func Human(w io.Writer, rs []probe.Result, opt Options) {
	s := style{opt.Color}
	hosts := map[string]bool{}
	for _, r := range rs {
		hosts[r.Host] = true
	}
	fmt.Fprintln(w, s.c(dim, fmt.Sprintf("pqcheck %s · %d %s on %d %s · %s",
		opt.Version, len(rs), plural(len(rs), "service", "services"),
		len(hosts), plural(len(hosts), "host", "hosts"), opt.Elapsed.Round(10*time.Millisecond))))
	fmt.Fprintln(w)

	if opt.Flat {
		flat(w, s, rs, opt)
	} else {
		grouped(w, s, rs, opt)
	}
	fixes(w, s, rs)
	summary(w, s, rs)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// kexCell is the key exchange a client gets, or the reason there's none.
func kexCell(r probe.Result) string {
	switch {
	case r.Negotiated != nil:
		return r.Negotiated.Name
	case r.Software == "TLS 1.2 only":
		return "TLS 1.2 only"
	}
	return "-"
}

func detailCell(r probe.Result) string {
	if r.Error != "" {
		return r.Error
	}
	var parts []string
	if r.Software != "" && r.Software != "TLS 1.2 only" {
		parts = append(parts, prettySoftware(r.Software))
	}
	if r.Certificate != nil {
		parts = append(parts, "cert "+r.Certificate.Name)
	}
	return strings.Join(parts, " · ")
}

// prettySoftware turns "OpenSSH_10.0p2 Debian-7+deb13u4" into
// "OpenSSH 10.0p2 · Debian-7+deb13u4" and "dropbear_2025.89" into "Dropbear 2025.89".
func prettySoftware(sw string) string {
	name, rest, _ := strings.Cut(sw, " ")
	prod, ver, ok := strings.Cut(name, "_")
	if !ok {
		return sw // e.g. "TLS 1.3"
	}
	{
		switch strings.ToLower(prod) {
		case "dropbear":
			prod = "Dropbear"
		}
		name = prod + " " + ver
	}
	if rest != "" {
		return name + " · " + rest
	}
	return name
}

func protoPort(r probe.Result) string {
	return r.Protocol + " :" + strconv.Itoa(r.Port)
}

const badgeWidth = 15 // "◐ PQ (non-NIST)"

func grouped(w io.Writer, s style, rs []probe.Result, opt Options) {
	ppW, kexW := 0, 0
	for _, r := range rs {
		ppW = max(ppW, utf8.RuneCountInString(protoPort(r)))
		kexW = max(kexW, utf8.RuneCountInString(kexCell(r)))
	}
	for i, r := range rs {
		if i == 0 || rs[i-1].Host != r.Host {
			if i > 0 {
				fmt.Fprintln(w)
			}
			head := s.c(bold, r.Host)
			if name := displayName(r.Hostname); name != "" && name != r.Host {
				head += "  " + s.c(dim, name)
			}
			fmt.Fprintln(w, head)
		}
		fmt.Fprintf(w, "  %s  %s  %s  %s\n",
			badge(s, r.Status, badgeWidth), pad(protoPort(r), ppW), pad(kexCell(r), kexW), s.c(dim, detailCell(r)))
		if opt.Verbose {
			verbose(w, s, r, "      ")
		}
	}
	fmt.Fprintln(w)
}

// displayName drops suffixes that carry no information, such as the
// ".localdomain" many routers append to every DHCP name. JSON keeps the full name.
func displayName(name string) string {
	for _, suffix := range []string{".localdomain", ".localhost"} {
		if strings.HasSuffix(strings.ToLower(name), suffix) && len(name) > len(suffix) {
			return name[:len(name)-len(suffix)]
		}
	}
	return name
}

func flat(w io.Writer, s style, rs []probe.Result, opt Options) {
	tW, kexW := len("TARGET"), len("KEY EXCHANGE")
	for _, r := range rs {
		tW = max(tW, utf8.RuneCountInString(r.Target))
		kexW = max(kexW, utf8.RuneCountInString(kexCell(r)))
	}
	fmt.Fprintln(w, s.c(bold, pad("TARGET", tW)+"  "+pad("RESULT", badgeWidth)+"  "+pad("KEY EXCHANGE", kexW)+"  DETAILS"))
	for _, r := range rs {
		fmt.Fprintf(w, "%s  %s  %s  %s\n", pad(r.Target, tW), badge(s, r.Status, badgeWidth), pad(kexCell(r), kexW), s.c(dim, detailCell(r)))
		if opt.Verbose {
			verbose(w, s, r, "    ")
		}
	}
	fmt.Fprintln(w)
}

func verbose(w io.Writer, s style, r probe.Result, indent string) {
	if len(r.Offered) > 0 {
		fmt.Fprintln(w, s.c(dim, indent+"offers:    "+algList(r.Offered)))
	}
	if len(r.HostKeys) > 0 {
		fmt.Fprintln(w, s.c(dim, indent+"host keys: "+algList(r.HostKeys)))
	}
}

func algList(as []probe.Algorithm) string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.Name + " (" + string(a.Class) + ")"
	}
	return strings.Join(out, ", ")
}

// ---- what to fix ----

// Fix is one piece of advice and the services it applies to.
type Fix struct {
	Status  probe.Status `json:"status"`
	Advice  string       `json:"advice"`
	Targets []string     `json:"targets"`
}

// Fixes groups advice so a scan with eight identical findings prints one line.
func Fixes(rs []probe.Result) (fixes []Fix, notes []string) {
	index := map[string]int{}
	add := func(st probe.Status, advice string, r probe.Result) {
		if i, ok := index[advice]; ok {
			fixes[i].Targets = append(fixes[i].Targets, shortTarget(r))
			return
		}
		index[advice] = len(fixes)
		fixes = append(fixes, Fix{st, advice, []string{shortTarget(r)}})
	}
	for _, r := range rs {
		if r.Note != "" && r.Status != probe.StatusClassical {
			notes = append(notes, shortTarget(r)+": "+r.Note)
		}
		switch {
		case r.Protocol == "tls" && r.Status == probe.StatusClassical && r.OffersClass(rules.PQNIST):
			add(r.Status, "Supports ML-KEM but prefers a classical group. Put X25519MLKEM768 first in the server's group list.", r)
		case r.Protocol == "tls" && r.Status == probe.StatusClassical && r.Software == "TLS 1.2 only":
			add(r.Status, "TLS 1.2 only. Post-quantum key exchange needs TLS 1.3, so update the server or put a modern proxy in front.", r)
		case r.Protocol == "tls" && r.Status == probe.StatusClassical:
			add(r.Status, "No ML-KEM. The server or proxy needs OpenSSL 3.5+, BoringSSL/AWS-LC, or Go 1.24+ (recent Caddy/Traefik).", r)
		case r.Protocol == "ssh" && r.Status == probe.StatusClassical && strings.Contains(strings.ToLower(r.Software), "dropbear"):
			add(r.Status, "Dropbear without post-quantum key exchange. Check for a firmware update.", r)
		case r.Protocol == "ssh" && r.Status == probe.StatusClassical && opensshAtLeast(r.Software, 9, 9):
			add(r.Status, "OpenSSH is new enough for ML-KEM, but it's switched off. A KexAlgorithms line in sshd_config (or sshd_config.d/) leaves it out. Run sshd -T | grep kexalgorithms on the server to see what is active.", r)
		case r.Protocol == "ssh" && r.Status == probe.StatusClassical && opensshAtLeast(r.Software, 9, 0):
			add(r.Status, "OpenSSH supports sntrup761, but it's switched off. A KexAlgorithms line in sshd_config (or sshd_config.d/) leaves it out. Updating to OpenSSH 9.9+ also adds ML-KEM.", r)
		case r.Protocol == "ssh" && r.Status == probe.StatusClassical:
			add(r.Status, "No post-quantum key exchange. OpenSSH 9.0+ adds sntrup761; 9.9+ adds ML-KEM.", r)
		case r.Status == probe.StatusPQDraft:
			add(r.Status, "Only pre-standard Kyber, which clients have dropped. Update to get ML-KEM.", r)
		case r.Protocol == "ssh" && r.Status == probe.StatusPQNonStd && opensshAtLeast(r.Software, 9, 9):
			add(r.Status, "Post-quantum via sntrup761, which is fine. This OpenSSH also supports ML-KEM, but a KexAlgorithms line leaves out mlkem768x25519-sha256.", r)
		case r.Protocol == "ssh" && r.Status == probe.StatusPQNonStd:
			add(r.Status, "Post-quantum via sntrup761, which is fine against harvest-now-decrypt-later. NIST ML-KEM needs OpenSSH 9.9+.", r)
		case r.Status == probe.StatusError:
			add(r.Status, "Couldn't check these; the reason is in the details column.", r)
		}
	}
	return fixes, notes
}

var opensshVersion = regexp.MustCompile(`OpenSSH[_ ](\d+)\.(\d+)`)

// opensshAtLeast reports whether an SSH banner (or the software string made
// from it) is OpenSSH major.minor or newer. Other servers report false.
func opensshAtLeast(software string, major, minor int) bool {
	m := opensshVersion.FindStringSubmatch(software)
	if m == nil {
		return false
	}
	maj, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	return maj > major || (maj == major && min >= minor)
}

func shortTarget(r probe.Result) string {
	return bracket(r.Host) + ":" + strconv.Itoa(r.Port)
}

func bracket(host string) string {
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		return "[" + host + "]"
	}
	return host
}

func fixes(w io.Writer, s style, rs []probe.Result) {
	fx, notes := Fixes(rs)
	order := map[probe.Status]int{probe.StatusClassical: 0, probe.StatusPQDraft: 1, probe.StatusUnknown: 2, probe.StatusPQNonStd: 3, probe.StatusError: 4}
	sort.SliceStable(fx, func(i, j int) bool { return order[fx[i].Status] < order[fx[j].Status] })

	classicalCert := false
	for _, r := range rs {
		if r.Certificate != nil && r.Certificate.Class == rules.Classical {
			classicalCert = true
		}
	}
	if len(fx) == 0 && len(notes) == 0 && !classicalCert {
		return
	}

	if len(fx) > 0 {
		fmt.Fprintln(w, s.c(bold, "What to fix"))
		for _, f := range fx {
			l := looks[f.Status]
			fmt.Fprintf(w, "  %s %s\n", s.c(l.color, l.icon), f.Advice)
			fmt.Fprintln(w, s.c(dim, wrap(f.Targets, "    ", 96)))
		}
		fmt.Fprintln(w)
	}
	for _, n := range notes {
		fmt.Fprintln(w, s.c(dim, "  note: "+n))
	}
	if classicalCert {
		fmt.Fprintln(w, s.c(dim, "  note: RSA/ECDSA certificates are expected. Public CAs don't issue ML-DSA certificates yet."))
	}
	if len(notes) > 0 || classicalCert {
		fmt.Fprintln(w)
	}
}

// wrap joins items with ", " and wraps lines at width.
func wrap(items []string, indent string, width int) string {
	var b strings.Builder
	line := indent
	for i, it := range items {
		piece := it
		if i < len(items)-1 {
			piece += ","
		}
		if utf8.RuneCountInString(line)+1+len(piece) > width && line != indent {
			b.WriteString(strings.TrimRight(line, " ") + "\n")
			line = indent
		}
		if line != indent {
			line += " "
		}
		line += piece
	}
	b.WriteString(line)
	return b.String()
}

func summary(w io.Writer, s style, rs []probe.Result) {
	sum := Summarize(rs)
	var parts []string
	for _, st := range []probe.Status{probe.StatusPQ, probe.StatusPQNonStd, probe.StatusPQDraft, probe.StatusClassical, probe.StatusUnknown, probe.StatusError, probe.StatusClosed} {
		if n := sum[st]; n > 0 {
			l := looks[st]
			label := map[probe.Status]string{
				probe.StatusPQ: "PQ", probe.StatusPQNonStd: "PQ (non-NIST)", probe.StatusPQDraft: "PQ (draft)",
				probe.StatusClassical: "classical", probe.StatusUnknown: "unknown",
				probe.StatusError: plural(n, "error", "errors"), probe.StatusClosed: "closed",
			}[st]
			parts = append(parts, s.c(l.color, fmt.Sprintf("%s %d %s", l.icon, n, label)))
		}
	}

	checked := 0
	for st, n := range sum {
		if st != probe.StatusError && st != probe.StatusClosed {
			checked += n
		}
	}
	line := strings.Join(parts, "   ")
	if checked > 0 {
		pq := sum[probe.StatusPQ] + sum[probe.StatusPQNonStd]
		const barW = 24
		filled := pq * barW / checked
		bar := s.c(green, strings.Repeat("█", filled)) + s.c(red, strings.Repeat("░", barW-filled))
		line = fmt.Sprintf("%s %d%% post-quantum   %s", bar, pq*100/checked, line)
	}
	fmt.Fprintln(w, line)
}

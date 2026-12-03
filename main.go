// Command pqcheck reports whether your servers use post-quantum key exchange.
//
// It reads what each SSH or TLS service offers before any login, so it needs
// no credentials and never changes anything.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/serversathome/pqcheck/internal/probe"
	"github.com/serversathome/pqcheck/internal/report"
	"github.com/serversathome/pqcheck/internal/rules"
	"github.com/serversathome/pqcheck/internal/target"
)

// Set at build time with -ldflags "-X main.version=...".
var version = "dev"

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

const usage = `pqcheck - is your homelab post-quantum yet?

Usage:
  pqcheck [flags] [target ...]

Targets:
  ssh://host[:port]          SSH server
  https://host[:port]        TLS service (also tls://); add ?sni=name to override SNI
  host:port                  port 22 is SSH, anything else is TLS
  host                       checks both SSH on 22 and TLS on 443

Examples:
  pqcheck truenas.lan
  pqcheck ssh://10.0.0.5 https://jellyfin.example.com
  pqcheck -f targets.txt
  pqcheck --scan 192.168.1.0/24
  pqcheck -f targets.txt --json > report.json

Flags:
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pqcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		files       multiFlag
		scans       multiFlag
		jsonOut     = fs.Bool("json", false, "write JSON instead of a table")
		noColor     = fs.Bool("no-color", false, "disable colors")
		verbose     = fs.Bool("v", false, "show every algorithm each server offers")
		timeout     = fs.Duration("timeout", 5*time.Second, "per-connection timeout")
		concurrency = fs.Int("concurrency", 16, "targets to check at once")
		rulesFile   = fs.String("rules", "", "use this rules.json instead of the built-in one")
		failOn      = fs.String("fail-on", "classical", "exit 1 when any result is at or below: classical, non-nist, never")
		showVersion = fs.Bool("version", false, "print version and exit")
	)
	fs.Var(&files, "f", "read targets from a file, one per line (repeatable; - for stdin)")
	fs.Var(&scans, "scan", "scan a subnet for SSH (22) and TLS (443), e.g. 192.168.1.0/24 (repeatable)")
	fs.Usage = func() { fmt.Fprint(stderr, usage); fs.PrintDefaults() }
	if err := fs.Parse(args); err != nil {
		return 2
	}

	r, err := rules.Load(*rulesFile)
	if err != nil {
		fmt.Fprintln(stderr, "pqcheck:", err)
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "pqcheck %s (rules %s)\n", version, r.Version)
		return 0
	}

	var targets []target.Target
	for _, a := range fs.Args() {
		ts, err := target.Parse(a)
		if err != nil {
			fmt.Fprintln(stderr, "pqcheck:", err)
			return 2
		}
		targets = append(targets, ts...)
	}
	for _, f := range files {
		var in io.Reader = os.Stdin
		if f != "-" {
			fh, err := os.Open(f)
			if err != nil {
				fmt.Fprintln(stderr, "pqcheck:", err)
				return 2
			}
			defer fh.Close()
			in = fh
		}
		ts, err := target.ParseFile(in)
		if err != nil {
			fmt.Fprintf(stderr, "pqcheck: %s: %v\n", f, err)
			return 2
		}
		targets = append(targets, ts...)
	}
	for _, s := range scans {
		ts, err := target.Scan(s)
		if err != nil {
			fmt.Fprintln(stderr, "pqcheck:", err)
			return 2
		}
		targets = append(targets, ts...)
	}
	targets = target.Dedupe(targets)
	if len(targets) == 0 {
		fs.Usage()
		return 2
	}

	failRank := map[string]int{"classical": 3, "non-nist": 1, "never": 99}
	threshold, ok := failRank[*failOn]
	if !ok {
		fmt.Fprintln(stderr, "pqcheck: --fail-on must be classical, non-nist or never")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	// Subnet scans mostly hit closed ports; use a shorter connect timeout there.
	opt := probe.Options{Timeout: *timeout, Rules: r}
	scanOpt := opt
	if len(scans) > 0 && scanOpt.Timeout > 2*time.Second {
		scanOpt.Timeout = 2 * time.Second
	}

	results := make([]probe.Result, len(targets))
	sem := make(chan struct{}, max(1, *concurrency))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t target.Target) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			o := opt
			if t.Implicit && len(scans) > 0 {
				o = scanOpt
			}
			var res probe.Result
			if t.Proto == "ssh" {
				res = probe.SSH(ctx, t.String(), t.Addr(), o)
			} else {
				res = probe.TLS(ctx, t.String(), t.Addr(), t.SNI, o)
			}
			if t.Implicit && res.Status == probe.StatusError && isClosed(res.Error) {
				res.Status = probe.StatusClosed
			}
			results[i] = res
		}(i, t)
	}
	wg.Wait()

	// Closed ports from bare hosts / scans aren't findings; drop them from the
	// table (they stay in JSON). Keep them if that's all we found.
	shown := results
	if !*jsonOut {
		var open []probe.Result
		for _, res := range results {
			if res.Status != probe.StatusClosed {
				open = append(open, res)
			}
		}
		if len(open) > 0 || len(scans) > 0 {
			shown = open
		}
	}
	if len(scans) > 0 {
		sort.SliceStable(shown, func(a, b int) bool { return shown[a].Address < shown[b].Address })
	}

	if *jsonOut {
		if err := report.JSON(stdout, shown, version, r.Version); err != nil {
			fmt.Fprintln(stderr, "pqcheck:", err)
			return 2
		}
	} else {
		if len(shown) == 0 {
			fmt.Fprintln(stdout, "No SSH or TLS services found.")
			return 0
		}
		color := !*noColor && os.Getenv("NO_COLOR") == "" && isTerminal(stdout)
		report.Table(stdout, shown, report.TableOptions{Color: color, Verbose: *verbose})
	}

	for _, res := range results {
		if res.Status == probe.StatusClosed || res.Status == probe.StatusError {
			continue
		}
		if rank(res.Status) >= threshold {
			return 1
		}
	}
	return 0
}

func rank(s probe.Status) int {
	switch s {
	case probe.StatusPQ:
		return 0
	case probe.StatusPQNonStd:
		return 1
	case probe.StatusPQDraft:
		return 2
	default: // classical, unknown
		return 3
	}
}

func isClosed(msg string) bool {
	return strings.Contains(msg, "refused") || strings.Contains(msg, "timed out connecting") ||
		strings.Contains(msg, "no route to host") || strings.Contains(msg, "host is down") ||
		strings.Contains(msg, "network is unreachable")
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

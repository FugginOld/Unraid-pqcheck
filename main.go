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
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/serversathome/pqcheck/internal/probe"
	"github.com/serversathome/pqcheck/internal/report"
	"github.com/serversathome/pqcheck/internal/rules"
	"github.com/serversathome/pqcheck/internal/scan"
	"github.com/serversathome/pqcheck/internal/target"
	"github.com/serversathome/pqcheck/internal/web"
)

// Set at build time with -ldflags "-X main.version=..." by the release
// pipeline. Builds from `go install module@version` get it from the module
// info instead (see init).
var version = "dev"

func init() {
	if version != "dev" {
		return
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		version = bi.Main.Version
	}
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

const usage = `pqcheck - is your homelab post-quantum yet?

Usage:
  pqcheck serve [flags]       open the web UI (see: pqcheck serve -h)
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
	if len(args) > 0 && args[0] == "serve" {
		return runServe(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("pqcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		files       multiFlag
		scans       multiFlag
		jsonOut     = fs.Bool("json", false, "write JSON instead of a table")
		colorMode   = fs.String("color", "auto", "colors: auto, always, never (use always with docker run without -t)")
		noColor     = fs.Bool("no-color", false, "same as --color never")
		flatOut     = fs.Bool("flat", false, "one row per service instead of grouping by host")
		noDNS       = fs.Bool("no-dns", false, "don't look up hostnames for IP addresses")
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
	sweep := *timeout
	if len(scans) > 0 && sweep > 2*time.Second {
		sweep = 2 * time.Second
	}
	start := time.Now()
	results := scan.Run(ctx, targets, scan.Options{
		Timeout: *timeout, SweepTimeout: sweep, Concurrency: *concurrency, Rules: r, DNS: !*noDNS,
	}, nil)
	report.Sort(results)
	elapsed := time.Since(start)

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
		color, err := useColor(*colorMode, *noColor, stdout)
		if err != nil {
			fmt.Fprintln(stderr, "pqcheck:", err)
			return 2
		}
		report.Human(stdout, shown, report.Options{Color: color, Verbose: *verbose, Flat: *flatOut, Version: version, Elapsed: elapsed})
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

func useColor(mode string, noColor bool, w io.Writer) (bool, error) {
	if noColor {
		mode = "never"
	}
	switch mode {
	case "always":
		return true, nil
	case "never":
		return false, nil
	case "auto":
		if os.Getenv("NO_COLOR") != "" {
			return false, nil
		}
		if os.Getenv("FORCE_COLOR") != "" || os.Getenv("CLICOLOR_FORCE") == "1" {
			return true, nil
		}
		return isTerminal(w), nil
	}
	return false, fmt.Errorf("--color must be auto, always or never")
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

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

const serveUsage = `pqcheck serve - the pqcheck web UI

Starts a small web server on this machine, prints a link with a one-time
access code, and stops by itself after a period of inactivity. Run it with
--rm so the container is deleted when it stops:

  docker run --rm -it --network host ghcr.io/serversathome/pqcheck serve

Flags:
`

func runServe(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pqcheck serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		listen      = fs.String("listen", ":8484", "address and port to listen on")
		idle        = fs.Duration("idle", 15*time.Minute, "shut down after this long with no activity (0 = run until stopped)")
		token       = fs.String("token", os.Getenv("PQCHECK_TOKEN"), "fixed access code (default: a new random one each run; env PQCHECK_TOKEN)")
		allowPublic = fs.Bool("allow-public", false, "allow sweeping public address ranges, not just private LAN ranges")
		noOpen      = fs.Bool("no-open", false, "don't try to open a browser")
		noDNS       = fs.Bool("no-dns", false, "don't look up hostnames for IP addresses")
		timeout     = fs.Duration("timeout", 5*time.Second, "per-connection timeout")
		concurrency = fs.Int("concurrency", 32, "connections to make at once")
		rulesFile   = fs.String("rules", "", "use this rules.json instead of the built-in one")
	)
	fs.Usage = func() { fmt.Fprint(stderr, serveUsage); fs.PrintDefaults() }
	if err := fs.Parse(args); err != nil {
		return 2
	}
	r, err := rules.Load(*rulesFile)
	if err != nil {
		fmt.Fprintln(stderr, "pqcheck:", err)
		return 2
	}
	srv, err := web.New(web.Options{
		Token: *token, Idle: *idle, AllowPublic: *allowPublic, Version: version, Rules: r,
		Scan: scan.Options{Timeout: *timeout, SweepTimeout: min(*timeout, 2*time.Second), Concurrency: *concurrency, Rules: r, DNS: !*noDNS},
	})
	if err != nil {
		fmt.Fprintln(stderr, "pqcheck:", err)
		return 1
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(stderr, "pqcheck:", err)
		return 1
	}
	port := ln.Addr().(*net.TCPAddr).Port
	host, _, _ := net.SplitHostPort(*listen)
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = web.PrimaryIP()
	}
	local := fmt.Sprintf("http://localhost:%d/?t=%s", port, srv.Token())

	color, _ := useColor("auto", false, stdout)
	b := func(s string) string {
		if color {
			return "\033[1m" + s + "\033[0m"
		}
		return s
	}
	// link prints a URL with no color codes inside it, wrapped in an OSC 8
	// hyperlink so terminals that support it open exactly this address
	// instead of guessing where the link starts and ends.
	link := func(u string) string {
		if color {
			return "\033]8;;" + u + "\033\\" + u + "\033]8;;\033\\"
		}
		return u
	}
	fmt.Fprintf(stdout, "\n  %s %s\n\n", b("pqcheck web UI"), version)
	if host != "" {
		fmt.Fprintf(stdout, "  Open this link in your browser:\n\n    %s\n\n", link(fmt.Sprintf("http://%s/?t=%s", net.JoinHostPort(host, strconv.Itoa(port)), srv.Token())))
		fmt.Fprintf(stdout, "  On this machine you can also use %s\n\n", link(local))
		fmt.Fprintf(stdout, "  Access code: %s\n", b(srv.Token()))
		fmt.Fprintf(stdout, "  If the link opens without the code, go to http://%s and type it in.\n", net.JoinHostPort(host, strconv.Itoa(port)))
	} else {
		fmt.Fprintf(stdout, "  Open this link in your browser:\n\n    %s\n\n", link(local))
		fmt.Fprintf(stdout, "  Access code: %s\n", b(srv.Token()))
	}
	if *idle > 0 {
		fmt.Fprintf(stdout, "  Stops after %s with no activity, or press Ctrl+C.\n\n", *idle)
	} else {
		fmt.Fprintf(stdout, "  Press Ctrl+C to stop.\n\n")
	}
	if !*noOpen && !inContainer() {
		openBrowser(local)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	reason, err := srv.Serve(ctx, ln)
	if err != nil {
		fmt.Fprintln(stderr, "pqcheck:", err)
		return 1
	}
	fmt.Fprintf(stdout, "\n  pqcheck stopped (%s).\n", reason)
	return 0
}

func inContainer() bool {
	for _, f := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(f); err == nil {
			return true
		}
	}
	return false
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return // headless server: nothing to open
		}
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

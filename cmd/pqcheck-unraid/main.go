// Command pqcheck-unraid is the Unraid plugin's backend: one web-UI API call
// per process, request on stdin, answer on stdout.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/FugginOld/Unraid-pqcheck/internal/rules"
	"github.com/FugginOld/Unraid-pqcheck/internal/scan"
	"github.com/FugginOld/Unraid-pqcheck/internal/web"
)

var version = "dev" // set with -ldflags "-X main.version=..."

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: pqcheck-unraid info|scan|fixes")
		os.Exit(2)
	}
	r, err := rules.Load("")
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqcheck-unraid:", err)
		os.Exit(2)
	}
	// Same scan settings as the `pqcheck serve` defaults.
	srv, err := web.New(web.Options{Version: version, Rules: r,
		Scan: scan.Options{Timeout: 5 * time.Second, SweepTimeout: 2 * time.Second, Concurrency: 32, Rules: r, DNS: true}})
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqcheck-unraid:", err)
		os.Exit(1)
	}
	os.Exit(srv.Stdio(context.Background(), os.Args[1], os.Stdin, os.Stdout))
}

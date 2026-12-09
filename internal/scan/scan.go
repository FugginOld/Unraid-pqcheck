// Package scan runs probes against many targets at once. The CLI and the
// web UI both use it, so they always agree.
package scan

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/FugginOld/Unraid-pqcheck/internal/probe"
	"github.com/FugginOld/Unraid-pqcheck/internal/rules"
	"github.com/FugginOld/Unraid-pqcheck/internal/target"
)

// Options control a scan.
type Options struct {
	Timeout      time.Duration // per connection for targets the user named
	SweepTimeout time.Duration // per connection for subnet/bare-host targets (mostly closed ports)
	Concurrency  int
	Rules        *rules.Rules
	DNS          bool // look up reverse-DNS names for IP targets
}

// Run probes every target. onResult, if set, is called once per target as it
// finishes (never concurrently), already carrying its hostname and CLOSED
// status. The returned slice is in the same order as targets.
func Run(ctx context.Context, targets []target.Target, opt Options, onResult func(i int, r probe.Result)) []probe.Result {
	if opt.Concurrency < 1 {
		opt.Concurrency = 16
	}
	if opt.SweepTimeout <= 0 {
		opt.SweepTimeout = opt.Timeout
	}
	names := &resolver{}
	results := make([]probe.Result, len(targets))
	sem := make(chan struct{}, opt.Concurrency)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(i int, t target.Target) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			po := probe.Options{Timeout: opt.Timeout, Rules: opt.Rules}
			if t.Implicit {
				po.Timeout = min(opt.Timeout, opt.SweepTimeout)
			}
			var res probe.Result
			if t.Proto == "ssh" {
				res = probe.SSH(ctx, t.String(), t.Addr(), po)
			} else {
				res = probe.TLS(ctx, t.String(), t.Addr(), t.SNI, po)
			}
			res.Host, res.Port = t.Host, t.Port
			if t.Implicit && res.Status == probe.StatusError && IsClosed(res.Error) {
				res.Status = probe.StatusClosed
			}
			if t.Name != "" {
				res.Hostname = t.Name // the name the mesh VPN gave this device
			} else if opt.DNS && res.Status != probe.StatusClosed {
				res.Hostname = names.lookup(ctx, t.Host)
			}
			mu.Lock()
			results[i] = res
			if onResult != nil {
				onResult(i, res)
			}
			mu.Unlock()
		}(i, t)
	}
	wg.Wait()
	return results
}

// IsClosed reports whether a probe error just means nothing is listening.
func IsClosed(msg string) bool {
	return strings.Contains(msg, "refused") || strings.Contains(msg, "timed out connecting") ||
		strings.Contains(msg, "no route to host") || strings.Contains(msg, "host is down") ||
		strings.Contains(msg, "network is unreachable")
}

// resolver caches reverse-DNS lookups so each IP is looked up once.
type resolver struct {
	mu   sync.Mutex
	seen map[string]*entry
}

type entry struct {
	once sync.Once
	name string
}

func (r *resolver) lookup(ctx context.Context, host string) string {
	if _, err := netip.ParseAddr(host); err != nil {
		return "" // already a name
	}
	r.mu.Lock()
	if r.seen == nil {
		r.seen = map[string]*entry{}
	}
	e, ok := r.seen[host]
	if !ok {
		e = &entry{}
		r.seen[host] = e
	}
	r.mu.Unlock()
	e.once.Do(func() {
		lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if ns, err := net.DefaultResolver.LookupAddr(lctx, host); err == nil && len(ns) > 0 {
			e.name = strings.TrimSuffix(ns[0], ".")
		}
	})
	return e.name
}

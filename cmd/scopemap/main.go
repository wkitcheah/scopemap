// Command scopemap performs passive-only external attack surface discovery.
// It queries public third-party records (e.g. Certificate Transparency logs)
// and never sends traffic to the target or to any discovered host.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/wkitcheah/scopemap/internal/collectors"
	"github.com/wkitcheah/scopemap/internal/collectors/certspotter"
	"github.com/wkitcheah/scopemap/internal/collectors/ctlogs"
	"github.com/wkitcheah/scopemap/internal/collectors/doh"
	"github.com/wkitcheah/scopemap/internal/collectors/rdap"
	"github.com/wkitcheah/scopemap/internal/model"
	"github.com/wkitcheah/scopemap/internal/scope"
)

const (
	defaultRunTimeout = 5 * time.Minute
	maxRunTimeout     = 30 * time.Minute
)

func defaultCollectors(p scope.Policy) []collectors.Collector {
	return []collectors.Collector{ctlogs.New(p), certspotter.New(p), doh.New(p), rdap.New(p)}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, defaultCollectors))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, build func(scope.Policy) []collectors.Collector) int {
	fs := flag.NewFlagSet("scopemap", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scopePath := fs.String("scope", "", "path to scope policy JSON (required)")
	target := fs.String("target", "", "target domain to map (required)")
	asJSON := fs.Bool("json", false, "emit JSON instead of a table")
	dedupe := fs.Bool("dedupe", false, "merge records for the same name and type from different sources into one row (source becomes a comma-separated list)")
	runTimeout := fs.Duration("timeout", defaultRunTimeout, "overall time limit for the whole run, e.g. 90s or 10m (max 30m; each upstream request still has its own 10s limit)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "scopemap: passive-only attack surface discovery (no probes are sent to targets).")
		fmt.Fprintln(stderr, "Only use on assets you are authorized to assess.\n\nUsage: scopemap --scope <policy.json> --target <domain> [--json] [--dedupe] [--timeout 5m]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *scopePath == "" || *target == "" {
		fmt.Fprintln(stderr, "error: --scope and --target are both required")
		fs.Usage()
		return 2
	}

	if *runTimeout <= 0 || *runTimeout > maxRunTimeout {
		fmt.Fprintf(stderr, "error: --timeout must be greater than 0 and at most %s\n", maxRunTimeout)
		return 2
	}

	policy, err := scope.LoadPolicy(*scopePath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	vt, err := scope.NewValidatedTarget(*target, policy)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}

	ctx, cancel := context.WithTimeout(ctx, *runTimeout)
	defer cancel()

	assets := []model.Asset{}
	failed := false
	for _, c := range build(policy) {
		got, err := c.Collect(ctx, vt)
		if errors.Is(err, collectors.ErrUnsupportedTarget) {
			fmt.Fprintf(stderr, "note: collector %s skipped: %v\n", c.Name(), err)
			continue
		}
		if err != nil {
			fmt.Fprintf(stderr, "warning: collector %s failed: %v\n", c.Name(), err)
			failed = true
		}
		// Keep whatever a collector returned, even alongside an error
		// (a collector may succeed for some queries and fail for others).
		assets = append(assets, got...)
	}
	if *dedupe {
		assets = model.Dedupe(assets)
	}
	sort.SliceStable(assets, func(i, j int) bool {
		a, b := assets[i], assets[j]
		if a.Name() != b.Name() {
			return a.Name() < b.Name()
		}
		if a.TypeLabel() != b.TypeLabel() {
			return a.TypeLabel() < b.TypeLabel()
		}
		return a.Source < b.Source
	})

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(assets); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
	} else {
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ASSET\tTYPE\tSOURCE\tFIRST SEEN\tLAST SEEN")
		for _, a := range assets {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", a.Name(), a.TypeLabel(), a.Source, day(a.FirstSeen), day(a.LastSeen))
		}
		tw.Flush()
	}
	if failed {
		return 1
	}
	return 0
}

func day(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format("2006-01-02")
}

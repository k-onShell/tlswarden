// Command tlswarden audits the TLS setup of one or more servers.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"time"

	"tlswarden/internal/audit"
)

type outcome struct {
	audit.Report
	Error string `json:"error,omitempty"`
}

func main() { os.Exit(run()) }

func run() int {
	asJSON := flag.Bool("json", false, "print JSON")
	days := flag.Int("days", 21, "warn when a certificate expires within this many days")
	timeout := flag.Duration("timeout", 5*time.Second, "timeout per connection")
	workers := flag.Int("workers", 8, "servers audited at the same time")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Usage: tlswarden [options] host[:port] ...")
		flag.PrintDefaults()
		fmt.Fprintln(flag.CommandLine.Output(), "\nExit codes: 0 ok, 1 critical finding, 2 error")
	}
	flag.Parse()
	if flag.NArg() == 0 || *workers < 1 {
		flag.Usage()
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	// Each worker writes only to its own indexes, which keeps the input order.
	targets := flag.Args()
	outcomes := make([]outcome, len(targets))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(*workers, len(targets)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				report, err := audit.Run(ctx, targets[i], audit.Options{Timeout: *timeout, ExpiryDays: *days})
				outcomes[i] = outcome{Report: report}
				if err != nil {
					outcomes[i].Error = err.Error()
				}
			}
		}()
	}
	for i := range targets {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	if *asJSON {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(outcomes); err != nil {
			fmt.Fprintln(os.Stderr, "tlswarden:", err)
			return 2
		}
	} else {
		printText(outcomes)
	}

	code := 0
	for _, o := range outcomes {
		if o.Error != "" {
			return 2
		}
		if o.Worst() == audit.Critical {
			code = 1
		}
	}
	return code
}

func printText(outcomes []outcome) {
	for _, o := range outcomes {
		fmt.Println(o.Target)
		if o.Error != "" {
			fmt.Printf("  ERROR     %s\n\n", o.Error)
			continue
		}
		fmt.Printf("  Protocols %s\n  Cipher    %s\n  Expires   %s\n",
			strings.Join(o.Versions, ", "), o.Cipher, o.Expires.Format(time.DateOnly))
		for _, f := range o.Findings {
			fmt.Printf("  %-9s %s\n", f.Severity, f.Message)
		}
		if len(o.Findings) == 0 {
			fmt.Println("  OK        no problems found")
		}
		fmt.Println()
	}
}

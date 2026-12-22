package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/SuppieRK/rfc-tests/contracts"
	"github.com/SuppieRK/rfc-tests/internal/verify"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

type command struct {
	input, report, format string
	verbose               bool
	filter                []string
	options               verify.Options
}

func (c *command) flags(diagnostics io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(diagnostics)
	fs.Usage = func() {
		_, _ = fmt.Fprintln(diagnostics, "Usage: rfc-tests verify --target FILE [options]")
		fs.PrintDefaults()
	}
	fs.StringVar(&c.input, "target", "", "origin-1 JSON configuration (required)")
	fs.StringVar(&c.report, "report", "-", "report path, or - for stdout")
	fs.StringVar(&c.format, "format", cmp.Or(os.Getenv("RFC_TESTS_FORMAT"), "json"), "json, csv, markdown or text (default from RFC_TESTS_FORMAT)")
	fs.BoolVar(&c.verbose, "verbose", false, "include passes, readiness, evidence and all gaps in text and Markdown")
	fs.StringVar(&c.options.FailOn, "fail-on", cmp.Or(os.Getenv("RFC_TESTS_FAIL_ON"), "none"), "none, violation, warning or incomplete (default from RFC_TESTS_FAIL_ON)")

	fs.Func("only", "comma-separated subset of http1,http2,http3,websocket,sse", func(s string) error {
		c.filter = []string{}
		if s != "" {
			for part := range strings.SplitSeq(s, ",") {
				c.filter = append(c.filter, strings.TrimSpace(part))
			}
		}
		return nil
	})

	fs.DurationVar(&c.options.Wait, "wait", 0, "startup window for retrying readiness and matching HTTP/2 or HTTP/3 files")
	fs.DurationVar(&c.options.Timeout, "timeout", 5*time.Second, "deadline per exchange")
	fs.StringVar(&c.options.CADir, "ca-dir", "", "directory of named PEM trust bundles")
	return fs
}

func run(ctx context.Context, args []string, out, diagnostics io.Writer) int {
	var c command
	fs := c.flags(diagnostics)
	if len(args) == 0 || args[0] != "verify" {
		fs.Usage()
		if len(args) > 0 && (args[0] == "--help" || args[0] == "-h") {
			return 0
		}
		return 3
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 3
	}
	if c.input == "" || c.report == "" || fs.NArg() != 0 || c.options.Timeout <= 0 || c.options.Wait < 0 {
		fs.Usage()
		return 3
	}

	code, err := c.execute(ctx, out)
	if err != nil {
		// Diagnostics are best effort. Never mix them into report output.
		_, _ = fmt.Fprintln(diagnostics, "rfc-tests:", err)
		return 3
	}
	return code
}

func (c command) execute(ctx context.Context, out io.Writer) (code int, err error) {
	if !slices.Contains([]string{"none", "violation", "warning", "incomplete"}, c.options.FailOn) {
		return 3, fmt.Errorf("unknown --fail-on %q (choose none, violation, warning or incomplete)", c.options.FailOn)
	}
	name, err := formatName(c.format)
	if err != nil {
		return 3, err
	}
	data, err := os.ReadFile(c.input)
	if err != nil {
		return 3, err
	}
	t, err := contracts.Parse(data)
	if err != nil {
		return 3, err
	}
	jobs, err := t.Select(c.filter)
	if err != nil {
		return 3, err
	}

	// Open before contacting the origin and publish only a complete report.
	written := false
	if c.report != "-" {
		var file *os.File
		file, err = openReport(c.input, c.report)
		if err != nil {
			return 3, err
		}
		out = file
		defer func() { err = errors.Join(err, finishReport(file, c.report, written)) }()
	}
	r := verify.Run(ctx, t, jobs, c.options)
	raw, err := render(r, name, c.verbose)
	if err != nil {
		return 3, err
	}
	_, err = out.Write(raw)
	written = err == nil
	return r.ExitCode(), err
}

func openReport(input, report string) (*os.File, error) {
	source, err := os.Stat(input)
	if err != nil {
		return nil, err
	}
	mode := os.FileMode(0644)
	if dest, e := os.Stat(report); e == nil {
		if os.SameFile(source, dest) {
			return nil, errors.New("target and report must be different files")
		}
		if !dest.Mode().IsRegular() {
			return nil, errors.New("report must be a regular file")
		}
		mode &= dest.Mode().Perm()
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	tmp := filepath.Join(filepath.Dir(report), ".rfc-tests-"+rand.Text())
	return os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
}

func finishReport(file *os.File, report string, written bool) error {
	err := file.Close()
	if written && err == nil {
		err = os.Rename(file.Name(), report)
		if err == nil {
			return nil
		}
	}
	return errors.Join(err, os.Remove(file.Name()))
}

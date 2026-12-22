package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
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

func run(ctx context.Context, args []string, out, diagnostics io.Writer) int {
	fail := func(err error) int { fmt.Fprintln(diagnostics, "rfc-tests:", err); return 3 }
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(diagnostics)
	fs.Usage = func() {
		fmt.Fprintln(diagnostics, "Usage: rfc-tests verify --target FILE [options]")
		fs.PrintDefaults()
	}
	input := fs.String("target", "", "origin-1 JSON configuration (required)")
	report := fs.String("report", "-", "report path, or - for stdout")
	format := fs.String("format", cmp.Or(os.Getenv("RFC_TESTS_FORMAT"), "json"), "json, csv, markdown or text (default from RFC_TESTS_FORMAT)")
	verbose := fs.Bool("verbose", false, "include passes, readiness, evidence and all gaps in text and Markdown")
	policy := fs.String("fail-on", cmp.Or(os.Getenv("RFC_TESTS_FAIL_ON"), "none"), "none, violation, warning or incomplete (default from RFC_TESTS_FAIL_ON)")
	var filter []string
	fs.Func("only", "comma-separated subset of http1,http2,http3,websocket,sse", func(s string) error {
		filter = []string{}
		if s != "" {
			for _, part := range strings.Split(s, ",") {
				filter = append(filter, strings.TrimSpace(part))
			}
		}
		return nil
	})
	var opt verify.Options
	fs.DurationVar(&opt.Wait, "wait", 0, "startup window for retrying readiness and matching HTTP/2 or HTTP/3 files")
	fs.DurationVar(&opt.Timeout, "timeout", 5*time.Second, "deadline per exchange")
	fs.StringVar(&opt.CADir, "ca-dir", "", "directory of named PEM trust bundles")
	if len(args) == 0 || args[0] != "verify" {
		fs.Usage()
		if len(args) > 0 && (args[0] == "--help" || args[0] == "-h") {
			return 0
		}
		return 3
	}
	if err := fs.Parse(args[1:]); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 3
	}
	if *input == "" || *report == "" || fs.NArg() != 0 || opt.Timeout <= 0 || opt.Wait < 0 {
		fs.Usage()
		return 3
	}
	switch *policy {
	case "none", "violation", "warning", "incomplete":
		opt.FailOn = *policy
	default:
		return fail(fmt.Errorf("unknown --fail-on %q (choose none, violation, warning or incomplete)", *policy))
	}
	name, err := formatName(*format)
	if err != nil {
		return fail(err)
	}
	data, err := os.ReadFile(*input)
	if err != nil {
		return fail(err)
	}
	t, err := contracts.Parse(data)
	if err != nil {
		return fail(err)
	}
	jobs, err := t.Select(filter)
	if err != nil {
		return fail(err)
	}
	var file *os.File
	if *report != "-" {
		source, err := os.Stat(*input)
		if err != nil {
			return fail(err)
		}
		mode := os.FileMode(0644)
		if dest, e := os.Stat(*report); e == nil {
			if os.SameFile(source, dest) {
				return fail(fmt.Errorf("target and report must be different files"))
			}
			if !dest.Mode().IsRegular() {
				return fail(fmt.Errorf("report must be a regular file"))
			}
			mode &= dest.Mode().Perm()
		} else if !os.IsNotExist(e) {
			return fail(e)
		}
		tmp := filepath.Join(filepath.Dir(*report), ".rfc-tests-"+rand.Text())
		file, err = os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return fail(err)
		}
		defer func() {
			if file != nil {
				file.Close()
			}
			os.Remove(tmp)
		}()
	}
	r := verify.Run(ctx, t, jobs, opt)
	raw, err := render(r, name, *verbose)
	if err != nil {
		return fail(err)
	}
	if *report == "-" {
		_, err = out.Write(raw)
	} else {
		_, err = file.Write(raw)
		tmp := file.Name()
		closeErr := file.Close()
		file = nil
		if err == nil {
			err = closeErr
		}
		if err == nil {
			err = os.Rename(tmp, *report)
		}
	}
	if err != nil {
		return fail(err)
	}
	return r.ExitCode()
}

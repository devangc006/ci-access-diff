package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/devangc006/ci-access-diff/internal/config"
	"github.com/devangc006/ci-access-diff/internal/diff"
	"github.com/devangc006/ci-access-diff/internal/graph"
	"github.com/devangc006/ci-access-diff/internal/parser"
	"github.com/devangc006/ci-access-diff/internal/report"
	"github.com/devangc006/ci-access-diff/internal/resolver"
	"github.com/devangc006/ci-access-diff/internal/rules"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ci-access-diff", flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String("format", "markdown", "output format: markdown or json")
	failOn := fs.String("fail-on", "high", "exit non-zero when new findings meet severity: high, medium, low, or none")

	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: ci-access-diff [flags] <base-dir> <head-dir>")
		fmt.Fprintln(stderr)
		fmt.Fprintln(stderr, "Compare GitHub Actions workflow access between two directories.")
		fmt.Fprintln(stderr, "Each directory may be a repo root (containing .github/workflows) or a workflows folder.")
		fmt.Fprintln(stderr)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 2 {
		fs.Usage()
		return 2
	}

	normFormat := strings.ToLower(strings.TrimSpace(*format))
	if normFormat != "markdown" && normFormat != "json" {
		fmt.Fprintf(stderr, "error: invalid --format %q (expected markdown or json)\n", *format)
		return 2
	}

	normFailOn := strings.ToLower(strings.TrimSpace(*failOn))
	failOnExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "fail-on" {
			failOnExplicit = true
		}
	})
	switch normFailOn {
	case "high", "medium", "low", "info", "none":
	default:
		fmt.Fprintf(stderr, "error: invalid --fail-on %q (expected high, medium, low, info, or none)\n", *failOn)
		return 2
	}

	baseDir, headDir := fs.Arg(0), fs.Arg(1)

	baseWFs, err := parser.LoadDir(baseDir)
	if err != nil {
		fmt.Fprintf(stderr, "error loading base workflows: %v\n", err)
		return 2
	}
	headWFs, err := parser.LoadDir(headDir)
	if err != nil {
		fmt.Fprintf(stderr, "error loading head workflows: %v\n", err)
		return 2
	}

	ctx := context.Background()
	baseReader := resolver.NewLocalFileReader(baseDir)
	headReader := resolver.NewLocalFileReader(headDir)

	// Always load optional config strictly from the base commit so a PR cannot
	// silence its own warnings.
	cfg, err := config.LoadFromReader(ctx, baseReader)
	if err != nil {
		fmt.Fprintf(stderr, "error loading base config: %v\n", err)
		return 2
	}
	if !failOnExplicit && cfg.FailOn != "" {
		normFailOn = cfg.FailOn
	}

	baseResolver := resolver.New(baseReader)
	headResolver := resolver.New(headReader)

	baseGraph := graph.BuildWithResolver(ctx, baseWFs, baseResolver)
	headGraph := graph.BuildWithResolver(ctx, headWFs, headResolver)

	registry := rules.DefaultRegistry()
	registry.Evaluate(baseGraph)
	registry.Evaluate(headGraph)

	res := cfg.Apply(diff.Compare(baseGraph, headGraph))

	var out string
	switch normFormat {
	case "json":
		out, err = report.FormatJSON(res)
		if err != nil {
			fmt.Fprintf(stderr, "error formatting JSON report: %v\n", err)
			return 2
		}
	default:
		out = report.FormatMarkdown(res)
	}

	fmt.Fprint(stdout, out)

	if res.ExceedsThreshold(normFailOn) {
		return 1
	}
	return 0
}

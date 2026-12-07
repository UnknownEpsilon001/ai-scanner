package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/UnknownEpsilon001/ai-scanner/internal/check"
	"github.com/UnknownEpsilon001/ai-scanner/internal/source"
)

const usage = `Usage:
  agent-config check [--json]
  agent-config diff --base <ref> [--json]
  agent-config diff --staged [--json]

Exit codes: 0 complete, 1 changes require review, 2 incomplete or invalid arguments.
`

func main() {
	dir, err := os.Getwd()
	if err != nil {
		dir = ""
	}
	os.Exit(run(dir, os.Args[1:], os.Stdout, os.Stderr))
}

type options struct {
	mode, base   string
	staged, json bool
}

func parse(args []string) (options, error) {
	o := options{json: slices.Contains(args, "--json") || slices.Contains(args, "--json=true")}
	if len(args) == 0 || (args[0] != "check" && args[0] != "diff") {
		return o, errors.New("Expected check or diff. Run agent-config --help for usage")
	}
	o.mode = args[0]
	flags := flag.NewFlagSet(o.mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	jsonOutput := flags.Bool("json", false, "write JSON")
	if o.mode == "diff" {
		flags.StringVar(&o.base, "base", "", "base Git ref")
		flags.BoolVar(&o.staged, "staged", false, "compare the index with HEAD")
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return o, errors.New("Invalid command arguments. Run agent-config --help for usage")
	}
	if o.mode == "diff" && (o.staged == (o.base != "") || strings.HasPrefix(o.base, "-")) {
		return o, errors.New("Choose exactly one of --base <ref> and --staged")
	}
	o.json = *jsonOutput
	return o, nil
}

func run(dir string, args []string, stdout, stderr io.Writer) int {
	if helpRequested(args) {
		if _, err := io.WriteString(stdout, usage); err != nil {
			return 2
		}
		return 0
	}
	o, err := parse(args)
	if err != nil {
		return output(check.Failure(o.mode, err.Error()), o.json, stdout, stderr)
	}
	if dir == "" {
		return output(check.Failure(o.mode, "Could not determine the working directory"), o.json, stdout, stderr)
	}
	repo, err := source.Open(dir)
	if err != nil {
		return output(check.Failure(o.mode, err.Error()), o.json, stdout, stderr)
	}
	var report check.Report
	if o.mode == "check" {
		report = check.Inventory(repo.Worktree())
	} else {
		before, after := repo.Compare(o.base, o.staged)
		report = check.Compare(before, after)
	}
	return output(report, o.json, stdout, stderr)
}

func helpRequested(args []string) bool {
	if len(args) == 1 {
		return args[0] == "-h" || args[0] == "--help" || args[0] == "help"
	}
	return len(args) == 2 && (args[0] == "check" || args[0] == "diff") && (args[1] == "-h" || args[1] == "--help")
}

func output(report check.Report, asJSON bool, stdout, stderr io.Writer) int {
	var err error
	if asJSON {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		err = encoder.Encode(report)
	} else {
		_, err = io.WriteString(stdout, textReport(report))
	}
	if err != nil {
		fmt.Fprintln(stderr, "Could not write the report.")
		return 2
	}
	return report.ExitCode()
}

func textReport(report check.Report) string {
	var out strings.Builder
	fmt.Fprintln(&out, "Agent Config Check —", strings.ReplaceAll(report.Status, "_", " "))
	if report.Inventory != nil {
		for _, item := range *report.Inventory {
			fmt.Fprintf(&out, "  %s  %s  %s\n", filePosition(item.File, item.Line), item.Key, item.Description)
		}
		if len(*report.Inventory) == 0 && report.Status == "ok" {
			fmt.Fprintln(&out, "  No supported repository settings found.")
		}
	}
	for _, finding := range report.Findings {
		label := "INFO"
		if finding.RequiresReview {
			label = "REVIEW"
		}
		fmt.Fprintf(&out, "\n%s  %s (%s)\n", label, finding.Summary, finding.Agent)
		fmt.Fprintf(&out, "File    %s (%s)\nKey     %s\n", filePosition(finding.File, finding.Line), finding.Revision, finding.Key)
		fmt.Fprintf(&out, "Before  %s\nAfter   %s\nReview  %s\n", finding.Before, finding.After, finding.Review)
	}
	for _, diagnostic := range report.Diagnostics {
		if diagnostic.File == "" {
			fmt.Fprintf(&out, "  %s\n", diagnostic.Message)
		} else {
			fmt.Fprintf(&out, "  %s  %s\n", diagnostic.File, diagnostic.Message)
		}
	}
	if report.Mode == "diff" && report.Status == "ok" && len(report.Findings) == 0 {
		fmt.Fprintln(&out, "  No changes to supported repository settings.")
	}
	return out.String()
}

func filePosition(path string, line *int) string {
	if line == nil {
		return path
	}
	return path + ":" + strconv.Itoa(*line)
}

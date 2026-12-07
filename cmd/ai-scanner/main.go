package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/UnknownEpsilon001/ai-scanner/internal/aiscan"
)

const usage = `AI Scanner

  ai-scanner scan --skill <dir> [--cisco <file>] [--snyk <file>]
                  [--catalog <file>] [--evidence <file>]... [--format text|json|markdown]
  ai-scanner self [--project <dir>] [--project-only] [--format text|json|markdown]
  ai-scanner fingerprint --skill <dir>
  ai-scanner record --skill <dir> --provider <cisco|snyk>
                    --report <file> --expected-digest <sha256>

Exit codes: 0 complete, 1 review required, 2 incomplete or invalid arguments.
The --json flag is shorthand for --format json.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout)) }

type files []string

func (f *files) String() string { return "" }
func (f *files) Set(path string) error {
	if len(*f) >= 16 {
		return errors.New("too many evidence files")
	}
	*f = append(*f, path)
	return nil
}

func run(args []string, out io.Writer) int {
	if len(args) == 0 || len(args) == 1 && slices.Contains([]string{"help", "--help", "-h"}, args[0]) {
		if _, err := io.WriteString(out, usage); err != nil {
			return 2
		}
		return 0
	}

	mode := args[0]
	report := aiscan.NewReport("unknown")
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	jsonOutput := flags.Bool("json", false, "emit JSON")
	reportFormat := ""
	requested := requestedFormat(args)
	if mode == "scan" || mode == "self" {
		flags.StringVar(&reportFormat, "format", "", "write text, JSON, or Markdown")
	}
	var skill, project, cisco, snyk, catalog, provider, vendorReport, expected string
	var evidence files
	var projectOnly bool
	switch mode {
	case "scan":
		flags.StringVar(&skill, "skill", "", "skill directory")
		flags.StringVar(&cisco, "cisco", "", "Cisco JSON file")
		flags.StringVar(&snyk, "snyk", "", "Snyk JSON file")
		flags.StringVar(&catalog, "catalog", "", "skills.sh API JSON file")
		flags.Var(&evidence, "evidence", "local audit record")
	case "self":
		flags.StringVar(&project, "project", ".", "project root")
		flags.BoolVar(&projectOnly, "project-only", false, "skip user-level skills")
	case "fingerprint":
		flags.StringVar(&skill, "skill", "", "skill directory")
	case "record":
		flags.StringVar(&skill, "skill", "", "skill directory")
		flags.StringVar(&provider, "provider", "", "audit provider")
		flags.StringVar(&vendorReport, "report", "", "provider JSON file")
		flags.StringVar(&expected, "expected-digest", "", "bundle digest before running the provider")
	default:
		report.Diagnostics = append(report.Diagnostics, "Unknown command. Run ai-scanner --help.")
		return printReport(out, report, requested)
	}
	report.Mode = mode
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		report.Diagnostics = append(report.Diagnostics, "Invalid arguments. Run ai-scanner --help.")
		if mode == "record" {
			requested = "json"
		}
		return printReport(out, report, requested)
	}
	format := reportFormat
	if *jsonOutput && format != "" && format != "json" {
		report.Diagnostics = append(report.Diagnostics, "Choose a single report format.")
		return printReport(out, report, "json")
	}
	if *jsonOutput {
		format = "json"
	}
	if format == "" {
		format = "text"
	}
	if !validFormat(format) {
		report.Diagnostics = append(report.Diagnostics, "Unsupported report format. Choose text, json, or markdown.")
		return printReport(out, report, "text")
	}
	if mode == "self" {
		return printReport(out, aiscan.Self(project, projectOnly), format)
	}
	if skill == "" {
		report.Diagnostics = append(report.Diagnostics, "Specify a skill directory with --skill.")
		if mode == "record" {
			format = "json"
		}
		return printReport(out, report, format)
	}
	bundle := aiscan.Scan(skill, filepath.Base(filepath.Clean(skill)))
	report.Target = bundle.Name
	report.Skills = append(report.Skills, bundle)
	if mode == "fingerprint" {
		if bundle.Digest == "" {
			return printReport(out, report, format)
		}
		if _, err := fmt.Fprintln(out, bundle.Digest); err != nil {
			return 2
		}
		return 0
	}
	if mode == "record" {
		data, err := aiscan.ReadReportFile(vendorReport)
		if err == nil {
			var record aiscan.AuditRecord
			record, err = aiscan.Record(provider, data, skill, expected, bundle.Digest)
			if err == nil {
				if json.NewEncoder(out).Encode(record) != nil {
					return 2
				}
				return 0
			}
		}
		report.Diagnostics = append(report.Diagnostics, err.Error())
		return printReport(out, report, "json")
	}
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "cisco", "snyk", "catalog":
			if strings.TrimSpace(f.Value.String()) == "" {
				report.Diagnostics = append(report.Diagnostics, "Requested audit path is empty for "+f.Name+".")
			}
		}
	})
	for _, input := range []struct{ provider, file string }{{"cisco", cisco}, {"snyk", snyk}, {"skills.sh", catalog}} {
		if input.file == "" {
			continue
		}
		data, err := aiscan.ReadReportFile(input.file)
		if err == nil {
			var audit aiscan.Audit
			audit, err = aiscan.Import(input.provider, data)
			if err == nil {
				report.Audits = append(report.Audits, audit)
				continue
			}
		}
		report.Diagnostics = append(report.Diagnostics, input.provider+": "+err.Error())
	}
	for _, input := range evidence {
		data, err := aiscan.ReadReportFile(input)
		if err == nil {
			var record aiscan.AuditRecord
			record, err = aiscan.LoadRecord(data)
			if err == nil {
				report.Audits = append(report.Audits, aiscan.CompareRecord(record, bundle.Digest))
				continue
			}
		}
		report.Diagnostics = append(report.Diagnostics, "Local audit record: "+err.Error())
	}
	return printReport(out, report, format)
}

func validFormat(format string) bool {
	return format == "text" || format == "json" || format == "markdown"
}

func requestedFormat(args []string) string {
	if slices.Contains(args, "--json") || slices.Contains(args, "--json=true") {
		return "json"
	}
	for i, arg := range args {
		if arg == "--format" && i+1 < len(args) && validFormat(args[i+1]) {
			return args[i+1]
		}
		if value, ok := strings.CutPrefix(arg, "--format="); ok && validFormat(value) {
			return value
		}
	}
	return "text"
}

func printReport(out io.Writer, report aiscan.Report, format string) int {
	code := report.Finish()
	if format == "json" {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		if encoder.Encode(report) != nil {
			return 2
		}
		return code
	}
	if format == "markdown" {
		if _, err := io.WriteString(out, markdownReport(report, code)); err != nil {
			return 2
		}
		return code
	}
	var body strings.Builder
	fmt.Fprintf(&body, "AI Scanner [%s]\n", report.Status)
	summary := summarize(report)
	fmt.Fprintf(&body, "%d skill bundles · %d skill files · %d review findings · %d informational findings\n",
		len(report.Skills), summary.skillFiles, summary.review, summary.info)
	for _, skill := range report.Skills {
		printScope(&body, skill)
	}
	if report.Instructions != nil {
		printScope(&body, *report.Instructions)
	}
	for _, audit := range report.Audits {
		fmt.Fprintf(&body, "\n%s  %s  %s (%s)\n", audit.Provider, audit.Binding, audit.Verdict, audit.Scope)
		if audit.Incomplete {
			fmt.Fprintln(&body, "  Provider scan reported incomplete coverage.")
		}
		for _, item := range audit.Catalog {
			fmt.Fprintf(&body, "  %s  %s  %s\n", item.Provider, item.Status, item.ScannedAt)
		}
		for _, finding := range audit.Findings {
			printFinding(&body, finding)
		}
	}
	if report.AgentConfig != nil {
		fmt.Fprintf(&body, "\nDeclared agent configuration [%s]\n", report.AgentConfig.Status)
		if report.AgentConfig.Inventory != nil {
			for _, item := range *report.AgentConfig.Inventory {
				fmt.Fprintf(&body, "  %s  %s  %s\n", item.File, item.Key, item.Description)
			}
		}
		for _, diagnostic := range report.AgentConfig.Diagnostics {
			fmt.Fprintf(&body, "  %s  %s\n", diagnostic.File, diagnostic.Message)
		}
	}
	for _, diagnostic := range report.Diagnostics {
		fmt.Fprintln(&body, "  ", diagnostic)
	}
	if _, err := io.WriteString(out, body.String()); err != nil {
		return 2
	}
	return code
}

func printScope(out io.Writer, scope aiscan.Bundle) {
	fmt.Fprintf(out, "\n%s  %d files, %d text files analyzed\n", scope.Name, scope.Files, scope.Analyzed)
	if scope.Digest != "" {
		fmt.Fprintln(out, "  Bundle SHA-256", scope.Digest)
	}
	for _, finding := range scope.Findings {
		printFinding(out, finding)
	}
	for _, diagnostic := range scope.Diagnostics {
		fmt.Fprintln(out, "  ", diagnostic)
	}
}

func printFinding(out io.Writer, f aiscan.Finding) {
	position := f.File
	if position != "" && f.Line > 0 {
		position += ":" + strconv.Itoa(f.Line)
	}
	fmt.Fprintf(out, "  %s  %s  %s  %s\n", f.Severity, f.Rule, position, f.Detail)
}

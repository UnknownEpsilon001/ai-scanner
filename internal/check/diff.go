package check

import (
	"reflect"
	"sort"
	"strings"

	"github.com/UnknownEpsilon001/ai-scanner/internal/source"
)

func Inventory(snapshot source.Snapshot) Report {
	report := newReport("check")
	entries, diagnostics := readEntries(snapshot)
	items := make([]InventoryItem, 0, len(entries))
	for _, configured := range entries {
		items = append(items, InventoryItem{location: configured.location, Description: configured.description})
	}
	sort.Slice(items, func(i, j int) bool {
		return locationLess(items[i].location, items[j].location)
	})
	report.Inventory = &items
	report.Diagnostics = diagnostics
	if len(diagnostics) > 0 {
		report.Status = "incomplete"
	}
	return report
}

func Compare(before, after source.Snapshot) Report {
	report := newReport("diff")
	old, baselineDiagnostics := readEntries(before)
	current, currentDiagnostics := readEntries(after)
	for i := range baselineDiagnostics {
		baselineDiagnostics[i].Message = "Baseline: " + baselineDiagnostics[i].Message
	}
	report.Diagnostics = append(baselineDiagnostics, currentDiagnostics...)

	for id, now := range current {
		if unavailable(report.Diagnostics, id.file) {
			continue
		}
		previous, existed := old[id]
		if !existed || !reflect.DeepEqual(previous.value, now.value) {
			report.Findings = append(report.Findings, change(previous, now))
		}
	}
	for id, previous := range old {
		if _, exists := current[id]; !exists && !unavailable(report.Diagnostics, id.file) {
			report.Findings = append(report.Findings, change(previous, entry{}))
		}
	}
	sort.Slice(report.Findings, func(i, j int) bool {
		a, b := report.Findings[i], report.Findings[j]
		if locationLess(a.location, b.location) {
			return true
		}
		if locationLess(b.location, a.location) {
			return false
		}
		return a.Summary < b.Summary
	})
	for _, finding := range report.Findings {
		if finding.RequiresReview {
			report.Status = "review_required"
			break
		}
	}
	if len(report.Diagnostics) > 0 {
		report.Status = "incomplete"
	}
	return report
}

func unavailable(diagnostics []source.Diagnostic, path string) bool {
	for _, diagnostic := range diagnostics {
		if diagnostic.File == "" || diagnostic.File == path || strings.HasPrefix(path, diagnostic.File+"/") {
			return true
		}
	}
	return false
}

func change(previous, now entry) Finding {
	finding := Finding{location: now.location, Before: previous.description, After: now.description, RequiresReview: true}
	if previous.File == "" {
		finding.Before = "Absent"
		finding.Summary = "Added " + now.Kind + " setting"
	} else if now.File == "" {
		finding.location = previous.location
		finding.Revision = "baseline"
		finding.After = "Absent"
		finding.Summary = "Removed " + previous.Kind + " setting"
		finding.Review = "Source location refers to the baseline."
		finding.RequiresReview = false
		return finding
	} else {
		finding.Summary = "Changed " + now.Kind + " setting"
	}
	finding.Revision = "target"
	switch now.Kind {
	case "hook":
		finding.Review = "Inspect the hook and any referenced script before approving."
	case "mcp":
		finding.Review = "Verify the declared MCP server and how the agent would connect to it."
	case "permission":
		finding.Review = "Verify that the declared permission matches the intended scope."
	}
	return finding
}

func locationLess(a, b location) bool {
	if a.File != b.File {
		return a.File < b.File
	}
	if a.Line != nil && b.Line != nil && *a.Line != *b.Line {
		return *a.Line < *b.Line
	}
	if (a.Line == nil) != (b.Line == nil) {
		return a.Line != nil
	}
	return a.Key < b.Key
}

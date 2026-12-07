package check

import "github.com/UnknownEpsilon001/ai-scanner/internal/source"

type location struct {
	Agent string `json:"agent"`
	Kind  string `json:"kind"`
	File  string `json:"file"`
	Key   string `json:"key"`
	Line  *int   `json:"line"`
}

type Finding struct {
	location
	Revision       string `json:"revision"`
	Before         string `json:"before"`
	After          string `json:"after"`
	Summary        string `json:"summary"`
	Review         string `json:"review"`
	RequiresReview bool   `json:"requires_review"`
}

type InventoryItem struct {
	location
	Description string `json:"description"`
}

type Report struct {
	SchemaVersion int                 `json:"schema_version"`
	Mode          string              `json:"mode"`
	Status        string              `json:"status"`
	Findings      []Finding           `json:"findings"`
	Diagnostics   []source.Diagnostic `json:"diagnostics"`
	Inventory     *[]InventoryItem    `json:"inventory,omitempty"`
}

func newReport(mode string) Report {
	return Report{SchemaVersion: 1, Mode: mode, Status: "ok", Findings: []Finding{}, Diagnostics: []source.Diagnostic{}}
}

func Failure(mode, message string) Report {
	report := newReport(mode)
	report.Status = "incomplete"
	report.Diagnostics = append(report.Diagnostics, source.Diagnostic{Message: message})
	if mode == "check" {
		items := []InventoryItem{}
		report.Inventory = &items
	}
	return report
}

func (r Report) ExitCode() int {
	switch r.Status {
	case "review_required":
		return 1
	case "incomplete":
		return 2
	default:
		return 0
	}
}

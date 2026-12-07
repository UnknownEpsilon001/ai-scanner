package aiscan

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

type Audit struct {
	Provider   string         `json:"provider"`
	Scope      string         `json:"scope"`
	Binding    string         `json:"binding"`
	Verdict    string         `json:"verdict"`
	Incomplete bool           `json:"incomplete"`
	Findings   []Finding      `json:"findings"`
	Catalog    []CatalogAudit `json:"catalog_audits,omitempty"`
}

type CatalogAudit struct {
	Provider  string `json:"provider"`
	Status    string `json:"status"`
	ScannedAt string `json:"scanned_at,omitempty"`
}

type AuditRecord struct {
	SchemaVersion int    `json:"schema_version"`
	BundleSHA256  string `json:"bundle_sha256"`
	Audit         Audit  `json:"audit"`
}

func ReadReportFile(name string) ([]byte, error) {
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("Report is missing or is not a regular file.")
	}
	const maxReport = 8 << 20
	if info.Size() > maxReport {
		return nil, errors.New("Report exceeds the size limit.")
	}
	in, err := os.Open(name)
	if err != nil {
		return nil, errors.New("Report could not be opened.")
	}
	defer in.Close()
	opened, err := in.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		return nil, errors.New("Report changed while opening it.")
	}
	data, err := io.ReadAll(io.LimitReader(in, maxReport+1))
	if err != nil || len(data) > maxReport {
		return nil, errors.New("Report could not be read within the size limit.")
	}
	return bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf}), nil
}

func Import(provider string, data []byte) (Audit, error) {
	out := Audit{Provider: provider, Binding: "unverifiable", Verdict: "no_review_findings_reported", Findings: []Finding{}}
	switch provider {
	case "cisco":
		out.Scope = "skill_directory_input"
		if !importCisco(data, &out) {
			return Audit{}, errors.New("Unrecognized Cisco single-skill JSON report.")
		}
	case "snyk":
		out.Scope = "skill_input"
		if !importSnyk(data, &out) {
			return Audit{}, errors.New("Unrecognized Snyk v0.5.x or v0.6 JSON report.")
		}
	case "skills.sh":
		out.Scope = "public_catalog_entry"
		if !importCatalog(data, &out) {
			return Audit{}, errors.New("Unrecognized skills.sh audit API response.")
		}
	default:
		return Audit{}, errors.New("Unknown audit provider.")
	}
	return out, nil
}

var ruleToken = regexp.MustCompile(`^[A-Z0-9_:-]{1,72}$`)

func providerFinding(rule, severity, file string, line int) Finding {
	if !ruleToken.MatchString(rule) {
		rule = "PROVIDER_FINDING"
	}
	switch severity {
	case "critical", "high", "medium", "low", "warning", "info":
	default:
		severity = "warning"
	}
	if path.IsAbs(file) || path.Clean(file) != file || strings.HasPrefix(file, "../") {
		file = ""
	}
	if line < 1 || line > 1000000 || file == "" {
		line = 0
	}
	return Finding{rule, severity, SafeName(file, ""), line, "Provider reported a finding. Read the original report in a trusted viewer.", "provider_report"}
}

func addProvider(out *Audit, f Finding) {
	if len(out.Findings) >= maxFindings {
		out.Incomplete = true
		return
	}
	out.Findings = append(out.Findings, f)
	if f.Severity != "info" {
		out.Verdict = "findings_reported"
	}
}

func importCisco(data []byte, out *Audit) bool {
	var report struct {
		Safe     *bool `json:"is_safe"`
		Findings *[]struct {
			Rule     string `json:"rule_id"`
			Severity string `json:"severity"`
			File     string `json:"file_path"`
			Line     int    `json:"line_number"`
		} `json:"findings"`
	}
	if json.Unmarshal(data, &report) != nil || report.Safe == nil || report.Findings == nil {
		return false
	}
	for _, f := range *report.Findings {
		if strings.HasPrefix(f.Rule, "SKILL_LOAD_") {
			out.Incomplete = true
		}
		addProvider(out, providerFinding(f.Rule, strings.ToLower(f.Severity), strings.ReplaceAll(f.File, "\\", "/"), f.Line))
	}
	if !*report.Safe {
		out.Verdict = "findings_reported"
	}
	return true
}

func hasValue(raw json.RawMessage) bool {
	return len(raw) > 0 && !bytes.Equal(raw, []byte("null"))
}

func importSnyk(data []byte, out *Audit) bool {
	if results, ok := snykRiskPaths(data); ok {
		return importSnykRisks(results, out)
	}
	var report map[string]struct {
		Error   json.RawMessage `json:"error"`
		Servers *[]struct {
			Error     json.RawMessage `json:"error"`
			Signature json.RawMessage `json:"signature"`
			Server    struct {
				Type string `json:"type"`
			} `json:"server"`
		} `json:"servers"`
		Issues *[]struct {
			Code string `json:"code"`
		} `json:"issues"`
	}
	if json.Unmarshal(data, &report) != nil || len(report) == 0 {
		return false
	}
	keys := make([]string, 0, len(report))
	for key := range report {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		entry := report[key]
		if entry.Servers == nil && entry.Issues == nil && !hasValue(entry.Error) {
			return false
		}
		if hasValue(entry.Error) || entry.Servers == nil || entry.Issues == nil {
			out.Incomplete = true
		}
		hasSkill := false
		if entry.Servers != nil {
			for _, entity := range *entry.Servers {
				if entity.Server.Type == "skill" {
					hasSkill = true
				}
				if hasValue(entity.Error) || !hasValue(entity.Signature) || entity.Server.Type != "skill" {
					out.Incomplete = true
				}
			}
		}
		if !hasSkill {
			out.Incomplete = true
		}
		if entry.Issues == nil {
			continue
		}
		for _, issue := range *entry.Issues {
			level := "warning"
			switch {
			case strings.HasPrefix(issue.Code, "E"):
				level = "high"
			case strings.HasPrefix(issue.Code, "X"):
				out.Incomplete = true
			}
			addProvider(out, providerFinding(issue.Code, level, "", 0))
		}
	}
	return true
}

type snykRiskPath struct {
	Path    string            `json:"path"`
	Error   json.RawMessage   `json:"error"`
	Servers []json.RawMessage `json:"server_risks"`
	Skills  []struct {
		Error json.RawMessage `json:"error"`
		Risks *map[string]struct {
			Locations []struct {
				Start struct {
					Path string `json:"path"`
					Line int    `json:"line"`
				} `json:"start"`
			} `json:"locations"`
		} `json:"risk_indexes"`
	} `json:"skill_risks"`
}

func snykRiskPaths(data []byte) ([]snykRiskPath, bool) {
	var response struct {
		Paths *[]snykRiskPath `json:"scan_path_responses"`
	}
	if json.Unmarshal(data, &response) != nil || response.Paths == nil {
		return nil, false
	}
	return *response.Paths, true
}

func importSnykRisks(results []snykRiskPath, out *Audit) bool {
	if len(results) == 0 {
		out.Incomplete = true
	}
	for _, result := range results {
		if hasValue(result.Error) || len(result.Servers) != 0 || len(result.Skills) == 0 {
			out.Incomplete = true
		}
		for _, skill := range result.Skills {
			if hasValue(skill.Error) || skill.Risks == nil {
				out.Incomplete = true
				continue
			}
			keys := make([]string, 0, len(*skill.Risks))
			for key := range *skill.Risks {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				risk := (*skill.Risks)[key]
				var file string
				var line int
				if len(risk.Locations) > 0 {
					file, line = risk.Locations[0].Start.Path, risk.Locations[0].Start.Line
				}
				addProvider(out, providerFinding(strings.ToUpper(key), "warning", file, line))
			}
		}
	}
	return true
}

func importCatalog(data []byte, out *Audit) bool {
	var report struct {
		ID     string `json:"id"`
		Audits *[]struct {
			Slug      string `json:"slug"`
			Status    string `json:"status"`
			AuditedAt string `json:"auditedAt"`
		} `json:"audits"`
	}
	if json.Unmarshal(data, &report) != nil || report.ID == "" || report.Audits == nil {
		return false
	}
	if len(*report.Audits) == 0 {
		out.Incomplete = true
	}
	for _, item := range *report.Audits {
		provider := "catalog-partner"
		switch item.Slug {
		case "snyk", "socket", "agent-trust-hub", "runlayer", "zeroleaks":
			provider = item.Slug
		}
		entry := CatalogAudit{Provider: provider, Status: "unknown"}
		if at, err := time.Parse(time.RFC3339Nano, item.AuditedAt); err == nil {
			entry.ScannedAt = at.UTC().Format(time.RFC3339)
		}
		switch item.Status {
		case "pass":
			entry.Status = "pass"
		case "warn", "fail":
			entry.Status = item.Status
			addProvider(out, Finding{"CATALOG_" + strings.ToUpper(item.Status), "warning", "", 0, "A catalog partner flagged this listing. The installed files were not verified against that audit.", "provider_report"})
		default:
			out.Incomplete = true
		}
		out.Catalog = append(out.Catalog, entry)
	}
	return true
}

func validDigest(digest string) bool {
	if len(digest) != 64 || strings.ToLower(digest) != digest {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

func Record(provider string, data []byte, target, expected, actual string) (AuditRecord, error) {
	if provider != "cisco" && provider != "snyk" {
		return AuditRecord{}, errors.New("Records support Cisco and Snyk reports captured against local skill input.")
	}
	if !validDigest(expected) || expected != actual {
		return AuditRecord{}, errors.New("The local skill changed or its bundle digest could not be confirmed.")
	}
	audit, err := Import(provider, data)
	if err != nil {
		return AuditRecord{}, err
	}
	dir, err := filepath.Abs(target)
	if err != nil || !reportTargetsSkill(provider, data, dir) {
		return AuditRecord{}, errors.New("The vendor report does not identify the selected skill as its input.")
	}
	return AuditRecord{1, actual, audit}, nil
}

func reportTargetsSkill(provider string, data []byte, dir string) bool {
	if provider == "cisco" {
		var origin struct {
			Path string `json:"skill_path"`
		}
		return json.Unmarshal(data, &origin) == nil && sameAbsolutePath(origin.Path, dir)
	}
	if results, ok := snykRiskPaths(data); ok {
		return len(results) == 1 && (sameAbsolutePath(results[0].Path, dir) || sameAbsolutePath(results[0].Path, filepath.Join(dir, "SKILL.md")))
	}
	var inputs map[string]json.RawMessage
	if json.Unmarshal(data, &inputs) != nil || len(inputs) != 1 {
		return false
	}
	for input := range inputs {
		return sameAbsolutePath(input, dir) || sameAbsolutePath(input, filepath.Join(dir, "SKILL.md"))
	}
	return false
}

func sameAbsolutePath(input, expected string) bool {
	if !filepath.IsAbs(input) {
		return false
	}
	input = filepath.Clean(input)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(input, expected)
	}
	return input == expected
}

func LoadRecord(data []byte) (AuditRecord, error) {
	var record AuditRecord
	if json.Unmarshal(data, &record) != nil || record.SchemaVersion != 1 || !validDigest(record.BundleSHA256) ||
		(record.Audit.Provider != "cisco" && record.Audit.Provider != "snyk") ||
		(record.Audit.Verdict != "findings_reported" && record.Audit.Verdict != "no_review_findings_reported") ||
		record.Audit.Findings == nil || len(record.Audit.Findings) > maxFindings {
		return AuditRecord{}, errors.New("Unrecognized local audit record.")
	}
	provider := record.Audit.Provider
	if (provider == "cisco" && record.Audit.Scope != "skill_directory_input") || (provider == "snyk" && record.Audit.Scope != "skill_input") {
		return AuditRecord{}, fmt.Errorf("Unexpected scope for %s audit record.", provider)
	}
	record.Audit.Catalog = nil
	for i, f := range record.Audit.Findings {
		normalized := providerFinding(f.Rule, f.Severity, f.File, f.Line)
		record.Audit.Findings[i] = normalized
		if normalized.Severity != "info" {
			record.Audit.Verdict = "findings_reported"
		}
	}
	return record, nil
}

func CompareRecord(record AuditRecord, digest string) Audit {
	audit := record.Audit
	audit.Binding = "unverifiable"
	if validDigest(digest) {
		audit.Binding = "mismatch"
		if record.BundleSHA256 == digest {
			audit.Binding = "match"
		}
	}
	return audit
}

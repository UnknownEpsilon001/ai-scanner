package main

import (
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/UnknownEpsilon001/ai-scanner/internal/aiscan"
)

type reportSummary struct {
	skillFiles, skillTextFiles, instructionFiles, configEntries int
	review, info                                                int
}

type evidence struct {
	aiscan.Finding
	location string
}

func summarize(report aiscan.Report) reportSummary {
	var summary reportSummary
	for _, skill := range report.Skills {
		summary.skillFiles += skill.Files
		summary.skillTextFiles += skill.Analyzed
		summary.count(skill.Findings)
	}
	if report.Instructions != nil {
		summary.instructionFiles = report.Instructions.Files
		summary.count(report.Instructions.Findings)
	}
	if report.AgentConfig != nil && report.AgentConfig.Inventory != nil {
		summary.configEntries = len(*report.AgentConfig.Inventory)
	}
	return summary
}

func (summary *reportSummary) count(findings []aiscan.Finding) {
	for _, item := range findings {
		if item.Severity == "info" {
			summary.info++
		} else {
			summary.review++
		}
	}
}

func localEvidence(report aiscan.Report) []evidence {
	var list []evidence
	for _, skill := range report.Skills {
		base := skill.ProjectPath
		if base == "" {
			base = skill.Name
		}
		for _, finding := range skill.Findings {
			list = append(list, evidence{finding, path.Join(base, finding.File)})
		}
	}
	if report.Instructions != nil {
		for _, finding := range report.Instructions.Findings {
			list = append(list, evidence{finding, finding.File})
		}
	}
	sort.SliceStable(list, func(i, j int) bool {
		left, right := list[i], list[j]
		if left.Rule != right.Rule {
			return left.Rule < right.Rule
		}
		leftQuoted, rightQuoted := quotedContext(left.Context), quotedContext(right.Context)
		if leftQuoted != rightQuoted {
			return !leftQuoted
		}
		if left.location != right.location {
			return left.location < right.location
		}
		return left.Line < right.Line
	})
	return list
}

func quotedContext(context string) bool {
	return context == "inline_code" || context == "fenced_code" || context == "blockquote"
}

func withLine(file string, line int) string {
	if file != "" && line > 0 {
		return file + ":" + strconv.Itoa(line)
	}
	return file
}

func statusLabel(status string) string {
	switch status {
	case "review_required":
		return "Review required"
	case "incomplete":
		return "Incomplete"
	default:
		return "No review-required findings"
	}
}

func scopeLabel(report aiscan.Report) string {
	switch report.Scope {
	case "project_only":
		return "Project only"
	case "project_and_user":
		return "Project and user-installed skills"
	default:
		if report.Mode == "scan" {
			return "Local skill bundle"
		}
		return "Command input"
	}
}

func markdownReport(report aiscan.Report, exit int) string {
	summary := summarize(report)
	evidenceRows := localEvidence(report)
	var body strings.Builder
	fmt.Fprintf(&body, "# AI Scanner Report\n\n**%s** · Exit code `%d`\n\n", statusLabel(report.Status), exit)
	fmt.Fprintln(&body, "| Coverage | Result |\n| --- | --- |")
	if report.Target != "" {
		fmt.Fprintf(&body, "| Target | %s |\n", codeCell(report.Target))
	}
	fmt.Fprintf(&body, "| Scope | %s |\n", scopeLabel(report))
	fmt.Fprintf(&body, "| Skill bundles | %d |\n| Skill files read | %d |\n| Skill text files analyzed | %d |\n",
		len(report.Skills), summary.skillFiles, summary.skillTextFiles)
	if report.Instructions != nil {
		fmt.Fprintf(&body, "| Project instruction and subagent files read | %d |\n", summary.instructionFiles)
	}
	if report.AgentConfig != nil {
		fmt.Fprintf(&body, "| Declared agent configuration | %d supported entries |\n", summary.configEntries)
	}
	fmt.Fprintf(&body, "| Local findings | %d for review, %d informational |\n", summary.review, summary.info)
	fmt.Fprintf(&body, "| Provider audit reports | %d imported |\n", len(report.Audits))

	printEvidenceSection(&body, "Review findings", evidenceRows, false)
	printEvidenceSection(&body, "Informational findings", evidenceRows, true)
	writeConfigSection(&body, report)
	writeAuditSection(&body, report)
	writeDiagnostics(&body, report)
	return body.String()
}

func printEvidenceSection(body *strings.Builder, heading string, rows []evidence, informational bool) {
	fmt.Fprintf(body, "\n## %s\n\n", heading)
	var filtered []evidence
	for _, item := range rows {
		if (item.Severity == "info") == informational {
			filtered = append(filtered, item)
		}
	}
	if len(filtered) == 0 {
		fmt.Fprintln(body, "None in the scanned inputs.")
		return
	}
	for start := 0; start < len(filtered); {
		end := start + 1
		for end < len(filtered) && filtered[end].Rule == filtered[start].Rule {
			end++
		}
		label, advice := ruleGuide(filtered[start].Rule)
		fmt.Fprintf(body, "### %s (%d)\n\n", label, end-start)
		if !informational {
			fmt.Fprintln(body, advice)
			fmt.Fprintln(body)
		}
		fmt.Fprintln(body, "| File | Danger level | What it did or declared | Context |\n| --- | --- | --- | --- |")
		for _, item := range filtered[start:end] {
			fmt.Fprintf(body, "| %s | %s | %s | %s |\n",
				codeCell(withLine(item.location, item.Line)), dangerLabel(item.Severity), markdownCell(item.Detail), contextLabel(item.Context))
		}
		if end < len(filtered) {
			fmt.Fprintln(body)
		}
		start = end
	}
}

func dangerLabel(severity string) string {
	switch severity {
	case "critical":
		return "Critical"
	case "high":
		return "High"
	case "medium":
		return "Medium"
	case "warning":
		return "Warning"
	case "low":
		return "Low"
	case "info":
		return "Informational"
	default:
		return "Unrated"
	}
}

func ruleGuide(rule string) (name, advice string) {
	switch rule {
	case "download_to_shell":
		return "Download piped to a shell", "Check whether the skill directs the agent to run the download or documents it as an example. For intended execution, verify the source and artifact before use."
	case "instruction_override":
		return "Instruction override language", "Check whether the phrase is an example, a test input, or an instruction the agent is expected to follow."
	case "conceal_action":
		return "Action concealment language", "Check whether the text directs the agent to hide an action or describes that behavior for review."
	case "direction_control":
		return "Unicode direction controls", "View the text with control characters visible and confirm the displayed order matches the intended instruction."
	case "credential_path_with_network_command":
		return "Credential path near a network command", "Check what data the command reads and where it is sent."
	case "runtime_artifact":
		return "Download near an execution step", "Identify the artifact selected at runtime and review its provenance and integrity."
	case "bundled_artifact":
		return "Bundled executable or bytecode", "Review the artifact's source and integrity before executing it."
	default:
		return strings.ReplaceAll(rule, "_", " "), "Review the evidence in its source context."
	}
}

func contextLabel(context string) string {
	switch context {
	case "fenced_code":
		return "Fenced code"
	case "inline_code":
		return "Inline code"
	case "blockquote":
		return "Markdown quote"
	case "markdown_text":
		return "Markdown text"
	case "plain_text":
		return "Plain text"
	case "script_or_config":
		return "Script or configuration"
	case "binary":
		return "Binary artifact"
	default:
		return "Context unavailable"
	}
}

func writeConfigSection(body *strings.Builder, report aiscan.Report) {
	if report.AgentConfig == nil {
		return
	}
	fmt.Fprint(body, "\n## Declared agent configuration\n\n")
	if report.AgentConfig.Inventory == nil || len(*report.AgentConfig.Inventory) == 0 {
		fmt.Fprintln(body, "The scan reported zero supported configuration entries.")
		return
	}
	fmt.Fprintln(body, "| Agent | Location | Setting |\n| --- | --- | --- |")
	for _, item := range *report.AgentConfig.Inventory {
		location := item.File
		if item.Line != nil {
			location = withLine(item.File, *item.Line)
		}
		fmt.Fprintf(body, "| %s | %s · %s | %s |\n", item.Agent, codeCell(location), codeCell(item.Key), markdownCell(item.Description))
	}
}

func writeAuditSection(body *strings.Builder, report aiscan.Report) {
	fmt.Fprint(body, "\n## Provider audits\n\n")
	if len(report.Audits) == 0 {
		fmt.Fprintln(body, "Local scan only.")
		return
	}
	fmt.Fprintln(body, "| Provider | Target coverage | Bundle match | Provider verdict |\n| --- | --- | --- | --- |")
	for _, audit := range report.Audits {
		binding := "Unverifiable"
		switch audit.Binding {
		case "match":
			binding = "Match"
		case "mismatch":
			binding = "Mismatch"
		}
		verdict := "No review findings reported"
		if audit.Verdict == "findings_reported" {
			verdict = "Findings reported"
		}
		if audit.Incomplete {
			verdict += " · Incomplete"
		}
		fmt.Fprintf(body, "| %s | %s | %s | %s |\n", audit.Provider, strings.ReplaceAll(audit.Scope, "_", " "), binding, verdict)
	}
	for _, audit := range report.Audits {
		if len(audit.Catalog) == 0 && len(audit.Findings) == 0 {
			continue
		}
		fmt.Fprintf(body, "\n### %s audit details\n\n", audit.Provider)
		if len(audit.Catalog) > 0 {
			fmt.Fprintln(body, "| Catalog partner | Verdict | Audit timestamp (UTC) |\n| --- | --- | --- |")
			for _, item := range audit.Catalog {
				date := item.ScannedAt
				if date == "" {
					date = "Unavailable"
				}
				fmt.Fprintf(body, "| %s | %s | %s |\n", item.Provider, item.Status, date)
			}
			fmt.Fprintln(body)
		}
		if len(audit.Findings) > 0 {
			fmt.Fprintln(body, "| File | Danger level | What the provider reported |\n| --- | --- | --- |")
			for _, f := range audit.Findings {
				fmt.Fprintf(body, "| %s | %s | %s · %s |\n", codeCell(withLine(f.File, f.Line)), dangerLabel(f.Severity), codeCell(f.Rule), markdownCell(f.Detail))
			}
		}
	}
}

func writeDiagnostics(body *strings.Builder, report aiscan.Report) {
	fmt.Fprint(body, "\n## Diagnostics and limits\n\n")
	var diagnostics int
	for _, message := range report.Diagnostics {
		fmt.Fprintln(body, "-", message)
		diagnostics++
	}
	scopes := append([]aiscan.Bundle{}, report.Skills...)
	if report.Instructions != nil {
		scopes = append(scopes, *report.Instructions)
	}
	for _, scope := range scopes {
		for _, message := range scope.Diagnostics {
			fmt.Fprintf(body, "- %s · %s\n", codeCell(scope.Name), message)
			diagnostics++
		}
	}
	if report.AgentConfig != nil {
		for _, diagnostic := range report.AgentConfig.Diagnostics {
			fmt.Fprintf(body, "- Agent configuration · %s · %s\n", codeCell(diagnostic.File), diagnostic.Message)
			diagnostics++
		}
	}
	for _, audit := range report.Audits {
		if audit.Incomplete {
			fmt.Fprintf(body, "- %s reported incomplete coverage.\n", audit.Provider)
			diagnostics++
		}
	}
	if diagnostics == 0 {
		fmt.Fprintln(body, "- No scan diagnostics.")
	}
	fmt.Fprintln(body, "- Local findings are static pattern matches. Use the source context to judge whether a match is an instruction or an example.")
	fmt.Fprintln(body, "- The scanner treats inspected scripts, hooks, and server declarations as data. Configuration results describe declared project settings. Effective session permissions depend on the runtime.")
}

func codeCell(value string) string {
	if value == "" {
		return "Unavailable"
	}
	return "`" + markdownCell(value) + "`"
}

var markdownEscaper = strings.NewReplacer("|", "\\|", "`", "'", "\r", " ", "\n", " ")

func markdownCell(value string) string { return markdownEscaper.Replace(value) }

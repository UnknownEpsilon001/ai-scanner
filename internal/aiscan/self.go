package aiscan

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/UnknownEpsilon001/ai-scanner/internal/check"
	"github.com/UnknownEpsilon001/ai-scanner/internal/source"
)

type Report struct {
	SchemaVersion int           `json:"schema_version"`
	Mode          string        `json:"mode"`
	Scope         string        `json:"scope,omitempty"`
	Target        string        `json:"target,omitempty"`
	Status        string        `json:"status"`
	Skills        []Bundle      `json:"skills"`
	Audits        []Audit       `json:"audits"`
	Diagnostics   []string      `json:"diagnostics"`
	AgentConfig   *check.Report `json:"agent_config,omitempty"`
	Instructions  *Bundle       `json:"project_instructions,omitempty"`
}

func NewReport(mode string) Report {
	return Report{SchemaVersion: 1, Mode: mode, Status: "ok", Skills: []Bundle{}, Audits: []Audit{}, Diagnostics: []string{}}
}

func (r *Report) Finish() int {
	needsReview := false
	incomplete := len(r.Diagnostics) != 0
	scopes := r.Skills
	if r.Instructions != nil {
		scopes = append(append([]Bundle{}, scopes...), *r.Instructions)
	}
	for _, b := range scopes {
		incomplete = incomplete || b.Incomplete
		for _, f := range b.Findings {
			needsReview = needsReview || f.Severity != "info"
		}
	}
	for _, a := range r.Audits {
		incomplete = incomplete || a.Incomplete
		needsReview = needsReview || a.Binding != "match" || a.Verdict == "findings_reported"
	}
	if r.AgentConfig != nil && r.AgentConfig.Status == "incomplete" {
		incomplete = true
	}
	switch {
	case incomplete:
		r.Status = "incomplete"
		return 2
	case needsReview:
		r.Status = "review_required"
		return 1
	default:
		r.Status = "ok"
		return 0
	}
}

type skillRoot struct{ base, relative, label string }

func Self(project string, projectOnly bool) Report {
	report := NewReport("self")
	report.Scope = "project_only"
	if !projectOnly {
		report.Scope = "project_and_user"
	}
	if absolute, err := filepath.Abs(project); err == nil {
		report.Target = SafeName(filepath.Base(absolute), "project")
	}
	info, err := os.Stat(project)
	if err != nil || !info.IsDir() {
		report.Diagnostics = append(report.Diagnostics, "Project directory is unavailable.")
		return report
	}
	inventory := check.Inventory(source.ReadDirectory(project))
	report.AgentConfig = &inventory
	instructions := scanProjectInstructions(project)
	report.Instructions = &instructions
	roots := []skillRoot{
		{project, ".claude/skills", "project/claude"},
		{project, ".agents/skills", "project/agents"},
		{project, ".codex/skills", "project/codex"},
		{project, "skills", "project/bundled"},
	}
	if !projectOnly {
		home, err := os.UserHomeDir()
		if err != nil {
			report.Diagnostics = append(report.Diagnostics, "Could not locate the user skill directories.")
		} else {
			claude := os.Getenv("CLAUDE_CONFIG_DIR")
			if claude == "" {
				claude = filepath.Join(home, ".claude")
			}
			codex := os.Getenv("CODEX_HOME")
			if codex == "" {
				codex = filepath.Join(home, ".codex")
			}
			roots = append(roots, skillRoot{home, ".agents/skills", "user/agents"},
				skillRoot{claude, "skills", "user/claude"}, skillRoot{codex, "skills", "user/codex"})
		}
	}
	for _, root := range roots {
		if len(report.Skills) >= 256 {
			report.Diagnostics = append(report.Diagnostics, "Skill inventory limit reached. Review remaining directories individually.")
			break
		}
		report.scanDirectory(root)
	}
	return report
}

func scanProjectInstructions(project string) Bundle {
	report := Bundle{Name: "project/instructions", Findings: []Finding{}, Diagnostics: []string{}}
	root, err := os.OpenRoot(project)
	if err != nil {
		report.problem("Project instructions could not be opened.")
		return report
	}
	defer root.Close()
	for _, name := range []string{"AGENTS.md", "CLAUDE.md"} {
		inspectInstruction(root, name, name, &report)
	}
	for _, target := range []struct{ folder, ext string }{{".claude", ".md"}, {".codex", ".toml"}} {
		relative := target.folder + "/agents"
		found := true
		for _, segment := range []string{target.folder, relative} {
			info, err := root.Lstat(segment)
			if errors.Is(err, fs.ErrNotExist) {
				found = false
				break
			}
			if err != nil || !info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
				report.problem(relative + " could not be traversed without following a link.")
				found = false
				break
			}
		}
		if !found {
			continue
		}
		entries, limited, err := boundedDirectory(root, relative, 128)
		if err != nil {
			report.problem(relative + " could not be listed.")
			continue
		}
		if limited {
			report.problem(relative + " exceeds the project instruction entry limit.")
		}
		for i, entry := range entries {
			if report.Files >= 128 {
				report.problem("Project instruction limit reached.")
				break
			}
			if !entry.IsDir() && strings.EqualFold(filepath.Ext(entry.Name()), target.ext) {
				name := relative + "/" + entry.Name()
				fallback := relative + "/entry-" + strconv.Itoa(i+1)
				inspectInstruction(root, name, SafeName(name, fallback), &report)
			}
		}
	}
	return report
}

func inspectInstruction(root *os.Root, name, label string, report *Bundle) {
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		report.problem(label + " could not be inspected.")
		return
	}
	data, err := readScopedFile(root, name, info)
	if err != nil {
		report.problem(label + ": " + err.Error())
		return
	}
	report.Files++
	report.inspect(label, strings.ToLower(filepath.Ext(name)), data)
}

func (r *Report) scanDirectory(target skillRoot) {
	base, err := os.OpenRoot(target.base)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		r.Diagnostics = append(r.Diagnostics, target.label+" could not be opened.")
		return
	}
	defer base.Close()
	relative := ""
	for _, segment := range strings.Split(target.relative, "/") {
		relative = filepath.Join(relative, segment)
		info, err := base.Lstat(relative)
		if errors.Is(err, fs.ErrNotExist) {
			return
		}
		if err != nil || !info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			r.Diagnostics = append(r.Diagnostics, target.label+" is unreadable or uses a directory link.")
			return
		}
	}
	skills, err := base.OpenRoot(relative)
	if err != nil {
		r.Diagnostics = append(r.Diagnostics, target.label+" could not be opened.")
		return
	}
	defer skills.Close()
	entries, limited, err := boundedDirectory(skills, ".", 256)
	if err != nil {
		r.Diagnostics = append(r.Diagnostics, target.label+" could not be listed.")
		return
	}
	if limited {
		r.Diagnostics = append(r.Diagnostics, target.label+" exceeds the skill directory entry limit.")
	}

	for i, entry := range entries {
		if len(r.Skills) >= 256 {
			r.Diagnostics = append(r.Diagnostics, "Skill inventory limit reached. Review remaining directories individually.")
			break
		}
		name := entry.Name()
		label := target.label + "/" + SafeName(name, "entry-"+strconv.Itoa(i+1))
		if !entry.IsDir() {
			if entry.Type()&(os.ModeSymlink|os.ModeIrregular) != 0 {
				r.Diagnostics = append(r.Diagnostics, label+" was skipped because it is a link or a special file.")
			}
			continue
		}
		skill, err := skills.OpenRoot(name)
		if err != nil {
			r.Diagnostics = append(r.Diagnostics, label+" could not be opened.")
			continue
		}
		_, manifestErr := skill.Lstat("SKILL.md")
		if !errors.Is(manifestErr, fs.ErrNotExist) {
			projectPath := ""
			if strings.HasPrefix(target.label, "project/") {
				projectPath = SafeName(target.relative+"/"+name, "")
			}
			result := scanRoot(skill, Bundle{Name: label, ProjectPath: projectPath, Findings: []Finding{}, Diagnostics: []string{}})
			r.Skills = append(r.Skills, result)
		}
		skill.Close()
	}
}

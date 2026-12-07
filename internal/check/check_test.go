package check

import (
	"strings"
	"testing"

	"github.com/UnknownEpsilon001/ai-scanner/internal/source"
)

func fixture(config map[string]string) source.Snapshot {
	s := source.Snapshot{Files: make(map[string][]byte)}
	for path, text := range config {
		s.Files[path] = []byte(text)
	}
	return s
}

func TestAgentConfigDiff(t *testing.T) {
	before := fixture(map[string]string{
		".mcp.json":          `{"mcpServers":{"local":{"command":"fixture","args":["one","two"]}}}`,
		".codex/config.toml": "[mcp_servers.local]\ncommand = \"fixture\"\nargs = [\"one\", \"two\"]\n[permissions.team]\nnetwork = { enabled = false }",
	})
	after := fixture(map[string]string{
		".claude/settings.json": `{
  "permissions": {"allow": ["Read"]},
  "hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "fixture"}]}]}
}`,
		".mcp.json":          `{"mcpServers":{"local":{"args":["two","one"],"command":"fixture"}}}`,
		".codex/config.toml": "default_permissions = \"team\"\n[permissions.team]\nnetwork = { enabled = true }\n[mcp_servers.local]\ncommand = \"fixture\"\nargs = [\"two\", \"one\"]\n[[hooks.SessionStart]]\n[[hooks.SessionStart.hooks]]\ntype = \"command\"\ncommand = \"fixture\"",
	})
	result := Compare(before, after)
	if result.Status != "review_required" || len(result.Findings) != 7 {
		t.Fatalf("unexpected report: %+v", result)
	}
	want := map[string]bool{
		"claude-code/permission": false, "claude-code/hook": false, "claude-code/mcp": false,
		"codex/permission": false, "codex/hook": false, "codex/mcp": false,
	}
	for _, f := range result.Findings {
		want[f.Agent+"/"+f.Kind] = f.RequiresReview
		if f.Agent == "claude-code" && f.Kind == "hook" && (f.Line == nil || *f.Line != 3) {
			t.Fatalf("hook line: %+v", f)
		}
	}
	for kind, reviewed := range want {
		if !reviewed {
			t.Errorf("missing review for %s", kind)
		}
	}
}

func TestFormattingAndEntitlementRemoval(t *testing.T) {
	a := fixture(map[string]string{".claude/settings.json": `{"permissions":{"allow":["Read","Edit"]}}`})
	b := fixture(map[string]string{".claude/settings.json": ` { "permissions": { "allow": ["Edit", "Read"] } } `})
	if got := Compare(a, b); got.Status != "ok" || len(got.Findings) != 0 {
		t.Fatalf("formatting and unordered rules generated changes: %+v", got)
	}
	b = fixture(map[string]string{".claude/settings.json": `{"permissions":{"allow":["Read"]}}`})
	if got := Compare(a, b); got.Status != "ok" || len(got.Findings) != 1 || got.Findings[0].RequiresReview {
		t.Fatalf("removed permission should be informational: %+v", got)
	}
}

func TestInvalidConfigDoesNotProduceFalseAdditions(t *testing.T) {
	for _, invalid := range []string{
		`{"permissions":{"allow":[false]}}`,
		`{"permissions":{},"permissions":{}}`,
		`{"permissions":`,
	} {
		old := fixture(map[string]string{".claude/settings.json": invalid})
		current := fixture(map[string]string{
			".claude/settings.json": `{"permissions":{"allow":["Read"]}}`,
			".mcp.json":             `{"mcpServers":{"new":{"command":"fixture"}}}`,
		})
		got := Compare(old, current)
		if got.Status != "incomplete" || len(got.Findings) != 1 ||
			got.Findings[0].File != ".mcp.json" || len(got.Diagnostics) != 1 ||
			!strings.HasPrefix(got.Diagnostics[0].Message, "Baseline:") {
			t.Fatalf("invalid baseline %s: %+v", invalid, got)
		}
	}
}

func TestUnsupportedMCPAndHookShapes(t *testing.T) {
	for path, contents := range map[string]string{
		".mcp.json":          `{"mcpServers":{"label":{"args":true}}}`,
		".codex/hooks.json":  `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":false}]}]}}`,
		".codex/config.toml": "default_permissions = false",
	} {
		got := Inventory(fixture(map[string]string{path: contents}))
		if got.Status != "incomplete" || len(got.Diagnostics) != 1 {
			t.Fatalf("invalid %s: %+v", path, got)
		}
	}
}

func TestInvalidDeclarationsAndBoundedSourceLocations(t *testing.T) {
	for _, config := range []map[string]string{
		{".mcp.json": `{"mcpServers":{"server":{}}}`},
		{".mcp.json": `{"mcpServers":{"server":{"command":"fixture","env":{"OPTION":false}}}}`},
		{".codex/hooks.json": `{"hooks":{"SessionStart":[{"hooks":[{"type":"unknown"}]}]}}`},
	} {
		if got := Inventory(fixture(config)); got.Status != "incomplete" {
			t.Errorf("expected incomplete for %v: %+v", config, got)
		}
	}
	config := `{"mcpServers":{"` + strings.Repeat("x", 2048) + `":{"command":"fixture","env":{"ALPHA":"fixture"}}}}`
	doc, err := parseDocument(".mcp.json", []byte(config))
	if err != nil {
		t.Fatal(err)
	}
	for key := range doc.lines {
		if len(key) > 512 {
			t.Fatalf("retained a source location key of %d bytes", len(key))
		}
	}
}

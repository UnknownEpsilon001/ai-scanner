package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gitFixture(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgSign=false", "-c", "core.hooksPath=."}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func writeFixture(t *testing.T, dir, relative, body string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(relative))
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
}

func runFixture(t *testing.T, dir string, wantCode int, args ...string) (string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := run(dir, args, &stdout, &stderr); code != wantCode {
		t.Fatalf("%v exit=%d want=%d\n%s%s", args, code, wantCode, stdout.String(), stderr.String())
	}
	return stdout.String(), stderr.String()
}

func TestCLIReportsDiffAndLeavesHooksInert(t *testing.T) {
	dir := t.TempDir()
	gitFixture(t, dir, "init", "-b", "main")
	writeFixture(t, dir, ".claude/settings.json", "{}\n")
	gitFixture(t, dir, "add", ".")
	gitFixture(t, dir, "commit", "-m", "baseline")
	gitFixture(t, dir, "switch", "-c", "add-hook")

	writeFixture(t, dir, ".claude/settings.json", `{
  "hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "echo fixture > hook-ran.txt"}]}]}
}`)
	gitFixture(t, dir, "add", ".")
	textOut, _ := runFixture(t, dir, 0, "check")
	if !strings.Contains(textOut, "hooks.SessionStart[0]") {
		t.Fatalf("inventory lacks expected hook: %s", textOut)
	}
	indexOut, _ := runFixture(t, dir, 1, "diff", "--staged", "--json")
	assertJSON(t, indexOut, "review_required")
	runFixture(t, dir, 0, "diff", "--base", "main")
	gitFixture(t, dir, "commit", "-m", "declare hook")
	textOut, _ = runFixture(t, dir, 1, "diff", "--base", "main")
	if !strings.Contains(textOut, ".claude/settings.json:2") || strings.Contains(textOut, "echo fixture") {
		t.Fatalf("wrong diff evidence: %s", textOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "hook-ran.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected marker to be absent, stat returned %v", err)
	}
	runFixture(t, dir, 0, "diff", "--staged")
}

func TestReportsDoNotExposeRawValuesOrParseErrors(t *testing.T) {
	dir := t.TempDir()
	gitFixture(t, dir, "init")
	writeFixture(t, dir, ".mcp.json", "{}\n")
	gitFixture(t, dir, "add", ".")
	gitFixture(t, dir, "commit", "-m", "baseline")
	const token = "synthetic_TOKEN_should_never_appear"
	writeFixture(t, dir, ".mcp.json", strings.ReplaceAll(`{"mcpServers":{"$TOKEN":{"command":"fixture","args":["$TOKEN"],"env":{"SECRET":"$TOKEN"}},"remote":{"type":"http","url":"https://$TOKEN@example.invalid"}}}`, "$TOKEN", token))
	gitFixture(t, dir, "add", ".")
	for _, args := range [][]string{{"diff", "--staged", "--json"}, {"diff", "--staged"}, {"check", "--json"}} {
		code := 1
		if args[0] == "check" {
			code = 0
		}
		stdout, stderr := runFixture(t, dir, code, args...)
		if strings.Contains(stdout+stderr, token) || !strings.Contains(stdout, ".mcp.json") {
			t.Fatalf("bad evidence for %v: %s %s", args, stdout, stderr)
		}
	}
	writeFixture(t, dir, ".codex/config.toml", "approval_policy = "+token)
	for _, args := range [][]string{{"check"}, {"check", "--json"}, {"diff", "--base", token, "--json"}} {
		stdout, stderr := runFixture(t, dir, 2, args...)
		if strings.Contains(stdout+stderr, token) {
			t.Fatalf("bad diagnostic for %v: %s %s", args, stdout, stderr)
		}
		if args[len(args)-1] == "--json" {
			assertJSON(t, stdout, "incomplete")
		}
	}
	stdout, stderr := runFixture(t, dir, 2, "diff", "--json", "--"+token)
	assertJSON(t, stdout, "incomplete")
	if strings.Contains(stdout+stderr, token) {
		t.Fatal("unknown argument leaked")
	}
	stdout, _ = runFixture(t, dir, 2, "diff", "--base", "--json")
	assertJSON(t, stdout, "incomplete")
}

func assertJSON(t *testing.T, data, status string) {
	t.Helper()
	var report struct {
		SchemaVersion int               `json:"schema_version"`
		Status        string            `json:"status"`
		Findings      []json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal([]byte(data), &report); err != nil {
		t.Fatalf("invalid report JSON: %v\n%s", err, data)
	}
	if report.SchemaVersion != 1 || report.Status != status || report.Findings == nil {
		t.Fatalf("unexpected report: %s", data)
	}
}

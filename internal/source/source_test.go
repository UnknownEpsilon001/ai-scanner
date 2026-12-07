package source

import (
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const claudeSettings = ".claude/settings.json"

func gitTest(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgSign=false", "-c", "core.hooksPath=."}, args...)...)
	if data, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, data)
	}
}

func writeTest(t *testing.T, dir, name, value string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshots(t *testing.T) {
	dir := t.TempDir()
	gitTest(t, dir, "init", "-b", "main")
	writeTest(t, dir, claudeSettings, "base")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "base")
	gitTest(t, dir, "switch", "-c", "feature")
	writeTest(t, dir, claudeSettings, "head")
	writeTest(t, dir, ".mcp.json", "new file")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "head")
	gitTest(t, dir, "switch", "main")
	writeTest(t, dir, claudeSettings, "main ahead")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "main ahead")
	gitTest(t, dir, "switch", "feature")
	writeTest(t, dir, claudeSettings, "staged")
	gitTest(t, dir, "add", ".")
	writeTest(t, dir, claudeSettings, "working tree")

	repo, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	assertFile := func(s Snapshot, want string) {
		t.Helper()
		if len(s.Diagnostics) > 0 || string(s.Files[claudeSettings]) != want {
			t.Fatalf("snapshot: %q, diagnostics: %v, want %q", s.Files[claudeSettings], s.Diagnostics, want)
		}
	}
	a, b := repo.Compare("main", false)
	assertFile(a, "base")
	assertFile(b, "head")
	if _, ok := a.Files[".mcp.json"]; ok || string(b.Files[".mcp.json"]) != "new file" {
		t.Fatalf("diff lost an absent/new file: %v, %v", a.Files, b.Files)
	}
	a, b = repo.Compare("", true)
	assertFile(a, "head")
	assertFile(b, "staged")
	assertFile(repo.Worktree(), "working tree")
	a, _ = repo.Compare("--help", false)
	if len(a.Diagnostics) == 0 {
		t.Fatal("invalid ref should be incomplete")
	}
}

func TestWorktreeLinkOrJunction(t *testing.T) {
	dir, external := t.TempDir(), t.TempDir()
	gitTest(t, dir, "init")
	writeTest(t, external, "settings.json", "outside")
	link := filepath.Join(dir, ".claude")
	if err := os.Symlink(external, link); err != nil {
		if output, failure := exec.Command("cmd.exe", "/c", "mklink", "/J", link, external).CombinedOutput(); failure != nil {
			t.Skipf("cannot make a directory link: %v %s", err, output)
		}
	}
	repo, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := repo.Worktree()
	if len(snapshot.Diagnostics) != 1 || len(snapshot.Files) != 0 {
		t.Fatalf("unsafe path was not refused: %+v", snapshot)
	}
}

func TestIndexConflictAndNonRegularEntries(t *testing.T) {
	dir := t.TempDir()
	gitTest(t, dir, "init")
	writeTest(t, dir, claudeSettings, "base")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "base")
	hashCmd := exec.Command("git", "-C", dir, "rev-parse", "HEAD:"+claudeSettings)
	hashData, err := hashCmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.TrimSpace(string(hashData))
	gitTest(t, dir, "update-index", "--force-remove", "--", claudeSettings)
	gitTest(t, dir, "update-index", "--add", "--cacheinfo", "120000,"+hash+",.claude")
	repo, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, stage := repo.Compare("", true)
	if len(stage.Diagnostics) != 1 || len(stage.Files) != 0 {
		t.Fatalf("index parent symlink was not rejected: %+v", stage)
	}
	gitTest(t, dir, "commit", "-m", "symlink")
	_, tree := repo.Compare("HEAD", false)
	if len(tree.Diagnostics) != 1 || len(tree.Files) != 0 {
		t.Fatalf("tree parent symlink was not rejected: %+v", tree)
	}
	gitTest(t, dir, "update-index", "--force-remove", "--", ".claude")
	cmd := exec.Command("git", "-C", dir, "update-index", "--index-info")
	cmd.Stdin = strings.NewReader("100644 " + hash + " 2\t" + claudeSettings + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("inject conflict stage: %v %s", err, out)
	}
	_, stage = repo.Compare("", true)
	if len(stage.Diagnostics) != 1 || len(stage.Files) != 0 {
		t.Fatalf("index conflict was not refused: %+v", stage)
	}
}

func TestConflictOutsideConfiguration(t *testing.T) {
	dir := t.TempDir()
	gitTest(t, dir, "init")
	writeTest(t, dir, "notes.txt", "base")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "base")
	hash, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD:notes.txt").Output()
	if err != nil {
		t.Fatal(err)
	}
	gitTest(t, dir, "update-index", "--force-remove", "--", "notes.txt")
	cmd := exec.Command("git", "-C", dir, "update-index", "--index-info")
	cmd.Stdin = strings.NewReader("100644 " + strings.TrimSpace(string(hash)) + " 2\tnotes.txt\n")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	repo, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, stage := repo.Compare("", true); len(stage.Diagnostics) != 1 {
		t.Fatalf("expected diagnostic for unmerged index: %+v", stage)
	}
}

func TestGitOutputLimitAppliesToStreamCopies(t *testing.T) {
	var output boundedBuffer
	input := strings.NewReader(strings.Repeat("x", 4*maxConfigBytes+1))
	if _, err := io.Copy(&output, io.LimitReader(input, input.Size())); err == nil {
		t.Fatal("oversized Git output was accepted")
	}
	if output.data.Len() > 4*maxConfigBytes {
		t.Fatalf("buffer exceeded its limit: %d", output.data.Len())
	}
}

func TestWorktreeRefusesGitlinkAndUnrelatedBase(t *testing.T) {
	dir := t.TempDir()
	gitTest(t, dir, "init")
	gitTest(t, dir, "commit", "--allow-empty", "-m", "base")
	commit, err := exec.Command("git", "-C", dir, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatal(err)
	}
	gitTest(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+strings.TrimSpace(string(commit))+",.claude")
	writeTest(t, dir, claudeSettings, "uninitialized submodule content")
	repo, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot := repo.Worktree(); len(snapshot.Diagnostics) != 1 || len(snapshot.Files) != 0 {
		t.Fatalf("worktree read through a gitlink: %+v", snapshot)
	}
	other, err := exec.Command("git", "-C", dir, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
		"commit-tree", "HEAD^{tree}", "-m", "unrelated root").Output()
	if err != nil {
		t.Fatal(err)
	}
	before, _ := repo.Compare(strings.TrimSpace(string(other)), false)
	if len(before.Diagnostics) != 1 || !strings.Contains(before.Diagnostics[0].Message, "merge base") {
		t.Fatalf("expected missing merge base diagnostic: %+v", before)
	}
}

func TestBatchContinuesAfterOversizedBlob(t *testing.T) {
	dir := t.TempDir()
	gitTest(t, dir, "init")
	gitTest(t, dir, "commit", "--allow-empty", "-m", "base")
	writeTest(t, dir, claudeSettings, strings.Repeat("x", maxConfigBytes+1))
	writeTest(t, dir, ".mcp.json", "shared blob")
	writeTest(t, dir, ".codex/hooks.json", "shared blob")
	gitTest(t, dir, "add", ".")
	repo, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, got := repo.Compare("", true)
	if len(got.Diagnostics) != 1 || got.Diagnostics[0].File != claudeSettings || len(got.Files) != 2 ||
		string(got.Files[".mcp.json"]) != "shared blob" || string(got.Files[".codex/hooks.json"]) != "shared blob" {
		t.Fatalf("unexpected batch after oversized blob: diagnostics %v, file count %d", got.Diagnostics, len(got.Files))
	}
}

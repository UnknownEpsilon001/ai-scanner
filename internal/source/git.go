package source

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
)

const maxConfigBytes = 2 << 20

var configPaths = [...]string{".claude/settings.json", ".mcp.json", ".codex/config.toml", ".codex/hooks.json"}

type Diagnostic struct {
	File    string `json:"file,omitempty"`
	Message string `json:"message"`
}

type Snapshot struct {
	Files       map[string][]byte
	Diagnostics []Diagnostic
}

func (s *Snapshot) add(file, message string) {
	s.Diagnostics = append(s.Diagnostics, Diagnostic{File: file, Message: message})
}

type Repository struct{ root string }

func Open(dir string) (Repository, error) {
	result, err := git(dir, "rev-parse", "--show-toplevel")
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return Repository{}, errors.New("Git was not found on PATH")
		}
		return Repository{}, errors.New("could not determine the root of a Git working tree")
	}
	return Repository{root: strings.TrimRight(string(result), "\r\n")}, nil
}

func (r Repository) Compare(base string, staged bool) (before, after Snapshot) {
	head, err := r.resolve("HEAD")
	if err != nil {
		before.add("", "HEAD does not resolve to a commit")
		return before, after
	}
	if staged {
		old, current := r.tree(head), r.index()
		r.populate(&old, &current)
		return old.snapshot, current.snapshot
	}
	ref, err := r.resolve(base)
	if err != nil {
		before.add("", "base ref does not resolve to a commit")
		return before, after
	}
	mergeBase, err := git(r.root, "merge-base", ref, head)
	if err != nil {
		before.add("", "could not find a merge base between the base ref and HEAD")
		return before, after
	}
	old, current := r.tree(strings.TrimSpace(string(mergeBase))), r.tree(head)
	r.populate(&old, &current)
	return old.snapshot, current.snapshot
}

func (r Repository) resolve(ref string) (string, error) {
	result, err := git(r.root, "rev-parse", "--verify", "--end-of-options", ref+"^{commit}")
	return strings.TrimSpace(string(result)), err
}

func (r Repository) tree(ref string) gitSelection {
	return r.readEntries(false, "ls-tree", "-rtz", "--full-tree", ref, "--",
		".claude", ".codex", ".mcp.json")
}

func (r Repository) index() gitSelection {
	return r.readEntries(true, "ls-files", "--stage", "-z")
}

type gitEntry struct{ mode, id, stage string }

type gitSelection struct {
	snapshot Snapshot
	objects  map[string]string
}

func (r Repository) readEntries(index bool, args ...string) gitSelection {
	selection := gitSelection{snapshot: Snapshot{Files: make(map[string][]byte)}, objects: make(map[string]string)}
	snapshot := &selection.snapshot
	result, err := git(r.root, args...)
	if err != nil {
		snapshot.add("", "could not read Git entries")
		return selection
	}
	entries := make(map[string]gitEntry)
	unrelatedConflict := false
	for _, row := range strings.Split(string(result), "\x00") {
		if row == "" {
			continue
		}
		meta, name, ok := strings.Cut(row, "\t")
		fields := strings.Fields(meta)
		if !ok || len(fields) != 3 {
			snapshot.add("", "Git returned an invalid entry")
			continue
		}
		if index {
			if name != ".claude" && name != ".codex" && !slices.Contains(configPaths[:], name) {
				unrelatedConflict = unrelatedConflict || fields[2] != "0"
				continue
			}
			entries[name] = gitEntry{mode: fields[0], id: fields[1], stage: fields[2]}
		} else {
			entries[name] = gitEntry{mode: fields[0], id: fields[2], stage: "0"}
		}
	}
	rejected := make(map[string]bool)
	for _, path := range configPaths {
		if parent, _, nested := strings.Cut(path, "/"); nested {
			if entry, present := entries[parent]; present && (entry.mode != "040000" || entry.stage != "0") {
				if !rejected[parent] {
					snapshot.add(parent, "configuration directory is not a regular Git tree")
					rejected[parent] = true
				}
				continue
			}
		}
		entry, present := entries[path]
		if !present {
			continue
		}
		if entry.stage != "0" {
			snapshot.add(path, "configuration file has unmerged index entries")
			continue
		}
		if entry.mode != "100644" && entry.mode != "100755" {
			snapshot.add(path, "configuration entry is not a regular file")
			continue
		}
		selection.objects[path] = entry.id
	}
	if unrelatedConflict {
		snapshot.add("", "repository has unmerged index entries")
	}
	return selection
}

type boundedBuffer struct{ data bytes.Buffer }

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > 4*maxConfigBytes {
		return 0, errors.New("Git output exceeded its size limit")
	}
	return b.data.Write(p)
}

func git(dir string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := gitCommand(ctx, dir, args...)
	var result boundedBuffer
	cmd.Stdout = &result
	err := cmd.Run()
	return result.data.Bytes(), err
}

func gitCommand(ctx context.Context, dir string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", append([]string{"--no-pager", "--literal-pathspecs", "-c", "core.fsmonitor=false", "-C", dir}, args...)...)
	cmd.WaitDelay = time.Second
	for _, variable := range os.Environ() {
		name, _, _ := strings.Cut(variable, "=")
		switch strings.ToUpper(name) {
		case "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_NAMESPACE":
			continue
		}
		cmd.Env = append(cmd.Env, variable)
	}
	cmd.Env = append(cmd.Env, "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=", "GIT_NO_REPLACE_OBJECTS=1")
	return cmd
}

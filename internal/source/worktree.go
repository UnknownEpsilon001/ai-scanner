package source

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
)

func (r Repository) Worktree() Snapshot {
	gitlinks, err := r.configGitlinks()
	if err != nil {
		var snapshot Snapshot
		snapshot.add("", "could not check the index for configuration submodules")
		return snapshot
	}
	return readDirectory(r.root, gitlinks)
}

// ReadDirectory inventories canonical configuration files in an explicit directory.
func ReadDirectory(dir string) Snapshot {
	return readDirectory(dir, nil)
}

func readDirectory(dir string, gitlinks map[string]bool) Snapshot {
	snapshot := Snapshot{Files: make(map[string][]byte)}
	root, err := os.OpenRoot(dir)
	if err != nil {
		snapshot.add("", "could not open the repository root")
		return snapshot
	}
	defer root.Close()
	rejected := make(map[string]bool)
	for _, path := range configPaths {
		if parent, _, nested := strings.Cut(path, "/"); nested {
			if rejected[parent] {
				continue
			}
			if gitlinks[parent] {
				snapshot.add(parent, "configuration directory is a Git submodule")
				rejected[parent] = true
				continue
			}
			info, err := root.Lstat(parent)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil || !info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
				snapshot.add(parent, "configuration directory could not be read or is a link")
				rejected[parent] = true
				continue
			}
			if _, err := root.Lstat(parent + "/.git"); !errors.Is(err, fs.ErrNotExist) {
				snapshot.add(parent, "configuration directory contains a Git repository or cannot be checked")
				rejected[parent] = true
				continue
			}
		}
		if gitlinks[path] {
			snapshot.add(path, "configuration path is a Git submodule")
			continue
		}
		info, err := root.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() {
			snapshot.add(path, "configuration file could not be read or is not a regular file")
			continue
		}
		data, err := readFile(root, path, info)
		if err != nil {
			snapshot.add(path, err.Error())
			continue
		}
		snapshot.Files[path] = data
	}
	return snapshot
}

func (r Repository) configGitlinks() (map[string]bool, error) {
	entries, err := git(r.root, "ls-files", "--stage", "-z", "--", ".claude", ".codex", ".mcp.json")
	if err != nil {
		return nil, err
	}
	gitlinks := make(map[string]bool)
	for _, row := range strings.Split(string(entries), "\x00") {
		meta, path, ok := strings.Cut(row, "\t")
		if ok && strings.HasPrefix(meta, "160000 ") {
			gitlinks[path] = true
		}
	}
	return gitlinks, nil
}

func readFile(root *os.Root, path string, expected fs.FileInfo) ([]byte, error) {
	if expected.Size() > maxConfigBytes {
		return nil, fmt.Errorf("configuration exceeds the %d-byte limit", maxConfigBytes)
	}
	file, err := root.Open(path)
	if err != nil {
		return nil, errors.New("could not open the configuration file")
	}
	defer file.Close()
	actual, err := file.Stat()
	if err != nil || !actual.Mode().IsRegular() || !os.SameFile(expected, actual) {
		return nil, errors.New("configuration file changed while opening it")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxConfigBytes+1))
	if err != nil {
		return nil, errors.New("could not read the configuration file")
	}
	if len(data) > maxConfigBytes {
		return nil, fmt.Errorf("configuration exceeds the %d-byte limit", maxConfigBytes)
	}
	return data, nil
}

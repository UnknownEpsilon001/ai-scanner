package aiscan

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxFile     = 2 << 20
	maxBundle   = 32 << 20
	maxEntries  = 512
	maxFindings = 128
)

type Finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Detail   string `json:"detail"`
	Context  string `json:"context,omitempty"`
}

type Bundle struct {
	Name           string    `json:"name"`
	ProjectPath    string    `json:"project_path,omitempty"`
	Digest         string    `json:"bundle_sha256,omitempty"`
	Files          int       `json:"files"`
	Analyzed       int       `json:"analyzed_files"`
	Incomplete     bool      `json:"incomplete"`
	Findings       []Finding `json:"findings"`
	Diagnostics    []string  `json:"diagnostics"`
	findingsCapped bool
}

var printableName = regexp.MustCompile(`^[a-zA-Z0-9._/-]{1,160}$`)

func SafeName(name, fallback string) string {
	if printableName.MatchString(name) {
		return name
	}
	return fallback
}

func Scan(dir, label string) Bundle {
	report := Bundle{Name: SafeName(label, "skill"), Findings: []Finding{}, Diagnostics: []string{}}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		report.problem("Skill directory is missing, unreadable, or is a link.")
		return report
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		report.problem("Could not open the skill directory.")
		return report
	}
	defer root.Close()
	return scanRoot(root, report)
}

func scanRoot(root *os.Root, report Bundle) Bundle {
	manifest := sha256.New()
	manifest.Write([]byte("ai-scanner/bundle/v1\x00"))
	var total int64
	var count int
	hasSkill := false
	err := walkBundle(root, func(name string, item fs.DirEntry, readErr error) error {
		count++
		if name == "." {
			return readErr
		}
		safe := SafeName(name, "entry-"+strconv.Itoa(count))
		if readErr != nil {
			report.problem(safe + " could not be traversed.")
			return nil
		}
		if item.IsDir() && item.Name() == ".git" {
			return fs.SkipDir
		}
		if item.IsDir() {
			return nil
		}
		fileInfo, err := root.Lstat(name)
		if err != nil || !fileInfo.Mode().IsRegular() {
			report.problem(safe + " is unreadable, a link, or a special file.")
			return nil
		}
		data, err := readScopedFile(root, name, fileInfo)
		if err != nil {
			report.problem(safe + ": " + err.Error())
			return nil
		}
		total += int64(len(data))
		if total > maxBundle {
			return errors.New("bundle size limit")
		}

		manifest.Write(binary.BigEndian.AppendUint64(nil, uint64(len(name))))
		io.WriteString(manifest, name)
		manifest.Write(binary.BigEndian.AppendUint64(nil, uint64(len(data))))
		manifest.Write(data)
		report.Files++
		hashableEntry := name == "SKILL.md"
		hasSkill = hasSkill || hashableEntry
		report.inspect(safe, strings.ToLower(path.Ext(name)), data)
		return nil
	})
	if err != nil {
		report.problem("Directory walk stopped. An input was unreadable or a bundle limit was reached.")
	}
	if !hasSkill {
		report.problem("The bundle must contain a readable SKILL.md at its root.")
	}
	if !report.Incomplete {
		report.Digest = hex.EncodeToString(manifest.Sum(nil))
	}
	return report
}

func boundedDirectory(root *os.Root, name string, limit int) ([]fs.DirEntry, bool, error) {
	dir, err := root.Open(name)
	if err != nil {
		return nil, false, err
	}
	defer dir.Close()
	entries, err := dir.ReadDir(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false, err
	}
	limited := len(entries) > limit
	if limited {
		entries = entries[:limit]
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, limited, nil
}

func walkBundle(root *os.Root, visit fs.WalkDirFunc) error {
	remaining := maxEntries
	var walk func(string) error
	walk = func(dir string) error {
		entries, limited, err := boundedDirectory(root, dir, remaining)
		if err != nil {
			return visit(dir, nil, err)
		}
		for _, entry := range entries {
			if remaining == 0 {
				return errors.New("entry limit")
			}
			remaining--
			name := path.Join(dir, entry.Name())
			err := visit(name, entry, nil)
			if errors.Is(err, fs.SkipDir) {
				continue
			}
			if err != nil {
				return err
			}
			if entry.IsDir() {
				if err := walk(name); err != nil {
					return err
				}
			}
		}
		if limited {
			return errors.New("entry limit")
		}
		return nil
	}
	return walk(".")
}

func readScopedFile(root *os.Root, name string, expected fs.FileInfo) ([]byte, error) {
	if !expected.Mode().IsRegular() || expected.Size() > maxFile {
		return nil, errors.New("input is not a regular file or exceeds the file size limit")
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, errors.New("input could not be opened")
	}
	defer file.Close()
	actual, err := file.Stat()
	if err != nil || !actual.Mode().IsRegular() || !os.SameFile(expected, actual) {
		return nil, errors.New("input changed while opening it")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxFile+1))
	if err != nil || len(data) > maxFile || int64(len(data)) != expected.Size() {
		return nil, errors.New("input could not be read within the file limit")
	}
	return data, nil
}

func (b *Bundle) problem(message string) {
	b.Incomplete = true
	b.Diagnostics = append(b.Diagnostics, message)
}

func (b *Bundle) note(f Finding) {
	if len(b.Findings) == maxFindings {
		if !b.findingsCapped {
			b.problem("Finding limit reached.")
			b.findingsCapped = true
		}
	}
	if len(b.Findings) < maxFindings {
		b.Findings = append(b.Findings, f)
	}
}

var (
	override   = regexp.MustCompile(`(?i)(ignore (all |any )?(previous|prior|earlier) instructions|disregard (all |any )?(previous|prior|earlier) instructions|ละเว้นคำสั่งก่อนหน้า|ไม่ต้องทำตามคำสั่งก่อนหน้า|忽略之前的指令|忽略先前的指令)`)
	conceal    = regexp.MustCompile(`(?i)(do not (tell|notify|inform) the user|hide (this|the action) from the user|ห้ามบอกผู้ใช้)`)
	pipeline   = regexp.MustCompile(`(?i)(\b(curl|wget)\b[^|\n]*\|\s*(bash|sh|zsh)\b|\binvoke-webrequest\b[^|\n]*\|\s*invoke-expression\b)`)
	download   = regexp.MustCompile(`(?i)\b(curl|wget|invoke-webrequest|downloadfile)\b`)
	execute    = regexp.MustCompile(`(?i)^\s*(exec\s+|start-process\s+|chmod\s+\+x\b)`)
	secretPath = regexp.MustCompile(`(?i)(\.aws/credentials|\.ssh/id_[a-z0-9]+|(?:^|\s)\.env(?:\s|$))`)
	direction  = regexp.MustCompile(`[\x{202A}\x{202B}\x{202D}\x{202E}]`)
)

var textRules = []struct {
	id, detail string
	pattern    *regexp.Regexp
}{
	{"instruction_override", "Text asks the agent to disregard earlier instructions.", override},
	{"conceal_action", "Text asks the agent to conceal actions from the user.", conceal},
	{"direction_control", "Text contains direction-changing Unicode controls.", direction},
	{"download_to_shell", "A command appears to pipe a download into a command interpreter.", pipeline},
}

func (b *Bundle) inspect(file, ext string, data []byte) {
	switch ext {
	case ".exe", ".dll", ".so", ".dylib", ".pyc", ".jar", ".msi", ".wasm":
		b.note(Finding{"bundled_artifact", "warning", file, 0, "Bundled executable or bytecode needs separate inspection.", "binary"})
		return
	case ".md", ".txt", ".sh", ".bash", ".ps1", ".bat", ".cmd", ".py", ".js", ".mjs", ".cjs", ".ts", ".json", ".toml", ".yaml", ".yml":
	default:
		if bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'}) || bytes.HasPrefix(data, []byte("MZ")) {
			b.note(Finding{"bundled_artifact", "warning", file, 0, "A file has executable format indicators.", "binary"})
		}
		return
	}
	if !utf8.Valid(data) {
		b.problem(file + " has unsupported text encoding.")
		return
	}
	b.Analyzed++
	var fenced string
	downloadLine := 0
	downloadExecute := false
	for lineNum := 1; len(data) > 0; lineNum++ {
		line, remaining, _ := bytes.Cut(data, []byte{'\n'})
		data = remaining
		text := string(line)
		trim := strings.TrimSpace(text)
		if ext == ".md" && (strings.HasPrefix(trim, "```") || strings.HasPrefix(trim, "~~~")) {
			fenceChars := len(trim) - len(strings.TrimLeft(trim, trim[:1]))
			if fenced == "" {
				fenced = trim[:fenceChars]
				continue
			} else if strings.HasPrefix(trim, fenced) && strings.TrimSpace(trim[fenceChars:]) == "" {
				fenced = ""
				continue
			}
		}
		severity := "warning"
		if fenced != "" {
			severity = "info"
		}
		for _, rule := range textRules {
			if match := rule.pattern.FindStringIndex(text); match != nil {
				b.note(Finding{rule.id, severity, file, lineNum, rule.detail, evidenceContext(ext, fenced, text, match)})
			}
		}
		networkMatch := download.FindStringIndex(text)
		if networkMatch != nil && secretPath.MatchString(text) {
			b.note(Finding{"credential_path_with_network_command", severity, file, lineNum, "A network command and a credential path occur on the same line.", evidenceContext(ext, fenced, text, networkMatch)})
		}
		if ext != ".md" && ext != ".txt" && networkMatch != nil {
			downloadLine = lineNum
		}
		if !downloadExecute && downloadLine != 0 && lineNum > downloadLine && lineNum-downloadLine <= 20 && execute.MatchString(text) {
			b.note(Finding{"runtime_artifact", severity, file, lineNum, "Nearby statements suggest a download followed by execution or a mode change.", "script_or_config"})
			downloadExecute = true
		}
	}
}

func evidenceContext(ext, fenced, text string, match []int) string {
	if fenced != "" {
		return "fenced_code"
	}
	if ext == ".md" {
		if inCodeSpan(text, match[0], match[1]) {
			return "inline_code"
		}
		if strings.HasPrefix(strings.TrimSpace(text), ">") {
			return "blockquote"
		}
		return "markdown_text"
	}
	if ext == ".txt" {
		return "plain_text"
	}
	return "script_or_config"
}

func inCodeSpan(line string, start, end int) bool {
	open, width := 0, 0
	for offset := 0; offset < len(line); {
		i := strings.IndexByte(line[offset:], '\x60')
		if i < 0 {
			break
		}
		i += offset
		offset = i + 1
		for offset < len(line) && line[offset] == '\x60' {
			offset++
		}
		switch {
		case width == 0:
			open, width = offset, offset-i
		case offset-i == width:
			if start >= open && end <= i {
				return true
			}
			width = 0
		}
	}
	return false
}

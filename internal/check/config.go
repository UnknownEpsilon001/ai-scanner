package check

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"

	"github.com/UnknownEpsilon001/ai-scanner/internal/source"
)

type entryID struct{ file, section, name string }

type entry struct {
	location
	description string
	value       any
}

type document struct {
	fields map[string]any
	lines  map[string]int
}

type collector struct {
	agent, file string
	doc         document
	entries     map[entryID]entry
	diagnostics *[]source.Diagnostic
}

func readEntries(snapshot source.Snapshot) (map[entryID]entry, []source.Diagnostic) {
	entries := make(map[entryID]entry)
	diagnostics := append([]source.Diagnostic{}, snapshot.Diagnostics...)
	for _, file := range []string{".claude/settings.json", ".mcp.json", ".codex/config.toml", ".codex/hooks.json"} {
		data, ok := snapshot.Files[file]
		if !ok {
			continue
		}
		doc, err := parseDocument(file, data)
		if err != nil {
			diagnostics = append(diagnostics, source.Diagnostic{File: file, Message: err.Error()})
			continue
		}
		c := collector{file: file, doc: doc, entries: entries, diagnostics: &diagnostics}
		switch file {
		case ".claude/settings.json", ".mcp.json":
			c.agent = "claude-code"
			c.claude()
		default:
			c.agent = "codex"
			c.codex()
		}
	}
	return entries, diagnostics
}

func (c collector) add(kind, section, name, key, description string, value any, position ...string) {
	var line *int
	if n := c.doc.lines[sourcePointer(position)]; n != 0 {
		line = &n
	}
	c.entries[entryID{c.file, section, name}] = entry{
		location:    location{Agent: c.agent, Kind: kind, File: c.file, Key: key, Line: line},
		description: description,
		value:       value,
	}
}

func (c collector) invalid(key string) {
	*c.diagnostics = append(*c.diagnostics, source.Diagnostic{
		File: c.file, Message: "Unsupported configuration shape at " + key,
	})
}

func (c collector) permissionScalar(fields map[string]any, field, key, description string, position ...string) {
	value, exists := fields[field]
	if !exists {
		return
	}
	setting, ok := value.(string)
	if !ok {
		c.invalid(key)
		return
	}
	switch setting {
	case "default", "manual", "acceptEdits", "plan", "auto", "dontAsk", "bypassPermissions",
		"on-request", "on-failure", "untrusted", "never", "read-only", "workspace-write", "danger-full-access",
		":read-only", ":workspace", ":danger-full-access":
		description += " (" + setting + ")"
	}
	c.add("permission", key, "", key, description, value, position...)
}

func (c collector) permissionList(value any, key, description string, position ...string) {
	values, ok := value.([]any)
	if !ok || !stringsOnly(values) {
		c.invalid(key)
		return
	}
	seen := make(map[string]bool)
	for i, item := range values {
		name := item.(string)
		if seen[name] {
			continue
		}
		seen[name] = true
		index := strconv.Itoa(i)
		c.add("permission", key, name, key+"["+index+"]", description, name, append(position, index)...)
	}
}

func (c collector) mcp(field string) {
	value, exists := c.doc.fields[field]
	if !exists {
		return
	}
	servers, ok := value.(map[string]any)
	if !ok {
		c.invalid(field)
		return
	}
	for i, name := range sortedKeys(servers) {
		key := field + "[" + strconv.Itoa(i) + "]"
		server, ok := servers[name].(map[string]any)
		if !ok || !validMCP(server) {
			c.invalid(key)
			continue
		}
		c.add("mcp", field, name, key, "MCP server declaration", server, field, name)
	}
}

func validMCP(server map[string]any) bool {
	for _, key := range []string{"command", "url", "type"} {
		if value, present := server[key]; present && !nonemptyString(value) {
			return false
		}
	}
	disabled := false
	if value, present := server["enabled"]; present {
		enabled, ok := value.(bool)
		if !ok {
			return false
		}
		disabled = !enabled
	}
	for _, key := range []string{"args", "env_vars"} {
		if value, present := server[key]; present {
			args, ok := value.([]any)
			if !ok || !stringsOnly(args) {
				return false
			}
		}
	}
	for _, key := range []string{"env", "headers", "http_headers", "env_http_headers"} {
		if value, present := server[key]; present {
			values, ok := value.(map[string]any)
			if !ok {
				return false
			}
			for _, item := range values {
				if _, ok := item.(string); !ok {
					return false
				}
			}
		}
	}
	hasCommand, hasURL := nonemptyString(server["command"]), nonemptyString(server["url"])
	switch server["type"] {
	case "stdio":
		return hasCommand && !hasURL
	case "http", "sse", "websocket":
		return hasURL && !hasCommand
	case nil:
		return hasCommand != hasURL || (disabled && !hasCommand && !hasURL)
	default:
		return false
	}
}

func nonemptyString(value any) bool {
	s, ok := value.(string)
	return ok && strings.TrimSpace(s) != ""
}

func (c collector) hooks() {
	value, exists := c.doc.fields["hooks"]
	if !exists {
		return
	}
	events, ok := value.(map[string]any)
	if !ok {
		c.invalid("hooks")
		return
	}
	for eventIndex, event := range sortedKeys(events) {
		section := "hooks." + event
		key := "hooks[" + strconv.Itoa(eventIndex) + "]"
		switch event {
		case "SessionStart", "SessionEnd", "PreToolUse", "PostToolUse", "Stop", "UserPromptSubmit":
			key = "hooks." + event
		}
		groups, ok := events[event].([]any)
		if !ok {
			c.invalid(key)
			continue
		}
		for i, value := range groups {
			index := strconv.Itoa(i)
			group, ok := value.(map[string]any)
			groupKey := key + "[" + index + "]"
			if !ok || !validHookGroup(group, c.agent) {
				c.invalid(groupKey)
				continue
			}
			c.add("hook", section, index, groupKey, "Hook group with "+strconv.Itoa(len(group["hooks"].([]any)))+" handler(s)", group, "hooks", event, index)
		}
	}
}

func validHookGroup(group map[string]any, agent string) bool {
	handlers, ok := group["hooks"].([]any)
	if !ok {
		return false
	}
	for _, item := range handlers {
		handler, ok := item.(map[string]any)
		if !ok {
			return false
		}
		kind, _ := handler["type"].(string)
		if kind == "command" && nonemptyString(handler["command"]) {
			continue
		}
		if agent != "claude-code" {
			return false
		}
		switch kind {
		case "http":
			if nonemptyString(handler["url"]) {
				continue
			}
		case "prompt", "agent":
			if nonemptyString(handler["prompt"]) {
				continue
			}
		case "mcp_tool":
			if nonemptyString(handler["server"]) && nonemptyString(handler["tool"]) {
				continue
			}
		}
		return false
	}
	return true
}

func stringsOnly(items []any) bool {
	for _, item := range items {
		if _, ok := item.(string); !ok {
			return false
		}
	}
	return true
}

func sortedKeys(fields map[string]any) []string {
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func sourcePointer(parts []string) string {
	if len(parts) > 3 {
		return ""
	}
	size := 0
	for _, part := range parts {
		size += len(part)
	}
	if size > 250 {
		return ""
	}
	var path strings.Builder
	for _, part := range parts {
		path.WriteByte('/')
		path.WriteString(strings.ReplaceAll(strings.ReplaceAll(part, "~", "~0"), "/", "~1"))
	}
	return path.String()
}

func parseDocument(file string, data []byte) (document, error) {
	if !utf8.Valid(data) {
		return document{}, errors.New("Configuration is not valid UTF-8")
	}
	doc := document{fields: make(map[string]any)}
	if strings.HasSuffix(file, ".toml") {
		if err := toml.Unmarshal(data, &doc.fields); err != nil {
			return document{}, errors.New("Invalid TOML syntax")
		}
		return doc, nil
	}
	reader := jsonReader{
		decoder: json.NewDecoder(bytes.NewReader(data)),
		data:    data,
		lines:   make(map[string]int),
	}
	reader.decoder.UseNumber()
	for i, b := range data {
		if b == '\n' {
			reader.newlines = append(reader.newlines, i)
		}
	}
	root, err := reader.value(nil)
	if err != nil {
		return document{}, errors.New("Invalid JSON syntax, duplicate key, or nesting too deep")
	}
	if _, err := reader.decoder.Token(); err != io.EOF {
		return document{}, errors.New("Unexpected data after the JSON document")
	}
	fields, ok := root.(map[string]any)
	if !ok {
		return document{}, errors.New("Configuration must be a JSON object")
	}
	return document{fields: fields, lines: reader.lines}, nil
}

type jsonReader struct {
	decoder  *json.Decoder
	data     []byte
	newlines []int
	lines    map[string]int
}

func (r jsonReader) value(path []string) (any, error) {
	if len(path) > 64 {
		return nil, errors.New("JSON nesting exceeds the limit")
	}
	token, err := r.decoder.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		fields := make(map[string]any)
		for r.decoder.More() {
			offset := r.offset()
			token, err := r.decoder.Token()
			if err != nil {
				return nil, err
			}
			key, ok := token.(string)
			if !ok {
				return nil, errors.New("JSON object key is not a string")
			}
			if _, exists := fields[key]; exists {
				return nil, errors.New("duplicate JSON key")
			}
			child := append(path, key)
			r.recordLine(child, offset)
			value, err := r.value(child)
			if err != nil {
				return nil, err
			}
			fields[key] = value
		}
		_, err := r.decoder.Token()
		return fields, err
	case json.Delim('['):
		values := make([]any, 0)
		for r.decoder.More() {
			child := append(path, strconv.Itoa(len(values)))
			r.recordLine(child, r.offset())
			value, err := r.value(child)
			if err != nil {
				return nil, err
			}
			values = append(values, value)
		}
		_, err := r.decoder.Token()
		return values, err
	default:
		return token, nil
	}
}

func (r jsonReader) offset() int {
	i := int(r.decoder.InputOffset())
	for i < len(r.data) && strings.ContainsRune(" \t\r\n,", rune(r.data[i])) {
		i++
	}
	return i
}

func (r jsonReader) recordLine(path []string, offset int) {
	if len(r.lines) < 8192 {
		if key := sourcePointer(path); key != "" {
			r.lines[key] = sort.SearchInts(r.newlines, offset) + 1
		}
	}
}

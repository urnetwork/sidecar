//go:build !ios_extension && !sidecar_http

// A template's TOML settings added to a file the repository already has
// (§41.12). cargo-nextest reads one file, so a profile proposed beside it is a
// profile the release's command can't find.
package sidecar

import (
	"slices"
	"strings"
)

// A table's header, and a key of one line with its value.
var templateTomlTable = &lazyRegexp{expression: `^\s*\[\s*([A-Za-z0-9_.-]+)\s*\]\s*(?:#.*)?$`}
var templateTomlKey = &lazyRegexp{expression: `^\s*([A-Za-z0-9_-]+)\s*=\s*(.*?)\s*$`}

// One table of the release's own file, with its keys in their order.
type templateTomlSection struct {
	name  string
	keys  []string
	lines map[string]string
}

// Adds each table and key of after that before does not have, leaving every
// line of before as it is. A key the repository set to another value, and any
// form whose lines can't be told apart without a whole parser, is false.
func templateMergeToml(before, after string) (string, bool) {
	var sections []*templateTomlSection
	for line := range strings.Lines(after) {
		line = strings.TrimRight(line, "\r\n")
		if header := templateTomlTable.FindStringSubmatch(line); header != nil {
			sections = append(sections, &templateTomlSection{name: header[1], lines: map[string]string{}})
		} else if key := templateTomlKey.FindStringSubmatch(line); key != nil && 0 < len(sections) {
			section := sections[len(sections)-1]
			section.keys = append(section.keys, key[1])
			section.lines[key[1]] = key[2]
		} else if strings.TrimSpace(line) != "" {
			return "", false
		}
	}
	if len(sections) == 0 || strings.Contains(before, `"""`) || strings.Contains(before, "'''") {
		return "", false
	}
	lines := strings.Split(strings.TrimRight(before, "\n"), "\n")
	table := ""
	headers := map[string]int{}
	held := map[string]string{}
	for i, line := range lines {
		if text := strings.TrimSpace(line); text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if header := templateTomlTable.FindStringSubmatch(line); header != nil {
			table = header[1]
			if _, twice := headers[table]; twice {
				return "", false
			}
			headers[table] = i
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "[") {
			// an array of tables, a quoted name, or a value that goes on over lines
			table = ""
			continue
		}
		if key := templateTomlKey.FindStringSubmatch(line); key != nil {
			held[table+"\n"+key[1]] = key[2]
			continue
		}
		name, _, _ := strings.Cut(strings.TrimSpace(line), "=")
		for _, section := range sections {
			// a dotted or quoted key can name the same setting another way
			if full := strings.Trim(table+"."+strings.NewReplacer(`"`, "", "'", "", " ", "").Replace(name), "."); full == section.name || strings.HasPrefix(full, section.name+".") || strings.HasPrefix(section.name, full+".") {
				return "", false
			}
		}
	}
	added := map[int][]string{}
	var tables []string
	for _, section := range sections {
		parent, last := "", section.name
		if i := strings.LastIndexByte(section.name, '.'); 0 <= i {
			parent, last = section.name[:i], section.name[i+1:]
		}
		if _, inline := held[parent+"\n"+last]; inline {
			return "", false
		}
		at, exists := headers[section.name]
		var missing []string
		for _, key := range section.keys {
			value, set := held[section.name+"\n"+key]
			if set && value != section.lines[key] {
				return "", false
			}
			if !set {
				missing = append(missing, key+" = "+section.lines[key])
			}
		}
		if exists {
			added[at] = append(added[at], missing...)
			continue
		}
		tables = append(tables, "["+section.name+"]")
		tables = append(tables, missing...)
	}
	var merged []string
	for i, line := range lines {
		merged = append(merged, line)
		merged = append(merged, added[i]...)
	}
	if 0 < len(tables) {
		if 0 < len(merged) && strings.TrimSpace(merged[len(merged)-1]) != "" {
			merged = append(merged, "")
		}
		merged = slices.Concat(merged, tables)
	}
	return strings.TrimLeft(strings.Join(merged, "\n")+"\n", "\n"), true
}

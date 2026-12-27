//go:build !ios_extension && !sidecar_http

// The CI gate's settings for pytest, where a repository keeps its own (§41.12,
// §41.15). pytest reads one file and no other, and its own pytest.toml before
// all the rest, so one beside a repository's settings would put them out of use.
package sidecar

import (
	"regexp"
	"slices"
	"strings"
	"sync"
)

// A section's header in an INI file, and its lines "key = value" at the margin.
// A value that goes on over lines is indented.
var (
	templateIniSection = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^\[([^\]]+)\]\s*(?:[#;].*)?$`)
	})
	templateIniKey = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^([^\s#;\[=:][^=:]*?)\s*[=:]\s*(.*?)\s*$`)
	})
)

// The release's pytest.toml, or its settings for the file pytest reads in this
// repository, in pytest's own order. The first four are pytest's whatever they
// hold, the others only with a section for it.
func templatePytestFile(file ProgramTemplateFile, files map[string]string) ProgramTemplateFile {
	_, settings, _ := strings.Cut(file.Content, "\n")
	for _, name := range []string{"pytest.toml", ".pytest.toml", "pytest.ini", ".pytest.ini", "pyproject.toml", "tox.ini", "setup.cfg"} {
		text, exists := files[name]
		section := "pytest"
		switch {
		case name == "setup.cfg":
			section = "tool:pytest"
		case name == "pyproject.toml" && templateHasSection(text, "tool.pytest.ini_options"):
			section = "tool.pytest.ini_options"
		case name == "pyproject.toml":
			section = "tool.pytest"
		}
		if own := strings.HasPrefix(strings.TrimPrefix(name, "."), "pytest."); !exists || !own && !templateHasSection(text, section) {
			continue
		}
		file.Path, file.Content = name, "["+section+"]\n"+settings
		if text != "" {
			// one with no text may not have been read, and gets a proposal beside it
			file.Strategy = "merge"
		}
		break
	}
	return file
}

// Whether a line of an INI or a TOML file opens the section.
func templateHasSection(text, section string) bool {
	return slices.ContainsFunc(strings.Split(text, "\n"), func(line string) bool {
		line, _, _ = strings.Cut(line, "#")
		return strings.ReplaceAll(strings.TrimSpace(line), " ", "") == "["+section+"]"
	})
}

// Adds each key of after's one section that before does not have, leaving every
// line of before as it is. A key the repository set to another value is false,
// and so is a section it has twice.
func templateMergeIni(before, after string) (string, bool) {
	header, settings, _ := strings.Cut(after, "\n")
	lines := strings.Split(before, "\n")
	at, within, held := -1, false, map[string]string{}
	for i, line := range lines {
		if section := templateIniSection().FindStringSubmatch(line); section != nil {
			if within = "["+section[1]+"]" == header; within {
				if 0 <= at {
					return "", false
				}
				at = i
			}
		} else if key := templateIniKey().FindStringSubmatch(line); within && key != nil {
			held[key[1]] = key[2]
		}
	}
	var missing []string
	for line := range strings.Lines(settings) {
		line = strings.TrimSuffix(line, "\n")
		key := templateIniKey().FindStringSubmatch(line)
		if key == nil {
			return "", false
		}
		if value, set := held[key[1]]; !set {
			missing = append(missing, line)
		} else if !strings.EqualFold(value, key[2]) {
			return "", false
		}
	}
	if at < 0 {
		lines, at = slices.Insert(lines, 0, header), 0
	}
	return strings.Join(slices.Insert(lines, at+1, missing...), "\n"), true
}

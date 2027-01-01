// The one written form of what tools answer with (DESIGN-COMPUTE.md 31.5's table; INTEGRATION.md SKL-20), as a check that
// goes over an answer by itself: it finds each repository, file, id, time, size and address in it, by what the value looks
// like and by its member's name, and says which are written another way. The tests of the tools over MCP (mcp) and of the
// Harness's (the root) hold every answer to it, so a new tool needs no list of its members here.
//
//	a repository  repo: its name, or id:<id>. Never repo_id, a bare id or an address
//	a file        /evs/<repository>/<path>, beside repo always, and never an address with a path. A file of the workspace
//	              from the workspace, without ./
//	an address    ur://<network>/id:<id>, in url alone
//	an id         lower-case with its dashes
//	a time        RFC 3339 to the second with its offset, that of the network's time zone, never a number of seconds or
//	              milliseconds
//	a size        a number of bytes in size

package sidecartest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

const toolFormUuid = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`

var toolFormPatterns = sync.OnceValue(func() map[string]*regexp.Regexp {
	patterns := map[string]*regexp.Regexp{}
	for name, expression := range map[string]string{
		"id":          `^` + toolFormUuid + `$`,
		"digits":      `(^|[^0-9A-Za-z_./-])([0-9a-fA-F]{32})($|[^0-9A-Za-z_-])`,
		"upper":       `(?i)(^|[^0-9a-z-])([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})($|[^0-9a-z-])`,
		"clock":       `[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}[0-9:.]*(?:Z|[+-][0-9]{2}:?[0-9]{2})?`,
		"time":        `^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$`,
		"addressFile": `ur://[^/\s"]+/(?:id:)?[^/\s"]+/[^\s"]`,
		"address":     `^ur://[^/\s"]+/[^\s"]+$`,
		"url":         `^ur://[^/]+/id:` + toolFormUuid + `$`,
		"bytes":       `^[0-9]+(\.[0-9]+)? ?[KMGT]i?B$`,
		"timeName":    `(_ms|_millis|_nanos|_unix)$|^(changed_seconds|modified|timestamp)$`,
		"sizeName":    `^(byte_count|bytes|length_bytes|size_bytes|file_size)$`,
		"repoName":    `^(repo_id|repo_name|repository|repository_id)$`,
	} {
		patterns[name] = regexp.MustCompile(expression)
	}
	return patterns
})

// What a number is as a time, in seconds, milliseconds and nanoseconds, over the years that a test's clock may have.
var toolFormEpochs = [][2]float64{{1.4e9, 2.6e9}, {1.4e12, 2.6e12}, {1.4e18, 2.6e18}}

// The members whose own meaning keeps another form, each with its reason: "<tool> <member path>", "*" for every tool. Safe
// for concurrent use.
type ToolForms struct {
	reasons map[string]string

	stateLock sync.Mutex
	used      map[string]bool
}

func NewToolForms(reasons map[string]string) *ToolForms {
	return &ToolForms{reasons: reasons, used: map[string]bool{}}
}

// The exceptions that no answer needed.
func (self *ToolForms) Unused() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	unused := []string{}
	for _, name := range slices.Sorted(maps.Keys(self.reasons)) {
		if !self.used[name] {
			unused = append(unused, name)
		}
	}
	return unused
}

func (self *ToolForms) excepted(tool string, path string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, name := range []string{tool + " " + toolFormAt(path), "* " + toolFormAt(path)} {
		if _, ok := self.reasons[name]; ok {
			self.used[name] = true
			return true
		}
	}
	return false
}

// What an answer of tool, JSON or text, writes another way than the standard has it, none where it holds.
func (self *ToolForms) Issues(tool string, answer []byte) []string {
	issues := []string{}
	report := func(path string, what string) {
		if !self.excepted(tool, path) {
			issues = append(issues, fmt.Sprintf("%s answers %s: %s", tool, toolFormAt(path), what))
		}
	}
	if value, ok := toolFormJson(answer); ok {
		toolFormValue(value, "", "", report)
		return issues
	}
	toolFormText(string(answer), "", report)
	return issues
}

// The place in an answer as a message names it.
func toolFormAt(path string) string {
	if path == "" {
		return "text"
	}
	return path
}

// The object or list that text is, its fence against outside words taken off first.
func toolFormJson(text []byte) (any, bool) {
	text = bytes.TrimSpace(text)
	if len(text) == 0 || text[0] != '{' && text[0] != '[' {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.UseNumber()
	var value any
	if decoder.Decode(&value) != nil || decoder.More() {
		return nil, false
	}
	return value, true
}

// Walks one value. path is its place without the indexes of lists, name its member.
func toolFormValue(value any, path string, name string, report func(path string, what string)) {
	patterns := toolFormPatterns()
	switch value := value.(type) {
	case map[string]any:
		repo, hasRepo := value["repo"].(string)
		if file, ok := value["path"].(string); ok && hasRepo && repo != "" && !strings.HasPrefix(toolFormUnfenced(file), "/evs") {
			report(toolFormJoin(path, "path"), "a path of the network without /evs: "+file)
		}
		for _, member := range slices.Sorted(maps.Keys(value)) {
			inside := toolFormJoin(path, member)
			switch {
			case patterns["timeName"].MatchString(member):
				report(inside, "a time is in a member named time, or for what it is the time of")
			case patterns["sizeName"].MatchString(member):
				report(inside, "a size is in size")
			case patterns["repoName"].MatchString(member):
				report(inside, "a repository is in repo, and its id in id")
			}
			toolFormValue(value[member], inside, member, report)
		}
	case []any:
		for _, item := range value {
			toolFormValue(item, path, name, report)
		}
	case json.Number:
		number, err := value.Float64()
		if err != nil {
			return
		}
		for _, epoch := range toolFormEpochs {
			// money is a number of billionths of a dollar
			if epoch[0] <= number && number <= epoch[1] && !strings.HasSuffix(name, "_usd") {
				report(path, "a time as the number "+value.String())
			}
		}
	case string:
		text := toolFormUnfenced(value)
		if inner, ok := toolFormJson([]byte(text)); ok {
			toolFormValue(inner, path, name, report)
			return
		}
		switch name {
		case "repo", "repos":
			if strings.Contains(text, "://") || strings.HasPrefix(text, "evs:") || strings.HasPrefix(text, "/evs") || patterns["id"].MatchString(text) {
				report(path, "a repository is its name or id:<id>: "+text)
			}
		case "path", "paths":
			if strings.HasPrefix(text, "./") {
				report(path, "a file of the workspace has no ./ before it: "+text)
			}
		case "size":
			report(path, "a size is a number of bytes: "+text)
			return
		case "url":
			if strings.HasPrefix(text, "ur://") {
				if !patterns["url"].MatchString(text) {
					report(path, "an address is ur://<network>/id:<id>: "+text)
				}
				return
			}
		}
		if patterns["bytes"].MatchString(text) {
			report(path, "a size is a number of bytes in size: "+text)
		}
		if name != "url" && patterns["address"].MatchString(text) && !patterns["addressFile"].MatchString(text) {
			report(path, "an address is in url alone: "+text)
		}
		toolFormText(text, path, report)
	}
}

// What stands in a text of any length.
func toolFormText(text string, path string, report func(path string, what string)) {
	patterns := toolFormPatterns()
	for _, name := range []string{"digits", "upper"} {
		if found := patterns[name].FindStringSubmatch(text); found != nil && (name == "digits" || strings.ToLower(found[2]) != found[2]) {
			report(path, "an id is lower-case with its dashes: "+found[2])
		}
	}
	for _, clock := range patterns["clock"].FindAllString(text, -1) {
		if !patterns["time"].MatchString(clock) {
			report(path, "a time is RFC 3339 to the second with its offset: "+clock)
			break
		}
	}
	if found := patterns["addressFile"].FindString(text); found != "" {
		report(path, "a file is /evs/<repository>/<path>: "+found+"...")
	}
}

func toolFormJoin(path string, member string) string {
	if path == "" {
		return member
	}
	return path + "." + member
}

// Text without the lines around another's words.
func toolFormUnfenced(text string) string {
	inside, fenced := strings.CutPrefix(text, sidecar.HarnessUntrustedBegin)
	if !fenced {
		return text
	}
	_, inside, _ = strings.Cut(inside, "\n")
	inside, _, _ = strings.Cut(inside, "\n"+sidecar.HarnessUntrustedEnd)
	return inside
}

// What one tool answers that another may take, by the kind that a tool's own member names say it is.
type ToolThing struct {
	// repo, folder for a repository's own path, path, time, url, or the member that an id stands in
	Kind  string
	Value string
}

// The things in an answer, each once, in the order of their places.
func ToolThings(answer []byte) []ToolThing {
	things := []ToolThing{}
	add := func(kind string, value string) {
		if thing := (ToolThing{Kind: kind, Value: value}); value != "" && !slices.Contains(things, thing) {
			things = append(things, thing)
		}
	}
	patterns := toolFormPatterns()
	var walk func(value any, name string)
	walk = func(value any, name string) {
		switch value := value.(type) {
		case map[string]any:
			for _, member := range slices.Sorted(maps.Keys(value)) {
				walk(value[member], member)
			}
		case []any:
			for _, item := range value {
				walk(item, name)
			}
		case string:
			text := toolFormUnfenced(value)
			if inner, ok := toolFormJson([]byte(text)); ok {
				walk(inner, name)
				return
			}
			switch {
			case name == "repo", name == "url" && patterns["url"].MatchString(text):
				add(name, text)
			case strings.HasPrefix(text, "/evs/") && !strings.ContainsAny(text, "\n") && strings.Count(text, "/") == 2:
				add("folder", text)
			case strings.HasPrefix(text, "/evs/") && !strings.ContainsAny(text, "\n"):
				add("path", text)
			case patterns["time"].MatchString(text):
				add("time", text)
			case patterns["id"].MatchString(text):
				add(strings.TrimSuffix(name, "_id"), text)
			default:
				// a line of rg's: the file, then the line's number
				for line := range strings.SplitSeq(text, "\n") {
					if file, _, ok := strings.Cut(line, ":"); ok && strings.HasPrefix(file, "/evs/") {
						add("path", file)
					}
				}
			}
		}
	}
	if value, ok := toolFormJson(answer); ok {
		walk(value, "")
	} else {
		walk(string(answer), "")
	}
	return things
}

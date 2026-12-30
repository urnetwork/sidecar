//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// Discriminates the grep tool's Pi object from its GNU argv envelope before resolving any path.

package sidecar

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Accepts the existing Pi object or a sole, exact "args" member and parses the GNU words.
// The route stays GNU on malformed or mixed argv calls, so they cannot fall through to Pi.
func harnessParseGrepCommand(input []byte, limits rgArgsSettings) (*harnessGrepArgs, *rgGnuArgs, error) {
	if harnessGrepHasArgvMember(input) {
		argv, err := harnessRgArgs(input, limits)
		if err != nil {
			return nil, nil, fmt.Errorf("grep: invalid argv envelope: %w", err)
		}
		command, err := rgParseGnuArgs(argv, limits)
		return nil, command, err
	}

	pi := &harnessGrepArgs{}
	if err := harnessToolArgs(input, pi); err != nil {
		return nil, nil, err
	}
	return pi, nil, nil
}

// Looks only for a top-level argv member. A normal argv envelope reaches its size check
// before this scan enters its value. Pi's decoder still validates the whole object.
func harnessGrepHasArgvMember(input []byte) bool {
	input = bytes.TrimLeft(input, " \t\r\n")
	if len(input) == 0 || input[0] != '{' {
		return false
	}
	depth := 1
	atMember := true
	for index := 1; index < len(input); index++ {
		switch input[index] {
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return false
			}
		case ',':
			atMember = depth == 1
		case '"':
			end := index + 1
			for end < len(input) && input[end] != '"' {
				if input[end] == '\\' {
					end++
				}
				end++
			}
			if len(input) <= end {
				return false
			}
			if depth == 1 && atMember {
				key := input[index+1 : end]
				if bytes.EqualFold(key, []byte("args")) {
					return true
				}
				// An escaped spelling needs at most six bytes per character.
				if len(key) <= 6*len("args") && bytes.ContainsRune(key, '\\') {
					var name string
					if json.Unmarshal(input[index:end+1], &name) == nil && strings.EqualFold(name, "args") {
						return true
					}
				}
			}
			atMember = false
			index = end
		}
	}
	return false
}

// Reads a grep call that says its search both ways at once: as Pi's members and as grep's words.
func init() { harnessToolForms["grep"] = harnessGrepForms }

// grep: words beside a pattern or a path. Where they say the same search, it goes on: words that name no pattern or no path
// take the member's, quotes that a shell would have taken off among them. Where they differ, or a member beside them says
// more, nobody can say which was meant, and the call is refused with both named. Words alone, and members alone, stay as
// they are, and so do quotes inside a word that nothing else explains.
func harnessGrepForms(reader *harnessToolReader, object map[string]any) {
	harnessLineForms(reader, object)
	member := func(name string) string {
		text, _ := object[name].(string)
		return text
	}
	pattern, path := member("pattern"), member("path")
	given, ok := object["args"].([]any)
	if !ok || pattern == "" && path == "" {
		return
	}
	for _, name := range []string{"glob", "context", "limit", "ignoreCase", "literal"} {
		if value := object[name]; value != nil && value != false && !harnessToolEmpty(value) {
			reader.refuse(`"args" and "` + name + `" both say how to search. Give "args" alone, or "pattern" with the other members.`)
			return
		}
	}
	words := make([]string, len(given))
	for i, word := range given {
		if words[i], ok = word.(string); !ok {
			return
		}
	}
	limits := defaultRgArgsSettings()
	words, differs := harnessGrepJoined(words, pattern, path, limits)
	if differs != "" {
		reader.refuse(`"args" and "` + differs + `" say two searches. Give "args" alone, or "pattern" and "path" without it.`)
		return
	}
	for _, name := range []string{"pattern", "path", "glob", "context", "limit", "ignoreCase", "literal"} {
		delete(object, name)
	}
	if reader.tool.schema.properties["args"] == nil {
		harnessGrepMembers(reader, object, words, limits)
		return
	}
	list := make([]any, len(words))
	for i, word := range words {
		list[i] = word
	}
	object["args"] = list
	reader.note(`"pattern" and "path" as words of "args"`)
}

// grep's words with the pattern and the path that stand beside them, or which of the two says another search than they do.
func harnessGrepJoined(words []string, pattern, path string, limits rgArgsSettings) ([]string, string) {
	differs, isPathGiven := "pattern", path != ""
	// the words may hold the pattern, or take the member's, an extended expression as Pi's are unless the words name
	// another kind; and they may hold a path or none
	starts := [][]string{nil}
	if pattern != "" {
		if !isPathGiven {
			// Pi's pattern alone searches the workspace
			path = "."
		}
		starts = append(starts, []string{"-e", pattern, "-E"}, []string{"-e", pattern})
	}
	for _, start := range starts {
		joined := slices.Concat(start, words)
		for _, pathless := range []bool{false, true} {
			tried := joined
			if pathless {
				tried = append(slices.Clone(joined), ".")
			}
			command, err := rgParseGnuArgs(tried, limits)
			if err != nil || len(command.PatternSources) != 1 && pattern != "" || pathless && len(command.Paths) != 1 {
				continue
			}
			if pattern != "" {
				source := command.PatternSources[0]
				if source.Kind != rgGnuPatternText {
					continue
				}
				if source.Value != pattern {
					// the quotes that a shell takes off, which the member says are none of the pattern
					at := slices.Index(joined, source.Value)
					if at < 0 || harnessGrepUnquoted(source.Value) != pattern {
						if start == nil && (!pathless || !harnessGrepNamesPath(source.Value)) {
							// the words are a whole search by themselves, for something else
							return nil, "pattern"
						}
						continue
					}
					joined = slices.Clone(joined)
					joined[at] = pattern
				}
			}
			switch {
			case !pathless && !isPathGiven:
			case pathless:
				joined = append(slices.Clone(joined), path)
				if command.Recursion == rgGnuFilesOnly {
					// Pi's path is a folder or a file, and a folder is searched with all it holds
					joined = append([]string{"-r"}, joined...)
				}
			case len(command.Paths) != 1 || strings.TrimSuffix(command.Paths[0], "/") != strings.TrimSuffix(path, "/"):
				differs = "path"
				continue
			}
			return joined, ""
		}
	}
	return nil, differs
}

// Whether a word alone among grep's, beside a pattern of another member, can be the path of that search: a name with a / or a
// dot, and nothing that a pattern is written with.
func harnessGrepNamesPath(word string) bool {
	return isEvsPlaceText(word) || strings.ContainsAny(word, "/.") && !strings.ContainsAny(word, " \\[](){}*+?|^$")
}

// The words as the members of Pi's grep, for a grep that takes no words. Only what the members can say is taken.
func harnessGrepMembers(reader *harnessToolReader, object map[string]any, words []string, limits rgArgsSettings) {
	command, err := rgParseGnuArgs(words, limits)
	pathless := err != nil
	if pathless {
		command, err = rgParseGnuArgs(append(slices.Clone(words), "."), limits)
	}
	simple := err == nil && len(command.PatternSources) == 1 && len(command.Paths) == 1
	for _, word := range words {
		if strings.HasPrefix(word, "-") && len(word) > 1 && !slices.Contains([]string{"-e", "-E", "-F", "-i", "-n", "-r"}, word) {
			simple = false
		}
	}
	if !simple {
		reader.refuse(`"args" says more than "pattern" and "path" do, and this grep doesn't take it. Give "pattern" with the other members.`)
		return
	}
	delete(object, "args")
	object["pattern"] = command.PatternSources[0].Value
	if !pathless {
		object["path"] = command.Paths[0]
	}
	if command.Case == rgArgsCaseInsensitive {
		object["ignoreCase"] = true
	}
	if command.FixedStrings {
		object["literal"] = true
	}
	reader.note(`"args" as "pattern" and the members beside it`)
}

// A word without the pair of quotes around it.
func harnessGrepUnquoted(word string) string {
	if len(word) >= 2 && (word[0] == '"' || word[0] == '\'') && word[len(word)-1] == word[0] {
		return word[1 : len(word)-1]
	}
	return word
}

// Whether a Pi call omits the pattern member Pi's declaration requires. Input that does not read as an object is left
// to Pi's decoder, which names what is wrong; no input at all is Pi's empty object, so it has no pattern.
func harnessGrepLacksPattern(input []byte) bool {
	if len(bytes.TrimSpace(input)) == 0 {
		return true
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(input, &members) != nil {
		return false
	}
	_, ok := members["pattern"]
	return !ok
}

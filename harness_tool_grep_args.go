//go:build (unix || windows) && !ios_extension && !sidecar_http && !js

// Discriminates the grep tool's Pi object from its GNU argv envelope before resolving any path.

package sidecar

import (
	"bytes"
	"encoding/json"
	"fmt"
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

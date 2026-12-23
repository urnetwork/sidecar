//go:build !ios_extension && !sidecar_http

// The CI gate's code owner (DESIGN-COMPUTE §41.15): whom the person picks in the preview is asked to review a change to
// the CI, the checks' own settings and the tests' config, by lines of the repository's CODEOWNERS file. The file is part
// of the install's pull request like any other.
package sidecar

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Where a git host looks for the file, the first it finds being the one it reads.
var templateOwnersPaths = []string{".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"}

const templateOwnersNote = "# The CI gate asks this owner to review what decides whether a check passes."

// An account or a team as a host names it. An email address is none: the file is as public as the repository.
var templateCodeOwnerName = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^@[A-Za-z0-9][A-Za-z0-9_-]{0,99}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,99})?$`)
})

// Adds the owner's lines to the install's files. was is the owner the installed version wrote, "" for none.
func (preview *ProgramTemplatePreview) addOwner(files map[string]string, was string, maxByteCount int) error {
	if preview.CodeOwner == "" {
		return nil
	}
	if preview.Template != "ci-gate" || !preview.Hosted || !templateCodeOwnerName().MatchString(preview.CodeOwner) {
		return fmt.Errorf("%w: a code owner is an account or a team, such as @acme/build, for the CI gate of a repository on a git host", ErrProgramInvalid)
	}
	change := ProgramTemplateChange{Path: templateOwnersPaths[0], Action: "new"}
	for _, name := range templateOwnersPaths {
		if text, ok := files[name]; ok {
			if text == "" || maxByteCount < len(text) {
				return fmt.Errorf("%w: %s is empty, a link or too long to add a code owner to", ErrProgramInvalid, name)
			}
			change = ProgramTemplateChange{Path: name, Action: "merge", Before: text}
			break
		}
	}
	owned := []string{"/.github/workflows/", "/.ur/", "/" + change.Path}
	for _, file := range preview.Files {
		if name := "/" + file.Path; !strings.ContainsAny(name, " \t#*?[]!\\") && !strings.HasPrefix(name, owned[0]) && !strings.HasPrefix(name, owned[1]) && !slices.Contains(owned, name) {
			owned = append(owned, name)
		}
	}
	change.After = templateOwnersMerge(change.Before, preview.CodeOwner, was, owned)
	if change.After == change.Before {
		change.Action = "adopt"
	}
	preview.Files = append(preview.Files, change)
	return nil
}

// The file with a line for each owned path. The last line that matches a file decides, so these go right after the last
// line for every file and before all others: an owner that any narrower line of the repository names keeps what it had.
// A path that a line names already gets none, and only a line the installed version wrote itself changes its owner.
func templateOwnersMerge(before, owner, was string, owned []string) string {
	lines := strings.SplitAfter(before, "\n")
	at, section := 0, false
	for i, line := range lines {
		text, _, _ := strings.Cut(line, "#")
		words := strings.Fields(text)
		if len(words) == 0 {
			continue
		}
		pattern := "/" + strings.TrimPrefix(words[0], "/")
		if strings.HasPrefix(words[0], "[") || strings.HasPrefix(words[0], "^[") {
			// a section, which has owners of its own on the hosts that read one
			section = true
		} else if !section && (words[0] == "*" || pattern == "/**" || pattern == "/**/*") {
			at = i + 1
		}
		for j, name := range owned {
			if strings.TrimRight(pattern, "/*") == strings.TrimSuffix(name, "/") {
				if was != "" && slices.Equal(words, []string{name, was}) {
					lines[i] = strings.Replace(line, was, owner, 1)
				}
				owned = slices.Delete(slices.Clone(owned), j, j+1)
				break
			}
		}
	}
	if len(owned) == 0 {
		return strings.Join(lines, "")
	}
	block := templateOwnersNote + "\n"
	for _, name := range owned {
		block += name + " " + owner + "\n"
	}
	head := strings.Join(lines[:at], "")
	if head != "" && !strings.HasSuffix(head, "\n") {
		head += "\n"
	}
	return head + block + strings.Join(lines[at:], "")
}

// The changes made to Go's own source (DESIGN-COMPUTE.md §58.3): unified diffs, and files of ours, kept in the folders
// tool and library beside this file and named by what they change. A diff applies exactly where it says or not at all, so
// a new Go release that moves the code stops the build instead of being patched in the wrong place.

package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
)

// The end of the name of an added file. It keeps this repository's builds from reading a file of another package.
const addedFileSuffix = ".txt"

// One @@ block of a diff.
type patchHunk struct {
	// 1-based, as in the diff
	oldStart int
	oldLines []string
	newLines []string
}

type filePatch struct {
	filePath string
	hunks    []patchHunk
}

var hunkHeader = regexp.MustCompile(`^@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@`)

// Reads a unified diff of existing files, as `diff -u --label a/<path> --label b/<path>` writes it.
func parsePatch(name string, content []byte) ([]filePatch, error) {
	lines := strings.SplitAfter(string(content), "\n")
	patches := []filePatch{}
	for i := 0; i < len(lines); {
		line := lines[i]
		if line == "" {
			break
		}
		oldName, ok := strings.CutPrefix(line, "--- a/")
		if !ok || len(lines) <= i+1 || lines[i+1] != "+++ b/"+oldName {
			return nil, fmt.Errorf("%s:%d: expected --- a/<path> and +++ b/<path> of one file", name, i+1)
		}
		patch := filePatch{filePath: strings.TrimSuffix(oldName, "\n")}
		i += 2
		for i < len(lines) {
			match := hunkHeader.FindStringSubmatch(lines[i])
			if match == nil {
				break
			}
			count := func(text string) int {
				if text == "" {
					return 1
				}
				n, _ := strconv.Atoi(text)
				return n
			}
			oldStart, _ := strconv.Atoi(match[1])
			hunk := patchHunk{oldStart: oldStart}
			i += 1
			for len(hunk.oldLines) < count(match[2]) || len(hunk.newLines) < count(match[4]) {
				if len(lines) <= i || lines[i] == "" {
					return nil, fmt.Errorf("%s:%d: the block ends early", name, i+1)
				}
				text := lines[i][1:]
				switch lines[i][0] {
				case ' ':
					hunk.oldLines = append(hunk.oldLines, text)
					hunk.newLines = append(hunk.newLines, text)
				case '-':
					hunk.oldLines = append(hunk.oldLines, text)
				case '+':
					hunk.newLines = append(hunk.newLines, text)
				default:
					return nil, fmt.Errorf("%s:%d: neither kept, removed nor added", name, i+1)
				}
				i += 1
			}
			patch.hunks = append(patch.hunks, hunk)
		}
		if len(patch.hunks) == 0 {
			return nil, fmt.Errorf("%s: no block for %s", name, patch.filePath)
		}
		patches = append(patches, patch)
	}
	return patches, nil
}

// The file's content with every block replaced. Each must stand at the line it names.
func (self *filePatch) apply(content []byte) ([]byte, error) {
	lines := strings.SplitAfter(string(content), "\n")
	patched := bytes.Buffer{}
	next := 0
	for _, hunk := range self.hunks {
		start := hunk.oldStart - 1
		if start < next || len(lines) < start+len(hunk.oldLines) {
			return nil, fmt.Errorf("%s: no line %d", self.filePath, hunk.oldStart)
		}
		for _, line := range lines[next:start] {
			patched.WriteString(line)
		}
		for i, line := range hunk.oldLines {
			if lines[start+i] != line {
				return nil, fmt.Errorf("%s:%d: the patch expects %q and the release has %q", self.filePath, start+i+1, line, lines[start+i])
			}
		}
		for _, line := range hunk.newLines {
			patched.WriteString(line)
		}
		next = start + len(hunk.oldLines)
	}
	for _, line := range lines[next:] {
		patched.WriteString(line)
	}
	return patched.Bytes(), nil
}

// Applies every diff of the changes to files, adds the files of ours, and returns the paths that changed.
func applyChanges(files map[string][]byte, changes fs.FS) ([]string, error) {
	changedPaths := []string{}
	err := fs.WalkDir(changes, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		content, err := fs.ReadFile(changes, name)
		if err != nil {
			return err
		}
		if filePath, ok := strings.CutSuffix(name, addedFileSuffix); ok {
			if _, exists := files[filePath]; exists {
				return fmt.Errorf("%s: the release has this file already", filePath)
			}
			files[filePath] = content
			changedPaths = append(changedPaths, filePath)
			return nil
		}
		if !strings.HasSuffix(name, ".patch") {
			return fmt.Errorf("%s is neither a diff nor an added file", name)
		}
		patches, err := parsePatch(name, content)
		if err != nil {
			return err
		}
		for _, patch := range patches {
			original, ok := files[patch.filePath]
			if !ok {
				return fmt.Errorf("%s: the release has no %s", name, patch.filePath)
			}
			patched, err := patch.apply(original)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			files[patch.filePath] = patched
			changedPaths = append(changedPaths, patch.filePath)
		}
		return nil
	})
	return changedPaths, err
}

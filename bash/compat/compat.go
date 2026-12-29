// Package compat compares ur bash with real bash and the real commands (DESIGN-COMPUTE §61.4, SHL-9). Its cases are in
// bash/testdata/compat, one file for each family of commands. tools/bashcompat runs them in a Debian container, over the
// same /evs and /tmp, and records what came out. The tests then run them in ours and hold the two together:
//
//	what     standard output, standard error, the exit status, and every file and folder that is other than before
//	classes  normal, empty, error and corner. Each command has cases of all four, or says why it has none
//	differs  a case that has to answer otherwise here, with the reason. What we answer is recorded too, so it can't drift
//
// A case file is lines. "## sort" names the command that the cases after it are for. "normal: sort a.txt" is a case, whose
// script goes on in lines that begin with a tab. "differs: why" stands under a case, and "none: empty; why" says that a
// command has no case of a class. Lines that begin with # and a space say something to the reader.
package compat

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/bash"
)

// The classes of cases, in the order a command has them.
var Classes = []string{"normal", "empty", "error", "corner"}

type Case struct {
	Command string
	Class   string
	Script  string
	// Why ours answers otherwise, "" for a case where it answers the same.
	Differs string
}

// One family's cases, and the classes that a command has none of, with the reason.
type Family struct {
	Path  string
	Cases []*Case
	None  map[string]map[string]string
}

// What one run of a case did.
type Answer struct {
	// As they are, or "base64:" and their bytes where they aren't UTF-8.
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr,omitempty"`
	Status int    `json:"status"`
	// Each path that is other than before, after what it is now: "file" with its digest, "folder", "link" with its
	// target, or "gone".
	Changes []string `json:"changes,omitempty"`
}

// A case as it was recorded.
type Entry struct {
	Script string  `json:"script"`
	Real   *Answer `json:"real"`
	// What ur bash answers, for a case that differs.
	Ours *Answer `json:"ours,omitempty"`
}

// Every family of a folder, by its file's name.
func ReadFamilies(folder string) ([]*Family, error) {
	paths, err := filepath.Glob(filepath.Join(folder, "*.txt"))
	if err != nil {
		return nil, err
	}
	families := []*Family{}
	for _, name := range paths {
		text, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		family, err := readFamily(string(text))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		family.Path = name
		families = append(families, family)
	}
	return families, nil
}

func readFamily(text string) (*Family, error) {
	family, command := &Family{None: map[string]map[string]string{}}, ""
	var last *Case
	for at, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		word, rest, _ := strings.Cut(line, ": ")
		switch {
		case line == "", strings.HasPrefix(line, "# "):
		case strings.HasPrefix(line, "## "):
			command, last = strings.TrimPrefix(line, "## "), nil
		case strings.HasPrefix(line, "\t") && last != nil:
			last.Script += "\n" + line[1:]
		case command == "":
			return nil, fmt.Errorf("line %d: no command is named yet", at+1)
		case word == "differs" && last != nil:
			last.Differs = rest
		case word == "none":
			classes, why, ok := strings.Cut(rest, "; ")
			if !ok {
				return nil, fmt.Errorf("line %d: why none?", at+1)
			}
			for class := range strings.SplitSeq(classes, ", ") {
				if family.None[command] == nil {
					family.None[command] = map[string]string{}
				}
				family.None[command][class] = why
			}
		case slices.Contains(Classes, word):
			last = &Case{Command: command, Class: word, Script: rest}
			family.Cases = append(family.Cases, last)
		default:
			return nil, fmt.Errorf("line %d: %q", at+1, line)
		}
	}
	return family, nil
}

func (self *Family) entriesPath() string { return strings.TrimSuffix(self.Path, ".txt") + ".json" }

// What was recorded for the family, by script.
func (self *Family) Entries() (map[string]*Entry, error) {
	encoded, err := os.ReadFile(self.entriesPath())
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]*Entry{}, nil
	}
	if err != nil {
		return nil, err
	}
	entries, scriptEntries := []*Entry{}, map[string]*Entry{}
	if err := json.Unmarshal(encoded, &entries); err != nil {
		return nil, err
	}
	for _, entry := range entries {
		scriptEntries[entry.Script] = entry
	}
	return scriptEntries, nil
}

// Writes the family's entries, in the order of its cases.
func (self *Family) WriteEntries(scriptEntries map[string]*Entry) error {
	entries := []*Entry{}
	for _, one := range self.Cases {
		if entry := scriptEntries[one.Script]; entry != nil && !slices.Contains(entries, entry) {
			if one.Differs == "" {
				entry.Ours = nil
			}
			entries = append(entries, entry)
		}
	}
	encoded := &bytes.Buffer{}
	encoder := json.NewEncoder(encoded)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", " ")
	if err := encoder.Encode(entries); err != nil {
		return err
	}
	return os.WriteFile(self.entriesPath(), encoded.Bytes(), 0o644)
}

func Text(data []byte) string {
	if utf8.Valid(data) {
		return string(data)
	}
	return "base64:" + base64.StdEncoding.EncodeToString(data)
}

// What a file is in a snapshot.
func FileText(content []byte) string {
	digest := sha256.Sum256(content)
	return "file " + hex.EncodeToString(digest[:8])
}

// Every name below roots, with what it is.
func Snapshot(ctx context.Context, files bash.Files, roots ...string) (map[string]string, error) {
	pathKinds := map[string]string{}
	var walk func(folder string) error
	walk = func(folder string) error {
		entries, err := files.ReadDir(ctx, folder)
		if errors.Is(err, fs.ErrPermission) {
			return nil
		}
		if err != nil {
			return err
		}
		for _, entry := range entries {
			name := path.Join(folder, entry.Name())
			info, err := files.Lstat(ctx, name)
			if err != nil {
				return err
			}
			switch {
			case info.Mode()&fs.ModeSymlink != 0:
				target, err := files.Readlink(ctx, name)
				if err != nil {
					return err
				}
				pathKinds[name] = "link " + target
			case info.IsDir():
				pathKinds[name] = "folder"
				if err := walk(name); err != nil {
					return err
				}
			default:
				file, err := files.Open(ctx, name, os.O_RDONLY)
				if err != nil {
					return err
				}
				data, err := io.ReadAll(file)
				if err := cmp.Or(err, file.Close()); err != nil {
					return err
				}
				pathKinds[name] = FileText(data)
			}
		}
		return nil
	}
	for _, root := range roots {
		if err := walk(root); err != nil {
			return nil, err
		}
	}
	return pathKinds, nil
}

// What is other in after than in before.
func Changes(before map[string]string, after map[string]string) []string {
	names := maps.Clone(before)
	maps.Copy(names, after)
	changes := []string{}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		if before[name] != after[name] {
			changes = append(changes, cmp.Or(after[name], "gone")+" "+name)
		}
	}
	return changes
}

// What a person is told on standard error, without the hint to a --help that isn't there.
func said(text string) string {
	lines := slices.DeleteFunc(strings.Split(text, "\n"), func(line string) bool {
		return line == "" || strings.HasPrefix(line, "Try '") && strings.Contains(line, "--help")
	})
	return strings.Join(lines, "\n")
}

// How many tries a case has here: a script that sleeps goes by moments, which a busy computer moves, so it counts as
// different only where each of three tries was.
func TryCount(script string) int {
	if strings.Contains(script, "sleep ") {
		return 3
	}
	return 1
}

// The first thing that differs between what the real commands did and what ours did, "" for nothing.
func Difference(real *Answer, ours *Answer) string {
	switch {
	case real.Stdout != ours.Stdout:
		return "printed " + firstLines(ours.Stdout, real.Stdout)
	case real.Status != ours.Status:
		return fmt.Sprintf("ended with %d, and really with %d", ours.Status, real.Status)
	case said(real.Stderr) != said(ours.Stderr):
		return "said " + firstLines(said(ours.Stderr), said(real.Stderr))
	case !slices.Equal(real.Changes, ours.Changes):
		return fmt.Sprintf("left %q, and really %q", ours.Changes, real.Changes)
	}
	return ""
}

func firstLines(got string, want string) string {
	x, y := strings.SplitAfter(got, "\n"), strings.SplitAfter(want, "\n")
	at := 0
	for at < len(x) && at < len(y) && x[at] == y[at] {
		at++
	}
	line := func(lines []string) string {
		if at < len(lines) {
			return fmt.Sprintf("%.200q", lines[at])
		}
		return "nothing"
	}
	return fmt.Sprintf("line %d %s, and really %s", at+1, line(x), line(y))
}

package bash

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
)

// The start of a name up to its last "..", "" for a name without one.
func dottedStart(name string) string {
	if !strings.Contains(name, "..") {
		return ""
	}
	for end := len(name); 2 <= end; {
		at := strings.LastIndex(name[:end], "..")
		if at < 0 {
			return ""
		}
		if (at == 0 || name[at-1] == '/') && (at+2 == len(name) || name[at+2] == '/') {
			return name[:at+2]
		}
		end = at + 1
	}
	return ""
}

// Finds where the words' ".." lead. A disk goes to the folder around the one that a link leads to, and path.Clean to the
// one around the link. A folder that isn't there is left to who uses the name.
func (self *Call) findParents(ctx context.Context) {
	self.startFolders = nil
	for _, word := range self.Args {
		_, value, _ := strings.Cut(word, "=")
		for _, name := range []string{word, value} {
			start := dottedStart(name)
			if start == "" {
				continue
			}
			if folder, err := self.resolve(ctx, start, 0); err == nil && folder != self.Path(start) {
				if self.startFolders == nil {
					self.startFolders = map[string]string{}
				}
				self.startFolders[start] = folder
			}
		}
	}
}

// What stands at a name as the system tells it of the word itself: "" is no name, one with a slash at its end means a
// folder, and what a name goes through has to be there. follow is for what a link leads to.
func (self *Call) look(ctx context.Context, name string, follow bool) (fs.FileInfo, error) {
	if name == "" {
		return nil, pathError("stat", name, fs.ErrNotExist)
	}
	parts := strings.Split(name, "/")
	for at, part := range parts {
		if part != ".." && part != "." || at == 0 {
			continue
		}
		// path.Clean leaves the folder before it out
		folder := strings.Join(parts[:at], "/")
		if folder == "" {
			continue
		}
		if info, err := self.Files.Stat(ctx, self.Path(folder)); err != nil {
			return nil, err
		} else if !info.IsDir() {
			return nil, pathError("stat", name, ErrNotDirectory)
		}
	}
	folder := parts[len(parts)-1] == "" || parts[len(parts)-1] == "."
	ask := self.Files.Lstat
	if follow || folder {
		ask = self.Files.Stat
	}
	info, err := ask(ctx, self.Path(name))
	if err == nil && folder && !info.IsDir() {
		return nil, pathError("stat", name, ErrNotDirectory)
	}
	return info, err
}

// A name whose folder is the real one, with every link on its way followed and the last part as it is. Two names of one
// entry are the same here.
func (self *Call) entryPath(ctx context.Context, name string) string {
	whole := self.Path(name)
	if last := path.Base(strings.TrimRight(name, "/")); last == "." || last == ".." || strings.HasSuffix(name, "/") {
		if resolved, err := self.resolve(ctx, name, 0); err == nil {
			return resolved
		}
	}
	folder, err := self.resolve(ctx, path.Dir(whole), 0)
	if err != nil {
		return whole
	}
	return path.Join(folder, path.Base(whole))
}

// Which file an info that was asked of a name is, comparable: its number on its disk, or else its real name.
func (self *Call) fileOf(ctx context.Context, name string, info fs.FileInfo) any {
	if names, ok := fileNames(info); ok && names.Number != 0 {
		names.Count = 0
		return names
	}
	if info.Mode()&fs.ModeSymlink == 0 {
		if resolved, err := self.resolve(ctx, name, 0); err == nil {
			return resolved
		}
	}
	return self.entryPath(ctx, name)
}

// How many names a file has. A folder's are counted where that is known, and one is said of any other, as some disks do.
func nameCount(info fs.FileInfo) int {
	names, ok := fileNames(info)
	if !ok {
		return 1
	}
	return max(1, names.Count)
}

// A file's number, made of its name where the files give it none, so that it stays the same.
func (self *Call) fileNumber(ctx context.Context, name string, info fs.FileInfo) uint64 {
	switch file := self.fileOf(ctx, name, info).(type) {
	case FileNames:
		return file.Number
	case string:
		sum := fnv.New32a()
		_, _ = io.WriteString(sum, file)
		return uint64(sum.Sum32())
	}
	return 0
}

// Whether a file is the script's own to change: not a folder that nothing can be put in, or that it can't look into.
func (self *Call) isOwn(ctx context.Context, name string, info fs.FileInfo) bool {
	if info.Mode()&fs.ModeSymlink != 0 {
		return true
	}
	if err := self.setModeOf(ctx, name, info.Mode()); !errors.Is(err, ErrUnsupported) {
		return err == nil
	}
	if !info.IsDir() {
		return true
	}
	if info.Mode()&mayWrite == 0 {
		return false
	}
	_, err := self.Files.ReadDir(ctx, self.Path(name))
	return !errors.Is(err, fs.ErrPermission)
}

// Why nothing can be put at a name: it is taken, or its folder isn't there or takes nothing. Nil where something can.
func (self *Call) vacant(ctx context.Context, name string) error {
	if _, err := self.look(ctx, name, false); err == nil {
		return pathError("create", name, fs.ErrExist)
	} else if !errors.Is(err, fs.ErrNotExist) || name == "" {
		return err
	}
	folder, err := self.Files.Stat(ctx, path.Dir(self.Path(name)))
	switch {
	case err != nil:
		return err
	case !folder.IsDir():
		return pathError("create", name, ErrNotDirectory)
	case folder.Mode()&mayWrite == 0:
		return pathError("create", name, fs.ErrPermission)
	}
	return nil
}

// The one of some words that a value names, whole or by a beginning that no other has. Each choice is the words that mean
// the same, with ", " between them, and the first of them is the answer. After a mistake it has said what may stand for
// what, and answers "" with ok unset.
func (self *Call) chosen(what string, value string, choices ...string) (choice string, ok bool) {
	found := []string{}
	for _, choice := range choices {
		words := strings.Split(choice, ", ")
		if slices.Contains(words, value) {
			return words[0], true
		}
		if slices.ContainsFunc(words, func(word string) bool { return strings.HasPrefix(word, value) }) {
			found = append(found, words[0])
		}
	}
	if len(found) == 1 {
		return found[0], true
	}
	problem := "invalid"
	if 0 < len(found) {
		problem = "ambiguous"
	}
	self.Fail("%s argument %s for %s", problem, self.quoteWord(value), self.quoteWord(what))
	fmt.Fprintln(self.Stderr, "Valid arguments are:")
	for _, choice := range choices {
		fmt.Fprintf(self.Stderr, "  - '%s'\n", strings.ReplaceAll(choice, ", ", "', '"))
	}
	return "", false
}

// Asks on standard error and answers whether the next line of the input begins with y. No line is a no.
func (self *Call) confirmed(format string, values ...any) bool {
	fmt.Fprintf(self.Stderr, "%s: %s", self.Name, fmt.Sprintf(format, values...))
	line, _ := self.answerLine()
	return line != "" && (line[0] == 'y' || line[0] == 'Y')
}

// The next line of the input and no more, since the question after it takes the line after that.
func (self *Call) answerLine() (line string, ok bool) {
	text, one := []byte{}, make([]byte, 1)
	for len(text) < self.Settings.LineByteCount {
		count, err := self.Stdin.Read(one)
		if 0 < count {
			if one[0] == '\n' {
				return string(text), true
			}
			text = append(text, one[0])
		}
		if err != nil {
			break
		}
	}
	return string(text), 0 < len(text)
}

// How cp, mv, install and ln keep what they would write over: "" not at all, or as simple, existing or numbered.
type backups struct {
	call   *Call
	kind   string
	suffix string
}

// The options -b, --backup and -S. ok is unset after a mistake.
func (self *Call) backupsOf(parsed *options) (kept *backups, ok bool) {
	kept = &backups{call: self, suffix: "~"}
	if suffix := self.Env("SIMPLE_BACKUP_SUFFIX"); suffix != "" && !strings.Contains(suffix, "/") {
		kept.suffix = suffix
	}
	if parsed.has("S") {
		kept.suffix = parsed.value("S", "")
	}
	if !parsed.has("b", "backup", "S") {
		return kept, true
	}
	value, what := parsed.value("backup", ""), "backup type"
	if value == "" {
		if value, what = self.Env("VERSION_CONTROL"), "$VERSION_CONTROL"; value == "" {
			value = "existing"
		}
	}
	kind, ok := self.chosen(what, value, "none, off", "simple, never", "existing, nil", "numbered, t")
	if kind != "none" {
		kept.kind = kind
	}
	return kept, ok
}

// Moves what is at a name out of the way and answers what it is called now, "" where nothing was there.
func (self *backups) keep(ctx context.Context, name string) (string, error) {
	if self.kind == "" {
		return "", nil
	}
	whole := self.call.Path(name)
	if _, err := self.call.Files.Lstat(ctx, whole); err != nil {
		return "", nil
	}
	name = strings.TrimRight(name, "/")
	kept := name + self.suffix
	if self.kind != "simple" {
		last := 0
		entries, _ := self.call.Files.ReadDir(ctx, path.Dir(whole))
		for _, entry := range entries {
			number, ok := strings.CutPrefix(entry.Name(), path.Base(whole)+".~")
			number, tail := strings.CutSuffix(number, "~")
			if value, err := strconv.Atoi(number); ok && tail && err == nil && number[0] != '0' {
				last = max(last, value)
			}
		}
		if self.kind == "numbered" || 0 < last {
			kept = fmt.Sprintf("%s.~%d~", name, last+1)
		}
	}
	return kept, self.call.Files.Rename(ctx, whole, self.call.Path(kept))
}

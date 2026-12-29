package bash

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Commands that make, move and take away files: cp, mv, rm, mkdir, rmdir, touch, ln, link, unlink and truncate, and
// those that speak of owners and modes, which these files have none of.
var fileCommands = map[string]Command{
	"cp":       copyFiles,
	"mv":       moveFiles,
	"rm":       removeFiles,
	"mkdir":    makeFolders,
	"rmdir":    removeFolders,
	"touch":    touch,
	"ln":       makeLinks,
	"unlink":   unlink,
	"truncate": truncate,
	"chmod":    changeMode,
	"chown":    noModes("owners"),
	"chgrp":    noModes("groups"),
	"mkfifo":   noModes("named pipes"),
	"mknod":    noModes("device files"),
	"link":     noModes("hard links"),
}

// A command for what these files don't have.
func noModes(what string) Command {
	return func(ctx context.Context, call *Call) int {
		return call.Fail("these files have no %s", what)
	}
}

// These files have no modes, and a script runs without one, so what only lets a file be run and read has nothing to do.
// Any other mode is refused, since a script must not think that it hid a file.
func changeMode(ctx context.Context, call *Call) int {
	words, plain := []string{}, true
	for _, word := range call.Args {
		if len(word) == 2 && word[0] == '-' && strings.IndexByte("Rfvc", word[1]) >= 0 {
			continue
		}
		words = append(words, word)
	}
	if len(words) < 2 {
		return call.Fail("missing operand")
	}
	switch strings.TrimLeft(words[0], "augo") {
	case "+x", "+rx", "+r", "+rX", "+X", "755", "0755", "644", "0644", "775", "0775", "664", "0664", "777", "0777":
	default:
		plain = false
	}
	status := 0
	for _, name := range words[1:] {
		if _, err := call.Files.Stat(ctx, call.Path(name)); err != nil {
			status = call.Fail("cannot access %s: %s", quoteOperand(name), errorText(err))
		} else if !plain {
			return call.Fail("changing permissions of %s: these files have no modes", quoteOperand(name))
		}
	}
	return status
}

// Walks a file and, for a folder, all below it, a folder before what it holds. visit may skip a folder with
// fs.SkipDir. after is called for a folder once it is done, and may be nil. It goes on past a folder that can't be read,
// and answers each of those at its end, joined.
func (self *Call) walk(ctx context.Context, name string, follow bool, visit func(name string, info fs.FileInfo, depth int) error, after func(name string, depth int) error) error {
	unread := []error{}
	var step func(name string, depth int) error
	step = func(name string, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		ask := self.Files.Lstat
		if follow {
			ask = self.Files.Stat
		}
		info, err := ask(ctx, self.Path(name))
		if err != nil {
			return err
		}
		if err := visit(name, info, depth); err != nil {
			if err == fs.SkipDir {
				return nil
			}
			return err
		}
		if !info.IsDir() {
			return nil
		}
		if self.Settings.WalkDepth <= depth {
			return pathError("open", name, errors.New("too many folders deep"))
		}
		entries, err := self.Files.ReadDir(ctx, self.Path(name))
		if err != nil {
			unread = append(unread, pathError("open", name, systemCause(err)))
			return nil
		}
		for _, entry := range entries {
			if info, err := entry.Info(); err == nil && isGenerated(info) {
				continue
			}
			if err := step(joinName(name, entry.Name()), depth+1); err != nil {
				return err
			}
		}
		if after != nil {
			return after(name, depth)
		}
		return nil
	}
	if err := step(name, 0); err != nil {
		return err
	}
	return errors.Join(unread...)
}

// Says each thing a walk couldn't read, after words for what the command would have done with it. The path is quoted
// where %s stands in those words, and what went wrong comes last. It answers 1 where there was one.
func (self *Call) failWalk(name string, err error, words string) int {
	errs := separateErrors(err)
	for _, err := range errs {
		if file := (*fs.PathError)(nil); errors.As(err, &file) && file.Op == "open" {
			name = file.Path
		}
		self.Fail(words+": %s", quoteOperand(name), errorText(err))
	}
	return min(1, len(errs))
}

// A name inside a folder as it was typed, so that messages keep the script's own words.
func joinName(folder string, name string) string {
	if strings.HasSuffix(folder, "/") {
		return folder + name
	}
	return folder + "/" + name
}

// The target words of cp, mv and ln: their sources, the target, and whether it is a folder to put them in.
func (self *Call) targets(ctx context.Context, parsed *options) (sources []string, target string, folder bool, status int) {
	sources = parsed.operands
	if parsed.has("t") {
		target = parsed.value("t", "")
		if info, err := self.Files.Stat(ctx, self.Path(target)); err != nil || !info.IsDir() {
			return nil, "", false, self.Fail("target directory %s: Not a directory", quoteOperand(target))
		}
		if len(sources) == 0 {
			return nil, "", false, self.Fail("missing file operand")
		}
		return sources, target, true, 0
	}
	if len(sources) == 0 {
		return nil, "", false, self.Fail("missing file operand")
	}
	if len(sources) == 1 {
		return nil, "", false, self.Fail("missing destination file operand after %s", quoteOperand(sources[0]))
	}
	target = sources[len(sources)-1]
	sources = sources[:len(sources)-1]
	info, err := self.Files.Stat(ctx, self.Path(target))
	folder = err == nil && info.IsDir() && !parsed.has("T")
	if 1 < len(sources) && !folder {
		return nil, "", false, self.Fail("target %s: %s", quoteOperand(target), map[bool]string{true: "Not a directory", false: "No such file or directory"}[err == nil])
	}
	return sources, target, folder, 0
}

func (self *Call) copyContent(ctx context.Context, from string, to string) error {
	source, err := self.Files.Open(ctx, self.Path(from), readOnly)
	if err != nil {
		return err
	}
	defer source.Close()
	target, err := self.Files.Open(ctx, self.Path(to), writeNew)
	if err != nil {
		return err
	}
	_, err = io.CopyBuffer(struct{ io.Writer }{target}, struct{ io.Reader }{source}, make([]byte, self.Settings.CopyByteCount))
	return errors.Join(err, target.Close())
}

// What cp and mv do alike when they copy.
type copier struct {
	call                             *Call
	recursive, follow, keepTimes     bool
	noClobber, update, verbose, link bool
}

func (self *copier) copy(ctx context.Context, from string, to string) int {
	call := self.call
	status := 0
	fail := func(format string, values ...any) {
		status = call.Fail(format, values...)
	}
	source, target := call.Path(from), call.Path(to)
	if strings.HasPrefix(target+"/", source+"/") {
		if info, err := call.Files.Stat(ctx, source); err == nil && info.IsDir() && self.recursive {
			if source == target {
				return call.Fail("%s and %s are the same file", quoteOperand(from), quoteOperand(to))
			}
			return call.Fail("cannot copy a directory, %s, into itself, %s", quoteOperand(from), quoteOperand(to))
		}
	}
	times := map[string]time.Time{}
	err := call.walk(ctx, from, self.follow, func(name string, info fs.FileInfo, depth int) error {
		place := to + strings.TrimPrefix(name, from)
		old, oldErr := call.Files.Lstat(ctx, call.Path(place))
		switch {
		case info.IsDir():
			if !self.recursive {
				fail("-r not specified; omitting directory %s", quoteOperand(name))
				return fs.SkipDir
			}
			if oldErr == nil && !old.IsDir() {
				fail("cannot overwrite non-directory %s with directory %s", quoteOperand(place), quoteOperand(name))
				return fs.SkipDir
			}
			if oldErr != nil {
				if err := call.Files.Mkdir(ctx, call.Path(place)); err != nil {
					fail("cannot create directory %s: %s", quoteOperand(place), errorText(err))
					return fs.SkipDir
				}
				if self.verbose {
					call.print("%s -> %s\n", quoteOperand(name), quoteOperand(place))
				}
			}
			times[place] = info.ModTime()
			return nil
		case oldErr == nil && old.IsDir():
			fail("cannot overwrite directory %s with non-directory", quoteOperand(place))
			return nil
		case oldErr == nil && self.noClobber:
			return nil
		case oldErr == nil && self.update && !old.ModTime().Before(info.ModTime()):
			return nil
		case oldErr == nil && call.Path(name) == call.Path(place):
			fail("%s and %s are the same file", quoteOperand(name), quoteOperand(place))
			return nil
		}
		var err error
		if info.Mode()&fs.ModeSymlink != 0 || self.link {
			var link string
			if self.link {
				link = call.Path(name)
			} else {
				link, err = call.Files.Readlink(ctx, call.Path(name))
			}
			if err == nil && oldErr == nil {
				err = call.Files.Remove(ctx, call.Path(place))
			}
			if err == nil {
				err = call.Files.Symlink(ctx, link, call.Path(place))
			}
		} else {
			err = call.copyContent(ctx, name, place)
			if err == nil && self.keepTimes {
				if err = call.Files.SetTime(ctx, call.Path(place), info.ModTime()); errors.Is(err, ErrUnsupported) {
					err = nil
				}
			}
		}
		if err != nil {
			fail("cannot create regular file %s: %s", quoteOperand(place), errorText(err))
		} else if self.verbose {
			call.print("%s -> %s\n", quoteOperand(name), quoteOperand(place))
		}
		return nil
	}, func(name string, _ int) error {
		if place := to + strings.TrimPrefix(name, from); self.keepTimes {
			_ = call.Files.SetTime(ctx, call.Path(place), times[place])
		}
		return nil
	})
	return max(status, call.failWalk(from, err, "cannot access %s"))
}

// Where a source goes: into the folder under its own last name, or to the target itself.
func placeOf(source string, target string, folder bool) string {
	if !folder {
		return target
	}
	return joinName(target, path.Base(path.Clean(source)))
}

func copyFiles(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "abdfHilLnPprRst:Tuvx", long: map[string]string{"archive": "a", "force": "f", "interactive": "i",
		"dereference": "L", "no-clobber": "n", "no-dereference": "P", "recursive": "R", "preserve?": "p", "symbolic-link": "s", "target-directory=": "t",
		"no-target-directory": "T", "update?": "u", "verbose": "v", "one-file-system": "x", "no-preserve=": "x", "reflink?": "x", "sparse=": "x", "strip-trailing-slashes": "x"}})
	if parsed == nil {
		return status
	}
	sources, target, folder, status := call.targets(ctx, parsed)
	if sources == nil {
		return status
	}
	recursive := parsed.has("a", "r", "R")
	copies := &copier{
		call: call, recursive: recursive, follow: parsed.has("L") || !recursive && !parsed.has("P", "d"),
		keepTimes: parsed.has("a", "p"), noClobber: parsed.has("n"), update: parsed.has("u"), verbose: parsed.has("v"), link: parsed.has("s"),
	}
	for _, source := range sources {
		status = max(status, copies.copy(ctx, source, placeOf(source, target, folder)))
	}
	return status
}

func moveFiles(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "bfint:Tuv", long: map[string]string{"force": "f", "interactive": "i", "no-clobber": "n",
		"target-directory=": "t", "no-target-directory": "T", "update?": "u", "verbose": "v", "strip-trailing-slashes": "f"}})
	if parsed == nil {
		return status
	}
	sources, target, folder, status := call.targets(ctx, parsed)
	if sources == nil {
		return status
	}
	for _, source := range sources {
		place := placeOf(source, target, folder)
		info, err := call.Files.Lstat(ctx, call.Path(source))
		if err != nil {
			status = call.Fail("cannot stat %s: %s", quoteOperand(source), errorText(err))
			continue
		}
		old, oldErr := call.Files.Lstat(ctx, call.Path(place))
		if oldErr == nil && (parsed.last("f", "n") == "n" || parsed.has("u") && !old.ModTime().Before(info.ModTime())) {
			continue
		}
		if call.Path(source) == call.Path(place) {
			status = call.Fail("%s and %s are the same file", quoteOperand(source), quoteOperand(place))
			continue
		}
		if info.IsDir() && strings.HasPrefix(call.Path(place)+"/", call.Path(source)+"/") {
			status = call.Fail("cannot move %s to a subdirectory of itself, %s", quoteOperand(source), quoteOperand(place))
			continue
		}
		err = call.Files.Rename(ctx, call.Path(source), call.Path(place))
		if errors.Is(err, ErrCrossDevice) {
			// from /tmp to /evs, or between two repositories: a copy, then the original goes
			copies := &copier{call: call, recursive: true, keepTimes: true}
			if copies.copy(ctx, source, place) != 0 {
				status = 1
				continue
			}
			err = call.removeAll(ctx, source, nil)
		}
		if err != nil {
			status = call.Fail("cannot move %s to %s: %s", quoteOperand(source), quoteOperand(place), errorText(err))
			continue
		}
		if parsed.has("v") {
			call.print("renamed %s -> %s\n", quoteOperand(source), quoteOperand(place))
		}
	}
	return status
}

// Takes a file or a whole folder away. removed is called with each name that is gone, and may be nil.
func (self *Call) removeAll(ctx context.Context, name string, removed func(name string, folder bool)) error {
	take := func(name string, folder bool) error {
		if err := self.Files.Remove(ctx, self.Path(name)); err != nil {
			return err
		}
		if removed != nil {
			removed(name, folder)
		}
		return nil
	}
	return self.walk(ctx, name, false, func(name string, info fs.FileInfo, _ int) error {
		if info.IsDir() {
			return nil
		}
		return take(name, false)
	}, func(name string, _ int) error { return take(name, true) })
}

func removeFiles(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "dfiIrRv", long: map[string]string{"dir": "d", "force": "f", "interactive?": "i", "recursive": "r",
		"verbose": "v", "preserve-root?": "root", "no-preserve-root": "root", "one-file-system": "root"}})
	if parsed == nil {
		return status
	}
	force := parsed.last("f", "i") == "f"
	if len(parsed.operands) == 0 && !force {
		return call.Fail("missing operand")
	}
	for _, name := range parsed.operands {
		if base := path.Base(name); base == "." || base == ".." {
			status = call.Fail("refusing to remove '.' or '..' directory: skipping %s", quoteOperand(name))
			continue
		}
		if call.Path(name) == "/" {
			status = call.Fail("it is dangerous to operate recursively on %s", quoteOperand(name))
			continue
		}
		info, err := call.Files.Lstat(ctx, call.Path(name))
		if err != nil {
			if !force || !errors.Is(err, fs.ErrNotExist) {
				status = call.Fail("cannot remove %s: %s", quoteOperand(name), errorText(err))
			}
			continue
		}
		if info.IsDir() && !parsed.has("r", "R") {
			if !parsed.has("d") {
				status = call.Fail("cannot remove %s: Is a directory", quoteOperand(name))
				continue
			}
			err = call.Files.Remove(ctx, call.Path(name))
		} else if err = call.Files.Remove(ctx, call.Path(name)); err == nil {
			if parsed.has("v") {
				call.print("removed %s%s\n", map[bool]string{true: "directory "}[info.IsDir()], quoteOperand(name))
			}
		} else if errors.Is(err, ErrNotEmpty) {
			// one that may not be taken away at all, as a repository may not, has said so before its files are touched
			err = call.removeAll(ctx, name, func(name string, folder bool) {
				if parsed.has("v") {
					call.print("removed %s%s\n", map[bool]string{true: "directory "}[folder], quoteOperand(name))
				}
			})
		}
		if err != nil {
			status = call.Fail("cannot remove %s: %s", quoteOperand(name), errorText(err))
		}
	}
	return status
}

func makeFolders(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "m:pv", long: map[string]string{"mode=": "m", "parents": "p", "verbose": "v"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing operand")
	}
	for _, name := range parsed.operands {
		steps := []string{name}
		if parsed.has("p") {
			steps = nil
			for at, c := range path.Clean(name) {
				if c == '/' && 0 < at {
					steps = append(steps, path.Clean(name)[:at])
				}
			}
			steps = append(steps, path.Clean(name))
		}
		for _, step := range steps {
			err := call.Files.Mkdir(ctx, call.Path(step))
			if err != nil && parsed.has("p") {
				// already a folder, or one that isn't this script's to make
				if info, statErr := call.Files.Stat(ctx, call.Path(step)); statErr == nil && info.IsDir() {
					continue
				}
			}
			if err != nil {
				status = call.Fail("cannot create directory %s: %s", quoteOperand(step), errorText(err))
				break
			}
			if parsed.has("v") {
				call.print("%s: created directory %s\n", call.Name, quoteOperand(step))
			}
		}
	}
	return status
}

func removeFolders(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "pv", long: map[string]string{"parents": "p", "verbose": "v", "ignore-fail-on-non-empty": "ignore"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing operand")
	}
	for _, name := range parsed.operands {
		for name := path.Clean(name); name != "." && name != "/"; name = path.Dir(name) {
			info, err := call.Files.Lstat(ctx, call.Path(name))
			if err == nil && !info.IsDir() {
				err = ErrNotDirectory
			}
			if err == nil {
				err = call.Files.Remove(ctx, call.Path(name))
			}
			if err != nil {
				if !parsed.has("ignore") || !errors.Is(err, ErrNotEmpty) {
					status = call.Fail("failed to remove %s: %s", quoteOperand(name), errorText(err))
				}
				break
			}
			if parsed.has("v") {
				call.print("%s: removing directory, %s\n", call.Name, quoteOperand(name))
			}
			if !parsed.has("p") {
				break
			}
		}
	}
	return status
}

func touch(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "acd:fhmr:t:", long: map[string]string{"no-create": "c", "date=": "d", "no-dereference": "h", "reference=": "r", "time=": "m"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing file operand")
	}
	changed := call.now()
	switch {
	case parsed.has("r"):
		info, err := call.Files.Stat(ctx, call.Path(parsed.value("r", "")))
		if err != nil {
			return call.Fail("failed to get attributes of %s: %s", quoteOperand(parsed.value("r", "")), errorText(err))
		}
		changed = info.ModTime()
	case parsed.has("d"):
		at, err := parseDate(parsed.value("d", ""), call.now(), call.zone())
		if err != nil {
			return call.Fail("invalid date format %s", quoteOperand(parsed.value("d", "")))
		}
		changed = at
	case parsed.has("t"):
		at, err := parseStamp(parsed.value("t", ""), call.now(), call.zone())
		if err != nil {
			return call.Fail("invalid date format %s", quoteOperand(parsed.value("t", "")))
		}
		changed = at
	}
	given := parsed.has("r", "d", "t")
	for _, name := range parsed.operands {
		_, err := call.Files.Stat(ctx, call.Path(name))
		made := errors.Is(err, fs.ErrNotExist)
		if made {
			if parsed.has("c") {
				continue
			}
			var file File
			if file, err = call.openStream(ctx, name, writeAppend); err == nil {
				err = file.Close()
			}
		}
		if err == nil && (given || !made) {
			if err = call.Files.SetTime(ctx, call.Path(name), changed); errors.Is(err, ErrUnsupported) && !given {
				err = nil
			}
		}
		if err != nil {
			status = call.Fail("cannot touch %s: %s", quoteOperand(name), errorText(err))
		}
	}
	return status
}

func makeLinks(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "bfinrst:Tv", long: map[string]string{"force": "f", "interactive": "i", "no-dereference": "n", "relative": "r",
		"symbolic": "s", "target-directory=": "t", "no-target-directory": "T", "verbose": "v"}})
	if parsed == nil {
		return status
	}
	if !parsed.has("s") {
		return call.Fail("these files have no hard links; use ln -s")
	}
	if len(parsed.operands) == 1 && !parsed.has("t") {
		parsed.operands = append(parsed.operands, ".")
	}
	sources, target, folder, status := call.targets(ctx, parsed)
	if sources == nil {
		return status
	}
	if info, err := call.Files.Lstat(ctx, call.Path(target)); parsed.has("n") && err == nil && info.Mode()&fs.ModeSymlink != 0 {
		folder = false
	}
	for _, source := range sources {
		place := placeOf(source, target, folder)
		if parsed.has("r") {
			source = relativeName(path.Dir(call.Path(place)), call.Path(source))
		}
		err := call.Files.Symlink(ctx, source, call.Path(place))
		if errors.Is(err, fs.ErrExist) && parsed.has("f") {
			if err = call.Files.Remove(ctx, call.Path(place)); err == nil {
				err = call.Files.Symlink(ctx, source, call.Path(place))
			}
		}
		if err != nil {
			status = call.Fail("failed to create symbolic link %s: %s", quoteOperand(place), errorText(err))
		} else if parsed.has("v") {
			call.print("%s -> %s\n", quoteOperand(place), quoteOperand(source))
		}
	}
	return status
}

// The way from a folder to a name, both absolute.
func relativeName(from string, to string) string {
	x, y := strings.Split(strings.Trim(from, "/"), "/"), strings.Split(strings.Trim(to, "/"), "/")
	if from == "/" {
		x = nil
	}
	if to == "/" {
		y = nil
	}
	same := 0
	for same < len(x) && same < len(y) && x[same] == y[same] {
		same += 1
	}
	steps := append(slices.Repeat([]string{".."}, len(x)-same), y[same:]...)
	if len(steps) == 0 {
		return "."
	}
	return strings.Join(steps, "/")
}

func unlink(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) != 1 {
		if len(parsed.operands) == 0 {
			return call.Fail("missing operand")
		}
		return call.Fail("extra operand %s", quoteOperand(parsed.operands[1]))
	}
	name := parsed.operands[0]
	info, err := call.Files.Lstat(ctx, call.Path(name))
	if err == nil && info.IsDir() {
		err = ErrIsDirectory
	}
	if err == nil {
		err = call.Files.Remove(ctx, call.Path(name))
	}
	if err != nil {
		return call.Fail("cannot unlink %s: %s", quoteOperand(name), errorText(err))
	}
	return 0
}

func truncate(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "cor:s:", long: map[string]string{"no-create": "c", "io-blocks": "", "reference=": "r", "size=": "s"}})
	if parsed == nil {
		return status
	}
	if !parsed.has("r", "s") {
		return call.Fail("you must specify either '--size' or '--reference'")
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing file operand")
	}
	text, reference := parsed.value("s", "+0"), int64(-1)
	if parsed.has("r") {
		info, err := call.Files.Stat(ctx, call.Path(parsed.value("r", "")))
		if err != nil {
			return call.Fail("cannot stat %s: %s", quoteOperand(parsed.value("r", "")), errorText(err))
		}
		reference = info.Size()
	}
	sign := byte(0)
	if text != "" && strings.IndexByte("+-<>/%", text[0]) >= 0 {
		sign, text = text[0], text[1:]
	}
	amount, err := parseSize(text)
	if err != nil || amount == 0 && (sign == '/' || sign == '%') {
		return call.Fail("Invalid number: '%s'", parsed.value("s", ""))
	}
	for _, name := range parsed.operands {
		content := []byte{}
		file, err := call.Files.Open(ctx, call.Path(name), readOnly)
		if err == nil {
			content, err = call.hold(file)
			file.Close()
		} else if errors.Is(err, fs.ErrNotExist) {
			if parsed.has("c") {
				continue
			}
			err = nil
		}
		if err != nil {
			status = call.Fail("cannot open %s for writing: %s", quoteOperand(name), errorText(err))
			continue
		}
		base := int64(len(content))
		if 0 <= reference {
			base = reference
		}
		size := map[byte]int64{0: amount, '+': base + amount, '-': max(0, base-amount), '<': min(base, amount), '>': max(base, amount)}[sign]
		switch sign {
		case '/':
			size = base / amount * amount
		case '%':
			size = (base + amount - 1) / amount * amount
		}
		if sign == 0 && !parsed.has("s") {
			size = base
		}
		if call.Settings.HoldByteCount < size {
			status = call.Fail("failed to truncate %s at %d bytes: File too large", quoteOperand(name), size)
			continue
		}
		if int64(len(content)) < size {
			content = append(content, make([]byte, size-int64(len(content)))...)
		}
		target, err := call.Files.Open(ctx, call.Path(name), writeNew)
		if err == nil {
			_, err = target.Write(content[:size])
			err = errors.Join(err, target.Close())
		}
		if err != nil {
			status = call.Fail("cannot open %s for writing: %s", quoteOperand(name), errorText(err))
		}
	}
	return status
}

// The script's time zone, from TZ, UTC where it names none this device knows.
func (self *Call) zone() *time.Location {
	name := self.Env("TZ")
	if name == "" {
		return self.shell.zone
	}
	if zone, err := time.LoadLocation(name); err == nil {
		return zone
	}
	return time.UTC
}

func (self *Call) now() time.Time { return self.shell.now() }

var errDate = errors.New("invalid date")

// touch -t's [[CC]YY]MMDDhhmm[.ss].
func parseStamp(text string, now time.Time, zone *time.Location) (time.Time, error) {
	digits, seconds, dotted := strings.Cut(text, ".")
	if !dotted {
		seconds = "00"
	}
	switch len(digits) {
	case 8:
		digits = fmt.Sprintf("%04d", now.In(zone).Year()) + digits
	case 10:
		century := "20"
		if "69" <= digits[:2] {
			century = "19"
		}
		digits = century + digits
	}
	return time.ParseInLocation("20060102150405", digits+seconds, zone)
}

// A date as date -d takes the common ones: @seconds, ISO and mail dates, now, today, yesterday, tomorrow, and steps
// such as "2 days ago" and "+1 week", alone or after a date.
func parseDate(text string, now time.Time, zone *time.Location) (time.Time, error) {
	text = strings.TrimSpace(text)
	if seconds, ok := strings.CutPrefix(text, "@"); ok {
		whole, fraction, _ := strings.Cut(seconds, ".")
		value, err := strconv.ParseInt(whole, 10, 64)
		if err != nil {
			return time.Time{}, errDate
		}
		nanos, _ := strconv.ParseInt((fraction + "000000000")[:9], 10, 64)
		return time.Unix(value, nanos).In(zone), nil
	}
	now = now.In(zone)
	layouts := []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02T15:04", "2006-01-02 15:04:05 -0700", "2006-01-02 15:04:05 MST", "2006-01-02 15:04:05",
		"2006-01-02 15:04", "2006-01-02", "2006/01/02 15:04:05", "2006/01/02 15:04", "2006/01/02", "01/02/2006 15:04", "01/02/2006", "20060102",
		time.RFC1123Z, time.RFC1123, "Mon Jan 2 15:04:05 MST 2006", "Mon Jan 2 15:04:05 2006", "2 Jan 2006 15:04:05 -0700", "2 Jan 2006 15:04:05", "2 Jan 2006 15:04",
		"2 Jan 2006", "2 January 2006", "Jan 2 2006", "January 2 2006", "Jan 2, 2006", "January 2, 2006", "Jan 2 2006 15:04"}
	clocks := []string{"15:04:05", "15:04", "3:04pm", "3:04 pm", "3pm", "3 pm"}
	date, words := now, strings.Fields(text)
	// the longest beginning that is a date, and steps after it
	for end := len(words); 0 < end; end-- {
		part := strings.Join(words[:end], " ")
		for _, layout := range layouts {
			if at, err := time.ParseInLocation(layout, part, zone); err == nil {
				return stepDate(at.In(zone), words[end:])
			}
		}
		for _, layout := range clocks {
			if at, err := time.ParseInLocation(layout, strings.ToLower(part), zone); err == nil {
				date = time.Date(now.Year(), now.Month(), now.Day(), at.Hour(), at.Minute(), at.Second(), 0, zone)
				return stepDate(date, words[end:])
			}
		}
	}
	return stepDate(date, words)
}

func stepDate(date time.Time, words []string) (time.Time, error) {
	units := map[string]func(date time.Time, count int) time.Time{
		"sec":       func(date time.Time, count int) time.Time { return date.Add(time.Duration(count) * time.Second) },
		"min":       func(date time.Time, count int) time.Time { return date.Add(time.Duration(count) * time.Minute) },
		"hour":      func(date time.Time, count int) time.Time { return date.Add(time.Duration(count) * time.Hour) },
		"day":       func(date time.Time, count int) time.Time { return date.AddDate(0, 0, count) },
		"week":      func(date time.Time, count int) time.Time { return date.AddDate(0, 0, 7*count) },
		"fortnight": func(date time.Time, count int) time.Time { return date.AddDate(0, 0, 14*count) },
		"month":     func(date time.Time, count int) time.Time { return date.AddDate(0, count, 0) },
		"year":      func(date time.Time, count int) time.Time { return date.AddDate(count, 0, 0) },
	}
	aliases := map[string]string{"second": "sec", "minute": "min"}
	weekdays := []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}
	midnight := func(date time.Time) time.Time {
		return time.Date(date.Year(), date.Month(), date.Day(), 0, 0, 0, 0, date.Location())
	}
	for at := 0; at < len(words); at++ {
		word := strings.ToLower(strings.TrimSuffix(words[at], ","))
		switch word {
		case "now", "today", "and":
			continue
		case "yesterday":
			date = date.AddDate(0, 0, -1)
			continue
		case "tomorrow":
			date = date.AddDate(0, 0, 1)
			continue
		case "midnight":
			date = midnight(date)
			continue
		case "utc", "gmt", "z":
			date = time.Date(date.Year(), date.Month(), date.Day(), date.Hour(), date.Minute(), date.Second(), date.Nanosecond(), time.UTC)
			continue
		}
		count, known := 1, false
		switch word {
		case "next":
			known = true
		case "last":
			count, known = -1, true
		default:
			end := strings.IndexFunc(strings.TrimLeft(word, "+-"), func(c rune) bool { return c < '0' || '9' < c })
			digits := word
			if 0 <= end {
				digits = word[:end+len(word)-len(strings.TrimLeft(word, "+-"))]
			}
			if value, err := strconv.Atoi(digits); err == nil {
				count, known = value, true
				word = strings.TrimPrefix(word, digits)
			}
		}
		if known && (word == "" || word == "next" || word == "last") {
			if at += 1; at == len(words) {
				return time.Time{}, errDate
			}
			word = strings.ToLower(words[at])
		}
		if day := slices.Index(weekdays, word[:min(3, len(word))]); 0 <= day && !strings.HasPrefix(word, "mont") && !strings.HasPrefix(word, "second") {
			ahead := (day - int(date.Weekday()) + 7) % 7
			if known && ahead == 0 {
				ahead = 7
			}
			if known && count < 0 {
				ahead -= 7
			}
			date = midnight(date).AddDate(0, 0, ahead)
			continue
		}
		name := strings.TrimSuffix(word, "s")
		if alias := aliases[name]; alias != "" {
			name = alias
		}
		step := units[name]
		if step == nil {
			return time.Time{}, errDate
		}
		if at+1 < len(words) && strings.EqualFold(words[at+1], "ago") {
			count, at = -count, at+1
		}
		date = step(date, count)
	}
	return date, nil
}

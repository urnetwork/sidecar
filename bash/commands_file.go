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
	"chown":    changeOwner(false),
	"chgrp":    changeOwner(true),
	"mkfifo":   makePipes,
	"mknod":    makeDevice,
	"link":     link,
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
	parsed, status := call.options(optionSpec{short: "dfirvIR", order: "force interactive one-file-system no-preserve-root preserve-root recursive dir verbose",
		long: map[string]string{"dir": "d", "force": "f", "interactive?": "interactive", "recursive": "r", "verbose": "v", "preserve-root?": "root", "no-preserve-root": "no-root", "one-file-system": "one"}})
	if parsed == nil {
		// a file whose name begins with a dash is taken for options
		for _, word := range call.Args {
			if _, err := call.Files.Lstat(ctx, call.Path(word)); err == nil && 1 < len(word) && word[0] == '-' {
				fmt.Fprintf(call.Stderr, "Try '%s ./%s' to remove the file %s.\n", call.Name, call.quoteName(word), call.quoteFile(word))
				break
			}
		}
		return status
	}
	removes := &remover{call: call, recursive: parsed.has("r", "R"), folders: parsed.has("d"), verbose: parsed.has("v")}
	asksOnce := false
	for _, given := range parsed.given {
		kind := given.name
		if kind == "interactive" {
			choice, ok := "always", true
			if given.value != "" {
				choice, ok = call.chosen("--interactive", given.value, "never, no, none", "once", "always, yes")
			}
			if !ok {
				return 1
			}
			kind = map[string]string{"never": "never", "once": "I", "always": "i"}[choice]
		}
		switch kind {
		case "f":
			removes.force, removes.asks, asksOnce = true, false, false
		case "i":
			removes.force, removes.asks, asksOnce = false, true, false
		case "I":
			removes.force, removes.asks, asksOnce = false, false, true
		case "never":
			removes.asks, asksOnce = false, false
		}
	}
	names := parsed.operands
	if len(names) == 0 && !removes.force {
		return call.Fail("missing operand")
	}
	if asksOnce && (removes.recursive || 3 < len(names)) {
		text := strconv.Itoa(len(names)) + " arguments"
		if len(names) == 1 {
			text = "1 argument"
		}
		if removes.recursive {
			text += " recursively"
		}
		if !call.confirmed("remove %s? ", text) {
			return 0
		}
	}
	for _, name := range names {
		if removes.recursive {
			if base := path.Base(name); name != "" && (base == "." || base == "..") {
				status = call.Fail("refusing to remove '.' or '..' directory: skipping %s", call.quoteFile(name))
				continue
			}
			if name != "" && call.Path(name) == "/" && !parsed.has("no-root") {
				call.Fail("it is dangerous to operate recursively on %s", call.quoteFile(name))
				status = call.Fail("use --no-preserve-root to override this failsafe")
				continue
			}
		}
		if ok, _ := removes.remove(ctx, name, 0); !ok {
			status = 1
		}
	}
	return status
}

// What rm is asked for.
type remover struct {
	call                                     *Call
	recursive, folders, force, asks, verbose bool
}

func (self *remover) fail(name string, err error) (ok bool, gone bool) {
	self.call.Fail("cannot remove %s: %s", self.call.quoteFile(name), errorText(err))
	return false, false
}

// Takes a file away, or a folder with all it holds. gone is unset where it stays, though a person may have wanted that.
func (self *remover) remove(ctx context.Context, name string, depth int) (ok bool, gone bool) {
	call := self.call
	info, err := call.look(ctx, name, false)
	if err != nil {
		if self.force && (errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrNotDirectory)) {
			return true, true
		}
		return self.fail(name, err)
	}
	if !info.IsDir() {
		if self.asks && !call.confirmed("%s %s %s? ", removalWords(info), kindText(info.Mode(), info.Size()), call.quoteFile(name)) {
			return true, false
		}
		if err := call.Files.Remove(ctx, call.Path(name)); err != nil {
			return self.fail(name, err)
		}
		if self.verbose {
			call.print("removed %s\n", call.quoteFile(name))
		}
		return true, true
	}
	if !self.recursive && !self.folders {
		return self.fail(name, ErrIsDirectory)
	}
	entries, err := call.Files.ReadDir(ctx, call.Path(name))
	if err != nil {
		return self.fail(name, err)
	}
	if !self.recursive && 0 < len(entries) {
		return self.fail(name, ErrNotEmpty)
	}
	if 0 < len(entries) {
		if self.asks && !call.confirmed("descend into directory %s? ", call.quoteFile(name)) {
			return true, false
		}
		// one that may not be taken away at all, as a repository may not, says so before its files are touched
		if depth == 0 {
			if err := call.fixed(ctx, name); err != nil {
				return self.fail(name, err)
			}
		}
		if call.Settings.WalkDepth <= depth {
			return self.fail(name, errors.New("too many folders deep"))
		}
		ok, gone = true, true
		for _, entry := range entries {
			if ctx.Err() != nil {
				return false, false
			}
			if info, err := entry.Info(); err == nil && isGenerated(info) {
				continue
			}
			entryOk, entryGone := self.remove(ctx, joinName(name, entry.Name()), depth+1)
			ok, gone = ok && entryOk, gone && entryGone
		}
		if !ok || !gone {
			return ok, false
		}
	}
	if self.asks && !call.confirmed("remove directory %s? ", call.quoteFile(name)) {
		return true, false
	}
	if link, err := call.look(ctx, strings.TrimRight(name, "/"), false); err == nil && link.Mode()&fs.ModeSymlink != 0 {
		// what it leads to is empty now, and the link itself is no folder
		return self.fail(name, ErrNotDirectory)
	}
	if err := call.Files.Remove(ctx, call.Path(name)); err != nil {
		return self.fail(name, err)
	}
	if self.verbose {
		call.print("removed directory %s\n", call.quoteFile(name))
	}
	return true, true
}

func removalWords(info fs.FileInfo) string {
	if info.Mode()&mayWrite == 0 && info.Mode()&fs.ModeSymlink == 0 {
		return "remove write-protected"
	}
	return "remove"
}

// Why a folder with something in it could never be taken away, however empty: a repository, or /evs itself. nil for one
// that could.
func (self *Call) fixed(ctx context.Context, name string) error {
	folder := self.entryPath(ctx, name)
	if entries, err := self.Files.ReadDir(ctx, folder); err != nil || len(entries) == 0 {
		return nil
	}
	// nothing goes: there is something in it
	if err := self.Files.Remove(ctx, folder); !errors.Is(err, ErrNotEmpty) {
		return err
	}
	return nil
}

func makeFolders(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "pm:vZ", order: "context mode parents verbose", long: map[string]string{"mode=": "m", "parents": "p", "verbose": "v", "context?": "Z"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing operand")
	}
	steps, ok := parseMode(parsed.value("m", "777"))
	if !ok {
		return call.Fail("invalid mode %s", call.quoteWord(parsed.value("m", "")))
	}
	say := func(name string) {
		if parsed.has("v") {
			call.print("%s: created directory %s\n", call.Name, call.quoteWord(name))
		}
	}
	for _, name := range parsed.operands {
		if parsed.has("p") && !call.makeAround(ctx, name, say) {
			status = 1
			continue
		}
		var err error
		if name == "" {
			err = fs.ErrNotExist
		} else if call.Path(name) == "/" {
			err = fs.ErrExist
		} else {
			err = call.makeFolder(ctx, name)
		}
		if err != nil {
			if parsed.has("p") {
				if info, lookErr := call.look(ctx, name, true); lookErr == nil && info.IsDir() {
					continue
				}
			}
			status = call.Fail("cannot create directory %s: %s", call.quoteWord(name), errorText(err))
			continue
		}
		say(name)
		if parsed.has("m") {
			mask, _ := call.mask()
			if err := call.setMode(ctx, name, numberedMode(changedMode(0o777, steps, true, mask))); err != nil {
				status = call.Fail("cannot set permissions of %s: %s", call.quoteWord(name), errorText(err))
			}
		}
	}
	return status
}

// Makes the folders around a name that aren't there, each as it stands in the name.
func (self *Call) makeAround(ctx context.Context, name string, say func(name string)) bool {
	parts := strings.Split(strings.TrimRight(name, "/"), "/")
	for at := 1; at < len(parts); at++ {
		folder := strings.Join(parts[:at], "/")
		if folder == "" || parts[at] == "" {
			continue
		}
		err := self.makeFolder(ctx, folder)
		if err == nil {
			say(folder)
			continue
		}
		if info, lookErr := self.look(ctx, folder, true); lookErr == nil {
			if err = ErrNotDirectory; info.IsDir() {
				// one that nothing below can be seen of is where it ends
				if _, err = self.look(ctx, joinName(folder, parts[at]), false); !errors.Is(err, fs.ErrPermission) {
					continue
				}
			}
		}
		self.Fail("cannot create directory %s: %s", self.quoteWord(folder), errorText(err))
		return false
	}
	return true
}

func removeFolders(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "pv", order: "ignore-fail-on-non-empty path parents verbose", long: map[string]string{"parents": "p", "path": "p", "verbose": "v", "ignore-fail-on-non-empty": "ignore"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing operand")
	}
	for _, name := range parsed.operands {
		what := ""
		for ; ; name = strings.TrimRight(name[:strings.LastIndexByte(name, '/')], "/") {
			if parsed.has("v") {
				call.print("%s: removing directory, %s\n", call.Name, call.quoteFile(name))
			}
			err := call.removeFolder(ctx, name)
			if err != nil {
				if !parsed.has("ignore") || !errors.Is(err, ErrNotEmpty) {
					status = call.Fail("failed to remove %s%s: %s", what, call.quoteFile(name), errorText(err))
				}
				break
			}
			if name, what = strings.TrimRight(name, "/"), "directory "; !parsed.has("p") || strings.LastIndexByte(name, '/') < 1 {
				break
			}
		}
	}
	return status
}

var errLinkNotFollowed = errors.New("Symbolic link not followed")

func (self *Call) removeFolder(ctx context.Context, name string) error {
	info, err := self.look(ctx, name, false)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return ErrNotDirectory
	}
	trimmed := strings.TrimRight(name, "/")
	if link, err := self.look(ctx, trimmed, false); err == nil && link.Mode()&fs.ModeSymlink != 0 {
		return errLinkNotFollowed
	}
	switch path.Base(trimmed) {
	case ".":
		return fs.ErrInvalid
	case "..":
		return ErrNotEmpty
	}
	return self.Files.Remove(ctx, self.Path(name))
}

func touch(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "acd:fhmr:t:", order: "time no-create date reference no-dereference",
		long: map[string]string{"no-create": "c", "date=": "d", "no-dereference": "h", "reference=": "r", "time=": "time"}})
	if parsed == nil {
		return status
	}
	// these files know when they were changed, and not when they were read
	changes := !parsed.has("a", "time") || parsed.has("m")
	for _, given := range parsed.given {
		if given.name == "time" {
			kind, ok := call.chosen("--time", given.value, "atime, access, use", "mtime, modify")
			if !ok {
				return 1
			}
			changes = changes || kind == "mtime"
		}
	}
	if parsed.has("t") && parsed.has("r", "d") {
		return call.Fail("cannot specify times from more than one source")
	}
	changed := call.now()
	if name := parsed.value("r", ""); parsed.has("r") {
		info, err := call.look(ctx, name, !parsed.has("h"))
		if err != nil {
			return call.Fail("failed to get attributes of %s: %s", call.quoteFile(name), errorText(err))
		}
		changed = info.ModTime()
	}
	if parsed.has("d") {
		at, err := parseDate(parsed.value("d", ""), changed, call.zone())
		if err != nil {
			return call.Fail("invalid date format %s", call.quoteWord(parsed.value("d", "")))
		}
		changed = at
	}
	if parsed.has("t") {
		at, err := parseStamp(parsed.value("t", ""), call.now(), call.zone())
		if err != nil {
			return call.Fail("invalid date format %s", call.quoteWord(parsed.value("t", "")))
		}
		changed = at
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing file operand")
	}
	isGiven := parsed.has("r", "d", "t")
	for _, name := range parsed.operands {
		if name == "-" {
			// the file that is standard output, which was written to or is about to be
			continue
		}
		if !call.touch(ctx, name, &touched{at: changed, isGiven: isGiven, changes: changes, makes: !parsed.has("c", "h"), link: parsed.has("h")}) {
			status = 1
		}
	}
	return status
}

// What touch does to each file.
type touched struct {
	at      time.Time
	isGiven bool
	// The time a file was changed is set, and not only the one it was read.
	changes bool
	makes   bool
	// A link itself, and not what it leads to.
	link bool
}

func (self *Call) touch(ctx context.Context, name string, how *touched) bool {
	isMade := false
	info, err := self.look(ctx, name, !how.link)
	if errors.Is(err, fs.ErrNotExist) && how.makes && !strings.HasSuffix(name, "/") {
		file, err := self.openTouched(ctx, name)
		if err != nil {
			self.Fail("cannot touch %s: %s", self.quoteFile(name), errorText(err))
			return false
		}
		if !how.isGiven || !how.changes || file == nil {
			return true
		}
		info, isMade = file, true
	}
	if isMade {
		err = nil
	}
	if err != nil && how.makes && !errors.Is(err, fs.ErrNotExist) && !strings.HasSuffix(name, "/") {
		// it couldn't even be opened
		self.Fail("cannot touch %s: %s", self.quoteFile(name), errorText(err))
		return false
	}
	if errors.Is(err, fs.ErrNotExist) && !how.makes && name != "" {
		return !how.link
	}
	if err == nil && !self.isOwn(ctx, name, info) {
		err = fs.ErrPermission
	}
	if err == nil && how.changes {
		if disk, ok := self.Files.(DiskFiles); ok && how.link && info.Mode()&fs.ModeSymlink != 0 {
			err = disk.SetLinkTime(ctx, self.Path(name), how.at)
		} else {
			err = self.Files.SetTime(ctx, self.Path(name), how.at)
		}
		if errors.Is(err, ErrUnsupported) && !how.isGiven {
			// files that keep their own times take none
			err = nil
		}
	}
	if err != nil {
		self.Fail("setting times of %s: %s", self.quoteFile(name), errorText(err))
		return false
	}
	return true
}

// Makes an empty file and answers what is there then.
func (self *Call) openTouched(ctx context.Context, name string) (fs.FileInfo, error) {
	if name == "" {
		return nil, fs.ErrNotExist
	}
	file, err := self.openStream(ctx, name, writeAppend)
	if err == nil {
		err = file.Close()
	}
	if err != nil {
		return nil, err
	}
	self.maskNew(ctx, name, 0o666)
	info, _ := self.Files.Stat(ctx, self.Path(name))
	return info, nil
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
		return call.Fail("extra operand %s", call.quoteFile(parsed.operands[1]))
	}
	name := parsed.operands[0]
	info, err := call.look(ctx, name, false)
	if err == nil && strings.HasSuffix(name, "/") {
		// a link to a folder is no folder where it is taken away
		if link, linkErr := call.look(ctx, strings.TrimRight(name, "/"), false); linkErr == nil && link.Mode()&fs.ModeSymlink != 0 {
			err = ErrNotDirectory
		}
	}
	if err == nil && info.IsDir() {
		if err = ErrIsDirectory; !call.isOwn(ctx, name, info) || call.fixed(ctx, name) != nil {
			err = fs.ErrPermission
		}
	}
	if err == nil {
		err = call.Files.Remove(ctx, call.Path(name))
	}
	if err != nil {
		return call.Fail("cannot unlink %s: %s", call.quoteFile(name), errorText(err))
	}
	return 0
}

func truncate(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "cor:s:", order: "no-create io-blocks reference size", long: map[string]string{"no-create": "c", "io-blocks": "o", "reference=": "r", "size=": "s"}})
	if parsed == nil {
		return status
	}
	if !parsed.has("r", "s") {
		return call.Fail("you must specify either '--size' or '--reference'")
	}
	given := parsed.value("s", "")
	text, sign, amount := strings.TrimLeft(given, " \t\n\v\f\r"), byte(0), int64(0)
	if text != "" && strings.IndexByte("+-<>/%", text[0]) >= 0 {
		sign, text = text[0], strings.TrimLeft(text[1:], " \t\n\v\f\r")
	}
	if parsed.has("s") {
		var err error
		if amount, err = parseSize(text); err != nil || strings.HasSuffix(text, "b") {
			if digits := strings.TrimRight(text, "KMGTPEZYRQiBkm"); isDigits(digits) && !strings.HasSuffix(text, "b") {
				return call.Fail("Invalid number: %s: Value too large for defined data type", call.quoteWord(given))
			}
			return call.Fail("Invalid number: %s", call.quoteWord(given))
		}
		if amount == 0 && (sign == '/' || sign == '%') {
			return call.Fail("division by zero")
		}
	}
	switch {
	case parsed.has("r") && parsed.has("s") && sign == 0:
		return call.Fail("you must specify a relative '--size' with '--reference'")
	case parsed.has("o") && !parsed.has("s"):
		return call.Fail("'--io-blocks' was specified but '--size' was not")
	case len(parsed.operands) == 0:
		return call.Fail("missing file operand")
	}
	if parsed.has("o") {
		amount *= blockByteCount
	}
	reference := int64(-1)
	if name := parsed.value("r", ""); parsed.has("r") {
		info, err := call.look(ctx, name, true)
		if err != nil {
			return call.Fail("cannot stat %s: %s", call.quoteFile(name), errorText(err))
		}
		reference = info.Size()
	}
	for _, name := range parsed.operands {
		content := []byte{}
		file, err := call.openStream(ctx, name, readOnly)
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
			status = call.Fail("cannot open %s for writing: %s", call.quoteFile(name), errorText(err))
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
		if !parsed.has("s") {
			size = base
		}
		if call.Settings.HoldByteCount < size {
			status = call.Fail("failed to truncate %s at %d bytes: File too large", call.quoteFile(name), size)
			continue
		}
		if int64(len(content)) < size {
			content = append(content, make([]byte, size-int64(len(content)))...)
		}
		if err := call.writeFile(ctx, name, content[:size]); err != nil {
			status = call.Fail("cannot open %s for writing: %s", call.quoteFile(name), errorText(err))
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

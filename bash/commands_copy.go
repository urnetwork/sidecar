package bash

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
)

// cp, mv, install, ln and link, each in the steps of GNU's copy.c, install.c and ln.c.

// Which links a copy goes through.
type followKind int

const (
	followNone followKind = iota
	// Those that the call names, and none below them.
	followWords
	followAll
)

// What is done where the target is there already.
type existingKind int

const (
	existingReplace existingKind = iota
	existingAsk
	existingSkip
	existingFail
)

type copier struct {
	call *Call
	// mv: what can be renamed is.
	moves bool
	// install: each file is made anew, with this mode.
	installs   bool
	mode       fs.FileMode
	recursive  bool
	follow     followKind
	existing   existingKind
	keepsTimes bool
	keepsModes bool
	keepsLinks bool
	// Not at all, or as another name or a link in its place.
	attributesOnly bool
	hard           bool
	symbolic       bool
	update         bool
	force          bool
	removesFirst   bool
	verbose        bool
	backups        *backups

	// The files that the call named, by name and file, and what it has made of them.
	wordFiles map[any]bool
	madeFiles map[any]bool
	// Where each folder and each file of several names went.
	fileTargets map[any]string
	// The names that the messages about a folder in itself have.
	source, target string
}

type namedFile struct {
	name string
	file any
}

func newCopier(call *Call) *copier {
	return &copier{call: call, backups: &backups{call: call}, wordFiles: map[any]bool{}, madeFiles: map[any]bool{}, fileTargets: map[any]string{}}
}

// Copies or moves one of the call's words to its place. renamed is set where the source is gone already, or is to stay.
func (self *copier) copyWord(ctx context.Context, from string, to string) (ok bool, renamed bool) {
	self.source, self.target = from, to
	return self.copy(ctx, from, to, true, nil)
}

func (self *copier) fail(format string, values ...any) (ok bool, renamed bool) {
	self.call.Fail(format, values...)
	return false, false
}

func (self *copier) say(from string, to string, kept string) {
	call := self.call
	text := call.quoteFile(from) + " -> " + call.quoteFile(to)
	if kept != "" {
		text += " (backup: " + call.quoteFile(kept) + ")"
	}
	call.print("%s\n", text)
}

// above are the folders that from is in.
func (self *copier) copy(ctx context.Context, from string, to string, isWord bool, above []any) (ok bool, renamed bool) {
	call := self.call
	if ctx.Err() != nil {
		return false, false
	}
	info, err := call.look(ctx, from, self.follow == followAll || isWord && self.follow == followWords)
	if err != nil {
		return self.fail("cannot stat %s: %s", call.quoteFile(from), errorText(err))
	}
	if info.IsDir() && !self.recursive {
		if self.installs {
			return self.fail("omitting directory %s", call.quoteFile(from))
		}
		return self.fail("-r not specified; omitting directory %s", call.quoteFile(from))
	}
	file := call.fileOf(ctx, from, info)
	if isWord && !info.IsDir() && self.backups.kind == "" && !self.installs {
		if word := (namedFile{name: from, file: file}); self.wordFiles[word] {
			call.Fail("warning: source file %s specified more than once", call.quoteFile(from))
			return true, true
		} else {
			self.wordFiles[word] = true
		}
	}
	isLink := info.Mode()&fs.ModeSymlink != 0
	isRegular := !info.IsDir() && !isLink
	// a file may be written through a link, and nothing else
	asEntry := !isRegular || self.moves || self.symbolic || self.hard || self.removesFirst || self.backups.kind != ""
	old, err := call.look(ctx, to, !asEntry)
	if to == "" && self.moves {
		old, err = call.Files.Stat(ctx, call.Dir)
	}
	switch {
	case errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrLinkLoop) && self.force:
		old = nil
	case err != nil:
		return self.fail("cannot stat %s: %s", call.quoteFile(to), errorText(err))
	}
	if self.moves && call.shell != nil && !info.IsDir() {
		if watch, ok := call.shell.watch.(MoveWatch); ok && !watch.MayMove(ctx, call.entryPath(ctx, from), call.entryPath(ctx, to)) {
			return self.fail("%s: not moved", from)
		}
	}
	kept := ""
	if old != nil {
		ok, goesOn := self.checkOld(ctx, &pair{from: from, to: to, info: info, old: old, file: file, isWord: isWord, asEntry: asEntry})
		if !goesOn {
			return ok, ok
		}
		last := path.Base(strings.TrimRight(from, "/"))
		if self.backups.kind != "" && last != "." && last != ".." && (self.moves || !old.IsDir()) {
			if self.backups.kind != "numbered" && call.entryPath(ctx, from) == call.entryPath(ctx, to+self.backups.suffix) {
				done := "copied"
				if self.moves {
					done = "moved"
				}
				return self.fail("backing up %s might destroy source;  %s not %s", call.quoteFile(to), call.quoteFile(from), done)
			}
			if kept, err = self.backups.keep(ctx, to); err != nil {
				return self.fail("cannot backup %s: %s", call.quoteFile(to), errorText(err))
			}
			old = nil
		} else if !old.IsDir() && !self.moves && (self.removesFirst || self.keepsLinks && 1 < nameCount(old) || self.follow == followNone && !isRegular) {
			if err := call.Files.Remove(ctx, call.Path(to)); err != nil {
				return self.fail("cannot remove %s: %s", call.quoteFile(to), errorText(err))
			}
			if old = nil; self.verbose {
				call.print("removed %s\n", call.quoteFile(to))
			}
		}
	}
	if isWord && !self.moves && self.backups.kind == "" {
		if link, err := call.look(ctx, to, false); err == nil && link.Mode()&fs.ModeSymlink != 0 && self.madeFiles[call.entryPath(ctx, to)] {
			return self.fail("will not copy %s through just-created symlink %s", call.quoteFile(from), call.quoteFile(to))
		}
	}
	if self.verbose && !self.moves && !info.IsDir() {
		self.say(from, to, kept)
	}
	if self.moves {
		return self.move(ctx, from, to, info, old, kept)
	}
	if info.IsDir() {
		return self.copyFolder(ctx, from, to, info, old, isWord, above), false
	}
	if self.keepsLinks && !self.hard && 1 < nameCount(info) {
		if earlier, ok := self.fileTargets[file]; ok {
			if err := self.linkTo(ctx, earlier, to, true); err == nil {
				return true, false
			}
		}
		self.fileTargets[file] = to
	}
	if !self.copyFile(ctx, from, to, info, old != nil) {
		if kept != "" {
			// what was there comes back
			_ = call.Files.Rename(ctx, call.Path(kept), call.Path(to))
		}
		return false, false
	}
	if isWord {
		self.madeFiles[call.entryPath(ctx, to)] = true
	}
	return true, false
}

// A source and the target that is there already.
type pair struct {
	from, to  string
	info, old fs.FileInfo
	file      any
	isWord    bool
	// old is the entry itself, no link followed.
	asEntry bool
}

// Whether a copy goes on over what is there, or else whether it is a failure that it doesn't.
func (self *copier) checkOld(ctx context.Context, both *pair) (ok bool, goesOn bool) {
	call, from, to, info, old := self.call, both.from, both.to, both.info, both.old
	if self.existing != existingSkip && self.existing != existingFail {
		same, done := self.isSame(ctx, both)
		if same {
			call.Fail("%s and %s are the same file", call.quoteFile(from), call.quoteFile(to))
			return false, false
		}
		if done {
			return true, false
		}
	}
	if self.update && !info.IsDir() && !old.ModTime().Before(info.ModTime()) {
		call.kept(to, "is there already, and no older")
		return true, false
	}
	if !info.IsDir() || self.moves {
		switch self.existing {
		case existingSkip:
			call.kept(to, "is there already")
			return true, false
		case existingFail:
			call.Fail("not replacing %s", call.quoteFile(to))
			return false, false
		case existingAsk:
			if mode := old.Mode(); mode&mayWrite == 0 && mode&fs.ModeSymlink == 0 && !old.IsDir() {
				if !call.confirmed("replace %s, overriding mode %s? ", call.quoteFile(to), modeWords(modeNumber(mode))) {
					return false, false
				}
			} else if !call.confirmed("overwrite %s? ", call.quoteFile(to)) {
				return false, false
			}
		}
	}
	overFolder := self.moves && self.backups.kind != ""
	switch {
	case info.IsDir() && !old.IsDir() && !overFolder:
		call.Fail("cannot overwrite non-directory %s with directory %s", call.quoteFile(to), call.quoteFile(from))
		return false, false
	case !old.IsDir() && both.isWord && self.backups.kind != "numbered" && self.madeFiles[call.entryPath(ctx, to)]:
		// else the first of two files with one name would be lost
		call.Fail("will not overwrite just-created %s with %s", call.quoteFile(to), call.quoteFile(from))
		return false, false
	case !info.IsDir() && old.IsDir() && !overFolder:
		call.Fail("cannot overwrite directory %s with non-directory %s", call.quoteFile(to), call.quoteFile(from))
		return false, false
	}
	return true, true
}

// Whether a source and its target are one file, so that a copy would lose it. done is set where they are and nothing is
// left to do.
func (self *copier) isSame(ctx context.Context, both *pair) (same bool, done bool) {
	call := self.call
	if both.info.IsDir() && both.old.IsDir() {
		// a folder in itself is told of otherwise
		return false, false
	}
	sourceLink, err := call.look(ctx, both.from, false)
	if err != nil {
		return false, false
	}
	targetLink, err := call.look(ctx, both.to, false)
	if err != nil {
		return false, false
	}
	sameEntry := call.entryPath(ctx, both.from) == call.entryPath(ctx, both.to)
	sameLink := sameEntry || call.fileOf(ctx, both.from, sourceLink) == call.fileOf(ctx, both.to, targetLink)
	sourceIsLink, targetIsLink := sourceLink.Mode()&fs.ModeSymlink != 0, targetLink.Mode()&fs.ModeSymlink != 0
	if self.hard && sameLink {
		return false, true
	}
	if self.follow == followNone {
		if sourceIsLink && targetIsLink {
			if !sameEntry && sameLink && self.backups.kind == "" {
				return self.moves, !self.moves
			}
			return sameEntry, false
		}
	} else {
		if both.file != call.fileOf(ctx, both.to, both.old) {
			return false, false
		}
		if sourceIsLink && targetIsLink && self.removesFirst {
			return false, false
		}
	}
	if self.backups.kind != "" {
		if !sameLink {
			// moving the target aside would leave the source leading nowhere
			return !self.moves && self.follow != followNone && sourceIsLink && !targetIsLink, false
		}
		return sameEntry, false
	}
	if self.moves || self.removesFirst {
		if targetIsLink {
			return false, false
		}
		if sameLink && !sameEntry {
			return self.moves, false
		}
	}
	if !sourceIsLink && !targetIsLink {
		return sameLink && !self.hard, sameLink && self.hard
	}
	if self.symbolic && targetIsLink {
		return false, false
	}
	if self.follow == followNone {
		source, err := call.look(ctx, both.from, true)
		if err != nil {
			return false, false
		}
		target, err := call.look(ctx, both.to, true)
		if err != nil || call.fileOf(ctx, both.from, source) != call.fileOf(ctx, both.to, target) {
			return false, false
		}
	}
	return true, false
}

func (self *copier) copyFolder(ctx context.Context, from string, to string, info fs.FileInfo, old fs.FileInfo, isWord bool, above []any) bool {
	call := self.call
	file := call.fileOf(ctx, from, info)
	earlier, seen := self.fileTargets[file]
	switch {
	case seen && call.entryPath(ctx, from) == call.entryPath(ctx, earlier):
		call.Fail("cannot copy a directory, %s, into itself, %s", call.quoteFile(self.source), call.quoteFile(self.target))
		return false
	case seen && isWord && call.entryPath(ctx, to) == call.entryPath(ctx, earlier):
		call.Fail("warning: source directory %s specified more than once", call.quoteFile(from))
		return true
	case slices.Contains(above, file):
		call.Fail("cannot copy cyclic symbolic link %s", call.quoteFile(from))
		return false
	case call.Settings.WalkDepth <= len(above):
		call.Fail("cannot create directory %s: too many folders deep", call.quoteFile(to))
		return false
	}
	if isWord {
		self.fileTargets[file] = to
	}
	if old == nil {
		if err := call.makeFolder(ctx, to); err != nil {
			call.Fail("cannot create directory %s: %s", call.quoteFile(to), errorText(err))
			call.sayAbsent(ctx, err, from, to)
			return false
		}
		if made, err := call.look(ctx, to, true); err == nil {
			// it may be below the one that is copied
			self.fileTargets[call.fileOf(ctx, to, made)] = to
		}
		if self.verbose {
			self.say(from, to, "")
		}
	}
	ok := true
	entries, err := call.Files.ReadDir(ctx, call.Path(from))
	if err != nil {
		call.Fail("cannot access %s: %s", call.quoteFile(from), errorText(err))
		ok = false
	}
	for _, entry := range entries {
		if entryInfo, err := entry.Info(); err == nil && isGenerated(entryInfo) {
			continue
		}
		copied, _ := self.copy(ctx, joinName(from, entry.Name()), joinName(to, entry.Name()), false, append(above, file))
		ok = ok && copied
	}
	if old == nil {
		self.keepAttributes(ctx, to, info)
	} else if self.keepsTimes || self.keepsModes {
		self.keepAttributes(ctx, to, info)
	}
	return ok
}

// Gives a copy what it keeps of its source: the mode, but where both are as any new file is, and the time.
func (self *copier) keepAttributes(ctx context.Context, to string, info fs.FileInfo) {
	call := self.call
	mode, plain := info.Mode(), fs.FileMode(0o644)
	if info.IsDir() {
		plain = 0o755
	}
	if !self.keepsModes {
		mask, _ := call.mask()
		mode = numberedMode(modeNumber(mode) & 0o777 &^ mask)
	}
	if self.keepsModes || mode.Perm() != plain {
		_ = call.setModeOf(ctx, to, mode)
	}
	if self.keepsTimes {
		// files that keep their own times do
		_ = call.Files.SetTime(ctx, call.Path(to), info.ModTime())
	}
}

// Copies what is no folder.
func (self *copier) copyFile(ctx context.Context, from string, to string, info fs.FileInfo, there bool) bool {
	call := self.call
	replaces := self.force || self.existing == existingAsk
	switch {
	case self.symbolic:
		if !path.IsAbs(from) && path.Dir(call.entryPath(ctx, to)) != call.entryPath(ctx, ".") {
			call.Fail("%s: can make relative symbolic links only in current directory", call.quoteName(to))
			return false
		}
		if err := self.symlinkTo(ctx, from, to, self.force); err != nil {
			call.Fail("cannot create symbolic link %s to %s: %s", call.quoteFile(to), call.quoteFile(from), errorText(err))
			return false
		}
		return true
	case self.hard:
		source := from
		if self.follow != followNone && info.Mode()&fs.ModeSymlink == 0 {
			if resolved, err := call.resolve(ctx, from, 0); err == nil {
				source = resolved
			}
		}
		if err := self.linkTo(ctx, source, to, replaces); err != nil {
			call.Fail("cannot create hard link %s to %s: %s", call.quoteFile(to), call.quoteFile(from), linkErrorText(err))
			return false
		}
		return true
	case info.Mode()&fs.ModeSymlink != 0:
		link, err := call.Files.Readlink(ctx, call.Path(from))
		if err != nil {
			call.Fail("cannot read symbolic link %s: %s", call.quoteFile(from), errorText(err))
			return false
		}
		if err := self.symlinkTo(ctx, link, to, self.force); err != nil {
			call.Fail("cannot create symbolic link %s: %s", call.quoteFile(to), errorText(err))
			return false
		}
		if disk, ok := call.Files.(DiskFiles); ok && self.keepsTimes {
			_ = disk.SetLinkTime(ctx, call.Path(to), info.ModTime())
		}
		return true
	}
	return self.copyContent(ctx, from, to, info, there)
}

// The words for why a file can't have one more name.
func linkErrorText(err error) string {
	if errors.Is(err, ErrUnsupported) {
		return "these files have no hard links"
	}
	return errorText(err)
}

func (self *copier) linkTo(ctx context.Context, from string, to string, replaces bool) error {
	return self.call.linkFile(ctx, from, to, replaces)
}

func (self *copier) symlinkTo(ctx context.Context, target string, to string, replaces bool) error {
	return self.call.symlinkFile(ctx, target, to, replaces)
}

// Gives a file one more name, in place of what is there where replaces is set.
func (self *Call) linkFile(ctx context.Context, from string, to string, replaces bool) error {
	return self.replacing(ctx, to, replaces, func(name string) error {
		files, ok := self.Files.(DiskFiles)
		if !ok {
			return pathError("link", to, ErrUnsupported)
		}
		return files.Link(ctx, self.Path(from), name)
	})
}

func (self *Call) symlinkFile(ctx context.Context, target string, to string, replaces bool) error {
	if target == "" {
		return pathError("symlink", to, fs.ErrNotExist)
	}
	return self.replacing(ctx, to, replaces, func(name string) error { return self.Files.Symlink(ctx, target, name) })
}

func (self *Call) replacing(ctx context.Context, to string, replaces bool, act func(name string) error) error {
	if strings.HasSuffix(to, "/") {
		return pathError("create", to, fs.ErrNotExist)
	}
	err := act(self.Path(to))
	if errors.Is(err, ErrUnsupported) {
		// what is wrong with the name itself comes first
		if nameErr := self.vacant(ctx, to); nameErr != nil && !(replaces && errors.Is(nameErr, fs.ErrExist)) {
			return nameErr
		}
	}
	if !errors.Is(err, fs.ErrExist) || !replaces {
		return err
	}
	if err := self.Files.Remove(ctx, self.Path(to)); err != nil {
		return err
	}
	return act(self.Path(to))
}

func (self *copier) copyContent(ctx context.Context, from string, to string, info fs.FileInfo, there bool) bool {
	call := self.call
	source, err := call.openStream(ctx, from, readOnly)
	if err != nil {
		call.Fail("cannot open %s for reading: %s", call.quoteFile(from), errorText(err))
		return false
	}
	defer source.Close()
	flag := writeNew
	if self.attributesOnly {
		flag &^= os.O_TRUNC
	}
	var target File
	if there {
		target, err = call.openStream(ctx, to, flag)
		if err != nil && self.force {
			if err := call.Files.Remove(ctx, call.Path(to)); err != nil {
				call.Fail("cannot remove %s: %s", call.quoteFile(to), errorText(err))
				return false
			}
			if there = false; self.verbose {
				call.print("removed %s\n", call.quoteFile(to))
			}
		}
	}
	if !there {
		if strings.HasSuffix(to, "/") {
			err = call.reasonOf(ctx, to, ErrNotDirectory)
		} else if to == "" {
			err = fs.ErrNotExist
		} else {
			target, err = call.openStream(ctx, to, flag|os.O_EXCL)
		}
		if errors.Is(err, fs.ErrExist) {
			call.Fail("not writing through dangling symlink %s", call.quoteFile(to))
			return false
		}
	}
	if err != nil {
		call.Fail("cannot create regular file %s: %s", call.quoteFile(to), errorText(err))
		call.sayAbsent(ctx, err, from, to)
		return false
	}
	if !self.attributesOnly {
		_, err = io.CopyBuffer(struct{ io.Writer }{target}, struct{ io.Reader }{source}, make([]byte, call.Settings.CopyByteCount))
	}
	if err = errors.Join(err, target.Close()); err != nil {
		call.Fail("cannot create regular file %s: %s", call.quoteFile(to), errorText(err))
		return false
	}
	if self.installs {
		if err := call.setMode(ctx, to, self.mode); err != nil {
			call.Fail("cannot change permissions of %s: %s", call.quoteFile(to), errorText(err))
			return false
		}
		if self.keepsTimes {
			_ = call.Files.SetTime(ctx, call.Path(to), info.ModTime())
		}
	} else if !there || self.keepsModes || self.keepsTimes {
		self.keepAttributes(ctx, to, info)
	}
	return true
}

var errBusy = errors.New("Device or resource busy")

// Renames, or between two file systems copies and takes the source away.
func (self *copier) move(ctx context.Context, from string, to string, info fs.FileInfo, old fs.FileInfo, kept string) (ok bool, renamed bool) {
	call := self.call
	source, target := call.entryPath(ctx, from), call.entryPath(ctx, to)
	failMove := func(err error) (bool, bool) {
		if kept != "" {
			_ = call.Files.Rename(ctx, call.Path(kept), call.Path(to))
		}
		if errors.Is(err, fs.ErrExist) || errors.Is(err, ErrIsDirectory) || errors.Is(err, ErrNotEmpty) {
			return self.fail("cannot overwrite %s: %s", call.quoteFile(to), errorText(err))
		}
		self.fail("cannot move %s to %s: %s", call.quoteFile(from), call.quoteFile(to), errorText(err))
		call.sayAbsent(ctx, err, from, to)
		return false, false
	}
	last := path.Base(strings.TrimRight(from, "/"))
	if last == "." || last == ".." {
		return failMove(errBusy)
	}
	if strings.HasSuffix(from, "/") {
		if link, err := call.look(ctx, strings.TrimRight(from, "/"), false); err == nil && link.Mode()&fs.ModeSymlink != 0 {
			return failMove(ErrNotDirectory)
		}
	}
	if strings.HasSuffix(to, "/") && !info.IsDir() && old == nil {
		return failMove(call.reasonOf(ctx, to, ErrNotDirectory))
	}
	if info.IsDir() && strings.HasPrefix(target, strings.TrimSuffix(source, "/")+"/") {
		self.fail("cannot move %s to a subdirectory of itself, %s", call.quoteFile(self.source), call.quoteFile(self.target))
		return false, true
	}
	err := call.Files.Rename(ctx, source, target)
	if errors.Is(err, ErrCrossDevice) {
		if err = self.moveAcross(ctx, from, to, info, old); err == errSaid {
			return false, false
		}
	}
	if err != nil {
		return failMove(err)
	}
	self.madeFiles[target] = true
	if call.shell != nil && call.shell.watch != nil {
		call.shell.watch.Moved(source, target)
	}
	if self.verbose {
		call.print("renamed ")
		self.say(from, to, kept)
	}
	return true, true
}

// Something went wrong that was said already.
var errSaid = errors.New("said already")

// Moves between two file systems. Nothing is copied where the source may not be taken away, as a repository may not.
func (self *copier) moveAcross(ctx context.Context, from string, to string, info fs.FileInfo, old fs.FileInfo) error {
	call := self.call
	source, target := call.entryPath(ctx, from), call.entryPath(ctx, to)
	isEmpty := false
	if info.IsDir() {
		entries, err := call.Files.ReadDir(ctx, source)
		if err == nil {
			err = call.fixed(ctx, source)
		}
		if err != nil {
			return err
		}
		isEmpty = len(entries) == 0
	}
	if old != nil && (old.IsDir() || info.IsDir() || !old.Mode().IsRegular() || !info.Mode().IsRegular()) {
		if err := call.Files.Remove(ctx, target); err != nil {
			return err
		}
		old = nil
	}
	if old == nil {
		if err := call.vacant(ctx, to); err != nil {
			return err
		}
	}
	copies := newCopier(call)
	copies.recursive, copies.keepsTimes, copies.keepsModes, copies.keepsLinks = true, true, true, true
	copies.fileTargets = self.fileTargets
	if ok, _ := copies.copyWord(ctx, from, to); !ok {
		return errSaid
	}
	if err := call.removeAll(ctx, from, nil); err != nil {
		if isEmpty {
			_ = call.Files.Remove(ctx, target)
		}
		return err
	}
	return nil
}

// Where a source goes in a folder: under its own last name, but for "..", whose files go into the folder itself.
func placeIn(folder string, source string) string {
	last := source
	if trimmed := strings.TrimRight(source, "/"); trimmed != "" {
		last = trimmed[strings.LastIndexByte(trimmed, '/')+1:]
	}
	if last == ".." || last == "/" || strings.Trim(source, "/") == "" && source != "" {
		return folder
	}
	return joinName(folder, last)
}

// What cp, mv and install put where: their sources, and the target or the folder to put them in.
type copyWords struct {
	sources []string
	target  string
	folder  bool
}

// Reads the words of cp, mv and install. nil after a mistake, which it has said.
func (self *Call) copyWords(ctx context.Context, parsed *options) *copyWords {
	words := parsed.operands
	if len(words) == 0 || len(words) == 1 && !parsed.has("t") {
		if len(words) == 0 {
			self.Fail("missing file operand")
		} else {
			self.Fail("missing destination file operand after %s", self.quoteFile(words[0]))
		}
		return nil
	}
	if parsed.has("T") {
		if parsed.has("t") {
			self.Fail("cannot combine --target-directory (-t) and --no-target-directory (-T)")
			return nil
		}
		if 2 < len(words) {
			self.Fail("extra operand %s", self.quoteFile(words[2]))
			return nil
		}
		return &copyWords{sources: words[:1], target: words[1]}
	}
	target, sources := parsed.value("t", ""), words
	if !parsed.has("t") {
		target, sources = words[len(words)-1], words[:len(words)-1]
	}
	info, err := self.look(ctx, target, true)
	if err == nil && !info.IsDir() {
		err = ErrNotDirectory
	} else if err != nil && (parsed.has("t") || 1 < len(sources)) {
		err = self.reasonOf(ctx, target, err)
	}
	switch {
	case err == nil:
		return &copyWords{sources: sources, target: target, folder: true}
	case parsed.has("t"):
		if self.Name == "install" && errors.Is(err, fs.ErrNotExist) {
			self.Fail("failed to access %s: %s", self.quoteFile(target), errorText(err))
		} else {
			self.Fail("target directory %s: %s", self.quoteFile(target), errorText(err))
		}
		return nil
	case 1 < len(sources):
		self.Fail("target %s: %s", self.quoteFile(target), errorText(err))
		return nil
	}
	return &copyWords{sources: sources, target: target}
}

func (self *copyWords) place(source string) string {
	if self.folder {
		return placeIn(self.target, source)
	}
	return self.target
}

// The words that --update takes, and those of --preserve.
var (
	updateChoices   = []string{"all", "none", "none-fail", "older"}
	preserveChoices = []string{"mode", "timestamps", "ownership", "links", "context", "xattr", "all"}
)

// Reads -i, -n, -f and -u of cp and mv, of which the last takes the others' place.
func (self *copier) readExisting(parsed *options) bool {
	for _, given := range parsed.given {
		switch given.name {
		case "i":
			self.existing = existingAsk
		case "n":
			self.existing = existingSkip
		case "f":
			if self.force = true; self.moves {
				self.existing = existingReplace
			}
		case "u", "update":
			kind := "older"
			if given.value != "" {
				var ok bool
				if kind, ok = self.call.chosen("--update", given.value, updateChoices...); !ok {
					return false
				}
			}
			self.update = kind == "older"
			switch kind {
			case "all":
				self.existing = existingReplace
			case "none":
				self.existing = existingSkip
			case "none-fail":
				self.existing = existingFail
			}
		}
	}
	if self.existing == existingSkip {
		self.update = false
	}
	if self.backups.kind != "" && (self.existing == existingSkip || self.existing == existingFail) {
		self.call.Fail("--backup is mutually exclusive with -n or --update=none-fail")
		return false
	}
	return true
}

func copyFiles(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "abdfHilLnprst:uvxPRS:TZ",
		order: "archive attributes-only backup context copy-contents debug dereference force interactive keep-directory-symlink link no-clobber no-dereference no-preserve no-target-directory one-file-system parents path preserve recursive reflink remove-destination sparse strip-trailing-slashes suffix symbolic-link target-directory update verbose",
		long: map[string]string{"archive": "a", "attributes-only": "attributes", "backup?": "backup", "copy-contents": "contents", "debug": "v", "dereference": "L", "force": "f", "interactive": "i",
			"keep-directory-symlink": "keep", "link": "l", "no-clobber": "n", "no-dereference": "P", "no-preserve=": "no-preserve", "no-target-directory": "T", "one-file-system": "x", "parents": "parents",
			"preserve?": "preserve", "recursive": "R", "reflink?": "reflink", "remove-destination": "remove", "sparse=": "sparse", "strip-trailing-slashes": "strip", "suffix=": "S",
			"symbolic-link": "s", "target-directory=": "t", "update?": "update", "verbose": "v", "context?": "Z"}})
	if parsed == nil {
		return status
	}
	copies := newCopier(call)
	follow, isFollowSet := followNone, false
	for _, given := range parsed.given {
		switch given.name {
		case "a":
			copies.recursive, copies.keepsTimes, copies.keepsModes, copies.keepsLinks = true, true, true, true
			follow, isFollowSet = followNone, true
		case "d":
			copies.keepsLinks, follow, isFollowSet = true, followNone, true
		case "P":
			follow, isFollowSet = followNone, true
		case "H":
			follow, isFollowSet = followWords, true
		case "L":
			follow, isFollowSet = followAll, true
		case "r", "R":
			copies.recursive = true
		case "l":
			copies.hard = true
		case "s":
			copies.symbolic = true
		case "v":
			copies.verbose = true
		case "p":
			copies.keepsTimes, copies.keepsModes = true, true
		case "attributes":
			copies.attributesOnly = true
		case "remove":
			copies.removesFirst = true
		case "preserve", "no-preserve":
			if given.value == "" {
				copies.keepsTimes, copies.keepsModes = true, true
				continue
			}
			for value := range strings.SplitSeq(given.value, ",") {
				kind, ok := call.chosen("--"+given.name, value, preserveChoices...)
				if !ok {
					return 1
				}
				keeps := given.name == "preserve"
				if kind == "mode" || kind == "all" {
					copies.keepsModes = keeps
				}
				if kind == "timestamps" || kind == "all" {
					copies.keepsTimes = keeps
				}
				if kind == "links" || kind == "all" {
					copies.keepsLinks = keeps
				}
			}
		case "reflink":
			if _, ok := call.chosen("--reflink", given.value, "auto", "always", "never"); given.value != "" && !ok {
				return 1
			}
		case "sparse":
			if _, ok := call.chosen("--sparse", given.value, "never", "auto", "always"); !ok {
				return 1
			}
		}
	}
	kept, ok := call.backupsOf(parsed)
	if !ok {
		return 1
	}
	if copies.backups = kept; !copies.readExisting(parsed) {
		return 1
	}
	if copies.hard && copies.symbolic {
		return call.Fail("cannot make both hard and symbolic links")
	}
	if !isFollowSet && !(copies.recursive && !copies.hard) {
		follow = followAll
	}
	copies.follow = follow
	words := call.copyWords(ctx, parsed)
	if words == nil {
		return 1
	}
	if parsed.has("parents") && !words.folder {
		return call.Fail("with --parents, the destination must be a directory")
	}
	if copies.force && copies.backups.kind != "" && len(words.sources) == 1 && !words.folder && call.entryPath(ctx, words.sources[0]) == call.entryPath(ctx, words.target) {
		// a copy of a file to itself makes only its backup
		words.target, copies.backups.kind = words.target+copies.backups.suffix, ""
	}
	for _, source := range words.sources {
		if parsed.has("strip") && strings.Trim(source, "/") != "" {
			source = strings.TrimRight(source, "/")
		}
		place := words.place(source)
		if parsed.has("parents") {
			place = joinName(words.target, strings.TrimLeft(source, "/"))
			if !copies.makeAbove(ctx, words.target, strings.TrimLeft(source, "/")) {
				status = 1
				continue
			}
		}
		if ok, _ := copies.copyWord(ctx, source, place); !ok {
			status = 1
		}
	}
	return status
}

// Makes the folders of a source below a target, for --parents.
func (self *copier) makeAbove(ctx context.Context, target string, source string) bool {
	call, parts := self.call, strings.Split(strings.TrimRight(source, "/"), "/")
	for at := 1; at < len(parts); at++ {
		from := strings.Join(parts[:at], "/")
		place := joinName(target, from)
		if info, err := call.look(ctx, place, true); err == nil {
			if !info.IsDir() {
				call.Fail("%s exists but is not a directory", call.quoteFile(place))
				return false
			}
			continue
		}
		if err := call.makeFolder(ctx, place); err != nil {
			call.Fail("cannot make directory %s: %s", call.quoteFile(place), errorText(err))
			return false
		}
		if self.verbose {
			call.print("%s -> %s\n", from, place)
		}
	}
	return true
}

func moveFiles(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "bfint:uvS:TZ",
		order: "backup context debug exchange force interactive no-clobber no-copy no-target-directory strip-trailing-slashes suffix target-directory update verbose",
		long: map[string]string{"backup?": "backup", "context": "Z", "debug": "v", "exchange": "exchange", "force": "f", "interactive": "i", "no-clobber": "n", "no-copy": "no-copy",
			"no-target-directory": "T", "strip-trailing-slashes": "strip", "suffix=": "S", "target-directory=": "t", "update?": "update", "verbose": "v"}})
	if parsed == nil {
		return status
	}
	copies := newCopier(call)
	copies.moves, copies.recursive, copies.verbose = true, true, parsed.has("v")
	kept, ok := call.backupsOf(parsed)
	if !ok {
		return 1
	}
	if copies.backups = kept; !copies.readExisting(parsed) {
		return 1
	}
	words := call.copyWords(ctx, parsed)
	if words == nil {
		return 1
	}
	for _, source := range words.sources {
		given := source
		if parsed.has("strip") && strings.Trim(source, "/") != "" {
			source = strings.TrimRight(source, "/")
		}
		place := words.place(source)
		if given != source && !words.folder {
			// GNU's tries the word as it is first
			if link, err := call.look(ctx, source, false); err == nil && link.Mode()&fs.ModeSymlink != 0 {
				status = call.Fail("cannot move %s to %s: %s", call.quoteFile(source), call.quoteFile(place), errorText(ErrNotDirectory))
				continue
			}
		}
		if parsed.has("exchange") {
			if err := call.exchange(ctx, source, place); err != nil {
				status = call.Fail("cannot exchange %s and %s: %s", call.quoteFile(source), call.quoteFile(place), errorText(err))
			} else if copies.verbose {
				call.print("exchanged %s <-> %s\n", call.quoteFile(source), call.quoteFile(place))
			}
			continue
		}
		if ok, _ := copies.copyWord(ctx, source, place); !ok {
			status = 1
		}
	}
	return status
}

// Gives two files each other's name.
func (self *Call) exchange(ctx context.Context, from string, to string) error {
	for _, name := range []string{from, to} {
		if _, err := self.look(ctx, name, false); err != nil {
			return err
		}
	}
	source, target := self.entryPath(ctx, from), self.entryPath(ctx, to)
	aside, err := self.unusedName(ctx, source)
	if err != nil {
		return err
	}
	if err := self.Files.Rename(ctx, source, aside); err != nil {
		return err
	}
	if err := self.Files.Rename(ctx, target, source); err != nil {
		return errors.Join(err, self.Files.Rename(ctx, aside, source))
	}
	return self.Files.Rename(ctx, aside, target)
}

// A name beside a file that nothing has.
func (self *Call) unusedName(ctx context.Context, name string) (string, error) {
	for number := range self.Settings.NameAttemptCount {
		unused := fmt.Sprintf("%s.~%d", name, number)
		if _, err := self.Files.Lstat(ctx, unused); errors.Is(err, fs.ErrNotExist) {
			return unused, nil
		}
	}
	return "", fs.ErrExist
}

func install(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "bcCsDdg:m:o:pt:TvS:Z",
		order: "backup compare context debug directory group mode no-target-directory owner preserve-timestamps preserve-context strip strip-program suffix target-directory verbose",
		long: map[string]string{"backup?": "backup", "compare": "C", "context?": "Z", "debug": "v", "directory": "d", "group=": "g", "mode=": "m", "no-target-directory": "T", "owner=": "o",
			"preserve-timestamps": "p", "preserve-context": "Z", "strip": "s", "strip-program=": "c", "suffix=": "S", "target-directory=": "t", "verbose": "v"}})
	if parsed == nil {
		return status
	}
	copies := newCopier(call)
	copies.installs, copies.follow, copies.removesFirst, copies.keepsTimes, copies.verbose = true, followAll, true, parsed.has("p"), parsed.has("v")
	switch {
	case parsed.has("d") && parsed.has("s"):
		return call.Fail("the strip option may not be used when installing a directory")
	case parsed.has("d") && parsed.has("t"):
		return call.Fail("target directory not allowed when installing a directory")
	}
	kept, ok := call.backupsOf(parsed)
	if !ok {
		return 1
	}
	copies.backups = kept
	steps, ok := parseMode(parsed.value("m", "755"))
	if !ok {
		return call.Fail("invalid mode %s", call.quoteWord(parsed.value("m", "")))
	}
	copies.mode = numberedMode(changedMode(0, steps, false, 0))
	if len(parsed.operands) == 0 {
		return call.Fail("missing file operand")
	}
	isOthers := false
	for _, one := range []struct{ option, what string }{{option: "o", what: "user"}, {option: "g", what: "group"}} {
		own, known := call.isOwnName(parsed.value(one.option, ""))
		if !known {
			return call.Fail("invalid %s %s", one.what, call.quoteWord(parsed.value(one.option, "")))
		}
		isOthers = isOthers || !own
	}
	if parsed.has("d") {
		for _, name := range parsed.operands {
			step, err := call.installFolder(ctx, name, copies.verbose)
			if err != nil && errors.Is(err, fs.ErrPermission) && step == strings.TrimRight(name, "/") {
				// GNU's goes on to a folder it couldn't make
				status = call.Fail("cannot change permissions of %s: %s", call.quoteFile(step), errorText(fs.ErrNotExist))
				continue
			}
			if err != nil {
				status = call.Fail("cannot create directory %s: %s", call.quoteFile(step), errorText(err))
				continue
			}
			if err := call.setMode(ctx, name, copies.mode); err != nil && parsed.has("m") {
				status = call.Fail("cannot change permissions of %s: %s", call.quoteFile(name), errorText(err))
			}
		}
		return status
	}
	if parsed.has("D") {
		folder := parsed.value("t", "")
		if !parsed.has("t") && 1 < len(parsed.operands) {
			last := parsed.operands[len(parsed.operands)-1]
			if folder = ""; strings.Contains(strings.TrimRight(last, "/"), "/") {
				folder = path.Dir(strings.TrimRight(last, "/"))
			}
		}
		if folder != "" {
			if step, err := call.installFolder(ctx, folder, copies.verbose); err != nil {
				return call.Fail("cannot create directory %s: %s", call.quoteFile(step), errorText(err))
			}
		}
	}
	words := call.copyWords(ctx, parsed)
	if words == nil {
		return 1
	}
	for _, source := range words.sources {
		place := words.place(source)
		if parsed.has("C") && call.isInstalled(ctx, source, place, copies.mode) {
			continue
		}
		if ok, _ := copies.copyWord(ctx, source, place); !ok {
			status = 1
		} else if isOthers {
			status = call.Fail("cannot change ownership of %s: %s", call.quoteFile(place), errorText(ErrNotPermitted))
		}
	}
	return status
}

// Makes a folder and those around it that aren't there. After a failure it answers for which of them.
func (self *Call) installFolder(ctx context.Context, name string, says bool) (step string, err error) {
	parts := strings.Split(strings.TrimRight(name, "/"), "/")
	for at, part := range parts {
		if part == "" || part == "." {
			continue
		}
		step = strings.Join(parts[:at+1], "/")
		info, err := self.look(ctx, step, true)
		switch {
		case err == nil && info.IsDir():
			continue
		case err == nil && at == len(parts)-1:
			return step, fs.ErrExist
		case err == nil:
			return step, ErrNotDirectory
		}
		if err := self.makeFolder(ctx, step); err != nil {
			return step, err
		}
		if says {
			self.print("%s: creating directory %s\n", self.Name, self.quoteFile(step))
		}
	}
	return step, nil
}

// Whether what install would put somewhere is there already, with its mode.
func (self *Call) isInstalled(ctx context.Context, source string, place string, mode fs.FileMode) bool {
	old, err := self.look(ctx, place, false)
	if err != nil || !old.Mode().IsRegular() {
		return false
	}
	if self.setModeOf(ctx, place, old.Mode()) == nil && old.Mode() != mode {
		return false
	}
	contents := [][]byte{}
	for _, name := range []string{source, place} {
		file, err := self.openStream(ctx, name, readOnly)
		if err != nil {
			return false
		}
		content, err := self.hold(file)
		file.Close()
		if err != nil {
			return false
		}
		contents = append(contents, content)
	}
	return bytes.Equal(contents[0], contents[1])
}

func makeLinks(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "bdfinrst:vFLPS:T",
		order: "backup directory no-dereference no-target-directory force interactive suffix target-directory logical physical relative symbolic verbose",
		long: map[string]string{"backup?": "backup", "directory": "F", "no-dereference": "n", "no-target-directory": "T", "force": "f", "interactive": "i", "suffix=": "S",
			"target-directory=": "t", "logical": "L", "physical": "P", "relative": "r", "symbolic": "s", "verbose": "v"}})
	if parsed == nil {
		return status
	}
	links := &linker{call: call, parsed: parsed, symbolic: parsed.has("s"), force: parsed.last("f", "i") == "f", asks: parsed.last("f", "i") == "i", made: map[string]bool{}}
	words := parsed.operands
	switch {
	case len(words) == 0:
		return call.Fail("missing file operand")
	case parsed.has("r") && !links.symbolic:
		return call.Fail("cannot do --relative without --symbolic")
	}
	target, folder := parsed.value("t", ""), true
	switch {
	case parsed.has("T"):
		if parsed.has("t") {
			return call.Fail("cannot combine --target-directory and --no-target-directory")
		}
		if len(words) != 2 {
			if len(words) < 2 {
				return call.Fail("missing destination file operand after %s", call.quoteFile(words[0]))
			}
			return call.Fail("extra operand %s", call.quoteFile(words[2]))
		}
		target, words, folder = words[1], words[:1], false
	case parsed.has("t"):
		info, err := call.look(ctx, target, true)
		if err != nil {
			return call.Fail("failed to access %s: %s", call.quoteFile(target), errorText(err))
		}
		if !info.IsDir() {
			return call.Fail("target %s is not a directory", call.quoteFile(target))
		}
	case len(words) == 1:
		target = "."
	default:
		target, words = words[len(words)-1], words[:len(words)-1]
		info, err := call.look(ctx, target, true)
		if entry, entryErr := call.look(ctx, target, false); entryErr == nil && entry.Mode()&fs.ModeSymlink != 0 && parsed.has("n") {
			err = ErrNotDirectory
		}
		if err == nil && !info.IsDir() {
			err = ErrNotDirectory
		}
		if folder = err == nil; !folder && 1 < len(words) {
			return call.Fail("target %s: %s", call.quoteFile(target), errorText(err))
		}
	}
	kept, ok := call.backupsOf(parsed)
	if !ok {
		return 1
	}
	links.backups = kept
	for _, source := range words {
		place := target
		if folder {
			place = placeIn(target, source)
		}
		if !links.link(ctx, source, place) {
			status = 1
		}
	}
	return status
}

type linker struct {
	call        *Call
	parsed      *options
	symbolic    bool
	force, asks bool
	backups     *backups
	// What this call has made.
	made map[string]bool
}

func (self *linker) link(ctx context.Context, source string, place string) bool {
	call := self.call
	fail := func(format string, values ...any) bool {
		call.Fail(format, values...)
		return false
	}
	var info fs.FileInfo
	if !self.symbolic {
		var err error
		if info, err = call.look(ctx, source, self.parsed.last("L", "P") == "L"); err != nil {
			return fail("failed to access %s: %s", call.quoteFile(source), errorText(err))
		}
		if info.IsDir() {
			return fail("%s: hard link not allowed for directory", call.quoteName(source))
		}
	}
	shown := source
	if self.parsed.has("r") {
		folder, err := call.resolve(ctx, path.Dir(call.Path(strings.TrimRight(place, "/"))), 2)
		target, targetErr := call.resolve(ctx, source, 2)
		if err == nil && targetErr == nil {
			shown = relativeName(folder, target)
		}
	}
	kept, replaces := "", self.force || self.asks || self.backups.kind != ""
	old, err := call.look(ctx, place, false)
	if replaces && err == nil {
		if self.made[call.entryPath(ctx, place)] {
			return fail("will not overwrite just-created %s with %s", call.quoteFile(place), call.quoteFile(source))
		}
		if (self.force || !self.symbolic && self.backups.kind != "") && (self.backups.kind == "" || !self.symbolic) {
			found := info
			if self.symbolic {
				found, _ = call.look(ctx, source, true)
			}
			if found != nil && call.fileOf(ctx, source, found) == call.fileOf(ctx, place, old) && (nameCount(found) == 1 || call.entryPath(ctx, source) == call.entryPath(ctx, place)) {
				return fail("%s and %s are the same file", call.quoteFile(source), call.quoteFile(place))
			}
		}
		if old.IsDir() {
			return fail("%s: cannot overwrite directory", call.quoteName(place))
		}
		if self.asks && !call.confirmed("replace %s? ", call.quoteFile(place)) {
			return false
		}
		if kept, err = self.backups.keep(ctx, place); err != nil {
			return fail("cannot backup %s: %s", call.quoteFile(place), errorText(err))
		}
	}
	if self.symbolic {
		if err = call.symlinkFile(ctx, shown, place, replaces); err != nil {
			text := "failed to create symbolic link " + call.quoteFile(place)
			if shown == "" || errors.Is(err, ErrNameTooLong) {
				text += " -> " + call.quoteFile(shown)
			}
			fail("%s: %s", text, errorText(err))
		}
	} else {
		from := source
		if self.parsed.last("L", "P") == "L" {
			if resolved, err := call.resolve(ctx, source, 0); err == nil {
				from = resolved
			}
		}
		if err = call.linkFile(ctx, from, place, replaces); err != nil {
			text := "failed to create hard link " + call.quoteFile(place)
			if !errors.Is(err, fs.ErrExist) {
				text += " => " + call.quoteFile(source)
			}
			fail("%s: %s", text, linkErrorText(err))
		}
	}
	if err != nil {
		if kept != "" {
			_ = call.Files.Rename(ctx, call.Path(kept), call.Path(place))
		}
		return false
	}
	self.made[call.entryPath(ctx, place)] = true
	if self.parsed.has("v") {
		if kept != "" {
			call.print("%s ~ ", call.quoteFile(kept))
		}
		arrow := "=>"
		if self.symbolic {
			arrow = "->"
		}
		call.print("%s %s %s\n", call.quoteFile(place), arrow, call.quoteFile(shown))
	}
	return true
}

func link(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{})
	if parsed == nil {
		return status
	}
	words := parsed.operands
	switch {
	case len(words) == 0:
		return call.Fail("missing operand")
	case len(words) == 1:
		return call.Fail("missing operand after %s", call.quoteFile(words[0]))
	case 2 < len(words):
		return call.Fail("extra operand %s", call.quoteFile(words[2]))
	}
	info, err := call.look(ctx, words[0], false)
	if err == nil {
		err = call.vacant(ctx, words[1])
	}
	if err == nil && info.IsDir() {
		err = ErrNotPermitted
	}
	if err == nil {
		err = call.linkFile(ctx, words[0], words[1], false)
	}
	if err != nil {
		return call.Fail("cannot create link %s to %s: %s", call.quoteFile(words[1]), call.quoteFile(words[0]), linkErrorText(err))
	}
	return 0
}

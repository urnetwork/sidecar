package bash

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/interp"
)

// A command that reads the file it writes with > or tee, as awk … f > f. bash empties f before awk reads it. In an agent's
// session (Args.ReadsFirst) f is written once the command has ended, as if what it prints had gone through a second file:
//
//	named    a word of the command, or of one before it in its pipeline, is the file's name (prepare_read_first.go). One that
//	         a pattern or a folder brings is none: cat * > all has bash's way, since all itself was hardly meant
//	ends     with 0, and so does each command before it in the pipeline: f is written. Else it stays as it was, and a line
//	         says why. A 1 of grep, diff and their like is an answer before a pipe, and so is an end for want of a reader.
//	         A script that is cut off before its command ends leaves f as it was too
//	unread   f is written whatever the status, as bash does, where nothing read it after all
//	changed  f stays as the command itself left it, as sed -i … f > f does, where nothing was printed
//
// In a person's shell all is as in bash, and a line says why a command found its file empty. The words of a command are
// expanded before its file is opened, so echo "$(cat f)" > f has what stood in f in every shell.
//
// Safe for concurrent use.
type fileUses struct {
	// See Args.ReadsFirst, nil in a person's shell.
	readsFirst func(text string)

	stateLock sync.Mutex
	// The files that the words of a command name while it runs.
	nameReadings map[string]*reading
	// What there is to say at the end: files read before they were written, those that stay with the reason, and those that
	// were empty for their readers.
	firstNames   []string
	keptTexts    []string
	emptiedTexts []string
	// Files that a command was given by name and read.
	readNames []string
}

// What became of the files that the words of a command name, while it runs.
type reading struct {
	nameUses map[string]*fileUse
	// How a command before the one that writes failed, "" for none that did.
	failure string
}

type fileUse struct {
	// Only an expansion of the command names it.
	isExpanded bool
	isRead     bool
	// A redirection has it open as the command's input.
	isInput   bool
	isChanged bool
	// What emptied it, as bash does, "" for nothing yet.
	emptiedBy string
}

const (
	// How many files a line of ours names, and how many it looks at to tell which are empty.
	usedNameCount = 3
	readNameCount = 16
	// The most words of a command among which a file's name is looked for.
	readWordCount = 64
	// How much is shown of what a failed command wrote to its file as errors.
	heldErrorByteCount = 4096
)

// Commands whose status 1 is an answer.
var answersByOne = []string{"grep", "egrep", "fgrep", "rg", "diff", "cmp", "test", "[", "expr"}

// Takes in the names that the words of a command came to, each after "e" for one that an expansion reads, or "n".
func (self *script) readNames(ctx context.Context, number string, words []string) {
	made := &reading{nameUses: map[string]*fileUse{}}
	note := func(name string, isExpanded bool) {
		if name == "" {
			return
		}
		name = absolute(ctx, name)
		if use := made.nameUses[name]; use != nil {
			use.isExpanded = use.isExpanded && isExpanded
			return
		}
		made.nameUses[name] = &fileUse{isExpanded: isExpanded}
	}
	for _, word := range words {
		name, isExpanded := word[1:], word[0] == 'e'
		note(name, isExpanded)
		if _, value, ok := strings.Cut(name, "="); ok {
			// --file=f, if=f
			note(value, isExpanded)
		}
	}
	at, _ := strconv.Atoi(number)
	self.noteLock.Lock()
	if self.readings == nil {
		self.readings = map[int]*reading{}
	}
	self.readings[at] = made
	self.noteLock.Unlock()
	uses := self.files.uses
	uses.stateLock.Lock()
	defer uses.stateLock.Unlock()
	for name := range made.nameUses {
		uses.nameReadings[name] = made
	}
}

// The reading of a command that is about to write a file that a word of it names, nil for any other. A file that isn't there,
// or that is empty, is the same either way.
func (self *script) readingOf(ctx context.Context, place *readingPlace, name string) *reading {
	if place == nil || !place.writes {
		return nil
	}
	self.noteLock.Lock()
	made := self.readings[place.number]
	self.noteLock.Unlock()
	if made == nil {
		return nil
	}
	info, err := self.files.Files.Stat(ctx, name)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return nil
	}
	uses := self.files.uses
	uses.stateLock.Lock()
	defer uses.stateLock.Unlock()
	if made.nameUses[name] == nil {
		if !place.isSame {
			return nil
		}
		made.nameUses[name] = &fileUse{}
		uses.nameReadings[name] = made
	}
	return made
}

// Notes how a command ended that may stand before the one that writes in its pipeline.
func (self *script) noteElement(place *readingPlace, name string, err error) {
	if place == nil {
		return
	}
	self.noteLock.Lock()
	made := self.readings[place.number]
	self.noteLock.Unlock()
	name = path.Base(name)
	if made == nil {
		return
	}
	if place.writes {
		if name == "tee" {
			self.files.uses.end(made)
		}
		return
	}
	status := interp.ExitStatus(0)
	if !errors.As(err, &status) || status == 0 || status == StatusPipe || status == 1 && slices.Contains(answersByOne, name) {
		return
	}
	self.files.uses.stateLock.Lock()
	defer self.files.uses.stateLock.Unlock()
	made.failure = endedWith(name, int(status))
}

func endedWith(command string, status int) string {
	return fmt.Sprintf("%s ended with exit %d", command, status)
}

// A file was opened, or changed in another way. call is the command that did, nil for a redirection.
func (self *fileUses) note(name string, isWrite bool, call *Call) {
	if self == nil {
		return
	}
	isNamed := !isWrite && self.readsFirst != nil && call != nil && len(call.Args) <= readWordCount && !strings.HasPrefix(name, deviceFolder+"/") &&
		slices.ContainsFunc(call.Args, func(word string) bool { return word != "" && call.Path(word) == name })
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if isNamed {
		self.noteReadWithLock(name)
	}
	made := self.nameReadings[name]
	if made == nil {
		return
	}
	use := made.nameUses[name]
	if isWrite {
		use.isChanged = true
		return
	}
	use.isRead, use.isInput = true, use.isInput || call == nil
	if use.emptiedBy != "" {
		reader := "its command"
		if call != nil {
			reader = call.Name
		}
		self.noteEmptiedWithLock(name, reader, use.emptiedBy)
	}
}

func (self *fileUses) noteEmptiedWithLock(name string, reader string, by string) {
	text := fmt.Sprintf("%s was emptied before %s read it, since %s empties its file first: write to another file, then mv that one over it", ShownName(name), reader, by)
	if !slices.Contains(self.emptiedTexts, text) {
		self.emptiedTexts = append(self.emptiedTexts, text)
	}
}

// A redirection gave a command its input from a file.
func (self *fileUses) noteInput(name string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.readsFirst != nil && !strings.HasPrefix(name, deviceFolder+"/") {
		self.noteReadWithLock(name)
	}
}

func (self *fileUses) noteReadWithLock(name string) {
	if len(self.readNames) < readNameCount && !slices.Contains(self.readNames, name) {
		self.readNames = append(self.readNames, name)
	}
}

func (self *fileUses) noteEmptied(made *reading, name string, by string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	use := made.nameUses[name]
	if use.emptiedBy = by; use.isInput {
		self.noteEmptiedWithLock(name, "its command", by)
	}
}

// The command that a reading is of has ended.
func (self *fileUses) end(made *reading) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	maps.DeleteFunc(self.nameReadings, func(_ string, one *reading) bool { return one == made })
}

// Whether only expansions of the command name the file.
func (self *fileUses) isExpanded(made *reading, name string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return made.nameUses[name].isExpanded
}

// Says what there is to say of a script that a limit or a fault of ours cut off. A file whose command hadn't ended stays as it
// was in an agent's session, with what was printed for it gone.
func (self *shell) sayCutOff(ctx context.Context) {
	uses := self.files.uses
	func() {
		uses.stateLock.Lock()
		defer uses.stateLock.Unlock()
		for _, name := range slices.Sorted(maps.Keys(uses.nameReadings)) {
			if uses.readsFirst != nil && uses.nameReadings[name].nameUses[name].isRead {
				uses.keptTexts = append(uses.keptTexts, ShownName(name)+" stays as it was: the script was cut off")
			}
		}
	}()
	self.sayUses(ctx, false)
}

// Says once, at the end of a script or of a line that a person typed, what there is to say. isSilent says that nothing was
// printed.
func (self *shell) sayUses(ctx context.Context, isSilent bool) {
	uses := self.files.uses
	uses.stateLock.Lock()
	first, kept, emptied, read := uses.firstNames, uses.keptTexts, uses.emptiedTexts, uses.readNames
	uses.firstNames, uses.keptTexts, uses.emptiedTexts, uses.readNames = nil, nil, nil, nil
	clear(uses.nameReadings)
	uses.stateLock.Unlock()
	if uses.readsFirst != nil {
		if 0 < len(first) {
			it := "it"
			if 1 < len(first) {
				it = "them"
			}
			uses.readsFirst("read " + shownNames(first) + " before writing " + it)
		}
		for _, text := range kept[:min(len(kept), usedNameCount)] {
			uses.readsFirst(text)
		}
		if more := len(kept) - usedNameCount; 0 < more {
			uses.readsFirst(fmt.Sprintf("and %d more stay as they were", more))
		}
	}
	if self.say == nil {
		return
	}
	for _, text := range emptied[:min(len(emptied), usedNameCount)] {
		self.say(text)
	}
	if !isSilent {
		return
	}
	empty := slices.DeleteFunc(slices.Clone(read), func(name string) bool {
		info, err := self.files.Files.Stat(ctx, name)
		return err != nil || !info.Mode().IsRegular() || 0 < info.Size() || slices.Contains(first, name)
	})
	switch len(empty) {
	case 0:
	case 1:
		self.say(ShownName(empty[0]) + " is empty")
	default:
		self.say(shownNames(empty) + " are empty")
	}
}

// "a", "a and b", "a, b, c and 2 more"
func shownNames(names []string) string {
	shown := []string{}
	for _, name := range names[:min(len(names), usedNameCount)] {
		shown = append(shown, ShownName(name))
	}
	if more := len(names) - usedNameCount; 0 < more {
		return strings.Join(shown, ", ") + fmt.Sprintf(" and %d more", more)
	}
	last := len(shown) - 1
	if last == 0 {
		return shown[0]
	}
	return strings.Join(shown[:last], ", ") + " and " + shown[last]
}

// What a command prints to a file that it reads, until it has ended.
type secondFile struct {
	made *reading
	name string
	// What wrote it, as endedWith names it.
	command string
	most    int64

	stateLock sync.Mutex
	content   []byte
	// Its errors go there too, as with 2>&1.
	hasErrors bool
	isClosed  bool
}

func (self *secondFile) Read([]byte) (int, error) { return 0, fs.ErrPermission }

func (self *secondFile) Write(data []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.most < int64(len(self.content)+len(data)) {
		return 0, errHoldLimit
	}
	self.content = append(self.content, data...)
	return len(data), nil
}

func (self *secondFile) Close() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isClosed = true
	return nil
}

// The command's errors go there too.
func (self *secondFile) takeErrors() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.hasErrors = true
}

// Whether its command has ended, true for none.
func (self *secondFile) isOver() bool {
	if self == nil {
		return true
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.isClosed
}

// Begins to hold what a command prints to the file name, which has to let itself be written.
func (self *shell) hold(ctx context.Context, made *reading, name string, command string) (*secondFile, error) {
	file, err := self.files.Files.Open(ctx, name, os.O_WRONLY)
	if err != nil {
		return nil, err
	}
	return &secondFile{made: made, name: name, command: command, most: self.settings.HoldByteCount}, file.Close()
}

// Opens the file of a redirection: held in an agent's session where its command reads it, and with open otherwise, in time
// for the words of the command. made is nil for a file that no word names.
func (self *script) openRead(ctx context.Context, made *reading, place *readingPlace, name string, open func() (File, error)) (File, error) {
	uses := self.files.uses
	if made == nil {
		return open()
	}
	if uses.readsFirst != nil {
		held, err := self.hold(ctx, made, name, path.Base(cmp.Or(place.command, "the command")))
		if err != nil {
			if self.watch != nil {
				self.watch.Failed("", []string{name}, errorText(err))
			}
			return nil, err
		}
		return held, nil
	}
	empty := func() (File, error) {
		file, err := open()
		if err == nil {
			uses.noteEmptied(made, name, ">")
		}
		return file, err
	}
	if uses.isExpanded(made, name) {
		return &lateFile{open: empty}, nil
	}
	return empty()
}

// Writes what was held, or leaves the file as it was. failure is how the command that printed it failed, "" for one that
// ended well. errors is what was held of a command that failed, where its errors were to go there.
func (self *shell) settle(ctx context.Context, held *secondFile, failure string) (errors []byte, err error) {
	held.stateLock.Lock()
	content, hasErrors := held.content, held.hasErrors
	held.stateLock.Unlock()
	uses := self.files.uses
	use := func() fileUse {
		uses.stateLock.Lock()
		defer uses.stateLock.Unlock()
		failure = cmp.Or(held.made.failure, failure)
		held.made.failure = ""
		use := *held.made.nameUses[held.name]
		if use.isRead && failure != "" {
			uses.keptTexts = append(uses.keptTexts, ShownName(held.name)+" stays as it was: "+failure)
		}
		return use
	}()
	if use.isRead && failure != "" {
		if hasErrors {
			errors = content[max(0, len(content)-heldErrorByteCount):]
		}
		return errors, nil
	}
	if use.isChanged && len(content) == 0 {
		return nil, nil
	}
	var file File
	err = self.files.ask(ctx, &Change{Kind: ChangeWrite, Name: held.name}, func() (err error) {
		file, err = self.files.Files.Open(ctx, held.name, writeNew)
		return err
	})
	if err != nil {
		return nil, err
	}
	_, err = file.Write(content)
	if err = cmp.Or(err, file.Close()); err != nil || !use.isRead {
		return nil, err
	}
	uses.stateLock.Lock()
	defer uses.stateLock.Unlock()
	if !slices.Contains(uses.firstNames, held.name) {
		uses.firstNames = append(uses.firstNames, held.name)
	}
	return nil, nil
}

// Opens a file that a command writes itself, as tee does, which is held as a redirection's is.
func (self *Call) openRead(ctx context.Context, name string, flag int) (File, error) {
	var made *reading
	full := self.Path(name)
	if self.script != nil && flag == writeNew {
		made = self.script.readingOf(ctx, self.reading, full)
	}
	if made != nil && self.shell.files.uses.readsFirst != nil {
		held, err := self.shell.hold(ctx, made, full, self.Name)
		if err != nil {
			return nil, err
		}
		return held, nil
	}
	file, err := self.openStream(ctx, name, flag)
	if err == nil && made != nil {
		self.shell.files.uses.noteEmptied(made, full, self.Name)
	}
	return file, err
}

// Closes such a file. failure is how its command failed, "" for one that ended well.
func (self *Call) closeRead(ctx context.Context, file File, failure string) error {
	err := file.Close()
	if held, ok := file.(*secondFile); ok {
		_, err = self.shell.settle(ctx, held, failure)
		self.shell.files.uses.end(held.made)
	}
	return err
}

// A redirection to a file that its command names.
type readRedirection struct {
	made *reading
	// Nil in a person's shell.
	held *secondFile
	// Says that the file wasn't saved, and notes it.
	unsaved func(err error)
}

func (self *script) keepRedirection(place uint, one *readRedirection) {
	self.noteLock.Lock()
	defer self.noteLock.Unlock()
	if self.readRedirections == nil {
		self.readRedirections = map[uint]*readRedirection{}
	}
	self.readRedirections[place] = one
}

// Settles the files of a statement's redirections, which has ended with status.
func (self *script) settleRedirections(ctx context.Context, status int, places ...uint) {
	for _, place := range places {
		self.noteLock.Lock()
		one := self.readRedirections[place]
		delete(self.readRedirections, place)
		self.noteLock.Unlock()
		if one == nil {
			continue
		}
		self.files.uses.end(one.made)
		if one.held == nil {
			continue
		}
		failure := ""
		if status != 0 {
			failure = endedWith(one.held.command, status)
		}
		said, err := self.settle(ctx, one.held, failure)
		if 0 < len(said) {
			_, _ = plainWriter(self.stderr).Write(said)
		}
		if err != nil {
			one.unsaved(err)
		}
	}
}

// Settles what a script left behind that ended within a statement, as with exit. What a command in the background still
// writes is let go of.
func (self *script) settleLeft(ctx context.Context, status int) {
	places := []uint{}
	func() {
		self.noteLock.Lock()
		defer self.noteLock.Unlock()
		for place, one := range self.readRedirections {
			if one.held.isOver() {
				places = append(places, place)
			}
		}
	}()
	slices.Sort(places)
	self.settleRedirections(ctx, status, places...)
}

// A redirection's file that is opened, and so emptied, as its command begins: the command's words are expanded before.
type lateFile struct {
	open func() (File, error)

	stateLock sync.Mutex
	file      File
	err       error
	isBegun   bool
}

func (self *lateFile) begin() (file File, isFirst bool, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if isFirst = !self.isBegun; isFirst {
		self.isBegun = true
		self.file, self.err = self.open()
	}
	return self.file, isFirst, self.err
}

func (self *lateFile) Read([]byte) (int, error) { return 0, fs.ErrPermission }

func (self *lateFile) Write(data []byte) (int, error) {
	file, _, err := self.begin()
	if err != nil {
		return 0, err
	}
	return file.Write(data)
}

func (self *lateFile) Close() error {
	file, isFirst, err := self.begin()
	switch {
	case err == nil:
		return file.Close()
	case isFirst:
		return err
	}
	// said as its command began
	return nil
}

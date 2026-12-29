package bash

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
)

// Modes and owners: chmod, chown and chgrp, and what other commands need of them. A repository's files have none. All
// there is belongs to the one person whose script it is.

var errNoModes = errors.New("these files have no modes")

// A mode's bits as Unix numbers them.
func modeNumber(mode fs.FileMode) uint32 {
	number := uint32(mode.Perm())
	for _, bit := range specialBits {
		if mode&bit.mode != 0 {
			number |= bit.number
		}
	}
	return number
}

func numberedMode(number uint32) fs.FileMode {
	mode := fs.FileMode(number & 0o777)
	for _, bit := range specialBits {
		if number&bit.number != 0 {
			mode |= bit.mode
		}
	}
	return mode
}

var specialBits = []struct {
	mode   fs.FileMode
	number uint32
}{{mode: fs.ModeSetuid, number: 0o4000}, {mode: fs.ModeSetgid, number: 0o2000}, {mode: fs.ModeSticky, number: 0o1000}}

// One change of a mode: "u+x", or a number.
type modeStep struct {
	// Whose bits it is about, 0 where it names nobody and the mask says so.
	who      uint32
	operator byte
	bits     uint32
	// The one whose permissions are taken over: u, g or o.
	copied byte
	// X: run, for a folder and for what somebody may run already.
	folderRun bool
	// A number that says something of every bit, as 00755 does and 755 doesn't.
	whole bool
}

// A mode as chmod, mkdir -m and others take it: a number to 7777, or changes with commas between them.
func parseMode(text string) ([]modeStep, bool) {
	if text == "" {
		return nil, false
	}
	if '0' <= text[0] && text[0] <= '9' {
		value, err := strconv.ParseUint(text, 8, 32)
		if err != nil || 0o7777 < value {
			return nil, false
		}
		return []modeStep{{who: 0o7777, operator: '=', bits: uint32(value), whole: 4 < len(text)}}, true
	}
	steps := []modeStep{}
	for part := range strings.SplitSeq(text, ",") {
		who, at := uint32(0), 0
		for ; at < len(part) && strings.IndexByte("ugoa", part[at]) >= 0; at++ {
			who |= map[byte]uint32{'u': 0o4700, 'g': 0o2070, 'o': 0o1007, 'a': 0o7777}[part[at]]
		}
		if at == len(part) {
			return nil, false
		}
		for at < len(part) {
			if strings.IndexByte("+-=", part[at]) < 0 {
				return nil, false
			}
			step := modeStep{who: who, operator: part[at]}
			at += 1
			switch {
			case at < len(part) && '0' <= part[at] && part[at] <= '7':
				end := at
				for end < len(part) && '0' <= part[end] && part[end] <= '7' {
					end += 1
				}
				value, err := strconv.ParseUint(part[at:end], 8, 32)
				if err != nil || 0o7777 < value || who != 0 || end < len(part) {
					return nil, false
				}
				step.who, step.bits, step.whole, at = 0o7777, uint32(value), true, end
			case at < len(part) && strings.IndexByte("ugo", part[at]) >= 0:
				step.copied = part[at]
				at += 1
			default:
				for ; at < len(part) && strings.IndexByte("rwxXst", part[at]) >= 0; at++ {
					step.bits |= map[byte]uint32{'r': 0o444, 'w': 0o222, 'x': 0o111, 's': 0o6000, 't': 0o1000}[part[at]]
					step.folderRun = step.folderRun || part[at] == 'X'
				}
			}
			steps = append(steps, step)
		}
	}
	return steps, true
}

// What the steps make of a mode, as GNU's mode_adjust has it. mask is the script's umask, which counts where a step names
// nobody.
func changedMode(old uint32, steps []modeStep, folder bool, mask uint32) uint32 {
	for _, step := range steps {
		bits, named := step.bits, step.who
		switch step.copied {
		case 'u':
			bits = old >> 6 & 7 * 0o111
		case 'g':
			bits = old >> 3 & 7 * 0o111
		case 'o':
			bits = old & 7 * 0o111
		}
		if step.folderRun && (folder || old&0o111 != 0) {
			bits |= 0o111
		}
		// a folder keeps its set-user and set-group bits where they aren't named
		keeps := uint32(0)
		if folder && !step.whole {
			keeps = 0o6000 &^ step.bits
		}
		if named != 0 {
			bits &= named
		} else {
			bits &^= mask
		}
		bits &^= keeps
		switch step.operator {
		case '+':
			old |= bits
		case '-':
			old &^= bits
		case '=':
			if named != 0 {
				keeps |= 0o7777 &^ named
			}
			old = old&keeps | bits
		}
	}
	return old
}

// The variable that a script's umask is kept in, as run.go sets it, since a command isn't told the shell's own.
const maskVariable = "_ur_umask"

// The bits that a new file doesn't get, and whether the script has said so itself.
func (self *Call) mask() (mask uint32, isSet bool) {
	value, err := strconv.ParseUint(self.Env(maskVariable), 8, 32)
	if err != nil {
		return 0o022, false
	}
	return uint32(value), true
}

func (self *Call) hasMask() bool {
	_, isSet := self.mask()
	return isSet
}

// Sets a mode where the files have modes, or answers ErrUnsupported.
func (self *Call) setModeOf(ctx context.Context, name string, mode fs.FileMode) error {
	files, ok := self.Files.(DiskFiles)
	if !ok {
		return pathError("chmod", name, ErrUnsupported)
	}
	return files.SetMode(ctx, self.Path(name), mode)
}

// Gives a file a mode. Files that have none refuse one, since a script must not think that it hid or locked a file. What
// only lets a file be run or read by more has nothing to do there: a script runs without it.
func (self *Call) setMode(ctx context.Context, name string, mode fs.FileMode) error {
	err := self.setModeOf(ctx, name, mode)
	if !errors.Is(err, ErrUnsupported) {
		return err
	}
	info, err := self.look(ctx, name, true)
	switch {
	case err != nil:
		return err
	case !self.isOwn(ctx, name, info):
		return ErrNotPermitted
	case modeNumber(info.Mode())&^modeNumber(mode) != 0 || modeNumber(mode)&^0o777 != 0:
		return errNoModes
	}
	return nil
}

// Gives a new file or folder the mode that the script's umask leaves of one, where the script has set it and the files
// have modes.
func (self *Call) maskNew(ctx context.Context, name string, mode uint32) {
	if mask, isSet := self.mask(); isSet {
		_ = self.setModeOf(ctx, name, numberedMode(mode&^mask))
	}
}

// Makes a folder, with the mode that a new one has here.
func (self *Call) makeFolder(ctx context.Context, name string) error {
	err := self.Files.Mkdir(ctx, self.Path(name))
	if err == nil {
		self.maskNew(ctx, name, 0o777)
	}
	return err
}

// A mode as "0644 (rw-r--r--)".
func modeWords(number uint32) string {
	return fmt.Sprintf("%04o (%s)", number, modeText(numberedMode(number))[1:])
}

// What chmod, chown and chgrp walk with -R.
type treeWalk struct {
	call *Call
	// Goes through a link that a word names, or through every link.
	followsWords, followsAll bool
	quiet                    bool
	status                   int
}

func (self *treeWalk) fail(format string, values ...any) {
	self.status = 1
	if !self.quiet {
		self.call.Fail(format, values...)
	}
}

func changeMode(ctx context.Context, call *Call) int {
	// a word such as -x or -w is a mode, though it begins as options do
	words, given, ended := []string{}, []string{}, false
	for _, word := range call.Args {
		if word == "--" {
			ended = true
		}
		if !ended && 1 < len(word) && word[0] == '-' && strings.IndexByte("rwxXstugoa,+=01234567", word[1]) >= 0 {
			given = append(given, word)
			continue
		}
		words = append(words, word)
	}
	call.Args = words
	parsed, status := call.options(optionSpec{short: "RcfvhHLP", order: "changes recursive dereference no-dereference no-preserve-root preserve-root quiet reference silent verbose",
		long: map[string]string{"changes": "c", "recursive": "R", "dereference": "dereference", "no-dereference": "h", "no-preserve-root": "root", "preserve-root": "root", "quiet": "f",
			"reference=": "reference", "silent": "f", "verbose": "v"}})
	if parsed == nil {
		return status
	}
	names, text := parsed.operands, strings.Join(given, ",")
	if text == "" && !parsed.has("reference") && 0 < len(names) {
		text, names = names[0], names[1:]
	}
	if len(names) == 0 {
		if text == "" || 0 < len(given) {
			return call.Fail("missing operand")
		}
		return call.Fail("missing operand after %s", call.quoteWord(text))
	}
	steps, ok := parseMode(text)
	if parsed.has("reference") {
		info, err := call.look(ctx, parsed.value("reference", ""), true)
		if err != nil {
			return call.Fail("failed to get attributes of %s: %s", call.quoteFile(parsed.value("reference", "")), errorText(err))
		}
		steps, ok = []modeStep{{who: 0o7777, operator: '=', bits: modeNumber(info.Mode()), whole: true}}, true
	}
	if !ok {
		return call.Fail("invalid mode: %s", call.quoteWord(text))
	}
	mask, _ := call.mask()
	walk := &treeWalk{call: call, quiet: parsed.has("f")}
	change := func(name string, info fs.FileInfo) {
		before := modeNumber(info.Mode())
		wanted := changedMode(before, steps, info.IsDir(), mask)
		err := call.setMode(ctx, name, numberedMode(wanted))
		after := before
		if changed, statErr := call.look(ctx, name, true); err == nil && statErr == nil {
			after = modeNumber(changed.Mode())
		}
		if err != nil {
			walk.fail("changing permissions of %s: %s", call.quoteFile(name), errorText(err))
		}
		switch {
		case err != nil && parsed.has("v"):
			call.print("failed to change mode of %s from %s to %s\n", call.quoteFile(name), modeWords(before), modeWords(wanted))
		case err == nil && after != before && parsed.has("v", "c"):
			call.print("mode of %s changed from %s to %s\n", call.quoteFile(name), modeWords(before), modeWords(after))
		case err == nil && after == before && parsed.has("v"):
			call.print("mode of %s retained as %s\n", call.quoteFile(name), modeWords(before))
		}
		if naive := changedMode(before, steps, info.IsDir(), 0); err == nil && 0 < len(given) && wanted&^naive != 0 {
			walk.fail("%s: new permissions are %s, not %s", call.quoteName(name), modeText(numberedMode(wanted))[1:], modeText(numberedMode(naive))[1:])
		}
	}
	for _, name := range names {
		info, err := call.look(ctx, name, true)
		if err != nil {
			if _, linkErr := call.look(ctx, name, false); linkErr == nil {
				walk.fail("cannot operate on dangling symlink %s", call.quoteFile(name))
			} else {
				walk.fail("cannot access %s: %s", call.quoteFile(name), errorText(err))
			}
			continue
		}
		if !parsed.has("R") || !info.IsDir() {
			change(name, info)
			continue
		}
		start := name
		if link, err := call.look(ctx, name, false); err == nil && link.Mode()&fs.ModeSymlink != 0 {
			start = name + "/."
		}
		err = call.walk(ctx, start, false, func(place string, info fs.FileInfo, _ int) error {
			if info.Mode()&fs.ModeSymlink == 0 {
				change(name+strings.TrimPrefix(place, start), info)
			}
			return nil
		}, nil)
		for _, err := range separateErrors(err) {
			walk.fail("cannot read directory %s: %s", call.quoteFile(errorPath(err, name)), errorText(err))
		}
	}
	return walk.status
}

// The file that an error is about.
func errorPath(err error, name string) string {
	if file := (*fs.PathError)(nil); errors.As(err, &file) && file.Path != "" {
		return file.Path
	}
	return name
}

// The names that every system has beside the person's own.
var systemNames = []string{"root", "daemon", "bin", "sys", "mail", "www-data", "nobody"}

const ownNumber = "1000"

// Whose a name or a number is: the person's own, another's, or nobody's, where known is unset.
func (self *Call) isOwnName(name string) (own bool, known bool) {
	switch {
	case name == "" || name == self.shell.user || name == ownNumber || name == "+"+ownNumber:
		return true, true
	case isDigits(strings.TrimPrefix(name, "+")):
		return false, true
	}
	return false, slices.Contains(systemNames, name)
}

// chown and chgrp: everything here is one person's, so that giving it to them has nothing to do, and giving it to anybody
// else isn't theirs to do.
func changeOwner(isGroup bool) Command {
	what := "ownership"
	if isGroup {
		what = "group"
	}
	return func(ctx context.Context, call *Call) int {
		long := map[string]string{"changes": "c", "recursive": "R", "dereference": "dereference", "no-dereference": "h", "no-preserve-root": "root", "preserve-root": "root", "quiet": "f",
			"reference=": "reference", "silent": "f", "verbose": "v"}
		if !isGroup {
			long["from="] = "from"
		}
		parsed, status := call.options(optionSpec{short: "HLPRcfhv", long: long, order: "recursive changes dereference from no-dereference no-preserve-root preserve-root quiet silent reference verbose"})
		if parsed == nil {
			return status
		}
		names, spec := parsed.operands, ""
		if !parsed.has("reference") && 0 < len(names) {
			spec, names = names[0], names[1:]
			if len(names) == 0 {
				return call.Fail("missing operand after %s", call.quoteWord(spec))
			}
		}
		if len(names) == 0 {
			return call.Fail("missing operand")
		}
		if parsed.has("reference") {
			if _, err := call.look(ctx, parsed.value("reference", ""), true); err != nil {
				return call.Fail("failed to get attributes of %s: %s", call.quoteFile(parsed.value("reference", "")), errorText(err))
			}
			spec = call.shell.user
			if !isGroup {
				spec += ":" + call.shell.user
			}
		}
		own, ok := call.ownersOf(spec, isGroup)
		if !ok {
			return 1
		}
		walk := &treeWalk{call: call, quiet: parsed.has("f")}
		change := func(name string, info fs.FileInfo) {
			if own && call.isOwn(ctx, name, info) {
				if parsed.has("v") {
					call.print("%s of %s retained as %s\n", what, call.quoteFile(name), strings.TrimSuffix(spec, ":"))
				}
				return
			}
			walk.fail("changing %s of %s: %s", what, call.quoteFile(name), errorText(ErrNotPermitted))
			if parsed.has("v") {
				from := call.shell.user
				if strings.Contains(spec, ":") {
					from += ":" + call.shell.user
				}
				call.print("failed to change %s of %s from %s to %s\n", what, call.quoteFile(name), from, spec)
			}
		}
		if spec == "" && !parsed.has("reference") {
			// nobody is named, and nothing asked for
			own = true
		}
		for _, name := range names {
			info, err := call.look(ctx, name, !parsed.has("h"))
			if err != nil {
				if _, linkErr := call.look(ctx, name, false); linkErr == nil {
					walk.fail("cannot dereference %s: %s", call.quoteFile(name), errorText(err))
				} else {
					walk.fail("cannot access %s: %s", call.quoteFile(name), errorText(err))
				}
				continue
			}
			if !parsed.has("R") || !info.IsDir() {
				change(name, info)
				continue
			}
			// what a folder holds comes before it
			depthInfos := map[int]fs.FileInfo{}
			err = call.walk(ctx, name, false, func(name string, info fs.FileInfo, depth int) error {
				if depthInfos[depth] = info; !info.IsDir() {
					change(name, info)
				}
				return nil
			}, func(name string, depth int) error {
				change(name, depthInfos[depth])
				return nil
			})
			for _, err := range separateErrors(err) {
				walk.fail("cannot read directory %s: %s", call.quoteFile(errorPath(err, name)), errorText(err))
			}
		}
		return walk.status
	}
}

// Reads "user", "user:group", ":group" or a group alone. own is whether it is all the person's, and ok is unset after a
// name that there is none of, which it has said.
func (self *Call) ownersOf(spec string, isGroup bool) (own bool, ok bool) {
	user, group, hasGroup := strings.Cut(spec, ":")
	if isGroup {
		user, group = "", spec
	} else if !hasGroup && strings.Contains(spec, ".") {
		if _, known := self.isOwnName(spec); !known {
			user, group, _ = strings.Cut(spec, ".")
			self.Fail("warning: '.' should be ':': %s", self.quoteWord(spec))
		}
	}
	ownUser, known := self.isOwnName(user)
	if !known {
		self.Fail("invalid user: %s", self.quoteWord(spec))
		return false, false
	}
	ownGroup, known := self.isOwnName(group)
	if !known {
		self.Fail("invalid group: %s", self.quoteWord(spec))
		return false, false
	}
	return ownUser && ownGroup, true
}

// mkfifo and mknod: whatever is wrong with the words is said first, as anywhere, and then that these files have no such
// thing.
func makePipes(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "m:Z", long: map[string]string{"mode=": "m", "context?": "Z"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing operand")
	}
	if _, ok := parseMode(parsed.value("m", "644")); !ok {
		return call.Fail("invalid mode")
	}
	for _, name := range parsed.operands {
		if err := call.vacant(ctx, name); err != nil {
			status = call.Fail("cannot create fifo %s: %s", call.quoteFile(name), errorText(err))
		} else {
			status = call.Fail("cannot create fifo %s: these files have no named pipes; <(command) is one while its command runs", call.quoteFile(name))
		}
	}
	return status
}

func makeDevice(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "m:Z", long: map[string]string{"mode=": "m", "context?": "Z"}})
	if parsed == nil {
		return status
	}
	if _, ok := parseMode(parsed.value("m", "644")); !ok {
		return call.Fail("invalid mode")
	}
	words := parsed.operands
	isPipe := 1 < len(words) && strings.HasPrefix(words[1], "p")
	wanted := 4
	if isPipe {
		wanted = 2
	}
	if len(words) < wanted {
		if len(words) == 0 {
			return call.Fail("missing operand")
		}
		call.Fail("missing operand after %s", call.quoteWord(words[len(words)-1]))
		if wanted == 4 && len(words) == 2 {
			fmt.Fprintln(call.Stderr, "Special files require major and minor device numbers.")
		}
		return 1
	}
	if wanted < len(words) {
		call.Fail("extra operand %s", call.quoteWord(words[wanted]))
		if isPipe && len(words) == 4 {
			fmt.Fprintln(call.Stderr, "Fifos do not have major and minor device numbers.")
		}
		return 1
	}
	if !isPipe {
		if strings.IndexByte("bcu", (words[1] + " ")[0]) < 0 {
			return call.Fail("invalid device type %s", call.quoteWord(words[1]))
		}
		for i, what := range []string{"major", "minor"} {
			if _, err := strconv.ParseUint(words[2+i], 0, 32); err != nil {
				return call.Fail("invalid %s device number %s", what, call.quoteWord(words[2+i]))
			}
		}
	}
	if err := call.vacant(ctx, words[0]); err != nil {
		return call.Fail("%s: %s", call.quoteName(words[0]), errorText(err))
	}
	if !isPipe {
		// only the system's administrator makes one, and nobody is that here
		return call.Fail("%s: %s", call.quoteName(words[0]), errorText(ErrNotPermitted))
	}
	return call.Fail("%s: these files have no named pipes; <(command) is one while its command runs", call.quoteName(words[0]))
}

package bash

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
)

var patchOptions = optionSpec{usage: 2, short: "bB:cd:eEfF:g:i:lnNo:p:r:RstuvV:Y:z:",
	order: "backup prefix context directory ed remove-empty-files force fuzz get help input ignore-whitespace normal forward output strip reject-file reverse quiet silent batch unified version version-control basename-prefix suffix binary dry-run backup-if-mismatch no-backup-if-mismatch posix quoting-style reject-format read-only follow-symlinks verbose",
	long: map[string]string{"backup": "b", "prefix=": "B", "context": "c", "directory=": "d", "ed": "e", "remove-empty-files": "E", "force": "f", "fuzz=": "F", "get=": "g", "help": "help", "input=": "i",
		"ignore-whitespace": "l", "normal": "n", "forward": "N", "output=": "o", "strip=": "p", "reject-file=": "r", "reverse": "R", "quiet": "s", "silent": "s", "batch": "t", "unified": "u", "version": "v",
		"version-control=": "V", "basename-prefix=": "Y", "suffix=": "z", "binary": "binary", "dry-run": "dry", "backup-if-mismatch": "mismatch", "no-backup-if-mismatch": "no-mismatch", "posix": "posix",
		"quoting-style=": "quoting", "reject-format=": "reject-format", "read-only=": "read-only", "follow-symlinks": "links", "verbose": "verbose", "merge?": "", "ifdef=": "", "set-time": "", "set-utc": "",
		"debug=": ""}}

// A failure that ends patch, said after "patch: ****".
type patchFailure struct {
	text string
}

func (self *patchFailure) Error() string { return self.text }

type patcher struct {
	call   *Call
	ctx    context.Context
	parsed *options
	reader *patchReader
	// The file of the command line that all is for, "" for those the diffs name.
	name string
	fuzz int
	// Quiet, as usual, or with all it does.
	quiet, verbose, dry bool
	// Where all results go instead of their files.
	output  string
	outputs []string
	answers *bufio.Reader
	// Files that have their backup.
	kept map[string]bool
	// What was written of parts that didn't go in, by the file's name, which holds those of all diffs.
	rejects map[string]string
	// Names that were passed by, each of which is said once.
	dangers []string

	// Of the file's diff at hand: whether it is put in the other way round, and the rest passed by.
	reverse, skips bool
	status         int
}

func patch(ctx context.Context, call *Call) int {
	parsed, err := parseOptions(call.Args, patchOptions)
	usage := func(text string) int {
		call.Fail("%s", text)
		call.Fail("Try '%s --help' for more information.", call.Name)
		return 2
	}
	if err != nil {
		return usage(err.Error())
	}
	if parsed.has("help", "v") {
		return call.about(parsed, patchOptions, "Usage: patch [OPTION]... [ORIGFILE [PATCHFILE]]", "2.8")
	}
	// so that a folder can be changed for this call alone
	inner := *call
	self := &patcher{call: &inner, ctx: ctx, parsed: parsed, fuzz: 2, quiet: parsed.has("s"), verbose: parsed.has("verbose"), dry: parsed.has("dry"), output: parsed.value("o", ""), kept: map[string]bool{}, rejects: map[string]string{}}
	if err := self.run(); err != nil {
		if failure := (*patchFailure)(nil); errors.As(err, &failure) {
			fmt.Fprintf(call.Stderr, "patch: **** %s\n", failure.text)
			return 2
		}
		if text := err.Error(); text != "" {
			return usage(text)
		}
		return 2
	}
	return self.status
}

func (self *patcher) fail(format string, values ...any) error {
	return &patchFailure{text: fmt.Sprintf(format, values...)}
}

func (self *patcher) say(format string, values ...any) {
	if !self.quiet {
		self.call.print(format, values...)
	}
}

func (self *patcher) run() error {
	call, reader := self.call, &patchReader{strip: -1}
	strip, forced := -1, patchNone
	for _, given := range self.parsed.given {
		switch given.name {
		case "p", "F":
			value, err := strconv.Atoi(given.value)
			what := map[string]string{"p": "strip count", "F": "fuzz factor"}[given.name]
			if err != nil {
				return self.fail("%s %s is not a number", what, given.value)
			}
			if value < 0 {
				return self.fail("%s %s is negative", what, given.value)
			}
			if given.name == "p" {
				strip = value
			} else {
				self.fuzz = value
			}
		case "u", "c", "n", "e":
			forced = map[string]patchKind{"u": patchUnified, "c": patchContext, "n": patchNormal, "e": patchEd}[given.name]
		case "z":
			if given.value == "" {
				return self.fail("backup suffix is empty")
			}
		case "V":
			if !slices.Contains([]string{"none", "off", "simple", "never", "existing", "nil", "numbered", "t"}, given.value) {
				call.Fail("invalid argument %s for '--version-control or -V option'\nValid arguments are:\n  - 'none', 'off'\n  - 'simple', 'never'\n  - 'existing', 'nil'\n  - 'numbered', 't'", quoteOperand(given.value))
				return errors.New("")
			}
		case "reject-format":
			if given.value != "context" && given.value != "unified" {
				call.Fail("invalid argument %s for '--reject-format'\nValid arguments are:\n  - 'context'\n  - 'unified'", quoteOperand(given.value))
				return errors.New("")
			}
		case "d":
			full := call.Path(given.value)
			info, err := call.Files.Stat(self.ctx, full)
			if err == nil && !info.IsDir() {
				err = ErrNotDirectory
			}
			if err == nil {
				if folderErr := call.folderError(self.ctx, given.value); folderErr != ErrIsDirectory {
					err = folderErr
				}
			}
			if err != nil {
				return self.fail("Can't change to directory %s : %s", given.value, errorText(err))
			}
			call.Dir = full
		}
	}
	words, input := self.parsed.operands, self.parsed.value("i", "-")
	if 2 < len(words) {
		return fmt.Errorf("%s: extra operand", words[2])
	}
	if 0 < len(words) {
		self.name = words[0]
	}
	if 1 < len(words) {
		input = words[1]
	}
	file, err := call.openInput(self.ctx, input)
	if err != nil {
		return self.fail("Can't open patch file %s : %s", input, errorText(err))
	}
	content, err := call.hold(file)
	file.Close()
	if err != nil {
		return self.fail("read error : %s", errorText(err))
	}
	if self.output != "" && self.output != "-" && !self.dry {
		if err := call.writeFile(self.ctx, self.output, nil); err != nil {
			return self.fail("Can't create file %s : %s", self.output, errorText(err))
		}
	}
	reader = newPatchReader(string(content))
	reader.strip, reader.forced, reader.hasTarget = strip, forced, self.name != ""
	self.reader = reader
	if len(content) == 0 {
		return nil
	}
	first := true
	for self.ctx.Err() == nil {
		one := reader.next()
		hasName := self.name != "" || one.named
		if one.kind == patchNone || !hasName {
			if first {
				if self.verbose {
					self.say("Hmm...")
				}
				return self.fail("Only garbage was found in the patch input.")
			}
			if self.verbose && 0 < len(one.header) {
				self.say("Hmm...  Ignoring the trailing garbage.\n")
			}
			break
		}
		self.strippedReturns(one)
		if self.verbose {
			which := "Looks like"
			if !first {
				which = "The next patch looks like"
			}
			self.say("Hmm...  %s %s to me...\n", which, map[patchKind]string{patchUnified: "a unified diff", patchContext: "a new-style context diff", patchNormal: "a normal diff", patchEd: "an ed script", patchGit: "a git diff"}[one.kind])
			self.sayHeader(one)
		}
		first = false
		if err := self.file(one); err != nil {
			return err
		}
	}
	if self.output != "" && !self.dry {
		result := []byte(strings.Join(self.outputs, ""))
		if self.output == "-" {
			_, _ = call.Stdout.Write(result)
		} else if err := call.writeFile(self.ctx, self.output, result); err != nil {
			return self.fail("Can't create file %s : %s", self.output, errorText(err))
		}
	}
	if self.verbose {
		self.say("done\n")
	}
	return nil
}

// Takes the carriage returns off the diff where its own headers have them.
func (self *patcher) strippedReturns(one *filePatch) {
	if self.parsed.has("binary") || !slices.ContainsFunc(one.header, func(line string) bool { return strings.HasSuffix(line, "\r") }) {
		return
	}
	self.say("(Stripping trailing CRs from patch; use --binary to disable.)\n")
	for i := self.reader.at; i < len(self.reader.lines); i++ {
		self.reader.lines[i] = strings.TrimSuffix(self.reader.lines[i], "\r")
	}
}

func (self *patcher) sayHeader(one *filePatch) {
	if len(one.header) == 0 {
		return
	}
	self.call.print("The text leading up to this was:\n--------------------------\n")
	for _, line := range one.header {
		self.call.print("|%s\n", strings.TrimSuffix(line, "\r"))
	}
	self.call.print("--------------------------\n")
}

// Asks a person at the terminal, which a script has none of: the answer is the one that stands in brackets.
func (self *patcher) ask(question string) {
	self.call.print("%s\n", question)
}

// Whether a diff that looks as if it was put in already goes the other way round. One that a person would be asked about
// is passed by.
func (self *patcher) turns(format string, values ...any) bool {
	text := fmt.Sprintf(format, values...)
	switch {
	case self.parsed.has("N"):
		self.say("%s  Skipping patch.\n", text)
		self.skips = true
	case self.parsed.has("f"):
		self.say("%s  Applying it anyway.\n", text)
	case self.parsed.has("t"):
		self.say("%s  %s\n", text, map[bool]string{true: "Ignoring -R.", false: "Assuming -R."}[self.reverse])
		return true
	default:
		self.ask(text + map[bool]string{true: "  Ignore -R? [n] ", false: "  Assume -R? [n] "}[self.reverse])
		self.ask("Apply anyway? [n] ")
		self.say("Skipping patch.\n")
		self.skips = true
	}
	return false
}

// The best of some names: the one with the fewest folders, then the shortest.
func bestPatchName(names [3]patchName, passes func(i int) bool) int {
	best := -1
	for i, one := range names {
		if one.name == "" || !passes(i) {
			continue
		}
		if best < 0 {
			best = i
			continue
		}
		other := names[best].name
		order := []int{strings.Count(one.name, "/") - strings.Count(other, "/"), len(path.Base(one.name)) - len(path.Base(other)), len(one.name) - len(other)}
		for _, less := range order {
			if less < 0 {
				best = i
			}
			if less != 0 {
				break
			}
		}
	}
	return best
}

// The file that a diff is for, "" for none that can be told.
func (self *patcher) target(one *filePatch) string {
	missing := func(side int) int { return one.missing[side] }
	turned := func() int {
		if self.reverse {
			return 1
		}
		return 0
	}
	name, size, exists := self.name, int64(0), false
	look := func(name string) bool {
		info, err := self.call.Files.Stat(self.ctx, self.call.Path(name))
		if err == nil {
			size = info.Size()
			if info.IsDir() {
				size = 1
			}
		}
		return err == nil
	}
	if name == "" {
		there := [3]bool{}
		any := -1
		for i, given := range one.names {
			if given.name != "" {
				there[i] = look(given.name)
				any = i
			}
		}
		if one.renames || one.copies {
			if from := one.names[turned()].name; from != "" && look(from) {
				return from
			}
		}
		best := bestPatchName(one.names, func(i int) bool { return there[i] })
		if exists = 0 <= best; exists {
			name = one.names[best].name
			look(name)
		} else if 0 <= any {
			name = one.names[any].name
		}
		if name == "" {
			return ""
		}
	} else {
		exists = look(name)
	}
	empty := !exists || size == 0
	side := turned()
	if empty {
		side = 1 - side
	}
	filled := 1
	if empty {
		filled = 0
	}
	looks := filled < missing(side)
	if empty && missing(map[bool]int{true: 1 - turned(), false: turned()}[exists]) == 1 && missing(map[bool]int{true: turned(), false: 1 - turned()}[exists]) == 2 {
		looks = false
	}
	if looks {
		does, is := "create", "already exists"
		switch {
		case !exists:
			does, is = "delete", "does not exist"
		case empty:
			does, is = "empty out", "is already empty"
		}
		when := ""
		if self.reverse {
			when = ", when reversed,"
		}
		if self.turns("The next patch%s would %s the file %s,\nwhich %s!", when, does, self.call.quoteName(name), is) {
			self.reverse = !self.reverse
		}
		if exists || self.name != "" || self.skips {
			return name
		}
	}
	if exists || self.name != "" {
		return name
	}
	if missing(turned()) == 0 {
		return ""
	}
	// one that isn't there yet: where the fewest folders have to be made
	folders := func(name string) int {
		count := 0
		for folder := path.Dir(self.call.Path(name)); folder != "/"; folder = path.Dir(folder) {
			if _, err := self.call.Files.Stat(self.ctx, folder); err == nil {
				break
			}
			count += 1
		}
		return count
	}
	least := -1
	for _, given := range one.names {
		if given.name != "" && (least < 0 || folders(given.name) < least) {
			least = folders(given.name)
		}
	}
	if best := bestPatchName(one.names, func(i int) bool { return folders(one.names[i].name) == least }); 0 <= best {
		return one.names[best].name
	}
	return ""
}

// One file's state while the parts are put in.
type patchedFile struct {
	lines []hunkLine
	// The lines up to here are done.
	done int
	// How much later than it says the last part was found, and how many lines there are more than before.
	offset, grown int
	loose         bool
}

// Whether a file has some lines at a place, which counts from 0. Kept says where a line may only be alike.
func (self *patchedFile) fits(lines []hunkLine, at int) bool {
	if at < 0 || len(self.lines) < at+len(lines) {
		return false
	}
	for i, line := range lines {
		is := self.lines[at+i]
		if self.loose {
			if looseLine(is.text) != looseLine(line.text) {
				return false
			}
			continue
		}
		if is.text != line.text || is.open != line.open {
			return false
		}
	}
	return true
}

// A line as -l compares it: any blanks are as good as others.
func looseLine(line string) string {
	out, blank := strings.Builder{}, false
	for _, c := range []byte(strings.TrimRight(line, " \t")) {
		if c == ' ' || c == '\t' {
			if !blank {
				out.WriteByte(' ')
			}
			blank = true
			continue
		}
		blank = false
		out.WriteByte(c)
	}
	return out.String()
}

// Where a part's lines are, from 1, or 0 for nowhere. With fuzz the outermost lines around the change needn't be there.
func (self *patchedFile) locate(part *hunk, fuzz int) int {
	guess := part.from + self.offset
	old := part.side('-')
	if len(old) == 0 {
		return guess
	}
	before, after := part.around()
	outer := max(before, after)
	cutBefore, cutAfter := fuzz+before-outer, fuzz+after-outer
	fits := func(place int, cutBefore int, cutAfter int) bool {
		return self.done < place && self.fits(old[cutBefore:len(old)-cutAfter], place-1+cutBefore)
	}
	took := func(place int) int {
		self.offset += place - guess
		return place
	}
	if cutBefore < 0 && part.from <= 1 {
		// fewer lines before it than after, at the file's start: it can be nowhere else
		if cutAfter < 0 && len(old) != len(self.lines) || !fits(1, 0, max(0, cutAfter)) {
			return 0
		}
		return took(1)
	}
	cutBefore = max(0, cutBefore)
	if cutAfter < 0 {
		// and so at its end
		last := len(self.lines) - len(old) + 1
		if last < 1 || !fits(last, cutBefore, 0) {
			return 0
		}
		return took(last)
	}
	for away := 0; away <= len(self.lines)+len(old)+max(guess, -guess); away++ {
		if fits(guess+away, cutBefore, cutAfter) {
			return took(guess + away)
		}
		if 0 < away && fits(guess-away, cutBefore, cutAfter) {
			return took(guess - away)
		}
	}
	return 0
}

// Puts a part in at a place. Lines that are kept stay as the file has them.
func (self *patchedFile) put(part *hunk, place int) {
	out := slices.Clone(self.lines[:min(place-1, len(self.lines))])
	at := len(out)
	if 0 < len(out) && out[len(out)-1].open && at == len(self.lines) {
		// something follows the last line
		out[len(out)-1].open = false
	}
	for _, line := range part.lines {
		switch line.mark {
		case ' ':
			if at < len(self.lines) {
				out = append(out, self.lines[at])
			}
			at += 1
		case '-':
			at += 1
		case '+':
			out = append(out, hunkLine{text: line.text, open: line.open})
		}
	}
	grown := len(out) - at
	self.done = len(out)
	self.lines = append(out, self.lines[min(at, len(self.lines)):]...)
	self.offset += grown
	self.grown += grown
}

func (self *patcher) file(one *filePatch) error {
	call := self.call
	self.reverse, self.skips = self.parsed.has("R"), false
	for _, name := range one.dangers {
		if !slices.Contains(self.dangers, name) {
			self.dangers = append(self.dangers, name)
			self.say("Ignoring potentially dangerous file name %s\n", call.quoteName(name))
		}
	}
	name := self.target(one)
	if name == "" {
		self.missing(one)
	}
	target := name
	from := name
	if (one.renames || one.copies) && self.name == "" {
		side := 1
		if self.reverse {
			side = 0
		}
		target = one.names[side].name
	}
	if self.output != "" {
		target = self.output
	}
	var info fs.FileInfo
	state := &patchedFile{loose: self.parsed.has("l")}
	refused := self.skips
	content := []byte(nil)
	if !self.skips {
		var err error
		info, err = call.Files.Stat(self.ctx, call.Path(from))
		switch {
		case err == nil && !info.Mode().IsRegular():
			self.say("File %s is not a regular file -- refusing to patch\n", call.quoteName(from))
			self.skips = true
		case err == nil:
			side, err := call.compared(self.ctx, from)
			if err != nil {
				return self.fail("Can't open file %s : %s", from, errorText(err))
			}
			content = side.content
			for i, line := range side.lines {
				state.lines = append(state.lines, hunkLine{text: line, open: i == len(side.lines)-1 && !side.ended})
			}
		case !errors.Is(err, fs.ErrNotExist):
			return self.fail("Can't open file %s : %s", from, errorText(err))
		}
	}
	if one.kind == patchEd {
		return self.fail("an ed script isn't applied here; make a diff with -u")
	}
	// what is said of the file, on standard error where its text goes to standard output
	tell := self.say
	if self.output == "-" {
		tell = func(format string, values ...any) {
			if !self.quiet {
				fmt.Fprintf(call.Stderr, format, values...)
			}
		}
	}
	if !self.skips {
		verb := map[bool]string{true: "checking", false: "patching"}[self.dry]
		if target == from {
			tell("%s file %s\n", verb, call.quoteName(target))
		} else {
			how := "read"
			if self.output == "" {
				how = map[bool]string{true: "copied", false: "renamed"}[one.copies]
			}
			tell("%s file %s (%s from %s)\n", verb, call.quoteName(target), how, from)
		}
	}
	failed, count, mismatch := []*hunk{}, 0, false
	for self.ctx.Err() == nil {
		part, err := self.reader.part()
		if err != nil {
			return self.fail("%s", err)
		}
		if part == nil {
			break
		}
		count += 1
		if self.reverse {
			part = part.reversed()
		}
		self.reader.kind = one.kind
		place, fuzz := 0, 0
		if !self.skips {
			before, after := part.around()
			anyway := self.parsed.has("f")
			for most := min(self.fuzz, max(before, after)); ; fuzz++ {
				place = state.locate(part, fuzz)
				mismatch = mismatch || place == 0 || 0 < fuzz || state.offset != state.grown
				if place == 0 && count == 1 && !anyway && self.reverse == self.parsed.has("R") {
					// perhaps it was put in before
					turned := part.reversed()
					if offset := state.offset; state.locate(turned, fuzz) != 0 {
						what := "Reversed (or previously applied)"
						if self.reverse {
							what = "Unreversed"
						}
						if self.turns("%s patch detected!", what) {
							self.reverse, part = !self.reverse, turned
							state.offset = offset
							place = state.locate(part, fuzz)
						} else {
							state.offset, anyway = offset, true
							if self.skips {
								break
							}
							fuzz -= 1
							continue
						}
					}
				}
				if place != 0 || most <= fuzz {
					break
				}
			}
		}
		old := 0
		if self.reverse {
			old = 1
		}
		if place == 1 && one.missing[old] == 2 && 0 < len(content) {
			// what makes a file doesn't go into one that has something
			place = 0
		}
		at := place
		if at == 0 {
			at = part.from + state.grown
		}
		if self.skips || place == 0 {
			failed = append(failed, part)
			switch {
			case !self.skips:
				unlike := ""
				if self.endsUnlike(state, part, at) {
					unlike = " (different line endings)"
				}
				tell("Hunk #%d FAILED at %d%s.\n", count, at, unlike)
			case self.verbose:
				tell("Hunk #%d ignored at %d.\n", count, at)
			}
			continue
		}
		moved := state.offset - state.grown
		state.put(part, place)
		if !self.verbose && fuzz == 0 && moved == 0 {
			continue
		}
		text := fmt.Sprintf("Hunk #%d succeeded at %d", count, at)
		if fuzz != 0 {
			text += fmt.Sprintf(" with fuzz %d", fuzz)
		}
		if moved != 0 {
			plural := "lines"
			if moved == 1 {
				plural = "line"
			}
			text += fmt.Sprintf(" (offset %d %s)", moved, plural)
		}
		tell("%s.\n", text)
	}
	if !self.skips {
		if err := self.save(one, from, target, info, content, state, mismatch || 0 < len(failed)); err != nil {
			return err
		}
	}
	if 0 < len(failed) {
		return self.reject(one, target, failed, count, refused, info == nil)
	}
	return nil
}

// Whether a part's lines end otherwise than the file's where it was looked for.
func (self *patcher) endsUnlike(state *patchedFile, part *hunk, at int) bool {
	old := part.side('-')
	if len(old) == 0 || at < 1 || len(state.lines) < at {
		return false
	}
	return strings.HasSuffix(old[0].text, "\r") != strings.HasSuffix(state.lines[at-1].text, "\r")
}

// Says that no file could be told, and passes the diff by.
func (self *patcher) missing(one *filePatch) {
	call := self.call
	self.skips = true
	call.print("can't find file to patch at input line %d\n", one.line)
	if one.kind != patchNormal && one.kind != patchEd {
		did := "used the wrong"
		if self.reader.strip < 0 {
			did = "should have used the"
		}
		call.print("Perhaps you %s -p or --strip option?\n", did)
	}
	self.sayHeader(one)
	if self.parsed.has("f", "t") {
		self.say("No file to patch.  Skipping patch.\n")
	} else {
		self.ask("File to patch: ")
		self.ask("Skip this patch? [y] ")
		self.say("Skipping patch.\n")
	}
	self.status = 1
}

// Writes the parts that didn't go in to a file of their own.
func (self *patcher) reject(one *filePatch, target string, failed []*hunk, count int, refused bool, missing bool) error {
	self.status = 1
	plural := "hunks"
	if count == 1 {
		plural = "hunk"
	}
	what := "FAILED"
	if self.skips {
		what = "ignored"
	}
	text := fmt.Sprintf("%d out of %d %s %s", len(failed), count, plural, what)
	name := self.parsed.value("r", target+".rej")
	if target == "" || refused || name == "-" || self.output == "-" && !self.parsed.has("r") {
		self.call.print("%s\n", text)
		return nil
	}
	if self.dry {
		self.call.print("%s\n", text)
		return nil
	}
	self.call.print("%s -- saving rejects to file %s\n", text, self.call.quoteName(name))
	unified := one.kind == patchUnified || one.kind == patchGit
	if format := self.parsed.value("reject-format", ""); format != "" {
		unified = format == "unified"
	}
	self.call.makeParents(self.ctx, name)
	full := self.call.Path(name)
	self.rejects[full] += one.text(failed, self.reverse, unified)
	if err := self.call.writeFile(self.ctx, name, []byte(self.rejects[full])); err != nil {
		return self.fail("Can't create file %s : %s", name, errorText(err))
	}
	return nil
}

// Writes a file as the parts have made it, or takes it away.
func (self *patcher) save(one *filePatch, from string, target string, info fs.FileInfo, content []byte, state *patchedFile, mismatch bool) error {
	out := strings.Builder{}
	for _, line := range state.lines {
		if out.WriteString(line.text); !line.open {
			out.WriteByte('\n')
		}
	}
	if self.output != "" {
		self.outputs = append(self.outputs, out.String())
		return nil
	}
	call := self.call
	gone := one.missing[1]
	if self.reverse {
		gone = one.missing[0]
	}
	removes := gone == 2 && !self.parsed.has("posix") || self.parsed.has("E")
	if len(state.lines) != 0 && gone == 2 {
		self.say("Not deleting file %s as content differs from patch\n", call.quoteName(target))
		self.status = 1
	}
	keeps := self.parsed.has("b", "B", "Y", "z", "V") && self.parsed.value("V", "") != "none" && self.parsed.value("V", "") != "off"
	keeps = keeps && self.parsed.has("b", "V", "B", "Y", "z") && (self.parsed.has("b") || self.parsed.has("V", "B", "Y") || mismatch) || mismatch && !self.parsed.has("no-mismatch") && !(self.parsed.has("posix") && !self.parsed.has("mismatch"))
	if self.dry {
		return nil
	}
	if keeps && !self.kept[target] {
		if info == nil && mismatch && !self.parsed.has("b") {
			self.say("Cannot stat file %s, skipping backup\n", call.quoteName(target))
		} else {
			if target != from {
				// what is moved is kept under its old name, and that there was nothing under the new one
				if one.renames {
					if err := self.keep(from, content); err != nil {
						return err
					}
				}
				content = nil
			}
			if err := self.keep(target, content); err != nil {
				return err
			}
		}
		self.kept[target] = true
	}
	if info == nil && len(state.lines) == 0 && mismatch {
		return nil
	}
	if len(state.lines) == 0 && removes {
		if err := call.Files.Remove(self.ctx, call.Path(target)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return self.fail("Can't remove file %s : %s", target, errorText(err))
		}
		return nil
	}
	if out.String() != string(content) || target != from || info == nil {
		call.makeParents(self.ctx, target)
		if err := call.writeFile(self.ctx, target, []byte(out.String())); err != nil {
			return self.fail("Can't create file %s : %s", target, errorText(err))
		}
	}
	if one.renames && target != from {
		if err := call.Files.Remove(self.ctx, call.Path(from)); err != nil {
			return self.fail("Can't remove file %s : %s", from, errorText(err))
		}
	}
	return nil
}

// Keeps a file as it was, under the name that the options for backups give.
func (self *patcher) keep(target string, content []byte) error {
	call := self.call
	method := self.parsed.value("V", "")
	for _, name := range []string{"PATCH_VERSION_CONTROL", "VERSION_CONTROL"} {
		if method == "" {
			method = call.Env(name)
		}
	}
	suffix := self.parsed.value("z", "")
	if suffix == "" {
		if suffix = call.Env("SIMPLE_BACKUP_SUFFIX"); suffix == "" {
			suffix = ".orig"
		}
	}
	name := target + suffix
	if self.parsed.has("B", "Y") {
		folder, base := "", target
		if at := strings.LastIndexByte(target, '/'); 0 <= at {
			folder, base = target[:at+1], target[at+1:]
		}
		name = self.parsed.value("B", "") + folder + self.parsed.value("Y", "") + base
		if self.parsed.has("z") {
			name += suffix
		}
	} else if method != "simple" && method != "never" {
		// numbered ones go on where there are some
		last := 0
		entries, _ := call.Files.ReadDir(self.ctx, path.Dir(call.Path(target)))
		for _, entry := range entries {
			digits, ok := strings.CutPrefix(entry.Name(), path.Base(target)+".~")
			if number, err := strconv.Atoi(strings.TrimSuffix(digits, "~")); ok && err == nil && strings.HasSuffix(digits, "~") {
				last = max(last, number)
			}
		}
		if 0 < last || method == "numbered" || method == "t" {
			name = fmt.Sprintf("%s.~%d~", target, last+1)
		}
	}
	call.makeParents(self.ctx, name)
	if err := call.writeFile(self.ctx, name, content); err != nil {
		return self.fail("Can't create file %s : %s", name, errorText(err))
	}
	return nil
}

// Makes the folders above a name that aren't there.
func (self *Call) makeParents(ctx context.Context, name string) {
	folder := path.Dir(self.Path(name))
	if _, err := self.Files.Stat(ctx, folder); err == nil || folder == "/" {
		return
	}
	self.makeParents(ctx, folder)
	// the write that follows says what went wrong
	_ = self.Files.Mkdir(ctx, folder)
}

func (self *Call) writeFile(ctx context.Context, name string, content []byte) error {
	file, err := self.openStream(ctx, name, writeNew)
	if err != nil {
		return err
	}
	_, err = file.Write(content)
	return errors.Join(err, file.Close())
}

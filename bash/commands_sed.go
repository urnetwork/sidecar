package bash

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Commands that edit a text by a script of their own.
var editCommands = map[string]Command{
	"sed": sed,
}

// An address of sed: a line, every so many lines, the last line or a pattern.
type sedAddress struct {
	line, step int
	last       bool
	pattern    *regexp.Regexp
	// Of a second address: so many lines on, or up to a line that is a multiple.
	more, multiple int
}

type sedCommand struct {
	from, to *sedAddress
	not      bool
	name     byte
	// The text of a, i and c, the label of b, t, T and :, or the file of r, R, w and W.
	text string
	// Where } of a { is, or a label's place.
	target int

	pattern     *regexp.Regexp
	replacement []sedPart
	occurrence  int
	global      bool
	print       bool
	runs        bool
	translation map[rune]rune

	inside bool
	until  int
}

// A part of what s puts in: a text, or a group, with \U and its like before it.
type sedPart struct {
	text  string
	group int
	turn  byte
}

// Reads a sed script.
type sedParser struct {
	text     string
	extended bool
	commands []*sedCommand
	open     []int
	labels   map[string]int
	// The last pattern compiled, which an empty one means, is the run's to know.
}

func (self *sedParser) skip(set string) {
	self.text = strings.TrimLeft(self.text, set)
}

func (self *sedParser) number() int {
	end := 0
	for end < len(self.text) && '0' <= self.text[end] && self.text[end] <= '9' {
		end += 1
	}
	value, _ := strconv.Atoi(self.text[:end])
	self.text = self.text[end:]
	return value
}

// Text up to a delimiter that no backslash guards. A guarded delimiter loses its backslash.
func (self *sedParser) until(delimiter byte, pattern bool) (string, error) {
	out, bracket := strings.Builder{}, false
	for at := 0; at < len(self.text); at++ {
		c := self.text[at]
		switch {
		case c == '\\' && at+1 < len(self.text) && !bracket:
			at += 1
			switch next := self.text[at]; {
			case next == delimiter && pattern && strings.IndexByte("|+?(){}", next) < 0:
				out.WriteByte(next)
			case next == delimiter && pattern:
				out.WriteString(regexp.QuoteMeta(string(next)))
			case next == delimiter:
				out.WriteByte(next)
			default:
				out.WriteByte('\\')
				out.WriteByte(next)
			}
			continue
		case c == delimiter && !bracket:
			self.text = self.text[at+1:]
			return out.String(), nil
		case pattern && c == '[' && !bracket:
			bracket = true
			out.WriteByte(c)
			// a ] first is itself
			for at+1 < len(self.text) && (self.text[at+1] == '^' || self.text[at+1] == ']') {
				at += 1
				out.WriteByte(self.text[at])
				if self.text[at] == ']' {
					break
				}
			}
			continue
		case pattern && bracket && c == '[' && at+1 < len(self.text) && strings.IndexByte(":.=", self.text[at+1]) >= 0:
			if end := strings.Index(self.text[at+2:], self.text[at+1:at+2]+"]"); 0 <= end {
				out.WriteString(self.text[at : at+end+4])
				at += end + 3
				continue
			}
		case pattern && c == ']':
			bracket = false
		}
		out.WriteByte(c)
	}
	return "", errSedDelimiter
}

var errSedDelimiter = errors.New("unterminated")

func (self *sedParser) address() (*sedAddress, error) {
	if self.text == "" {
		return nil, nil
	}
	switch c := self.text[0]; {
	case '0' <= c && c <= '9':
		address := &sedAddress{line: self.number()}
		if strings.HasPrefix(self.text, "~") {
			self.text = self.text[1:]
			address.step = self.number()
		}
		return address, nil
	case c == '$':
		self.text = self.text[1:]
		return &sedAddress{last: true}, nil
	case c == '/' || c == '\\' && 1 < len(self.text):
		if self.text = self.text[1:]; c == '\\' {
			c = self.text[0]
			self.text = self.text[1:]
		}
		text, err := self.until(c, true)
		if err != nil {
			return nil, errors.New("unterminated address regex")
		}
		folds, lines := false, false
		for self.text != "" && (self.text[0] == 'I' || self.text[0] == 'M') {
			folds = folds || self.text[0] == 'I'
			lines = lines || self.text[0] == 'M'
			self.text = self.text[1:]
		}
		pattern, err := self.compile(text, folds, lines)
		return &sedAddress{pattern: pattern}, err
	}
	return nil, nil
}

// A nil pattern is the empty one: the last that was used.
func (self *sedParser) compile(text string, folds bool, lines bool) (*regexp.Regexp, error) {
	if text == "" {
		return nil, nil
	}
	kind := regexBasic
	if self.extended {
		kind = regexExtended
	}
	return compileRegex(text, kind, folds, lines)
}

func (self *sedParser) parse() error {
	for {
		self.skip(" \t\n;")
		if self.text == "" {
			break
		}
		command := &sedCommand{}
		var err error
		if command.from, err = self.address(); err != nil {
			return err
		}
		if self.skip(" \t"); command.from != nil && strings.HasPrefix(self.text, ",") {
			self.text = self.text[1:]
			self.skip(" \t")
			if self.text != "" && (self.text[0] == '+' || self.text[0] == '~') {
				sign := self.text[0]
				self.text = self.text[1:]
				if command.to = (&sedAddress{more: self.number()}); sign == '~' {
					command.to = &sedAddress{multiple: command.to.more}
				} else if command.to.more == 0 {
					command.to = &sedAddress{line: 0, more: 0, step: -1}
				}
			} else if command.to, err = self.address(); err != nil {
				return err
			}
			if command.to == nil {
				return errors.New("unexpected `,'")
			}
		}
		self.skip(" \t")
		for strings.HasPrefix(self.text, "!") {
			command.not = true
			self.text = self.text[1:]
			self.skip(" \t")
		}
		if self.text == "" {
			return errors.New("missing command")
		}
		command.name = self.text[0]
		self.text = self.text[1:]
		if err := self.arguments(command); err != nil {
			return err
		}
	}
	if 0 < len(self.open) {
		return errors.New("unmatched `{'")
	}
	for _, command := range self.commands {
		if strings.IndexByte("btT", command.name) >= 0 {
			command.target = len(self.commands)
			if command.text != "" {
				at, ok := self.labels[command.text]
				if !ok {
					return fmt.Errorf("can't find label for jump to `%s'", command.text)
				}
				command.target = at
			}
		}
	}
	return nil
}

func (self *sedParser) line() string {
	line, rest, _ := strings.Cut(self.text, "\n")
	self.text = rest
	return line
}

func (self *sedParser) arguments(command *sedCommand) error {
	self.commands = append(self.commands, command)
	switch command.name {
	case '#':
		self.line()
		self.commands = self.commands[:len(self.commands)-1]
		return nil
	case '{':
		self.open = append(self.open, len(self.commands)-1)
		return nil
	case '}':
		if len(self.open) == 0 {
			return errors.New("unexpected `}'")
		}
		if command.from != nil {
			return errors.New("} doesn't want any addresses")
		}
		self.commands[self.open[len(self.open)-1]].target = len(self.commands)
		self.open = self.open[:len(self.open)-1]
	case ':':
		if command.from != nil {
			return errors.New(": doesn't want any addresses")
		}
		self.skip(" \t")
		end := strings.IndexAny(self.text, "\n;")
		if end < 0 {
			end = len(self.text)
		}
		label := strings.TrimSpace(self.text[:end])
		self.text = self.text[end:]
		if label == "" {
			return errors.New("\":\" lacks a label")
		}
		self.labels[label] = len(self.commands)
	case 'b', 't', 'T':
		self.skip(" \t")
		end := strings.IndexAny(self.text, "\n;}")
		if end < 0 {
			end = len(self.text)
		}
		command.text = strings.TrimSpace(self.text[:end])
		self.text = self.text[end:]
	case 'a', 'i', 'c':
		self.skip(" \t")
		if self.text == "" {
			return errors.New("expected \\ after `a', `c' or `i'")
		}
		if strings.HasPrefix(self.text, "\\") {
			self.text = self.text[1:]
			if trimmed := strings.TrimLeft(self.text, " \t"); strings.HasPrefix(trimmed, "\n") {
				self.text = trimmed[1:]
			}
		}
		// lines go on after a backslash
		out := strings.Builder{}
		for {
			line, rest, more := strings.Cut(self.text, "\n")
			self.text = rest
			slashes := len(line) - len(strings.TrimRight(line, "\\"))
			goes := slashes%2 == 1 && more
			if goes {
				line = line[:len(line)-1]
			}
			for at := 0; at < len(line); at++ {
				if line[at] == '\\' && at+1 < len(line) {
					at += 1
					if named := strings.IndexByte("tn", line[at]); 0 <= named {
						out.WriteByte("\t\n"[named])
						continue
					}
				}
				out.WriteByte(line[at])
			}
			out.WriteByte('\n')
			if !goes {
				break
			}
		}
		command.text = out.String()
		return nil
	case 'r', 'R', 'w', 'W':
		self.skip(" \t")
		if command.text = self.line(); command.text == "" {
			return errors.New("missing filename in r/R/w/W commands")
		}
		return nil
	case 's':
		return self.substitution(command)
	case 'y':
		if self.text == "" {
			return errors.New("unterminated `y' command")
		}
		delimiter := self.text[0]
		self.text = self.text[1:]
		from, err := self.until(delimiter, false)
		if err == nil {
			command.text, err = self.until(delimiter, false)
		}
		if err != nil {
			return errors.New("unterminated `y' command")
		}
		x, y := []rune(unescape(from)), []rune(unescape(command.text))
		if len(x) != len(y) {
			return errors.New("strings for `y' command are different lengths")
		}
		command.translation = map[rune]rune{}
		for i, c := range x {
			if _, ok := command.translation[c]; !ok {
				command.translation[c] = y[i]
			}
		}
	case 'q', 'Q', 'l', 'L':
		self.skip(" \t")
		command.occurrence = -1
		if self.text != "" && '0' <= self.text[0] && self.text[0] <= '9' {
			command.occurrence = self.number()
		}
	case '=', 'd', 'D', 'g', 'G', 'h', 'H', 'n', 'N', 'p', 'P', 'x', 'z', 'F':
	case 'e':
		return errors.New("e isn't supported here")
	default:
		return fmt.Errorf("unknown command: `%c'", command.name)
	}
	self.skip(" \t")
	if self.text != "" && strings.IndexByte("\n;}#", self.text[0]) < 0 {
		return errors.New("extra characters after command")
	}
	return nil
}

func (self *sedParser) substitution(command *sedCommand) error {
	if self.text == "" {
		return errors.New("unterminated `s' command")
	}
	delimiter := self.text[0]
	self.text = self.text[1:]
	pattern, err := self.until(delimiter, true)
	if err != nil {
		return errors.New("unterminated `s' command")
	}
	replacement, err := self.until(delimiter, false)
	if err != nil {
		return errors.New("unterminated `s' command")
	}
	folds, lines := false, false
flags:
	for self.text != "" {
		switch c := self.text[0]; {
		case c == 'g':
			command.global = true
		case c == 'p':
			command.print = true
		case c == 'i' || c == 'I':
			folds = true
		case c == 'm' || c == 'M':
			lines = true
		case c == 'e':
			return errors.New("the e flag of s isn't supported here")
		case '0' <= c && c <= '9':
			if command.occurrence = self.number(); command.occurrence == 0 {
				return errors.New("number option to `s' command may not be zero")
			}
			continue
		case c == 'w':
			self.text = self.text[1:]
			self.skip(" \t")
			command.text = self.line()
			break flags
		case strings.IndexByte(" \t\n;}#", c) >= 0:
			break flags
		default:
			return errors.New("unknown option to `s'")
		}
		self.text = self.text[1:]
	}
	if command.pattern, err = self.compile(pattern, folds, lines); err != nil {
		return err
	}
	literal := strings.Builder{}
	add := func(part sedPart) {
		if 0 < literal.Len() {
			command.replacement = append(command.replacement, sedPart{text: literal.String(), group: -1})
			literal.Reset()
		}
		command.replacement = append(command.replacement, part)
	}
	groups := 9
	if command.pattern != nil {
		groups = command.pattern.NumSubexp()
	}
	for at := 0; at < len(replacement); at++ {
		c := replacement[at]
		if c == '&' {
			add(sedPart{group: 0})
			continue
		}
		if c != '\\' || at+1 == len(replacement) {
			literal.WriteByte(c)
			continue
		}
		at += 1
		switch c := replacement[at]; {
		case '0' <= c && c <= '9':
			if groups < int(c-'0') {
				return fmt.Errorf("invalid reference \\%c on `s' command's RHS", c)
			}
			add(sedPart{group: int(c - '0')})
		case strings.IndexByte("ULEul", c) >= 0:
			add(sedPart{group: -1, turn: c})
		case c == 'n':
			literal.WriteByte('\n')
		case c == 't':
			literal.WriteByte('\t')
		case c == 'r':
			literal.WriteByte('\r')
		case c == 'x' && at+2 < len(replacement):
			value, err := strconv.ParseUint(replacement[at+1:at+3], 16, 8)
			if err != nil {
				literal.WriteByte(c)
				continue
			}
			literal.WriteByte(byte(value))
			at += 2
		default:
			literal.WriteByte(c)
		}
	}
	if 0 < literal.Len() {
		command.replacement = append(command.replacement, sedPart{text: literal.String(), group: -1})
	}
	return nil
}

// One run of a sed script over its input.
type sedRun struct {
	call     *Call
	commands []*sedCommand
	quiet    bool
	end      byte
	out      *bufio.Writer

	inputs []string
	name   string
	reader *lineReader
	closer io.Closer
	ahead  []byte
	// Whether ahead holds a line, and whether it ended.
	hasAhead, aheadEnded bool
	open                 func(name string) error
	number               int
	missing              bool

	pattern, hold []byte
	ended         bool
	after         []func()
	last          *regexp.Regexp
	nameWriters   map[string]*sedFile
	nameReaders   map[string]*lineReader
	err           error
}

type sedFile struct {
	file   File
	writer *bufio.Writer
}

func sed(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "nrEe:f:i::sul:z", long: map[string]string{"quiet": "n", "silent": "n", "regexp-extended": "E", "expression=": "e", "file=": "f",
		"in-place?": "i", "separate": "s", "unbuffered": "u", "line-length=": "l", "null-data": "z", "posix": "posix", "sandbox": "u", "debug": "", "follow-symlinks": "u"}})
	if parsed == nil {
		return status
	}
	texts := []string{}
	for _, given := range parsed.given {
		switch given.name {
		case "e":
			texts = append(texts, given.value)
		case "f":
			reader, err := call.openInput(ctx, given.value)
			if err != nil {
				return call.Fail("couldn't open file %s: %s", given.value, errorText(err))
			}
			content, err := call.hold(reader)
			reader.Close()
			if err != nil {
				return call.Fail("couldn't read file %s: %s", given.value, errorText(err))
			}
			texts = append(texts, strings.TrimSuffix(string(content), "\n"))
		}
	}
	files := parsed.operands
	if len(texts) == 0 {
		if len(files) == 0 {
			fmt.Fprintln(call.Stderr, "Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...")
			return 1
		}
		texts, files = files[:1], files[1:]
	}
	text, quiet := strings.Join(texts, "\n"), parsed.has("n")
	if strings.HasPrefix(text, "#n\n") {
		quiet = true
	}
	parse := func() ([]*sedCommand, error) {
		parser := &sedParser{text: text, extended: parsed.has("E", "r"), labels: map[string]int{}}
		err := parser.parse()
		return parser.commands, err
	}
	commands, err := parse()
	if err != nil {
		return call.Fail("-e expression #1, char %d: %s", len(text), err)
	}
	end := byte('\n')
	if parsed.has("z") {
		end = 0
	}
	if parsed.has("i") {
		if len(files) == 0 {
			return call.Fail("no input files")
		}
		status := 0
		for _, name := range files {
			// each file has a run of its own
			commands, _ = parse()
			status = max(status, call.sedInPlace(ctx, commands, name, parsed.value("i", ""), quiet, end))
		}
		return status
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	groups := [][]string{files}
	if parsed.has("s") {
		groups = nil
		for _, name := range files {
			groups = append(groups, []string{name})
		}
	}
	for _, names := range groups {
		run := &sedRun{call: call, commands: commands, quiet: quiet, end: end, out: bufio.NewWriterSize(call.Stdout, call.Settings.CopyByteCount), inputs: names}
		status = max(status, run.run(ctx))
		if run.missing {
			status = max(status, 2)
		}
	}
	return status
}

// Edits a file where it is: the result is written once the whole of it is there.
func (self *Call) sedInPlace(ctx context.Context, commands []*sedCommand, name string, suffix string, quiet bool, end byte) int {
	info, err := self.Files.Stat(ctx, self.Path(name))
	if err != nil {
		return self.Fail("can't read %s: %s", name, errorText(err))
	}
	if !info.Mode().IsRegular() {
		self.Fail("couldn't edit %s: not a regular file", name)
		return 4
	}
	held := &heldWriter{left: self.Settings.HoldByteCount}
	run := &sedRun{call: self, commands: commands, quiet: quiet, end: end, out: bufio.NewWriter(held), inputs: []string{name}}
	status := run.run(ctx)
	if run.missing || run.err != nil || ctx.Err() != nil {
		return max(1, status)
	}
	if held.over {
		return self.Fail("%s: %s", name, errHoldLimit)
	}
	if suffix != "" {
		backup := name + suffix
		if strings.Contains(suffix, "*") {
			backup = strings.ReplaceAll(suffix, "*", path.Base(name))
			if !strings.Contains(backup, "/") {
				backup = joinName(path.Dir(name), backup)
			}
		}
		if err := self.copyContent(ctx, name, backup); err != nil {
			return self.Fail("cannot rename %s: %s", name, errorText(err))
		}
	}
	file, err := self.Files.Open(ctx, self.Path(name), writeNew)
	if err == nil {
		_, err = file.Write(held.content)
		err = errors.Join(err, file.Close())
	}
	if err != nil {
		self.Fail("couldn't write %s: %s", name, errorText(err))
		return 4
	}
	return status
}

// Holds what is written, up to a number of bytes.
type heldWriter struct {
	content []byte
	left    int64
	over    bool
}

func (self *heldWriter) Write(data []byte) (int, error) {
	if self.left -= int64(len(data)); self.left < 0 {
		self.over = true
		return 0, errHoldLimit
	}
	self.content = append(self.content, data...)
	return len(data), nil
}

// The next line of the inputs, one read ahead so that $ is known.
func (self *sedRun) next(ctx context.Context) (line []byte, ended bool, ok bool) {
	if !self.hasAhead {
		self.read(ctx)
	}
	if !self.hasAhead {
		return nil, false, false
	}
	line, ended = self.ahead, self.aheadEnded
	self.hasAhead = false
	self.number += 1
	self.read(ctx)
	return line, ended, true
}

func (self *sedRun) read(ctx context.Context) {
	for ctx.Err() == nil {
		if self.reader == nil {
			if len(self.inputs) == 0 {
				return
			}
			self.name, self.inputs = self.inputs[0], self.inputs[1:]
			if info, err := self.call.Files.Stat(ctx, self.call.Path(self.name)); self.name != "-" && err == nil && info.IsDir() {
				self.missing = true
				self.call.Fail("couldn't edit %s: not a regular file", self.name)
				continue
			}
			reader, err := self.call.openInput(ctx, self.name)
			if err != nil {
				self.missing = true
				self.out.Flush()
				self.call.Fail("can't read %s: %s", self.name, errorText(err))
				continue
			}
			self.reader, self.closer = self.call.lines(reader, self.end), reader
		}
		line, ended, err := self.reader.next()
		if err == nil {
			// only the last line of all may lack its end
			self.ahead, self.aheadEnded, self.hasAhead = line, ended || 0 < len(self.inputs), true
			return
		}
		if err != io.EOF {
			self.err = err
		}
		self.closer.Close()
		self.reader = nil
	}
}

func (self *sedRun) put(text []byte, ended bool) {
	self.out.Write(text)
	if ended {
		self.out.WriteByte(self.end)
	}
}

func (self *sedRun) matches(address *sedAddress) bool {
	switch {
	case address.last:
		return !self.hasAhead
	case address.pattern != nil:
		self.last = address.pattern
		return address.pattern.Match(self.pattern)
	case 0 < address.step:
		return address.line <= self.number && (self.number-address.line)%address.step == 0
	case address.line == 0 && address.pattern == nil:
		// an empty pattern: the last one used
		return self.last != nil && self.last.Match(self.pattern)
	}
	return self.number == address.line
}

func (self *sedRun) selects(command *sedCommand) bool {
	if command.from == nil {
		return true
	}
	if command.to == nil {
		return self.matches(command.from)
	}
	if command.inside {
		switch to := command.to; {
		case to.last:
			command.inside = self.hasAhead
		case to.pattern != nil:
			self.last = to.pattern
			command.inside = !to.pattern.Match(self.pattern)
		case command.until <= self.number:
			command.inside = false
			// a line that is past already ends the range before this one
			return self.number == command.until
		}
		return true
	}
	// 0,/pattern/ may end on the first line
	if zero := command.from.line == 0 && !command.from.last && command.from.pattern == nil && command.from.step == 0; zero && command.to.pattern != nil {
		if self.number == 1 {
			self.last = command.to.pattern
			command.inside = !command.to.pattern.Match(self.pattern)
			return true
		}
		return false
	}
	if !self.matches(command.from) {
		return false
	}
	switch to := command.to; {
	case to.last:
		command.inside = self.hasAhead
	case to.pattern != nil:
		command.inside = true
	default:
		command.until = to.line
		if 0 < to.more {
			command.until = self.number + to.more
		}
		if 0 < to.multiple {
			command.until = (self.number + to.multiple - 1) / to.multiple * to.multiple
		}
		command.inside = self.number < command.until
	}
	return true
}

func (self *sedRun) run(ctx context.Context) (status int) {
	defer func() {
		self.out.Flush()
		if self.reader != nil {
			self.closer.Close()
		}
		for name, file := range self.nameWriters {
			if err := errors.Join(file.writer.Flush(), file.file.Close()); err != nil {
				self.call.Fail("couldn't write %s: %s", name, errorText(err))
				status = 4
			}
		}
	}()
	kept := false
	for ctx.Err() == nil {
		if !kept {
			line, ended, ok := self.next(ctx)
			if !ok {
				break
			}
			self.pattern, self.ended = line, ended
		}
		kept = false
		status, done, again := self.cycle(ctx)
		if self.err != nil {
			return self.call.Fail("%s", errorText(self.err))
		}
		if done {
			return status
		}
		kept = again
		if err := self.out.Flush(); err != nil {
			return 0
		}
	}
	if self.err != nil {
		return self.call.Fail("%s", errorText(self.err))
	}
	return 0
}

// The end of a cycle: the pattern space, then what a and r put after it.
func (self *sedRun) finish(prints bool) {
	if prints && !self.quiet {
		self.put(self.pattern, self.ended)
	}
	for _, after := range self.after {
		after()
	}
	self.after = nil
}

// Runs the commands on the pattern space. again starts the next cycle without a new line, as D does.
func (self *sedRun) cycle(ctx context.Context) (status int, done bool, again bool) {
	changed := false
	steps := 0
	for at := 0; at < len(self.commands); at++ {
		if steps += 1; steps%1024 == 0 && ctx.Err() != nil {
			return 1, true, false
		}
		command := self.commands[at]
		if command.name == '}' || command.name == ':' {
			continue
		}
		if self.selects(command) == command.not {
			if command.name == '{' {
				at = command.target - 1
			}
			continue
		}
		switch command.name {
		case '{':
		case '=':
			fmt.Fprintf(self.out, "%d\n", self.number)
		case 'a':
			text := command.text
			self.after = append(self.after, func() { self.out.WriteString(text) })
			self.endLine()
		case 'i':
			self.out.WriteString(command.text)
		case 'c':
			if command.to == nil || command.not || !command.inside {
				self.out.WriteString(command.text)
			}
			self.finish(false)
			return 0, false, false
		case 'd':
			self.finish(false)
			return 0, false, false
		case 'D':
			line := bytes.IndexByte(self.pattern, '\n')
			if line < 0 {
				self.finish(false)
				return 0, false, false
			}
			self.pattern = self.pattern[line+1:]
			self.finish(false)
			return 0, false, true
		case 'g':
			self.pattern = bytes.Clone(self.hold)
		case 'G':
			self.pattern = append(append(bytes.Clone(self.pattern), '\n'), self.hold...)
		case 'h':
			self.hold = bytes.Clone(self.pattern)
		case 'H':
			self.hold = append(append(self.hold, '\n'), self.pattern...)
		case 'x':
			self.pattern, self.hold = self.hold, self.pattern
		case 'l':
			self.out.WriteString(visibleLine(self.pattern))
		case 'n':
			if !self.hasAhead {
				// GNU's prints the pattern space and ends
				self.finish(true)
				return 0, true, false
			}
			self.finish(true)
			self.pattern, self.ended, _ = self.next(ctx)
		case 'N':
			if !self.hasAhead {
				self.finish(true)
				return 0, true, false
			}
			line, ended, _ := self.next(ctx)
			self.pattern = append(append(bytes.Clone(self.pattern), '\n'), line...)
			self.ended = ended
		case 'p':
			self.put(self.pattern, true)
		case 'P':
			line, _, _ := bytes.Cut(self.pattern, []byte{'\n'})
			self.put(line, true)
		case 'q':
			if self.hasAhead && self.reader != nil {
				self.reader.giveBack(append(bytes.Clone(self.ahead), self.end))
			}
			self.finish(true)
			return max(0, command.occurrence), true, false
		case 'Q':
			return max(0, command.occurrence), true, false
		case 'z':
			self.pattern = nil
		case 'F':
			fmt.Fprintf(self.out, "%s\n", self.name)
		case 'r':
			name := command.text
			self.after = append(self.after, func() {
				if reader, err := self.call.openInput(ctx, name); err == nil {
					io.Copy(self.out, reader)
					reader.Close()
				}
			})
			self.endLine()
		case 'R':
			reader := self.nameReaders[command.text]
			if reader == nil {
				if opened, err := self.call.openInput(ctx, command.text); err == nil {
					defer opened.Close()
					content, _ := self.call.hold(opened)
					reader = self.call.lines(bytes.NewReader(content), self.end)
					if self.nameReaders == nil {
						self.nameReaders = map[string]*lineReader{}
					}
					self.nameReaders[command.text] = reader
				}
			}
			if reader != nil {
				if line, _, err := reader.next(); err == nil {
					self.after = append(self.after, func() { self.put(line, true) })
				}
			}
		case 'w':
			self.write(ctx, command.text, self.pattern)
		case 'W':
			line, _, _ := bytes.Cut(self.pattern, []byte{'\n'})
			self.write(ctx, command.text, line)
		case 'y':
			self.pattern = []byte(strings.Map(func(c rune) rune {
				if to, ok := command.translation[c]; ok {
					return to
				}
				return c
			}, string(self.pattern)))
		case 's':
			if self.substitute(ctx, command) {
				changed = true
			}
		case 'b':
			at = command.target - 1
		case 't', 'T':
			if changed == (command.name == 't') {
				at = command.target - 1
			}
			changed = false
		}
		if self.call.Settings.HoldByteCount < int64(len(self.pattern)+len(self.hold)) {
			self.err = errHoldLimit
		}
		if self.err != nil {
			return 1, true, false
		}
	}
	self.finish(true)
	return 0, false, false
}

// Something follows this line, so that it has an end though the input's last line had none.
func (self *sedRun) endLine() { self.ended = true }

func (self *sedRun) write(ctx context.Context, name string, text []byte) {
	switch name {
	case "/dev/stdout":
		self.put(text, true)
		return
	case "/dev/stderr":
		fmt.Fprintf(self.call.Stderr, "%s\n", text)
		return
	}
	file := self.nameWriters[name]
	if file == nil {
		opened, err := self.call.Files.Open(ctx, self.call.Path(name), os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
		if err != nil {
			self.err = fmt.Errorf("couldn't open file %s: %s", name, errorText(err))
			return
		}
		if self.nameWriters == nil {
			self.nameWriters = map[string]*sedFile{}
		}
		file = &sedFile{file: opened, writer: bufio.NewWriter(opened)}
		self.nameWriters[name] = file
	}
	file.writer.Write(text)
	file.writer.WriteByte('\n')
}

func (self *sedRun) substitute(ctx context.Context, command *sedCommand) bool {
	pattern := command.pattern
	if pattern == nil {
		pattern = self.last
	}
	if pattern == nil {
		self.err = errors.New("no previous regular expression")
		return false
	}
	self.last = pattern
	most := -1
	if !command.global && command.occurrence == 0 {
		most = 1
	} else if !command.global {
		most = command.occurrence
	}
	places := pattern.FindAllSubmatchIndex(self.pattern, most)
	if len(places) < max(1, command.occurrence) {
		return false
	}
	out, from := make([]byte, 0, len(self.pattern)), 0
	for i, place := range places {
		if i+1 < command.occurrence {
			continue
		}
		out = append(out, self.pattern[from:place[0]]...)
		out = command.put(out, self.pattern, place)
		from = place[1]
	}
	self.pattern = append(out, self.pattern[from:]...)
	if command.print {
		self.put(self.pattern, true)
	}
	if command.text != "" {
		self.write(ctx, command.text, self.pattern)
	}
	return true
}

// Puts in what a match becomes, with the case that \U, \L, \u, \l and \E ask for.
func (self *sedCommand) put(out []byte, text []byte, place []int) []byte {
	turn, once := byte('E'), byte(0)
	for _, part := range self.replacement {
		if part.turn != 0 {
			if part.turn == 'u' || part.turn == 'l' {
				once = part.turn
			} else {
				turn, once = part.turn, 0
			}
			continue
		}
		value := []byte(part.text)
		if 0 <= part.group && 2*part.group < len(place) && 0 <= place[2*part.group] {
			value = text[place[2*part.group]:place[2*part.group+1]]
		}
		switch turn {
		case 'U':
			value = bytes.ToUpper(value)
		case 'L':
			value = bytes.ToLower(value)
		}
		if once != 0 && 0 < len(value) {
			first := []rune(string(value))
			head := string(first[:1])
			if once == 'u' {
				head = strings.ToUpper(head)
			} else {
				head = strings.ToLower(head)
			}
			value, once = []byte(head+string(first[1:])), 0
		}
		out = append(out, value...)
	}
	return out
}

// A line as l writes it, folded at 70 columns.
func visibleLine(line []byte) string {
	const width = 69
	out, column := strings.Builder{}, 0
	for _, c := range line {
		part := string([]byte{c})
		if at := strings.IndexByte("\\\a\b\f\n\r\t\v", c); 0 <= at {
			part = `\` + `\abfnrtv`[at:at+1]
		} else if c < 0x20 || 0x7f <= c {
			part = fmt.Sprintf(`\%03o`, c)
		}
		if width < column+len(part) {
			out.WriteString("\\\n")
			column = 0
		}
		out.WriteString(part)
		column += len(part)
	}
	out.WriteString("$\n")
	return out.String()
}

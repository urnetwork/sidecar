package bash

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Commands that edit a text by a script of their own.
var editCommands = map[string]Command{
	"sed": sed,
}

// An address of sed: a line, every so many lines, the last line or a pattern.
type sedAddress struct {
	line, step int
	last       bool
	// A pattern, which is nil for the last one that was used.
	matches bool
	pattern *regex
	source  string
	// Of a second address: so many lines on, or up to a line that is a multiple.
	counts         bool
	more, multiple int
}

type sedCommand struct {
	from, to *sedAddress
	not      bool
	name     byte
	// The text of a, i, c and e, the label of b, t, T and :, or the file of r, R, w, W and s with w.
	text string
	// Where } of a { is, or a label's place.
	target int

	pattern     *regex
	replacement []sedPart
	// How the pattern, the replacement and y's texts were written.
	source, sourceTo string
	delimiter        string
	occurrence       int
	global           bool
	print            bool
	// The I and M of s.
	folds, lines bool
	// The result is a command, and what that prints takes its place.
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

// Reads a sed script as GNU's does, a character at a time, so that a mistake is said at the same place. Each -e and -f is
// a text of its own, and what one leaves open, a { or a text of a, the next goes on with.
type sedParser struct {
	call *Call
	ctx  context.Context
	text string
	at   int
	// What messages call the text: "-e expression #1", or a file's name.
	name  string
	file  bool
	first bool

	extended, posix, sandbox bool
	// Lines end in a NUL, where ^ and $ are at no newline.
	zero     bool
	quiet    bool
	commands []*sedCommand
	open     []sedOpen
	labels   map[string]int
	// The text of the last a, i or c, which ended with a backslash.
	pending *sedCommand
	// What the caller is told of a mistake beside sed's own words, "" for nothing.
	advice string
}

// A { that isn't closed yet, with what a message says of its place.
type sedOpen struct {
	command int
	place   string
}

// A character, or none at the end of the text.
const sedEnd = -1

func (self *sedParser) next() int {
	if self.at == len(self.text) {
		return sedEnd
	}
	self.at += 1
	return int(self.text[self.at-1])
}

func (self *sedParser) back(c int) {
	if c != sedEnd {
		self.at -= 1
	}
}

func isSedBlank(c int) bool { return c == ' ' || c == '\t' }

func (self *sedParser) nextWord() int {
	c := self.next()
	for isSedBlank(c) {
		c = self.next()
	}
	return c
}

// A mistake at the place that the reading has come to.
func (self *sedParser) fail(format string, values ...any) error {
	text := fmt.Sprintf(format, values...)
	if self.file {
		return fmt.Errorf("file %s line %d: %s", self.name, 1+strings.Count(self.text[:max(0, self.at-1)], "\n"), text)
	}
	return fmt.Errorf("%s, char %d: %s", self.name, self.at, text)
}

func (self *sedParser) number(c int) int {
	value := 0
	for ; '0' <= c && c <= '9'; c = self.next() {
		value = min(value*10+c-'0', math.MaxInt32)
	}
	self.back(c)
	return value
}

// Text up to a delimiter that no backslash guards, and in a pattern no brackets. ok is false where none comes on the line.
func (self *sedParser) until(delimiter int, pattern bool) (text string, ok bool) {
	out := strings.Builder{}
	for {
		c := self.next()
		switch {
		case c == '[' && pattern && c != delimiter:
			out.WriteByte('[')
			if !self.bracket(&out) {
				self.advice = `sed: a [ is never closed. For the character itself, write \[`
				return "", false
			}
			continue
		case c == sedEnd:
			return "", false
		case c == '\n':
			self.back(c)
			return "", false
		case c == delimiter:
			return out.String(), true
		case c == '\\':
			switch c = self.next(); {
			case c == sedEnd:
				return "", false
			case c == 'n' && pattern && c != delimiter:
				c = '\n'
			case c != '\n' && (c != delimiter || !pattern && c == '&'):
				out.WriteByte('\\')
			}
		}
		out.WriteByte(byte(c))
	}
}

// Takes what stands in brackets after the first of them. ok is false where they don't end on the line.
func (self *sedParser) bracket(out *strings.Builder) (ok bool) {
	rest, _, _ := strings.Cut(self.text[self.at:], "\n")
	at := 0
	if strings.HasPrefix(rest, "^") {
		at += 1
	}
	if strings.HasPrefix(rest[at:], "]") {
		at += 1
	}
	for at < len(rest) && rest[at] != ']' {
		if at+1 < len(rest) && rest[at] == '[' && strings.IndexByte(":.=", rest[at+1]) >= 0 {
			if end := strings.Index(rest[at+2:], rest[at+1:at+2]+"]"); 0 <= end {
				at += end + 4
				continue
			}
		}
		at += 1
	}
	if self.at += min(at+1, len(rest)); at == len(rest) {
		return false
	}
	out.WriteString(strings.ReplaceAll(rest[:at+1], `\n`, "\n"))
	return true
}

// The characters that a backslash and a number or a letter stand for: \t, \x41, \d065, \o101 and \cA.
func (self *sedParser) unescape(text string, replacement bool) string {
	if strings.IndexByte(text, '\\') < 0 {
		return text
	}
	out := strings.Builder{}
	for at := 0; at < len(text); at++ {
		if text[at] != '\\' || at+1 == len(text) {
			out.WriteByte(text[at])
			continue
		}
		at += 1
		if plain := strings.IndexByte("afrtv", text[at]); 0 <= plain {
			out.WriteByte("\a\f\r\t\v"[plain])
			continue
		}
		base, most := 0, 0
		switch text[at] {
		case 'c':
			if at+1 < len(text) {
				at += 1
				out.WriteByte(strings.ToUpper(text[at : at+1])[0] ^ 0x40)
				continue
			}
		case 'd':
			base, most = 10, 3
		case 'o':
			base, most = 8, 3
		case 'x':
			base, most = 16, 2
		}
		end := at + 1
		for end < len(text) && end-at-1 < most && strings.Contains("0123456789abcdef"[:base], strings.ToLower(text[end:end+1])) {
			end += 1
		}
		if base == 0 || end == at+1 {
			out.WriteByte('\\')
			out.WriteByte(text[at])
			continue
		}
		value, _ := strconv.ParseUint(text[at+1:end], base, 16)
		if c := byte(value); replacement && (c == '&' || c == '\\') {
			// not the sign that it would be
			out.WriteByte('\\')
			out.WriteByte(c)
		} else {
			out.WriteByte(c)
		}
		at = end - 1
	}
	return out.String()
}

func (self *sedParser) address(c int) (*sedAddress, error) {
	switch {
	case c == '/' || c == '\\':
		if c == '\\' {
			c = self.next()
		}
		text, ok := self.until(c, true)
		if !ok || c == sedEnd {
			return nil, self.fail("unterminated address regex")
		}
		folds, lines, source := false, false, "/"+text+"/"
		for {
			c = self.nextWord()
			if self.posix || c != 'I' && c != 'M' {
				self.back(c)
				break
			}
			folds, lines = folds || c == 'I', lines || c == 'M'
			source += string(rune(c))
		}
		pattern, err := self.compile(text, folds, lines)
		return &sedAddress{matches: true, pattern: pattern, source: source}, err
	case '0' <= c && c <= '9':
		address := &sedAddress{line: self.number(c)}
		if c = self.nextWord(); c != '~' || self.posix {
			self.back(c)
			return address, nil
		}
		address.step = self.number(self.nextWord())
		return address, nil
	case (c == '+' || c == '~') && !self.posix:
		address := &sedAddress{counts: true}
		if value := self.number(self.nextWord()); c == '+' {
			address.more = value
		} else {
			address.multiple = value
		}
		return address, nil
	case c == '$':
		return &sedAddress{last: true}, nil
	}
	return nil, nil
}

// A nil pattern is the empty one: the last that was used.
func (self *sedParser) compile(text string, folds bool, lines bool) (*regex, error) {
	if text == "" {
		return nil, nil
	}
	args := regexArgs{kind: regexSedBasic, ignoreCase: folds, lines: lines && !self.zero, posix: self.posix, bytes: !self.call.unicode(), ctx: self.ctx, settings: self.call.Settings}
	if self.extended {
		args.kind = regexSedExtended
	}
	unescaped := self.unescape(text, false)
	if hasDigitLetter(unescaped) {
		self.call.hint(`\d is no digit in sed: it stood for the letter d here. Write [0-9]`)
	}
	pattern, err := args.compile(unescaped)
	switch {
	case errors.Is(err, errRegexClassPlace):
		return nil, err
	case err != nil:
		return nil, self.fail("%s", err)
	}
	if self.call.hasWholeNumbers() && !self.file {
		if pattern.whole, err = args.wholeNumbers(unescaped, pattern); err != nil {
			return nil, self.fail("%s", err)
		}
	}
	return pattern, nil
}

// Reads one text of the script.
func (self *sedParser) parse() error {
	if self.pending != nil {
		self.readText(self.pending, false)
	}
	for {
		c := self.next()
		for c == ';' || c == '\n' || c == '\r' || c == '\v' || c == '\f' || isSedBlank(c) {
			c = self.next()
		}
		if c == sedEnd {
			return nil
		}
		command := &sedCommand{}
		var err error
		if command.from, err = self.address(c); err != nil {
			return err
		}
		if from := command.from; from != nil {
			if from.counts {
				return self.fail("invalid usage of +N or ~N as first address")
			}
			if c = self.nextWord(); c == ',' {
				if command.to, err = self.address(self.nextWord()); err != nil {
					return err
				}
				if command.to == nil {
					return self.fail("unexpected `,'")
				}
				c = self.nextWord()
			}
			if from.line == 0 && !from.last && !from.matches && from.step == 0 && (command.to == nil || !command.to.matches || self.posix) {
				return self.fail("invalid usage of line address 0")
			}
		}
		if c == '!' {
			command.not = true
			if c = self.nextWord(); c == '!' {
				return self.fail("multiple `!'s")
			}
		}
		if c == sedEnd {
			return self.fail("missing command")
		}
		command.name = byte(c)
		if self.posix && strings.IndexByte("eFvzQTRW", command.name) >= 0 {
			return self.fail("unknown command: `%c'", command.name)
		}
		if self.posix && command.to != nil && strings.IndexByte("ail=r", command.name) >= 0 {
			return self.fail("command only uses one address")
		}
		if err := self.arguments(command); err != nil {
			return err
		}
	}
}

// Leads each jump to its label, once the whole script is there.
func (self *sedParser) finish() error {
	if 0 < len(self.open) {
		return errors.New(self.open[len(self.open)-1].place + ": unmatched `{'")
	}
	for _, command := range self.commands {
		if strings.IndexByte("btT", command.name) >= 0 {
			command.target = len(self.commands)
			if command.text != "" {
				at, ok := self.labels[command.text]
				if !ok {
					return &sedLabelError{label: command.text}
				}
				command.target = at
			}
		}
	}
	return nil
}

type sedLabelError struct {
	label string
}

func (self *sedLabelError) Error() string {
	return fmt.Sprintf("can't find label for jump to `%s'", self.label)
}

func (self *sedParser) label() string {
	out, c := strings.Builder{}, self.nextWord()
	for c != sedEnd && c != ';' && c != '}' && !(c == ' ' || '\t' <= c && c <= '\r') {
		out.WriteByte(byte(c))
		c = self.next()
	}
	self.back(c)
	return out.String()
}

func (self *sedParser) fileName() (string, error) {
	c := self.nextWord()
	self.back(c)
	name, _, _ := strings.Cut(self.text[self.at:], "\n")
	self.at = min(len(self.text), self.at+len(name)+1)
	if name == "" {
		self.at = len(self.text)
		return "", self.fail("missing filename in r/R/w/W commands")
	}
	return name, nil
}

// Reads the text of a, i, c or e, whose lines go on after a backslash.
func (self *sedParser) readText(command *sedCommand, first bool) {
	self.pending = nil
	out := strings.Builder{}
	for {
		c := self.next()
		if c == '\\' {
			if c = self.next(); c == sedEnd {
				// the next text of the script goes on with it
				if self.pending = command; 0 < out.Len() {
					out.WriteByte('\n')
				}
				command.text += self.plainText(out.String())
				return
			}
			out.WriteByte('\\')
			out.WriteByte(byte(c))
			continue
		}
		if c == sedEnd || c == '\n' {
			break
		}
		out.WriteByte(byte(c))
	}
	out.WriteByte('\n')
	command.text += self.plainText(out.String())
}

// Says that a backslash was taken away that was to be part of \n or \t, where the text of a, i or c begins at from. With no
// blank before the backslash and a word after it, a\name is a way to write the text itself.
func (self *sedParser) hintLostBackslash(name byte, from int) {
	if len(self.text) <= from || self.text[from] != 'n' && self.text[from] != 't' || from < 2 {
		return
	}
	isWord := from+1 < len(self.text) && 'a' <= self.text[from+1] && self.text[from+1] <= 'z'
	if letter := self.text[from]; isWord && !isSedBlank(int(self.text[from-2])) {
		return
	} else if letter == 'n' {
		self.call.hint(`The text that sed's %c puts in begins with the letter "n": right after %c, sed takes a backslash away, so \n is no line end there. Leave it out: the text gets a line of its own anyway`, name, name)
	} else {
		self.call.hint(`The text that sed's %c puts in begins with the letter "t": right after %c, sed takes a backslash away. For a tab there write \\t`, name, name)
	}
}

// A text without the backslashes that guard its characters.
func (self *sedParser) plainText(text string) string {
	text = self.unescape(text, true)
	out := strings.Builder{}
	for at := 0; at < len(text); at++ {
		if text[at] == '\\' && at+1 < len(text) {
			if at += 1; text[at] == 'n' {
				out.WriteByte('\n')
				continue
			}
		}
		out.WriteByte(text[at])
	}
	return out.String()
}

func (self *sedParser) arguments(command *sedCommand) error {
	if command.name == '#' {
		if command.from != nil {
			return self.fail("comments don't accept any addresses")
		}
		line, _, _ := strings.Cut(self.text[self.at:], "\n")
		if self.first && self.at == 1 && line == "n" {
			self.quiet = true
		}
		self.at = min(len(self.text), self.at+len(line)+1)
		return nil
	}
	if command.name == 'v' {
		if version := self.label(); version != "" && 0 < compareVersions(version, sedRelease) {
			return self.fail("expected newer version of sed")
		}
		return nil
	}
	self.commands = append(self.commands, command)
	switch command.name {
	case '{':
		place := self.name + ", char 0"
		if self.file {
			place = fmt.Sprintf("file %s line %d", self.name, 1+strings.Count(self.text[:self.at], "\n"))
		}
		self.open = append(self.open, sedOpen{command: len(self.commands) - 1, place: place})
		return nil
	case '}':
		if len(self.open) == 0 {
			return self.fail("unexpected `}'")
		}
		if command.from != nil {
			return self.fail("} doesn't want any addresses")
		}
		self.commands[self.open[len(self.open)-1].command].target = len(self.commands)
		self.open = self.open[:len(self.open)-1]
	case ':':
		if command.from != nil {
			return self.fail(": doesn't want any addresses")
		}
		label := self.label()
		if label == "" {
			return self.fail("\":\" lacks a label")
		}
		self.labels[label], command.text = len(self.commands), label
		return nil
	case 'b', 't', 'T':
		command.text = self.label()
		return nil
	case 'a', 'i', 'c', 'e':
		if command.name == 'e' && self.sandbox {
			return self.fail("e/r/w commands disabled in sandbox mode")
		}
		c := self.nextWord()
		switch {
		case command.name == 'e' && (c == sedEnd || c == '\n'):
			return nil
		case c == sedEnd:
			return self.fail("expected \\ after `a', `c' or `i'")
		case c == '\\':
			// a line of its own begins after it, or the text itself
			at := self.at
			if c = self.nextWord(); c == sedEnd {
				self.pending = command
				return nil
			}
			if c != '\n' {
				for self.back(c); 0 < self.at && isSedBlank(int(self.text[self.at-1])); {
					self.at -= 1
				}
				self.hintLostBackslash(command.name, at)
			}
		default:
			self.back(c)
		}
		self.readText(command, true)
		return nil
	case 'r', 'R', 'w', 'W':
		if self.sandbox {
			return self.fail("e/r/w commands disabled in sandbox mode")
		}
		var err error
		command.text, err = self.fileName()
		return err
	case 's':
		return self.substitution(command)
	case 'y':
		if err := self.translation(command); err != nil {
			return err
		}
	case 'q', 'Q', 'l':
		if command.to != nil && command.name != 'l' {
			return self.fail("command only uses one address")
		}
		command.occurrence = -1
		if c := self.nextWord(); '0' <= c && c <= '9' && !self.posix {
			command.occurrence = self.number(c)
		} else {
			self.back(c)
		}
	case '=', 'd', 'D', 'g', 'G', 'h', 'H', 'n', 'N', 'p', 'P', 'x', 'z', 'F':
	default:
		return self.fail("unknown command: `%c'", command.name)
	}
	c := self.nextWord()
	switch c {
	case '}', '#':
		self.back(c)
	case sedEnd, '\n', ';':
	default:
		return self.fail("extra characters after command")
	}
	return nil
}

func (self *sedParser) translation(command *sedCommand) error {
	delimiter := self.next()
	from, ok := self.until(delimiter, false)
	to := ""
	if ok {
		to, ok = self.until(delimiter, false)
	}
	if !ok {
		return self.fail("unterminated `y' command")
	}
	characters := func(text string) (all []rune, ok bool) {
		text = self.unescape(text, true)
		for at := 0; at < len(text); {
			if text[at] == '\\' && at+1 < len(text) {
				if at += 1; text[at] == 'n' {
					all, at = append(all, '\n'), at+1
					continue
				}
				if text[at] != '\\' && text[at] != '&' && int(text[at]) != delimiter {
					return nil, false
				}
			}
			c, size := regexCharacterAt(text, at, self.call.unicode())
			all, at = append(all, c), at+size
		}
		return all, true
	}
	x, okX := characters(from)
	y, okY := characters(to)
	if len(x) != len(y) || !okX || !okY {
		return self.fail("strings for `y' command are different lengths")
	}
	command.translation, command.source, command.sourceTo = map[rune]rune{}, from, to
	for i, c := range x {
		if _, ok := command.translation[c]; !ok {
			command.translation[c] = y[i]
		}
	}
	return nil
}

// Advises on a replacement that has markCount of its three marks.
func (self *sedParser) adviseMarks(delimiter int, markCount int) {
	if self.advice != "" {
		return
	}
	mark, missing := "|", "nothing follows the s"
	if ' ' < delimiter && delimiter < 0x7f {
		mark = string(rune(delimiter))
		missing = "the second and the last " + mark + " are missing"
		if markCount == 2 {
			missing = "the last " + mark + " is missing"
		}
	}
	form := "s" + mark + "old" + mark + "new" + mark
	if self.at < len(self.text) {
		missing += " before the line ends"
		form += `, with \n for a line break`
	}
	self.advice = "sed: " + missing + ". The form is " + form
}

func (self *sedParser) substitution(command *sedCommand) error {
	delimiter := self.next()
	pattern, ok := self.until(delimiter, true)
	replacement, markCount := "", 1
	if ok {
		markCount = 2
		replacement, ok = self.until(delimiter, false)
	}
	if !ok {
		self.adviseMarks(delimiter, markCount)
		return self.fail("unterminated `s' command")
	}
	folds, lines, counted := false, false, false
flags:
	for {
		switch c := self.next(); {
		case isSedBlank(c):
		case c == 'i' && !self.posix, c == 'I' && !self.posix:
			folds = true
		case c == 'm' && !self.posix, c == 'M' && !self.posix:
			lines = true
		case c == 'e' && !self.posix:
			if self.sandbox {
				return self.fail("e/r/w commands disabled in sandbox mode")
			}
			command.runs = true
		case c == 'p':
			if command.print {
				return self.fail("multiple `p' options to `s' command")
			}
			command.print = true
		case c == 'g':
			if command.global {
				return self.fail("multiple `g' options to `s' command")
			}
			command.global = true
		case c == 'w':
			if self.sandbox {
				return self.fail("e/r/w commands disabled in sandbox mode")
			}
			var err error
			if command.text, err = self.fileName(); err != nil {
				return err
			}
			break flags
		case '0' <= c && c <= '9':
			if counted {
				return self.fail("multiple number options to `s' command")
			}
			if command.occurrence, counted = self.number(c), true; command.occurrence == 0 {
				return self.fail("number option to `s' command may not be zero")
			}
		case c == '}' || c == '#':
			self.back(c)
			break flags
		case c == sedEnd || c == '\n' || c == ';':
			break flags
		case c == '\r' && strings.HasPrefix(self.text[self.at:], "\n"):
			self.at += 1
			break flags
		default:
			return self.fail("unknown option to `s'")
		}
	}
	command.source, command.sourceTo, command.folds, command.lines, command.delimiter = pattern, replacement, folds, lines, string([]byte{byte(delimiter)})
	var err error
	if command.pattern, err = self.compile(pattern, folds, lines); err != nil {
		return err
	}
	groups := 9
	if command.pattern != nil {
		groups = command.pattern.NumSubexp()
	}
	command.replacement = sedParts(self.unescape(replacement, true), !self.posix)
	for _, part := range command.replacement {
		if groups < part.group {
			return self.fail("invalid reference \\%d on `s' command's RHS", part.group)
		}
	}
	return nil
}

// The parts of what s puts in.
func sedParts(replacement string, turns bool) []sedPart {
	parts, literal := []sedPart{}, strings.Builder{}
	add := func(part sedPart) {
		if 0 < literal.Len() {
			parts = append(parts, sedPart{text: literal.String(), group: -1})
			literal.Reset()
		}
		parts = append(parts, part)
	}
	for at := 0; at < len(replacement); at++ {
		c := replacement[at]
		switch {
		case c == '&':
			add(sedPart{group: 0})
		case c != '\\' || at+1 == len(replacement):
			literal.WriteByte(c)
		default:
			at += 1
			switch c := replacement[at]; {
			case '0' <= c && c <= '9':
				add(sedPart{group: int(c - '0')})
			case turns && strings.IndexByte("ULEul", c) >= 0:
				add(sedPart{group: -1, turn: c})
			case c == 'n':
				literal.WriteByte('\n')
			default:
				literal.WriteByte(c)
			}
		}
	}
	if 0 < literal.Len() {
		parts = append(parts, sedPart{text: literal.String(), group: -1})
	}
	return parts
}

const sedRelease = "4.9"

const sedUsage = `Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...

  -n, --quiet, --silent
                 suppress automatic printing of pattern space
      --debug
                 annotate program execution
  -e script, --expression=script
                 add the script to the commands to be executed
  -f script-file, --file=script-file
                 add the contents of script-file to the commands to be executed
  --follow-symlinks
                 follow symlinks when processing in place
  -i[SUFFIX], --in-place[=SUFFIX]
                 edit files in place (makes backup if SUFFIX supplied)
  -l N, --line-length=N
                 specify the desired line-wrap length for the ` + "`" + `l' command
  --posix
                 disable all GNU extensions.
  -E, -r, --regexp-extended
                 use extended regular expressions in the script
                 (for portability use POSIX -E).
  -s, --separate
                 consider files as separate rather than as a single,
                 continuous long stream.
      --sandbox
                 operate in sandbox mode (disable e/r/w commands).
  -u, --unbuffered
                 load minimal amounts of data from the input files and flush
                 the output buffers more often
  -z, --null-data
                 separate lines by NUL characters
      --help     display this help and exit
      --version  output version information and exit

If no -e, --expression, -f, or --file option is given, then the first
non-option argument is taken as the sed script to interpret.  All
remaining arguments are names of input files; if no input files are
specified, then the standard input is read.

GNU sed home page: <https://www.gnu.org/software/sed/>.
General help using GNU software: <https://www.gnu.org/gethelp/>.
`

var sedOptions = optionSpec{short: "bnrEe:f:i::sul:z", long: map[string]string{"binary": "b", "quiet": "n", "silent": "n", "regexp-extended": "E", "expression=": "e", "file=": "f",
	"in-place?": "i", "separate": "s", "unbuffered": "u", "line-length=": "l", "null-data": "z", "zero-terminated": "z", "posix": "posix", "sandbox": "sandbox", "debug": "debug", "follow-symlinks": "links",
	"help": "help", "version": "version"}}

// The suffix of -i. A Mac's sed takes the word after -i for it. For GNU's, which this is, that word is a file or the script,
// unless it is joined to -i. Where GNU's could only fail it is taken as a Mac's, and goes from the operands: an empty name
// beside other files; and in the script's place an empty word, or one that is no script, before a word that is one and that no
// file is called.
func (self *options) sedSuffix(ctx context.Context, call *Call) string {
	suffix := self.value("i", "")
	at := slices.IndexFunc(self.given, func(given option) bool { return given.name == "i" })
	if suffix != "" || at < 0 || self.given[at].joined {
		return suffix
	}
	next := self.given[at].word + 1
	before, err := parseOptions(call.Args[:next], sedOptions)
	if err != nil || len(call.Args) == next {
		return ""
	}
	place := len(before.operands)
	if len(self.operands) <= place || self.operands[place] != call.Args[next] {
		// an option comes next, or --
		return ""
	}
	word, files := self.operands[place], len(self.operands)
	hasScript := self.has("e", "f")
	if !hasScript {
		files -= 1
	}
	if hasScript || 0 < place {
		if word != "" || files < 2 {
			return ""
		}
	} else {
		if files < 2 || strings.ContainsAny(word, "/ \t\n") || word != "" && self.isSedScript(ctx, call, word) || !self.isSedScript(ctx, call, self.operands[1]) {
			return ""
		}
		if _, err := call.Files.Stat(ctx, call.Path(self.operands[1])); err == nil {
			return ""
		}
	}
	self.operands = slices.Delete(slices.Clone(self.operands), place, place+1)
	return word
}

// Whether text is a whole script by itself.
func (self *options) isSedScript(ctx context.Context, call *Call, text string) bool {
	parser := newSedParser(ctx, call, self)
	parser.first, parser.text = true, text
	return parser.parse() == nil && parser.finish() == nil
}

func newSedParser(ctx context.Context, call *Call, parsed *options) *sedParser {
	return &sedParser{call: call, ctx: ctx, extended: parsed.has("E", "r"), posix: parsed.has("posix"), sandbox: parsed.has("sandbox"), zero: parsed.has("z"), quiet: parsed.has("n"), labels: map[string]int{}}
}

func sed(ctx context.Context, call *Call) int {
	parsed, err := parseOptions(call.Args, sedOptions)
	if err != nil {
		if call.Fail("%s", err); !strings.Contains(err.Error(), "isn't supported") {
			fmt.Fprint(call.Stderr, sedUsage)
		}
		return 1
	}
	if parsed.has("help") {
		return call.print("%s", sedUsage)
	}
	if parsed.has("version") {
		return call.about(parsed, sedOptions, "", sedRelease)
	}
	suffix := parsed.sedSuffix(ctx, call)
	files := parsed.operands
	scripts := slices.DeleteFunc(slices.Clone(parsed.given), func(given option) bool { return given.name != "e" && given.name != "f" })
	if len(scripts) == 0 {
		if len(files) == 0 {
			fmt.Fprint(call.Stderr, sedUsage)
			return 1
		}
		scripts, files = []option{{name: "e", value: files[0]}}, files[1:]
	}
	width := 70
	if parsed.has("l") {
		digits := parsed.value("l", "")
		width, _ = strconv.Atoi(digits[:len(digits)-len(strings.TrimLeft(digits, "0123456789"))])
	}
	parser := newSedParser(ctx, call, parsed)
	expressions := 0
	for i, given := range scripts {
		parser.at, parser.first, parser.file, parser.text = 0, i == 0, given.name == "f", given.value
		if parser.file {
			content, err := call.scriptFile(ctx, given.value)
			if err != nil {
				call.Fail("couldn't open file %s: %s", given.value, errorText(err))
				return 4
			}
			parser.name, parser.text = given.value, content
		} else {
			expressions += 1
			parser.name = "-e expression #" + strconv.Itoa(expressions)
		}
		if err := parser.parse(); err != nil {
			call.Fail("%s", err)
			if parser.advice != "" {
				call.say("%s", parser.advice)
			}
			return 1
		}
	}
	if err := parser.finish(); err != nil {
		if call.Fail("%s", err); errors.As(err, new(*sedLabelError)) {
			return 4
		}
		return 1
	}
	if parsed.has("i") && len(files) == 0 {
		call.Fail("no input files")
		return 4
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	run := &sedRun{call: call, commands: parser.commands, quiet: parser.quiet, posix: parser.posix, extended: parser.extended, width: width, end: '\n', inputs: files, separate: parsed.has("s", "i"),
		inPlace: parsed.has("i"), suffix: suffix, nameOutputs: map[string]*sedOutput{}}
	if parsed.has("z") {
		run.end = 0
	}
	run.stdout = &sedOutput{writer: bufio.NewWriterSize(call.Stdout, call.Settings.CopyByteCount), end: run.end}
	run.out = run.stdout
	if parsed.has("debug") {
		run.traces = true
		run.stdout.text("SED PROGRAM:\n")
		depth := 1
		for _, command := range run.commands {
			if command.name == '}' {
				depth -= 1
			}
			run.stdout.text(strings.Repeat("  ", depth) + command.String() + "\n")
			if command.name == '{' {
				depth += 1
			}
		}
	}
	run.header = run.countedHeader()
	defer run.header.tell()
	return run.run(ctx)
}

func (self *sedAddress) String() string {
	switch {
	case self.matches:
		return self.source
	case self.last:
		return "$"
	case self.counts && self.multiple != 0:
		return "~" + strconv.Itoa(self.multiple)
	case self.counts:
		return "+" + strconv.Itoa(self.more)
	case 0 < self.step:
		return strconv.Itoa(self.line) + "~" + strconv.Itoa(self.step)
	}
	return strconv.Itoa(self.line)
}

// The command as --debug writes it.
func (self *sedCommand) String() string {
	out := strings.Builder{}
	if self.from != nil {
		if out.WriteString(self.from.String()); self.to != nil {
			out.WriteString("," + self.to.String())
		}
	}
	if self.not {
		out.WriteByte('!')
	}
	if 0 < out.Len() {
		out.WriteByte(' ')
	}
	out.WriteByte(self.name)
	switch self.name {
	case 'a', 'i', 'c':
		out.WriteString("\\" + self.text)
	case ':':
		out.WriteString(self.text)
	case 'b', 't', 'T', 'r', 'R', 'w', 'W', 'e':
		if self.text != "" {
			out.WriteString(" " + self.text)
		}
	case 'q', 'Q', 'l':
		if 0 <= self.occurrence {
			out.WriteString(" " + strconv.Itoa(self.occurrence))
		}
	case 'y':
		out.WriteString("/" + self.source + "/" + self.sourceTo + "/")
	case 's':
		out.WriteString("/" + strings.ReplaceAll(self.source, `\`, `\\`) + "/" + self.sourceTo + "/")
		for _, flag := range []struct {
			set  bool
			text string
		}{{set: self.folds, text: "i"}, {set: self.lines, text: "m"}, {set: self.global, text: "g"}, {set: self.print, text: "p"}, {set: self.runs, text: "e"},
			{set: 0 < self.occurrence, text: strconv.Itoa(self.occurrence)}, {set: self.text != "", text: "w" + self.text}} {
			if flag.set {
				out.WriteString(flag.text)
			}
		}
	}
	return out.String()
}

// Writes a step of --debug.
func (self *sedRun) trace(format string, values ...any) {
	if self.traces {
		self.out.text(fmt.Sprintf(format+"\n", values...))
	}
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

// Where sed writes to. A last line that had no end gets one only when something follows it.
type sedOutput struct {
	writer *bufio.Writer
	end    byte
	open   bool
	file   File
}

func (self *sedOutput) text(text string) {
	if self.open {
		self.writer.WriteByte(self.end)
		self.open = false
	}
	self.writer.WriteString(text)
}

func (self *sedOutput) line(line sedLine) {
	self.text(string(line.text))
	if self.open = !line.ended; line.ended {
		self.writer.WriteByte(self.end)
	}
}

// A line, a pattern space or a hold space, with whether its input had an end after it.
type sedLine struct {
	text  []byte
	ended bool
}

func (self sedLine) clone() sedLine { return sedLine{text: bytes.Clone(self.text), ended: self.ended} }

// One run of a sed script over its input.
type sedRun struct {
	call     *Call
	commands []*sedCommand
	quiet    bool
	posix    bool
	extended bool
	// How long l's lines are.
	width int
	// It writes each of its steps.
	traces bool
	end    byte

	out, stdout *sedOutput
	// Files that w writes and R reads, by their names.
	nameOutputs map[string]*sedOutput
	nameReaders map[string]*lineReader

	// Each file has its own lines, and with inPlace its result takes its place.
	separate, inPlace bool
	suffix            string
	held              *heldWriter
	// The sum of what a file held, for a watch that is told of one that stays as it was.
	given hash.Hash

	inputs []string
	// The header that a count of lines doesn't leave out, nil for commands that count none (counted_header.go).
	header *countedHeader
	name   string
	reader *lineReader
	closer io.Closer
	// The line after this one, where there is one.
	ahead    *sedLine
	nextName string
	number   int
	status   int

	pattern, hold sedLine
	after         []func()
	last          *regex
	err           error
}

// Opens the next input that can be read. ok is false after the last.
func (self *sedRun) openNext(ctx context.Context) (ok bool) {
	for 0 < len(self.inputs) && ctx.Err() == nil && self.err == nil {
		name := self.inputs[0]
		self.inputs = self.inputs[1:]
		if name != "-" || self.inPlace {
			info, err := self.call.Files.Stat(ctx, self.call.Path(name))
			if name == "" {
				err = fs.ErrNotExist
			}
			if strings.HasPrefix(name, deviceFolder+"/") {
				err = nil
			}
			if err == nil && info != nil && info.IsDir() {
				if err = self.call.folderError(ctx, name); err == ErrIsDirectory {
					err = nil
					if !self.inPlace {
						self.err = &sedFailure{text: fmt.Sprintf("read error on %s: Is a directory", name)}
						return false
					}
				}
			}
			if err != nil {
				self.fail(2, "can't read %s: %s", name, errorText(err))
				continue
			}
			if self.inPlace && (info == nil || !info.Mode().IsRegular()) {
				self.fail(4, "couldn't edit %s: not a regular file", name)
				continue
			}
		}
		reader, err := self.call.openInput(ctx, name)
		if err != nil {
			self.fail(2, "can't read %s: %s", name, errorText(err))
			continue
		}
		self.reader, self.closer, self.nextName = self.call.lines(self.header.reader(name, reader), self.end), reader, name
		return true
	}
	return false
}

func (self *sedRun) fail(status int, format string, values ...any) {
	self.stdout.writer.Flush()
	self.call.Fail(format, values...)
	self.status = max(self.status, status)
}

// A failure that ends sed with the status of its own trouble.
type sedFailure struct {
	text string
}

func (self *sedFailure) Error() string { return self.text }

// Reads the line after this one, from the next file where it may.
func (self *sedRun) read(ctx context.Context) {
	for self.ahead == nil && self.err == nil && ctx.Err() == nil {
		if self.reader == nil {
			if self.separate && self.name != "" || !self.openNext(ctx) {
				return
			}
			if self.separate {
				// what is read from here on is another file's
				self.begin()
			}
		}
		line, ended, err := self.reader.next()
		if err == nil {
			self.ahead = &sedLine{text: line, ended: ended}
			if self.given != nil {
				self.given.Write(line)
				if ended {
					self.given.Write([]byte{self.end})
				}
			}
			return
		}
		switch {
		case err == io.EOF:
		case errors.Is(err, errLineLimit):
			self.err = err
		default:
			name := self.nextName
			if name == "-" {
				name = "stdin"
			}
			self.err = &sedFailure{text: fmt.Sprintf("read error on %s: %s", name, errorText(err))}
		}
		self.closer.Close()
		self.reader = nil
	}
}

// Begins with a file of its own lines.
func (self *sedRun) begin() {
	self.name, self.number, self.hold = self.nextName, 0, sedLine{ended: true}
	if self.inPlace {
		self.held = &heldWriter{left: self.call.Settings.HoldByteCount}
		self.out = &sedOutput{writer: bufio.NewWriter(self.held), end: self.end}
		if self.call.shell != nil && self.call.shell.watch != nil {
			self.given = sha256.New()
		}
	}
}

// The commands as they were given where they only replace, on every line, or take out what a pattern fits, "" for others.
func (self *sedRun) replacements() string {
	given := []string{}
	for _, command := range self.commands {
		if deletion := command.deletion(); deletion != "" {
			given = append(given, deletion)
			continue
		}
		if command.name != 's' || command.from != nil {
			return ""
		}
		flags := ""
		if command.folds {
			flags += "I"
		}
		if command.global {
			flags += "g"
		}
		if 1 < command.occurrence {
			flags += strconv.Itoa(command.occurrence)
		}
		given = append(given, "s/"+command.source+"/"+command.sourceTo+"/"+flags)
	}
	return strings.Join(given, "; ")
}

// What the script looks for, as it was given.
func (self *sedRun) patterns() []string {
	given := []string{}
	add := func(pattern string) {
		if pattern != "" && !slices.Contains(given, pattern) {
			given = append(given, pattern)
		}
	}
	for _, command := range self.commands {
		for _, address := range []*sedAddress{command.from, command.to} {
			if address != nil && address.matches {
				source := strings.TrimRight(address.source, "IM")
				add(source[1 : len(source)-1])
			}
		}
		if command.name == 's' {
			add(command.source)
		}
	}
	return given
}

// Ends a file of its own lines: its result takes its place once the whole of it is there.
func (self *sedRun) finishFile(ctx context.Context) {
	name := self.name
	if self.name = ""; !self.inPlace || self.held == nil {
		return
	}
	self.out.writer.Flush()
	held := self.held
	if self.out, self.held = self.stdout, nil; held.over {
		self.fail(4, "%s: %s", name, errHoldLimit)
		return
	}
	if self.suffix != "" {
		backup := name + self.suffix
		if strings.Contains(self.suffix, "*") {
			backup = strings.ReplaceAll(self.suffix, "*", path.Base(name))
		} else if strings.Contains(self.suffix, "/") {
			backup = self.suffix
		}
		if !strings.Contains(backup, "/") {
			backup = joinName(path.Dir(name), backup)
		}
		if err := self.call.copyContent(ctx, name, backup); err != nil {
			self.fail(4, "cannot rename %s: %s", name, errorText(err))
			self.err = errSedEnded
			return
		}
	}
	file, err := self.call.Files.Open(ctx, self.call.Path(name), writeNew)
	if err == nil {
		_, err = file.Write(held.content)
		err = errors.Join(err, file.Close())
	}
	if err != nil {
		self.fail(4, "couldn't write %s: %s", name, errorText(err))
	} else if sum := sha256.Sum256(held.content); self.given != nil && bytes.Equal(sum[:], self.given.Sum(nil)) {
		self.call.shell.watch.Unchanged(self.call.Path(name), self.replacements(), self.patterns())
	}
}

// sed ends, and has said why.
var errSedEnded = errors.New("sed ended")

// The next line, as the pattern space or beside it.
func (self *sedRun) next(ctx context.Context) (line sedLine, ok bool) {
	self.read(ctx)
	if self.ahead == nil {
		return sedLine{}, false
	}
	line, self.ahead = *self.ahead, nil
	if self.name == "" || !self.separate {
		self.name = self.nextName
	}
	self.number += 1
	return line, true
}

// Whether this is the last line, for which the next one is read.
func (self *sedRun) isLast(ctx context.Context) bool {
	self.read(ctx)
	return self.ahead == nil
}

// The pattern of a command, where the empty one is the last that was used.
func (self *sedRun) patternOf(pattern *regex) *regex {
	if pattern == nil {
		pattern = self.last
	}
	if pattern == nil {
		self.err = &sedUsageError{text: "-e expression #1, char 0: no previous regular expression"}
		return nil
	}
	self.last = pattern
	return pattern
}

// A mistake of the script that shows only as it runs.
type sedUsageError struct {
	text string
}

func (self *sedUsageError) Error() string { return self.text }

func (self *sedRun) matches(ctx context.Context, address *sedAddress) bool {
	switch {
	case address.last:
		return self.isLast(ctx)
	case address.matches:
		pattern := self.patternOf(address.pattern)
		return pattern != nil && pattern.Match(self.pattern.text)
	case 0 < address.step:
		return address.line <= self.number && (self.number-address.line)%address.step == 0
	}
	return self.number == address.line
}

func (self *sedRun) selects(ctx context.Context, command *sedCommand) bool {
	if command.from == nil {
		return true
	}
	if command.to == nil {
		return self.matches(ctx, command.from)
	}
	to := command.to
	if command.inside {
		switch {
		case to.last:
			command.inside = !self.isLast(ctx)
		case to.matches:
			command.inside = !self.matches(ctx, to)
		case command.until <= self.number:
			command.inside = false
			// a line that is past already ends the range before this one
			return self.number == command.until || self.matches(ctx, command.from) && self.startRange(ctx, command)
		}
		return true
	}
	// 0,/pattern/ may end on the first line
	if from := command.from; from.line == 0 && !from.last && !from.matches && from.step == 0 {
		if self.number == 1 {
			command.inside = !self.matches(ctx, to)
			return true
		}
		return false
	}
	return self.matches(ctx, command.from) && self.startRange(ctx, command)
}

// Begins a range at this line, which is in it.
func (self *sedRun) startRange(ctx context.Context, command *sedCommand) bool {
	switch to := command.to; {
	case to.last:
		command.inside = !self.isLast(ctx)
	case to.matches:
		command.inside = true
	default:
		command.until = to.line
		if to.counts {
			command.until = self.number + to.more
		}
		if 0 < to.multiple {
			// one that is there already ends at the next
			command.until = (self.number/to.multiple + 1) * to.multiple
		}
		command.inside = self.number < command.until
	}
	return true
}

func (self *sedRun) run(ctx context.Context) (status int) {
	defer func() {
		self.stdout.writer.Flush()
		if self.reader != nil {
			self.closer.Close()
		}
		for name, output := range self.nameOutputs {
			if output.file == nil {
				output.writer.Flush()
				continue
			}
			if err := errors.Join(output.writer.Flush(), output.file.Close()); err != nil {
				self.call.Fail("couldn't write %s: %s", name, errorText(err))
				status = 4
			}
		}
	}()
	self.hold.ended = true
	for _, command := range self.commands {
		if (strings.IndexByte("wW", command.name) >= 0 || command.name == 's' && command.text != "") && self.output(ctx, command.text) == nil {
			return 4
		}
	}
	kept, done := false, false
	for ctx.Err() == nil && !done && self.err == nil {
		if !kept {
			line, ok := self.next(ctx)
			if !ok {
				if !self.separate || self.name == "" {
					break
				}
				self.finishFile(ctx)
				if len(self.inputs) == 0 {
					break
				}
				continue
			}
			self.pattern = line
			self.trace("INPUT:   '%s' line %d", self.name, self.number)
		}
		self.trace("PATTERN: %s", self.pattern.text)
		var code int
		code, done, kept = self.cycle(ctx)
		if done && self.err == nil {
			self.status = max(self.status, code)
			if self.separate && ctx.Err() == nil {
				self.finishFile(ctx)
			}
		}
		if err := self.stdout.writer.Flush(); err != nil {
			return self.status
		}
	}
	failure, usage := (*sedFailure)(nil), (*sedUsageError)(nil)
	switch {
	case self.err == nil || self.err == errSedEnded:
	case errors.As(self.err, &failure):
		self.fail(4, "%s", self.err)
	case errors.As(self.err, &usage):
		self.fail(1, "%s", self.err)
	default:
		self.fail(1, "%s", errorText(self.err))
	}
	return self.status
}

// The end of a cycle: the pattern space, then what a and r put after it.
func (self *sedRun) finish(prints bool) {
	self.trace("END-OF-CYCLE:")
	if prints && !self.quiet {
		self.out.line(self.pattern)
	}
	for _, after := range self.after {
		after()
	}
	self.after = nil
}

// Runs a command line for e, and answers what it prints.
func (self *sedRun) command(ctx context.Context, line string) []byte {
	self.stdout.writer.Flush()
	held := &heldWriter{left: self.call.Settings.HoldByteCount}
	inner := *self.call
	inner.Stdout = held
	inner.runText(ctx, "sh", line, nil)
	if held.over {
		self.err = errHoldLimit
	}
	return held.content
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
		self.trace("COMMAND: %s", command)
		if command.name == '}' || command.name == ':' {
			continue
		}
		chosen := self.selects(ctx, command) != command.not
		if self.err != nil {
			return 1, true, false
		}
		if !chosen {
			if command.name == '{' {
				// to its }
				at = command.target - 2
			}
			continue
		}
		switch command.name {
		case '{':
		case '=':
			self.out.text(strconv.Itoa(self.number) + string(self.end))
		case 'a':
			self.after = append(self.after, func() { self.out.text(command.text) })
		case 'i':
			if command.text != "" {
				self.out.text(strings.TrimSuffix(command.text, "\n") + string(self.end))
			}
		case 'c':
			if command.to == nil || !command.inside {
				self.out.text(command.text)
			}
			self.finish(false)
			return 0, false, false
		case 'd':
			self.finish(false)
			return 0, false, false
		case 'D':
			line := bytes.IndexByte(self.pattern.text, self.end)
			if line < 0 {
				self.finish(false)
				return 0, false, false
			}
			self.pattern.text = self.pattern.text[line+1:]
			self.finish(false)
			return 0, false, true
		case 'e':
			if command.text != "" {
				self.out.text(string(self.command(ctx, command.text)))
				break
			}
			output := self.command(ctx, string(self.pattern.text))
			self.pattern.text = bytes.TrimSuffix(output, []byte{self.end})
		case 'g':
			self.pattern = self.hold.clone()
		case 'G':
			self.pattern = sedLine{text: slices.Concat(self.pattern.text, []byte{self.end}, self.hold.text), ended: self.hold.ended}
		case 'h':
			self.hold = self.pattern.clone()
		case 'H':
			self.hold.text = append(append(self.hold.text, self.end), self.pattern.text...)
			self.hold.ended = self.pattern.ended
		case 'x':
			self.pattern, self.hold = self.hold, self.pattern
		case 'l':
			width := self.width
			if 0 <= command.occurrence {
				width = command.occurrence
			}
			self.out.text(visibleLine(self.pattern.text, width) + string(self.end))
		case 'n', 'N':
			if self.isLast(ctx) {
				// GNU's prints the pattern space and ends, which POSIX's N doesn't
				self.finish(command.name == 'n' || !self.posix)
				return 0, !self.moreFiles(), false
			}
			if command.name == 'n' {
				self.finish(true)
				self.pattern, _ = self.next(ctx)
				break
			}
			self.finish(false)
			line, _ := self.next(ctx)
			self.pattern = sedLine{text: slices.Concat(self.pattern.text, []byte{self.end}, line.text), ended: line.ended}
		case 'p':
			self.out.line(self.pattern)
		case 'P':
			line, _, more := bytes.Cut(self.pattern.text, []byte{self.end})
			self.out.line(sedLine{text: line, ended: more || self.pattern.ended})
		case 'q':
			if self.ahead != nil && self.reader != nil {
				left := self.ahead.text
				if self.ahead.ended {
					left = append(bytes.Clone(left), self.end)
				}
				self.reader.giveBack(left)
			}
			self.finish(true)
			return max(0, command.occurrence), true, false
		case 'Q':
			return max(0, command.occurrence), true, false
		case 'z':
			self.pattern.text = nil
		case 'F':
			self.out.text(self.name + string(self.end))
		case 'r':
			self.after = append(self.after, func() {
				if reader, err := self.call.openInput(ctx, command.text); err == nil {
					self.out.text("")
					_, _ = io.Copy(self.out.writer, reader)
					reader.Close()
				}
			})
		case 'R':
			reader := self.nameReaders[command.text]
			if reader == nil {
				if opened, err := self.call.openInput(ctx, command.text); err == nil {
					content, _ := self.call.hold(opened)
					opened.Close()
					reader = self.call.lines(bytes.NewReader(content), self.end)
					if self.nameReaders == nil {
						self.nameReaders = map[string]*lineReader{}
					}
					self.nameReaders[command.text] = reader
				}
			}
			if reader != nil {
				if line, ended, err := reader.next(); err == nil {
					if ended {
						line = append(line, self.end)
					}
					self.after = append(self.after, func() { self.out.text(string(line)) })
				}
			}
		case 'w':
			self.output(ctx, command.text).line(self.pattern)
		case 'W':
			line, _, more := bytes.Cut(self.pattern.text, []byte{self.end})
			self.output(ctx, command.text).line(sedLine{text: line, ended: more || self.pattern.ended})
		case 'y':
			self.translate(command)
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
		if self.call.Settings.HoldByteCount < int64(len(self.pattern.text)+len(self.hold.text)) {
			self.err = errHoldLimit
		}
		if self.err != nil {
			return 1, true, false
		}
	}
	self.finish(true)
	return 0, false, false
}

// Whether a file of its own lines follows this one.
func (self *sedRun) moreFiles() bool { return self.separate && 0 < len(self.inputs) }

func (self *sedRun) translate(command *sedCommand) {
	out := make([]byte, 0, len(self.pattern.text))
	text, unicode := string(self.pattern.text), self.call.unicode()
	for at := 0; at < len(text); {
		c, size := regexCharacterAt(text, at, unicode)
		to, ok := command.translation[c]
		switch {
		case !ok || c < 0:
			out = append(out, text[at:at+size]...)
		case unicode:
			out = utf8.AppendRune(out, to)
		default:
			out = append(out, byte(to))
		}
		at += size
	}
	self.pattern.text = out
}

// The file that w writes to, nil where it can't be opened, which is said.
func (self *sedRun) output(ctx context.Context, name string) *sedOutput {
	switch name {
	case "/dev/stdout":
		return self.stdout
	}
	output := self.nameOutputs[name]
	if output == nil && name == "/dev/stderr" {
		output = &sedOutput{writer: bufio.NewWriter(self.call.Stderr), end: self.end}
		self.nameOutputs[name] = output
	}
	if output == nil {
		file, err := self.call.Files.Open(ctx, self.call.Path(name), writeNew)
		if err != nil {
			self.call.Fail("couldn't open file %s: %s", name, errorText(err))
			return nil
		}
		output = &sedOutput{writer: bufio.NewWriter(file), end: self.end, file: file}
		self.nameOutputs[name] = output
	}
	return output
}

func (self *sedRun) substitute(ctx context.Context, command *sedCommand) bool {
	pattern := self.patternOf(command.pattern)
	if pattern == nil {
		return false
	}
	most := -1
	if !command.global {
		most = max(1, command.occurrence)
	}
	places, left := self.numberPlaces(pattern, most)
	self.tellLeft(command, pattern, left)
	if len(places) < max(1, command.occurrence) {
		return false
	}
	out, from := make([]byte, 0, len(self.pattern.text)), 0
	for i, place := range places {
		if i+1 < command.occurrence {
			continue
		}
		if self.inPlace && self.call.shell != nil && self.call.shell.watch != nil {
			self.call.shell.watch.Replaced(self.call.Path(self.name), self.number, self.pattern.text, place[0], place[1])
		}
		out = append(out, self.pattern.text[from:place[0]]...)
		out = command.put(out, self.pattern.text, place, self.call.unicode())
		from = place[1]
	}
	self.pattern.text = append(out, self.pattern.text[from:]...)
	if command.runs {
		self.pattern.text = bytes.TrimSuffix(self.command(ctx, string(self.pattern.text)), []byte{self.end})
	}
	if command.print {
		self.out.line(self.pattern)
	}
	if command.text != "" {
		self.output(ctx, command.text).line(self.pattern)
	}
	return true
}

// Puts in what a match becomes, with the case that \U, \L, \u, \l and \E ask for.
func (self *sedCommand) put(out []byte, text []byte, place []int, unicode bool) []byte {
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
		if turn != 'E' {
			value = turnCase(value, turn == 'U', unicode)
		}
		if once != 0 && 0 < len(value) {
			_, size := regexCharacterAt(string(value[:min(len(value), utf8.UTFMax)]), 0, unicode)
			value, once = slices.Concat(turnCase(value[:size], once == 'u', unicode), value[size:]), 0
		}
		out = append(out, value...)
	}
	return out
}

// A text in upper or lower case. Without Unicode only ASCII's letters have one.
func turnCase(text []byte, upper bool, unicode bool) []byte {
	if unicode && utf8.Valid(text) {
		if upper {
			return bytes.ToUpper(text)
		}
		return bytes.ToLower(text)
	}
	out := bytes.Clone(text)
	for i, c := range out {
		switch {
		case upper && 'a' <= c && c <= 'z':
			out[i] = c - 'a' + 'A'
		case !upper && 'A' <= c && c <= 'Z':
			out[i] = c - 'A' + 'a'
		}
	}
	return out
}

// A line as l writes it, folded at so many columns, none for 0.
func visibleLine(line []byte, width int) string {
	out, column := strings.Builder{}, 0
	for _, c := range line {
		part := string([]byte{c})
		if at := strings.IndexByte("\\\a\b\f\n\r\t\v", c); 0 <= at {
			part = `\` + `\abfnrtv`[at:at+1]
		} else if c < 0x20 || 0x7f <= c {
			part = fmt.Sprintf(`\%03o`, c)
		}
		if 0 < width && width-1 < column+len(part) {
			out.WriteString("\\\n")
			column = 0
		}
		out.WriteString(part)
		column += len(part)
	}
	out.WriteByte('$')
	return out.String()
}

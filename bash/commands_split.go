package bash

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// The letters that the names of split's parts end with.
const (
	partLetters   = "abcdefghijklmnopqrstuvwxyz"
	partDigits    = "0123456789"
	partHexDigits = "0123456789abcdef"
)

// The names of split's parts, one after the other. Where no length is set, names grow longer so that they stay in order:
// after xyz comes xzaaa.
type partNames struct {
	prefix  string
	suffix  string
	letters string
	places  []int
	grows   bool
	begun   bool
}

func (self *partNames) next() (string, bool) {
	if self.begun {
		at := len(self.places) - 1
		for ; 0 <= at; at-- {
			self.places[at] += 1
			if self.grows && at == 0 && self.places[0] == len(self.letters)-1 {
				self.prefix += self.letters[len(self.letters)-1:]
				self.places = make([]int, len(self.places)+1)
				break
			}
			if self.places[at] < len(self.letters) {
				break
			}
			self.places[at] = 0
		}
		if at < 0 {
			return "", false
		}
	}
	self.begun = true
	name := self.prefix
	for _, place := range self.places {
		name += self.letters[place : place+1]
	}
	return name + self.suffix, true
}

// What split has been asked for, and where its parts go.
type splitter struct {
	ctx      context.Context
	call     *Call
	names    *partNames
	filter   string
	filters  bool
	verbose  bool
	overlaps string
	// What is said of the filters, which GNU's writes after their output.
	said strings.Builder
}

// The status of a part after which split goes on with the next one.
const splitGoesOn = -1

// Writes one part to its file, or gives it to the filter. It answers the status to end with, or splitGoesOn.
func (self *splitter) put(part []byte) int {
	call := self.call
	if self.ctx.Err() != nil {
		return 1
	}
	name, ok := self.names.next()
	if !ok {
		return call.Fail("output file suffixes exhausted")
	}
	if self.filters {
		if self.verbose {
			fmt.Fprintf(&self.said, "executing with FILE=%s\n", call.quoteName(name))
		}
		inner := *call
		inner.Stdin, inner.environ = bytes.NewReader(part), &changedEnviron{Environ: call.environ, nameValues: map[string]string{"FILE": name}, gone: map[string]bool{}}
		status := 1
		if shell := self.shell(); shell != "" {
			status = inner.script(self.ctx, shell, self.filter, nil)
		} else {
			call.Fail("failed to run command: \"%s -c %s\": No such file or directory", call.Env("SHELL"), self.filter)
		}
		if status != 0 && status != StatusPipe {
			call.Fail("with FILE=%s, exit %d from command: %s", call.quoteName(name), status, self.filter)
			return status
		}
		return splitGoesOn
	}
	if self.verbose {
		call.print("creating file %s\n", call.quoteFile(name))
	}
	if full, err := call.resolve(self.ctx, name, 1); err == nil && full == self.overlaps {
		return call.Fail("%s would overwrite input; aborting", call.quoteFile(name))
	}
	if err := call.writeFile(self.ctx, name, part); err != nil {
		return call.FailFile(name, err)
	}
	return splitGoesOn
}

// The shell that runs a filter: $SHELL by its path, or sh. Any is the one that is here, which another than bash calls
// sh. "" is for a path that leads nowhere.
func (self *splitter) shell() string {
	const otherwise = "sh"
	shell := self.call.Env("SHELL")
	switch name := path.Base(shell); {
	case shell == "":
		return otherwise
	case !path.IsAbs(shell):
		// it isn't looked for as a command is
		return ""
	case name == "bash":
		return name
	}
	return otherwise
}

// A number of split's, which may be more than there is.
func (self *Call) splitCount(what string, text string, suffixes string) (int64, bool) {
	value, _, err := parseUnits(text, suffixes)
	if err != nil || value == 0 {
		self.Fail("invalid number of %s: %s", what, self.quoteWord(text))
		return 0, false
	}
	return value, true
}

func split(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "0123456789C:a:b:del:n:t:ux", order: "bytes lines line-bytes suffix-length additional-suffix elide-empty-files unbuffered numeric-suffixes hex-suffixes filter verbose separator",
		long: map[string]string{"suffix-length=": "a", "additional-suffix=": "suffix", "bytes=": "b", "line-bytes=": "C", "numeric-suffixes?": "d", "hex-suffixes?": "x", "lines=": "l",
			"number=": "n", "verbose": "verbose", "filter=": "filter", "separator=": "t", "elide-empty-files": "e", "unbuffered": "u"}})
	if parsed == nil {
		return status
	}
	const oneWay = "cannot split in more than one way"
	self := &splitter{ctx: ctx, call: call, names: &partNames{prefix: "x", letters: partLetters}, verbose: parsed.has("verbose")}
	// how it splits: b, C, l or n, or a digit for the old form of l
	how, count, chunk, kind, length := "", int64(1000), int64(0), "", int64(0)
	first, separator, hasSeparator, digitWord := "", byte('\n'), false, -1
	for _, given := range parsed.given {
		switch given.name {
		case "a":
			var ok bool
			if length, ok = call.unsigned("invalid suffix length", given.value, 0, math.MaxInt32, outOfRange, outOfRange); !ok {
				return 1
			}
		case "suffix":
			if strings.Contains(given.value, "/") {
				return call.Fail("invalid suffix %s, contains directory separator", call.quoteWord(given.value))
			}
			self.names.suffix = given.value
		case "b", "C", "l", "n":
			if how != "" {
				return call.Fail(oneWay)
			}
			how = given.name
			ok := true
			switch how {
			case "b":
				count, ok = call.splitCount("bytes", given.value, countSuffixes)
			case "C":
				count, ok = call.splitCount("lines", given.value, countSuffixes)
			case "l":
				count, ok = call.splitCount("lines", given.value, "")
			case "n":
				chunk, count, kind, ok = call.splitChunks(given.value)
			}
			if !ok {
				return 1
			}
		case "d", "x":
			self.names.letters, first = map[string]string{"d": partDigits, "x": partHexDigits}[given.name], ""
			if given.joined {
				if given.value == "" || strings.Trim(given.value, self.names.letters) != "" {
					return call.Fail("%s: invalid start value for %s suffix", call.quoteWord(given.value), map[string]string{"d": "numerical", "x": "hexadecimal"}[given.name])
				}
				first = strings.TrimLeft(given.value[:len(given.value)-1], "0") + given.value[len(given.value)-1:]
			}
		case "t":
			value := given.value
			if value == `\0` {
				value = "\x00"
			}
			if value == "" {
				return call.Fail("empty record separator")
			}
			if 1 < len(value) {
				return call.Fail("multi-character separator %s", call.quoteWord(value))
			}
			if hasSeparator && separator != value[0] {
				return call.Fail("multiple separator characters specified")
			}
			separator, hasSeparator = value[0], true
		case "filter":
			self.filter, self.filters = given.value, true
		case "e", "u", "verbose":
		default:
			// digits, of which only one word's count
			if how != "" && how != "0" {
				return call.Fail(oneWay)
			}
			if how == "" || digitWord != given.word {
				count = 0
			}
			how, digitWord = "0", given.word
			count = min(count*10+int64(given.name[0]-'0'), math.MaxInt32)
		}
	}
	if count == 0 {
		return call.Fail("invalid number of lines: '0'")
	}
	if chunk != 0 && self.filters {
		return call.Fail("--filter does not process a chunk extracted to stdout")
	}
	needed := int64(0)
	if how == "n" {
		last := count - 1
		if value, err := strconv.ParseInt(first, 10, 64); err == nil && value < count {
			last += value
		}
		for needed = 1; int64(len(self.names.letters)) <= last; needed++ {
			last /= int64(len(self.names.letters))
		}
	}
	if length != 0 && length < needed {
		return call.Fail("the suffix length needs to be at least %d", needed)
	}
	self.names.grows = length == 0 && first == "" && how != "n"
	if length == 0 {
		length = max(2, needed)
	}
	if length < int64(len(first)) {
		return call.Fail("numerical suffix start value is too large for the suffix length")
	}
	if int64(call.Settings.CopyByteCount) < length {
		return call.Fail("%s", errLineLimit)
	}
	self.names.places = make([]int, length)
	for i := range first {
		self.names.places[len(self.names.places)-len(first)+i] = strings.IndexByte(self.names.letters, first[i])
	}
	if 2 < len(parsed.operands) {
		return call.Fail("extra operand %s", call.quoteWord(parsed.operands[2]))
	}
	input := "-"
	if 0 < len(parsed.operands) {
		input = parsed.operands[0]
	}
	if 1 < len(parsed.operands) {
		self.names.prefix = parsed.operands[1]
	}
	reader, err := call.openInput(ctx, input)
	if err != nil {
		return call.failOpen(input, err)
	}
	content, err := call.hold(reader)
	_ = reader.Close()
	if err != nil {
		return call.FailFile(input, err)
	}
	if name := input; name != "-" || call.inputFileName() != "" {
		if name == "-" {
			name = call.inputFileName()
		}
		if full, err := call.resolve(ctx, name, 0); err == nil {
			self.overlaps = full
		}
	}
	var parts func(visit func(part []byte) bool)
	size := int64(len(content))
	switch {
	case how == "b":
		parts = func(visit func(part []byte) bool) {
			for from := int64(0); from < size; {
				to := from + min(count, size-from)
				if !visit(content[from:to]) {
					return
				}
				from = to
			}
		}
	case how == "C":
		parts = func(visit func(part []byte) bool) {
			for from := int64(0); from < size; {
				to := from + min(count, size-from)
				if at := bytes.LastIndexByte(content[from:to], separator); 0 <= at && to < size {
					to = from + int64(at) + 1
				}
				if !visit(content[from:to]) {
					return
				}
				from = to
			}
		}
	case how == "n":
		parts = chunks(content, count, kind, separator)
	default:
		parts = func(visit func(part []byte) bool) {
			for rest := content; 0 < len(rest); {
				to := 0
				for left := count; 0 < left && to < len(rest); left-- {
					if at := bytes.IndexByte(rest[to:], separator); 0 <= at {
						to += at + 1
					} else {
						to = len(rest)
					}
				}
				if !visit(rest[:to]) {
					return
				}
				rest = rest[to:]
			}
		}
	}
	status = splitGoesOn
	number := int64(0)
	parts(func(part []byte) bool {
		if number += 1; chunk != 0 {
			if number == chunk {
				call.print("%s", part)
			}
			return number < chunk && ctx.Err() == nil
		}
		if how == "n" && len(part) == 0 && parsed.has("e") {
			return ctx.Err() == nil
		}
		status = self.put(part)
		return status == splitGoesOn
	})
	call.print("%s", self.said.String())
	return max(0, status)
}

// The value of split -n: N, K/N, l/N, l/K/N, r/N or r/K/N. chunk is 0 for all of them.
func (self *Call) splitChunks(text string) (chunk int64, count int64, kind string, ok bool) {
	text = strings.TrimLeft(text, " \t\n\v\f\r")
	if strings.HasPrefix(text, "l/") || strings.HasPrefix(text, "r/") {
		kind, text = text[:1], text[2:]
	}
	first, last, both := strings.Cut(text, "/")
	if !isDigits(strings.TrimPrefix(first, "+")) || !both {
		count, ok = self.splitCount("chunks", text, "")
		return 0, count, kind, ok
	}
	if count, ok = self.splitCount("chunks", last, ""); !ok {
		return 0, 0, "", false
	}
	if chunk, _, _ = parseUnits(first, ""); chunk < 1 || count < chunk {
		self.Fail("invalid chunk number: %s", self.quoteWord(first))
		return 0, 0, "", false
	}
	return chunk, count, kind, true
}

// The chunks of split -n: of as many bytes each, of whole lines near those places, or of a line each in turn.
func chunks(content []byte, count int64, kind string, separator byte) func(visit func(part []byte) bool) {
	size := int64(len(content))
	// the first chunks take what doesn't divide
	endOf := func(i int64) int64 { return size/count*(i+1) + min(i+1, size%count) }
	if kind == "r" {
		return func(visit func(part []byte) bool) {
			lines := bytes.SplitAfter(content, []byte{separator})
			if len(lines[len(lines)-1]) == 0 {
				lines = lines[:len(lines)-1]
			}
			for i := range count {
				part := []byte{}
				for at := i; at < int64(len(lines)); at += count {
					part = append(part, lines[at]...)
				}
				if !visit(part) {
					return
				}
			}
		}
	}
	return func(visit func(part []byte) bool) {
		from := int64(0)
		for i := range count {
			to := endOf(i)
			if kind == "l" {
				// a line belongs to the chunk that its first byte is in
				if to = max(to, from); from < to && to < size {
					if at := bytes.IndexByte(content[to-1:], separator); 0 <= at {
						to += int64(at)
					} else {
						to = size
					}
				}
			}
			if !visit(content[from:to]) {
				return
			}
			from = to
		}
	}
}

// One pattern of csplit: a line's number, or an expression with how many lines to go on from there.
type splitPattern struct {
	word    string
	line    int64
	pattern *regexp.Regexp
	offset  int64
	// The lines up to it are left out.
	skips   bool
	repeats int64
	forever bool
}

type contextSplitter struct {
	ctx    context.Context
	call   *Call
	input  string
	loaded bool
	lines  [][]byte
	// The first line that is in no file yet, and the last that was looked at, from 1 on.
	first   int64
	current int64

	prefix     string
	format     string
	keeps      bool
	quiet      bool
	elides     bool
	suppresses bool
	names      []string
	number     int
	open       bool
	content    []byte
}

// csplit has said what is wrong, and ends.
var errSplitFailed = errors.New("ends here")

func (self *contextSplitter) fail(format string, values ...any) error {
	self.call.Fail(format, values...)
	return errSplitFailed
}

// The line of a number, nil where there is none.
func (self *contextSplitter) line(number int64) ([]byte, error) {
	if !self.loaded {
		self.loaded = true
		reader, err := self.call.openInput(self.ctx, self.input)
		if err == nil {
			var content []byte
			content, err = self.call.hold(reader)
			_ = reader.Close()
			if 0 < len(content) {
				self.lines = bytes.SplitAfter(content, []byte{'\n'})
				if last := len(self.lines) - 1; len(self.lines[last]) == 0 {
					self.lines = self.lines[:last]
				}
			}
		}
		if err != nil {
			return nil, self.fail("read error: %s", errorText(err))
		}
	}
	if self.ctx.Err() != nil {
		return nil, errSplitFailed
	}
	if number < 1 || int64(len(self.lines)) < number {
		return nil, nil
	}
	return self.lines[number-1], nil
}

// Takes the next line, nil after the last.
func (self *contextSplitter) take() ([]byte, error) {
	line, err := self.line(self.first)
	if line != nil {
		self.current = max(self.current, self.first)
		self.first += 1
	}
	return line, err
}

func (self *contextSplitter) begin() { self.open, self.content = true, nil }

// Writes the open file and says how long it is.
func (self *contextSplitter) finish() error {
	if !self.open {
		return nil
	}
	self.open = false
	format := self.format
	if self.number == 0 {
		// C puts nothing before a 0
		format = strings.ReplaceAll(format, "#", "")
	}
	name := self.prefix + fmt.Sprintf(format, self.number)
	if len(self.content) == 0 && self.elides {
		if _, err := self.call.Files.Stat(self.ctx, self.call.Path(name)); err == nil {
			// one that is there from before would be written over, and then taken away
			_ = self.call.Files.Remove(self.ctx, self.call.Path(name))
		}
		return nil
	}
	self.number += 1
	if err := self.call.writeFile(self.ctx, name, self.content); err != nil {
		return self.fail("%s: %s", self.call.quoteName(name), errorText(err))
	}
	self.names = append(self.names, name)
	if !self.quiet {
		self.call.print("%d\n", len(self.content))
	}
	return nil
}

func (self *contextSplitter) rest() error {
	for {
		line, err := self.take()
		if line == nil || err != nil {
			return err
		}
		self.content = append(self.content, line...)
	}
}

// Words for a mistake at a turn of a repeated pattern.
func onTurn(turn int64) string {
	if turn == 0 {
		return ""
	}
	return fmt.Sprintf(" on repetition %d", turn)
}

func (self *contextSplitter) byLine(one *splitPattern, turn int64) error {
	self.begin()
	last := one.line * (turn + 1)
	outside := func() error {
		return self.fail("%s: line number out of range%s", self.call.quoteWord(strconv.FormatInt(one.line, 10)), onTurn(turn))
	}
	isOver := func() (bool, error) {
		line, err := self.line(self.first)
		return line == nil, err
	}
	if over, err := isOver(); err != nil {
		return err
	} else if over && self.suppresses {
		return outside()
	}
	for number := self.first; number < last; number++ {
		line, err := self.take()
		if err != nil {
			return err
		}
		if line == nil {
			return outside()
		}
		self.content = append(self.content, line...)
	}
	if err := self.finish(); err != nil {
		return err
	}
	if self.suppresses {
		_, err := self.take()
		return err
	}
	over, err := isOver()
	if err == nil && over {
		return outside()
	}
	return err
}

// Whether the last pattern has been met for as long as there are lines.
var errSplitDone = errors.New("all is split")

func (self *contextSplitter) byPattern(one *splitPattern, turn int64) error {
	if !one.skips {
		self.begin()
	}
	for {
		self.current += 1
		line, err := self.line(self.current)
		if err != nil {
			return err
		}
		if line == nil {
			if !one.forever {
				self.fail("%s: match not found%s", self.call.quoteWord(one.word), onTurn(turn))
			}
			if !one.skips {
				if err := self.rest(); err != nil {
					return err
				}
				if err := self.finish(); err != nil {
					return err
				}
			}
			if one.forever {
				return errSplitDone
			}
			return errSplitFailed
		}
		if one.pattern.Match(bytes.TrimSuffix(line, []byte{'\n'})) {
			break
		}
		if 0 <= one.offset {
			if line, err = self.take(); err != nil {
				return err
			}
			if !one.skips {
				self.content = append(self.content, line...)
			}
		}
	}
	last := self.current + one.offset
	outside := func() error { return self.fail("%s: line number out of range", self.call.quoteWord(one.word)) }
	if last < self.first {
		return outside()
	}
	for self.first < last {
		line, err := self.take()
		if err != nil {
			return err
		}
		if line == nil {
			return outside()
		}
		if !one.skips {
			self.content = append(self.content, line...)
		}
	}
	if err := self.finish(); err != nil {
		return err
	}
	if 0 < one.offset {
		self.current = last
	}
	if self.suppresses {
		_, err := self.take()
		return err
	}
	return nil
}

func (self *contextSplitter) run(patterns []*splitPattern) error {
	for _, one := range patterns {
		for turn := int64(0); one.forever || turn <= one.repeats; turn++ {
			act := self.byLine
			if one.pattern != nil {
				act = self.byPattern
			}
			if err := act(one, turn); err != nil {
				return err
			}
		}
	}
	self.begin()
	if err := self.rest(); err != nil {
		return err
	}
	return self.finish()
}

func contextSplit(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "b:f:kn:szq", order: "digits quiet silent keep-files elide-empty-files prefix suffix-format suppress-matched",
		long: map[string]string{"suffix-format=": "b", "prefix=": "f", "keep-files": "k", "digits=": "n", "quiet": "s", "silent": "s", "elide-empty-files": "z", "suppress-matched": "suppress"}})
	if parsed == nil {
		return status
	}
	digits, ok := call.number("invalid number", parsed.value("n", "2"), 0, math.MaxInt32, tooLarge, tooLarge)
	if !ok {
		return 1
	}
	if int64(call.Settings.CopyByteCount) < digits {
		return call.Fail("%s", errLineLimit)
	}
	words := parsed.operands
	switch len(words) {
	case 0:
		return call.Fail("missing operand")
	case 1:
		return call.Fail("missing operand after %s", call.quoteWord(words[0]))
	}
	self := &contextSplitter{ctx: ctx, call: call, input: words[0], first: 1, prefix: parsed.value("f", "xx"), format: fmt.Sprintf("%%0%dd", digits),
		keeps: parsed.has("k"), quiet: parsed.has("s", "q"), elides: parsed.has("z"), suppresses: parsed.has("suppress")}
	if parsed.has("b") {
		format, err := suffixFormat(parsed.value("b", ""))
		if err != nil {
			return call.Fail("%s", err)
		}
		self.format = format
	}
	if self.input != "-" {
		if reader, err := call.openInput(ctx, self.input); err != nil {
			return call.failOpen(self.input, err)
		} else {
			_ = reader.Close()
		}
	}
	patterns, err := call.splitPatterns(words[1:])
	if err == nil {
		err = self.run(patterns)
	}
	if err == nil || err == errSplitDone {
		return 0
	}
	_ = self.finish()
	if !self.keeps {
		for _, name := range self.names {
			_ = call.Files.Remove(ctx, call.Path(name))
		}
	}
	return 1
}

// The patterns of csplit's words. It says what is wrong with them.
func (self *Call) splitPatterns(words []string) ([]*splitPattern, error) {
	patterns, before := []*splitPattern{}, int64(0)
	fail := func(format string, values ...any) ([]*splitPattern, error) {
		self.Fail(format, values...)
		return nil, errSplitFailed
	}
	for i := 0; i < len(words); i++ {
		word := words[i]
		one := &splitPattern{word: word}
		if word != "" && (word[0] == '/' || word[0] == '%') {
			end := strings.LastIndexByte(word, word[0])
			if end == 0 {
				return fail("%s: closing delimiter '%c' missing", word, word[0])
			}
			compiled, err := compileRegex(word[1:end], regexBasic, false, false)
			if err != nil {
				return fail("%s: invalid regular expression: %s", self.quoteWord(word), regexText(word[1:end], err))
			}
			one.pattern, one.skips = compiled, word[0] == '%'
			if rest := word[end+1:]; rest != "" {
				if one.offset, err = strconv.ParseInt(rest, 10, 64); err != nil {
					return fail("%s: integer expected after delimiter", self.quoteWord(word))
				}
			}
		} else {
			value, over, err := parseUnits(word, "")
			switch {
			case err != nil || over:
				return fail("%s: invalid pattern", self.quoteWord(word))
			case value == 0:
				return fail("%s: line number must be greater than zero", word)
			case value < before:
				return fail("line number %s is smaller than preceding line number, %d", self.quoteWord(word), before)
			case value == before:
				self.Fail("warning: line number %s is the same as preceding line number", self.quoteWord(word))
			}
			one.line, before = value, value
		}
		if i+1 < len(words) && strings.HasPrefix(words[i+1], "{") {
			i += 1
			inner, closed := strings.CutSuffix(words[i], "}")
			if !closed {
				return fail("%s: '}' is required in repeat count", self.quoteWord(words[i]))
			}
			if inner = inner[1:]; inner == "*" {
				one.forever = true
			} else {
				value, over, err := parseUnits(inner, "")
				if err != nil || over {
					return fail("%s}: integer required between '{' and '}'", self.quoteWord("{"+inner))
				}
				one.repeats = value
			}
		}
		patterns = append(patterns, one)
	}
	return patterns, nil
}

// A format of C's printf that has one number in it, in Go's.
func suffixFormat(format string) (string, error) {
	out, found := strings.Builder{}, false
	for at := 0; at < len(format); at++ {
		out.WriteByte(format[at])
		if format[at] != '%' {
			continue
		}
		if at += 1; at < len(format) && format[at] == '%' {
			out.WriteByte('%')
			continue
		}
		if found {
			return "", errors.New("too many % conversion specifications in suffix")
		}
		found = true
		alternative, thousands := false, false
		for ; at < len(format) && strings.IndexByte("-0'#", format[at]) >= 0; at++ {
			alternative, thousands = alternative || format[at] == '#', thousands || format[at] == '\''
			if format[at] != '\'' {
				out.WriteByte(format[at])
			}
		}
		for ; at < len(format) && ('0' <= format[at] && format[at] <= '9' || format[at] == '.'); at++ {
			out.WriteByte(format[at])
		}
		switch {
		case at == len(format):
			return "", errors.New("missing conversion specifier in suffix")
		case strings.IndexByte("diuoxX", format[at]) < 0:
			return "", fmt.Errorf("invalid conversion specifier in suffix: %c", format[at])
		case alternative && strings.IndexByte("diu", format[at]) >= 0:
			return "", fmt.Errorf("invalid flags in conversion specification: %%#%c", format[at])
		case thousands && strings.IndexByte("oxX", format[at]) >= 0:
			return "", fmt.Errorf("invalid flags in conversion specification: %%'%c", format[at])
		}
		out.WriteString(strings.Map(func(c rune) rune {
			if c == 'i' || c == 'u' {
				return 'd'
			}
			return c
		}, format[at:at+1]))
	}
	if !found {
		return "", errors.New("missing % conversion specification in suffix")
	}
	return out.String(), nil
}

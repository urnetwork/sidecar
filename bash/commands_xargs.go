package bash

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

var xargsOptions = optionSpec{inOrder: true, short: "0a:d:E:e::I:i::L:l::n:oP:prs:tx", order: "null arg-file delimiter eof replace max-lines max-args open-tty interactive no-run-if-empty max-chars verbose show-limits exit max-procs process-slot-var version help",
	long: map[string]string{"null": "0", "arg-file=": "a", "delimiter=": "d", "eof?": "e", "replace?": "i", "max-lines?": "l", "max-args=": "n", "interactive": "p", "no-run-if-empty": "r",
		"max-chars=": "s", "verbose": "t", "exit": "x", "max-procs=": "P", "open-tty": "o", "show-limits": "", "process-slot-var=": "", "version": "version", "help": "help"}}

// Runs a command with the words of its input. They are read as the commands take them, so that an input without an end is
// no hindrance to one that ends the pipe.
type argumentRunner struct {
	ctx    context.Context
	call   *Call
	parsed *options
	input  *bufio.Reader
	// The words of the command, and those that wait for the next run of it.
	command, batch []string
	// The most words, lines and bytes for one run, and how many bytes the command has by itself.
	mostWords, mostLines, mostBytes, commandByteCount int
	byteCount, lineCount                              int
	// What a line takes the place of, in all words but the command's name.
	place    string
	places   bool
	end      byte
	ends     bool
	mark     string
	marks    bool
	finished bool
	ran      bool
	result   int
	output   *watchedWriter
}

// An output that knows whether its reader has gone.
type watchedWriter struct {
	io.Writer
	gone bool
}

func (self *watchedWriter) Write(data []byte) (int, error) {
	count, err := self.Writer.Write(data)
	self.gone = self.gone || err != nil && isPipeClosed(err)
	return count, err
}

// Ends the run after what was said of it.
type argumentEnd struct {
	status int
	text   string
}

func (self *argumentEnd) Error() string { return self.text }

func xargs(ctx context.Context, call *Call) int {
	parsed, status := call.options(xargsOptions)
	if parsed == nil {
		return status
	}
	if parsed.has("help", "version") {
		return call.about(parsed, xargsOptions, "Usage: xargs [OPTION]... COMMAND [INITIAL-ARGS]...\nRun COMMAND with arguments INITIAL-ARGS and more arguments read from input.", "findutils 4.10.0")
	}
	runner := &argumentRunner{ctx: ctx, call: call, parsed: parsed, mostBytes: call.Settings.ArgumentByteCount, command: parsed.operands}
	if len(runner.command) == 0 {
		runner.command = []string{"echo"}
	}
	if status := runner.read(); status != 0 {
		return status
	}
	name := parsed.value("a", "-")
	reader, err := call.openInput(ctx, name)
	if err != nil {
		return call.Fail("Cannot open input file %s: %s", quoteOperand(name), errorText(err))
	}
	defer reader.Close()
	runner.input = bufio.NewReaderSize(reader, call.Settings.CopyByteCount)
	if err := runner.run(); err != nil {
		end := (*argumentEnd)(nil)
		if !errors.As(err, &end) {
			return call.Fail("%s", errorText(err))
		}
		if end.text != "" {
			call.Fail("%s", end.text)
		}
		return end.status
	}
	return runner.result
}

// Reads the options, of which some take the place of others.
func (self *argumentRunner) read() (status int) {
	call := self.call
	number := func(letter string, text string, least int) (value int, ok bool) {
		value64, err := strconv.ParseInt(text, 10, 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) {
			call.Fail("invalid number \"%s\" for -%s option", text, letter)
			return 0, false
		}
		if value64 < int64(least) {
			call.Fail("value %s for -%s option should be >= %d", text, letter, least)
			return least, letter == "s"
		}
		return int(min(value64, 1<<31-1)), true
	}
	instead := func(option string, others string) {
		call.Fail("warning: options %s and %s are mutually exclusive, ignoring previous %s value", others, option, others)
	}
	for _, given := range self.parsed.given {
		value, ok := given.value, true
		switch given.name {
		case "n":
			if self.mostWords, ok = number("n", value, 1); !ok {
				return 1
			}
			if 0 < self.mostLines {
				instead("--max-args/-n", "--max-lines")
				self.mostLines = 0
			}
			if self.places {
				if self.mostWords == 1 {
					// what -I means already
					self.mostWords = 0
					continue
				}
				instead("--max-args/-n", "--replace")
				self.places = false
			}
		case "L", "l":
			if value == "" && given.name == "l" {
				value = "1"
			}
			if self.mostLines, ok = number(given.name, value, 1); !ok {
				return 1
			}
			option := map[string]string{"L": "-L", "l": "--max-lines/-l"}[given.name]
			if 0 < self.mostWords {
				instead(option, "--max-args")
				self.mostWords = 0
			}
			if self.places {
				instead(option, "--replace")
				self.places = false
			}
		case "I", "i":
			if value == "" && given.name == "i" {
				value = "{}"
			}
			self.places, self.place = true, value
			if 0 < self.mostWords {
				instead("--replace/-I/-i", "--max-args")
				self.mostWords = 0
			}
			if 0 < self.mostLines {
				instead("--replace/-I/-i", "--max-lines")
				self.mostLines = 0
			}
		case "s":
			most, ok := number("s", value, 1)
			if !ok {
				return 1
			}
			self.mostBytes = min(most, self.mostBytes)
		case "P":
			if _, ok := number("P", value, 0); !ok {
				return 1
			}
		case "0":
			self.ends, self.end = true, 0
		case "d":
			end, err := delimiterOf(value)
			if err != nil {
				return call.Fail("%s", err)
			}
			self.ends, self.end = true, end
		case "E", "e":
			self.marks, self.mark = value != "", value
		case "p":
			return call.Fail("failed to open /dev/tty for reading: No such device or address")
		}
	}
	if self.ends && self.marks {
		call.Fail("warning: the -E option has no effect if -0 or -d is used.\n")
		self.marks = false
	}
	return 0
}

// The one byte that -d names.
func delimiterOf(text string) (byte, error) {
	if len(text) == 1 {
		return text[0], nil
	}
	if !strings.HasPrefix(text, `\`) {
		return 0, fmt.Errorf("Invalid input delimiter specification %s: the delimiter must be either a single character or an escape sequence starting with \\.", text)
	}
	if at := strings.IndexByte(`abfnrtv\`, text[1]); 0 <= at && len(text) == 2 {
		return "\a\b\f\n\r\t\v\\"[at], nil
	}
	digits, base := text[1:], 8
	switch {
	case digits[0] == 'x':
		digits, base = digits[1:], 16
	case digits[0] < '0' || '9' < digits[0]:
		return 0, fmt.Errorf("Invalid escape sequence %s in input delimiter specification.", text)
	}
	end := 0
	for end < len(digits) && strings.Contains("0123456789abcdef"[:base], strings.ToLower(digits[end:end+1])) {
		end += 1
	}
	value, err := strconv.ParseUint("0"+digits[:end], base, 64)
	switch {
	case err != nil || 0xff < value:
		return 0, fmt.Errorf("Invalid escape sequence %s in input delimiter specification; character values must not exceed %s.", text, map[int]string{8: "377", 16: "ff"}[base])
	case end < len(digits):
		return 0, fmt.Errorf("Invalid escape sequence %s in input delimiter specification; trailing characters %s not recognised.", text, digits[end:])
	}
	return byte(value), nil
}

func (self *argumentRunner) fail(status int, format string, values ...any) error {
	return &argumentEnd{status: status, text: fmt.Sprintf(format, values...)}
}

func (self *argumentRunner) run() error {
	self.commandByteCount = commandSize(self.command)
	self.batch, self.byteCount = slices.Clone(self.command), self.commandByteCount
	if self.places {
		return self.runLines()
	}
	if self.mostBytes < self.commandByteCount {
		return self.fail(1, "cannot fit single argument within argument list size limit")
	}
	for {
		word, ok, err := self.next()
		if err != nil {
			// what was read before the mistake runs
			if len(self.command) < len(self.batch) {
				if runErr := self.flush(); runErr != nil {
					return runErr
				}
			}
			return err
		}
		if !ok {
			break
		}
		if err := self.add(word); err != nil {
			return err
		}
		if 0 < self.mostLines && self.mostLines <= self.lineCount {
			if err := self.flush(); err != nil {
				return err
			}
		}
	}
	if len(self.command) < len(self.batch) || !self.ran && !self.parsed.has("r") {
		return self.flush()
	}
	return nil
}

func (self *argumentRunner) add(word string) error {
	if self.mostBytes < self.byteCount+len(word)+1 {
		if len(self.batch) == len(self.command) {
			return self.fail(1, "cannot fit single argument within argument list size limit")
		}
		if self.parsed.has("x") && (0 < self.mostLines || 0 < self.mostWords) {
			return self.fail(1, "argument list too long")
		}
		if err := self.flush(); err != nil {
			return err
		}
	}
	self.batch, self.byteCount = append(self.batch, word), self.byteCount+len(word)+1
	if 0 < self.mostWords && len(self.batch)-len(self.command) == self.mostWords {
		return self.flush()
	}
	return nil
}

func (self *argumentRunner) runLines() error {
	for {
		line, ok, err := self.next()
		if err != nil || !ok {
			return err
		}
		args := []string{self.command[0]}
		for _, word := range self.command[1:] {
			if self.place != "" {
				word = strings.ReplaceAll(word, self.place, line)
			}
			args = append(args, word)
		}
		if self.mostBytes < commandSize(args) {
			return self.fail(1, "command too long")
		}
		if err := self.start(args); err != nil {
			return err
		}
	}
}

func (self *argumentRunner) flush() error {
	args := self.batch
	self.batch, self.byteCount, self.lineCount = slices.Clone(self.command), self.commandByteCount, 0
	return self.start(args)
}

// Runs the command once. An error ends all.
func (self *argumentRunner) start(args []string) error {
	if err := self.ctx.Err(); err != nil {
		return err
	}
	self.ran = true
	_, missing := self.call.shell.command(self.ctx, self.call, args[0])
	if self.parsed.has("t") {
		quoted := []string{}
		for _, word := range args {
			// a colon needs no quotes here, as it does in a message
			if quoteless := strings.ReplaceAll(word, ":", "."); word != "" && self.call.quoteName(quoteless) == quoteless {
				quoted = append(quoted, word)
				continue
			}
			quoted = append(quoted, self.call.quoteName(word))
		}
		fmt.Fprintln(self.call.Stderr, strings.Join(quoted, " "))
	}
	status := self.call.run(self.ctx, args, func(call *Call) {
		if !self.parsed.has("a") {
			// the input is what the words come from
			call.Stdin = nameDevices["null"]()
		}
		if call.output() == nil {
			self.output = &watchedWriter{Writer: call.Stdout}
			if watched, ok := call.Stdout.(*watchedOutput); ok {
				// it is the command that ends without its reader, and xargs says so
				self.output.Writer = watched.writer
			}
			call.Stdout = self.output
		}
	})
	switch {
	case self.output != nil && self.output.gone:
		return self.fail(125, "%s: terminated by signal 13", args[0])
	case missing != nil:
		return &argumentEnd{status: status}
	case status == 255:
		return self.fail(StatusLimit, "%s: exited with status 255; aborting", args[0])
	case status != 0:
		self.result = 123
	}
	return self.ctx.Err()
}

var errArgumentTooLong = &argumentEnd{status: 1, text: "argument line too long"}

// The next word of the input, or with -I its next line. ok is false at the end.
func (self *argumentRunner) next() (word string, ok bool, err error) {
	if self.finished {
		return "", false, nil
	}
	if self.ends {
		return self.nextEnded()
	}
	const (
		space = iota
		plain
		quoted
		escaped
	)
	state, quote, before := space, byte(0), byte(0)
	out, seen := []byte{}, false
	unmatched := func() error {
		return self.fail(1, "unmatched %s quote; by default quotes are special to xargs unless you use the -0 option", map[byte]string{'\'': "single", '"': "double"}[quote])
	}
	// one that marks the end counts for it only where it is all there is
	finish := func() (string, bool, error) {
		if self.marks && string(out) == self.mark {
			self.finished = true
			return "", false, nil
		}
		return string(out), true, nil
	}
	most := self.mostBytes - self.commandByteCount - 1
	if self.places {
		most = self.mostBytes
	}
	for {
		c, readErr := self.input.ReadByte()
		if readErr != nil {
			self.finished = true
			if len(out) == 0 && !seen {
				return "", false, nil
			}
			if state == quoted {
				return "", false, unmatched()
			}
			return finish()
		}
		last := before
		before = c
		if state == space {
			if c == ' ' || '\t' <= c && c <= '\r' {
				continue
			}
			state = plain
		}
		switch state {
		case plain:
			if c == '\n' {
				if last != ' ' && last != '\t' {
					// a blank before the end goes on with the next line
					self.lineCount += 1
				}
				if len(out) == 0 && !seen {
					state = space
					continue
				}
				return finish()
			}
			if !self.places && (c == ' ' || c == '\t') {
				// the rest of the line may be blank, whose end counts
				self.pass(c)
				return finish()
			}
			if c == '\\' {
				state = escaped
				continue
			}
			if c == '\'' || c == '"' {
				state, quote, seen = quoted, c, true
				continue
			}
		case quoted:
			if c == '\n' {
				return "", false, unmatched()
			}
			if c == quote {
				state = plain
				continue
			}
		case escaped:
			state = plain
		}
		if most <= len(out) {
			return "", false, errArgumentTooLong
		}
		out = append(out, c)
	}
}

// Passes by the blanks after a word. A line that ends in one goes on with the next, so that its end isn't counted.
func (self *argumentRunner) pass(c byte) {
	for c == ' ' || c == '\t' {
		var err error
		if c, err = self.input.ReadByte(); err != nil {
			return
		}
	}
	_ = self.input.UnreadByte()
	if c == '\n' {
		// taken here, where the blank before it is known
		_, _ = self.input.ReadByte()
	}
}

// A word that ends with a byte of its own.
func (self *argumentRunner) nextEnded() (word string, ok bool, err error) {
	out := []byte{}
	most := self.mostBytes - self.commandByteCount - 1
	if self.places {
		most = self.mostBytes
	}
	for {
		c, err := self.input.ReadByte()
		if err != nil {
			self.finished = true
			return string(out), 0 < len(out), nil
		}
		if c == self.end {
			self.lineCount += 1
			return string(out), true, nil
		}
		if most <= len(out) {
			return "", false, errArgumentTooLong
		}
		out = append(out, c)
	}
}

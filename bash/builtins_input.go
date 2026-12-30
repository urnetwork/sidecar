package bash

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"mvdan.cc/sh/v3/expand"
)

// read, a byte at a time, so that what follows the line is there for the next command.
func (self *builtinCall) read() error {
	given, names, err := self.options("ersa:d:i:n:N:p:t:u:")
	if err != nil {
		return err
	}
	raw, array := hasOption(given, "r"), optionValue(given, "a", "")
	count, exact, end := -1, hasOption(given, "N"), byte('\n')
	if hasOption(given, "d") {
		end = 0
		if value := optionValue(given, "d", ""); value != "" {
			end = value[0]
		}
	}
	for _, letter := range []string{"n", "N"} {
		if hasOption(given, letter) {
			value := optionValue(given, letter, "")
			number, ok := wholeNumber(value)
			if !ok || number < 0 {
				return self.fail(1, "%s: invalid number", value)
			}
			count = boundedCount(number)
		}
	}
	ctx, wait := self.ctx, time.Duration(-1)
	if hasOption(given, "t") {
		value := optionValue(given, "t", "")
		seconds, err := strconv.ParseFloat(value, 64)
		if err != nil || seconds < 0 {
			return self.fail(1, "%s: invalid timeout specification", value)
		}
		wait = time.Duration(seconds * float64(time.Second))
	}
	number := optionValue(given, "u", "")
	input, err := self.input(number)
	if err != nil {
		if err == errBadStream && number != "" {
			return self.fail(1, "%s: invalid file descriptor: %s", number, err)
		}
		if err == errBadStream {
			return self.fail(1, "read error: 0: %s", err)
		}
		return self.fail(1, "%s: %s", number, err)
	}
	if array != "" {
		names = []string{array}
	}
	for _, name := range names {
		if base, _, _ := strings.Cut(name, "["); !isVariableName(base) || strings.Contains(name, "[") && !strings.HasSuffix(name, "]") {
			return self.fail(1, "`%s': not a valid identifier", name)
		}
	}
	if self.isTerminal(&Call{Stdin: input}, 0) {
		if terminal, ok := terminalOf(input); ok && hasOption(given, "s") && terminal.SetEcho(false) == nil {
			defer terminal.SetEcho(true)
		}
		io.WriteString(plainWriter(self.handler.Stderr), optionValue(given, "p", ""))
	}
	if wait == 0 {
		// only asks whether there is something to read
		return nil
	}
	if 0 < wait {
		limited, cancel := context.WithTimeout(ctx, wait)
		defer cancel()
		ctx = limited
	}
	line, ended, readErr := self.readLine(ctx, input, raw, end, count, exact)
	if errors.Is(readErr, ErrIsDirectory) || readErr == errBadStream {
		self.fail(1, "read error: %s: %s", cmpOr(number, "0"), errorText(readErr))
	}
	if err := self.keepLine(line, names, array != "", raw, exact); err != nil {
		return err
	}
	switch {
	case 0 < wait && ctx.Err() != nil && self.ctx.Err() == nil && !ended:
		return statusError(142)
	case !ended:
		return statusError(1)
	}
	return nil
}

// The person's terminal as a caller gives it for a script's input, where it can stop showing what is typed.
type EchoInput interface {
	SetEcho(on bool) error
}

func terminalOf(input io.Reader) (terminal EchoInput, ok bool) {
	if shared := sharedOf(input); shared != nil {
		input = shared.reader
	}
	terminal, ok = input.(EchoInput)
	return terminal, ok
}

// A character of a line, and whether a backslash stood before it.
type readByte struct {
	c       byte
	escaped bool
}

// Reads up to end, or count characters. ended is false where the input ended first.
func (self *builtinCall) readLine(ctx context.Context, input io.Reader, raw bool, end byte, count int, exact bool) (line []readByte, ended bool, err error) {
	if count == 0 {
		return nil, true, nil
	}
	defer endReads(ctx, input)()
	one, escaped := [1]byte{}, false
	// what is there of a character, which may be several bytes
	characters, begun, bytes := 0, []byte{}, self.isBytes(self.handler.Env)
	for {
		if ctx.Err() != nil {
			return line, false, ctx.Err()
		}
		length, err := input.Read(one[:])
		if length == 0 {
			if err == nil {
				continue
			}
			if err == io.EOF {
				err = nil
			}
			return line, false, err
		}
		c := one[0]
		switch {
		case escaped:
			escaped = false
			if c == '\n' {
				// the line goes on
				continue
			}
			line = append(line, readByte{c: c, escaped: true})
		case c == '\\' && !raw:
			escaped = true
			continue
		case c == end && !exact:
			return line, true, nil
		case c == 0:
			// a variable can't hold it
			continue
		default:
			line = append(line, readByte{c: c})
		}
		if self.settings.LineByteCount < len(line) {
			return nil, false, errLineLimit
		}
		if begun = append(begun, c); !bytes && !utf8.FullRune(begun) {
			continue
		}
		begun = begun[:0]
		if characters += 1; characters == count {
			return line, true, nil
		}
	}
}

// Splits a line into the names it is for, and sets them.
func (self *builtinCall) keepLine(line []readByte, names []string, array bool, raw bool, exact bool) error {
	text := &strings.Builder{}
	plain := func(line []readByte) string {
		out := strings.Builder{}
		for _, one := range line {
			out.WriteByte(one.c)
		}
		return out.String()
	}
	separators := fieldSeparators(self.handler.Env)
	isSpace := func(one readByte) bool {
		return !one.escaped && strings.IndexByte(" \t\n", one.c) >= 0 && strings.IndexByte(separators, one.c) >= 0
	}
	isSeparator := func(one readByte) bool { return !one.escaped && strings.IndexByte(separators, one.c) >= 0 }
	trim := func(line []readByte) []readByte {
		for 0 < len(line) && isSpace(line[0]) {
			line = line[1:]
		}
		for 0 < len(line) && isSpace(line[len(line)-1]) {
			line = line[:len(line)-1]
		}
		return line
	}
	// takes one word off the line
	cut := func(line []readByte) (word []readByte, rest []readByte) {
		end := 0
		for end < len(line) && !isSeparator(line[end]) {
			end += 1
		}
		word, rest = line[:end], line[end:]
		for 0 < len(rest) && isSpace(rest[0]) {
			rest = rest[1:]
		}
		if 0 < len(rest) && isSeparator(rest[0]) {
			rest = rest[1:]
			for 0 < len(rest) && isSpace(rest[0]) {
				rest = rest[1:]
			}
		}
		return word, rest
	}
	switch {
	case array:
		line = trim(line)
		fmt.Fprintf(text, "%s=(", names[0])
		for 0 < len(line) {
			var word []readByte
			word, line = cut(line)
			text.WriteString(quoteSource(plain(word)) + " ")
		}
		text.WriteString(")")
	case len(names) == 0:
		text.WriteString("REPLY=" + quoteSource(plain(line)))
	case exact:
		text.WriteString(names[0] + "=" + quoteSource(plain(line)))
		for _, name := range names[1:] {
			text.WriteString("\n" + name + "=")
		}
	default:
		line = trim(line)
		for i, name := range names {
			var word []readByte
			if i == len(names)-1 {
				word = line
				// one separator after the last word goes with it
				if first, rest := cut(line); len(rest) == 0 {
					word = first
				}
			} else {
				word, line = cut(line)
			}
			text.WriteString(name + "=" + quoteSource(plain(word)) + "\n")
		}
	}
	if err := self.quietly(self.ctx, text.String()); err != nil {
		return statusError(1)
	}
	return nil
}

// mapfile: the lines of the input as an array.
func (self *builtinCall) mapfile() error {
	given, names, err := self.options("td:n:O:s:u:C:c:")
	if err != nil {
		return err
	}
	numbers := map[string]int64{"n": 0, "O": 0, "s": 0, "c": 5000}
	for _, one := range []struct{ letter, what string }{{letter: "n", what: "line count"}, {letter: "O", what: "array origin"}, {letter: "s", what: "line count"}, {letter: "c", what: "callback quantum"}} {
		if !hasOption(given, one.letter) {
			continue
		}
		value := optionValue(given, one.letter, "")
		number, ok := wholeNumber(value)
		if !ok || number < 0 {
			return self.fail(1, "%s: invalid %s", value, one.what)
		}
		numbers[one.letter] = number
	}
	name := "MAPFILE"
	if 0 < len(names) {
		name = names[0]
	}
	if !isVariableName(name) {
		return self.fail(1, "`%s': not a valid identifier", name)
	}
	number := optionValue(given, "u", "")
	input, err := self.input(number)
	if err != nil {
		return self.fail(1, "%s: invalid file descriptor: %s", cmpOr(number, "0"), err)
	}
	end := byte('\n')
	if hasOption(given, "d") {
		end = 0
		if value := optionValue(given, "d", ""); value != "" {
			end = value[0]
		}
	}
	call := self.newCall(self.ctx, []string{self.name})
	text := &strings.Builder{}
	if !hasOption(given, "O") {
		fmt.Fprintf(text, "%s=()\n", name)
	}
	fmt.Fprintf(text, "%s+=(", name)
	index, skipped, taken := numbers["O"], int64(0), int64(0)
	read := func(line []byte, ended bool) error {
		if err := self.ctx.Err(); err != nil {
			return err
		}
		if skipped < numbers["s"] {
			skipped += 1
			return nil
		}
		value := strings.ReplaceAll(string(line), "\x00", "")
		if ended && !hasOption(given, "t") {
			value += string(end)
		}
		fmt.Fprintf(text, "[%d]=%s\n", index, quoteSource(value))
		index, taken = index+1, taken+1
		if self.settings.HoldByteCount < int64(text.Len()) {
			return errHoldLimit
		}
		return nil
	}
	if limit := numbers["n"]; 0 < limit {
		// what follows the lines is for the next command
		for taken < limit {
			line, ended, err := self.readLine(self.ctx, input, true, end, -1, false)
			if err != nil || !ended && len(line) == 0 {
				break
			}
			content := []byte{}
			for _, one := range line {
				content = append(content, one.c)
			}
			if err := read(content, ended); err != nil {
				return self.fail(1, "%s", errorText(err))
			}
			if !ended {
				break
			}
		}
	} else if err := call.lines(input, end).each(read); err != nil && !errors.Is(err, ErrIsDirectory) {
		return self.fail(1, "%s", errorText(err))
	}
	text.WriteString(")")
	if err := self.quietly(self.ctx, text.String()); err != nil {
		return statusError(1)
	}
	return nil
}

// echo: bash's own, and the program with the same options.
func echo(_ context.Context, call *Call) int {
	words, ends, escapes := call.Args, true, false
	program := call.builtin == ""
	posix := program && call.environ != nil && call.environ.Get("POSIXLY_CORRECT").IsSet()
	if posix {
		escapes = true
	}
	for 0 < len(words) && (!posix || words[0] == "-n") {
		flags, ok := strings.CutPrefix(words[0], "-")
		if !ok || flags == "" || strings.Trim(flags, "neE") != "" {
			break
		}
		for _, flag := range flags {
			switch flag {
			case 'n':
				ends = false
			case 'e':
				escapes = true
			case 'E':
				escapes = false
			}
		}
		words = words[1:]
	}
	if program && !posix && len(call.Args) == 1 && (call.Args[0] == "--help" || call.Args[0] == "--version") {
		return call.print("%s\n", map[string]string{"--help": "Usage: echo [SHORT-OPTION]... [STRING]...", "--version": "echo (GNU coreutils) 9.7"}[call.Args[0]])
	}
	text := strings.Join(words, " ")
	if escapes {
		stopped := false
		if text, stopped = echoEscapes(text, program, isByteEnvironment(call.environ)); stopped {
			ends = false
		}
	}
	if ends {
		text += "\n"
	}
	if _, err := io.WriteString(call.Stdout, text); err != nil {
		return 1
	}
	return 0
}

func isByteEnvironment(environ expand.Environ) bool {
	if environ == nil {
		return false
	}
	return isByteLocale(map[string]string{"LC_ALL": environ.Get("LC_ALL").String(), "LC_CTYPE": environ.Get("LC_CTYPE").String(), "LANG": environ.Get("LANG").String()})
}

// The escapes of echo -e. A number in base eight begins with a 0 in bash's own. stopped is after \c.
func echoEscapes(text string, program bool, bytes bool) (made string, stopped bool) {
	out := strings.Builder{}
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' || i+1 == len(text) {
			out.WriteByte(text[i])
			continue
		}
		i += 1
		digits := func(from int, most int, base int) (value uint64, end int) {
			end = from
			for end < len(text) && end < from+most && (base == 16 && isHexadecimal(text[end]) || '0' <= text[end] && text[end] <= '7') {
				end += 1
			}
			value, _ = strconv.ParseUint(text[from:end], base, 64)
			return value, end
		}
		c := text[i]
		switch {
		case strings.IndexByte("abefnrtv\\", c) >= 0 || c == 'E' && !program:
			out.WriteString("\a\b\x1b\x1b\f\n\r\t\v\\"[strings.IndexByte("abeEfnrtv\\", c):][:1])
		case c == 'c':
			return out.String(), true
		case c == '0':
			value, end := digits(i+1, 3, 8)
			out.WriteByte(byte(value))
			i = end - 1
		case program && '1' <= c && c <= '7':
			value, end := digits(i, 3, 8)
			out.WriteByte(byte(value))
			i = end - 1
		case c == 'x':
			value, end := digits(i+1, 2, 16)
			if end == i+1 {
				out.WriteString(`\x`)
				continue
			}
			out.WriteByte(byte(value))
			i = end - 1
		case (c == 'u' || c == 'U') && !program:
			value, end := digits(i+1, map[byte]int{'u': 4, 'U': 8}[c], 16)
			switch {
			case end == i+1:
				out.WriteString(`\` + string(c))
				continue
			case bytes && 0x7f < value:
				out.WriteString(unicodeText(value))
			default:
				out.WriteRune(rune(value))
			}
			i = end - 1
		default:
			out.WriteByte('\\')
			out.WriteByte(c)
		}
	}
	return out.String(), false
}

// test and [ as bash's own have them.
func testBuiltin(ctx context.Context, call *Call) int {
	words := call.Args
	say := func(text string) { fmt.Fprintf(call.Stderr, "%s%s\n", call.builtin, text) }
	if call.Name == "[" {
		if len(words) == 0 || words[len(words)-1] != "]" {
			say("missing `]'")
			return 2
		}
		words = words[:len(words)-1]
	}
	judge := call.script.conditionOf(ctx, call)
	judge.words = words
	status, mistake := judge.judge()
	if mistake != "" {
		say(mistake)
	}
	return status
}

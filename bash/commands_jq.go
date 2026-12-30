package bash

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/itchyny/gojq"
)

const jqHelp = "Use jq --help for help with command-line options,\nor see the jq manpage, or online docs  at https://jqlang.github.io/jq\n"

const jqUsage = `Usage:	jq [OPTIONS] FILTER [FILES...]
	jq [OPTIONS] -f FILE [FILES...]
	jq [OPTIONS] --args FILTER [ARGUMENTS...]
	jq [OPTIONS] --jsonargs FILTER [JSON_VALUES...]

jq runs a filter over JSON values and writes what it makes of each.

Options:
  -n, --null-input          use null as the only input value
  -R, --raw-input           read each line as a string instead of JSON
  -s, --slurp               read all inputs into an array and use it as the only input
  -c, --compact-output      one line for each value
  -r, --raw-output          write strings without quotes and escapes
      --raw-output0         the same, with NUL after each
  -j, --join-output         the same, without a newline after each
  -a, --ascii-output        write strings in ASCII alone
  -S, --sort-keys           sort the names of each object
  -C, --color-output        color the output
  -M, --monochrome-output   don't
      --tab                 use tabs for indentation
      --indent n            use n spaces, 7 at most
      --unbuffered          write each value at once
      --stream              read the input as a stream of paths and values
      --stream-errors       the same, with a mistake as a value
      --seq                 read and write a record sign before each value
  -f, --from-file           the filter is in a file
      --arg name value      set $name to a string
      --argjson name value  set $name to a JSON value
      --slurpfile name file set $name to the values of a file
      --rawfile name file   set $name to the text of a file
      --args                the words left are strings, in $ARGS.positional
      --jsonargs            the words left are JSON values there
  -e, --exit-status         end with 1 where the last value is false or null
  -V, --version             show the version
  -h, --help                show this help
`

// The input of a jq program: its files one after another, a line at a time, as jq reads them.
type jqInput struct {
	ctx   context.Context
	call  *Call
	names []string
	// The file that is read, "" for none, and how many of its lines are read.
	name   string
	file   io.Closer
	reader *bufio.Reader
	lines  int
	// The file has nothing more, and is closed at the next look.
	over bool
	// A file couldn't be read.
	failed bool
	// Reads the text as JSON, nil for lines as they are.
	parser *jsonReader
	// All of the input is one value.
	slurps, slurped bool
	done            bool
	// What is wrong with the text, said after the values before it.
	mistake error
}

// Reads the next line, or as much of one as a buffer holds. It answers whether that is the last of all.
func (self *jqInput) more() (piece []byte, last bool) {
	if self.reader == nil || self.over {
		self.close()
		if 0 < len(self.names) {
			name := self.names[0]
			self.names = self.names[1:]
			reader, err := self.call.openInput(self.ctx, name)
			if err != nil && err != ErrIsDirectory {
				self.call.Fail("error: Could not open file %s: %s", name, errorText(err))
				self.failed = true
			} else {
				if self.name = name; name == "-" {
					self.name = "<stdin>"
				}
				self.lines, self.over = 0, false
				if err != nil {
					// a folder opens, and can't be read, which jq says by its status alone
					self.failed = true
					reader = io.NopCloser(strings.NewReader(""))
				}
				self.file, self.reader = reader, bufio.NewReaderSize(reader, self.call.Settings.CopyByteCount)
			}
		}
	}
	if self.reader != nil {
		line, err := self.reader.ReadSlice('\n')
		if piece = line; err != nil && err != bufio.ErrBufferFull {
			if self.over = true; err != io.EOF {
				self.failed = true
			}
		}
		if 0 < len(piece) && piece[len(piece)-1] == '\n' {
			self.lines += 1
		}
	}
	return piece, len(self.names) == 0 && (self.reader == nil || self.over)
}

func (self *jqInput) close() {
	if self.file != nil {
		self.file.Close()
	}
	self.file, self.reader, self.name, self.lines, self.over = nil, nil, "", 0, false
}

// The next value, io.EOF after the last, or a mistake in the text.
func (self *jqInput) value() (any, error) {
	if !self.slurps {
		return self.one()
	}
	if self.slurped {
		return nil, io.EOF
	}
	all, text := []any{}, strings.Builder{}
	for {
		value, err := self.one()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if self.parser != nil {
			all = append(all, value)
			continue
		}
		if self.call.Settings.HoldByteCount < int64(text.Len()+len(value.(string))) {
			return nil, &jsonMistake{text: "A value is " + errHoldLimit.Error()}
		}
		text.WriteString(value.(string))
	}
	if self.slurped = true; self.parser == nil {
		return text.String(), nil
	}
	return all, nil
}

// The next value of the text, or its next line. A line of a text that is wanted whole has its end.
func (self *jqInput) one() (any, error) {
	line := []byte{}
	if self.done && self.mistake == nil && (self.parser == nil || len(self.parser.ready) == 0) {
		self.close()
		return nil, io.EOF
	}
	for {
		if self.parser != nil && 0 < len(self.parser.ready) {
			value := self.parser.ready[0]
			self.parser.ready = self.parser.ready[1:]
			if err, ok := value.(error); ok {
				return nil, err
			}
			return value, nil
		}
		if err := self.mistake; err != nil {
			self.mistake, self.done = nil, true
			return nil, err
		}
		if self.done {
			return nil, io.EOF
		}
		if err := self.ctx.Err(); err != nil {
			return nil, err
		}
		piece, last := self.more()
		self.done = last
		if self.parser != nil {
			if self.mistake = self.parser.feed(piece); self.mistake == nil && last {
				self.mistake = self.parser.end()
			}
			continue
		}
		if self.call.Settings.HoldByteCount < int64(len(line)+len(piece)) {
			return nil, &jsonMistake{text: "A value is " + errHoldLimit.Error()}
		}
		line = append(line, piece...)
		whole, ended := bytes.CutSuffix(line, []byte{'\n'})
		if self.slurps && ended {
			whole = line
		}
		if ended || last && 0 < len(line) {
			return strings.ToValidUTF8(string(whole), "\ufffd"), nil
		}
	}
}

// Where the program is in its input, as a message says it.
func (self *jqInput) place() string {
	if self.name == "" {
		return "<unknown>"
	}
	return fmt.Sprintf("%s:%d", self.name, self.lines)
}

// The input for gojq's input and inputs.
func (self *jqInput) Next() (any, bool) {
	value, err := self.value()
	if err == io.EOF {
		return nil, false
	}
	if err != nil {
		return err, true
	}
	return value, true
}

func jq(ctx context.Context, call *Call) int {
	usage := func(format string, words ...any) int {
		call.Fail(format, words...)
		fmt.Fprint(call.Stderr, jqHelp)
		return 2
	}
	order := newJsonOrder()
	order.add([]string{"key", "value"})
	order.add([]string{"offset", "length", "string", "captures"})
	order.add([]string{"offset", "length", "string", "name"})
	variables, values := []string{"$ARGS"}, []any{nil}
	named, positional := &orderedValues{}, []any{}
	given, words, text, hasText := map[string]bool{}, []string{}, "", false
	step, mode, options := "  ", "", true
	letters := map[string]string{"a": "ascii-output", "C": "color-output", "c": "compact-output", "e": "exit-status", "f": "from-file", "h": "help", "j": "join-output", "M": "monochrome-output",
		"n": "null-input", "R": "raw-input", "r": "raw-output", "S": "sort-keys", "s": "slurp", "V": "version", "L": "library-path"}
	args := call.Args
	for at := 0; at < len(args); at++ {
		word := args[at]
		if !options || !strings.HasPrefix(word, "-") || word == "-" || word[1] != '-' && !isAwkName(word[1], true) {
			switch {
			case !hasText:
				text, hasText = word, true
			case mode == "args":
				positional = append(positional, word)
			case mode == "jsonargs":
				value, err := order.parse(word, call.Settings.HoldByteCount)
				if err != nil {
					return usage("Invalid JSON text passed to --jsonargs")
				}
				positional = append(positional, value)
			default:
				words = append(words, word)
			}
			continue
		}
		if word == "--" {
			options = false
			continue
		}
		names := []string{strings.TrimPrefix(word, "--")}
		if !strings.HasPrefix(word, "--") {
			names = nil
			for _, letter := range strings.Split(word[1:], "") {
				if letters[letter] == "" {
					return usage("Unknown option %s", word)
				}
				if names = append(names, letters[letter]); letter == "L" {
					break
				}
			}
		}
		for _, name := range names {
			switch name {
			case "ascii-output", "color-output", "exit-status", "from-file", "null-input", "raw-input", "raw-output", "sort-keys", "slurp", "stream", "seq":
				given[name] = true
			case "monochrome-output":
				given["color-output"] = false
			case "join-output", "raw-output0":
				given["raw-output"], given[name] = true, true
			case "unbuffered":
			case "stream-errors":
				given["stream"], given[name] = true, true
			case "compact-output":
				step = ""
			case "tab":
				step = "\t"
			case "indent":
				if at += 1; at == len(args) {
					return usage("--indent takes one parameter (e.g. --indent n)")
				}
				digits := args[at][:len(args[at])-len(strings.TrimLeft(strings.TrimPrefix(args[at], "-"), "0123456789"))]
				count, _ := strconv.Atoi(digits)
				if count < -1 || 7 < count {
					return usage("--indent takes a number between -1 and 7")
				}
				if step = "\t"; 0 <= count {
					step = strings.Repeat(" ", count)
				}
			case "args", "jsonargs":
				mode = name
			case "arg", "argjson", "slurpfile", "rawfile":
				if len(args) <= at+2 {
					example := map[string]string{"arg": "varname value", "argjson": "varname text"}[name]
					if example == "" {
						example = "varname filename"
					}
					return usage("--%s takes two parameters (e.g. --%s %s)", name, name, example)
				}
				variable, value := args[at+1], any(args[at+2])
				at += 2
				if named.has(variable) {
					continue
				}
				var err error
				switch name {
				case "argjson":
					if value, err = order.parse(args[at], call.Settings.HoldByteCount); err != nil {
						return usage("invalid JSON text passed to --argjson")
					}
				case "slurpfile", "rawfile":
					content, readErr := call.scriptFile(ctx, args[at])
					if readErr != nil {
						call.Fail("Bad JSON in --%s %s %s: Could not open %s: %s", name, variable, args[at], args[at], errorText(readErr))
						return 2
					}
					if value = strings.ToValidUTF8(content, "\ufffd"); name == "slurpfile" {
						reader := newJsonReader(order, call.Settings.HoldByteCount)
						if err = reader.feed([]byte(content)); err == nil {
							err = reader.end()
						}
						if err != nil {
							call.Fail("Bad JSON in --%s %s %s: %s", name, variable, args[at], err)
							return 2
						}
						value = append([]any{}, reader.ready...)
					}
				}
				variables, values = append(variables, "$"+variable), append(values, value)
				named.set(variable, value)
			case "help":
				return call.print("%s", jqUsage)
			case "version":
				return call.print("jq-1.7.1\n")
			case "library-path":
				call.Fail("modules aren't supported here")
				return 2
			default:
				return usage("Unknown option %s", word)
			}
		}
	}
	namedObject, all := named.object(order), map[string]any{}
	all["positional"], all["named"] = positional, namedObject
	order.keep(all, []string{"positional", "named"})
	values[0] = all
	switch {
	case given["from-file"]:
		content, err := call.scriptFile(ctx, text)
		if err != nil {
			call.Fail("Could not open %s: %s", text, errorText(err))
			return 2
		}
		text = content
	case !hasText:
		text = "."
	}
	code, status := compileJq(call, order, text, variables, given)
	if code == nil {
		return status
	}
	if len(words) == 0 {
		words = []string{"-"}
	}
	input := code.input
	input.ctx, input.names = ctx, words
	values = append(values, code.values...)
	defer input.close()
	writer := &jsonWriter{order: order, sorted: given["sort-keys"], ascii: given["ascii-output"], step: step}
	if given["color-output"] {
		writer.colors = newJsonColors(call.Env("JQ_COLORS"))
	}
	result, printed, last := 0, false, any(nil)
	out := &bytes.Buffer{}
	each := func(value any) bool {
		// names of the program come after those of the input
		order.add(code.names)
		results := code.code.RunWithContext(ctx, value, values...)
		for {
			value, ok := results.Next()
			if !ok {
				return true
			}
			out.Reset()
			if err, ok := value.(error); ok {
				if halt := (*gojq.HaltError)(nil); errors.As(err, &halt) {
					result = halt.ExitCode()
					if said, ok := halt.Value().(string); ok {
						fmt.Fprint(call.Stderr, said)
					} else if halt.Value() != nil {
						fmt.Fprintln(call.Stderr, order.text(halt.Value()))
					}
					return false
				}
				if ctx.Err() != nil {
					return false
				}
				result = 5
				if valued, ok := err.(gojq.ValueError); ok {
					if _, isText := valued.Value().(string); !isText {
						fmt.Fprintf(call.Stderr, "jq: error (at %s) (not a string): %s\n", input.place(), order.text(valued.Value()))
						return true
					}
					err = errors.New(valued.Value().(string))
				}
				fmt.Fprintf(call.Stderr, "jq: error (at %s): %s\n", input.place(), order.words(err.Error()))
				return true
			}
			if printed, last = true, value; given["seq"] {
				out.WriteByte(0x1e)
			}
			if text, ok := value.(string); ok && given["raw-output"] {
				if given["raw-output0"] && strings.Contains(text, "\x00") {
					result = 5
					fmt.Fprintf(call.Stderr, "jq: error (at %s): Cannot dump a string containing NUL with --raw-output0 option\n", input.place())
					return true
				}
				out.WriteString(text)
			} else {
				writer.write(out, value, 0)
			}
			switch {
			case given["raw-output0"]:
				out.WriteByte(0)
			case !given["join-output"]:
				out.WriteByte('\n')
			}
			if _, err := call.Stdout.Write(out.Bytes()); err != nil {
				return false
			}
		}
	}
	if given["null-input"] {
		each(nil)
	} else {
		for ctx.Err() == nil {
			value, err := input.value()
			if err == io.EOF {
				break
			}
			if err != nil {
				if given["seq"] {
					call.Fail("ignoring parse error: %s", err)
					continue
				}
				if mistake := (*jsonMistake)(nil); given["stream-errors"] && errors.As(err, &mistake) {
					value, err = []any{mistake.text, append([]any{}, mistake.path...)}, nil
				}
			}
			if err != nil {
				call.Fail("parse error: %s", err)
				result = 5
				break
			}
			if !each(value) {
				return result
			}
			if order.forget(); input.failed {
				// jq reads no further once a file is missing
				break
			}
		}
	}
	switch {
	case result != 0:
		return result
	case input.failed:
		return 2
	case given["exit-status"] && !printed:
		return 4
	case given["exit-status"] && (last == nil || last == false):
		return 1
	}
	return 0
}

// Values by their names, in the order they were given.
type orderedValues struct {
	names  []string
	values map[string]any
}

func (self *orderedValues) has(name string) bool {
	_, ok := self.values[name]
	return ok
}

func (self *orderedValues) set(name string, value any) {
	if self.values == nil {
		self.values = map[string]any{}
	}
	self.names, self.values[name] = append(self.names, name), value
}

func (self *orderedValues) object(order *jsonOrder) map[string]any {
	if self.values == nil {
		return map[string]any{}
	}
	order.keep(self.values, self.names)
	return self.values
}

type jqCode struct {
	code  *gojq.Code
	input *jqInput
	// Values of the variables that numbers of the program are kept in, after those that were given.
	values []any
	// Names that the program has, in its order.
	names []string
}

// Makes a program ready to run. Of one that is wrong it says what, and answers the status.
func compileJq(call *Call, order *jsonOrder, text string, variables []string, given map[string]bool) (*jqCode, int) {
	program := &jqProgram{source: strings.TrimSuffix(text, "\n"), tokens: jqTokens(text), variables: slices.Clone(variables)}
	fail := func(text string) (*jqCode, int) {
		plural := ""
		if count := max(1, len(program.mistakes)); 1 < count {
			plural = "s"
		}
		fmt.Fprintf(call.Stderr, "%sjq: %d compile error%s\n", text, max(1, len(program.mistakes)), plural)
		return nil, 3
	}
	if !slices.ContainsFunc(program.tokens, func(token jqToken) bool { return token.kind != "" }) {
		if strings.TrimSpace(text) == "" {
			return fail("jq: error: Top-level program not given (try \".\")\n")
		}
		text = "."
	}
	query, err := gojq.Parse(text)
	if err != nil {
		program.syntax(err)
		return fail(strings.Join(program.mistakes, ""))
	}
	if 0 < len(query.Imports) || query.Meta != nil {
		call.Fail("error: modules aren't supported here")
		return nil, 3
	}
	written := program.query(query)
	if 0 < len(program.mistakes) {
		return fail(strings.Join(program.mistakes, ""))
	}
	names := []string{}
	for _, token := range program.tokens {
		switch token.kind {
		case "IDENT", "QQSTRING_TEXT":
			names = append(names, token.text)
		case "FIELD":
			names = append(names, token.text[1:])
		}
	}
	whole, err := gojq.Parse(jqFunctions + jqMathFunctions() + written)
	if err != nil {
		return fail("jq: error: " + err.Error() + "\n")
	}
	numbers := []any{}
	for _, name := range slices.Sorted(maps.Keys(program.numbers)) {
		variables, numbers = append(variables, name), append(numbers, program.numbers[name])
	}
	input := &jqInput{call: call, slurps: given["slurp"]}
	if !given["raw-input"] {
		input.parser = newJsonReader(order, call.Settings.HoldByteCount)
		input.parser.streams, input.parser.isSequence = given["stream"], given["seq"]
	}
	options := append(order.functions(call), gojq.WithVariables(variables), gojq.WithInputIter(input), gojq.WithEnvironLoader(func() []string { return exported(call.environ) }),
		gojq.WithFunction("input_filename", 0, 0, func(any, []any) any {
			if input.name == "" {
				return nil
			}
			return input.name
		}),
		gojq.WithFunction("input_line_number", 0, 0, func(any, []any) any { return input.lines }))
	code, err := gojq.Compile(whole, options...)
	if err != nil {
		return fail("jq: error: " + err.Error() + "\n")
	}
	return &jqCode{code: code, input: input, values: numbers, names: names}, 0
}

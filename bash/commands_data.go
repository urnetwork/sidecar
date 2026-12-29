package bash

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/benhoyt/goawk/interp"
	"github.com/benhoyt/goawk/parser"
	"github.com/itchyny/gojq"
)

// Commands with a language of their own: awk, by GoAWK, and jq, by gojq. Both reach files and commands through the call
// alone. In init, since awk runs commands.
var dataCommands = map[string]Command{"jq": jq}

func init() {
	run := awk
	if !hasAwk {
		run = func(_ context.Context, call *Call) int {
			call.Fail("isn't in a browser yet; use sed, cut, sort or jq")
			return StatusNotFound
		}
	}
	for _, name := range []string{"awk", "gawk", "mawk", "nawk"} {
		dataCommands[name] = run
	}
}

// Whether a script's text is UTF-8 rather than bytes, by the locale it runs in.
func (self *Call) unicode() bool {
	locale := self.Env("LC_ALL")
	for _, name := range []string{"LC_CTYPE", "LANG"} {
		if locale == "" {
			locale = self.Env(name)
		}
	}
	return strings.Contains(strings.ToUpper(strings.ReplaceAll(locale, "-", "")), "UTF8")
}

// The call's files as awk opens them.
type awkFiles struct {
	ctx  context.Context
	call *Call
	// A file it wrote wasn't saved.
	unsaved atomic.Bool
}

func (self *awkFiles) Open(name string) (fs.File, error) {
	info, err := self.call.Files.Stat(self.ctx, self.call.Path(name))
	if err == nil && info.IsDir() {
		err = pathError("open", name, ErrIsDirectory)
	}
	if err != nil && !strings.HasPrefix(name, deviceFolder+"/") {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	file, err := self.call.openStream(self.ctx, name, readOnly)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return &awkFile{File: file, info: info}, nil
}

func (self *awkFiles) Create(name string) (io.WriteCloser, error) { return self.write(name, writeNew) }

func (self *awkFiles) Append(name string) (io.WriteCloser, error) {
	return self.write(name, writeAppend)
}

func (self *awkFiles) write(name string, flag int) (io.WriteCloser, error) {
	file, err := self.call.openStream(self.ctx, name, flag)
	if err != nil {
		return nil, err
	}
	return &awkWrittenFile{File: file, name: name, files: self}, nil
}

// A file awk writes. GoAWK says an error on close and ends as if there were none.
type awkWrittenFile struct {
	File
	name  string
	files *awkFiles
}

func (self *awkWrittenFile) Close() error {
	if err := self.File.Close(); err != nil {
		self.files.call.FailFile(self.name, err)
		self.files.unsaved.Store(true)
	}
	return nil
}

type awkFile struct {
	File
	info fs.FileInfo
}

func (self *awkFile) Stat() (fs.FileInfo, error) { return self.info, nil }

var gensubPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`\bgensub\(\s*/((?:[^/\\\n]|\\.)*)/`)
})

func awk(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{inOrder: true, usage: 2, short: "F:v:f:e:", long: map[string]string{"field-separator=": "F", "assign=": "v", "file=": "f", "source=": "e",
		"re-interval": "posix", "posix": "posix", "traditional": "posix", "sandbox": "sandbox", "csv": "csv"}})
	if parsed == nil {
		return status
	}
	fail := func(text string) int {
		call.Fail("%s", text)
		return 2
	}
	program, words, config := "", parsed.operands, &interp.Config{Argv0: call.Name, Stdin: call.Stdin, Output: call.Stdout, Error: call.Stderr, Environ: []string{}, Chars: call.unicode(),
		NewlineOutput: interp.RawNewlineMode}
	for _, given := range parsed.given {
		switch given.name {
		case "F":
			separator := given.value
			if separator == "t" {
				separator = `\t`
			}
			config.Vars = append(config.Vars, "FS", separator)
		case "v":
			name, value, ok := strings.Cut(given.value, "=")
			if !ok {
				return fail(fmt.Sprintf("`%s' argument to `-v' not in `var=value' form", given.value))
			}
			config.Vars = append(config.Vars, name, value)
		case "e":
			program += given.value + "\n"
		case "f":
			content, err := call.scriptFile(ctx, given.value)
			if err != nil {
				return fail(fmt.Sprintf("can't open file %s: %s", given.value, errorText(err)))
			}
			program += content + "\n"
		case "csv":
			config.InputMode = interp.CSVMode
		}
	}
	if program == "" {
		if len(words) == 0 {
			return fail("usage: awk [-F fs] [-v var=value] [prog | -f progfile] [file ...]")
		}
		program, words = words[0], words[1:]
	}
	if call.environ != nil {
		for _, line := range exported(call.environ) {
			name, value, _ := strings.Cut(line, "=")
			config.Environ = append(config.Environ, name, value)
		}
	}
	config.Args = words
	files := &awkFiles{ctx: ctx, call: call}
	config.FileSystem = files
	config.Exec = func(ctx context.Context, line string, stdin io.Reader, stdout io.Writer, stderr io.Writer) (int, error) {
		inner := *call
		inner.Stdin, inner.Stdout, inner.Stderr = stdin, stdout, stderr
		return inner.runText(ctx, "sh", line, nil), nil
	}
	// what GNU's has beside POSIX's
	config.Funcs = map[string]any{
		"systime": func() float64 { return float64(call.now().Unix()) },
		"strftime": func(layout string, at ...float64) string {
			when := call.now()
			if 0 < len(at) {
				when = time.Unix(int64(at[0]), 0)
			}
			return formatDate(layout, when.In(call.zone()))
		},
		"gensub": func(pattern string, replacement string, which string, text ...string) (string, error) {
			if len(text) == 0 {
				return "", errors.New("gensub needs its text here, as in gensub(/a/, \"b\", \"g\", $0)")
			}
			return awkSubstitute(pattern, replacement, which, text[0])
		},
	}
	// a pattern given to a function is matched against $0 before it is called, so gensub's goes in as a text
	program = gensubPattern().ReplaceAllStringFunc(program, func(text string) string {
		pattern := gensubPattern().FindStringSubmatch(text)[1]
		return "gensub(\"" + strings.NewReplacer(`\/`, `/`, `\`, `\\`, `"`, `\"`).Replace(pattern) + "\""
	})
	compiled, err := parser.ParseProgram([]byte(program), &parser.ParserConfig{Funcs: config.Funcs})
	if err != nil {
		return call.Fail("%s", err)
	}
	runner, err := interp.New(compiled)
	if err != nil {
		return fail(err.Error())
	}
	status, err = runner.ExecuteContext(ctx, config)
	if err != nil {
		if isPipeClosed(err) || ctx.Err() != nil {
			return 1
		}
		if mistake := (*fs.PathError)(nil); errors.As(err, &mistake) {
			return fail(fmt.Sprintf("fatal: cannot open file `%s' for reading: %s", mistake.Path, errorText(err)))
		}
		return fail(err.Error())
	}
	if files.unsaved.Load() && status == 0 {
		return 2
	}
	return status
}

// gensub, whose \1 are groups and & the whole match.
func awkSubstitute(pattern string, replacement string, which string, text string) (string, error) {
	compiled, err := compileRegex(pattern, regexExtended, false, false)
	if err != nil {
		return "", err
	}
	number, _ := strconv.Atoi(which)
	command := &sedCommand{}
	literal := strings.Builder{}
	add := func(group int) {
		command.replacement = append(command.replacement, sedPart{text: literal.String(), group: -1}, sedPart{group: group})
		literal.Reset()
	}
	for at := 0; at < len(replacement); at++ {
		switch c := replacement[at]; {
		case c == '&':
			add(0)
		case c == '\\' && at+1 < len(replacement):
			at += 1
			if digit := replacement[at]; '0' <= digit && digit <= '9' {
				add(int(digit - '0'))
			} else {
				literal.WriteByte(digit)
			}
		default:
			literal.WriteByte(c)
		}
	}
	command.replacement = append(command.replacement, sedPart{text: literal.String(), group: -1})
	out, from := []byte{}, 0
	for i, place := range compiled.FindAllStringSubmatchIndex(text, -1) {
		if 0 < number && i+1 != number {
			continue
		}
		out = append(out, text[from:place[0]]...)
		out = command.put(out, []byte(text), place)
		from = place[1]
	}
	return string(out) + text[from:], nil
}

// The order of an object's names, which gojq doesn't keep. jq prints an object's names as they came, so a program that
// changes one value of a file must not move the others. Names that came together keep their order, and one that came
// apart from them goes by where it was first seen, in the input or the program.
type jsonOrder struct {
	setNames map[string][]string
	ranks    map[string]int
}

func (self *jsonOrder) add(names []string) {
	for _, name := range names {
		if _, ok := self.ranks[name]; !ok {
			self.ranks[name] = len(self.ranks)
		}
	}
	self.setNames[nameSet(names)] = names
}

func nameSet(names []string) string {
	return strings.Join(slices.Sorted(slices.Values(names)), "\x00")
}

func (self *jsonOrder) of(value map[string]any) []string {
	names := slices.Collect(maps.Keys(value))
	if kept := self.setNames[nameSet(names)]; kept != nil {
		return kept
	}
	rank := func(name string) int {
		if rank, ok := self.ranks[name]; ok {
			return rank
		}
		return math.MaxInt
	}
	slices.SortFunc(names, func(a string, b string) int {
		if x, y := rank(a), rank(b); x != y {
			if x < y {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	return names
}

// Reads one value, noting the order of its names.
func (self *jsonOrder) read(decoder *json.Decoder, depth int) (any, error) {
	const deepest = 10000
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if deepest < depth {
		return nil, errors.New("Exceeds depth limit for parsing")
	}
	switch token {
	case json.Delim('{'):
		value, names := map[string]any{}, []string{}
		for decoder.More() {
			name, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			member, err := self.read(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			if _, ok := value[name.(string)]; !ok {
				names = append(names, name.(string))
			}
			value[name.(string)] = member
		}
		_, err := decoder.Token()
		self.add(names)
		return value, err
	case json.Delim('['):
		value := []any{}
		for decoder.More() {
			member, err := self.read(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			value = append(value, member)
		}
		_, err := decoder.Token()
		return value, err
	}
	return token, nil
}

// How jq writes a value.
type jsonWriter struct {
	order  *jsonOrder
	sorted bool
	ascii  bool
	// One level's step, "" for one line.
	step string
}

func (self *jsonWriter) write(out *bytes.Buffer, value any, depth int) error {
	line := func(depth int) {
		if self.step != "" {
			out.WriteByte('\n')
			out.WriteString(strings.Repeat(self.step, depth))
		}
	}
	switch value := value.(type) {
	case map[string]any:
		if len(value) == 0 {
			out.WriteString("{}")
			return nil
		}
		names := self.order.of(value)
		if self.sorted {
			names = slices.Sorted(maps.Keys(value))
		}
		out.WriteByte('{')
		for i, name := range names {
			if 0 < i {
				out.WriteByte(',')
			}
			line(depth + 1)
			if err := self.write(out, name, depth); err != nil {
				return err
			}
			out.WriteByte(':')
			if self.step != "" {
				out.WriteByte(' ')
			}
			if err := self.write(out, value[name], depth+1); err != nil {
				return err
			}
		}
		line(depth)
		out.WriteByte('}')
		return nil
	case []any:
		if len(value) == 0 {
			out.WriteString("[]")
			return nil
		}
		out.WriteByte('[')
		for i, member := range value {
			if 0 < i {
				out.WriteByte(',')
			}
			line(depth + 1)
			if err := self.write(out, member, depth+1); err != nil {
				return err
			}
		}
		line(depth)
		out.WriteByte(']')
		return nil
	}
	encoded, err := gojq.Marshal(value)
	if err != nil {
		return err
	}
	if !self.ascii {
		out.Write(encoded)
		return nil
	}
	for _, c := range string(encoded) {
		switch {
		case c < 0x80:
			out.WriteRune(c)
		case c < 0x10000:
			fmt.Fprintf(out, "\\u%04x", c)
		default:
			c -= 0x10000
			fmt.Fprintf(out, "\\u%04x\\u%04x", 0xd800+c>>10, 0xdc00+c&0x3ff)
		}
	}
	return nil
}

// jq's inputs one after another, which input and inputs take from too.
type jsonInputs struct {
	next func() (any, error)
}

func (self *jsonInputs) Next() (any, bool) {
	value, err := self.next()
	if err == io.EOF {
		return nil, false
	}
	if err != nil {
		return err, true
	}
	return value, true
}

func jq(ctx context.Context, call *Call) int {
	// words that belong to an option of two are taken out first
	variables, values, rest, named := []string{"$ARGS"}, []any{nil}, []string{}, map[string]any{}
	fail := func(status int, format string, words ...any) int {
		call.Fail(format, words...)
		return status
	}
	order := &jsonOrder{setNames: map[string][]string{}, ranks: map[string]int{}}
	decode := func(text string) (any, error) {
		decoder := json.NewDecoder(strings.NewReader(text))
		decoder.UseNumber()
		return order.read(decoder, 0)
	}
	positional, mode := []any{}, ""
	for at := 0; at < len(call.Args); at++ {
		word := call.Args[at]
		switch word {
		case "--arg", "--argjson", "--slurpfile", "--rawfile":
			if len(call.Args) <= at+2 {
				return fail(2, "%s takes two parameters (e.g. %s name value)", word, word)
			}
			name, text := call.Args[at+1], call.Args[at+2]
			at += 2
			var value any = text
			var err error
			switch word {
			case "--argjson":
				if value, err = decode(text); err != nil {
					return fail(2, "Invalid JSON text passed to --argjson")
				}
			case "--slurpfile", "--rawfile":
				content, readErr := call.scriptFile(ctx, text)
				if readErr != nil {
					return fail(2, "Bad JSON in --%s %s %s: Could not open %s: %s", word[2:], name, text, text, errorText(readErr))
				}
				if value = content; word == "--slurpfile" {
					all := []any{}
					decoder := json.NewDecoder(strings.NewReader(content))
					decoder.UseNumber()
					for {
						one, err := order.read(decoder, 0)
						if err == io.EOF {
							break
						}
						if err != nil {
							return fail(2, "Bad JSON in --slurpfile %s %s: %s", name, text, err)
						}
						all = append(all, one)
					}
					value = all
				}
			}
			variables, values, named[name] = append(variables, "$"+name), append(values, value), value
		case "--args", "--jsonargs":
			mode = word
			// the program comes first, and words after it are the values
			rest = append(rest, "")
			rest = rest[:len(rest)-1]
		default:
			if mode != "" && (!strings.HasPrefix(word, "-") || word == "-") && slices.ContainsFunc(rest, func(word string) bool { return !strings.HasPrefix(word, "-") }) {
				var value any = word
				if mode == "--jsonargs" {
					var err error
					if value, err = decode(word); err != nil {
						return fail(2, "Invalid JSON text passed to --jsonargs")
					}
				}
				positional = append(positional, value)
				continue
			}
			rest = append(rest, word)
		}
	}
	values[0] = map[string]any{"named": named, "positional": positional}
	call.Args = rest
	parsed, status := call.options(optionSpec{usage: 2, short: "aCcef:hjL:MnRrSsV", long: map[string]string{"ascii-output": "a", "color-output": "C", "compact-output": "c", "exit-status": "e",
		"from-file=": "f", "join-output": "j", "raw-output0": "raw0", "monochrome-output": "M", "null-input": "n", "raw-input": "R", "raw-output": "r", "sort-keys": "S", "slurp": "s",
		"tab": "tab", "indent=": "indent", "unbuffered": "M", "version": "V", "seq": "", "stream": ""}})
	if parsed == nil {
		return status
	}
	if parsed.has("L") {
		return fail(2, "modules aren't supported here")
	}
	if parsed.has("V") {
		return call.print("jq-1.8.1\n")
	}
	words, text := parsed.operands, ""
	if parsed.has("f") {
		content, err := call.scriptFile(ctx, parsed.value("f", ""))
		if err != nil {
			return fail(2, "error: Could not open %s: %s", parsed.value("f", ""), errorText(err))
		}
		text = content
	} else {
		if len(words) == 0 {
			return fail(2, "usage: jq [OPTIONS] FILTER [FILES...]")
		}
		text, words = words[0], words[1:]
	}
	query, err := gojq.Parse(text)
	if err != nil {
		fmt.Fprintf(call.Stderr, "jq: error: %s\njq: 1 compile error\n", err)
		return 3
	}
	// names in the program have a place after those of the input, in the order it writes them
	programNames := []string{}
	for _, word := range strings.FieldsFunc(text, func(c rune) bool {
		return !(c == '_' || c == '-' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z')
	}) {
		programNames = append(programNames, word)
	}

	var decoder *json.Decoder
	var opened io.Closer
	var lines *lineReader
	if len(words) == 0 {
		words = []string{"-"}
	}
	failed, place := false, ""
	defer func() {
		if opened != nil {
			opened.Close()
		}
	}()
	open := func() bool {
		for 0 < len(words) {
			name := words[0]
			words = words[1:]
			reader, err := call.openInput(ctx, name)
			if err != nil {
				failed = true
				call.Fail("error: Could not open file %s: %s", name, errorText(err))
				continue
			}
			opened, place = reader, name
			if parsed.has("R") {
				lines = call.lines(reader, '\n')
			} else {
				decoder = json.NewDecoder(io.LimitReader(reader, call.Settings.HoldByteCount))
				decoder.UseNumber()
			}
			return true
		}
		return false
	}
	next := func() (any, error) {
		for {
			if opened == nil && !open() {
				return nil, io.EOF
			}
			var value any
			var err error
			if lines != nil {
				line, _, lineErr := lines.next()
				value, err = string(line), lineErr
			} else {
				value, err = order.read(decoder, 0)
			}
			if err != io.EOF {
				return value, err
			}
			opened.Close()
			opened, decoder, lines = nil, nil, nil
		}
	}
	if parsed.has("s") {
		one := next
		done := false
		next = func() (any, error) {
			if done {
				return nil, io.EOF
			}
			done = true
			all, joined := []any{}, strings.Builder{}
			for {
				value, err := one()
				if err == io.EOF {
					break
				}
				if err != nil {
					return nil, err
				}
				if parsed.has("R") {
					joined.WriteString(value.(string) + "\n")
				}
				all = append(all, value)
			}
			if parsed.has("R") {
				return joined.String(), nil
			}
			return all, nil
		}
	}
	inputs := &jsonInputs{next: next}
	code, err := gojq.Compile(query, gojq.WithVariables(variables), gojq.WithInputIter(inputs), gojq.WithEnvironLoader(func() []string { return exported(call.environ) }),
		gojq.WithFunction("input_filename", 0, 0, func(any, []any) any {
			if place == "" || place == "-" {
				return nil
			}
			return place
		}))
	if err != nil {
		fmt.Fprintf(call.Stderr, "jq: error: %s\njq: 1 compile error\n", err)
		return 3
	}
	writer := &jsonWriter{order: order, sorted: parsed.has("S"), ascii: parsed.has("a"), step: "  "}
	switch parsed.last("c", "tab", "indent") {
	case "c":
		writer.step = ""
	case "tab":
		writer.step = "\t"
	case "indent":
		count, err := strconv.Atoi(parsed.value("indent", ""))
		if err != nil || count < 0 || 7 < count {
			return fail(2, "Cannot indent more than 7 characters")
		}
		writer.step = strings.Repeat(" ", count)
	}
	result, printed := 0, false
	var last any
	each := func(input any) bool {
		order.add(nil)
		for _, name := range programNames {
			if _, ok := order.ranks[name]; !ok {
				order.ranks[name] = len(order.ranks)
			}
		}
		results := code.RunWithContext(ctx, input, values...)
		for {
			value, ok := results.Next()
			if !ok {
				return true
			}
			if err, ok := value.(error); ok {
				if halt := (*gojq.HaltError)(nil); errors.As(err, &halt) {
					result = halt.ExitCode()
					if said, ok := halt.Value().(string); ok {
						fmt.Fprint(call.Stderr, said)
					} else if halt.Value() != nil {
						out := bytes.Buffer{}
						writer.write(&out, halt.Value(), 0)
						fmt.Fprintf(call.Stderr, "%s\n", out.String())
					}
					return false
				}
				if ctx.Err() != nil {
					return false
				}
				fmt.Fprintf(call.Stderr, "jq: error (at %s): %s\n", map[bool]string{true: "<stdin>", false: place}[place == "" || place == "-"], err)
				result = 5
				return true
			}
			printed, last = true, value
			out := bytes.Buffer{}
			if text, ok := value.(string); ok && parsed.has("r", "j", "raw0") {
				out.WriteString(text)
			} else if err := writer.write(&out, value, 0); err != nil {
				result = 5
				return false
			}
			switch {
			case parsed.has("raw0"):
				out.WriteByte(0)
			case !parsed.has("j"):
				out.WriteByte('\n')
			}
			if _, err := call.Stdout.Write(out.Bytes()); err != nil {
				return false
			}
		}
	}
	if parsed.has("n") {
		each(nil)
	} else {
		for ctx.Err() == nil {
			value, ok := inputs.Next()
			if !ok {
				break
			}
			if err, ok := value.(error); ok {
				fmt.Fprintf(call.Stderr, "jq: parse error: %s\n", err)
				return 5
			}
			if !each(value) {
				return result
			}
		}
	}
	switch {
	case result != 0:
		return result
	case failed:
		return 2
	case parsed.has("e") && !printed:
		return 4
	case parsed.has("e") && (last == nil || last == false):
		return 1
	}
	return 0
}

// The last part of a name, for commands that name what they make after what they read.
func baseName(name string) string { return path.Base(path.Clean(name)) }

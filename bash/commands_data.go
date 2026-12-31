package bash

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/benhoyt/goawk/interp"
	"github.com/benhoyt/goawk/parser"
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
func (self *Call) unicode() bool { return !self.isByteLocale() }

// The call's files as awk opens them.
type awkFiles struct {
	ctx  context.Context
	call *Call
	// The files that the program reads by itself, as they were given, of which the first are read already.
	inputs []string
	// The last of them, and why it couldn't be opened, for a program that asks.
	mainName, mainError string
	openCount           int
	// The program is told where files begin and end, and a line keeps its carriage return.
	marks, keepsReturns bool
	// The header that a count of lines doesn't leave out, nil for a program that counts none (counted_header.go).
	header *countedHeader
	// The number of the line that is read.
	record func() int
	// The last file that couldn't be written.
	unwritten *fs.PathError
	// A file it wrote wasn't saved.
	unsaved atomic.Bool
}

func (self *awkFiles) wrap(reader io.Reader, isInput bool) io.Reader {
	if self.keepsReturns {
		reader = &returnKeeper{reader: reader}
	}
	if isInput && self.marks {
		reader = markFile(reader)
	}
	return reader
}

// Whether the first of the input ends its lines with a carriage return and a newline, with the input to read then.
func (self *awkFiles) beginsWithReturns() (io.Reader, bool) {
	const size = 4096
	buffer, input := make([]byte, size), self.call.Stdin
	hasReturn := func(data []byte) bool {
		at := bytes.IndexByte(data, '\n')
		return 0 < at && data[at-1] == '\r'
	}
	if 0 < len(self.inputs) && self.inputs[0] != "-" {
		file, err := self.call.openInput(self.ctx, self.inputs[0])
		if err != nil {
			return input, false
		}
		defer file.Close()
		if strings.HasPrefix(self.inputs[0], deviceFolder+"/") {
			return input, false
		}
		count, _ := io.ReadFull(file, buffer)
		return input, hasReturn(buffer[:count])
	}
	if !self.call.HasInput() {
		return input, false
	}
	count, _ := input.Read(buffer)
	return io.MultiReader(bytes.NewReader(buffer[:count]), input), hasReturn(buffer[:count])
}

func (self *awkFiles) Open(name string) (fs.File, error) {
	isInput := false
	for i, input := range self.inputs {
		if input == name || path.Clean(input) == name {
			isInput, self.inputs, self.mainName, self.mainError = true, self.inputs[i+1:], input, ""
			self.openCount += 1
			break
		}
	}
	info, err := self.call.Files.Stat(self.ctx, self.call.Path(name))
	if err == nil && info.IsDir() {
		if err = self.call.folderError(self.ctx, name); isInput && err == ErrIsDirectory {
			self.call.Fail("warning: command line argument `%s' is a directory: skipped", self.mainName)
			return &awkFile{File: streamFile{Reader: strings.NewReader(""), Writer: io.Discard}, reader: strings.NewReader("")}, nil
		}
	}
	file := File(nil)
	if err == nil || strings.HasPrefix(name, deviceFolder+"/") {
		file, err = self.call.openStream(self.ctx, name, readOnly)
	}
	input := io.Reader(file)
	if isInput {
		input = self.header.reader(name, file)
	}
	if err != nil {
		if isInput && self.marks {
			self.mainError = errorText(err)
			return &awkFile{File: streamFile{Reader: strings.NewReader(""), Writer: io.Discard}, reader: markFile(strings.NewReader(""))}, nil
		}
		if isInput {
			name = self.mainName
		}
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	return &awkFile{File: file, info: info, reader: self.wrap(input, isInput)}, nil
}

func (self *awkFiles) Create(name string) (io.WriteCloser, error) { return self.write(name, writeNew) }

func (self *awkFiles) Append(name string) (io.WriteCloser, error) {
	return self.write(name, writeAppend)
}

func (self *awkFiles) write(name string, flag int) (io.WriteCloser, error) {
	file, err := self.call.openStream(self.ctx, name, flag)
	if err != nil {
		self.unwritten = &fs.PathError{Op: "open", Path: name, Err: err}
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
	info   fs.FileInfo
	reader io.Reader
}

func (self *awkFile) Stat() (fs.FileInfo, error) { return self.info, nil }

func (self *awkFile) Read(data []byte) (int, error) { return self.reader.Read(data) }

var awkOptions = optionSpec{inOrder: true, usage: 1, short: "F:v:f:e:E:i:W:l:d::D::L::o::p::bcCghIMnNOPrsStVk", long: map[string]string{"field-separator=": "F", "assign=": "v", "file=": "f",
	"source=": "e", "exec=": "E", "include=": "i", "load=": "l", "dump-variables?": "d", "debug?": "D", "lint?": "L", "pretty-print?": "o", "profile?": "p", "characters-as-bytes": "b",
	"traditional": "c", "copyright": "C", "gen-pot": "g", "help": "h", "trace": "I", "bignum": "M", "non-decimal-data": "n", "use-lc-numeric": "N", "optimize": "O", "posix": "P",
	"re-interval": "r", "no-optimize": "s", "sandbox": "S", "lint-old": "t", "version": "V", "csv": "k"}}

// The options that aren't refused, for --help.
func awkKnownOptions() optionSpec {
	known := optionSpec{long: map[string]string{}}
	for long, short := range awkOptions.long {
		if !strings.Contains(awkRefused, short) {
			known.long[long] = short
			known.short += short
		}
	}
	return known
}

const awkRefused = "dDgIlMop"

const awkUsage = `Usage: %[1]s [POSIX or GNU style options] -f progfile [--] file ...
Usage: %[1]s [POSIX or GNU style options] [--] 'program' file ...
`

// An awk program with all that runs it.
func awk(ctx context.Context, call *Call) int {
	isMawk := call.Name == "mawk"
	usage := func(text string) int {
		if text != "" {
			call.Fail("%s", text)
		}
		out := &bytes.Buffer{}
		shown := *call
		shown.Stdout = out
		shown.about(&options{given: []option{{name: "help"}}}, awkKnownOptions(), strings.TrimSuffix(fmt.Sprintf(awkUsage, call.Name), "\n"), "")
		_, _ = call.Stderr.Write(out.Bytes())
		return 1
	}
	parsed, err := parseOptions(call.Args, awkOptions)
	if err != nil {
		// GNU's says a letter without its quotes here, and of a wrong one nothing
		text := err.Error()
		if letter, ok := strings.CutPrefix(text, "option requires an argument -- "); ok {
			return usage("option requires an argument -- " + strings.Trim(letter, "'"))
		}
		return usage(text)
	}
	fail := func(text string) int {
		call.Fail("%s", text)
		return 2
	}
	unopened := func(name string, what string, err error) int {
		if isMawk {
			return fail(fmt.Sprintf("cannot open \"%s\" (%s)", name, errorText(err)))
		}
		return fail(fmt.Sprintf("fatal: cannot open %s `%s' for reading: %s", what, name, errorText(err)))
	}
	output := &awkOutput{out: call.Stdout, most: call.Settings.HoldByteCount}
	source := &awkSource{call: call, given: map[string]string{}}
	config := &interp.Config{Argv0: call.Name, Output: output, Error: call.Stderr, Environ: []string{}, Chars: call.unicode(), NewlineOutput: interp.RawNewlineMode}
	words, inPlace := parsed.operands, false
	add := func(name string, text string) {
		source.pieces = append(source.pieces, awkPiece{name: name, line: strings.Count(source.text, "\n") + 1})
		source.text += strings.TrimSuffix(text, "\n") + "\n"
	}
	set := func(name string, value string) {
		value, _ = awkUnescape(value)
		config.Vars, source.given[name] = append(config.Vars, name, value), value
	}
	for _, given := range parsed.given {
		letter, value := given.name, given.value
		if letter == "W" {
			name, rest, _ := strings.Cut(value, "=")
			word, _, err := awkOptions.longOption("--" + name)
			if err != nil {
				return usage(err.Error())
			}
			letter, value = word, rest
		}
		switch letter {
		case "h":
			return call.about(&options{given: []option{{name: "help"}}}, awkKnownOptions(), strings.TrimSuffix(fmt.Sprintf(awkUsage, call.Name), "\n"), "")
		case "V", "C":
			return call.print("%s (ur bash), as in GNU Awk 5.2.1, by GoAWK\n", call.Name)
		case "F":
			set("FS", value)
		case "v":
			name, text, ok := strings.Cut(value, "=")
			if !ok {
				return usage(fmt.Sprintf("`%s' argument to `-v' not in `var=value' form\n", value))
			}
			if name == "" || !isAwkName(name[0], true) || strings.IndexFunc(name, func(c rune) bool { return 0x7f < c || !isAwkName(byte(c), false) }) >= 0 {
				return fail(fmt.Sprintf("fatal: `%s' is not a legal variable name", name))
			}
			set(name, text)
		case "e":
			add("cmd. line", value)
		case "f", "E":
			content, err := call.scriptFile(ctx, value)
			if err != nil {
				return unopened(value, "source file", err)
			}
			if strings.HasPrefix(content, "#!") {
				// what a kernel would read
				content = "#" + content
			}
			add(value, content)
		case "i":
			if value == "inplace" {
				inPlace = true
				continue
			}
			content, err := source.library(ctx, value)
			if err != nil {
				return fail(fmt.Sprintf("fatal: cannot open source file `%s' for reading: %s", value, errorText(err)))
			}
			add(value, content)
		case "k":
			config.InputMode = interp.CSVMode
		case "b":
			config.Chars = false
		case "S":
			config.NoExec, config.NoFileWrites = true, true
		}
		if strings.Contains(awkRefused, letter) {
			return fail(fmt.Sprintf("-%s isn't supported here", letter))
		}
	}
	if source.pieces == nil {
		if len(words) == 0 {
			return usage("")
		}
		add("cmd. line", words[0])
		words = words[1:]
	}
	if call.environ != nil {
		for _, line := range exported(call.environ) {
			name, value, _ := strings.Cut(line, "=")
			config.Environ = append(config.Environ, name, value)
		}
	}
	config.Args = words
	files := &awkFiles{ctx: ctx, call: call, record: func() int { return 0 }}
	state := &awkState{ctx: ctx, call: call, source: source, files: files, arrays: map[int]*awkKeys{}, patterns: map[string]*regex{}, output: output}
	for _, word := range words {
		if name, _, ok := strings.Cut(word, "="); !ok || name == "" || !isAwkName(name[0], true) || strings.IndexFunc(name, func(c rune) bool { return 0x7f < c || !isAwkName(byte(c), false) }) >= 0 {
			files.inputs = append(files.inputs, word)
		} else {
			source.given[name] = ""
		}
	}
	say := func(err error) int {
		if mistake := (*awkMistake)(nil); errors.As(err, &mistake) {
			call.Fail("%s", mistake.text)
			return mistake.status
		}
		return fail(err.Error())
	}
	if _, ok := source.given["FS"]; !ok && config.InputMode == interp.DefaultMode {
		call.Stdin, source.keepsReturns = files.beginsWithReturns()
	}
	source.marks = inPlace
	if source.text, err = source.include(ctx, source.text, 0); err != nil {
		return say(err)
	}
	if err := errors.Join(source.read()); err != nil {
		return say(systemCause(err))
	}
	files.header = source.countedHeader()
	defer files.header.tell()
	if err := source.rewrite(); err != nil {
		return say(err)
	}
	files.marks = source.marks
	_, setsEnds := source.given["RS"]
	files.keepsReturns = !setsEnds && config.InputMode == interp.DefaultMode && !slices.ContainsFunc(source.tokens, func(token awkToken) bool { return token.kind == awkName && token.text == "RS" })
	if _, isFile := call.Stdin.(*os.File); !isFile && sharedOf(call.Stdin) == nil {
		// the commands that it runs read it too
		call.Stdin = &sharedInput{reader: call.Stdin}
	}
	config.Stdin = files.wrap(files.header.reader("-", call.Stdin), true)
	config.FileSystem = files
	config.Exec = func(ctx context.Context, line string, stdin io.Reader, stdout io.Writer, stderr io.Writer) (int, error) {
		inner := *call
		if inner.Stdout, inner.Stderr = stdout, stderr; stdin != config.Stdin {
			inner.Stdin = stdin
		}
		return inner.runText(ctx, "sh", line, nil), nil
	}
	config.Funcs = state.functions()
	// where a program was is noted for those that can fail on the way
	fails := slices.ContainsFunc(source.tokens, func(token awkToken) bool {
		return token.kind == awkSign && slices.Contains([]string{"/", "%", "/=", "%=", "-", "--"}, token.text)
	})
	program := source.output(inPlace, fails)
	compiled, err := parser.ParseProgram([]byte(program), &parser.ParserConfig{Funcs: config.Funcs})
	if err != nil {
		return say(source.explain(program, err))
	}
	for _, warning := range source.warnings {
		call.Fail("%s", warning)
	}
	runner, err := interp.New(compiled)
	if err != nil {
		return fail(err.Error())
	}
	files.record = func() int {
		number, _ := runner.Array("__record")["1"].(float64)
		return int(number)
	}
	status, err := runner.ExecuteContext(ctx, config)
	if err != nil {
		if isPipeClosed(err) || ctx.Err() != nil {
			return 1
		}
		if mistake := (*fs.PathError)(nil); errors.As(err, &mistake) {
			if !isMawk && 1 < files.openCount {
				return fail(fmt.Sprintf("%sfatal: cannot open file `%s' for reading: %s", state.where(), mistake.Path, errorText(mistake.Err)))
			}
			return unopened(mistake.Path, "file", mistake.Err)
		}
		return say(state.explain(err))
	}
	if files.unsaved.Load() && status == 0 {
		return 2
	}
	return status
}

// What stopped a program, in GNU's words.
func (self *awkState) explain(err error) error {
	if mistake := (*awkMistake)(nil); errors.As(err, &mistake) {
		return mistake
	}
	said, where := err.Error(), self.where()
	text := ""
	switch {
	case said == "division by zero":
		text = self.at() + "fatal: division by zero attempted"
	case said == "division by zero in mod":
		text = self.at() + "fatal: division by zero attempted in `%'"
	case self.files.unwritten != nil && strings.HasPrefix(said, "output redirection error"):
		text = fmt.Sprintf("%sfatal: cannot redirect to `%s': %s", where, self.files.unwritten.Path, errorText(self.files.unwritten.Err))
	case strings.HasPrefix(said, "can't call system() due"):
		text = where + "fatal: 'system' function not allowed in sandbox mode"
	case strings.HasPrefix(said, "can't write to file due"), strings.HasPrefix(said, "can't write to pipe due"):
		text = where + "fatal: redirection not allowed in sandbox mode"
	case strings.HasPrefix(said, "can't read from pipe due"):
		text = where + "fatal: redirection not allowed in sandbox mode"
	case strings.HasPrefix(said, "invalid regex "):
		pattern := strings.TrimPrefix(said, "invalid regex ")
		if quoted, quoteErr := strconv.QuotedPrefix(pattern); quoteErr == nil {
			pattern, _ = strconv.Unquote(quoted)
		}
		if _, patternErr := self.compile(pattern); patternErr != nil {
			mistake := patternErr.(*awkMistake)
			text = where + mistake.text
		}
	case strings.HasPrefix(said, "format error: got "):
		if format, at, ok := self.source.shortFormat(); ok {
			text = fmt.Sprintf("%sfatal: not enough arguments to satisfy format string\n\t`%s'\n\t%s^ ran out for this one", where, format, strings.Repeat(" ", at))
		} else {
			text = where + "fatal: not enough arguments to satisfy format string"
		}
	case strings.HasPrefix(said, "NF set to negative value: "):
		text = where + "fatal: NF set to negative value"
	}
	if text == "" {
		text = where + "fatal: " + said
	}
	return &awkMistake{status: 2, text: text}
}

// gensub, whose \1 are groups and & the whole match.
func awkSubstitute(compiled *regex, replacement string, which string, text string) string {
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
	for i, place := range compiled.FindAllSubmatchIndex([]byte(text), -1) {
		if 0 < number && i+1 != number {
			continue
		}
		out = append(out, text[from:place[0]]...)
		out = command.put(out, []byte(text), place, true)
		from = place[1]
	}
	return string(out) + text[from:]
}

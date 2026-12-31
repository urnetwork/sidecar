package bash

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// grep over a script's files and pipes. Where the caller has an index of its files, it adds a grep of its own for
// what the index answers.
var grepCommands = map[string]Command{
	"grep":  grepAs(""),
	"egrep": grepAs("E"),
	"fgrep": grepAs("F"),
}

var errGrepDone = errors.New("grep has its answer")

type grepper struct {
	call   *Call
	parsed *options
	out    *bufio.Writer
	// What a line is matched with, nil for no pattern at all.
	pattern *regex
	// Lines that are looked for as they are, which needs no pattern.
	plain *plainPatterns

	names, quiet, count, invert, only, numbers, offsets, tabs bool
	list                                                      string
	before, after, most                                       int
	end                                                       byte
	// The words of the command line are files, and not folders, so that one needs no name.
	single bool
	colors *grepColors

	matched, failed, printed bool
	watched                  *watchedSearch
	how                      regexArgs
	inNumbers                *numberSearch
}

var grepOptions = optionSpec{usage: 2, short: "EFGPe:f:ivywxcLlm:oqsbHhnTZzA:B:C:ad:D:IrRUV", long: map[string]string{
	"extended-regexp": "E", "fixed-strings": "F", "basic-regexp": "G", "perl-regexp": "P", "regexp=": "e", "file=": "f", "ignore-case": "i", "no-ignore-case": "case",
	"invert-match": "v", "word-regexp": "w", "line-regexp": "x", "count": "c", "color?": "color", "colour?": "color", "files-without-match": "L", "files-with-matches": "l",
	"max-count=": "m", "only-matching": "o", "quiet": "q", "silent": "q", "no-messages": "s", "byte-offset": "b", "with-filename": "H", "no-filename": "h", "line-number": "n",
	"initial-tab": "T", "null": "Z", "null-data": "z", "after-context=": "A", "before-context=": "B", "context=": "C", "text": "a", "binary-files=": "binary", "directories=": "d",
	"devices=": "D", "include=": "include", "exclude=": "exclude", "exclude-from=": "exclude-from", "exclude-dir=": "exclude-dir", "recursive": "r", "dereference-recursive": "R",
	"label=": "label", "line-buffered": "buffered", "group-separator=": "separator", "no-group-separator": "no-separator", "binary": "U", "help": "help", "version": "V"},
	order: "basic-regexp extended-regexp fixed-strings perl-regexp after-context before-context binary-files binary byte-offset context color colour count devices directories exclude exclude-from exclude-dir file files-with-matches files-without-match group-separator help include ignore-case no-ignore-case initial-tab label line-buffered line-number line-regexp max-count no-filename no-group-separator no-messages null null-data only-matching quiet recursive dereference-recursive regexp invert-match silent text version with-filename word-regexp"}

const grepUsage = "Usage: grep [OPTION]... PATTERNS [FILE]..."

func grepAs(kind string) Command {
	return func(ctx context.Context, call *Call) int {
		// egrep and fgrep are scripts that call it
		inner := *call
		inner.Name = "grep"
		call = &inner
		parsed, err := parseOptions(numbersAsOption(call.Args, grepOptions, "C"), grepOptions)
		if err != nil {
			call.Fail("%s", err)
			fmt.Fprintln(call.Stderr, grepUsage)
			return 2
		}
		if parsed.has("help", "V") {
			return call.about(parsed, grepOptions, grepUsage+"\nSearch for PATTERNS in each FILE.", "3.11")
		}
		search := &grepper{call: call, parsed: parsed, out: bufio.NewWriterSize(call.Stdout, call.Settings.CopyByteCount), end: '\n', tabs: parsed.has("T"),
			quiet: parsed.has("q"), count: parsed.has("c"), invert: parsed.has("v"), only: parsed.has("o"), numbers: parsed.has("n"), offsets: parsed.has("b"), list: parsed.last("l", "L"), most: -1}
		status := search.run(ctx, kind)
		if err := search.out.Flush(); err != nil && !isPipeClosed(err) {
			return 2
		}
		return status
	}
}

// Words of options with their numbers, as -5 and -n5 write them, as the option that they mean.
func numbersAsOption(args []string, spec optionSpec, name string) []string {
	out := []string{}
	for i, word := range args {
		if word == "--" {
			return append(out, args[i:]...)
		}
		if len(word) < 2 || word[0] != '-' || word[1] == '-' || strings.IndexAny(word, "0123456789") < 0 || 0 < i && takesNext(args[:i], spec) {
			out = append(out, word)
			continue
		}
		rest := word[1:]
		for rest != "" {
			digits := len(rest) - len(strings.TrimLeft(rest, "0123456789"))
			if 0 < digits {
				out, rest = append(out, "-"+name+rest[:digits]), rest[digits:]
				continue
			}
			at := strings.Index(spec.short, rest[:1])
			if 0 <= at && strings.HasPrefix(spec.short[at+1:], ":") {
				out, rest = append(out, "-"+rest), ""
				continue
			}
			out, rest = append(out, "-"+rest[:1]), rest[1:]
		}
	}
	return out
}

// Whether the last of some words is an option whose value is the next.
func takesNext(args []string, spec optionSpec) bool {
	word := args[len(args)-1]
	if len(word) < 2 || word[0] != '-' || 1 < len(args) && takesNext(args[:len(args)-1], spec) {
		return false
	}
	if strings.HasPrefix(word, "--") {
		_, whole, err := spec.longOption(word)
		return err == nil && strings.HasSuffix(whole, "=")
	}
	for i := 1; i < len(word); i++ {
		at := strings.IndexByte(spec.short, word[i])
		if 0 <= at && strings.HasPrefix(spec.short[at+1:], ":") {
			return i == len(word)-1 && !strings.HasPrefix(spec.short[at+1:], "::")
		}
	}
	return false
}

func (self *grepper) run(ctx context.Context, matcher string) int {
	call, parsed := self.call, self.parsed
	fail := func(format string, values ...any) int {
		call.Fail(format, values...)
		return 2
	}
	for _, given := range parsed.given {
		switch given.name {
		case "E", "F", "G", "P":
			if matcher != "" && matcher != given.name {
				return fail("conflicting matchers specified")
			}
			matcher = given.name
		case "A", "B", "C":
			value, ok := grepNumber(given.value)
			if !ok || value < 0 {
				return fail("%s: invalid context length argument", given.value)
			}
			if given.name != "C" {
				*map[string]*int{"A": &self.after, "B": &self.before}[given.name] = value
				continue
			}
			if !parsed.has("A") {
				self.after = value
			}
			if !parsed.has("B") {
				self.before = value
			}
		case "m":
			value, ok := grepNumber(given.value)
			if !ok {
				return fail("invalid max count")
			}
			self.most = max(-1, value)
		case "d":
			if !slices.Contains([]string{"read", "recurse", "skip"}, given.value) {
				call.Fail("invalid argument %s for '--directories'\nValid arguments are:\n  - 'read'\n  - 'recurse'\n  - 'skip'\n%s", quoteOperand(given.value), grepUsage)
				return 1
			}
		case "D":
			if given.value != "read" && given.value != "skip" {
				return fail("unknown devices method")
			}
		case "binary":
			if !slices.Contains([]string{"binary", "text", "without-match"}, given.value) {
				return fail("unknown binary-files type")
			}
		}
	}
	if err := self.setColors(); err != nil {
		return call.about(&options{}, grepOptions, grepUsage+"\nSearch for PATTERNS in each FILE.", "")
	}
	if parsed.has("z") {
		self.end = 0
	}
	patterns, given := []string{}, false
	for _, one := range parsed.given {
		switch one.name {
		case "e":
			given = true
			patterns = append(patterns, strings.Split(one.value, "\n")...)
		case "f":
			given = true
			reader, err := call.openInput(ctx, one.value)
			if err != nil {
				return fail("%s: %s", one.value, errorText(err))
			}
			content, err := call.hold(reader)
			reader.Close()
			if err != nil {
				return fail("%s: %s", one.value, errorText(err))
			}
			lines, _ := splitLines(content, '\n')
			for _, line := range lines {
				patterns = append(patterns, string(line))
			}
		}
	}
	files := parsed.operands
	if !given {
		if len(files) == 0 {
			fmt.Fprintln(call.Stderr, grepUsage)
			return 2
		}
		patterns, files = strings.Split(files[0], "\n"), files[1:]
	}
	if err := self.compile(ctx, patterns, matcher); err != nil {
		return fail("%s", err)
	}
	if (self.most == 0 || self.pattern == nil && !self.invert) && self.list != "L" {
		// nothing can match, so that nothing is read
		return 1
	}
	chosen, err := self.chosenNames(ctx)
	if err != nil {
		return fail("%s", err)
	}
	recursive, implied := false, false
	switch last := parsed.last("r", "R", "d"); last {
	case "r", "R":
		recursive = true
	case "d":
		recursive = parsed.value("d", "") == "recurse"
	}
	if self.single = len(files) < 2; len(files) == 0 {
		if files = []string{"-"}; recursive {
			files, implied = []string{"."}, true
		}
	}
	self.names = parsed.last("H", "h") == "H" || !self.single && !parsed.has("h", "H")
	if !self.invert && !self.quiet && self.list != "L" {
		self.watched = call.watchSearch(&Search{Patterns: patterns, Fixed: matcher == "F", Places: files,
			PlainBars: (matcher == "" || matcher == "G") && slices.ContainsFunc(patterns, func(pattern string) bool { return strings.Contains(strings.ReplaceAll(pattern, `\|`, ""), "|") })})
		defer func() { self.watched.end(self.matched) }()
		if self.list == "" {
			self.inNumbers = call.numberSearch(self.how, patterns, files)
			defer self.inNumbers.end()
		}
	}
	for _, name := range files {
		err := self.name(ctx, &grepWalk{chosen: chosen, recursive: recursive, implied: implied}, name)
		if err == errGrepDone {
			break
		}
		if err != nil {
			if isPipeClosed(err) {
				return 0
			}
			return fail("%s", errorText(err))
		}
	}
	if matcher != "F" && matcher != "P" && slices.ContainsFunc(patterns, hasDigitLetter) {
		call.hint(`\d is a digit only with grep -P: it stood for the letter d here. Write [0-9]`)
	}
	if (matcher == "" || matcher == "G") && !self.matched && slices.ContainsFunc(patterns, plainCount().MatchString) {
		call.hint("Without -E, grep looks for the { itself. With -E it is a count")
	}
	switch {
	case self.matched && (self.quiet || !self.failed):
		return 0
	case self.failed:
		return 2
	}
	return 1
}

// A count of lines, the most there can be for one that is larger.
func grepNumber(text string) (int, bool) {
	value, err := strconv.ParseInt(text, 10, 64)
	if errors.Is(err, strconv.ErrRange) {
		err = nil
	}
	const most = 1<<31 - 1
	return int(min(max(value, -most), most)), err == nil && !strings.HasPrefix(text, "+")
}

func (self *grepper) compile(ctx context.Context, patterns []string, matcher string) error {
	call, parsed := self.call, self.parsed
	kind := map[string]regexKind{"": regexGrepBasic, "G": regexGrepBasic, "E": regexGrepExtended, "F": regexFixed, "P": regexPerl}[matcher]
	last := parsed.last("i", "y", "case")
	args := regexArgs{kind: kind, ignoreCase: last == "i" || last == "y", words: parsed.has("w"), whole: parsed.has("x"), bytes: !call.unicode(), ctx: ctx, settings: call.Settings}
	self.how = args
	switch {
	case kind == regexPerl && len(patterns) != 1:
		return errors.New("the -P option only supports a single pattern")
	case len(patterns) == 0:
		return nil
	}
	if kind == regexFixed && !args.ignoreCase && !args.words {
		self.plain = newPlainPatterns(patterns, args.whole)
	}
	var err error
	if self.pattern, err = args.compile(patterns...); err != nil {
		return err
	}
	for _, text := range self.pattern.warnings {
		call.Fail("warning: %s", text)
	}
	return nil
}

func (self *grepper) match(line []byte) bool {
	switch {
	case self.pattern == nil:
		return self.invert
	case self.plain != nil:
		return self.plain.match(line) != self.invert
	}
	return self.pattern.Match(line) != self.invert
}

// The parts of a line that match, without empty ones.
func (self *grepper) find(line []byte) [][]int {
	if self.pattern == nil {
		return nil
	}
	return slices.DeleteFunc(self.pattern.FindAllIndex(line, -1), func(at []int) bool { return at[0] == at[1] })
}

// Texts that are looked for as they are, by their first byte.
type plainPatterns struct {
	whole  bool
	any    bool
	lines  map[string]bool
	starts [256][][]byte
}

func newPlainPatterns(patterns []string, whole bool) *plainPatterns {
	self := &plainPatterns{whole: whole, lines: map[string]bool{}}
	for _, pattern := range patterns {
		if self.lines[pattern] {
			continue
		}
		self.lines[pattern] = true
		if pattern == "" {
			self.any = !whole
			continue
		}
		self.starts[pattern[0]] = append(self.starts[pattern[0]], []byte(pattern))
	}
	return self
}

func (self *plainPatterns) match(line []byte) bool {
	if self.whole {
		return self.lines[string(line)]
	}
	if self.any {
		return true
	}
	if len(self.lines) == 1 {
		for one := range self.lines {
			return bytes.Contains(line, []byte(one))
		}
	}
	for at, c := range line {
		for _, one := range self.starts[c] {
			if bytes.HasPrefix(line[at:], one) {
				return true
			}
		}
	}
	return false
}

// What --include, --exclude and --exclude-dir say, in their order.
type grepChoice struct {
	pattern *regex
	list    string
}

func (self *grepper) chosenNames(ctx context.Context) ([]grepChoice, error) {
	chosen := []grepChoice{}
	add := func(list string, pattern string) error {
		compiled, err := globRegex(pattern)
		if err == nil {
			chosen = append(chosen, grepChoice{pattern: compiled, list: list})
		}
		return err
	}
	for _, given := range self.parsed.given {
		switch given.name {
		case "include", "exclude":
			if err := add(given.name, given.value); err != nil {
				return nil, err
			}
		case "exclude-dir":
			if err := add(given.name, strings.TrimRight(given.value, "/")); err != nil {
				return nil, err
			}
		case "exclude-from":
			content, err := self.call.scriptFile(ctx, given.value)
			if err != nil {
				return nil, fmt.Errorf("%s: %s", given.value, errorText(err))
			}
			for line := range strings.SplitSeq(strings.TrimSuffix(content, "\n"), "\n") {
				if err := add("exclude", line); err != nil {
					return nil, err
				}
			}
		}
	}
	return chosen, nil
}

// A shell's pattern for a file's name as this package's own engine takes it.
func globRegex(pattern string) (*regex, error) {
	compiled, err := globPattern(pattern)
	if err != nil {
		return nil, err
	}
	return &regex{fast: compiled, unicode: true}, nil
}

// How the words of the command line are walked.
type grepWalk struct {
	chosen []grepChoice
	// Folders are searched with all below them.
	recursive bool
	// The folder is where the script stands, which no word named, so that names are without it.
	implied bool
}

// Whether the lists leave a name out. One of the command line is also tried without the folders before it.
func (self *grepWalk) passes(name string, folder bool, typed bool) bool {
	out, any := false, false
	matches := func(pattern *regex) bool {
		if pattern.MatchString(name) {
			return true
		}
		for at := 0; typed && at < len(name); at++ {
			if name[at] == '/' && pattern.MatchString(name[at+1:]) {
				return true
			}
		}
		return false
	}
	for _, one := range self.chosen {
		if folder != (one.list == "exclude-dir") {
			continue
		}
		if !any {
			// what no pattern names goes by the first of them
			any, out = true, one.list == "include"
		}
		if matches(one.pattern) {
			out = one.list != "include"
		}
	}
	return out
}

func (self *grepper) say(name string, err error) {
	self.failed = true
	if !self.parsed.has("s") {
		self.out.Flush()
		self.call.Fail("%s: %s", name, errorText(err))
	}
}

// Searches one word of the command line, and all below it where it is a folder.
func (self *grepper) name(ctx context.Context, walk *grepWalk, name string) error {
	if name == "-" {
		return self.checked(ctx, "-", self.parsed.value("label", "(standard input)"))
	}
	info, err := self.call.Files.Stat(ctx, self.call.Path(name))
	if err != nil {
		if walk.passes(name, false, true) {
			return nil
		}
		self.say(name, err)
		return nil
	}
	if !info.IsDir() {
		if walk.passes(name, false, true) {
			return nil
		}
		return self.checked(ctx, name, name)
	}
	if !walk.recursive {
		if self.parsed.value("d", "") != "skip" {
			self.say(name, self.call.folderError(ctx, name))
		}
		return nil
	}
	if self.names = self.parsed.last("H", "h") != "h"; walk.passes(name, true, true) {
		return nil
	}
	return self.below(ctx, walk, name, 0)
}

// Why a folder can't be read as a file is: it is one, where it can be read at all.
func (self *Call) folderError(ctx context.Context, name string) error {
	if _, err := self.Files.ReadDir(ctx, self.Path(name)); errors.Is(err, fs.ErrPermission) {
		return err
	}
	return ErrIsDirectory
}

// Searches all that a folder holds.
func (self *grepper) below(ctx context.Context, walk *grepWalk, folder string, depth int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if self.call.Settings.WalkDepth <= depth {
		self.say(folder, errors.New("too many folders deep"))
		return nil
	}
	entries, err := self.call.Files.ReadDir(ctx, self.call.Path(folder))
	if err != nil {
		self.say(folder, err)
		return nil
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err == nil && isGenerated(info) {
			continue
		}
		name := joinName(folder, entry.Name())
		shown := name
		if walk.implied {
			shown = strings.TrimPrefix(name, "./")
		}
		if err == nil && info.Mode()&fs.ModeSymlink != 0 {
			if self.parsed.last("r", "R", "d") != "R" {
				continue
			}
			info, err = self.call.Files.Stat(ctx, self.call.Path(name))
		}
		if err != nil {
			self.say(shown, err)
			continue
		}
		if info.IsDir() {
			if !walk.passes(entry.Name(), true, false) {
				if err := self.below(ctx, walk, name, depth+1); err != nil {
					return err
				}
			}
			continue
		}
		if !info.Mode().IsRegular() || walk.passes(entry.Name(), false, false) {
			continue
		}
		if err := self.checked(ctx, name, shown); err != nil {
			return err
		}
	}
	return nil
}

// Searches a file and says what goes wrong with it. The error it answers ends the search.
func (self *grepper) checked(ctx context.Context, name string, shown string) error {
	err := self.file(ctx, name, shown)
	if err == nil || err == errGrepDone || isPipeClosed(err) || ctx.Err() != nil {
		return err
	}
	self.say(shown, err)
	return nil
}

// As much of a file as GNU's reads at once. A NUL in it makes all from its start on binary.
const grepBufferByteCount = 96 * 1024

// Reads a file by GNU's portions, and notes where the first with a NUL begins.
type grepInput struct {
	reader io.Reader
	buffer []byte
	unread []byte
	// How many bytes it has read, and where the NUL's portion begins, -1 for none so far.
	offset, binaryFrom int64
	// A NUL ends a line, as it does to GNU's in a file that it takes for binary.
	zaps bool
	err  error
}

func (self *grepInput) Read(data []byte) (int, error) {
	if len(self.unread) == 0 {
		if self.err != nil {
			return 0, self.err
		}
		count := 0
		for count < len(self.buffer) && self.err == nil {
			var read int
			read, self.err = self.reader.Read(self.buffer[count:])
			if count += read; read < 4*1024 {
				// a pipe that has no more for now
				break
			}
		}
		if self.unread = self.buffer[:count]; self.binaryFrom < 0 && bytes.IndexByte(self.unread, 0) >= 0 {
			self.binaryFrom = self.offset
		}
		if self.zaps && 0 <= self.binaryFrom {
			for i, c := range self.unread {
				if c == 0 {
					self.unread[i] = '\n'
				}
			}
		}
		self.offset += int64(count)
		if count == 0 {
			return 0, self.err
		}
	}
	count := copy(data, self.unread)
	self.unread = self.unread[count:]
	return count, nil
}

// One line with where it stands.
type grepLine struct {
	text   []byte
	number int
	offset int64
}

// The search of one file.
type grepFile struct {
	*grepper
	shown string
	// How wide -T makes numbers.
	width int
}

func (self *grepper) file(ctx context.Context, name string, shown string) error {
	reader, err := self.call.openInput(ctx, name)
	if err != nil {
		return err
	}
	defer reader.Close()
	if err := self.call.checkOwnOutput(name); err != nil && !self.quiet && !self.count && self.list == "" && self.most != 0 && self.most != 1 {
		return errors.New("input file is also the output")
	}
	file := &grepFile{grepper: self, shown: shown}
	if self.tabs {
		file.width = len(strconv.FormatInt(1<<63-1, 10))
		if size, ok := self.call.inputSize(ctx, name); ok {
			file.width = len(strconv.FormatInt(size, 10))
		}
	}
	kind := self.parsed.value("binary", "binary")
	switch self.parsed.last("a", "I", "binary") {
	case "a":
		kind = "text"
	case "I":
		kind = "without-match"
	}
	input := &grepInput{reader: reader, buffer: make([]byte, grepBufferByteCount), binaryFrom: -1, zaps: kind != "text" && self.end != 0}
	buffered := bufio.NewReaderSize(input, self.call.Settings.CopyByteCount)
	_, _ = buffered.Peek(1)
	isBinary := func(line grepLine) bool {
		return kind != "text" && self.end != 0 && 0 <= input.binaryFrom && input.binaryFrom <= line.offset+int64(len(line.text))
	}
	if kind == "without-match" && 0 <= input.binaryFrom && self.end != 0 {
		return nil
	}
	self.watched.file(name)
	before := []grepLine{}
	number, count, last, left := 0, 0, 0, 0
	offset := int64(0)
	prints := !self.quiet && !self.count && self.list == ""
	lines := self.call.lines(buffered, self.end)
	// a line that has bytes that are no characters isn't shown, and said to be there
	garbled := false
	put := func(line grepLine, mark byte) (binary bool) {
		if isBinary(line) {
			return true
		}
		if kind != "text" && self.call.unicode() && !utf8.Valid(line.text) {
			garbled = true
			return false
		}
		file.line(line, mark)
		return false
	}
	binary := func() error {
		self.out.Flush()
		if kind != "without-match" {
			self.call.Fail("%s: binary file matches", shown)
		}
		return nil
	}
	for {
		if number%1024 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		if self.most == 0 || self.most == count && 0 < self.most && left == 0 {
			break
		}
		text, ended, err := lines.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		number += 1
		line := grepLine{text: text, number: number, offset: offset}
		if offset += int64(len(text)); ended {
			offset += 1
		}
		if (0 <= self.most && self.most <= count) || !self.match(text) {
			if self.watched.line(number, text); !prints {
				continue
			}
			if 0 < left {
				left -= 1
				last = number
				if put(line, '-') {
					return binary()
				}
			} else if 0 < self.before {
				if before = append(before, line); self.before < len(before) {
					before = before[1:]
				}
			}
			continue
		}
		count += 1
		self.matched = true
		self.watched.end(true)
		self.inNumbers.found(text)
		if self.quiet {
			return errGrepDone
		}
		if self.list != "" {
			break
		}
		if self.count {
			continue
		}
		if isBinary(line) {
			return binary()
		}
		if first := number - len(before); self.printed && (self.parsed.has("A", "B", "C")) && (last == 0 || last+1 < first) && !self.parsed.has("no-separator") {
			self.colors.put(self.out, "se", self.parsed.value("separator", "--"))
			self.out.WriteByte('\n')
		}
		for _, one := range before {
			if put(one, '-') {
				return binary()
			}
		}
		if before = before[:0]; put(line, ':') {
			return binary()
		}
		last, left, self.printed = number, self.after, true
	}
	if garbled {
		return binary()
	}
	if self.count && !self.quiet && self.list == "" {
		if self.names {
			file.name(':')
		}
		fmt.Fprintf(self.out, "%d\n", count)
	}
	if (self.list == "l" && 0 < count || self.list == "L" && count == 0) && !self.quiet {
		self.colors.put(self.out, "fn", shown)
		if self.parsed.has("Z") {
			self.out.WriteByte(0)
		} else {
			self.out.WriteByte('\n')
		}
	}
	return self.out.Flush()
}

func (self *grepFile) name(mark byte) {
	self.colors.put(self.out, "fn", self.shown)
	if self.parsed.has("Z") {
		self.out.WriteByte(0)
		return
	}
	self.colors.put(self.out, "se", string(mark))
}

// What stands before a line, or before a part of one that is at offset.
func (self *grepFile) head(line grepLine, offset int64, mark byte, empty bool) {
	if self.names {
		self.name(mark)
	}
	if self.numbers {
		self.colors.put(self.out, "ln", fmt.Sprintf("%*d", self.width, line.number))
		self.colors.put(self.out, "se", string(mark))
	}
	if self.offsets {
		self.colors.put(self.out, "bn", fmt.Sprintf("%*d", self.width, line.offset+offset))
		self.colors.put(self.out, "se", string(mark))
	}
	if self.tabs && (self.names || self.numbers || self.offsets) && !empty {
		self.out.WriteByte('\t')
	}
}

func (self *grepFile) line(line grepLine, mark byte) {
	matching := (mark == ':') != self.invert
	if self.only {
		if matching {
			for _, at := range self.find(line.text) {
				self.head(line, int64(at[0]), mark, false)
				self.colors.put(self.out, self.colors.matchName(mark), string(line.text[at[0]:at[1]]))
				self.out.WriteByte(self.end)
			}
		}
		return
	}
	self.head(line, 0, mark, len(line.text) == 0)
	rest, lineName := line.text, ""
	if self.colors != nil {
		if lineName = "cx"; (mark == ':') != (self.invert && self.colors.reversed) {
			lineName = "sl"
		}
		if matching {
			from := 0
			for _, at := range self.find(line.text) {
				self.colors.begin(self.out, lineName)
				self.out.Write(line.text[from:at[0]])
				self.colors.finish(self.out, lineName, at[0] == from)
				self.colors.put(self.out, self.colors.matchName(mark), string(line.text[at[0]:at[1]]))
				from = at[1]
			}
			rest = line.text[from:]
		}
		if 0 < len(rest) {
			self.colors.put(self.out, lineName, string(rest))
		}
	} else {
		self.out.Write(rest)
	}
	self.out.WriteByte(self.end)
}

// The looks that --color gives each kind of text, by GREP_COLORS' names. Nil gives none.
type grepColors struct {
	nameLooks map[string]string
	// With -v, the lines that match have the look of those that are chosen.
	reversed bool
	// The rest of the line isn't cleared after each change.
	plain bool
}

var errGrepColor = errors.New("no such color")

func (self *grepper) setColors() error {
	given := self.parsed.has("color")
	switch self.parsed.value("color", "") {
	case "always", "yes", "force":
	case "never", "no", "none":
		return nil
	case "", "auto", "tty", "if-tty":
		// a script's output is no terminal
		return nil
	default:
		return errGrepColor
	}
	if !given {
		return nil
	}
	colors := &grepColors{nameLooks: map[string]string{"ms": "01;31", "mc": "01;31", "sl": "", "cx": "", "fn": "35", "ln": "32", "bn": "32", "se": "36"}}
	if old := self.call.Env("GREP_COLOR"); old != "" {
		self.call.Fail("warning: GREP_COLOR='%s' is deprecated; use GREP_COLORS='mt=%s'", old, old)
		colors.nameLooks["ms"], colors.nameLooks["mc"] = old, old
	}
	for part := range strings.SplitSeq(self.call.Env("GREP_COLORS"), ":") {
		name, look, valued := strings.Cut(part, "=")
		if strings.Trim(look, "0123456789;") != "" {
			break
		}
		switch {
		case name == "rv" && !valued:
			colors.reversed = true
		case name == "ne" && !valued:
			colors.plain = true
		case name == "mt" && valued:
			colors.nameLooks["ms"], colors.nameLooks["mc"] = look, look
		case valued:
			if _, ok := colors.nameLooks[name]; ok {
				colors.nameLooks[name] = look
			}
		}
	}
	self.colors = colors
	return nil
}

func (self *grepColors) matchName(mark byte) string {
	if mark == ':' {
		return "ms"
	}
	return "mc"
}

func (self *grepColors) begin(out *bufio.Writer, name string) {
	if self == nil || self.nameLooks[name] == "" {
		return
	}
	out.WriteString("\x1b[" + self.nameLooks[name] + "m")
	if !self.plain {
		out.WriteString("\x1b[K")
	}
}

// Ends a look, but where nothing was written in it, since the next one takes its place.
func (self *grepColors) finish(out *bufio.Writer, name string, empty bool) {
	if self == nil || self.nameLooks[name] == "" || empty {
		return
	}
	out.WriteString("\x1b[m")
	if !self.plain {
		out.WriteString("\x1b[K")
	}
}

func (self *grepColors) put(out *bufio.Writer, name string, text string) {
	self.begin(out, name)
	out.WriteString(text)
	self.finish(out, name, false)
}

// Whether a file is also what the call writes to, as with grep x a > a.
func (self *Call) checkOwnOutput(name string) error {
	output := self.output()
	if output == nil || output.isHeld() || output.name == "" {
		return nil
	}
	if input := self.inputName(name); input != "" && input == output.name {
		return os.ErrExist
	}
	return nil
}

// The whole name of an input, "" for a pipe.
func (self *Call) inputName(name string) string {
	if name == "-" {
		return self.inputFileName()
	}
	return self.Path(name)
}

// How large an input is, where that is known before it is read.
func (self *Call) inputSize(ctx context.Context, name string) (int64, bool) {
	full := self.inputName(name)
	if full == "" {
		return 0, false
	}
	info, err := self.Files.Stat(ctx, full)
	if err != nil || !info.Mode().IsRegular() {
		return 0, false
	}
	return info.Size(), true
}

package bash

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	textunicode "golang.org/x/text/encoding/unicode"
)

// ripgrep's rg over a script's files and pipes: its options, its patterns, what it passes by, and its output as a pipe gets
// it. A caller with an index of its files gives an rg of its own for those (RgIsOf).
func init() {
	grepCommands["rg"] = Rg
}

// Whether all that an rg call searches is below a folder: a caller's own rg may then answer it. A call that doesn't read is
// for that one to refuse.
func RgIsOf(call *Call, folder string) bool {
	given, paths, err := parseRgWords(call.Args)
	if err != nil {
		return true
	}
	hasPattern := slices.ContainsFunc(given, func(one rgGiven) bool {
		return slices.Contains([]string{"regexp", "file", "files", "type-list"}, one.name)
	})
	if !hasPattern && 0 < len(paths) {
		paths = paths[1:]
	}
	if len(paths) == 0 {
		if call.HasInput() {
			return false
		}
		paths = []string{"."}
	}
	for _, name := range paths {
		if strings.Contains(name, "://") {
			continue
		}
		if full := call.Path(name); name == "-" || full != folder && !strings.HasPrefix(full, folder+"/") {
			return false
		}
	}
	return true
}

type rgSearch struct {
	call    *Call
	args    *rgArgs
	pattern *regex
	// The byte that ends a line.
	end byte
	// A match may reach over lines.
	isMultiline bool
	// How the lines are printed.
	heading, showsLine, showsColumn bool

	// Of the file at hand: its name, whether its first zero byte ends the search, and whether a match ended it.
	file        string
	quitsAtZero bool
	ends        bool
	// Of the part that is printed.
	partMatches int
	isContext   bool

	out    *bufio.Writer
	failed bool
}

// Says what went wrong with a file, which goes on with the others.
func (self *rgSearch) fail(format string, values ...any) {
	self.failed = true
	self.warn(format, values...)
}

func (self *rgSearch) warn(format string, values ...any) {
	if !self.args.hidesErrors {
		self.out.Flush()
		self.call.Fail(format, values...)
	}
}

func Rg(ctx context.Context, call *Call) int {
	refuse := func(err error) int {
		call.Fail("%s", err)
		return 2
	}
	args, err := call.rgArgs()
	if err != nil {
		return refuse(err)
	}
	begun := call.now()
	self := &rgSearch{call: call, args: args, end: '\n', out: bufio.NewWriter(call.Stdout)}
	switch args.mode {
	case rgHelp:
		return self.help()
	case rgVersion:
		return call.print("rg (ur bash), as in ripgrep 14.1.1\n")
	case rgPcreVersion:
		return call.print("rg (ur bash) has the patterns of PCRE2 10.43\n")
	case rgListTypes:
		types, err := args.typeGlobs()
		if err != nil {
			return refuse(err)
		}
		for _, name := range slices.Sorted(maps.Keys(types)) {
			globs := slices.Clone(types[name])
			slices.Sort(globs)
			call.print("%s: %s\n", name, strings.Join(slices.Compact(globs), ", "))
		}
		return 0
	}
	if args.nullData {
		self.end = 0
	}
	if args.mode != rgListFiles {
		if self.pattern, err = self.compile(ctx); err != nil {
			return refuse(err)
		}
	}
	walker, err := self.walker(ctx)
	if err != nil {
		return refuse(err)
	}
	if args.mostCount == 0 && args.mode != rgListFiles || self.pattern == nil && args.mode != rgListFiles {
		// nothing can match
		return 1
	}
	paths, implicit := args.paths, len(args.paths) == 0
	if implicit {
		if paths = []string{"."}; args.mode != rgListFiles && call.HasInput() {
			paths = []string{"-"}
		}
	}
	single := false
	if len(paths) == 1 {
		info, err := call.Files.Stat(ctx, call.Path(paths[0]))
		single = paths[0] == "-" || paths[0] == "" || err != nil || !info.IsDir()
	}
	walker.ordered = single || args.sort != "" || args.threads == 1
	self.showsColumn = args.eachMatch
	if args.column != nil {
		self.showsColumn = *args.column
	}
	self.showsLine = args.eachMatch || self.showsColumn
	if args.lineNumber != nil {
		self.showsLine = *args.lineNumber
	}
	self.heading = args.heading != nil && *args.heading && !args.eachMatch
	hasName := args.eachMatch || !single
	if args.withName != nil {
		hasName = *args.withName
	}

	matched, searched, printed, stats := false, false, false, rgStats{}
	between := ""
	switch {
	case args.mode != rgLines || args.quiet:
	case self.heading:
		between = "\n"
	case (0 < args.before || 0 < args.after) && !args.noSeparator:
		between = args.separator + "\n"
	}
	visit := func(file *rgFile) bool {
		searched = true
		if args.mode == rgListFiles {
			if matched = true; args.quiet {
				return false
			}
			end := "\n"
			if args.null {
				end = "\x00"
			}
			printer := &rgPrinter{rgSearch: self, out: self.out}
			printer.look("path", self.shown(file.name))
			_, err := self.out.WriteString(end)
			return err == nil && ctx.Err() == nil
		}
		self.file, self.ends = file.name, false
		if file.name == "-" {
			self.file = "<stdin>"
		}
		printer := &rgPrinter{rgSearch: self, out: self.out}
		if hasName {
			printer.name = self.file
		}
		if printed {
			printer.between = between
		}
		start := call.now()
		found, err := self.search(ctx, file, printer)
		if err != nil {
			self.fail("%s: %s", self.file, err)
			return ctx.Err() == nil
		}
		printer.stats.elapsed = call.now().Sub(start)
		matched, printed = matched || found, printed || printer.begun
		stats.add(printer.stats)
		// a reader that is gone ends the search
		if _, err := self.out.Write(nil); err != nil || self.out.Flush() != nil {
			return false
		}
		return ctx.Err() == nil && !(matched && args.quiet && !args.stats && args.mode != rgJson)
	}
	files := []*rgFile{}
	walker.visit = visit
	collects := args.sort != "" && (args.sort != "path" || args.reversed)
	if collects {
		walker.visit = func(file *rgFile) bool {
			files = append(files, file)
			return true
		}
	}
	for _, name := range paths {
		if name == "-" {
			if !walker.visit(&rgFile{name: "-", given: true}) {
				break
			}
			continue
		}
		shown := name
		if implicit {
			shown = ""
		}
		if !walker.walk(ctx, name, shown) {
			break
		}
	}
	if collects {
		slices.SortStableFunc(files, func(x *rgFile, y *rgFile) int {
			order := 0
			switch {
			case args.sort == "path":
				order = slices.Compare(strings.Split(x.name, "/"), strings.Split(y.name, "/"))
			case x.info != nil && y.info != nil:
				order = x.info.ModTime().Compare(y.info.ModTime())
			}
			if args.reversed {
				return -order
			}
			return order
		})
		for _, file := range files {
			if !visit(file) {
				break
			}
		}
	}
	if implicit && !searched && paths[0] != "-" && args.mode != rgListFiles {
		self.fail("No files were searched, which means ripgrep probably applied a filter you didn't expect.\nRunning with --debug will show why files are being skipped.")
	}
	switch {
	case args.mode == rgJson:
		self.out.WriteString(stats.json(call.now().Sub(begun)))
	case args.stats && args.mode != rgListFiles:
		self.out.WriteString(stats.text(call.now().Sub(begun)))
	}
	self.out.Flush()
	switch {
	case ctx.Err() != nil:
		return 1
	case matched && (args.quiet || !self.failed):
		return 0
	case self.failed:
		return 2
	}
	return 1
}

func (self *rgSearch) help() int {
	options := []string{}
	for typed, flag := range rgFlags() {
		if !strings.HasPrefix(typed, "--") {
			continue
		}
		text := "      " + typed
		for letter, other := range rgFlags() {
			if len(letter) == 2 && other == flag {
				text = "  " + letter + ", " + typed
			}
		}
		if flag.takes {
			text += "=VALUE"
		}
		options = append(options, text)
	}
	slices.SortFunc(options, func(x string, y string) int {
		return cmp.Compare(x[strings.Index(x, "--"):], y[strings.Index(y, "--"):])
	})
	return self.call.print("rg (ur bash), as in ripgrep 14.1.1\n\nrg searches the current directory for lines that match a regex pattern.\n\nUSAGE:\n  rg [OPTIONS] PATTERN [PATH ...]\n\nOPTIONS:\n%s\n", strings.Join(options, "\n"))
}

func (self *rgSearch) walker(ctx context.Context) (*rgWalker, error) {
	args := self.args
	walker := &rgWalker{call: self.call, args: args, fail: self.fail, warn: self.warn}
	for i, glob := range slices.Concat(args.globs, args.foldedGlobs) {
		rule, ok, err := parseRgRule(glob, args.foldsGlobs || len(args.globs) <= i)
		if err != nil {
			return nil, err
		}
		if ok {
			walker.globs = append(walker.globs, rule)
		}
	}
	var err error
	if walker.types, walker.picksTypes, err = args.typeRules(); err != nil {
		return nil, err
	}
	for _, name := range args.ignoreFiles {
		if args.noExtraIgnore {
			break
		}
		if _, err := self.call.Files.Stat(ctx, self.call.Path(name)); err != nil {
			self.warn("%s: %s", name, rgErrorText(err))
			continue
		}
		walker.extra = append(walker.extra, walker.readRules(ctx, name, name)...)
	}
	return walker, nil
}

// The patterns of the call as one, nil where there are none.
func (self *rgSearch) compile(ctx context.Context) (*regex, error) {
	args, call := self.args, self.call
	patterns := []string{}
	for _, one := range args.patterns {
		if one.name == "regexp" {
			patterns = append(patterns, one.value)
			continue
		}
		content, err := call.scriptFile(ctx, one.value)
		if err != nil {
			return nil, fmt.Errorf("%s: %s", one.value, rgErrorText(err))
		}
		for line := range strings.Lines(content) {
			patterns = append(patterns, strings.TrimRight(line, "\r\n"))
		}
	}
	if len(patterns) == 0 {
		return nil, nil
	}
	how := regexArgs{kind: regexRust, lines: true, words: args.words, whole: args.whole, bytes: args.noUnicode, dotAll: args.multiline && args.dotAll, ctx: ctx, settings: call.Settings}
	build := func(kind regexKind) (*regex, error) {
		how := how
		how.kind, how.wide = kind, kind == regexPerl
		given := patterns
		if !args.fixed {
			given = []string{"(?:" + strings.Join(patterns, ")|(?:") + ")"}
		} else if kind == regexRust {
			how.kind = regexFixed
		}
		compiled, err := how.compile(given...)
		if err != nil {
			return nil, err
		}
		hasUpper, hasLetter := compiled.hasUpper, compiled.hasLiteral
		if args.fixed {
			whole := strings.Join(patterns, "")
			hasUpper, hasLetter = strings.IndexFunc(whole, unicode.IsUpper) >= 0, whole != ""
		}
		if args.caseMode == "ignore-case" || args.caseMode == "smart-case" && hasLetter && !hasUpper {
			how.ignoreCase = true
			compiled, err = how.compile(given...)
		}
		return compiled, err
	}
	const line = "~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~"
	perl := func() (*regex, error) {
		compiled, err := build(regexPerl)
		if at := (*regexError)(nil); errors.As(err, &at) {
			return nil, fmt.Errorf("PCRE2: error compiling pattern at offset %d: %s", at.to, at.text)
		}
		return compiled, err
	}
	compiled, err := (*regex)(nil), error(nil)
	if args.pcre {
		compiled, err = perl()
	} else {
		if compiled, err = build(regexRust); err != nil {
			err = self.explain(patterns, err)
		} else {
			err = self.check(compiled)
		}
		if err != nil && args.hybrid {
			plain, _, _ := strings.Cut(err.Error(), "\n\nConsider enabling PCRE2")
			perlCompiled, perlErr := perl()
			if perlErr != nil {
				return nil, fmt.Errorf("regex could not be compiled with either the default regex engine or with PCRE2.\n\ndefault regex engine error:\n%s\n%s\n%s\n\nPCRE2 regex engine error:\n%s", line, plain, line, perlErr)
			}
			compiled, err = perlCompiled, nil
		}
	}
	if err != nil {
		return nil, err
	}
	// what asks for the ends of the text needs all of it, as what takes the end of a line does
	compiled.node.each(func(node *regexNode) {
		self.isMultiline = self.isMultiline || args.multiline && (node.operation == regexOpTextStart || node.operation == regexOpTextEnd)
	})
	self.isMultiline = self.isMultiline || args.multiline && compiled.node.takes(rune(self.end))
	return compiled, nil
}

// What ripgrep says of a pattern that it can't read, with the place under it.
func (self *rgSearch) explain(patterns []string, err error) error {
	at := (*regexError)(nil)
	if !errors.As(err, &at) {
		return errors.New("compiled regex exceeds size limit of 104857600")
	}
	text := "(?:" + strings.Join(patterns, ")|(?:") + ")"
	before, _, _ := strings.Cut(text[:min(at.from, len(text))], "\n")
	marks := strings.Repeat(" ", utf8.RuneCountInString(before)) + strings.Repeat("^", max(1, utf8.RuneCountInString(text[min(at.from, len(text)):min(at.to, len(text))])))
	if 0 < at.other {
		marks = strings.Repeat(" ", at.other) + "^" + marks[at.other+1:]
	}
	message := fmt.Sprintf("regex parse error:\n    %s\n    %s\nerror: %s", text, marks, at.text)
	if strings.HasPrefix(at.text, "look-around") || strings.HasPrefix(at.text, "backreferences") {
		message += "\n\nConsider enabling PCRE2 with the --pcre2 flag, which can handle backreferences\nand look-around."
	}
	return errors.New(message)
}

// Refuses a pattern that asks for what no line has.
func (self *rgSearch) check(compiled *regex) error {
	var err error
	compiled.node.each(func(node *regexNode) {
		if node.operation != regexOpSet || err != nil {
			return
		}
		switch {
		case !self.args.multiline && self.end == '\n' && node.set.isOnly('\n'):
			err = errors.New("the literal \"\\n\" is not allowed in a regex\n\nConsider enabling multiline mode with the --multiline flag (or -U for short).\nWhen multiline mode is enabled, new line characters can be matched.")
		case self.args.binary != "text" && self.end != 0 && node.set.isOnly(0):
			err = errors.New("pattern contains \"\\0\" but it is impossible to match\n\nConsider enabling text mode with the --text flag (or -a for short). Otherwise,\nbinary detection is enabled and matching a NUL byte is impossible.")
		}
	})
	return err
}

// A text without the end of its last line.
func (self *rgSearch) ended(text []byte) []byte {
	if count := len(text); 0 < count && text[count-1] == self.end {
		if text = text[:count-1]; self.args.crlf {
			text = bytes.TrimSuffix(text, []byte{'\r'})
		}
	}
	return text
}

// The size of ripgrep's own buffer, which decides how much of a file is searched before a zero byte in it ends that.
const rgBufferByteCount = 64 * 1024

// Reads a file as ripgrep does: a buffer at a time, of which a zero byte makes a binary file.
type rgReader struct {
	reader io.Reader
	end    byte
	most   int
	buffer []byte
	// What is read of the buffer, and up to where it has whole lines.
	at, whole int
	over      bool
	// Zero bytes end the reading, or count as ends of lines.
	quits, converts bool
	// Where the buffer begins in the file, and the first zero byte, -1 for none.
	offset, zero int64
}

var errRgQuit = errors.New("a binary file")

// The next line with its end, or io.EOF.
func (self *rgReader) next() ([]byte, error) {
	for self.at == self.whole {
		if self.over {
			return nil, io.EOF
		}
		if err := self.fill(); err != nil {
			return nil, err
		}
	}
	size := bytes.IndexByte(self.buffer[self.at:self.whole], self.end) + 1
	if size == 0 {
		size = self.whole - self.at
	}
	self.at += size
	return self.buffer[self.at-size : self.at], nil
}

func (self *rgReader) fill() error {
	rest := copy(self.buffer, self.buffer[self.at:])
	self.offset += int64(self.at)
	self.buffer, self.at, self.whole = self.buffer[:rest], 0, 0
	for {
		if cap(self.buffer) == len(self.buffer) {
			if self.most <= len(self.buffer) {
				return errLineLimit
			}
			self.buffer = slices.Grow(self.buffer, max(rgBufferByteCount, len(self.buffer)))
		}
		from := len(self.buffer)
		count, err := self.reader.Read(self.buffer[from:cap(self.buffer)])
		self.buffer = self.buffer[:from+count]
		if 0 < count {
			fresh := self.buffer[from:]
			if at := bytes.IndexByte(fresh, 0); 0 <= at && (self.quits || self.converts) {
				if self.zero < 0 {
					self.zero = self.offset + int64(from+at)
				}
				if self.quits {
					// nothing of what was read with it is searched
					self.over = true
					return errRgQuit
				}
				for i := at; i < len(fresh); i++ {
					if fresh[i] == 0 {
						fresh[i] = self.end
					}
				}
			}
			if at := bytes.LastIndexByte(fresh, self.end); 0 <= at {
				self.whole = from + at + 1
				return nil
			}
		}
		if err != nil {
			self.over, self.whole = true, len(self.buffer)
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

// Holds what a command prints, up to a limit.
type heldOutput struct {
	bytes.Buffer
	most int64
}

func (self *heldOutput) Write(data []byte) (int, error) {
	if self.most < int64(self.Len()+len(data)) {
		return 0, errors.New("the output is too long to hold")
	}
	return self.Buffer.Write(data)
}

// Opens what a file has to search: its text, what it unpacks to, or what --pre makes of it.
func (self *rgSearch) open(ctx context.Context, file *rgFile) (io.ReadCloser, error) {
	args, call := self.args, self.call
	made := func(words []string) ([]byte, int) {
		out := &heldOutput{most: call.Settings.HoldByteCount}
		status := call.run(ctx, words, func(inner *Call) {
			inner.Stdout, inner.Stderr = out, io.Discard
			inner.Stdin = nameDevices["null"]()
		})
		return out.Bytes(), status
	}
	if args.preprocessor != "" && file.name != "-" {
		wanted := len(args.preprocessed) == 0
		for _, glob := range args.preprocessed {
			rule, ok, err := parseRgRule(glob, false)
			wanted = wanted || err == nil && ok && rgRules{rule}.answer(file.name, false) != rgNothing
		}
		if wanted {
			if _, err := call.shell.command(ctx, call, args.preprocessor); err != nil {
				return nil, fmt.Errorf("preprocessor command could not start: '\"%s\" \"%s\"': %s", args.preprocessor, file.name, rgErrorText(fs.ErrNotExist))
			}
			content, status := made([]string{args.preprocessor, file.name})
			if status != 0 {
				return nil, fmt.Errorf("preprocessor command failed: '\"%s\" \"%s\"': exit status: %d", args.preprocessor, file.name, status)
			}
			return io.NopCloser(bytes.NewReader(content)), nil
		}
	}
	if args.zipped {
		unpackers := map[string]string{".gz": "gzip -d -c", ".tgz": "gzip -d -c", ".bz2": "bzip2 -d -c", ".tbz2": "bzip2 -d -c", ".xz": "xz -d -c", ".txz": "xz -d -c", ".lz4": "lz4 -d -c",
			".zst": "zstd -q -d -c", ".zstd": "zstd -q -d -c"}
		if words := strings.Fields(unpackers[path.Ext(file.name)]); 0 < len(words) {
			if _, err := call.shell.command(ctx, call, words[0]); err == nil {
				if content, status := made(append(words, file.name)); status == 0 {
					return io.NopCloser(bytes.NewReader(content)), nil
				}
			}
		}
	}
	name := file.name
	reader, err := call.openInput(ctx, name)
	if err != nil {
		return nil, errors.New(rgErrorText(err))
	}
	return reader, nil
}

// Searches one file.
func (self *rgSearch) search(ctx context.Context, file *rgFile, printer *rgPrinter) (bool, error) {
	args, call := self.args, self.call
	source, err := self.open(ctx, file)
	if err != nil {
		return false, err
	}
	defer source.Close()
	peeked := bufio.NewReaderSize(source, rgBufferByteCount)
	reader, decoded := io.Reader(peeked), false
	first, _ := peeked.Peek(3)
	switch {
	case args.decoder != nil:
		reader, decoded = args.decoder.NewDecoder().Reader(peeked), true
	case args.encoding == "none":
	case bytes.HasPrefix(first, []byte("\xff\xfe")), bytes.HasPrefix(first, []byte("\xfe\xff")):
		reader, decoded = textunicode.UTF16(textunicode.LittleEndian, textunicode.UseBOM).NewDecoder().Reader(peeked), true
	case bytes.HasPrefix(first, []byte("\xef\xbb\xbf")):
		_, _ = peeked.Discard(3)
		decoded = true
	}
	checks := args.binary != "text" && !args.nullData
	self.quitsAtZero = checks && !file.given && args.binary != "binary"
	// a file that ripgrep maps into memory is looked at otherwise than one that it reads
	mapped := file.name != "-" && !decoded && args.preprocessor == "" && (args.mapped == "always" || args.mapped == "" && self.mapsFiles(ctx))
	core := &rgCore{rgSearch: self, ctx: ctx, printer: printer, zero: -1, line: 1, last: -1}
	if self.isMultiline || mapped {
		core.checks = checks
	}
	if self.isMultiline {
		content, err := call.hold(reader)
		if err != nil {
			return false, errors.New(rgErrorText(err))
		}
		core.sniff(content)
		if core.zero < 0 || !self.quitsAtZero {
			core.parts(content)
		}
		return printer.finish(core.searched(), core.zero), core.failure()
	}
	lines := &rgReader{reader: reader, end: self.end, most: call.Settings.LineByteCount, zero: -1, quits: self.quitsAtZero && !mapped, converts: checks && !self.quitsAtZero && !mapped}
	if mapped {
		head, _ := peeked.Peek(rgBufferByteCount)
		if core.sniff(head); 0 <= core.zero && self.quitsAtZero {
			return printer.finish(core.searched(), core.zero), nil
		}
	}
	for {
		line, err := lines.next()
		if !mapped && 0 <= lines.zero {
			core.zero = lines.zero
		}
		if err == io.EOF || err == errRgQuit {
			break
		}
		if err != nil {
			return false, errors.New(rgErrorText(err))
		}
		if !core.take(line, nil) {
			break
		}
	}
	return printer.finish(core.searched(), core.zero), core.failure()
}

// Whether ripgrep would map files into memory: for a few that are given by their names.
func (self *rgSearch) mapsFiles(ctx context.Context) bool {
	const few = 10
	if few < len(self.args.paths) || len(self.args.paths) == 0 {
		return false
	}
	for _, name := range self.args.paths {
		if info, err := self.call.Files.Stat(ctx, self.call.Path(name)); err != nil || !info.Mode().IsRegular() {
			return false
		}
	}
	return true
}

// Goes through a file's lines, and hands on those that match with the lines around them.
type rgCore struct {
	*rgSearch
	ctx     context.Context
	printer *rgPrinter
	// Each line that is printed is looked at for a zero byte.
	checks bool
	zero   int64
	// The next line's number and place, and the last one that was handed on.
	line, offset, last int64
	before             []*rgPart
	afterLeft          int
	hasMatched, handed bool
	count              int
}

func (self *rgCore) failure() error {
	if self.ctx.Err() != nil {
		return self.ctx.Err()
	}
	return nil
}

// How much of the file was searched: up to a zero byte that was found in it.
func (self *rgCore) searched() int64 {
	if 0 <= self.zero && self.zero < self.offset && !self.quitsAtZero {
		return self.zero
	}
	return self.offset
}

// Looks for a zero byte in a file's beginning.
func (self *rgCore) sniff(content []byte) {
	if at := bytes.IndexByte(content[:min(len(content), rgBufferByteCount)], 0); self.checks && 0 <= at {
		self.zero = int64(at)
	}
}

// Whether a part has a zero byte that ends the search.
func (self *rgCore) endsAt(part *rgPart) bool {
	if self.checks && self.zero < 0 {
		if at := bytes.IndexByte(part.text, 0); 0 <= at {
			self.zero = part.offset + int64(at)
			return self.quitsAtZero
		}
	}
	return false
}

// Takes a file's whole text, whose matches may reach over lines.
func (self *rgCore) parts(content []byte) {
	matches := self.pattern.FindAllSubmatchIndex(content, -1)
	lineEnd := func(from int) int {
		if at := bytes.IndexByte(content[from:], self.end); 0 <= at {
			return from + at + 1
		}
		return len(content)
	}
	// up to an end, the lines that no match reaches
	at := 0
	rest := func(to int) bool {
		for at < to {
			end := lineEnd(at)
			if !self.take(content[at:end], nil) {
				return false
			}
			at = end
		}
		return true
	}
	for i := 0; i < len(matches); {
		if len(content) <= matches[i][0] {
			break
		}
		start := bytes.LastIndexByte(content[:matches[i][0]], self.end) + 1
		end := start
		group := [][]int{}
		for ; i < len(matches) && matches[i][0] < len(content); i++ {
			// matches on lines that are next to each other go together
			if end != start && end < bytes.LastIndexByte(content[:matches[i][0]], self.end)+1 {
				break
			}
			if to := matches[i][1]; to <= start || content[to-1] != self.end {
				end = max(end, lineEnd(to))
			} else {
				end = max(end, to)
			}
			moved := slices.Clone(matches[i])
			for j := range moved {
				if 0 <= moved[j] {
					moved[j] -= start
				}
			}
			group = append(group, moved)
		}
		if !rest(start) || !self.take(content[start:end], group) {
			return
		}
		at = end
	}
	rest(len(content))
}

// Takes the next line, or with -U all that matches reach over. false ends the search.
func (self *rgCore) take(text []byte, matches [][]int) bool {
	if self.count += 1; self.count%1024 == 0 && self.ctx.Err() != nil {
		return false
	}
	part := &rgPart{text: text, line: self.line, offset: self.offset}
	self.line += int64(max(1, bytes.Count(text, []byte{self.end})))
	self.offset += int64(len(text))
	plain := self.ended(text)
	if self.isMultiline {
		part.matched = matches != nil
	} else {
		part.matched = self.pattern.Match(plain)
	}
	hits := part.matched
	if part.matched = part.matched != self.args.inverts; !part.matched {
		goesOn := !self.args.stopsOnNonmatch || !self.hasMatched || self.isMultiline
		switch {
		case 0 < self.afterLeft:
			self.afterLeft -= 1
			return !self.endsAt(part) && self.hand(part, matches, hits, true) && goesOn
		case self.args.passes:
			return self.hand(part, matches, hits, false)
		case 0 < self.args.before:
			// the text is the reader's, which goes on
			if part.text = bytes.Clone(text); len(self.before) == self.args.before {
				self.before = self.before[1:]
			}
			if hits {
				part.matches = self.places(part.text, matches)
			}
			self.before = append(self.before, part)
		}
		return goesOn
	}
	if self.endsAt(part) {
		return false
	}
	self.hasMatched = true
	if self.isGap(part) {
		self.printer.gap()
	}
	for _, one := range self.before {
		if !self.hand(one, one.matches, one.matches != nil, false) {
			return false
		}
	}
	self.before, self.afterLeft = nil, self.args.after
	return self.hand(part, matches, hits, false)
}

// Whether lines are left out before a part and those that were kept for it.
func (self *rgCore) isGap(part *rgPart) bool {
	if self.args.before == 0 && self.args.after == 0 || !self.handed {
		return false
	}
	first := part.offset
	if 0 < len(self.before) {
		first = self.before[0].offset
	}
	return self.last < first
}

// The matches of a text, where they weren't found with it.
func (self *rgCore) places(text []byte, matches [][]int) [][]int {
	if matches != nil || !self.needsPlaces() {
		return matches
	}
	return self.pattern.FindAllSubmatchIndex(self.ended(text), -1)
}

func (self *rgCore) hand(part *rgPart, matches [][]int, hits bool, after bool) bool {
	self.handed, self.last = true, part.offset+int64(len(part.text))
	if hits {
		if part.matches = self.places(part.text, matches); !self.needsPlaces() && self.args.mode == rgLines {
			part.matches = nil
		}
	}
	self.partMatches, self.isContext = len(part.matches), !part.matched
	if part.matched {
		goesOn := self.printer.matched(part, 0 <= self.zero && !self.quitsAtZero)
		self.ends = !goesOn
		return goesOn
	}
	return self.printer.context(part, after)
}

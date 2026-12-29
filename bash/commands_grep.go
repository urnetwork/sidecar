package bash

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// grep over a script's files and pipes. Where the caller has an index of its files, it adds a grep of its own for
// what the index answers.
var grepCommands = map[string]Command{
	"grep":  grepAs(regexBasic),
	"egrep": grepAs(regexExtended),
	"fgrep": grepAs(regexFixed),
}

var errGrepDone = errors.New("grep has its answer")

type grepper struct {
	call   *Call
	parsed *options
	out    *bufio.Writer
	// Whether a line, without its end, is one to print, and where its matches are.
	match func(line []byte) bool
	find  func(line []byte) [][]int

	names, quiet, count, invert, only, numbers, offsets bool
	list                                                string
	before, after, most                                 int
	end                                                 byte
	nameEnd                                             string

	matched, failed, printed bool
}

func grepAs(kind regexKind) Command {
	return func(ctx context.Context, call *Call) int {
		parsed, status := call.options(optionSpec{usage: 2, number: "C", short: "EFGPe:f:ivywxcLlm:oqsbHhnTZzA:B:C:ad:D:IrRU", long: map[string]string{
			"extended-regexp": "E", "fixed-strings": "F", "basic-regexp": "G", "perl-regexp": "P", "regexp=": "e", "file=": "f", "ignore-case": "i", "no-ignore-case": "case",
			"invert-match": "v", "word-regexp": "w", "line-regexp": "x", "count": "c", "color?": "color", "colour?": "color", "files-without-match": "L", "files-with-matches": "l",
			"max-count=": "m", "only-matching": "o", "quiet": "q", "silent": "q", "no-messages": "s", "byte-offset": "b", "with-filename": "H", "no-filename": "h", "line-number": "n",
			"initial-tab": "T", "null": "Z", "null-data": "z", "after-context=": "A", "before-context=": "B", "context=": "C", "text": "a", "binary-files=": "binary", "directories=": "d",
			"devices=": "D", "include=": "include", "exclude=": "exclude", "exclude-from=": "", "exclude-dir=": "exclude-dir", "recursive": "r", "dereference-recursive": "R",
			"label=": "label", "line-buffered": "buffered", "group-separator=": "separator", "no-group-separator": "no-separator", "binary": "U"}})
		if parsed == nil {
			return status
		}
		search := &grepper{call: call, parsed: parsed, out: bufio.NewWriterSize(call.Stdout, call.Settings.CopyByteCount), end: '\n', nameEnd: "",
			quiet: parsed.has("q"), count: parsed.has("c"), invert: parsed.has("v"), only: parsed.has("o"), numbers: parsed.has("n"), offsets: parsed.has("b"), list: parsed.last("l", "L"), most: -1}
		status = search.run(ctx, kind)
		if err := search.out.Flush(); err != nil && !isPipeClosed(err) {
			return 2
		}
		return status
	}
}

func (self *grepper) run(ctx context.Context, kind regexKind) int {
	call, parsed := self.call, self.parsed
	fail := func(format string, values ...any) int {
		call.Fail(format, values...)
		return 2
	}
	switch parsed.last("E", "F", "G", "P") {
	case "E":
		kind = regexExtended
	case "F":
		kind = regexFixed
	case "G":
		kind = regexBasic
	case "P":
		kind = regexPerl
	}
	for _, one := range []struct {
		name  string
		value *int
	}{{"A", &self.after}, {"B", &self.before}, {"m", &self.most}} {
		text := parsed.value(one.name, "")
		if one.name != "m" && !parsed.has(one.name) {
			text = parsed.value("C", "0")
		}
		if text == "" {
			continue
		}
		value, err := strconv.Atoi(text)
		if err != nil || value < 0 && one.name != "m" {
			if one.name == "m" {
				return fail("invalid max count")
			}
			return fail("%s: invalid context length argument", text)
		}
		*one.value = value
	}
	if parsed.has("z") {
		self.end = 0
	}
	if parsed.has("Z") {
		self.nameEnd = "\x00"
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
			fmt.Fprintln(call.Stderr, "Usage: grep [OPTION]... PATTERNS [FILE]...")
			return 2
		}
		patterns, files = strings.Split(files[0], "\n"), files[1:]
	}
	if err := self.compile(patterns, kind); err != nil {
		return fail("%s", err)
	}
	recursive := parsed.has("r", "R") || parsed.value("d", "") == "recurse"
	self.names = recursive || 1 < len(files)
	if len(files) == 0 {
		files = []string{"-"}
		if recursive {
			files = []string{"."}
		}
	}
	switch parsed.last("H", "h") {
	case "H":
		self.names = true
	case "h":
		self.names = false
	}
	for _, name := range files {
		if err := self.name(ctx, name, recursive, len(parsed.operands) == 0 || !given && len(parsed.operands) == 1); err == errGrepDone {
			break
		} else if err != nil {
			if isPipeClosed(err) {
				return 0
			}
			return fail("%s", errorText(err))
		}
	}
	switch {
	case self.matched && (self.quiet || !self.failed):
		return 0
	case self.failed:
		return 2
	}
	return 1
}

func (self *grepper) compile(patterns []string, kind regexKind) error {
	folds := self.parsed.last("i", "y", "case") == "i" || self.parsed.last("i", "y", "case") == "y"
	words, whole := self.parsed.has("w"), self.parsed.has("x")
	finds := []func(line []byte) [][]int{}
	matches := []func(line []byte) bool{}
	for _, pattern := range patterns {
		if kind == regexFixed && !folds && !words && !whole {
			text := []byte(pattern)
			matches = append(matches, func(line []byte) bool { return bytes.Contains(line, text) })
		}
		compiled, err := compileRegex(pattern, kind, folds, false)
		if err != nil {
			return err
		}
		if whole {
			if compiled, err = compileRegex(`^(?:`+strings.TrimPrefix(compiled.String(), "(?i)")+`)$`, regexPerl, folds, false); err != nil {
				return err
			}
		}
		if kind == regexFixed && !folds && !words && !whole {
			finds = append(finds, func(line []byte) [][]int { return compiled.FindAllIndex(line, -1) })
			continue
		}
		if !words {
			matches = append(matches, compiled.Match)
			finds = append(finds, func(line []byte) [][]int { return compiled.FindAllIndex(line, -1) })
			continue
		}
		find := func(line []byte) [][]int {
			return slices.DeleteFunc(compiled.FindAllIndex(line, -1), func(at []int) bool { return !isWord(line, at) })
		}
		finds = append(finds, find)
		matches = append(matches, func(line []byte) bool { return 0 < len(find(line)) })
	}
	self.match = func(line []byte) bool {
		return slices.ContainsFunc(matches, func(match func([]byte) bool) bool { return match(line) }) != self.invert
	}
	self.find = func(line []byte) [][]int {
		all := [][]int{}
		for _, find := range finds {
			all = append(all, find(line)...)
		}
		slices.SortStableFunc(all, func(a []int, b []int) int {
			if a[0] != b[0] {
				return a[0] - b[0]
			}
			return b[1] - a[1]
		})
		kept, end := [][]int{}, 0
		for _, at := range all {
			if end <= at[0] && at[0] < at[1] {
				kept, end = append(kept, at), at[1]
			}
		}
		return kept
	}
	return nil
}

// Whether nothing of a word stands right before or after a match.
func isWord(line []byte, at []int) bool {
	word := func(c rune) bool {
		return c == '_' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || 0x80 <= c && c != utf8.RuneError
	}
	before, _ := utf8.DecodeLastRune(line[:at[0]])
	after, _ := utf8.DecodeRune(line[at[1]:])
	return !(0 < at[0] && word(before)) && !(at[1] < len(line) && word(after))
}

// Searches one word of the command line, and all below it where it is a folder.
func (self *grepper) name(ctx context.Context, name string, recursive bool, implied bool) error {
	silent := self.parsed.has("s")
	say := func(name string, err error) {
		self.failed = true
		if !silent {
			self.out.Flush()
			self.call.Fail("%s: %s", name, errorText(err))
		}
	}
	if name == "-" {
		label := self.parsed.value("label", "(standard input)")
		return self.file(ctx, "-", label)
	}
	info, err := self.call.Files.Stat(ctx, self.call.Path(name))
	if err != nil {
		say(name, err)
		return nil
	}
	if !info.IsDir() {
		if self.call.outputFile() == self.call.Path(name) && !self.quiet {
			self.failed = true
			self.call.Fail("%s: input file is also the output", name)
			return nil
		}
		if err := self.file(ctx, name, name); err != nil {
			if err == errGrepDone || isPipeClosed(err) || ctx.Err() != nil {
				return err
			}
			say(name, err)
		}
		return nil
	}
	if !recursive {
		if self.parsed.value("d", "") != "skip" {
			say(name, ErrIsDirectory)
		}
		return nil
	}
	globbed := func(list string, name string) bool {
		return slices.ContainsFunc(self.parsed.given, func(given option) bool {
			matched, _ := path.Match(strings.TrimSuffix(given.value, "/"), name)
			return given.name == list && matched
		})
	}
	err = self.call.walk(ctx, name, self.parsed.has("R"), func(full string, info fs.FileInfo, depth int) error {
		base := path.Base(full)
		if info.IsDir() {
			if 0 < depth && globbed("exclude-dir", base) {
				return fs.SkipDir
			}
			return nil
		}
		if !info.Mode().IsRegular() || globbed("exclude", base) || self.parsed.has("include") && !globbed("include", base) {
			return nil
		}
		shown := full
		if implied {
			shown = strings.TrimPrefix(full, "./")
		}
		err := self.file(ctx, full, shown)
		if err == nil || err == errGrepDone || isPipeClosed(err) || ctx.Err() != nil {
			return err
		}
		say(shown, err)
		return nil
	}, nil)
	if err == errGrepDone || err != nil && (isPipeClosed(err) || ctx.Err() != nil) {
		return err
	}
	for _, err := range separateErrors(err) {
		unread := name
		if file := (*fs.PathError)(nil); errors.As(err, &file) {
			unread = file.Path
		}
		say(unread, err)
	}
	return nil
}

func (self *grepper) file(ctx context.Context, name string, shown string) error {
	reader, err := self.call.openInput(ctx, name)
	if err != nil {
		return err
	}
	defer reader.Close()
	buffered := bufio.NewReaderSize(reader, self.call.Settings.CopyByteCount)
	head, _ := buffered.Peek(self.call.Settings.CopyByteCount / 2)
	binary := self.end != 0 && bytes.IndexByte(head, 0) >= 0 && !self.parsed.has("a") && self.parsed.value("binary", "") != "text"
	if binary && (self.parsed.has("I") || self.parsed.value("binary", "") == "without-match") {
		return nil
	}
	prefix := func(mark byte, number int, offset int64) {
		if self.names {
			self.out.WriteString(shown)
			if self.nameEnd != "" {
				self.out.WriteString(self.nameEnd)
			} else {
				self.out.WriteByte(mark)
			}
		}
		if self.numbers {
			fmt.Fprintf(self.out, "%d%c", number, mark)
		}
		if self.offsets {
			fmt.Fprintf(self.out, "%d%c", offset, mark)
		}
		if self.parsed.has("T") && (self.names || self.numbers || self.offsets) {
			self.out.WriteByte('\t')
		}
	}
	type kept struct {
		line   []byte
		number int
		offset int64
	}
	before := []kept{}
	number, count, last, left := 0, 0, 0, 0
	offset := int64(0)
	prints := !self.quiet && !self.count && self.list == ""
	lines := self.call.lines(buffered, self.end)
	for {
		if self.most == 0 {
			break
		}
		if self.most == count && 0 < self.most && left == 0 {
			break
		}
		line, ended, err := lines.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		number += 1
		at := offset
		offset += int64(len(line))
		if ended {
			offset += 1
		}
		if (0 <= self.most && self.most <= count) || !self.match(line) {
			if !prints || self.only {
				continue
			}
			if 0 < left {
				left -= 1
				last = number
				prefix('-', number, at)
				self.out.Write(line)
				self.out.WriteByte(self.end)
			} else if 0 < self.before {
				before = append(before, kept{line: line, number: number, offset: at})
				if self.before < len(before) {
					before = before[1:]
				}
			}
			continue
		}
		count += 1
		self.matched = self.matched || self.list != "L"
		if self.quiet {
			return errGrepDone
		}
		if self.list != "" {
			break
		}
		if self.count {
			continue
		}
		if binary {
			self.out.Flush()
			self.call.Fail("%s: binary file matches", shown)
			return nil
		}
		if self.only {
			if !self.invert {
				for _, one := range self.find(line) {
					prefix(':', number, at+int64(one[0]))
					self.out.Write(line[one[0]:one[1]])
					self.out.WriteByte(self.end)
				}
			}
			continue
		}
		first := number - len(before)
		if self.printed && (0 < self.before || 0 < self.after) && (last == 0 || last+1 < first) && !self.parsed.has("no-separator") {
			self.out.WriteString(self.parsed.value("separator", "--") + "\n")
		}
		for _, one := range before {
			prefix('-', one.number, one.offset)
			self.out.Write(one.line)
			self.out.WriteByte(self.end)
		}
		before = before[:0]
		prefix(':', number, at)
		self.out.Write(line)
		self.out.WriteByte(self.end)
		last, left, self.printed = number, self.after, true
	}
	if self.count && !self.quiet && self.list == "" {
		if self.names {
			self.out.WriteString(shown)
			if self.nameEnd != "" {
				self.out.WriteString(self.nameEnd)
			} else {
				self.out.WriteByte(':')
			}
		}
		fmt.Fprintf(self.out, "%d\n", count)
	}
	if self.list == "l" && 0 < count || self.list == "L" && count == 0 {
		self.matched = true
		self.out.WriteString(shown)
		if self.nameEnd != "" {
			self.out.WriteString(self.nameEnd)
		} else {
			self.out.WriteByte('\n')
		}
	}
	return self.out.Flush()
}

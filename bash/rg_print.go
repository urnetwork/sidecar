package bash

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// What a search counts, for --stats and --json.
type rgStats struct {
	elapsed                                           time.Duration
	searches, matchedSearches, searchedBytes, printed int64
	matchedLines, matches                             int64
}

func (self *rgStats) add(other rgStats) {
	self.elapsed += other.elapsed
	self.searches += other.searches
	self.matchedSearches += other.matchedSearches
	self.searchedBytes += other.searchedBytes
	self.printed += other.printed
	self.matchedLines += other.matchedLines
	self.matches += other.matches
}

// Lines of a file that go together: one, or with -U all that some matches reach over.
type rgPart struct {
	// With the ends of its lines.
	text []byte
	// The first line's number, and its place in the file.
	line, offset int64
	// The matches in it with their groups, each a list of places. nil where they weren't asked for.
	matches [][]int
	matched bool
}

// Writes what rg finds in one file.
type rgPrinter struct {
	*rgSearch
	out *bufio.Writer
	// The file as it is printed, "" where no name is.
	name string
	// What is printed before the first line of a file that isn't the first.
	between string
	stats   rgStats
	// Matches so far, and lines after the last that are still wanted.
	count     int64
	afterLeft int
	begun     bool
}

// Whether each match of a line has to be known, and not only that there is one.
func (self *rgSearch) needsPlaces() bool {
	args := self.args
	return args.colored && *args.looks["match"] != (rgLook{}) || self.showsColumn || args.replacement != nil || args.eachMatch || args.only || args.stats || args.mode == rgJson ||
		args.mode == rgCountMatches
}

func (self *rgPrinter) write(text string) {
	count, _ := self.out.WriteString(text)
	self.stats.printed += int64(count)
}

func (self *rgLook) begin() string {
	out := "\x1b[0m"
	if self.bold {
		out += "\x1b[1m"
	}
	if self.underline {
		out += "\x1b[4m"
	}
	for i, color := range []string{self.front, self.back} {
		if color == "" {
			continue
		}
		layer := strconv.Itoa(38 + 10*i)
		codes, named := rgColorCodes[color]
		switch {
		case named && self.intense:
			out += "\x1b[" + layer + ";5;" + codes[1] + "m"
		case named:
			code, _ := strconv.Atoi(codes[0])
			out += "\x1b[" + strconv.Itoa(code+10*i) + "m"
		case strings.Contains(color, ";"):
			out += "\x1b[" + layer + ";2;" + color + "m"
		default:
			out += "\x1b[" + layer + ";5;" + color + "m"
		}
	}
	return out
}

func (self *rgPrinter) look(part string, text string) {
	if self.args.colored {
		text = self.args.looks[part].begin() + text + "\x1b[0m"
	}
	self.write(text)
}

func (self *rgPrinter) lineEnd() string {
	switch {
	case self.args.nullData:
		return "\x00"
	case self.args.crlf:
		return "\r\n"
	}
	return "\n"
}

// A name as it is printed.
func (self *rgSearch) shown(name string) string {
	if self.args.pathSeparator != "" {
		return strings.ReplaceAll(name, "/", self.args.pathSeparator)
	}
	return name
}

// What stands before a line: the file, the line, the column and the byte, each where it is asked for. A column of 0 is
// none.
func (self *rgPrinter) prelude(part *rgPart, offset int64, line int64, column int) {
	between := self.args.fieldMatch
	if !part.matched {
		between = self.args.fieldContext
	}
	if self.name != "" && !self.heading {
		self.look("path", self.shown(self.name))
		if self.args.null {
			self.write("\x00")
		} else {
			self.write(between)
		}
	}
	if self.showsLine {
		self.look("line", strconv.FormatInt(line, 10))
		self.write(between)
	}
	if self.showsColumn && 0 < column {
		self.look("column", strconv.Itoa(column))
		self.write(between)
	}
	if self.args.byteOffset {
		self.look("column", strconv.FormatInt(offset, 10))
		self.write(between)
	}
}

// Begins the file's lines.
func (self *rgPrinter) begin() {
	if self.begun {
		return
	}
	self.begun = true
	if self.between != "" {
		self.out.WriteString(self.between)
	}
	if self.heading && self.name != "" {
		self.look("path", self.shown(self.name))
		if self.args.null {
			self.write("\x00")
		} else {
			self.write(self.lineEnd())
		}
	}
}

// Writes a separator between parts that aren't next to each other.
func (self *rgPrinter) gap() {
	if self.args.mode == rgLines && !self.args.quiet && !self.args.noSeparator {
		self.write(self.args.separator + self.lineEnd())
	}
}

// Takes a part that matches. false ends the file's search.
func (self *rgPrinter) matched(part *rgPart, binary bool) bool {
	args := self.args
	counted := int64(1)
	if self.isMultiline {
		counted = int64(len(part.matches))
	}
	if self.count += counted; args.mode == rgLines || args.mode == rgJson {
		self.count += 1 - counted
	}
	isOver := 0 <= args.mostCount && args.mostCount < self.count
	if self.afterLeft = max(0, self.afterLeft-1); !isOver {
		self.afterLeft = args.after
	}
	self.stats.matches += int64(len(part.matches))
	self.stats.matchedLines += int64(max(1, bytes.Count(part.text, []byte{self.end})))
	if self.args.quiet && args.mode != rgJson || args.mode == rgNames || args.mode == rgNamesWithout {
		return args.stats
	}
	switch args.mode {
	case rgJson:
		self.jsonPart("match", part)
	case rgLines:
		if binary {
			return false
		}
		self.print(part)
	}
	return !self.isDone()
}

func (self *rgPrinter) isDone() bool {
	return 0 <= self.args.mostCount && self.args.mostCount <= self.count && (self.afterLeft == 0 || self.args.mode != rgLines && self.args.mode != rgJson)
}

// Takes a line that stands beside one that matches, or that --passthru wants.
func (self *rgPrinter) context(part *rgPart, after bool) bool {
	if after {
		self.afterLeft = max(0, self.afterLeft-1)
	}
	switch {
	case self.args.quiet && self.args.mode != rgJson:
	case self.args.mode == rgJson:
		self.jsonPart("context", part)
	case self.args.mode == rgLines:
		self.print(part)
	}
	return !self.isDone()
}

// Writes a part: its lines as they are, or its matches each for itself.
func (self *rgPrinter) print(part *rgPart) {
	self.begin()
	args := self.args
	text, matches := part.text, part.matches
	if args.replacement != nil && 0 < len(matches) {
		text, matches = self.replaced(part)
	}
	if len(matches) == 0 {
		for i, line := range self.linesOf(part, text) {
			self.prelude(part, part.offset+int64(line[0]), part.line+int64(i), 0)
			self.whole(text[line[0]:line[1]], nil)
		}
		return
	}
	if !self.isMultiline || !part.matched {
		switch {
		case args.only, args.eachMatch:
			for _, match := range matches {
				self.prelude(part, part.offset+int64(match[0]), part.line, match[0]+1)
				if args.only {
					self.whole(text[match[0]:match[1]], [][]int{{0, match[1] - match[0]}})
				} else {
					self.whole(text, [][]int{match})
				}
			}
		default:
			self.prelude(part, part.offset, part.line, matches[0][0]+1)
			self.whole(text, matches)
		}
		return
	}
	lines := self.linesOf(part, text)
	switch {
	case args.only:
		for i, line := range lines {
			from, to := self.trimmed(text, line[0], line[1])
			for _, match := range matches {
				// nor is there anything to write of a line's end alone
				if from == to || match[1] <= from || to <= match[0] || match[0] == match[1] {
					continue
				}
				self.prelude(part, part.offset+int64(match[0]), part.line+int64(i), match[0]+1)
				start, end := max(from, match[0]), min(to, match[1])
				if self.isLong(end - start) {
					self.long(text, start, end, matches)
					continue
				}
				self.look("match", string(text[start:end]))
				self.write(self.lineEnd())
			}
		}
	case args.eachMatch:
		for _, match := range matches {
			for i, line := range lines {
				if line[1] <= match[0] && i+1 < len(lines) {
					continue
				}
				self.prelude(part, part.offset+int64(line[0]), part.line+int64(i), max(0, match[0]-line[0])+1)
				from, to := self.trimmed(text, line[0], line[1])
				if self.isLong(to - from) {
					self.long(text, from, to, [][]int{match})
				} else {
					self.colored(text, from, to, [][]int{match})
					self.write(self.lineEnd())
				}
				// one line for a match, however many it reaches over
				break
			}
		}
	default:
		for i, line := range lines {
			self.prelude(part, part.offset+int64(line[0]), part.line+int64(i), matches[0][0]+1)
			from, to := self.trimmed(text, line[0], line[1])
			if self.isLong(to - from) {
				self.long(text, from, to, matches)
			} else {
				self.colored(text, from, to, matches)
				self.write(self.lineEnd())
			}
		}
	}
}

// The places of the lines of a text, their ends in them.
func (self *rgPrinter) linesOf(part *rgPart, text []byte) [][2]int {
	lines := [][2]int{}
	for from := 0; from < len(text); {
		size := bytes.IndexByte(text[from:], self.end) + 1
		if size == 0 {
			size = len(text) - from
		}
		lines = append(lines, [2]int{from, from + size})
		from += size
	}
	return lines
}

// A line without its end, and with --trim without the blanks before it.
func (self *rgPrinter) trimmed(text []byte, from int, to int) (int, int) {
	to = from + len(self.ended(text[from:to]))
	for self.args.trim && from < to && strings.IndexByte(" \t\n\v\f\r", text[from]) >= 0 {
		from += 1
	}
	return from, to
}

func (self *rgPrinter) isLong(size int) bool {
	return 0 < self.args.mostColumns && self.args.mostColumns < size
}

// Writes one line, or one match, with its end.
func (self *rgPrinter) whole(line []byte, matches [][]int) {
	from := 0
	for self.args.trim && from < len(line) && strings.IndexByte(" \t\n\v\f\r", line[from]) >= 0 {
		from += 1
	}
	if self.isLong(len(line) - from) {
		self.long(line, from, len(line), matches)
		return
	}
	end := from + len(self.ended(line[from:]))
	self.colored(line, from, end, matches)
	if self.args.crlf && end < len(line) {
		self.write(string(line[end:]))
		return
	}
	self.write(self.lineEnd())
}

// Writes a part of a text with the matches in it in their color.
func (self *rgPrinter) colored(text []byte, from int, to int, matches [][]int) {
	if !self.args.colored || *self.args.looks["match"] == (rgLook{}) {
		self.write(string(text[from:to]))
		return
	}
	for i, match := range matches {
		start, end := max(from, match[0]), min(to, match[1])
		// matches that touch are in color together
		for next := i + 1; next < len(matches) && matches[next][0] == end; next++ {
			end = min(to, matches[next][1])
		}
		if end <= start {
			continue
		}
		self.write(string(text[from:start]))
		self.look("match", string(text[start:end]))
		from = end
	}
	self.write(string(text[from:to]))
}

// Writes what stands for a line that is longer than -M allows.
func (self *rgPrinter) long(text []byte, from int, to int, matches [][]int) {
	if self.args.preview {
		// as many characters as there may be columns, those that join others with them
		end := from
		for count := 0; end < to; {
			c, size := utf8.DecodeRune(text[end:to])
			if !unicode.Is(unicode.M, c) && c != 0x200d {
				if count += 1; self.args.mostColumns < count {
					break
				}
			}
			end += size
		}
		end = from + len(self.ended(text[from:end]))
		self.colored(text, from, end, matches)
		if matches == nil {
			self.write(" [... omitted end of long line]")
		} else {
			left := 0
			for _, match := range matches {
				if end <= match[0] && match[0] < to {
					left += 1
				}
			}
			self.write(fmt.Sprintf(" [... %d more %s]", left, map[bool]string{true: "match", false: "matches"}[left == 1]))
		}
		self.write(self.lineEnd())
		return
	}
	switch {
	case matches != nil && !self.args.only:
		self.write(fmt.Sprintf("[Omitted long line with %d matches]", self.partMatches))
	case self.isContext:
		self.write("[Omitted long context line]")
	default:
		self.write("[Omitted long matching line]")
	}
	self.write(self.lineEnd())
}

// The text of a part with its matches replaced, and where what took their place stands.
func (self *rgPrinter) replaced(part *rgPart) ([]byte, [][]int) {
	out, matches, last := []byte{}, [][]int{}, 0
	for _, match := range part.matches {
		out = append(out, part.text[last:match[0]]...)
		start := len(out)
		out = self.expand(out, *self.args.replacement, part.text, match)
		matches, last = append(matches, []int{start, len(out)}), match[1]
	}
	out = append(out, part.text[last:]...)
	if !self.isMultiline {
		// -M doesn't count the line's end here
		out = self.ended(out)
	}
	return out, matches
}

// Writes what -r gives for one match: $1, $name and ${name} are its groups, and $$ a dollar.
func (self *rgPrinter) expand(out []byte, template string, text []byte, match []int) []byte {
	for at := 0; at < len(template); {
		if template[at] != '$' {
			out = append(out, template[at])
			at += 1
			continue
		}
		rest := template[at+1:]
		if strings.HasPrefix(rest, "$") {
			out, at = append(out, '$'), at+2
			continue
		}
		name, size := "", 0
		if inner, _, closed := strings.Cut(strings.TrimPrefix(rest, "{"), "}"); strings.HasPrefix(rest, "{") {
			if closed {
				name, size = inner, len(inner)+2
			}
		} else {
			for size < len(rest) && (rest[size] == '_' || '0' <= rest[size] && rest[size] <= '9' || 'a' <= rest[size]|0x20 && rest[size]|0x20 <= 'z') {
				size += 1
			}
			name = rest[:size]
		}
		if size == 0 {
			out, at = append(out, '$'), at+1
			continue
		}
		at += 1 + size
		group, err := strconv.Atoi(name)
		if err != nil {
			group = -1
			for number, one := range self.pattern.groupNames {
				if one == name {
					group = number
				}
			}
		}
		if 0 <= group && 2*group+1 < len(match) && 0 <= match[2*group] {
			out = append(out, text[match[2*group]:match[2*group+1]]...)
		}
	}
	return out
}

// Ends a file. bytes is how much of it was searched, and binary where its first zero byte is, -1 for none.
func (self *rgPrinter) finish(searched int64, binary int64) bool {
	args := self.args
	stopped := 0 <= binary && self.quitsAtZero
	self.stats.searches, self.stats.searchedBytes = 1, searched
	if 0 < self.count {
		self.stats.matchedSearches = 1
	}
	if stopped && (args.mode != rgLines && args.mode != rgJson || args.quiet) && !self.ends {
		// what was counted before it turned out to be no text doesn't stand
		self.count = 0
	}
	if args.mode == rgJson {
		self.jsonEnd(binary)
		return 0 < self.count
	}
	if args.quiet {
		return self.found()
	}
	path := func(end string) {
		self.look("path", self.shown(self.file))
		if args.null {
			end = "\x00"
		}
		self.out.WriteString(end)
	}
	printed := self.stats.printed
	switch args.mode {
	case rgLines:
		if 0 <= binary && 0 < self.count {
			if self.name != "" {
				self.look("path", self.shown(self.name))
				self.write(": ")
			}
			if stopped {
				self.write("WARNING: stopped searching binary file after match")
			} else {
				self.write("binary file matches")
			}
			self.write(fmt.Sprintf(" (found \"\\0\" byte around offset %d)\n", binary))
		}
		return 0 < self.count
	case rgCount, rgCountMatches:
		count := self.count
		if args.mode == rgCountMatches && 0 < count {
			count = self.stats.matches
		}
		if count == 0 && !args.zeros {
			break
		}
		if self.name != "" {
			path(args.fieldMatch)
		}
		self.write(strconv.FormatInt(count, 10) + self.lineEnd())
	case rgNames:
		if 0 < self.count {
			path(self.lineEnd())
		}
	case rgNamesWithout:
		if self.count == 0 {
			path(self.lineEnd())
		}
	}
	// what is no line of a file isn't counted
	self.stats.printed = printed
	return self.found()
}

func (self *rgPrinter) found() bool {
	if self.args.mode == rgNamesWithout {
		return self.count == 0
	}
	return 0 < self.count
}

// Bytes as ripgrep's JSON has them: text where they are, and base64 where they aren't.
func rgJsonText(content []byte) string {
	if !utf8.Valid(content) {
		return `{"bytes":"` + base64.StdEncoding.EncodeToString(content) + `"}`
	}
	return `{"text":` + plainJson(string(content)) + `}`
}

// A text in JSON's quotes, with nothing escaped but what has to be.
func plainJson(text string) string {
	out := &bytes.Buffer{}
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(text)
	return strings.NewReplacer(`\u2028`, "\u2028", `\u2029`, "\u2029").Replace(strings.TrimSuffix(out.String(), "\n"))
}

func (self *rgPrinter) jsonPart(kind string, part *rgPart) {
	if self.args.quiet {
		return
	}
	if !self.begun {
		self.begun = true
		self.write(`{"type":"begin","data":{"path":` + rgJsonText([]byte(self.file)) + "}}\n")
	}
	matches := []string{}
	for _, match := range part.matches {
		matches = append(matches, fmt.Sprintf(`{"match":%s,"start":%d,"end":%d}`, rgJsonText(part.text[match[0]:match[1]]), match[0], match[1]))
	}
	self.write(fmt.Sprintf(`{"type":"%s","data":{"path":%s,"lines":%s,"line_number":%d,"absolute_offset":%d,"submatches":[%s]}}`+"\n", kind, rgJsonText([]byte(self.file)), rgJsonText(part.text),
		part.line, part.offset, strings.Join(matches, ",")))
}

func (self *rgPrinter) jsonEnd(binary int64) {
	if !self.begun {
		// a file without a line to show isn't counted either
		if self.count == 0 {
			self.stats = rgStats{}
		}
		return
	}
	offset := "null"
	if 0 <= binary {
		offset = strconv.FormatInt(binary, 10)
	}
	stats := self.stats
	seconds, nanoseconds, human := rgElapsed(stats.elapsed)
	fmt.Fprintf(self.out, `{"type":"end","data":{"path":%s,"binary_offset":%s,"stats":{"elapsed":{"secs":%d,"nanos":%d,"human":"%s"},"searches":%d,"searches_with_match":%d,"bytes_searched":%d,"bytes_printed":%d,"matched_lines":%d,"matches":%d}}}`+"\n",
		rgJsonText([]byte(self.file)), offset, seconds, nanoseconds, human, stats.searches, stats.matchedSearches, stats.searchedBytes, stats.printed, stats.matchedLines, stats.matches)
}

func rgElapsed(elapsed time.Duration) (seconds int64, nanoseconds int64, human string) {
	return int64(elapsed / time.Second), int64(elapsed % time.Second), fmt.Sprintf("%.6fs", elapsed.Seconds())
}

// The summary that ends --json.
func (self rgStats) json(total time.Duration) string {
	seconds, nanoseconds, human := rgElapsed(total)
	inner, innerNanoseconds, innerHuman := rgElapsed(self.elapsed)
	return fmt.Sprintf(`{"data":{"elapsed_total":{"human":"%s","nanos":%d,"secs":%d},"stats":{"bytes_printed":%d,"bytes_searched":%d,"elapsed":{"human":"%s","nanos":%d,"secs":%d},"matched_lines":%d,"matches":%d,"searches":%d,"searches_with_match":%d}},"type":"summary"}`+"\n",
		human, nanoseconds, seconds, self.printed, self.searchedBytes, innerHuman, innerNanoseconds, inner, self.matchedLines, self.matches, self.searches, self.matchedSearches)
}

// What --stats ends with.
func (self rgStats) text(total time.Duration) string {
	return fmt.Sprintf("\n%d matches\n%d matched lines\n%d files contained matches\n%d files searched\n%d bytes printed\n%d bytes searched\n%.6f seconds spent searching\n%.6f seconds\n",
		self.matches, self.matchedLines, self.matchedSearches, self.searches, self.printed, self.searchedBytes, self.elapsed.Seconds(), total.Seconds())
}

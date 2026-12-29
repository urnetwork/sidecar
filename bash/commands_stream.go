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
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/width"
)

// Commands that pass an input through: cat, head, tail, tac, rev, nl, wc and tee.
var streamCommands = map[string]Command{
	"cat":  cat,
	"head": head,
	"tail": tail,
	"tac":  tac,
	"rev":  rev,
	"nl":   nl,
	"wc":   wc,
	"tee":  tee,
}

func cat(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "AbeEnstTuv", order: "number-nonblank number squeeze-blank show-nonprinting show-ends show-tabs show-all", long: map[string]string{
		"show-all": "A", "number-nonblank": "b", "show-ends": "E", "number": "n", "squeeze-blank": "s", "show-tabs": "T", "show-nonprinting": "v"}})
	if parsed == nil {
		return status
	}
	showEnds, showTabs := parsed.has("A", "e", "E"), parsed.has("A", "t", "T")
	showControls := parsed.has("A", "e", "t", "v")
	numberFilled, squeeze := parsed.has("b"), parsed.has("s")
	number := parsed.has("n") || numberFilled
	each := func(visit func(reader io.Reader) error) int {
		return call.eachInput(ctx, parsed.operands, func(name string, reader io.Reader) error {
			if call.isOwnOutput(ctx, name) {
				return errOwnOutput
			}
			return visit(reader)
		})
	}
	if !showEnds && !showTabs && !showControls && !number && !squeeze {
		return each(func(reader io.Reader) error {
			_, err := io.CopyBuffer(struct{ io.Writer }{call.Stdout}, struct{ io.Reader }{reader}, make([]byte, call.Settings.CopyByteCount))
			return err
		})
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	// a file's last line without an end goes on in the next file's first, and so does a \r that may stand before one
	count, blank, begun, returned := 0, 0, false, false
	status = each(func(reader io.Reader) error {
		return call.lines(reader, '\n').each(func(line []byte, ended bool) error {
			if !begun {
				if len(line) == 0 && ended {
					blank += 1
					if squeeze && 1 < blank {
						return nil
					}
				} else {
					blank = 0
				}
				if number && !(numberFilled && len(line) == 0 && ended) {
					count += 1
					fmt.Fprintf(out, "%6d\t", count)
				}
			}
			if returned {
				if len(line) == 0 {
					out.WriteString("^M")
				} else {
					out.WriteByte('\r')
				}
			}
			returned = showEnds && !showControls && bytes.HasSuffix(line, []byte("\r"))
			if returned {
				line = line[:len(line)-1]
			}
			out.Write(visible(line, showControls, showTabs))
			begun = !ended
			if ended {
				if returned {
					out.WriteString("^M")
				}
				if showEnds {
					out.WriteByte('$')
				}
				out.WriteByte('\n')
				returned = false
			}
			return out.Flush()
		})
	})
	if returned {
		out.WriteByte('\r')
	}
	return status
}

// A line as cat -v and -T show it.
func visible(line []byte, controls bool, tabs bool) []byte {
	if !controls && !tabs {
		return line
	}
	shown := make([]byte, 0, len(line))
	for _, c := range line {
		if c == '\t' {
			if tabs {
				shown = append(shown, '^', 'I')
			} else {
				shown = append(shown, c)
			}
			continue
		}
		if !controls {
			shown = append(shown, c)
			continue
		}
		if 0x80 <= c {
			shown = append(shown, 'M', '-')
			c -= 0x80
		}
		switch {
		case c < 0x20:
			shown = append(shown, '^', c+0x40)
		case c == 0x7f:
			shown = append(shown, '^', '?')
		default:
			shown = append(shown, c)
		}
	}
	return shown
}

var errNumber = errors.New("invalid number")

// Digits and one of GNU's multipliers: b for 512, K for 1024, KB for 1000 and so on.
func parseSize(text string) (int64, error) {
	end := strings.IndexFunc(text, func(c rune) bool { return c < '0' || '9' < c })
	if end < 0 {
		end = len(text)
	}
	if end == 0 {
		return 0, errNumber
	}
	count, err := strconv.ParseInt(text[:end], 10, 64)
	if err != nil {
		return 0, errNumber
	}
	suffix := text[end:]
	if suffix == "" {
		return count, nil
	}
	if suffix == "b" {
		return count * 512, nil
	}
	power := strings.IndexByte("KMGTPE", suffix[0]&^0x20) + 1
	base := int64(1024)
	switch suffix[1:] {
	case "", "iB":
	case "B":
		base = 1000
	default:
		return 0, errNumber
	}
	if power == 0 {
		return 0, errNumber
	}
	for range power {
		if (1<<63-1)/base < count {
			return 0, errNumber
		}
		count *= base
	}
	return count, nil
}

// Digits and one of the multipliers that suffixes names, as GNU's xstrtoumax takes them: b is 512, K 1024, KB 1000 and
// KiB 1024. A suffix alone means one of it. A number past the largest is the largest, and over is set.
func parseUnits(text string, suffixes string) (count int64, over bool, err error) {
	text = strings.TrimPrefix(strings.TrimLeft(text, " \t\n\v\f\r"), "+")
	end := 0
	for end < len(text) && '0' <= text[end] && text[end] <= '9' {
		if (math.MaxInt64-int64(text[end]-'0'))/10 < count {
			count, over = math.MaxInt64, true
		} else if !over {
			count = count*10 + int64(text[end]-'0')
		}
		end += 1
	}
	suffix := text[end:]
	if suffix == "" {
		if end == 0 {
			return 0, false, errNumber
		}
		return count, over, nil
	}
	if strings.IndexByte(suffixes, suffix[0]) < 0 {
		return 0, false, errNumber
	}
	if end == 0 {
		count = 1
	}
	base, power := int64(1024), 1
	switch suffix[0] {
	case 'b':
		base = 512
	case 'c':
		base = 1
	case 'w':
		base = 2
	default:
		power = strings.IndexByte("KMGTPEZYRQ", suffix[0]&^0x20) + 1
		switch suffix[1:] {
		case "", "iB":
		case "B":
			base = 1000
		default:
			return 0, false, errNumber
		}
		suffix = suffix[:1]
	}
	if 1 < len(suffix) {
		return 0, false, errNumber
	}
	for range power {
		if math.MaxInt64/base < count {
			return math.MaxInt64, true, nil
		}
		count *= base
	}
	return count, over, nil
}

// The multipliers head, tail and split take.
const countSuffixes = "bkKmMGTPEZYRQ"

// Why a number is refused that is one.
const (
	outOfRange = "Numerical result out of range"
	tooLarge   = "Value too large for defined data type"
)

// A whole number from least to most. It says what is wrong with any other, small and large being why one that is out of
// them is refused.
func (self *Call) number(what string, text string, least int64, most int64, small string, large string) (int64, bool) {
	digits, minus := strings.CutPrefix(strings.TrimLeft(text, " \t\n\v\f\r"), "-")
	value, over, err := parseUnits(digits, "")
	if err != nil || minus && strings.HasPrefix(digits, "+") {
		self.Fail("%s: %s", what, self.quoteWord(text))
		return 0, false
	}
	if minus {
		value = -value
	}
	reason := ""
	switch {
	case value < least || over && minus:
		reason = small
	case most < value || over:
		reason = large
	default:
		return value, true
	}
	self.Fail("%s: %s: %s", what, self.quoteWord(text), reason)
	return 0, false
}

// A whole number from least to most, as number takes one, for an option that takes no minus.
func (self *Call) unsigned(what string, text string, least int64, most int64, small string, large string) (int64, bool) {
	if strings.HasPrefix(strings.TrimLeft(text, " \t\n\v\f\r"), "-") {
		self.Fail("%s: %s", what, self.quoteWord(text))
		return 0, false
	}
	return self.number(what, text, least, most, small, large)
}

// The one of an option's words that a value names, whole or by its beginning. Each choice is the words that mean the
// same, with ", " between them. After a mistake it has said so and answers "".
func (self *Call) choice(option string, value string, choices ...string) string {
	found := []string{}
	for _, choice := range choices {
		for word := range strings.SplitSeq(choice, ", ") {
			if word == value {
				return word
			}
			if strings.HasPrefix(word, value) {
				word, _, _ = strings.Cut(choice, ", ")
				if !slices.Contains(found, word) {
					found = append(found, word)
				}
			}
		}
	}
	if len(found) == 1 {
		return found[0]
	}
	what := "invalid"
	if 0 < len(found) {
		what = "ambiguous"
	}
	self.Fail("%s argument %s for %s", what, self.quoteWord(value), self.quoteWord("--"+option))
	fmt.Fprintln(self.Stderr, "Valid arguments are:")
	for _, choice := range choices {
		fmt.Fprintf(self.Stderr, "  - '%s'\n", strings.ReplaceAll(choice, ", ", "', '"))
	}
	return ""
}

const defaultLineCount = 10

// What head and tail have been asked for.
type endsOfFiles struct {
	call *Call
	out  *bufio.Writer
	last bool
	// By bytes, and not by lines that end is after.
	byBytes bool
	end     byte
	count   int64
	// tail: from the count-th on. head: all but the last count.
	turned bool
	// The files' names before them, "" for where there are several.
	titles string
	begun  bool

	// tail goes on with what is added.
	follows bool
	// By its name, so that it may go and come again, and where it isn't there yet.
	byName   bool
	retries  bool
	interval time.Duration
	// The one that the last title was for.
	titled *followedFile
}

func head(ctx context.Context, call *Call) int {
	self := &endsOfFiles{call: call, out: bufio.NewWriterSize(call.Stdout, call.Settings.CopyByteCount), end: '\n', count: defaultLineCount}
	defer self.out.Flush()
	if 0 < len(call.Args) && 1 < len(call.Args[0]) && call.Args[0][0] == '-' && isDigits(call.Args[0][1:2]) {
		// the first word may be a number with letters after it
		word := call.Args[0][1:]
		letters := strings.TrimLeft(word, "0123456789")
		digits, multiplier := word[:len(word)-len(letters)], ""
		for _, letter := range letters {
			switch letter {
			case 'c':
				self.byBytes, multiplier = true, ""
			case 'b', 'k', 'm':
				self.byBytes, multiplier = true, string(letter)
			case 'l':
				self.byBytes = false
			case 'q', 'v':
				self.titles = string(letter)
			case 'z':
				self.end = 0
			default:
				return call.Fail("invalid trailing option -- %c", letter)
			}
		}
		count, _, err := parseUnits(digits+multiplier, countSuffixes)
		if err != nil {
			return self.failCount(word)
		}
		self.count, call.Args = count, call.Args[1:]
	}
	parsed, status := call.options(optionSpec{short: "c:n:qvz", noDigits: true, order: "bytes lines quiet silent verbose zero-terminated",
		long: map[string]string{"bytes=": "c", "lines=": "n", "quiet": "q", "silent": "q", "verbose": "v", "zero-terminated": "z"}})
	if parsed == nil {
		return status
	}
	for _, given := range parsed.given {
		switch given.name {
		case "c", "n":
			self.byBytes, self.turned = given.name == "c", strings.HasPrefix(given.value, "-")
			text := strings.TrimPrefix(given.value, "-")
			count, _, err := parseUnits(text, countSuffixes)
			if err != nil {
				return self.failCount(text)
			}
			self.count = count
		case "q", "v":
			self.titles = given.name
		case "z":
			self.end = 0
		default:
			return call.Fail("invalid trailing option -- %s", given.name)
		}
	}
	return self.each(ctx, parsed.operands, func(name string, reader io.Reader) error {
		input, _ := reader.(*inputFile)
		switch {
		case self.turned:
			return self.copyLast(reader, input)
		case self.byBytes:
			_, err := io.CopyN(self.out, reader, self.count)
			if err == io.EOF {
				return nil
			}
			return err
		}
		return self.copyFirst(ctx, reader, input != nil && call.inputFileName() != "")
	})
}

func (self *endsOfFiles) failCount(text string) int {
	what := "lines"
	if self.byBytes {
		what = "bytes"
	}
	return self.call.Fail("invalid number of %s: %s", what, self.call.quoteWord(text))
}

// The name of an input as a title and a message say it.
func inputTitle(name string) string {
	if name == "-" {
		return "standard input"
	}
	return name
}

// Says that a name can't be opened to read, as most commands that read one file after another do.
func (self *Call) failOpen(name string, err error) int {
	return self.Fail("cannot open %s for reading: %s", self.quoteFile(name), errorText(err))
}

// Calls visit with each input, under its title where there is one.
func (self *endsOfFiles) each(ctx context.Context, names []string, visit func(name string, reader io.Reader) error) int {
	if len(names) == 0 {
		names = []string{"-"}
	}
	if self.titles == "" && len(names) == 1 {
		self.titles = "q"
	}
	status := 0
	for _, name := range names {
		if ctx.Err() != nil {
			return 1
		}
		reader, err := self.call.openInput(ctx, name)
		if err != nil {
			status = self.call.failOpen(name, err)
			continue
		}
		self.title(name)
		stream := io.Reader(reader)
		if name == "-" {
			stream = self.call.Stdin
		}
		err = visit(name, stream)
		_ = reader.Close()
		flushErr := self.out.Flush()
		if err != nil && !isPipeClosed(err) {
			status = self.call.Fail("error reading %s: %s", self.call.quoteFile(inputTitle(name)), errorText(err))
		}
		if flushErr != nil {
			return 1
		}
	}
	return status
}

func (self *endsOfFiles) title(name string) {
	if self.titles == "q" {
		return
	}
	if self.begun {
		self.out.WriteByte('\n')
	}
	self.begun = true
	fmt.Fprintf(self.out, "==> %s <==\n", inputTitle(name))
}

// How much head reads at once, so that what it takes from a pipe and doesn't print is as much as GNU's takes.
const headByteCount = 8 * 1024

// The first count lines. With exact set, nothing after them is taken, since another command goes on with it: no line is
// shorter than its end, so that as many bytes as there are lines to come are never too many.
func (self *endsOfFiles) copyFirst(ctx context.Context, reader io.Reader, exact bool) error {
	buffer := make([]byte, headByteCount)
	for left := self.count; 0 < left; {
		part := buffer
		if exact && left < headByteCount {
			part = buffer[:left]
		}
		count, err := reader.Read(part)
		part = part[:count]
		for at, c := range part {
			if c == self.end {
				if left -= 1; left == 0 {
					part = part[:at+1]
					break
				}
			}
		}
		if _, err := self.out.Write(part); err != nil {
			return err
		}
		if err := self.out.Flush(); err != nil {
			return err
		}
		if err == io.EOF {
			return nil
		}
		if err = cmp.Or(err, ctx.Err()); err != nil {
			return err
		}
	}
	return nil
}

func tail(ctx context.Context, call *Call) int {
	self := &endsOfFiles{call: call, out: bufio.NewWriterSize(call.Stdout, call.Settings.CopyByteCount), last: true, end: '\n', count: defaultLineCount, interval: call.Settings.FollowInterval}
	defer self.out.Flush()
	self.takeOldForm()
	parsed, status := call.options(optionSpec{short: "c:n:fFqs:vz", noDigits: true, order: "bytes follow lines max-unchanged-stats pid quiet retry silent sleep-interval verbose zero-terminated",
		long: map[string]string{"bytes=": "c", "lines=": "n", "quiet": "q", "silent": "q", "verbose": "v", "zero-terminated": "z", "follow?": "follow", "retry": "retry",
			"pid=": "pid", "sleep-interval=": "s", "max-unchanged-stats=": "unchanged"}})
	if parsed == nil {
		return status
	}
	for _, given := range parsed.given {
		switch given.name {
		case "c", "n":
			self.byBytes = given.name == "c"
			self.turned = self.turned || strings.HasPrefix(given.value, "+")
			text := strings.TrimPrefix(given.value, "-")
			count, _, err := parseUnits(text, countSuffixes)
			if err != nil {
				return self.failCount(text)
			}
			self.count = count
		case "f":
			self.follows = true
		case "F":
			self.follows, self.byName, self.retries = true, true, true
		case "follow":
			how := "descriptor"
			if given.joined {
				if how = call.choice("follow", given.value, "descriptor", "name"); how == "" {
					return 1
				}
			}
			self.follows, self.byName = true, how == "name"
		case "retry":
			self.retries = true
		case "q", "v":
			self.titles = given.name
		case "z":
			self.end = 0
		case "s":
			seconds, err := strconv.ParseFloat(given.value, 64)
			if err != nil || !(0 <= seconds) {
				return call.Fail("invalid number of seconds: %s", call.quoteWord(given.value))
			}
			self.interval = time.Duration(min(seconds, call.Settings.SleepTimeout.Seconds()) * float64(time.Second))
		case "pid":
			if _, _, err := parseUnits(given.value, ""); err != nil {
				return call.Fail("invalid PID: %s", call.quoteWord(given.value))
			}
		case "unchanged":
			if _, _, err := parseUnits(given.value, ""); err != nil {
				return call.Fail("invalid maximum number of unchanged stats between opens: %s", call.quoteWord(given.value))
			}
		default:
			return call.Fail("option used in invalid context -- %s", given.name)
		}
	}
	if self.retries && !self.follows {
		call.Fail("warning: --retry ignored; --retry is useful only when following")
	}
	if self.retries && self.follows && !self.byName {
		call.Fail("warning: --retry only effective for the initial open")
	}
	if parsed.has("pid") {
		if !self.follows {
			call.Fail("warning: PID ignored; --pid=PID is useful only when following")
		}
		// no process has that number here, so that it is over already
		self.follows = false
	}
	names := parsed.operands
	if len(names) == 0 {
		names = []string{"-"}
	}
	if self.follows {
		return self.follow(ctx, names)
	}
	return self.each(ctx, names, func(_ string, reader io.Reader) error { return self.copyEnd(reader) })
}

// Takes the form that POSIX had once, a number with letters after it as the one option: tail -5, tail -2c, tail +3f.
func (self *endsOfFiles) takeOldForm() {
	args := self.call.Args
	isOption := func(word string) bool { return 1 < len(word) && word[0] == '-' }
	if !(len(args) == 1 || len(args) == 2 && !isOption(args[1]) || 2 <= len(args) && len(args) <= 3 && args[1] == "--") {
		return
	}
	word := args[0]
	if word == "" || word[0] != '+' && word[0] != '-' || word == "-" || word == "-c" {
		return
	}
	letters := strings.TrimLeft(word[1:], "0123456789")
	digits := word[1 : len(word)-len(letters)]
	unit, follows := "l", strings.HasSuffix(letters, "f")
	if letters = strings.TrimSuffix(letters, "f"); letters != "" {
		unit = letters
	}
	if unit != "b" && unit != "c" && unit != "l" {
		return
	}
	count := int64(defaultLineCount)
	if digits != "" {
		count, _, _ = parseUnits(digits, "")
	}
	if unit == "b" {
		// blocks, which are as many bytes
		const blockByteCount = 512
		count = min(count, math.MaxInt64/blockByteCount) * blockByteCount
	}
	self.count, self.byBytes, self.turned, self.follows = count, unit != "l", word[0] == '+', follows
	self.call.Args = args[1:]
}

// How long tail -f waits at least between two looks, whatever -s says.
const leastFollowInterval = 10 * time.Millisecond

// A file that tail goes on with.
type followedFile struct {
	// As it was given, and where it is.
	name string
	full string
	// How much of it has been read, and when it had last changed.
	byteCount int64
	changed   time.Time
	missing   bool
}

type countingReader struct {
	io.Reader
	byteCount int64
}

func (self *countingReader) Read(buffer []byte) (int, error) {
	count, err := self.Reader.Read(buffer)
	self.byteCount += int64(count)
	return count, err
}

// Writes the end of each file, and then what is added to them, until the context ends or nobody reads any more. A name
// is looked at again and again, since these files say nothing by themselves.
func (self *endsOfFiles) follow(ctx context.Context, names []string) int {
	if self.titles == "" && len(names) == 1 {
		self.titles = "q"
	}
	status, files, lasting := 0, []*followedFile{}, false
	for _, name := range names {
		file := &followedFile{name: name, full: self.call.Path(name)}
		if name == "-" {
			file.full = self.call.inputFileName()
		}
		reader, err := self.call.openInput(ctx, name)
		if err != nil {
			status, lasting = self.call.failOpen(name, err), true
			if file.missing = true; self.retries {
				files = append(files, file)
			}
			continue
		}
		self.title(name)
		self.titled = file
		counted := &countingReader{Reader: reader}
		err = self.copyEnd(counted)
		_ = reader.Close()
		if self.out.Flush() != nil {
			return 1
		}
		file.byteCount = counted.byteCount
		switch {
		case err != nil:
			lasting = true
			status = self.call.Fail("error reading %s: %s", self.call.quoteFile(inputTitle(name)), errorText(err))
			if errors.Is(err, ErrIsDirectory) {
				lasts := "; giving up on this name"
				if self.byName && self.retries {
					lasts = ""
				}
				self.call.Fail("%s: cannot follow end of this type of file%s", self.call.quoteName(name), lasts)
			}
		case file.full != "":
			// a pipe ends by itself, and there is nothing after that
			lasting = true
			files = append(files, file)
		}
	}
	for lasting {
		if len(files) == 0 {
			return self.call.Fail("no files remaining")
		}
		select {
		case <-ctx.Done():
			return status
		case <-time.After(max(self.interval, leastFollowInterval)):
		}
		if output, ok := self.call.Stdout.(*pipeOutput); ok && output.isReaderGone() {
			return status
		}
		files = slices.DeleteFunc(files, func(file *followedFile) bool { return !self.copyAdded(ctx, file) })
		if self.out.Flush() != nil {
			return 1
		}
	}
	return status
}

// Writes what a file has more than before, and answers whether to go on with it.
func (self *endsOfFiles) copyAdded(ctx context.Context, file *followedFile) bool {
	call := self.call
	info, err := call.Files.Stat(ctx, file.full)
	if err != nil {
		if self.byName && !file.missing && ctx.Err() == nil {
			file.missing = true
			call.Fail("%s has become inaccessible: %s", call.quoteFile(file.name), errorText(err))
		}
		return self.retries || !self.byName
	}
	if file.missing {
		file.missing, file.byteCount = false, 0
		call.Fail("%s has appeared;  following new file", call.quoteFile(file.name))
	}
	if info.Size() < file.byteCount {
		file.byteCount = 0
		call.Fail("%s: file truncated", call.quoteName(file.name))
	} else if info.Size() == file.byteCount && info.ModTime().Equal(file.changed) {
		return true
	}
	file.changed = info.ModTime()
	reader, err := call.Files.Open(ctx, file.full, readOnly)
	if err != nil {
		return true
	}
	defer reader.Close()
	if _, err := io.CopyN(io.Discard, reader, file.byteCount); err != nil {
		return true
	}
	added := bufio.NewReader(reader)
	if _, err := added.Peek(1); err != nil {
		return true
	}
	if self.titled != file {
		self.title(file.name)
		self.titled = file
	}
	count, err := io.Copy(self.out, added)
	file.byteCount += count
	return err == nil
}

// The end of one input, as it was asked for.
func (self *endsOfFiles) copyEnd(reader io.Reader) error {
	if self.turned {
		return self.copyFrom(reader)
	}
	return self.copyLast(reader, nil)
}

// From the count-th on, the first being 1.
func (self *endsOfFiles) copyFrom(reader io.Reader) error {
	if self.byBytes {
		if _, err := io.CopyN(io.Discard, reader, max(0, self.count-1)); err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		_, err := io.Copy(self.out, reader)
		return err
	}
	number := int64(0)
	return self.call.lines(reader, self.end).each(func(line []byte, ended bool) error {
		if number += 1; number < self.count {
			return nil
		}
		return self.writeLine(line, ended)
	})
}

func (self *endsOfFiles) writeLine(line []byte, ended bool) error {
	_, err := self.out.Write(line)
	if ended {
		err = self.out.WriteByte(self.end)
	}
	return err
}

// The last count, or for head all before them, which leaves them to the next command that reads input.
func (self *endsOfFiles) copyLast(reader io.Reader, input *inputFile) error {
	if self.byBytes {
		content, err := self.call.hold(reader)
		if err != nil {
			return err
		}
		at := max(0, int64(len(content))-self.count)
		if self.last {
			_, err = self.out.Write(content[at:])
			return err
		}
		if input != nil {
			input.unread(content[at:])
		}
		_, err = self.out.Write(content[:at])
		return err
	}
	type kept struct {
		line  []byte
		ended bool
	}
	held, heldByteCount := []kept{}, int64(0)
	err := self.call.lines(reader, self.end).each(func(line []byte, ended bool) error {
		held = append(held, kept{line: line, ended: ended})
		heldByteCount += int64(len(line)) + 1
		if self.count < int64(len(held)) {
			if !self.last {
				if err := self.writeLine(held[0].line, held[0].ended); err != nil {
					return err
				}
			}
			heldByteCount -= int64(len(held[0].line)) + 1
			held = held[1:]
		}
		if self.call.Settings.HoldByteCount < heldByteCount {
			return errHoldLimit
		}
		return nil
	})
	if err != nil {
		return err
	}
	left := []byte{}
	for _, one := range held {
		if self.last {
			if err := self.writeLine(one.line, one.ended); err != nil {
				return err
			}
		} else if input != nil {
			left = append(left, one.line...)
			if one.ended {
				left = append(left, self.end)
			}
		}
	}
	if input != nil {
		input.unread(left)
	}
	return nil
}

func tac(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "brs:", order: "before regex separator", long: map[string]string{"separator=": "s", "before": "b", "regex": "r"}})
	if parsed == nil {
		return status
	}
	separator := parsed.value("s", "\n")
	// where the last separator of a text before its end is
	find := func(text []byte) (from int, to int) {
		at := bytes.LastIndex(text, []byte(separator))
		return at, at + len(separator)
	}
	if parsed.has("r") {
		if separator == "" {
			return call.Fail("separator cannot be empty")
		}
		pattern := emacsRegex(separator)
		_, err := compileRegex(pattern, regexBasic, false, true)
		if err == nil {
			find, err = lastMatch(ctx, pattern)
		}
		if err != nil {
			return call.Fail("%s", regexText(pattern, err))
		}
	} else if separator == "" {
		separator = "\x00"
	}
	names := parsed.operands
	if len(names) == 0 {
		names = []string{"-"}
	}
	for _, name := range names {
		if ctx.Err() != nil {
			return 1
		}
		reader, err := call.openInput(ctx, name)
		if err != nil {
			status = call.Fail("failed to open %s for reading: %s", call.quoteFile(name), errorText(err))
			continue
		}
		content, err := call.hold(reader)
		_ = reader.Close()
		if err != nil {
			status = call.Fail("%s: read error: %s", call.quoteName(inputTitle(name)), errorText(err))
			continue
		}
		out := bufio.NewWriterSize(call.Stdout, call.Settings.CopyByteCount)
		for end, rest, first := len(content), content, true; ; first = false {
			from, to := find(rest)
			if from < 0 {
				out.Write(content[:end])
				break
			}
			if parsed.has("b") {
				out.Write(content[from:end])
				end = from
			} else {
				if !first || to != end {
					out.Write(content[to:end])
				}
				end = to
			}
			rest = rest[:from]
		}
		if err := out.Flush(); err != nil {
			return 1
		}
	}
	return status
}

// Finds where a pattern matches last in a text: from the last place that any match begins at, as long as it goes there.
func lastMatch(ctx context.Context, pattern string) (func(text []byte) (from int, to int), error) {
	// held to the text's begin, and with the character before it, for what looks back
	here, err := compileRegex("\\`\\("+moveReferences(pattern, 1)+`\)`, regexBasic, false, true)
	if err != nil {
		return nil, err
	}
	after, err := compileRegex("\\`\\(.\\|\n\\)\\("+moveReferences(pattern, 2)+`\)`, regexBasic, false, true)
	if err != nil {
		return nil, err
	}
	return func(text []byte) (int, int) {
		for at := len(text) - 1; 0 <= at; at-- {
			if at == 0 {
				if match := here.FindSubmatchIndex(text); match != nil {
					return 0, match[1]
				}
				break
			}
			if !utf8.RuneStart(text[at]) {
				continue
			}
			_, size := utf8.DecodeLastRune(text[:at])
			if match := after.FindSubmatchIndex(text[at-size:]); match != nil {
				return at, at - size + match[1]
			}
			if at%1024 == 0 && ctx.Err() != nil {
				break
			}
		}
		return -1, -1
	}, nil
}

// A pattern whose \1 and on mean groups that have moved by a count, since others came before them.
func moveReferences(pattern string, count int) string {
	out := []byte(pattern)
	for at := 0; at+1 < len(out); at++ {
		if out[at] != '\\' {
			continue
		}
		if at += 1; '1' <= out[at] && int(out[at])+count <= '9' {
			out[at] += byte(count)
		}
	}
	return string(out)
}

// A pattern as emacs writes it, which tac and ptx take, as a basic one: + and ? repeat by themselves, and braces are
// plain.
func emacsRegex(pattern string) string {
	out := strings.Builder{}
	for at := 0; at < len(pattern); at++ {
		switch c := pattern[at]; c {
		case '\\':
			if at+1 < len(pattern) {
				if at += 1; strings.IndexByte("+?{}", pattern[at]) < 0 {
					out.WriteByte('\\')
				}
				out.WriteByte(pattern[at])
				continue
			}
			out.WriteByte(c)
		case '+', '?':
			out.WriteString(`\` + string(c))
		case '[':
			begin := at + 1
			if strings.HasPrefix(pattern[begin:], "^") {
				begin += 1
			}
			size := -1
			if begin < len(pattern) {
				size = strings.IndexByte(pattern[begin+1:], ']')
			}
			if size < 0 {
				out.WriteString(pattern[at:])
				return out.String()
			}
			// [:alpha:] is no class here, but its characters
			set := pattern[begin : begin+1+size]
			if strings.Contains(set, "[:") {
				set = strings.ReplaceAll(set, "[:", ":") + "["
			}
			out.WriteString(pattern[at:begin] + set + "]")
			at = begin + 1 + size
		default:
			out.WriteByte(c)
		}
	}
	return out.String()
}

// What is wrong with a pattern, as the C library says it. pattern is as compileRegex had it.
func regexText(pattern string, err error) string {
	depth, closedCount := 0, 0
	for at := 0; at < len(pattern); at++ {
		switch {
		case pattern[at] == '[':
			if at+1 == len(pattern) {
				return "Invalid regular expression"
			}
			_, end, err := translateClass(pattern, at)
			if err != nil {
				return "Unmatched [, [^, [:, [., or [="
			}
			for class := pattern[at:end]; ; {
				_, rest, ok := strings.Cut(class, "[:")
				if !ok {
					break
				}
				name, _, _ := strings.Cut(rest, ":]")
				if classCharacters[name] == nil {
					return "Invalid character class name"
				}
				class = rest
			}
			at = end - 1
		case pattern[at] != '\\':
		case at+1 == len(pattern):
			return "Trailing backslash"
		default:
			at += 1
			switch c := pattern[at]; {
			case c == '(':
				depth += 1
			case c == ')':
				if depth -= 1; depth < 0 {
					return "Unmatched ) or \\)"
				}
				closedCount += 1
			case c == '{':
				bounds, _, closed := strings.Cut(pattern[at+1:], `\}`)
				if !closed {
					return `Unmatched \{`
				}
				low, high, ranged := strings.Cut(bounds, ",")
				least, leastErr := strconv.Atoi(cmp.Or(low, "0"))
				most, mostErr := strconv.Atoi(cmp.Or(high, low, "0"))
				if errors.Join(leastErr, mostErr) != nil || ranged && high != "" && most < least {
					return `Invalid content of \{\}`
				}
				if repeatLimit < most {
					return "Regular expression too big"
				}
			case '1' <= c && c <= '9':
				if closedCount < int(c-'0') {
					return "Invalid back reference"
				}
			}
		}
	}
	if 0 < depth {
		return "Unmatched ( or \\("
	}
	if errors.Is(err, errBackreference) {
		return err.Error()
	}
	return "Invalid regular expression"
}

// The most repeats the C library takes for \{ \}.
const repeatLimit = 32767

func rev(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "0", long: map[string]string{"zero": "0"}})
	if parsed == nil {
		return status
	}
	end := byte('\n')
	if parsed.has("0") {
		end = 0
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	turn := func(reader io.Reader) error {
		return call.lines(reader, end).each(func(line []byte, ended bool) error {
			if call.isByteLocale() && bytes.ContainsFunc(line, func(c rune) bool { return utf8.RuneSelf <= c }) || !utf8.Valid(line) {
				return errMultibyte
			}
			turned := []rune(string(line))
			slices.Reverse(turned)
			out.WriteString(string(turned))
			if ended {
				out.WriteByte(end)
			}
			return out.Flush()
		})
	}
	names := parsed.operands
	if len(names) == 0 {
		if err := turn(call.Stdin); err != nil && !isPipeClosed(err) {
			return call.Fail("fgetwc() failed: %s", errorText(err))
		}
	}
	for _, name := range names {
		// "-" is a file's name here
		reader, err := call.openStream(ctx, name, readOnly)
		if err != nil {
			status = call.Fail("cannot open %s: %s", name, errorText(err))
			continue
		}
		err = turn(reader)
		_ = reader.Close()
		if err != nil {
			if isPipeClosed(err) {
				return 1
			}
			// no file after one that can't be read
			return call.Fail("fgetwc() failed: %s", errorText(err))
		}
	}
	return status
}

// A numbering style of nl: a for every line, t for those with something in them, n for none, and p and a pattern for
// those it matches.
type lineStyle struct {
	kind    byte
	pattern *regexp.Regexp
}

func nl(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "h:b:f:v:i:pl:s:w:n:d:",
		order: "header-numbering body-numbering footer-numbering starting-line-number line-increment no-renumber join-blank-lines number-separator number-width number-format section-delimiter",
		long: map[string]string{"body-numbering=": "b", "line-increment=": "i", "number-format=": "n", "number-separator=": "s", "starting-line-number=": "v", "number-width=": "w",
			"no-renumber": "p", "join-blank-lines=": "l", "header-numbering=": "h", "footer-numbering=": "f", "section-delimiter=": "d"}})
	if parsed == nil {
		return status
	}
	styles := map[string]*lineStyle{"h": {kind: 'n'}, "b": {kind: 't'}, "f": {kind: 'n'}}
	numbers, format := map[string]int64{"v": 1, "i": 1, "w": 6, "l": 1}, "rn"
	delimiter, wrong := []byte(`\:`), false
	for _, given := range parsed.given {
		switch given.name {
		case "h", "b", "f":
			switch {
			case strings.HasPrefix(given.value, "p"):
				pattern, err := compileRegex(given.value[1:], regexBasic, false, false)
				if err != nil {
					return call.Fail("%s", regexText(given.value[1:], err))
				}
				styles[given.name] = &lineStyle{kind: 'p', pattern: pattern}
			case given.value != "" && strings.IndexByte("atn", given.value[0]) >= 0:
				styles[given.name] = &lineStyle{kind: given.value[0]}
			default:
				call.Fail("invalid %s numbering style: %s", map[string]string{"h": "header", "b": "body", "f": "footer"}[given.name], call.quoteWord(given.value))
				wrong = true
			}
		case "v", "i", "w", "l":
			what := map[string]string{"v": "starting line number", "i": "line number increment", "w": "line number field width", "l": "line number of blank lines"}[given.name]
			least, most := int64(math.MinInt64), int64(math.MaxInt64)
			switch given.name {
			case "w":
				least, most = 1, math.MaxInt32
			case "l":
				least = 0
			}
			value, ok := call.number("invalid "+what, given.value, least, most, outOfRange, tooLarge)
			if !ok {
				return 1
			}
			if given.name == "w" && int64(call.Settings.LineByteCount) < value {
				return call.Fail("%s", errLineLimit)
			}
			numbers[given.name] = value
		case "n":
			if format = given.value; format != "ln" && format != "rn" && format != "rz" {
				call.Fail("invalid line numbering format: %s", call.quoteWord(format))
				wrong = true
			}
		case "d":
			if delimiter = []byte(given.value); len(delimiter) == 1 {
				delimiter = append(delimiter, ':')
			}
		}
	}
	if wrong {
		return 1
	}
	separator, number, blank, over := parsed.value("s", "\t"), numbers["v"], int64(0), false
	width := int(numbers["w"])
	unnumbered := strings.Repeat(" ", width+len(separator))
	sections := []string{"", "f", "b", "h"}
	style := styles["b"]
	out, ended := bufio.NewWriter(call.Stdout), false
	defer out.Flush()
	status = call.eachInput(ctx, parsed.operands, func(_ string, reader io.Reader) error {
		return errors.Join(call.lines(reader, '\n').each(func(line []byte, _ bool) error {
			if 1 < len(delimiter) && 1 < len(line) && len(line)%len(delimiter) == 0 && len(line) <= 3*len(delimiter) && bytes.Equal(line, bytes.Repeat(delimiter, len(line)/len(delimiter))) {
				// a line of the delimiter alone begins a footer, a body or a header
				style = styles[sections[len(line)/len(delimiter)]]
				if !parsed.has("p") {
					number, over = numbers["v"], false
				}
				return out.WriteByte('\n')
			}
			counts := false
			switch style.kind {
			case 'a':
				if counts = len(line) != 0; !counts {
					blank += 1
					counts = numbers["l"] <= blank
				}
				if counts {
					blank = 0
				}
			case 't':
				counts = len(line) != 0
			case 'p':
				counts = style.pattern.Match(line)
			}
			if !counts {
				out.WriteString(unnumbered)
			} else {
				if over {
					out.Flush()
					ended = true
					call.Fail("line number overflow")
					return io.ErrClosedPipe
				}
				switch format {
				case "ln":
					fmt.Fprintf(out, "%-*d", width, number)
				case "rz":
					fmt.Fprintf(out, "%0*d", width, number)
				default:
					fmt.Fprintf(out, "%*d", width, number)
				}
				out.WriteString(separator)
				next := number + numbers["i"]
				over = 0 < numbers["i"] && next < number || numbers["i"] < 0 && number < next
				number = next
			}
			out.Write(line)
			return out.WriteByte('\n')
		}), out.Flush())
	})
	if ended {
		return 1
	}
	return status
}

// The names that --files0-from gives, each with a zero byte after it. opened is false where the list itself isn't there.
func (self *Call) namesFrom(ctx context.Context, list string) (names []string, opened bool, err error) {
	reader, err := self.openInput(ctx, list)
	if err != nil {
		return nil, false, err
	}
	defer reader.Close()
	content, err := self.hold(reader)
	if err != nil {
		return nil, true, err
	}
	parts, _ := splitLines(content, 0)
	for _, part := range parts {
		names = append(names, string(part))
	}
	return names, true, nil
}

func wc(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "clmwL", order: "bytes chars lines words files0-from max-line-length total", long: map[string]string{"bytes": "c", "lines": "l", "chars": "m", "words": "w",
		"max-line-length": "L", "files0-from=": "from", "total=": "total"}})
	if parsed == nil {
		return status
	}
	totals := "auto"
	if parsed.has("total") {
		if totals = call.choice("total", parsed.value("total", ""), "auto", "always", "only", "never"); totals == "" {
			return 1
		}
	}
	order := []string{"l", "w", "m", "c", "L"}
	shown := slices.DeleteFunc(slices.Clone(order), func(name string) bool { return !parsed.has(name) })
	if len(shown) == 0 {
		shown = []string{"l", "w", "c"}
	}
	names, list, known := parsed.operands, parsed.value("from", ""), true
	if parsed.has("from") {
		if 0 < len(names) {
			call.Fail("extra operand %s", call.quoteFile(names[0]))
			fmt.Fprintln(call.Stderr, "file operands cannot be combined with --files0-from")
			return 1
		}
		found, opened, err := call.namesFrom(ctx, list)
		if !opened && err != nil {
			return call.failOpen(list, err)
		}
		if err != nil {
			return call.Fail("%s: read error: %s", call.quoteName(list), errorText(err))
		}
		names = found
		// the names of a pipe are taken one by one
		known = list != "-" && !strings.HasPrefix(call.Path(list), deviceFolder+"/") || call.inputFileName() != ""
	} else if len(names) == 0 {
		names = []string{""}
	}
	stdinName := func(name string) bool {
		return name == "-" || name == "" && !parsed.has("from") && len(parsed.operands) == 0
	}
	// GNU's width is that of the files' sizes together, and 7 where one is no plain file. One count of one file has none
	width := 1
	if known && 0 < len(names) && !(len(names) == 1 && len(shown) == 1) && totals != "only" {
		least, sizes := 1, int64(0)
		for _, name := range names {
			full := call.Path(name)
			if stdinName(name) {
				if full = call.inputFileName(); full == "" {
					least = 7
					continue
				}
			} else if name == "" {
				continue
			}
			info, err := call.Files.Stat(ctx, full)
			if err == nil && info.Mode().IsRegular() {
				sizes += info.Size()
			} else if err == nil {
				least = 7
			}
		}
		width = max(least, len(strconv.FormatInt(sizes, 10)))
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	show := func(name string, counts map[string]int64) {
		for i, unit := range shown {
			if 0 < i {
				out.WriteByte(' ')
			}
			fmt.Fprintf(out, "%*d", width, counts[unit])
		}
		if strings.Contains(name, "\n") {
			name = call.quoteName(name)
		}
		if name != "" {
			out.WriteString(" " + name)
		}
		out.WriteByte('\n')
	}
	total, buffer := map[string]int64{}, make([]byte, call.Settings.CopyByteCount)
	for i, name := range names {
		if ctx.Err() != nil {
			return 1
		}
		if stdinName(name) && parsed.has("from") && list == "-" {
			status = call.Fail("when reading file names from stdin, no file name of '-' allowed")
			continue
		}
		if name == "" && !stdinName(name) {
			if parsed.has("from") {
				status = call.Fail("%s:%d: invalid zero-length file name", call.quoteName(list), i+1)
			} else {
				status = call.Fail("invalid zero-length file name")
			}
			continue
		}
		opened, said := name, name
		if stdinName(name) {
			opened, said = "-", "standard input"
		}
		reader, err := call.openInput(ctx, opened)
		if err != nil {
			status = call.FailFile(name, err)
			continue
		}
		counts := map[string]int64{}
		err = countInput(reader, counts, buffer, call.isByteLocale())
		_ = reader.Close()
		if err != nil {
			status = call.FailFile(said, err)
		}
		for _, unit := range order {
			if unit == "L" {
				total[unit] = max(total[unit], counts[unit])
			} else {
				total[unit] += counts[unit]
			}
		}
		if totals != "only" {
			show(name, counts)
		}
		if out.Flush() != nil {
			return 1
		}
	}
	if totals == "always" || totals == "only" || totals == "auto" && 1 < len(names) {
		name := "total"
		if totals == "only" {
			name = ""
		}
		show(name, total)
	}
	return status
}

// How many columns a character takes on a terminal: none for a mark on the one before it, and two for a wide one.
func letterWidth(c rune) int64 {
	switch {
	case c < 0x20 || 0x7f <= c && c < 0xa0 || unicode.In(c, unicode.Mn, unicode.Me, unicode.Cf):
		return 0
	case c < 0x1100:
		return 1
	}
	switch width.LookupRune(c).Kind() {
	case width.EastAsianWide, width.EastAsianFullwidth:
		return 2
	}
	return 1
}

func isWordSpace(c rune) bool {
	return c != 0x85 && (unicode.IsSpace(c) || c == 0x2007 || c == 0x202f || c == 0x2060)
}

func countInput(reader io.Reader, counts map[string]int64, buffer []byte, byteLocale bool) error {
	inWord, column := false, int64(0)
	var lines, words, chars, all, longest int64
	defer func() {
		counts["l"], counts["w"], counts["m"], counts["c"], counts["L"] = lines, words, chars, all, max(longest, column)
	}()
	kept := 0
	for {
		count, err := reader.Read(buffer[kept:])
		all += int64(count)
		part := buffer[:kept+count]
		for 0 < len(part) {
			c, size, valid := rune(part[0]), 1, true
			if utf8.RuneSelf <= c {
				if byteLocale {
					// a byte that is no letter, and part of a word
					valid = false
					chars += 1
				} else {
					if err == nil && !utf8.FullRune(part) {
						break
					}
					c, size = utf8.DecodeRune(part)
					valid = 1 < size
				}
			}
			part = part[size:]
			if !valid {
				if !inWord {
					words += 1
				}
				inWord = true
				continue
			}
			chars += 1
			switch c {
			case '\n':
				lines += 1
				longest, column = max(longest, column), 0
			case '\t':
				column += 8 - column%8
			case '\r', '\f':
				longest, column = max(longest, column), 0
			default:
				column += letterWidth(c)
			}
			space := isWordSpace(c)
			if !space && !inWord {
				words += 1
			}
			inWord = !space
		}
		kept = copy(buffer, part)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func tee(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "aip", order: "append ignore-interrupts output-error", long: map[string]string{"append": "a", "ignore-interrupts": "i", "output-error?": "output"}})
	if parsed == nil {
		return status
	}
	// what a write that fails means: "" ends tee where the pipe it writes to has gone, as any command
	how := ""
	for _, given := range parsed.given {
		switch {
		case given.name == "p", given.name == "output" && !given.joined:
			how = "warn-nopipe"
		case given.name == "output":
			if how = call.choice("output-error", given.value, "warn", "warn-nopipe", "exit", "exit-nopipe"); how == "" {
				return 1
			}
		}
	}
	if output, ok := call.Stdout.(*pipeOutput); ok && how != "" {
		output.ignore()
	}
	flag := writeNew
	if parsed.has("a") {
		flag = writeAppend
	}
	type target struct {
		name   string
		writer io.Writer
		file   File
	}
	targets := []target{{name: "standard output", writer: call.Stdout}}
	closeAll := func() {
		for _, one := range targets {
			if one.file != nil {
				if err := one.file.Close(); err != nil {
					status = call.FailFile(one.name, err)
				}
			}
		}
	}
	for _, name := range parsed.operands {
		file, err := call.openStream(ctx, name, flag)
		if err != nil {
			status = call.FailFile(name, err)
			if strings.HasPrefix(how, "exit") {
				closeAll()
				return status
			}
			continue
		}
		targets = append(targets, target{name: name, writer: file, file: file})
	}
	buffer := make([]byte, call.Settings.CopyByteCount)
	for 0 < len(targets) {
		count, err := call.Stdin.Read(buffer)
		ends := false
		if 0 < count {
			targets = slices.DeleteFunc(targets, func(one target) bool {
				if ends {
					return false
				}
				_, err := one.writer.Write(buffer[:count])
				if err == nil {
					return false
				}
				switch {
				case isPipeClosed(err) && how == "":
					ends = true
				case isPipeClosed(err) && strings.HasSuffix(how, "nopipe"):
				default:
					text := errorText(err)
					if isPipeClosed(err) {
						text = "Broken pipe"
					}
					status = call.Fail("%s: %s", call.quoteName(one.name), text)
					ends = strings.HasPrefix(how, "exit")
				}
				if one.file != nil {
					_ = one.file.Close()
				}
				return true
			})
		}
		if ends || err == io.EOF || errors.Is(err, fs.ErrClosed) {
			break
		}
		if err != nil {
			status = call.Fail("read error: %s", errorText(err))
			break
		}
	}
	closeAll()
	return status
}

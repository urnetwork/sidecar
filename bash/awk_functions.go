package bash

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Keys of an array in the order that a program asks for.
type awkKeys struct {
	how  string
	keys []awkKey
	at   int
}

type awkKey struct {
	name, value string
	number      float64
	// The value is a number, or a text that reads as one.
	isNumber bool
}

// What the functions keep that awk's words can't hold.
type awkState struct {
	ctx    context.Context
	call   *Call
	source *awkSource
	files  *awkFiles
	arrays map[int]*awkKeys
	// The last array that was opened, and how many keys all have together.
	lastArray, keyCount int
	// Of the last match with groups, and of the last text that was cut.
	text            string
	groups          []int
	pieces, between []string
	hasBetween      []bool
	patterns        map[string]*regex
	output          *awkOutput
}

// Where a program's output goes: to the call's, or with -i inplace into the file that is read.
type awkOutput struct {
	out     io.Writer
	name    string
	content []byte
	most    int64
}

func (self *awkOutput) Write(data []byte) (int, error) {
	if self.name == "" {
		return self.out.Write(data)
	}
	if self.most < int64(len(self.content)+len(data)) {
		return 0, errHoldLimit
	}
	self.content = append(self.content, data...)
	return len(data), nil
}

// Whether a text reads as a number by itself.
func awkNumberOf(text string) (float64, bool) {
	trimmed := strings.TrimSpace(text)
	value, err := strconv.ParseFloat(trimmed, 64)
	return value, err == nil && strings.IndexFunc(trimmed, func(c rune) bool { return !strings.ContainsRune("+-.eE0123456789", c) }) < 0
}

// Numbers come before texts, and among themselves by what they are.
func compareAwkValues(x awkKey, y awkKey) int {
	switch {
	case x.isNumber && y.isNumber:
		return cmp.Compare(x.number, y.number)
	case x.isNumber != y.isNumber:
		if x.isNumber {
			return -1
		}
		return 1
	}
	return strings.Compare(x.value, y.value)
}

func (self *awkKeys) sort() {
	order := func(x awkKey, y awkKey) int {
		nx, isNx := awkNumberOf(x.name)
		ny, isNy := awkNumberOf(y.name)
		return compareAwkValues(awkKey{value: x.name, number: nx, isNumber: isNx}, awkKey{value: y.name, number: ny, isNumber: isNy})
	}
	byName := func(x awkKey, y awkKey) int { return strings.Compare(x.name, y.name) }
	plain, down := strings.CutSuffix(self.how, "_desc")
	switch strings.TrimSuffix(plain, "_asc") {
	case "", "@unsorted":
	case "@ind_str":
		order = byName
	case "@ind_num":
		order = func(x awkKey, y awkKey) int {
			nx, _ := awkNumberOf(x.name)
			ny, _ := awkNumberOf(y.name)
			return cmp.Or(cmp.Compare(nx, ny), byName(x, y))
		}
	case "@val_type", "@val_num":
		order = func(x awkKey, y awkKey) int { return cmp.Or(compareAwkValues(x, y), byName(x, y)) }
		if strings.HasPrefix(self.how, "@val_num") {
			order = func(x awkKey, y awkKey) int { return cmp.Or(cmp.Compare(x.number, y.number), byName(x, y)) }
		}
	case "@val_str":
		order = func(x awkKey, y awkKey) int { return cmp.Or(strings.Compare(x.value, y.value), byName(x, y)) }
	default:
		// the program's own order, by which they were put in
		return
	}
	slices.SortFunc(self.keys, func(x awkKey, y awkKey) int {
		if down {
			return order(y, x)
		}
		return order(x, y)
	})
}

func (self *awkState) compile(pattern string) (*regex, error) {
	if compiled := self.patterns[pattern]; compiled != nil {
		return compiled, nil
	}
	compiled, err := regexArgs{kind: regexExtended, ignoreCase: self.source.ignoreCase, bytes: !self.call.unicode(), ctx: self.ctx, settings: self.call.Settings}.compile(awkPattern(pattern))
	if err != nil {
		return nil, &awkMistake{status: 2, text: fmt.Sprintf("fatal: invalid regexp: %s: /%s/", err, pattern)}
	}
	const most = 100
	if len(self.patterns) == most {
		clear(self.patterns)
	}
	self.patterns[pattern] = compiled
	return compiled, nil
}

// Cuts a text at a separator, and keeps what stood between the pieces.
func (self *awkState) cut(text string, separator string) (int, error) {
	self.pieces, self.between, self.hasBetween = nil, nil, nil
	put := func(between string, has bool) {
		self.between, self.hasBetween = append(self.between, between), append(self.hasBetween, has)
	}
	if separator == " " {
		inner := strings.TrimLeft(text, " \t\n")
		put(text[:len(text)-len(inner)], len(inner) < len(text))
		for inner != "" {
			end := strings.IndexAny(inner, " \t\n")
			if end < 0 {
				end = len(inner)
			}
			self.pieces = append(self.pieces, inner[:end])
			rest := strings.TrimLeft(inner[end:], " \t\n")
			blanks := inner[end : len(inner)-len(rest)]
			put(blanks, blanks != "")
			inner = rest
		}
		return len(self.pieces), nil
	}
	if put("", false); text == "" {
		return 0, nil
	}
	if separator == "" {
		for _, c := range text {
			self.pieces = append(self.pieces, string(c))
			put("", len(self.pieces) < len([]rune(text)))
		}
		return len(self.pieces), nil
	}
	if len(separator) == 1 && separator != "\\" {
		separator = "[" + separator + "]"
	}
	compiled, err := self.compile(separator)
	if err != nil {
		return 0, err
	}
	from := 0
	for _, place := range compiled.FindAllIndex([]byte(text), -1) {
		if place[0] == place[1] {
			continue
		}
		self.pieces = append(self.pieces, text[from:place[0]])
		put(text[place[0]:place[1]], true)
		from = place[1]
	}
	self.pieces = append(self.pieces, text[from:])
	return len(self.pieces), nil
}

// The fields of a line by FPAT, what they look like, or by FIELDWIDTHS, how long each is.
func (self *awkState) fields(line string, pattern string, widths string, separator string) (int, error) {
	if self.pieces = nil; widths != "" {
		at := 0
		for _, word := range strings.Fields(widths) {
			if len(line) <= at {
				break
			}
			if word == "*" {
				self.pieces = append(self.pieces, line[at:])
				break
			}
			skip, size, skips := strings.Cut(word, ":")
			if !skips {
				skip, size = "0", word
			}
			before, beforeErr := strconv.Atoi(skip)
			width, widthErr := strconv.Atoi(size)
			if err := errors.Join(beforeErr, widthErr); err != nil || width <= 0 || before < 0 {
				return 0, &awkMistake{status: 2, text: fmt.Sprintf("fatal: invalid FIELDWIDTHS value, for field %d, near `%s'", len(self.pieces)+1, word)}
			}
			if at = min(at+before, len(line)); at == len(line) {
				break
			}
			self.pieces = append(self.pieces, line[at:min(at+width, len(line))])
			at += width
		}
		return len(self.pieces), nil
	}
	if pattern == "" {
		return self.cut(line, separator)
	}
	compiled, err := self.compile(pattern)
	if err != nil {
		return 0, err
	}
	last := -1
	for _, place := range compiled.FindAllIndex([]byte(line), -1) {
		// an empty field right after another isn't one
		if place[0] == place[1] && place[0] == last {
			continue
		}
		self.pieces, last = append(self.pieces, line[place[0]:place[1]]), place[1]
	}
	return len(self.pieces), nil
}

// The number that a text writes, in base 16 where it begins with 0x and in base 8 where it begins with 0.
func awkStrtonum(text string) float64 {
	digits := text[:awkNumberSize(text)]
	if 1 < len(digits) && digits[0] == '0' && (digits[1]|0x20 == 'x' || strings.Trim(digits, "01234567") == "") {
		whole, _ := strconv.ParseUint(digits, 0, 64)
		return float64(whole)
	}
	return awkPrefixNumber(text)
}

// The functions that a program finds beside POSIX's, and those that ours are written with.
func (self *awkState) functions() map[string]any {
	call := self.call
	now := func() time.Time { return call.now() }
	warn := func(name string, value float64) {
		if value < 0 {
			call.Fail("%swarning: %s: received negative argument %s", self.where(), name, strconv.FormatFloat(value, 'g', 6, 64))
		}
	}
	bits := func(name string, start uint64, join func(x uint64, y uint64) uint64) func(first float64, more ...float64) (float64, error) {
		return func(first float64, more ...float64) (float64, error) {
			value := start
			for i, one := range append([]float64{first}, more...) {
				if one < 0 {
					return 0, &awkMistake{status: 2, text: fmt.Sprintf("%sfatal: %s: argument %d negative value %v is not allowed", self.where(), name, i+1, one)}
				}
				if value = join(value, uint64(one)); i == 0 {
					value = uint64(one)
				}
			}
			return float64(value), nil
		}
	}
	keys := func(handle int) *awkKeys {
		if one := self.arrays[handle]; one != nil {
			return one
		}
		return &awkKeys{}
	}
	free := func(handle int) {
		self.keyCount -= len(keys(handle).keys)
		delete(self.arrays, handle)
	}
	fail := func(format string, values ...any) (int, error) {
		return 0, &awkMistake{status: 2, text: fmt.Sprintf(format, values...)}
	}
	group := func(number int) (from int, to int, ok bool) {
		if 2*number+1 < len(self.groups) && 0 <= self.groups[2*number] {
			return self.groups[2*number], self.groups[2*number+1], true
		}
		return 0, 0, false
	}
	size := func(text string) int {
		if call.unicode() {
			return len([]rune(text))
		}
		return len(text)
	}
	ascii := func(change func(c byte) byte) func(text string) string {
		return func(text string) string {
			out := []byte(text)
			for i, c := range out {
				out[i] = change(c)
			}
			return string(out)
		}
	}
	return map[string]any{
		"systime": func() float64 { return float64(now().Unix()) },
		"strftime": func(layout string, more ...string) string {
			when := now()
			if layout == "" {
				layout = "%a %b %e %H:%M:%S %Z %Y"
			}
			if 0 < len(more) {
				seconds, _ := strconv.ParseFloat(more[0], 64)
				when = time.Unix(int64(seconds), 0)
			}
			zone := time.UTC
			if len(more) < 2 || more[1] == "" || more[1] == "0" {
				zone = call.zone()
			}
			return formatDate(layout, when.In(zone))
		},
		"mktime": func(text string, inUtc ...string) float64 {
			numbers := []int{}
			for _, word := range strings.Fields(text) {
				number, err := strconv.Atoi(word)
				if err != nil {
					return -1
				}
				numbers = append(numbers, number)
			}
			if len(numbers) < 6 {
				return -1
			}
			zone := time.UTC
			if len(inUtc) == 0 || inUtc[0] == "" || inUtc[0] == "0" {
				zone = call.zone()
			}
			return float64(time.Date(numbers[0], time.Month(numbers[1]), numbers[2], numbers[3], numbers[4], numbers[5], 0, zone).Unix())
		},
		"and":    bits("and", 0, func(x uint64, y uint64) uint64 { return x & y }),
		"or":     bits("or", 0, func(x uint64, y uint64) uint64 { return x | y }),
		"xor":    bits("xor", 0, func(x uint64, y uint64) uint64 { return x ^ y }),
		"lshift": func(value float64, by float64) float64 { return float64(uint64(value) << uint64(by)) },
		"rshift": func(value float64, by float64) float64 { return float64(uint64(value) >> uint64(by)) },
		// of as many bits as a number holds whole
		"compl":      func(value float64) float64 { return float64(^uint64(value) & (1<<53 - 1)) },
		"__format":   awkFormat,
		"__strtonum": func(text string) float64 { return awkStrtonum(text) },
		"__log": func(value float64) float64 {
			warn("log", value)
			return math.Log(value)
		},
		"__sqrt": func(value float64) float64 {
			warn("sqrt", value)
			return math.Sqrt(value)
		},
		"__toupper": ascii(func(c byte) byte {
			if 'a' <= c && c <= 'z' {
				return c - 0x20
			}
			return c
		}),
		"__tolower": ascii(func(c byte) byte {
			if 'A' <= c && c <= 'Z' {
				return c + 0x20
			}
			return c
		}),
		"__folded": func(pattern string) string { return "(?i:" + self.source.patternPart(pattern) + ")" },
		"__gensub": func(pattern string, replacement string, which string, text string) (string, error) {
			compiled, err := self.compile(pattern)
			if err != nil {
				return "", err
			}
			return awkSubstitute(compiled, replacement, which, text), nil
		},
		"__index": func(index int) (int, error) {
			if index < 0 {
				return fail("%sfatal: attempt to access field %d", self.at(), index)
			}
			return index, nil
		},
		// a loop that was left before its end has its keys still, which it gives up as it begins again
		"__open": func(how string, old int) int {
			free(old)
			self.lastArray += 1
			self.arrays[self.lastArray] = &awkKeys{how: how}
			return self.lastArray
		},
		"__add": func(handle int, name string, value string, isNumber bool) (int, error) {
			const keyByteCount = 64
			if self.keyCount += 1; call.Settings.HoldByteCount < int64(self.keyCount)*keyByteCount {
				return fail("fatal: %s", errHoldLimit)
			}
			one := keys(handle)
			one.keys = append(one.keys, awkKey{name: name, value: value, number: awkPrefixNumber(value), isNumber: isNumber})
			return 0, nil
		},
		"__put": func(handle int, at int, name string) {
			self.keyCount += 1
			keys(handle).keys = slices.Insert(keys(handle).keys, at-1, awkKey{name: name})
		},
		"__sort": func(handle int) { keys(handle).sort() },
		"__size": func(handle int) int { return len(keys(handle).keys) },
		"__at":   func(handle int, at int) string { return keys(handle).keys[at-1].name },
		"__more": func(handle int) bool {
			if one := keys(handle); one.at < len(one.keys) {
				return true
			}
			free(handle)
			return false
		},
		"__next": func(handle int) string {
			one := keys(handle)
			one.at += 1
			return one.keys[one.at-1].name
		},
		"__noorder": func(name string) (int, error) {
			return fail("%sfatal: sort comparison function `%s' is not defined", self.where(), name)
		},
		"__find": func(text string, pattern string) (int, error) {
			compiled, err := self.compile(pattern)
			if err != nil {
				return 0, err
			}
			self.text, self.groups = text, compiled.FindSubmatchIndex([]byte(text))
			return len(self.groups) / 2, nil
		},
		"__group": func(number int) string {
			from, to, _ := group(number)
			return self.text[from:to]
		},
		"__groupstart": func(number int) int {
			from, _, ok := group(number)
			if !ok {
				return 0
			}
			return size(self.text[:from]) + 1
		},
		"__grouplength": func(number int) int {
			from, to, ok := group(number)
			if !ok {
				return -1
			}
			return size(self.text[from:to])
		},
		"__cut":       self.cut,
		"__fields":    self.fields,
		"__pieces":    func() string { return strings.Join(self.pieces, "\x1f") },
		"__between":   func(at int) string { return self.between[at] },
		"__isbetween": func(at int) bool { return at < len(self.hasBetween) && self.hasBetween[at] },
		"__error":     func() string { return self.files.mainError },
		"__check": func() (int, error) {
			if self.files.mainError == "" {
				return 0, nil
			}
			return fail("fatal: cannot open file `%s' for reading: %s", self.files.mainName, self.files.mainError)
		},
		"__place": func(name string) { self.output.name, self.output.content = name, nil },
		"__placed": func() (int, error) {
			name := self.output.name
			self.output.name = ""
			if name == "" || name == "-" {
				return 0, nil
			}
			if err := call.writeFile(self.ctx, name, self.output.content); err != nil {
				return fail("fatal: inplace: cannot write `%s': %s", name, errorText(err))
			}
			return 0, nil
		},
	}
}

// The number that a text begins with, 0 for none.
func awkPrefixNumber(text string) float64 {
	text = strings.TrimLeft(text, " \t\n")
	sign := 1.0
	if strings.HasPrefix(text, "-") {
		sign = -1
	}
	text = strings.TrimLeft(text, "+-")
	value, _ := strconv.ParseFloat(text[:awkDecimalSize(text)], 64)
	return sign * value
}

func awkDecimalSize(text string) int {
	if text == "" || strings.IndexByte("0123456789.", text[0]) < 0 {
		return 0
	}
	if strings.HasPrefix(text, "0x") || strings.HasPrefix(text, "0X") {
		return 1
	}
	return awkNumberSize(text)
}

// What stands before the word on a mistake: the program's line, which is known where it has one alone.
func (self *awkState) where() string {
	if strings.Contains(strings.TrimSpace(self.source.text), "\n") {
		return ""
	}
	where, _, _ := self.source.place(0)
	return where + ": "
}

// The same with the file and the line that were read.
func (self *awkState) at() string {
	where := self.where()
	if number := self.files.record(); 0 < number {
		where += fmt.Sprintf("(FILENAME=%s FNR=%d) ", cmp.Or(self.files.mainName, "-"), number)
	}
	return where
}

// Keeps the carriage return that ends a line, which GoAWK takes off: it gets two.
type returnKeeper struct {
	reader  io.Reader
	returns bool
	pending []byte
	buffer  []byte
	err     error
}

func (self *returnKeeper) Read(out []byte) (int, error) {
	for len(self.pending) == 0 {
		if self.err != nil {
			return 0, self.err
		}
		if self.buffer == nil {
			const size = 32 * 1024
			self.buffer = make([]byte, size)
		}
		count, err := self.reader.Read(self.buffer)
		self.err = err
		data := self.buffer[:count]
		if self.pending = data; slices.Contains(data, '\r') || self.returns {
			self.pending = make([]byte, 0, count+1)
			for _, c := range data {
				if c == '\n' && self.returns {
					self.pending = append(self.pending, '\r')
				}
				self.pending = append(self.pending, c)
				self.returns = c == '\r'
			}
		}
		if err != nil && self.returns {
			self.pending, self.returns = append(self.pending, '\r'), false
		}
	}
	count := copy(out, self.pending)
	self.pending = self.pending[count:]
	return count, nil
}

// A file between the lines that say where it begins and ends.
type markedReader struct {
	reader io.Reader
	// The last byte that was read, a newline at the start.
	last  byte
	state int
	next  string
}

func markFile(reader io.Reader) *markedReader {
	return &markedReader{reader: reader, last: '\n', next: awkFileBegins + "\n"}
}

func (self *markedReader) Read(out []byte) (int, error) {
	for {
		if self.next != "" {
			count := copy(out, self.next)
			self.next = self.next[count:]
			return count, nil
		}
		if self.state == 1 {
			return 0, io.EOF
		}
		count, err := self.reader.Read(out)
		if 0 < count {
			self.last = out[count-1]
			return count, nil
		}
		if err == nil {
			continue
		}
		if err != io.EOF {
			return 0, err
		}
		if self.state = 1; self.last != '\n' {
			self.next = "\n"
		}
		self.next += awkFileEnds + "\n"
	}
}

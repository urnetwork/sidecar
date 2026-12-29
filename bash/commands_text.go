package bash

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// Commands that work on lines and fields: sort, uniq, cut, paste, tr, comm, join, fold, expand and unexpand.
var textCommands = map[string]Command{
	"sort":     sortLines,
	"uniq":     uniq,
	"cut":      cut,
	"paste":    paste,
	"tr":       translate,
	"comm":     comm,
	"join":     join,
	"fold":     fold,
	"expand":   expandTabs,
	"unexpand": unexpandTabs,
}

// How sort compares by one key.
type sortKey struct {
	// Fields and characters from 1; the end's 0 for a field's end, and field 0 for the line's.
	fromField, fromChar, toField, toChar int
	flags                                string
}

// A key as -k gives it: F[.C][flags][,F[.C][flags]].
func parseSortKey(text string) (*sortKey, error) {
	key := &sortKey{}
	from, to, ranged := strings.Cut(text, ",")
	read := func(part string) (field int, char int, err error) {
		at := strings.IndexFunc(part, func(c rune) bool { return c != '.' && (c < '0' || '9' < c) })
		if at < 0 {
			at = len(part)
		}
		for _, flag := range part[at:] {
			if !strings.ContainsRune("bdfgihMnRrV", flag) {
				return 0, 0, errNumber
			}
		}
		key.flags += part[at:]
		first, second, dotted := strings.Cut(part[:at], ".")
		if field, err = strconv.Atoi(first); err != nil {
			return 0, 0, errNumber
		}
		if dotted {
			if char, err = strconv.Atoi(second); err != nil {
				return 0, 0, errNumber
			}
		}
		return field, char, nil
	}
	var err error
	if key.fromField, key.fromChar, err = read(from); err != nil || key.fromField < 1 {
		return nil, fmt.Errorf("-: invalid field specification '%s'", text)
	}
	if ranged {
		if key.toField, key.toChar, err = read(to); err != nil || key.toField < 1 {
			return nil, fmt.Errorf("-: invalid field specification '%s'", text)
		}
	}
	return key, nil
}

func isBlank(c byte) bool { return c == ' ' || c == '\t' }

// The part of a line a key names.
func (self *sortKey) part(line []byte, separator string) []byte {
	// where the field that begins at 1 is, blanks before it its own where no separator is given
	begin := func(field int) int {
		at := 0
		for range field - 1 {
			if separator != "" {
				next := bytes.IndexByte(line[at:], separator[0])
				if next < 0 {
					return len(line)
				}
				at += next + 1
				continue
			}
			for at < len(line) && isBlank(line[at]) {
				at += 1
			}
			for at < len(line) && !isBlank(line[at]) {
				at += 1
			}
		}
		return at
	}
	skip := func(at int) int {
		for strings.Contains(self.flags, "b") && at < len(line) && isBlank(line[at]) {
			at += 1
		}
		return at
	}
	from := begin(self.fromField)
	if 0 < self.fromChar {
		from = min(len(line), skip(from)+self.fromChar-1)
	} else {
		from = skip(from)
	}
	to := len(line)
	if 0 < self.toField {
		if 0 < self.toChar {
			to = min(len(line), skip(begin(self.toField))+self.toChar)
		} else if to = begin(self.toField + 1); to < len(line) && separator != "" || to == len(line) && separator != "" && 0 < to && line[to-1] == separator[0] && bytes.Count(line, []byte(separator)) >= self.toField {
			to -= 1
		}
	}
	if to < from {
		return nil
	}
	return line[from:to]
}

// The number a text begins with, as sort -n reads it: blanks, a minus, digits and a decimal part. Compared digit by
// digit, so that no size is lost.
func compareNumbers(a []byte, b []byte) int {
	type number struct {
		minus           bool
		whole, fraction []byte
	}
	read := func(text []byte) number {
		text = bytes.TrimLeft(text, " \t")
		one := number{}
		if one.minus = bytes.HasPrefix(text, []byte("-")); one.minus {
			text = text[1:]
		}
		digits := func() []byte {
			end := 0
			for end < len(text) && '0' <= text[end] && text[end] <= '9' {
				end += 1
			}
			part := text[:end]
			text = text[end:]
			return part
		}
		one.whole = bytes.TrimLeft(digits(), "0")
		if bytes.HasPrefix(text, []byte(".")) {
			text = text[1:]
			one.fraction = bytes.TrimRight(digits(), "0")
		}
		if len(one.whole) == 0 && len(one.fraction) == 0 {
			one.minus = false
		}
		return one
	}
	x, y := read(a), read(b)
	if x.minus != y.minus {
		if x.minus {
			return -1
		}
		return 1
	}
	order := cmp.Or(cmp.Compare(len(x.whole), len(y.whole)), bytes.Compare(x.whole, y.whole), bytes.Compare(x.fraction, y.fraction))
	if x.minus {
		return -order
	}
	return order
}

// A size as sort -h reads it: by its unit first, then its number.
func compareSizes(a []byte, b []byte) int {
	rank := func(text []byte) int {
		text = bytes.TrimLeft(text, " \t")
		minus := bytes.HasPrefix(text, []byte("-"))
		at := bytes.IndexFunc(bytes.TrimPrefix(text, []byte("-")), func(c rune) bool { return c != '.' && (c < '0' || '9' < c) })
		if minus {
			at += 1
		}
		if at < 0 || len(text) <= at || compareNumbers(text, nil) == 0 {
			return 0
		}
		unit := strings.IndexByte("KMGTPEZYRQ", text[at]&^0x20) + 1
		if text[at] == 'k' || 'A' <= text[at] && text[at] <= 'Z' {
			if minus {
				return -unit
			}
			return unit
		}
		return 0
	}
	sign := cmp.Compare(compareNumbers(a, nil), compareNumbers(b, nil))
	return cmp.Or(sign, cmp.Compare(rank(a), rank(b)), compareNumbers(a, b))
}

// Names with version numbers in them, as sort -V and ls -v order them.
func compareVersions(a string, b string) int {
	order := func(c byte) int {
		switch {
		case c == '~':
			return -1
		case 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z':
			return int(c)
		}
		return int(c) + 256
	}
	digit := func(text string) bool { return text != "" && '0' <= text[0] && text[0] <= '9' }
	x, y := a, b
	for x != "" || y != "" {
		for x != "" && !digit(x) || y != "" && !digit(y) {
			one, two := 0, 0
			if x != "" && !digit(x) {
				one = order(x[0])
			}
			if y != "" && !digit(y) {
				two = order(y[0])
			}
			if one != two {
				return cmp.Compare(one, two)
			}
			x, y = x[min(1, len(x)):], y[min(1, len(y)):]
		}
		x, y = strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0")
		first, length := 0, 0
		for digit(x[min(length, len(x)):]) && digit(y[min(length, len(y)):]) {
			first = cmp.Or(first, cmp.Compare(x[length], y[length]))
			length += 1
		}
		if digit(x[length:]) {
			return 1
		}
		if digit(y[length:]) {
			return -1
		}
		if first != 0 {
			return first
		}
		x, y = x[length:], y[length:]
	}
	return cmp.Compare(a, b)
}

var monthNames = []string{"JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"}

// One comparison by a key's flags, without r.
func compareBy(flags string, a []byte, b []byte) int {
	has := func(flag string) bool { return strings.Contains(flags, flag) }
	switch {
	case has("n"):
		return compareNumbers(a, b)
	case has("h"):
		return compareSizes(a, b)
	case has("g"):
		read := func(text []byte) (float64, bool) {
			text = bytes.TrimLeft(text, " \t")
			for end := len(text); 0 < end; end-- {
				if value, err := strconv.ParseFloat(string(text[:end]), 64); err == nil {
					return value, true
				}
			}
			return 0, false
		}
		x, okX := read(a)
		y, okY := read(b)
		if okX != okY {
			if okX {
				return 1
			}
			return -1
		}
		return cmp.Compare(x, y)
	case has("M"):
		month := func(text []byte) int {
			text = bytes.ToUpper(bytes.TrimLeft(text, " \t"))
			return slices.Index(monthNames, string(text[:min(3, len(text))]))
		}
		return cmp.Compare(month(a), month(b))
	case has("V"):
		return compareVersions(string(a), string(b))
	}
	if has("d") || has("i") {
		keep := func(c rune) rune {
			letter := 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == ' ' || c == '\t'
			if has("d") && !letter || has("i") && (c < 0x20 || 0x7f <= c) {
				return -1
			}
			return c
		}
		a, b = bytes.Map(keep, a), bytes.Map(keep, b)
	}
	if has("f") {
		a, b = bytes.ToUpper(a), bytes.ToUpper(b)
	}
	return bytes.Compare(a, b)
}

func sortLines(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{usage: 2, short: "bdfgihMnRrVcCk:mo:sS:t:T:uz", long: map[string]string{
		"ignore-leading-blanks": "b", "dictionary-order": "d", "ignore-case": "f", "general-numeric-sort": "g", "ignore-nonprinting": "i",
		"month-sort": "M", "human-numeric-sort": "h", "numeric-sort": "n", "random-sort": "R", "reverse": "r", "version-sort": "V", "check?": "c",
		"key=": "k", "merge": "m", "output=": "o", "stable": "s", "buffer-size=": "S", "field-separator=": "t", "temporary-directory=": "T",
		"unique": "u", "zero-terminated": "z", "parallel=": "S", "sort=": "sort", "debug": "", "files0-from=": "", "batch-size=": "S"}})
	if parsed == nil {
		return status
	}
	fail := func(format string, values ...any) int {
		call.Fail(format, values...)
		return 2
	}
	separator := parsed.value("t", "")
	if separator == `\0` {
		separator = "\x00"
	}
	if parsed.has("t") && len(separator) != 1 {
		if separator == "" {
			return fail("empty tab")
		}
		return fail("multi-character tab '%s'", separator)
	}
	flags := ""
	for _, given := range parsed.given {
		switch {
		case given.name == "sort":
			letter := map[string]string{"general-numeric": "g", "human-numeric": "h", "month": "M", "numeric": "n", "random": "R", "version": "V"}[given.value]
			if letter == "" {
				return fail("invalid argument '%s' for '--sort'", given.value)
			}
			flags += letter
		case strings.Contains("bdfgihMnRrV", given.name):
			flags += given.name
		}
	}
	if strings.Contains(flags, "R") {
		return fail("a random order isn't supported here; use shuf")
	}
	keys := []*sortKey{}
	for _, given := range parsed.given {
		if given.name == "k" {
			key, err := parseSortKey(given.value)
			if err != nil {
				return fail("%s", err)
			}
			if key.flags == "" {
				key.flags = flags
			}
			keys = append(keys, key)
		}
	}
	reverse := strings.Contains(flags, "r")
	byKeys := func(a []byte, b []byte) int {
		if len(keys) == 0 {
			if order := compareBy(flags, a, b); order != 0 && reverse {
				return -order
			} else {
				return order
			}
		}
		for _, key := range keys {
			if order := compareBy(key.flags, key.part(a, separator), key.part(b, separator)); order != 0 {
				if strings.Contains(key.flags, "r") {
					return -order
				}
				return order
			}
		}
		return 0
	}
	plain := parsed.has("s", "u")
	compare := func(a []byte, b []byte) int {
		order := byKeys(a, b)
		if order != 0 || plain {
			return order
		}
		// the whole line decides between equal keys
		if order = bytes.Compare(a, b); reverse {
			return -order
		}
		return order
	}
	end := byte('\n')
	if parsed.has("z") {
		end = 0
	}
	lines, heldByteCount := [][]byte{}, int64(0)
	for _, name := range parsed.operands {
		if _, err := call.Files.Stat(ctx, call.Path(name)); name != "-" && err != nil {
			return fail("cannot read: %s: %s", quoteName(name), errorText(err))
		}
	}
	read := call.eachInput(ctx, parsed.operands, func(_ string, reader io.Reader) error {
		return call.lines(reader, end).each(func(line []byte, _ bool) error {
			if heldByteCount += int64(len(line)) + 1; call.Settings.HoldByteCount < heldByteCount {
				return errHoldLimit
			}
			lines = append(lines, line)
			return nil
		})
	})
	if read != 0 {
		return 2
	}
	if parsed.has("c", "C") {
		for i := 1; i < len(lines); i++ {
			if order := compare(lines[i-1], lines[i]); 0 < order || order == 0 && parsed.has("u") {
				if parsed.last("c", "C") == "c" && parsed.value("c", "") == "" {
					name := "-"
					if 0 < len(parsed.operands) {
						name = parsed.operands[0]
					}
					fmt.Fprintf(call.Stderr, "%s: %s:%d: disorder: %s\n", call.Name, name, i+1, lines[i])
				}
				return 1
			}
		}
		return 0
	}
	slices.SortStableFunc(lines, compare)
	if parsed.has("u") {
		lines = slices.CompactFunc(lines, func(a []byte, b []byte) bool { return byKeys(a, b) == 0 })
	}
	target, saved := io.Writer(call.Stdout), func() int { return 0 }
	if name := parsed.value("o", ""); name != "" {
		// after everything is read, since it may be one of the inputs
		file, err := call.openStream(ctx, name, writeNew)
		if err != nil {
			call.Fail("open failed: %s: %s", quoteName(name), errorText(err))
			return 2
		}
		saved = func() int {
			if err := file.Close(); err != nil {
				call.FailFile(name, err)
				return 2
			}
			return 0
		}
		target = file
	}
	out := bufio.NewWriterSize(target, call.Settings.CopyByteCount)
	for _, line := range lines {
		out.Write(line)
		out.WriteByte(end)
	}
	if err := out.Flush(); err != nil && !isPipeClosed(err) {
		saved()
		return fail("write failed: %s", errorText(err))
	}
	return saved()
}

// Opens the words of a command that takes an input and an output, as uniq does.
func (self *Call) inputAndOutput(ctx context.Context, operands []string) (reader io.ReadCloser, writer io.WriteCloser, status int) {
	if 2 < len(operands) {
		return nil, nil, self.Fail("extra operand %s", quoteOperand(operands[2]))
	}
	input := "-"
	if 0 < len(operands) {
		input = operands[0]
	}
	reader, err := self.openInput(ctx, input)
	if err != nil {
		return nil, nil, self.FailFile(input, err)
	}
	writer = nopWriteCloser{Writer: self.Stdout}
	if 1 < len(operands) && operands[1] != "-" {
		file, err := self.openStream(ctx, operands[1], writeNew)
		if err != nil {
			reader.Close()
			return nil, nil, self.FailFile(operands[1], err)
		}
		writer = file
	}
	return reader, writer, 0
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

func quoteOperand(name string) string { return "'" + strings.ReplaceAll(name, "'", `'\''`) + "'" }

func uniq(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "cdDf:is:uw:z", long: map[string]string{"count": "c", "repeated": "d", "all-repeated?": "D",
		"skip-fields=": "f", "ignore-case": "i", "skip-chars=": "s", "unique": "u", "check-chars=": "w", "zero-terminated": "z", "group?": ""}})
	if parsed == nil {
		return status
	}
	numbers := map[string]int{"f": 0, "s": 0, "w": -1}
	for name := range numbers {
		if parsed.has(name) {
			value, err := strconv.Atoi(parsed.value(name, ""))
			if err != nil || value < 0 {
				what := map[string]string{"f": "fields to skip", "s": "bytes to skip", "w": "bytes to compare"}[name]
				return call.Fail("%s: invalid number of %s", parsed.value(name, ""), what)
			}
			numbers[name] = value
		}
	}
	key := func(line []byte) []byte {
		for range numbers["f"] {
			line = bytes.TrimLeft(line, " \t")
			at := bytes.IndexAny(line, " \t")
			if at < 0 {
				at = len(line)
			}
			line = line[at:]
		}
		line = line[min(numbers["s"], len(line)):]
		if 0 <= numbers["w"] {
			line = line[:min(numbers["w"], len(line))]
		}
		if parsed.has("i") {
			line = bytes.ToUpper(line)
		}
		return line
	}
	reader, writer, status := call.inputAndOutput(ctx, parsed.operands)
	if reader == nil {
		return status
	}
	defer reader.Close()
	end := byte('\n')
	if parsed.has("z") {
		end = 0
	}
	out := bufio.NewWriter(writer)
	var group [][]byte
	count := 0
	flush := func() {
		if count == 0 {
			return
		}
		repeated := 1 < count
		if parsed.has("D") {
			if repeated {
				for _, line := range group {
					out.Write(line)
					out.WriteByte(end)
				}
			}
			return
		}
		if parsed.has("d") && !repeated || parsed.has("u") && repeated {
			return
		}
		if parsed.has("c") {
			fmt.Fprintf(out, "%7d ", count)
		}
		out.Write(group[0])
		out.WriteByte(end)
	}
	err := call.lines(reader, end).each(func(line []byte, _ bool) error {
		if 0 < count && bytes.Equal(key(group[0]), key(line)) {
			count += 1
			if parsed.has("D") {
				group = append(group, line)
			}
			return nil
		}
		flush()
		group, count = [][]byte{line}, 1
		return nil
	})
	if err == nil {
		flush()
	}
	if err = errors.Join(err, out.Flush(), writer.Close()); err != nil && !isPipeClosed(err) {
		return call.Fail("%s", errorText(err))
	}
	return 0
}

// Ranges as cut takes them: N, N-, N-M and -M, joined where they meet.
func parseRanges(text string) ([][2]int, error) {
	ranges := [][2]int{}
	for _, part := range strings.FieldsFunc(text, func(c rune) bool { return c == ',' || c == ' ' }) {
		first, last, ranged := strings.Cut(part, "-")
		from, to := 1, 1<<62
		var err error
		if first != "" {
			if from, err = strconv.Atoi(first); err != nil {
				return nil, errNumber
			}
		}
		if last != "" {
			if to, err = strconv.Atoi(last); err != nil {
				return nil, errNumber
			}
		}
		if !ranged {
			to = from
		}
		if part == "-" || from < 1 || to < from {
			return nil, errNumber
		}
		ranges = append(ranges, [2]int{from, to})
	}
	if len(ranges) == 0 {
		return nil, errNumber
	}
	return ranges, nil
}

func inRanges(ranges [][2]int, at int) bool {
	return slices.ContainsFunc(ranges, func(one [2]int) bool { return one[0] <= at && at <= one[1] })
}

func cut(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "b:c:d:f:nsz", long: map[string]string{"bytes=": "b", "characters=": "c", "delimiter=": "d", "fields=": "f",
		"complement": "complement", "only-delimited": "s", "output-delimiter=": "output", "zero-terminated": "z"}})
	if parsed == nil {
		return status
	}
	unit := parsed.last("b", "c", "f")
	if unit == "" {
		return call.Fail("you must specify a list of bytes, characters, or fields")
	}
	if parsed.has("d") && unit != "f" {
		return call.Fail("an input delimiter may be specified only when operating on fields")
	}
	delimiter := parsed.value("d", "\t")
	if len(delimiter) != 1 {
		if delimiter != "" {
			return call.Fail("the delimiter must be a single character")
		}
		delimiter = "\x00"
	}
	ranges, err := parseRanges(parsed.value(unit, ""))
	if err != nil {
		what := "byte/character position"
		if unit == "f" {
			what = "field value"
		}
		return call.Fail("invalid %s '%s'", what, parsed.value(unit, ""))
	}
	wanted := func(at int) bool { return inRanges(ranges, at) != parsed.has("complement") }
	joined := delimiter
	if parsed.has("output") {
		joined = parsed.value("output", "")
	} else if unit != "f" {
		joined = ""
	}
	end := byte('\n')
	if parsed.has("z") {
		end = 0
	}
	out := bufio.NewWriterSize(call.Stdout, call.Settings.CopyByteCount)
	defer out.Flush()
	return call.eachInput(ctx, parsed.operands, func(_ string, reader io.Reader) error {
		return errors.Join(call.lines(reader, end).each(func(line []byte, _ bool) error {
			if unit != "f" {
				previous := false
				begun := false
				for i, c := range line {
					if !wanted(i + 1) {
						previous = false
						continue
					}
					if !previous && begun {
						out.WriteString(joined)
					}
					previous, begun = true, true
					out.WriteByte(c)
				}
				return out.WriteByte(end)
			}
			fields := bytes.Split(line, []byte(delimiter))
			if len(fields) == 1 {
				if !parsed.has("s") {
					out.Write(line)
					out.WriteByte(end)
				}
				return nil
			}
			kept := [][]byte{}
			for i, field := range fields {
				if wanted(i + 1) {
					kept = append(kept, field)
				}
			}
			out.Write(bytes.Join(kept, []byte(joined)))
			return out.WriteByte(end)
		}), out.Flush())
	})
}

// Delimiters of paste -d, with its escapes.
func parseDelimiters(text string) []string {
	delimiters := []string{}
	for i := 0; i < len(text); i++ {
		if text[i] == '\\' && i+1 < len(text) {
			i++
			switch text[i] {
			case '0':
				delimiters = append(delimiters, "")
			case 'n':
				delimiters = append(delimiters, "\n")
			case 't':
				delimiters = append(delimiters, "\t")
			default:
				delimiters = append(delimiters, text[i:i+1])
			}
			continue
		}
		delimiters = append(delimiters, text[i:i+1])
	}
	if len(delimiters) == 0 {
		return []string{""}
	}
	return delimiters
}

func paste(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "d:sz", long: map[string]string{"delimiters=": "d", "serial": "s", "zero-terminated": "z"}})
	if parsed == nil {
		return status
	}
	delimiters, end := parseDelimiters(parsed.value("d", `\t`)), byte('\n')
	if parsed.has("z") {
		end = 0
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	if parsed.has("s") {
		return call.eachInput(ctx, parsed.operands, func(_ string, reader io.Reader) error {
			count := 0
			err := call.lines(reader, end).each(func(line []byte, _ bool) error {
				if 0 < count {
					out.WriteString(delimiters[(count-1)%len(delimiters)])
				}
				count += 1
				_, err := out.Write(line)
				return err
			})
			out.WriteByte(end)
			return errors.Join(err, out.Flush())
		})
	}
	names := parsed.operands
	if len(names) == 0 {
		names = []string{"-"}
	}
	inputs := []*lineReader{}
	var standard *lineReader
	for _, name := range names {
		if name == "-" {
			// each - takes the next line of the one standard input
			if standard == nil {
				standard = call.lines(call.Stdin, end)
			}
			inputs = append(inputs, standard)
			continue
		}
		reader, err := call.openInput(ctx, name)
		if err != nil {
			return call.FailFile(name, err)
		}
		defer reader.Close()
		inputs = append(inputs, call.lines(reader, end))
	}
	for {
		row, open := []byte{}, false
		for i, input := range inputs {
			if input != nil {
				line, _, err := input.next()
				if err == io.EOF {
					inputs[i] = nil
				} else if err != nil {
					return call.FailFile(names[i], err)
				} else {
					open = true
					row = append(row, line...)
				}
			}
			if i+1 < len(inputs) {
				row = append(row, delimiters[i%len(delimiters)]...)
			}
		}
		if !open {
			return status
		}
		out.Write(row)
		if err := out.WriteByte(end); err != nil {
			return 1
		}
	}
}

func comm(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "123z", long: map[string]string{"check-order": "check", "nocheck-order": "nocheck", "output-delimiter=": "output",
		"total": "total", "zero-terminated": "z"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) < 2 {
		if len(parsed.operands) == 0 {
			return call.Fail("missing operand")
		}
		return call.Fail("missing operand after %s", quoteOperand(parsed.operands[0]))
	}
	if 2 < len(parsed.operands) {
		return call.Fail("extra operand %s", quoteOperand(parsed.operands[2]))
	}
	end := byte('\n')
	if parsed.has("z") {
		end = 0
	}
	inputs := [2]*lineReader{}
	for i, name := range parsed.operands {
		reader, err := call.openInput(ctx, name)
		if err != nil {
			return call.FailFile(name, err)
		}
		defer reader.Close()
		inputs[i] = call.lines(reader, end)
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	delimiter := parsed.value("output", "\t")
	counts, unordered := [3]int{}, [2]bool{}
	var lines, previous [2][]byte
	advance := func(i int) error {
		line, _, err := inputs[i].next()
		if err == io.EOF {
			lines[i] = nil
			return nil
		}
		if err != nil {
			return err
		}
		if previous[i] != nil && 0 < bytes.Compare(previous[i], line) {
			unordered[i] = true
		}
		if line == nil {
			line = []byte{}
		}
		lines[i], previous[i] = line, line
		return nil
	}
	put := func(column int, line []byte) {
		counts[column] += 1
		if parsed.has(strconv.Itoa(column + 1)) {
			return
		}
		for before := range column {
			if !parsed.has(strconv.Itoa(before + 1)) {
				out.WriteString(delimiter)
			}
		}
		out.Write(line)
		out.WriteByte(end)
	}
	err := errors.Join(advance(0), advance(1))
	for err == nil && (lines[0] != nil || lines[1] != nil) {
		order := 0
		switch {
		case lines[0] == nil:
			order = 1
		case lines[1] == nil:
			order = -1
		default:
			order = bytes.Compare(lines[0], lines[1])
		}
		switch {
		case order < 0:
			put(0, lines[0])
			err = advance(0)
		case 0 < order:
			put(1, lines[1])
			err = advance(1)
		default:
			put(2, lines[0])
			err = errors.Join(advance(0), advance(1))
		}
	}
	if err != nil {
		return call.Fail("%s", errorText(err))
	}
	if parsed.has("total") {
		fmt.Fprintf(out, "%d%s%d%s%d%stotal%c", counts[0], delimiter, counts[1], delimiter, counts[2], delimiter, end)
	}
	if !parsed.has("nocheck") {
		for i, bad := range unordered {
			if bad {
				out.Flush()
				status = call.Fail("file %d is not in sorted order", i+1)
			}
		}
		if status != 0 {
			call.Fail("input is not in sorted order")
		}
	}
	return status
}

func join(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "a:e:i1:2:j:o:t:v:z", long: map[string]string{"ignore-case": "i", "check-order": "check", "nocheck-order": "nocheck",
		"header": "header", "zero-terminated": "z"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) != 2 {
		if len(parsed.operands) == 0 {
			return call.Fail("missing operand")
		}
		return call.Fail("missing operand after %s", quoteOperand(parsed.operands[0]))
	}
	fields := [2]int{1, 1}
	for i, name := range []string{"1", "2"} {
		value, err := strconv.Atoi(parsed.value(name, parsed.value("j", "1")))
		if err != nil || value < 1 {
			return call.Fail("invalid field number: '%s'", parsed.value(name, parsed.value("j", "")))
		}
		fields[i] = value - 1
	}
	separator, end := parsed.value("t", ""), byte('\n')
	if parsed.has("z") {
		end = 0
	}
	type row struct {
		key    string
		fields []string
	}
	rows := [2][]row{}
	for i, name := range parsed.operands {
		reader, err := call.openInput(ctx, name)
		if err != nil {
			return call.FailFile(name, err)
		}
		content, err := call.hold(reader)
		reader.Close()
		if err != nil {
			return call.FailFile(name, err)
		}
		lines, _ := splitLines(content, end)
		for _, line := range lines {
			one := row{}
			if separator == "" {
				one.fields = strings.FieldsFunc(string(line), func(c rune) bool { return c == ' ' || c == '\t' })
			} else {
				one.fields = strings.Split(string(line), separator)
			}
			if fields[i] < len(one.fields) {
				one.key = one.fields[fields[i]]
			}
			if parsed.has("i") {
				one.key = strings.ToUpper(one.key)
			}
			rows[i] = append(rows[i], one)
		}
	}
	joined := separator
	if joined == "" {
		joined = " "
	}
	empty := parsed.value("e", "")
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	put := func(sides [2]*row) {
		words := []string{}
		field := func(side int, at int) string {
			if sides[side] == nil || len(sides[side].fields) <= at || sides[side].fields[at] == "" {
				return empty
			}
			return sides[side].fields[at]
		}
		key := func() string {
			if sides[0] != nil {
				return field(0, fields[0])
			}
			return field(1, fields[1])
		}
		if layout := parsed.value("o", ""); layout != "" && layout != "auto" {
			for _, part := range strings.FieldsFunc(layout, func(c rune) bool { return c == ',' || c == ' ' }) {
				if part == "0" {
					words = append(words, key())
					continue
				}
				side, number, _ := strings.Cut(part, ".")
				at, _ := strconv.Atoi(number)
				words = append(words, field(int(side[0]-'1')&1, at-1))
			}
		} else {
			words = append(words, key())
			for side, one := range sides {
				if one == nil {
					continue
				}
				for at := range one.fields {
					if at != fields[side] {
						words = append(words, field(side, at))
					}
				}
			}
		}
		out.WriteString(strings.Join(words, joined))
		out.WriteByte(end)
	}
	lone := func(side int) bool {
		number := strconv.Itoa(side + 1)
		return slices.ContainsFunc(parsed.given, func(given option) bool { return (given.name == "a" || given.name == "v") && given.value == number })
	}
	i, j := 0, 0
	if parsed.has("header") && 0 < len(rows[0]) && 0 < len(rows[1]) {
		put([2]*row{&rows[0][0], &rows[1][0]})
		i, j = 1, 1
	}
	for i < len(rows[0]) || j < len(rows[1]) {
		order := 0
		switch {
		case len(rows[0]) <= i:
			order = 1
		case len(rows[1]) <= j:
			order = -1
		default:
			order = strings.Compare(rows[0][i].key, rows[1][j].key)
		}
		switch {
		case order < 0:
			if lone(0) {
				put([2]*row{&rows[0][i], nil})
			}
			i += 1
		case 0 < order:
			if lone(1) {
				put([2]*row{nil, &rows[1][j]})
			}
			j += 1
		default:
			key, first := rows[0][i].key, j
			for ; i < len(rows[0]) && rows[0][i].key == key; i++ {
				for j = first; j < len(rows[1]) && rows[1][j].key == key; j++ {
					if !parsed.has("v") {
						put([2]*row{&rows[0][i], &rows[1][j]})
					}
				}
			}
		}
	}
	return 0
}

func fold(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "bsw:", number: "w", long: map[string]string{"bytes": "b", "spaces": "s", "width=": "w"}})
	if parsed == nil {
		return status
	}
	width, err := strconv.Atoi(parsed.value("w", "80"))
	if err != nil || width < 1 {
		return call.Fail("invalid number of columns: '%s'", parsed.value("w", ""))
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	return call.eachInput(ctx, parsed.operands, func(_ string, reader io.Reader) error {
		return errors.Join(call.lines(reader, '\n').each(func(line []byte, ended bool) error {
			step := func(column int, c byte) int {
				switch {
				case parsed.has("b"):
					return column + 1
				case c == '\t':
					return column + 8 - column%8
				case c == '\b':
					return max(0, column-1)
				case c == '\r':
					return 0
				}
				return column + 1
			}
			begin, column := 0, 0
			for i := 0; i < len(line); {
				next := step(column, line[i])
				if next <= width || i == begin {
					column = next
					i += 1
					continue
				}
				at := i
				if parsed.has("s") {
					if space := bytes.LastIndexAny(line[begin:i], " \t"); 0 <= space {
						at = begin + space + 1
					}
				}
				out.Write(line[begin:at])
				out.WriteByte('\n')
				begin, i, column = at, at, 0
			}
			out.Write(line[begin:])
			if ended {
				out.WriteByte('\n')
			}
			return nil
		}), out.Flush())
	})
}

// Tab stops of expand -t: one width, or a list of columns.
func parseTabs(text string) (func(column int) int, error) {
	stops := []int{}
	for _, part := range strings.FieldsFunc(text, func(c rune) bool { return c == ',' || c == ' ' }) {
		stop, err := strconv.Atoi(part)
		if err != nil || stop < 1 || 0 < len(stops) && stop <= stops[len(stops)-1] {
			return nil, errNumber
		}
		stops = append(stops, stop)
	}
	if len(stops) == 0 {
		return nil, errNumber
	}
	return func(column int) int {
		if len(stops) == 1 {
			return column + stops[0] - column%stops[0]
		}
		for _, stop := range stops {
			if column < stop {
				return stop
			}
		}
		return column + 1
	}, nil
}

func expandTabs(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "it:", number: "t", long: map[string]string{"initial": "i", "tabs=": "t"}})
	if parsed == nil {
		return status
	}
	next, err := parseTabs(parsed.value("t", "8"))
	if err != nil {
		return call.Fail("tab size contains invalid character(s): '%s'", parsed.value("t", ""))
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	return call.eachInput(ctx, parsed.operands, func(_ string, reader io.Reader) error {
		return errors.Join(call.lines(reader, '\n').each(func(line []byte, ended bool) error {
			column, leading := 0, true
			for _, c := range line {
				switch {
				case c == '\t' && (leading || !parsed.has("i")):
					stop := next(column)
					out.WriteString(strings.Repeat(" ", stop-column))
					column = stop
				case c == '\b':
					out.WriteByte(c)
					column = max(0, column-1)
				default:
					leading = leading && c == ' '
					out.WriteByte(c)
					column += 1
				}
			}
			if ended {
				out.WriteByte('\n')
			}
			return nil
		}), out.Flush())
	})
}

func unexpandTabs(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "at:", number: "t", long: map[string]string{"all": "a", "first-only": "first", "tabs=": "t"}})
	if parsed == nil {
		return status
	}
	next, err := parseTabs(parsed.value("t", "8"))
	if err != nil {
		return call.Fail("tab size contains invalid character(s): '%s'", parsed.value("t", ""))
	}
	all := parsed.has("a", "t") && !parsed.has("first")
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	return call.eachInput(ctx, parsed.operands, func(_ string, reader io.Reader) error {
		return errors.Join(call.lines(reader, '\n').each(func(line []byte, ended bool) error {
			column, blankFrom, blanks, leading := 0, 0, []byte{}, true
			flush := func() {
				// a lone blank before a stop stays as it is
				if len(blanks) < 2 && !(leading && 0 < len(blanks) && blanks[0] == '\t') || !leading && !all {
					out.Write(blanks)
				} else {
					at := blankFrom
					for next(at) <= column {
						out.WriteByte('\t')
						at = next(at)
					}
					out.WriteString(strings.Repeat(" ", column-at))
				}
				blanks = blanks[:0]
			}
			for _, c := range line {
				if isBlank(c) {
					if len(blanks) == 0 {
						blankFrom = column
					}
					blanks = append(blanks, c)
					if c == '\t' {
						column = next(column)
					} else {
						column += 1
					}
					continue
				}
				flush()
				leading = false
				out.WriteByte(c)
				column += 1
			}
			flush()
			if ended {
				out.WriteByte('\n')
			}
			return nil
		}), out.Flush())
	})
}

// The characters of a tr set, with its ranges, classes, repeats and escapes. fill is where [c*] was, -1 for none.
func parseSet(text string, second bool) (set []byte, fill int, err error) {
	fill = -1
	classes := map[string]func(c byte) bool{
		"alnum": func(c byte) bool {
			return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
		},
		"alpha": func(c byte) bool { return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' },
		"blank": isBlank,
		"cntrl": func(c byte) bool { return c < 0x20 || c == 0x7f },
		"digit": func(c byte) bool { return '0' <= c && c <= '9' },
		"graph": func(c byte) bool { return 0x20 < c && c < 0x7f },
		"lower": func(c byte) bool { return 'a' <= c && c <= 'z' },
		"print": func(c byte) bool { return 0x20 <= c && c < 0x7f },
		"punct": func(c byte) bool {
			return 0x20 < c && c < 0x7f && !('a' <= c|0x20 && c|0x20 <= 'z') && !('0' <= c && c <= '9')
		},
		"space":  func(c byte) bool { return c == ' ' || '\t' <= c && c <= '\r' },
		"upper":  func(c byte) bool { return 'A' <= c && c <= 'Z' },
		"xdigit": func(c byte) bool { return '0' <= c && c <= '9' || 'a' <= c|0x20 && c|0x20 <= 'f' },
	}
	one := func(at int) (c byte, next int) {
		if text[at] != '\\' || at+1 == len(text) {
			return text[at], at + 1
		}
		at += 1
		if escaped := strings.IndexByte(`abfnrtv\`, text[at]); 0 <= escaped {
			return "\a\b\f\n\r\t\v\\"[escaped], at + 1
		}
		value, count := 0, 0
		for count < 3 && at+count < len(text) && '0' <= text[at+count] && text[at+count] <= '7' && value*8+int(text[at+count]-'0') < 256 {
			value = value*8 + int(text[at+count]-'0')
			count += 1
		}
		if count == 0 {
			return text[at], at + 1
		}
		return byte(value), at + count
	}
	for at := 0; at < len(text); {
		if strings.HasPrefix(text[at:], "[:") {
			if name, _, ok := strings.Cut(text[at+2:], ":]"); ok {
				in := classes[name]
				if in == nil {
					return nil, 0, fmt.Errorf("invalid character class '%s'", name)
				}
				for c := range 256 {
					if in(byte(c)) {
						set = append(set, byte(c))
					}
				}
				at += len(name) + 4
				continue
			}
		}
		if strings.HasPrefix(text[at:], "[=") && at+4 < len(text) && text[at+3:at+5] == "=]" {
			set = append(set, text[at+2])
			at += 5
			continue
		}
		if text[at] == '[' && at+1 < len(text) {
			c, next := one(at + 1)
			if next < len(text) && text[next] == '*' {
				if number, _, ok := strings.Cut(text[next+1:], "]"); ok && (number == "" || isDigits(number)) {
					if !second {
						return nil, 0, errors.New("the [c*] repeat construct may not appear in string1")
					}
					count, _ := strconv.ParseInt(number, 0, 32)
					if count == 0 {
						fill = len(set)
						set = append(set, c)
					}
					set = append(set, bytes.Repeat([]byte{c}, int(count))...)
					at = next + 1 + len(number) + 1
					continue
				}
			}
		}
		c, next := one(at)
		if next+1 < len(text) && text[next] == '-' {
			last, after := one(next + 1)
			if last < c {
				return nil, 0, fmt.Errorf("range-endpoints of '%s' are in reverse collating sequence order", text[at:after])
			}
			for value := int(c); value <= int(last); value++ {
				set = append(set, byte(value))
			}
			at = after
			continue
		}
		set = append(set, c)
		at = next
	}
	return set, fill, nil
}

func translate(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "cCdst", inOrder: true, long: map[string]string{"complement": "c", "delete": "d", "squeeze-repeats": "s", "truncate-set1": "t"}})
	if parsed == nil {
		return status
	}
	deletes, squeezes := parsed.has("d"), parsed.has("s")
	needs := 2
	if deletes != squeezes {
		needs = 1
	}
	if len(parsed.operands) < needs {
		if len(parsed.operands) == 0 {
			return call.Fail("missing operand")
		}
		return call.Fail("missing operand after %s", quoteOperand(parsed.operands[0]))
	}
	if most := 2; most < len(parsed.operands) || deletes && !squeezes && 1 < len(parsed.operands) {
		return call.Fail("extra operand %s", quoteOperand(parsed.operands[len(parsed.operands)-1]))
	}
	first, _, err := parseSet(parsed.operands[0], false)
	if err != nil {
		return call.Fail("%s", err)
	}
	if parsed.has("c", "C") {
		others := []byte{}
		for c := range 256 {
			if !bytes.Contains(first, []byte{byte(c)}) {
				others = append(others, byte(c))
			}
		}
		first = others
	}
	var second []byte
	if 1 < len(parsed.operands) {
		fill := -1
		if second, fill, err = parseSet(parsed.operands[1], true); err != nil {
			return call.Fail("%s", err)
		}
		if missing := len(first) - len(second); 0 <= fill && 0 < missing {
			second = slices.Insert(second, fill, bytes.Repeat([]byte{second[fill]}, missing)...)
		}
	}
	translates := !deletes && second != nil
	if translates {
		if len(second) == 0 && !parsed.has("t") {
			return call.Fail("when not truncating set1, string2 must be non-empty")
		}
		if parsed.has("t") {
			first = first[:min(len(first), len(second))]
		} else if len(second) < len(first) {
			second = append(second, bytes.Repeat(second[len(second)-1:], len(first)-len(second))...)
		}
	}
	var drop, squeeze [256]bool
	mapped := [256]byte{}
	for c := range mapped {
		mapped[c] = byte(c)
	}
	for i, c := range first {
		drop[c] = deletes
		if translates {
			mapped[c] = second[i]
		}
	}
	if squeezes {
		last := first
		if second != nil {
			last = second
		}
		for _, c := range last {
			squeeze[c] = true
		}
	}
	buffer, previous := make([]byte, call.Settings.CopyByteCount), -1
	for {
		count, err := call.Stdin.Read(buffer)
		kept := buffer[:0]
		for _, c := range buffer[:count] {
			if drop[c] {
				continue
			}
			c = mapped[c]
			if squeeze[c] && previous == int(c) {
				continue
			}
			previous = int(c)
			kept = append(kept, c)
		}
		if _, err := call.Stdout.Write(kept); err != nil {
			if isPipeClosed(err) {
				return 0
			}
			return call.Fail("write error: %s", errorText(err))
		}
		if err == io.EOF {
			return 0
		}
		if err != nil {
			return call.Fail("read error: %s", errorText(err))
		}
	}
}

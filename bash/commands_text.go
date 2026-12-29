package bash

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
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

// Opens the words of a command that takes an input and an output, as uniq does.
func (self *Call) inputAndOutput(ctx context.Context, operands []string) (reader io.ReadCloser, writer io.WriteCloser, status int) {
	if 2 < len(operands) {
		return nil, nil, self.Fail("extra operand %s", self.quoteFile(operands[2]))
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
	skipsOld, old := false, int64(0)
	parsed, status := call.options(optionSpec{short: "0123456789cdDf:is:uw:z", order: "count repeated all-repeated group ignore-case unique skip-fields skip-chars check-chars zero-terminated",
		long: map[string]string{"count": "c", "repeated": "d", "all-repeated?": "D", "skip-fields=": "f", "ignore-case": "i", "skip-chars=": "s", "unique": "u", "check-chars=": "w",
			"zero-terminated": "z", "group?": "group"},
		operand: func(parsed *options, words []string) int {
			// characters to pass, as they were said once
			if _, over, err := parseUnits(words[0], ""); words[0] != "" && words[0][0] == '+' && err == nil && !over {
				parsed.given = append(parsed.given, option{name: "s", value: words[0]})
				return 1
			}
			return 0
		}})
	if parsed == nil {
		return status
	}
	// fields and characters to pass, and the characters to compare, -1 for all
	numbers := map[string]int64{"f": 0, "s": 0, "w": -1}
	showsLone, showsFirst, showsLater, groups := true, true, false, ""
	for _, given := range parsed.given {
		switch given.name {
		case "f", "s", "w":
			value, _, err := parseUnits(given.value, "")
			if err != nil {
				return call.Fail("%s: invalid number of %s", given.value, map[string]string{"f": "fields to skip", "s": "bytes to skip", "w": "bytes to compare"}[given.name])
			}
			numbers[given.name], skipsOld = value, false
		case "d":
			showsLone = false
		case "D":
			showsLone, showsLater = false, true
			if given.joined {
				if groups = call.choice("all-repeated", given.value, "none", "prepend", "separate"); groups == "" {
					return 1
				}
			}
		case "u":
			showsFirst = false
		case "group":
			if groups = "separate"; given.joined {
				if groups = call.choice("group", given.value, "prepend", "append", "separate", "both"); groups == "" {
					return 1
				}
			}
		case "c", "i", "z":
		default:
			// the digits of a number of fields, as uniq -12 has them
			if !skipsOld {
				old = 0
			}
			skipsOld, old = true, min(old*10+int64(given.name[0]-'0'), math.MaxInt32)
			numbers["f"] = old
		}
	}
	if parsed.has("group") && parsed.has("c", "d", "D", "u") {
		return call.Fail("--group is mutually exclusive with -c/-d/-D/-u")
	}
	if parsed.has("c") && showsLater {
		return call.Fail("printing all duplicated lines and repeat counts is meaningless")
	}
	key := func(line []byte) []byte {
		for range numbers["f"] {
			if len(line) == 0 {
				break
			}
			line = bytes.TrimLeft(line, " \t")
			at := bytes.IndexAny(line, " \t")
			if at < 0 {
				at = len(line)
			}
			line = line[at:]
		}
		line = line[min(numbers["s"], int64(len(line))):]
		if 0 <= numbers["w"] {
			line = line[:min(numbers["w"], int64(len(line)))]
		}
		if parsed.has("i") {
			line = upperLetters(line)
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
	var before []byte
	// how many lines there are, how many equal ones came before the last, and whether a group has been shown
	number, equalCount, grouped := 0, 0, false
	show := func(line []byte, isEqual bool) {
		if equalCount == 0 && !showsLone || 0 < equalCount && !isEqual && !showsFirst || isEqual && !showsLater {
			return
		}
		if parsed.has("c") {
			fmt.Fprintf(out, "%7d ", equalCount+1)
		}
		out.Write(line)
		out.WriteByte(end)
	}
	err := call.lines(reader, end).each(func(line []byte, _ bool) error {
		number += 1
		isEqual := 1 < number && bytes.Equal(key(before), key(line))
		if parsed.has("group") {
			if !isEqual && (groups == "prepend" || groups == "both" || 1 < number) {
				out.WriteByte(end)
			}
			out.Write(line)
			before = line
			return out.WriteByte(end)
		}
		switch {
		case number == 1:
			before = line
			return nil
		case isEqual:
			if equalCount += 1; equalCount == 1 && (groups == "prepend" || groups == "separate" && grouped) {
				out.WriteByte(end)
			}
		case 0 < equalCount:
			grouped = true
		}
		if !isEqual || showsLater {
			show(before, isEqual)
			before = line
		}
		if !isEqual {
			equalCount = 0
		}
		return nil
	})
	if err != nil {
		status = call.Fail("error reading %s: %s", call.quoteFile(cmp.Or(strings.Join(parsed.operands[:min(1, len(parsed.operands))], ""), "-")), errorText(err))
	} else if parsed.has("group") {
		if 0 < number && (groups == "append" || groups == "both") {
			out.WriteByte(end)
		}
	} else if 0 < number {
		show(before, false)
	}
	if err := errors.Join(out.Flush(), writer.Close()); err != nil && !isPipeClosed(err) {
		return call.Fail("write error: %s", errorText(err))
	}
	return status
}

// A list of fields or characters as cut and numfmt take it, N, N-, N-M and -M with commas or blanks between them. They
// are in their order, and those that share a number are one.
func parseRanges(text string) ([][2]int, error) { return parseList(text, false) }

func parseList(text string, characters bool) ([][2]int, error) {
	say := func(ofFields string, ofCharacters string) error {
		if characters {
			return errors.New(ofCharacters)
		}
		return errors.New(ofFields)
	}
	first := say("fields are numbered from 1", "byte/character positions are numbered from 1")
	ranges := [][2]int{}
	// a number that is on its way, and the sides of a - that have one
	from, value, hasLeft, hasRight, dashed := 1, 0, false, false, false
	for at := 0; at <= len(text); at++ {
		switch {
		case at < len(text) && text[at] == '-':
			if dashed {
				return nil, say("invalid field range", "invalid byte or character range")
			}
			if hasLeft && value == 0 {
				return nil, first
			}
			if from = 1; hasLeft {
				from = value
			}
			dashed, value = true, 0
		case at == len(text) || text[at] == ',' || isBlank(text[at]):
			switch {
			case dashed && !hasLeft && !hasRight:
				return nil, errors.New("invalid range with no endpoint: -")
			case dashed && !hasRight:
				ranges = append(ranges, [2]int{from, math.MaxInt})
			case dashed && value < from:
				return nil, errors.New("invalid decreasing range")
			case !dashed && value == 0:
				return nil, first
			case dashed:
				ranges = append(ranges, [2]int{from, value})
			default:
				ranges = append(ranges, [2]int{value, value})
			}
			value, hasLeft, hasRight, dashed = 0, false, false, false
		case '0' <= text[at] && text[at] <= '9':
			digit := int(text[at] - '0')
			if (math.MaxInt-digit)/10 < value {
				begin := at
				for 0 < begin && '0' <= text[begin-1] && text[begin-1] <= '9' {
					begin -= 1
				}
				number := text[begin : len(text)-len(strings.TrimLeft(text[begin:], "0123456789"))]
				return nil, say(fmt.Sprintf("field number '%s' is too large", number), fmt.Sprintf("byte/character offset '%s' is too large", number))
			}
			value = value*10 + digit
			hasLeft, hasRight = hasLeft || !dashed, hasRight || dashed
		default:
			return nil, say(fmt.Sprintf("invalid field value '%s'", text[at:]), fmt.Sprintf("invalid byte/character position '%s'", text[at:]))
		}
	}
	slices.SortStableFunc(ranges, func(a [2]int, b [2]int) int { return cmp.Compare(a[0], b[0]) })
	joined := ranges[:1]
	for _, one := range ranges[1:] {
		if last := &joined[len(joined)-1]; one[0] <= last[1] {
			last[1] = max(last[1], one[1])
		} else {
			joined = append(joined, one)
		}
	}
	return joined, nil
}

// What ranges that are in their order leave out.
func otherRanges(ranges [][2]int) [][2]int {
	others, from := [][2]int{}, 1
	for _, one := range ranges {
		if from < one[0] {
			others = append(others, [2]int{from, one[0] - 1})
		}
		if one[1] == math.MaxInt {
			return others
		}
		from = one[1] + 1
	}
	return append(others, [2]int{from, math.MaxInt})
}

func inRanges(ranges [][2]int, at int) bool {
	return slices.ContainsFunc(ranges, func(one [2]int) bool { return one[0] <= at && at <= one[1] })
}

func cut(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "b:c:d:f:nsz", order: "bytes characters fields delimiter only-delimited output-delimiter complement zero-terminated",
		long: map[string]string{"bytes=": "b", "characters=": "c", "delimiter=": "d", "fields=": "f", "complement": "complement", "only-delimited": "s",
			"output-delimiter=": "output", "zero-terminated": "z"}})
	if parsed == nil {
		return status
	}
	unit, list, delimiter, end := "", "", "\t", byte('\n')
	for _, given := range parsed.given {
		switch given.name {
		case "b", "c", "f":
			if unit != "" {
				return call.Fail("only one list may be specified")
			}
			unit, list = given.name, given.value
		case "d":
			if 1 < len(given.value) {
				return call.Fail("the delimiter must be a single character")
			}
			delimiter = cmp.Or(given.value, "\x00")
		case "z":
			end = 0
		}
	}
	switch {
	case unit == "":
		return call.Fail("you must specify a list of bytes, characters, or fields")
	case unit != "f" && parsed.has("d"):
		return call.Fail("an input delimiter may be specified only when operating on fields")
	case unit != "f" && parsed.has("s"):
		return call.Fail("suppressing non-delimited lines makes sense\n\tonly when operating on fields")
	}
	ranges, err := parseList(list, unit != "f")
	if err != nil {
		return call.Fail("%s", err)
	}
	if parsed.has("complement") {
		ranges = otherRanges(ranges)
	}
	joined := ""
	if unit == "f" {
		joined = delimiter
	}
	if parsed.has("output") {
		joined = cmp.Or(parsed.value("output", ""), "\x00")
	}
	out := bufio.NewWriterSize(call.Stdout, call.Settings.CopyByteCount)
	defer out.Flush()
	cutFields := func(line []byte, fields [][]byte, delimited bool) error {
		if !delimited {
			if !parsed.has("s") {
				out.Write(line)
				return out.WriteByte(end)
			}
			return nil
		}
		begun := false
		for _, one := range ranges {
			for at := one[0]; at <= min(one[1], len(fields)); at++ {
				if begun {
					out.WriteString(joined)
				}
				begun = true
				out.Write(fields[at-1])
			}
		}
		return out.WriteByte(end)
	}
	return call.eachInput(ctx, parsed.operands, func(_ string, reader io.Reader) error {
		if unit == "f" && delimiter[0] == end {
			// the lines themselves are the fields
			content, err := call.hold(reader)
			if err != nil || len(content) == 0 {
				return err
			}
			lines, ended := splitLines(content, end)
			return errors.Join(cutFields(lines[0], lines, ended || 1 < len(lines)), out.Flush())
		}
		return errors.Join(call.lines(reader, end).each(func(line []byte, _ bool) error {
			if unit == "f" {
				fields := bytes.Split(line, []byte(delimiter))
				return cutFields(line, fields, 1 < len(fields))
			}
			for i, one := range ranges {
				if len(line) < one[0] {
					break
				}
				if 0 < i {
					out.WriteString(joined)
				}
				out.Write(line[one[0]-1 : min(one[1], len(line))])
			}
			return out.WriteByte(end)
		}), out.Flush())
	})
}

// Delimiters of paste -d, with its escapes. ok is false where the last is a backslash alone.
func parseDelimiters(text string) (delimiters []string, ok bool) {
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' {
			delimiters = append(delimiters, text[i:i+1])
			continue
		}
		if i += 1; i == len(text) {
			return nil, false
		}
		switch escaped := strings.IndexByte("bfnrtv", text[i]); {
		case text[i] == '0':
			delimiters = append(delimiters, "")
		case 0 <= escaped:
			delimiters = append(delimiters, "\b\f\n\r\t\v"[escaped:escaped+1])
		default:
			delimiters = append(delimiters, text[i:i+1])
		}
	}
	if len(delimiters) == 0 {
		return []string{""}, true
	}
	return delimiters, true
}

func paste(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "d:sz", long: map[string]string{"delimiters=": "d", "serial": "s", "zero-terminated": "z"}})
	if parsed == nil {
		return status
	}
	delimiters, ok := parseDelimiters(parsed.value("d", `\t`))
	if !ok {
		return call.Fail("delimiter list ends with an unescaped backslash: %s", parsed.value("d", ""))
	}
	end := byte('\n')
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
				if err == nil {
					open = true
					row = append(row, line...)
				} else {
					if err != io.EOF {
						status = call.FailFile(names[i], err)
					}
					inputs[i] = nil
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
	delimiter, hasDelimiter := "\t", false
	for _, given := range parsed.given {
		if given.name == "output" {
			if hasDelimiter && delimiter != cmp.Or(given.value, "\x00") {
				return call.Fail("multiple output delimiters specified")
			}
			delimiter, hasDelimiter = cmp.Or(given.value, "\x00"), true
		}
	}
	if status := call.twoOperands(parsed.operands); status != 0 {
		return status
	}
	end := byte('\n')
	if parsed.has("z") {
		end = 0
	}
	checks := parsed.last("check", "nocheck")
	inputs := [2]*lineReader{}
	// each file's line to compare, and the two that were read before the one that comes next
	var lines, last, before [2][]byte
	unpaired, unordered := false, [2]bool{}
	errStop := errors.New("ends here")
	// whether a file's two lines are in order, once a line without its pair makes that matter
	check := func(i int, first []byte, second []byte) error {
		if checks == "nocheck" || checks != "check" && !unpaired || unordered[i] || first == nil || bytes.Compare(first, second) <= 0 {
			return nil
		}
		unordered[i] = true
		call.Fail("file %d is not in sorted order", i+1)
		if checks == "check" {
			return errStop
		}
		return nil
	}
	advance := func(i int) error {
		line, _, err := inputs[i].next()
		if err == io.EOF {
			lines[i] = nil
			if before[i] != nil {
				return check(i, before[i], last[i])
			}
			return nil
		}
		if err != nil {
			call.FailFile(parsed.operands[i], err)
			return errStop
		}
		line = slices.Concat([]byte{}, line)
		if line == nil {
			line = []byte{}
		}
		before[i], last[i], lines[i] = last[i], line, line
		return check(i, before[i], line)
	}
	for i, name := range parsed.operands {
		reader, err := call.openInput(ctx, name)
		if err != nil {
			return call.FailFile(name, err)
		}
		defer reader.Close()
		inputs[i] = call.lines(reader, end)
		if advance(i) != nil {
			return 1
		}
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	counts := [3]int{}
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
	for lines[0] != nil || lines[1] != nil {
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
		case 0 < order:
			put(1, lines[1])
		default:
			put(2, lines[0])
		}
		unpaired = unpaired || order != 0
		for i, goes := range [2]bool{order <= 0, 0 <= order} {
			if goes && advance(i) != nil {
				return 1
			}
		}
		if ctx.Err() != nil {
			return 1
		}
	}
	if parsed.has("total") {
		fmt.Fprintf(out, "%d%s%d%s%d%stotal%c", counts[0], delimiter, counts[1], delimiter, counts[2], delimiter, end)
	}
	if unordered[0] || unordered[1] {
		return call.Fail("input is not in sorted order")
	}
	return 0
}

// Whether a command that takes two files has them. It says what is missing or too much.
func (self *Call) twoOperands(operands []string) int {
	switch {
	case len(operands) == 0:
		return self.Fail("missing operand")
	case len(operands) == 1:
		return self.Fail("missing operand after %s", self.quoteFile(operands[0]))
	case 2 < len(operands):
		return self.Fail("extra operand %s", self.quoteFile(operands[2]))
	}
	return 0
}

// A line of join, in fields.
type joinLine struct {
	text   []byte
	key    string
	fields []string
}

// One of join's two files. rows are the lines that have the same key, and may have one more that hasn't.
type joinFile struct {
	name       string
	lines      *lineReader
	field      int
	number     int
	before     *joinLine
	rows       []*joinLine
	unordered  bool
	showsLones bool
	// How many fields every row has with -o auto.
	fieldCount int
}

type joiner struct {
	call      *Call
	out       *bufio.Writer
	files     [2]*joinFile
	separator int
	end       byte
	folds     bool
	checks    string
	unpaired  bool
	hidesPair bool
	// What an empty field is shown as, and the fields of a row, each a file from 1 and its field from 0, or 0 for the key.
	empty  string
	layout [][2]int
	auto   bool
}

var errJoinStop = errors.New("ends here")

func (self *joiner) fields(line []byte) []string {
	if self.separator < 0 {
		return strings.FieldsFunc(string(line), func(c rune) bool { return c == ' ' || c == '\t' })
	}
	if len(line) == 0 {
		return nil
	}
	return strings.Split(string(line), string([]byte{byte(self.separator)}))
}

// The next line of a file, nil after the last. A file out of order is said once a line without its pair makes it matter.
func (self *joiner) next(side int) (*joinLine, error) {
	file := self.files[side]
	text, _, err := file.lines.next()
	if err == io.EOF {
		return nil, nil
	}
	if err != nil {
		self.call.Fail("read error: %s", errorText(err))
		return nil, errJoinStop
	}
	file.number += 1
	line := &joinLine{text: text, fields: self.fields(text)}
	if file.field < len(line.fields) {
		line.key = line.fields[file.field]
	}
	if self.folds {
		line.key = string(upperLetters([]byte(line.key)))
	}
	if self.checks != "nocheck" && (self.checks == "check" || self.unpaired) && !file.unordered && file.before != nil && line.key < file.before.key {
		file.unordered = true
		self.call.Fail("%s:%d: is not sorted: %s", self.call.quoteName(file.name), file.number, text)
		if self.checks == "check" {
			return nil, errJoinStop
		}
	}
	file.before = line
	return line, nil
}

// Reads a file's next line as its only row.
func (self *joiner) advance(side int) error {
	line, err := self.next(side)
	if self.files[side].rows = nil; line != nil {
		self.files[side].rows = []*joinLine{line}
	}
	return err
}

// Reads on while a file's lines have the key of its first row. The first with another one is left for the next time.
func (self *joiner) gather(side int, heldByteCount *int64) (left *joinLine, err error) {
	file := self.files[side]
	for {
		line, err := self.next(side)
		if err != nil || line == nil || line.key != file.rows[0].key {
			return line, err
		}
		if *heldByteCount += int64(len(line.text)) + 1; self.call.Settings.HoldByteCount < *heldByteCount {
			return nil, self.stop(errHoldLimit)
		}
		file.rows = append(file.rows, line)
	}
}

func (self *joiner) stop(err error) error {
	self.call.Fail("%s", errorText(err))
	return errJoinStop
}

// Writes a row of a line from each file, nil for the one that has none.
func (self *joiner) put(sides [2]*joinLine) error {
	joined := " "
	if 0 <= self.separator {
		joined = string([]byte{byte(self.separator)})
	}
	field := func(side int, at int) string {
		if sides[side] == nil || len(sides[side].fields) <= at {
			return self.empty
		}
		return cmp.Or(sides[side].fields[at], self.empty)
	}
	key := func() string {
		if sides[0] != nil {
			return field(0, self.files[0].field)
		}
		return field(1, self.files[1].field)
	}
	if 0 < len(self.layout) {
		for i, one := range self.layout {
			if 0 < i {
				self.out.WriteString(joined)
			}
			if one[0] == 0 {
				self.out.WriteString(key())
			} else {
				self.out.WriteString(field(one[0]-1, one[1]))
			}
		}
		return self.out.WriteByte(self.end)
	}
	self.out.WriteString(key())
	for side, file := range self.files {
		count := file.fieldCount
		if !self.auto {
			if count = 0; sides[side] != nil {
				count = len(sides[side].fields)
			}
		}
		for at := range count {
			if at != file.field {
				self.out.WriteString(joined)
				self.out.WriteString(field(side, at))
			}
		}
	}
	return self.out.WriteByte(self.end)
}

// The fields of -o: a list with commas or blanks between them.
func (self *joiner) addLayout(list string) bool {
	for {
		at := strings.IndexAny(list, ", \t")
		word := list
		if 0 <= at {
			word = list[:at]
		}
		switch {
		case word == "0":
			self.layout = append(self.layout, [2]int{})
		case word != "" && word[0] == '0', word != "" && (word[0] == '1' || word[0] == '2') && !strings.HasPrefix(word[1:], "."):
			self.call.Fail("invalid field specifier: %s", self.call.quoteWord(word))
			return false
		case word == "" || word[0] != '1' && word[0] != '2':
			self.call.Fail("invalid file number in field spec: %s", self.call.quoteWord(word))
			return false
		default:
			field, ok := self.call.joinField(word[2:])
			if !ok {
				return false
			}
			self.layout = append(self.layout, [2]int{int(word[0] - '0'), field})
		}
		if at < 0 {
			return true
		}
		list = list[at+1:]
	}
}

// A field's number, from 0 on.
func (self *Call) joinField(text string) (int, bool) {
	value, _, err := parseUnits(text, "")
	if err != nil || value == 0 {
		self.Fail("invalid field number: %s", self.quoteWord(text))
		return 0, false
	}
	return int(min(value-1, math.MaxInt32)), true
}

func join(ctx context.Context, call *Call) int {
	// words after -o are fields too, as long as two are left for the files
	afterLayout := false
	parsed, status := call.options(optionSpec{short: "a:e:i1:2:j:o:t:v:z", long: map[string]string{"ignore-case": "i", "check-order": "check", "nocheck-order": "nocheck",
		"header": "header", "zero-terminated": "z"}, operand: func(parsed *options, _ []string) int {
		if count := len(parsed.given); 0 < count && parsed.given[count-1].name == "o" && len(parsed.operands) == 0 {
			afterLayout = true
		}
		return 0
	}})
	if parsed == nil {
		return status
	}
	self := &joiner{call: call, separator: -1, end: '\n', folds: parsed.has("i"), checks: parsed.last("check", "nocheck")}
	defer func() {
		if self.out != nil {
			self.out.Flush()
		}
	}()
	fields, hasEmpty := [2]int{-1, -1}, false
	setField := func(side int, value int) bool {
		if 0 <= fields[side] && fields[side] != value {
			call.Fail("incompatible join fields %d, %d", fields[side], value)
			return false
		}
		fields[side] = value
		return true
	}
	lones := [2]bool{}
	for _, given := range parsed.given {
		switch given.name {
		case "v", "a":
			self.hidesPair = self.hidesPair || given.name == "v"
			value, _, err := parseUnits(given.value, "")
			if err != nil || value != 1 && value != 2 {
				return call.Fail("invalid file number: %s", call.quoteWord(given.value))
			}
			lones[value-1] = true
		case "e":
			if hasEmpty && self.empty != given.value {
				return call.Fail("conflicting empty-field replacement strings")
			}
			self.empty, hasEmpty = given.value, true
		case "1", "2", "j":
			value, ok := call.joinField(given.value)
			if !ok {
				return 1
			}
			if given.name != "2" && !setField(0, value) || given.name != "1" && !setField(1, value) {
				return 1
			}
		case "o":
			if given.value == "auto" {
				self.auto = true
			} else if !self.addLayout(given.value) {
				return 1
			}
		case "t":
			separator := int('\n')
			if given.value != "" {
				separator = int(given.value[0])
			}
			if 1 < len(given.value) {
				if separator = 0; given.value != `\0` {
					return call.Fail("multi-character tab %s", call.quoteWord(given.value))
				}
			}
			if 0 <= self.separator && self.separator != separator {
				return call.Fail("incompatible tabs")
			}
			self.separator = separator
		case "z":
			self.end = 0
		}
	}
	names := parsed.operands
	for afterLayout && 2 < len(names) {
		if !self.addLayout(names[0]) {
			return 1
		}
		names = names[1:]
	}
	if status := call.twoOperands(names); status != 0 {
		return status
	}
	if names[0] == "-" && names[1] == "-" {
		return call.Fail("both files cannot be standard input")
	}
	self.out = bufio.NewWriter(call.Stdout)
	for i, name := range names {
		reader, err := call.openInput(ctx, name)
		if err != nil {
			return call.FailFile(name, err)
		}
		defer reader.Close()
		self.files[i] = &joinFile{name: name, lines: call.lines(reader, self.end), field: max(0, fields[i]), showsLones: lones[i]}
	}
	if err := self.run(ctx, parsed.has("header")); err != nil {
		return 1
	}
	if self.files[0].unordered || self.files[1].unordered {
		return call.Fail("input is not in sorted order")
	}
	return 0
}

func (self *joiner) run(ctx context.Context, hasHeader bool) error {
	x, y := self.files[0], self.files[1]
	for side, file := range self.files {
		if err := self.advance(side); err != nil {
			return err
		}
		if 0 < len(file.rows) {
			file.fieldCount = len(file.rows[0].fields)
		}
	}
	if hasHeader && 0 < len(x.rows)+len(y.rows) {
		heads := [2]*joinLine{}
		for side, file := range self.files {
			if 0 < len(file.rows) {
				heads[side] = file.rows[0]
			}
			file.before = nil
		}
		if err := self.put(heads); err != nil {
			return err
		}
		for side, file := range self.files {
			if 0 < len(file.rows) {
				if err := self.advance(side); err != nil {
					return err
				}
			}
		}
	}
	// a line without its pair
	lone := func(side int, line *joinLine) error {
		if !self.files[side].showsLones {
			return nil
		}
		sides := [2]*joinLine{}
		sides[side] = line
		return self.put(sides)
	}
	for 0 < len(x.rows) && 0 < len(y.rows) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if order := strings.Compare(x.rows[0].key, y.rows[0].key); order != 0 {
			side := 0
			if 0 < order {
				side = 1
			}
			err := lone(side, self.files[side].rows[0])
			if err == nil {
				err = self.advance(side)
			}
			if err != nil {
				return err
			}
			self.unpaired = true
			continue
		}
		heldByteCount := int64(0)
		nextX, err := self.gather(0, &heldByteCount)
		if err != nil {
			return err
		}
		nextY, err := self.gather(1, &heldByteCount)
		if err != nil {
			return err
		}
		if !self.hidesPair {
			for _, one := range x.rows {
				for _, two := range y.rows {
					if err := self.put([2]*joinLine{one, two}); err != nil {
						return err
					}
				}
				if err := ctx.Err(); err != nil {
					return err
				}
			}
		}
		x.rows, y.rows = nil, nil
		if nextX != nil {
			x.rows = []*joinLine{nextX}
		}
		if nextY != nil {
			y.rows = []*joinLine{nextY}
		}
	}
	// the rest of either file has no pairs, and is read to see that it is in order
	checksRest := self.checks != "nocheck" && !(x.unordered && y.unordered)
	for side, file := range self.files {
		if len(file.rows) == 0 || !file.showsLones && !checksRest {
			continue
		}
		if err := lone(side, file.rows[0]); err != nil {
			return err
		}
		if 0 < len(self.files[1-side].rows) {
			self.unpaired = true
		}
		for !file.unordered || file.showsLones {
			line, err := self.next(side)
			if err != nil {
				return err
			}
			if line == nil {
				break
			}
			if err := lone(side, line); err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
		}
	}
	return nil
}

// The digits as options that take what is joined to them, as fold -80 has them.
const joinedDigits = "0::1::2::3::4::5::6::7::8::9::"

func fold(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "bsw:" + joinedDigits, long: map[string]string{"bytes": "b", "spaces": "s", "width=": "w"}})
	if parsed == nil {
		return status
	}
	width := int64(80)
	for _, given := range parsed.given {
		text := given.value
		switch {
		case given.name == "b", given.name == "s":
			continue
		case given.name != "w":
			text = given.name + text
		}
		var ok bool
		if width, ok = call.unsigned("invalid number of columns", text, 1, math.MaxInt64, outOfRange, outOfRange); !ok {
			return 1
		}
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	return call.eachInput(ctx, parsed.operands, func(_ string, reader io.Reader) error {
		return errors.Join(call.lines(reader, '\n').each(func(line []byte, ended bool) error {
			step := func(column int64, c byte) int64 {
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
			begin, column := 0, int64(0)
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

// Where tabs lead to: a list of columns, and after them every size columns, counted from the line's begin or from the
// last of the list.
type tabStops struct {
	columns []int64
	// 0 for none, so that a tab after the list is one blank.
	size     int64
	fromLast bool
	// A number that begins with a / or a + ends the list.
	hasEvery, hasMore bool
}

// Adds a list of -t. It says what is wrong with it.
func (self *tabStops) add(call *Call, text string) bool {
	ok, value, has, every, more, begin := true, int64(0), false, false, false, 0
	put := func() bool {
		switch {
		case !has:
		case every:
			if self.hasEvery {
				call.Fail("'/' specifier only allowed with the last value")
				ok = false
			}
			self.size, self.hasEvery = value, true
		case more:
			if self.hasMore {
				call.Fail("'+' specifier only allowed with the last value")
				ok = false
			}
			self.size, self.hasMore = value, true
		default:
			self.columns = append(self.columns, value)
		}
		has = false
		return ok
	}
	for at := 0; at < len(text); at++ {
		switch c := text[at]; {
		case c == ',' || isBlank(c):
			if !put() {
				return false
			}
		case c == '/' || c == '+':
			if has {
				call.Fail("'%c' specifier not at start of number: %s", c, call.quoteWord(text[at:]))
				ok = false
			}
			every, more = c == '/', c == '+'
		case '0' <= c && c <= '9':
			if !has {
				value, has, begin = 0, true, at
			}
			if value = value*10 + int64(c-'0'); math.MaxInt64/20 < value {
				end := len(text) - len(strings.TrimLeft(text[begin:], "0123456789"))
				call.Fail("tab stop is too large %s", call.quoteWord(text[begin:end]))
				ok, at = false, end-1
			}
		default:
			call.Fail("tab size contains invalid character(s): %s", call.quoteWord(text[at:]))
			return false
		}
	}
	return ok && put()
}

// Says whether the list can be used, once it is whole.
func (self *tabStops) finish(call *Call) bool {
	before := int64(0)
	for _, column := range self.columns {
		if column == 0 {
			call.Fail("tab size cannot be 0")
			return false
		}
		if column <= before {
			call.Fail("tab sizes must be ascending")
			return false
		}
		before = column
	}
	if self.hasEvery && self.hasMore {
		call.Fail("'/' specifier is mutually exclusive with '+'")
		return false
	}
	switch {
	case self.size == 0 && len(self.columns) == 0:
		self.size = 8
	case self.size == 0 && len(self.columns) == 1:
		self.columns, self.size = nil, self.columns[0]
	case self.hasMore && 0 < len(self.columns):
		self.fromLast = true
	}
	return true
}

// The next stop after a column, 0 where there is none.
func (self *tabStops) next(column int64) int64 {
	for _, stop := range self.columns {
		if column < stop {
			return stop
		}
	}
	from := int64(0)
	if self.fromLast {
		from = self.columns[len(self.columns)-1]
	}
	if self.size == 0 {
		return 0
	}
	return column + self.size - (column-from)%self.size
}

// The bytes of all inputs as one, since a file's last line without an end goes on in the next one. visit gets each line
// in one piece or more.
func (self *Call) eachPiece(ctx context.Context, names []string, out *bufio.Writer, visit func(piece []byte) error) int {
	buffer := make([]byte, self.Settings.CopyByteCount)
	return self.eachInput(ctx, names, func(_ string, reader io.Reader) error {
		for {
			count, err := reader.Read(buffer)
			for piece := range bytes.SplitAfterSeq(buffer[:count], []byte{'\n'}) {
				if err := visit(piece); err != nil {
					return err
				}
			}
			if err := cmp.Or(out.Flush(), ctx.Err()); err != nil {
				return err
			}
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
		}
	})
}

func expandTabs(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "it:" + joinedDigits, long: map[string]string{"initial": "i", "tabs=": "t"}})
	if parsed == nil {
		return status
	}
	stops := &tabStops{}
	for _, given := range parsed.given {
		text := given.value
		if given.name == "i" {
			continue
		}
		if given.name != "t" {
			text = given.name + text
		}
		if !stops.add(call, text) {
			return 1
		}
	}
	if !stops.finish(call) {
		return 1
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	column, leading := int64(0), true
	return call.eachPiece(ctx, parsed.operands, out, func(piece []byte) error {
		for _, c := range piece {
			switch {
			case c == '\n':
				out.WriteByte(c)
				column, leading = 0, true
			case c == '\t' && (leading || !parsed.has("i")):
				next := cmp.Or(stops.next(column), column+1)
				for ; column < next; column++ {
					if err := out.WriteByte(' '); err != nil {
						return err
					}
				}
			case c == '\b':
				out.WriteByte(c)
				column, leading = max(0, column-1), false
			default:
				leading = leading && c == ' '
				out.WriteByte(c)
				column += 1
			}
		}
		return nil
	})
}

func unexpandTabs(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "at:,0123456789", long: map[string]string{"all": "a", "first-only": "first", "tabs=": "t"}})
	if parsed == nil {
		return status
	}
	stops, all, old := &tabStops{}, false, ""
	for _, given := range parsed.given {
		switch given.name {
		case "a":
			all = true
		case "t":
			if all = true; !stops.add(call, given.value) {
				return 1
			}
		case "first":
		default:
			// the letters of a list, as unexpand -2,4 has them
			old += given.name
		}
	}
	if parsed.has("first") {
		all = false
	}
	if old != "" && !stops.add(call, old) || !stops.finish(call) {
		return 1
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	column, turns, afterBlank := int64(0), true, true
	// the blanks that may become a tab, and whether the first of them came just before a stop
	pending, oneBefore := []byte{}, false
	flush := func() {
		if 1 < len(pending) && oneBefore {
			pending[0] = '\t'
		}
		out.Write(pending)
		pending, oneBefore = pending[:0], false
	}
	status = call.eachPiece(ctx, parsed.operands, out, func(piece []byte) error {
		for _, c := range piece {
			if c == '\n' {
				flush()
				out.WriteByte(c)
				column, turns, afterBlank = 0, true, true
				continue
			}
			if !turns {
				out.WriteByte(c)
				continue
			}
			switch {
			case isBlank(c):
				next := stops.next(column)
				if next == 0 {
					turns = false
					break
				}
				if c == '\t' {
					if column = next; 0 < len(pending) {
						pending[0] = '\t'
					}
				} else {
					if column += 1; !(afterBlank && column == next) {
						// nobody knows yet whether these become a tab
						oneBefore = oneBefore || column == next
						if pending, afterBlank = append(pending, c), true; call.Settings.LineByteCount < len(pending) {
							return errLineLimit
						}
						continue
					}
					c = '\t'
					if len(pending) == 0 {
						pending = append(pending, c)
					}
					pending[0] = c
				}
				// a lone blank just before the last stop stays
				if oneBefore {
					pending = pending[:1]
				} else {
					pending = pending[:0]
				}
			case c == '\b':
				column = max(0, column-1)
			default:
				column += 1
			}
			blank := isBlank(c)
			flush()
			afterBlank = blank
			turns = turns && (all || blank)
			out.WriteByte(c)
		}
		return nil
	})
	flush()
	return status
}

// One part of a tr set: characters, a class or [c*n].
type setPart struct {
	characters []byte
	// How often the one character stands there, for [c*n]. 0 for as often as there is room.
	repeats bool
	count   int64
	// The class's name, and = for [=c=].
	class string
	// A range or a character, which a longer first set goes on with.
	extends bool
}

func (self *setPart) length() int64 {
	if self.repeats {
		return self.count
	}
	return int64(len(self.characters))
}

func (self *setPart) at(i int64) byte {
	if self.repeats {
		return self.characters[0]
	}
	return self.characters[i]
}

// Whether it is [:upper:] or [:lower:], which stand for each other.
func (self *setPart) isCase() bool { return self.class == "upper" || self.class == "lower" }

var classCharacters = map[string]func(c byte) bool{
	"alnum": func(c byte) bool { return 'a' <= c|0x20 && c|0x20 <= 'z' || '0' <= c && c <= '9' },
	"alpha": func(c byte) bool { return 'a' <= c|0x20 && c|0x20 <= 'z' },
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

// A set's characters without their backslashes, and which of them had one, so that they mean themselves.
func (self *Call) unescapeSet(text string) (characters []byte, plain []bool) {
	add := func(c byte, isPlain bool) { characters, plain = append(characters, c), append(plain, isPlain) }
	octal := func(at int) bool { return at < len(text) && '0' <= text[at] && text[at] <= '7' }
	for at := 0; at < len(text); at++ {
		if text[at] != '\\' {
			add(text[at], false)
			continue
		}
		if at += 1; at == len(text) {
			self.Fail("warning: an unescaped backslash at end of string is not portable")
			add('\\', false)
			break
		}
		if escaped := strings.IndexByte(`abfnrtv\`, text[at]); 0 <= escaped {
			add("\a\b\f\n\r\t\v\\"[escaped], true)
			continue
		}
		if !octal(at) {
			add(text[at], true)
			continue
		}
		value := int(text[at] - '0')
		if octal(at + 1) {
			at += 1
			value = value*8 + int(text[at]-'0')
			if octal(at + 1) {
				if last := value*8 + int(text[at+1]-'0'); last < 256 {
					at += 1
					value = last
				} else {
					self.Fail("warning: the ambiguous octal escape \\%s is being\n\tinterpreted as the 2-byte sequence \\0%s, %s", text[at-1:at+2], text[at-1:at+1], text[at+1:at+2])
				}
			}
		}
		add(byte(value), true)
	}
	return characters, plain
}

// The parts of a tr set, or what is wrong with it.
func (self *Call) parseSet(text string) ([]*setPart, error) {
	set, plain := self.unescapeSet(text)
	is := func(at int, c byte) bool { return at < len(set) && set[at] == c && !plain[at] }
	shown := func(characters []byte) string {
		out := strings.Builder{}
		for _, c := range characters {
			if 0x20 <= c && c < 0x7f {
				out.WriteByte(c)
			} else {
				fmt.Fprintf(&out, "\\%03o", c)
			}
		}
		return out.String()
	}
	// where [c*n] ends whose c is at a place, -1 for something else
	repeat := func(at int) (count int64, end int, err error) {
		if !is(at+1, '*') {
			return 0, -1, nil
		}
		for end := at + 2; end < len(set) && !plain[end]; end++ {
			if set[end] != ']' {
				continue
			}
			digits, base := string(set[at+2:end]), 10
			if digits == "" {
				return 0, end, nil
			}
			if digits[0] == '0' {
				base = 8
			}
			count, err := strconv.ParseInt(digits, base, 64)
			if err != nil || count < 0 {
				return 0, 0, fmt.Errorf("invalid repeat count '%s' in [c*n] construct", shown(set[at+2:end]))
			}
			return count, end, nil
		}
		return 0, -1, nil
	}
	starred := func(at int) bool {
		if !is(at, '*') {
			return false
		}
		for at += 1; at < len(set); at++ {
			if set[at] < '0' || '9' < set[at] {
				return is(at, ']')
			}
		}
		return false
	}
	parts, at := []*setPart{}, 0
	for at+2 < len(set) {
		if is(at, '[') {
			if kind := set[at+1]; (kind == ':' || kind == '=') && !plain[at+1] {
				end := at + 2
				for end < len(set)-1 && !(is(end, kind) && is(end+1, ']')) {
					end += 1
				}
				if end < len(set)-1 {
					inner := set[at+2 : end]
					if len(inner) == 0 {
						if kind == ':' {
							return nil, errors.New("missing character class name '[::]'")
						}
						return nil, errors.New("missing equivalence class character '[==]'")
					}
					part := &setPart{class: string(inner)}
					switch in := classCharacters[string(inner)]; {
					case kind == ':' && in != nil:
						for c := range 256 {
							if in(byte(c)) {
								part.characters = append(part.characters, byte(c))
							}
						}
					case kind == '=' && len(inner) == 1:
						part.class, part.characters = "=", inner
					case starred(at + 2):
						part = nil
					case kind == ':':
						return nil, fmt.Errorf("invalid character class '%s'", shown(inner))
					default:
						return nil, fmt.Errorf("%s: equivalence class operand must be a single character", shown(inner))
					}
					if part != nil {
						parts, at = append(parts, part), end+2
						continue
					}
				}
			}
			count, end, err := repeat(at + 1)
			if err != nil {
				return nil, err
			}
			if 0 <= end {
				parts, at = append(parts, &setPart{characters: set[at+1 : at+2], repeats: true, count: count}), end+1
				continue
			}
		}
		if is(at+1, '-') {
			from, to := set[at], set[at+2]
			if to < from {
				return nil, fmt.Errorf("range-endpoints of '%s-%s' are in reverse collating sequence order", shown(set[at:at+1]), shown(set[at+2:at+3]))
			}
			part := &setPart{}
			for c := int(from); c <= int(to); c++ {
				part.characters = append(part.characters, byte(c))
			}
			parts, at = append(parts, part), at+3
			continue
		}
		parts, at = append(parts, &setPart{characters: set[at : at+1]}), at+1
	}
	for ; at < len(set); at++ {
		parts = append(parts, &setPart{characters: set[at : at+1]})
	}
	return parts, nil
}

// How many characters the parts of a set have.
func setLength(parts []*setPart) int64 {
	length := int64(0)
	for _, part := range parts {
		length += min(part.length(), math.MaxInt64-length)
	}
	return length
}

// A walk through a set, one character after the other.
type setWalk struct {
	parts []*setPart
	at    int64
}

// The character it is at, and its part. nil after the last.
func (self *setWalk) here() (c byte, part *setPart) {
	for 0 < len(self.parts) && self.parts[0].length() <= self.at {
		self.skip()
	}
	if len(self.parts) == 0 {
		return 0, nil
	}
	return self.parts[0].at(self.at), self.parts[0]
}

func (self *setWalk) skip() { self.parts, self.at = self.parts[min(1, len(self.parts)):], 0 }

// What every character becomes, after the second set for those of the first. first is what the first has, turned over
// where complement is set. It answers what is wrong with the sets.
func translation(ctx context.Context, first []*setPart, second []*setPart, chosen [256]bool, complement bool, cuts bool) (mapped [256]byte, err error) {
	hasClass, isLimited := false, false
	for _, part := range second {
		if part.class == "=" {
			return mapped, errors.New("[=c=] expressions may not appear in string2 when translating")
		}
		hasClass, isLimited = hasClass || part.class != "", isLimited || part.class != "" && !part.isCase()
	}
	if isLimited {
		return mapped, errors.New("when translating, the only character classes that may appear in\nstring2 are 'upper' and 'lower'")
	}
	firstLength, secondLength := setLength(first), setLength(second)
	if complement {
		firstLength = 0
		for _, is := range chosen {
			if is {
				firstLength += 1
			}
		}
	}
	if !complement && hasClass {
		// a class of the second set stands where one of the first does
		x, y := &setWalk{parts: first}, &setWalk{parts: second}
		for count := 0; ; count++ {
			if count%compareInterval == 0 && ctx.Err() != nil {
				return mapped, ctx.Err()
			}
			_, one := x.here()
			_, two := y.here()
			if two != nil && two.isCase() && y.at == 0 && (one == nil || !one.isCase() || x.at != 0) {
				return mapped, errors.New("misaligned [:upper:] and/or [:lower:] construct")
			}
			if one == nil || two == nil {
				break
			}
			if two.isCase() {
				firstLength, secondLength = firstLength-one.length()+1, secondLength-two.length()+1
				x.skip()
				y.skip()
				continue
			}
			x.at += 1
			y.at += 1
		}
	}
	if secondLength < firstLength && !cuts {
		if secondLength == 0 {
			return mapped, errors.New("when not truncating set1, string2 must be non-empty")
		}
		last := second[len(second)-1]
		if last.class != "" {
			return mapped, errors.New("when translating with string1 longer than string2,\nthe latter string must not end with a character class")
		}
		second = append(slices.Clone(second), &setPart{characters: last.characters[len(last.characters)-1:], repeats: true, count: firstLength - secondLength})
		secondLength = firstLength
	}
	if complement && slices.ContainsFunc(first, func(part *setPart) bool { return part.class != "" && part.class != "=" }) {
		one, only := byte(0), secondLength == firstLength
		for i, part := range second {
			for _, c := range part.characters {
				if i == 0 {
					one = part.characters[0]
				}
				only = only && c == one
			}
		}
		if !only {
			return mapped, errors.New("when translating with complemented character classes,\nstring2 must map all characters in the domain to one")
		}
	}
	for c := range mapped {
		mapped[c] = byte(c)
	}
	y := &setWalk{parts: second}
	if complement {
		for c, is := range chosen {
			if !is {
				continue
			}
			to, part := y.here()
			if part == nil {
				break
			}
			mapped[c] = to
			y.at += 1
		}
		return mapped, nil
	}
	x := &setWalk{parts: first}
	for count := 0; ; count++ {
		if count%compareInterval == 0 && ctx.Err() != nil {
			return mapped, ctx.Err()
		}
		from, one := x.here()
		to, two := y.here()
		if one == nil || two == nil {
			return mapped, nil
		}
		if !two.isCase() {
			mapped[from] = to
			x.at += 1
			y.at += 1
			continue
		}
		for i, c := range one.characters {
			if mapped[c] = c; one.class != two.class {
				mapped[c] = two.characters[i]
			}
		}
		x.skip()
		y.skip()
	}
}

func translate(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "cCdst", inOrder: true, long: map[string]string{"complement": "c", "delete": "d", "squeeze-repeats": "s", "truncate-set1": "t"}})
	if parsed == nil {
		return status
	}
	deletes, squeezes, complement := parsed.has("d"), parsed.has("s"), parsed.has("c", "C")
	operands, least, most := parsed.operands, 1, 2
	if deletes == squeezes {
		least = 2
	}
	if deletes && !squeezes {
		most = 1
	}
	switch {
	case len(operands) == 0:
		return call.Fail("missing operand")
	case len(operands) < least:
		text := "Two strings must be given when translating."
		if squeezes {
			text = "Two strings must be given when both deleting and squeezing repeats."
		}
		return call.Fail("missing operand after %s\n%s", call.quoteWord(operands[0]), text)
	case most < len(operands):
		text := ""
		if len(operands) == 2 {
			text = "\nOnly one string may be given when deleting without squeezing repeats."
		}
		return call.Fail("extra operand %s%s", call.quoteWord(operands[most]), text)
	}
	first, err := call.parseSet(operands[0])
	if err != nil {
		return call.Fail("%s", err)
	}
	var second []*setPart
	if len(operands) == 2 {
		if second, err = call.parseSet(operands[1]); err != nil {
			return call.Fail("%s", err)
		}
	}
	// a set as what it has
	characters := func(parts []*setPart) (has [256]bool) {
		for _, part := range parts {
			for _, c := range part.characters {
				has[c] = true
			}
		}
		return has
	}
	open := func(part *setPart) bool { return part.repeats && part.count == 0 }
	if slices.ContainsFunc(first, open) {
		return call.Fail("the [c*] repeat construct may not appear in string1")
	}
	chosen, chosenLength := characters(first), setLength(first)
	if complement {
		chosenLength = 0
		for c := range chosen {
			if chosen[c] = !chosen[c]; chosen[c] {
				chosenLength += 1
			}
		}
	}
	if at := slices.IndexFunc(second, open); 0 <= at {
		if slices.ContainsFunc(second[at+1:], open) {
			return call.Fail("only one [c*] repeat construct may appear in string2")
		}
		if deletes {
			return call.Fail("the [c*] construct may appear in string2 only when translating")
		}
		second[at].count = max(0, chosenLength-setLength(second))
	}
	mapped, drop, squeeze := [256]byte{}, [256]bool{}, [256]bool{}
	if !deletes && len(operands) == 2 {
		if mapped, err = translation(ctx, first, second, chosen, complement, parsed.has("t")); err != nil {
			return call.Fail("%s", err)
		}
	} else {
		for c := range mapped {
			mapped[c] = byte(c)
		}
	}
	if deletes {
		drop = chosen
	}
	if squeezes {
		if squeeze = chosen; len(operands) == 2 {
			squeeze = characters(second)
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

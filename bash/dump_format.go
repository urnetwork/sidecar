package bash

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
)

// hexdump, whose every form is a format of units: how often, for how many bytes, and a text as printf's.

// One conversion of a unit with the text before it, or a text alone.
type dumpPart struct {
	before string
	// nil for a text alone
	form *conversion
	// the letter after %, or after %_
	letter byte
	// for %_a, o, d or x
	size int
	// a space at its end, which the last of several leaves out
	after string
}

type dumpUnit struct {
	repeat    int
	isCounted bool
	size      int
	text      string
	parts     []*dumpPart
	// written once at the end
	isEnd bool
}

type dumpFormat struct {
	units []*dumpUnit
	size  int
}

const dumpSpaces = " \t\n\v\f\r"

// Reads a format as 4/1 "%02x " "\n".
func parseDumpFormat(text string) (*dumpFormat, error) {
	errBad := fmt.Errorf("bad format {%s}", text)
	format, rest := &dumpFormat{}, text
	number := func() (string, bool) {
		end := len(rest) - len(strings.TrimLeft(rest, digitLetters))
		digits := rest[:end]
		rest = rest[end:]
		return digits, digits != ""
	}
	for {
		if rest = strings.TrimLeft(rest, dumpSpaces); rest == "" {
			return format, nil
		}
		unit := &dumpUnit{repeat: 1}
		if digits, ok := number(); ok {
			if rest == "" || rest[0] != '/' && strings.IndexByte(dumpSpaces, rest[0]) < 0 {
				return nil, errBad
			}
			unit.repeat, _ = strconv.Atoi(digits)
			unit.isCounted = true
			if rest[0] != '/' {
				rest = strings.TrimLeft(rest, dumpSpaces)
			}
		}
		if strings.HasPrefix(rest, "/") {
			rest = strings.TrimLeft(rest[1:], dumpSpaces)
		}
		if digits, ok := number(); ok {
			if rest == "" || strings.IndexByte(dumpSpaces, rest[0]) < 0 {
				return nil, errBad
			}
			unit.size, _ = strconv.Atoi(digits)
			rest = strings.TrimLeft(rest, dumpSpaces)
		}
		end := strings.IndexByte(strings.TrimPrefix(rest, `"`), '"')
		if !strings.HasPrefix(rest, `"`) || end < 0 {
			return nil, errBad
		}
		unit.text, rest = rest[1:end+1], rest[end+2:]
		// a backslash takes the letter after it
		shown := strings.Builder{}
		for i := 0; i < len(unit.text); i++ {
			if unit.text[i] == '\\' && i+1 < len(unit.text) {
				i += 1
				if at := strings.IndexByte("abfnrtv", unit.text[i]); 0 <= at {
					shown.WriteByte("\a\b\f\n\r\t\v"[at])
					continue
				}
			}
			shown.WriteByte(unit.text[i])
		}
		unit.text = shown.String()
		format.units = append(format.units, unit)
	}
}

// Finds the conversions of a unit and how many bytes each takes. None may be wider than byteCount.
func (self *dumpUnit) read(byteCount int64) error {
	rest, isGiven, count := self.text, self.size != 0, 0
	taken := 0
	for rest != "" {
		at := strings.IndexByte(rest, '%')
		if at < 0 {
			self.parts = append(self.parts, &dumpPart{before: rest})
			break
		}
		part := &dumpPart{before: rest[:at]}
		text := rest[at+1:]
		end := len(text) - len(strings.TrimLeft(text, ".#-+ 0123456789"))
		if end == len(text) {
			return errors.New("bad conversion character %")
		}
		letters, name := text[end:], text[end:end+1]
		sizes := []int{1}
		normal := 1
		switch name {
		case "c":
		case "d", "i", "o", "u", "x", "X":
			sizes, normal = []int{1, 2, 4, 8}, 4
		case "e", "f", "g", "E", "G":
			sizes, normal = []int{4, 8}, 8
		case "s":
			precision := -1
			if _, digits, ok := strings.Cut(text[:end], "."); ok {
				precision, _ = strconv.Atoi(digits)
			}
			if normal = precision; self.size != 0 {
				normal = self.size
			}
			if normal < 0 {
				return errors.New("%s requires a precision or a byte count")
			}
			sizes = []int{normal}
		case "_":
			if len(letters) == 1 {
				return errors.New("bad conversion character %_")
			}
			name = letters[:2]
			switch letters[1] {
			case 'a', 'A':
				if len(letters) < 3 || strings.IndexByte("dox", letters[2]) < 0 {
					return fmt.Errorf("bad conversion character %%%s", letters[:min(3, len(letters))])
				}
				name = letters[:3]
				self.isEnd = self.isEnd || letters[1] == 'A'
				sizes, normal = nil, 0
			case 'c', 'p', 'u':
			default:
				return fmt.Errorf("bad conversion character %%%s", name)
			}
		default:
			return fmt.Errorf("bad conversion character %%%s", name)
		}
		if part.size = normal; self.size != 0 && isGiven && sizes != nil {
			part.size = 0
			for _, size := range sizes {
				if size == self.size {
					part.size = size
				}
			}
			if part.size == 0 {
				return fmt.Errorf("bad byte count for conversion character %s", name)
			}
			if count += 1; 1 < count {
				return errors.New("byte count with multiple conversion characters")
			}
		}
		letter := name[len(name)-1:]
		form, _, err := parseConversion(text[:end]+"d", "d", nil)
		if err != nil {
			return fmt.Errorf("bad conversion character %%%s", name)
		}
		if form.isWiderThan(byteCount) {
			return errHoldLimit
		}
		form.bytes = true
		if part.form, part.letter = form, name[0]; name[0] == '_' {
			part.letter = map[byte]byte{'a': 'A', 'A': 'A', 'c': 'C', 'p': 'P', 'u': 'U'}[name[1]]
		}
		if form.letter = letter[0]; name[0] == '_' && part.letter != 'A' {
			form.letter = 's'
		}
		taken += part.size
		self.parts = append(self.parts, part)
		rest = text[end+len(name):]
	}
	if self.size == 0 {
		self.size = taken
	}
	return nil
}

// Makes the units ready for blocks of a size: the last one is done again until the block ends.
func (self *dumpFormat) fit(size int) {
	for i, unit := range self.units {
		if i == len(self.units)-1 && self.size < size && !unit.isCounted && 0 < unit.size {
			unit.repeat += (size - self.size) / unit.size
		}
		if last := len(unit.parts) - 1; 1 < unit.repeat && 0 <= last {
			part := unit.parts[last]
			if part.form != nil {
				continue
			}
			if at := len(part.before) - 1; 0 <= at && strings.IndexByte(dumpSpaces, part.before[at]) >= 0 {
				part.before, part.after = part.before[:at], part.before[at:]
			}
		}
	}
}

// Writes what a part shows of the bytes at the block's place. isPast is for what stands after the input's end, which only
// takes its room.
func (self *dumpPart) write(out *bufio.Writer, block []byte, at int64, isPast bool, isLast bool) {
	out.WriteString(self.before)
	if self.form == nil {
		if !isLast {
			out.WriteString(self.after)
		}
		return
	}
	if isPast {
		blank := conversion{width: self.form.width, left: self.form.left, precision: -1, bytes: true}
		out.WriteString(blank.pad(""))
		return
	}
	switch self.letter {
	case 'A':
		out.WriteString(self.form.integer(at))
		return
	case 's':
		text := block
		if end := bytes.IndexByte(text, 0); 0 <= end {
			text = text[:end]
		}
		out.WriteString(self.form.text(string(text)))
		return
	}
	cell := make([]byte, 8)
	copy(cell, block[:min(self.size, len(block))])
	value := binary.LittleEndian.Uint64(cell)
	switch self.letter {
	case 'c':
		out.WriteString(self.form.pad(string(cell[:1])))
	case 'C':
		out.WriteString(self.form.text(dumpedLetter(cell[0])))
	case 'P':
		out.WriteString(self.form.text(string(rune(dottedByte(cell[0])))))
	case 'U':
		c, text := cell[0], ""
		switch {
		case c == '\n':
			text = "lf"
		case c < 0x20:
			text = asciiNames[c]
		case c == 0x7f:
			text = "del"
		case c < 0x7f:
			text = string(rune(c))
		default:
			text = fmt.Sprintf("%02x", c)
		}
		out.WriteString(self.form.text(text))
	case 'e', 'f', 'g', 'E', 'G':
		number := math.Float64frombits(value)
		if self.size == 4 {
			number = float64(math.Float32frombits(uint32(value)))
		}
		out.WriteString(self.form.float(number))
	case 'd', 'i':
		shift := 64 - 8*self.size
		out.WriteString(self.form.integer(int64(value<<shift) >> shift))
	default:
		out.WriteString(self.form.integer(int64(value)))
	}
}

// The forms that hexdump has a letter for, each with a line for the end.
var dumpFormats = map[string][]string{
	"":  {`"%07.7_Ax\n"`, `"%07.7_ax " 8/2 "%04x " "\n"`},
	"b": {`"%07.7_Ax\n"`, `"%07.7_ax " 16/1 "%03o " "\n"`},
	"c": {`"%07.7_Ax\n"`, `"%07.7_ax " 16/1 "%3_c " "\n"`},
	"C": {`"%08.8_Ax\n"`, `"%08.8_ax  " 8/1 "%02x " "  " 8/1 "%02x " `, `"  |" 16/1 "%_p" "|\n"`},
	"d": {`"%07.7_Ax\n"`, `"%07.7_ax " 8/2 "  %05u " "\n"`},
	"o": {`"%07.7_Ax\n"`, `"%07.7_ax " 8/2 " %06o " "\n"`},
	"x": {`"%07.7_Ax\n"`, `"%07.7_ax " 8/2 "   %04x " "\n"`},
	"X": {`"%07.7_Ax\n"`, `"%07.7_ax " 16/1 " %02x " "\n"`},
}

func hexdump(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "bcCde:f:L::n:os:vxX", long: map[string]string{"canonical": "C", "length=": "n", "skip=": "s", "no-squeezing": "v", "one-byte-octal": "b", "one-byte-char": "c",
		"two-bytes-decimal": "d", "two-bytes-octal": "o", "two-bytes-hex": "x", "one-byte-hex": "X", "format=": "e", "format-file=": "f", "color?": "L"}})
	if parsed == nil {
		return status
	}
	texts := []string{}
	skip, most := int64(0), int64(-1)
	for _, given := range parsed.given {
		switch given.name {
		case "e":
			texts = append(texts, given.value)
		case "f":
			content, err := call.scriptFile(ctx, given.value)
			if err != nil {
				return call.Fail("can't read %s: %s", given.value, errorText(err))
			}
			for _, line := range strings.Split(content, "\n") {
				if line = strings.TrimLeft(line, dumpSpaces); line != "" && line[0] != '#' {
					texts = append(texts, line)
				}
			}
		case "n", "s":
			count, _, ok := parseByteCount(given.value)
			if !ok || strings.HasSuffix(given.value, "b") {
				return call.Fail("failed to parse %s: %s: Invalid argument", map[string]string{"n": "length", "s": "offset"}[given.name], quoteOperand(given.value))
			}
			if given.name == "n" {
				most = count
			} else {
				skip = count
			}
		default:
			texts = append(texts, dumpFormats[given.name]...)
		}
	}
	if len(texts) == 0 && call.Name == "hd" {
		texts = dumpFormats["C"]
	} else if len(texts) == 0 {
		texts = dumpFormats[""]
	}
	formats, size := []*dumpFormat{}, 0
	var end *dumpUnit
	for _, text := range texts {
		format, err := parseDumpFormat(text)
		if err != nil {
			return call.Fail("%s", err)
		}
		formats = append(formats, format)
	}
	for _, format := range formats {
		for _, unit := range format.units {
			if err := unit.read(call.Settings.HoldByteCount); err != nil {
				return call.Fail("%s", err)
			}
			format.size += unit.size * unit.repeat
			if unit.isEnd {
				end = unit
			}
		}
		size = max(size, format.size)
	}
	if call.Settings.LineByteCount < size {
		return call.Fail("a block of %d bytes is too large", size)
	}
	for _, format := range formats {
		format.fit(size)
	}
	names := parsed.operands
	if len(names) == 0 {
		names = []string{"/dev/stdin"}
	}
	input := &joinedInput{call: call, ctx: ctx, names: names, isPlain: true}
	defer input.close()
	if !input.open() && !input.isAny {
		return call.Fail("all input file arguments failed")
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	at, _ := io.CopyN(io.Discard, input, skip)
	if len(parsed.operands) == 0 {
		// it isn't asked how long it is
		at = skip
	}
	var reader io.Reader = input
	if 0 <= most {
		reader = io.LimitReader(input, most)
	}
	at = dumpBlocks(ctx, reader, out, formats, size, at, parsed.has("v"))
	if end != nil && at != 0 {
		for _, part := range end.parts {
			part.write(out, nil, at, false, false)
		}
	}
	return input.status
}

// Writes the blocks of an input, and answers the place where it ends.
func dumpBlocks(ctx context.Context, reader io.Reader, out *bufio.Writer, formats []*dumpFormat, size int, at int64, isAll bool) int64 {
	if size == 0 {
		return at
	}
	block, before := make([]byte, size), make([]byte, size)
	isFirst, isStarred := true, false
	for ctx.Err() == nil {
		count, _ := io.ReadFull(reader, block)
		if count == 0 {
			break
		}
		clear(block[count:])
		if !isAll && !isFirst && count == size && bytes.Equal(before, block) {
			if !isStarred {
				out.WriteString("*\n")
			}
			isStarred = true
			at += int64(count)
			continue
		}
		isFirst, isStarred = false, false
		for _, format := range formats {
			place := 0
			for _, unit := range format.units {
				for i := 0; i < unit.repeat && !unit.isEnd; i++ {
					for _, part := range unit.parts {
						part.write(out, block[min(place, size):], at+int64(place), count <= place, i == unit.repeat-1)
						place += part.size
					}
				}
			}
		}
		if out.Flush() != nil {
			break
		}
		at += int64(count)
		block, before = before, block
		if count < size {
			break
		}
	}
	return at
}

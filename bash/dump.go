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

// Commands that show the bytes of files: od, hexdump and xxd.

// Several files read as one after another. What can't be opened is said, and the rest goes on.
type joinedInput struct {
	call  *Call
	ctx   context.Context
	names []string
	// the file that is open, and the name it was opened by
	file io.ReadCloser
	name string
	// 1 once a file couldn't be read
	status  int
	isAny   bool
	isPlain bool
}

// Opens the next file that can be, and answers whether there was one.
func (self *joinedInput) open() bool {
	for self.file == nil && 0 < len(self.names) {
		self.name, self.names = self.names[0], self.names[1:]
		var err error
		if self.name == "-" && self.isPlain {
			self.file, err = self.call.openStream(self.ctx, "./-", readOnly)
		} else {
			self.file, err = self.call.openInput(self.ctx, self.name)
		}
		if errors.Is(err, ErrIsDirectory) {
			// it opens, and can't be read
			self.isAny = true
		}
		if err != nil {
			self.file, self.status = nil, self.call.FailFile(self.name, err)
			continue
		}
		self.isAny = true
	}
	return self.file != nil
}

func (self *joinedInput) close() {
	if self.file != nil {
		_ = self.file.Close()
		self.file = nil
	}
}

func (self *joinedInput) Read(data []byte) (int, error) {
	for self.open() {
		if err := self.ctx.Err(); err != nil {
			return 0, err
		}
		count, err := self.file.Read(data)
		if err != nil {
			if err != io.EOF {
				self.call.FailFile(self.name, err)
				if !self.isPlain {
					self.status = 1
				}
			}
			self.close()
		}
		if 0 < count {
			return count, nil
		}
	}
	return 0, io.EOF
}

// A number of bytes as GNU's options take it: in base 8, 10 or 16 by how it begins, with a letter for a multiple.
func parseByteCount(text string) (count int64, isSuffix bool, ok bool) {
	digits, base, allowed := text, 10, "0123456789"
	switch {
	case strings.HasPrefix(strings.ToLower(text), "0x") && 2 < len(text):
		digits, base, allowed = text[2:], 16, "0123456789abcdefABCDEF"
	case strings.HasPrefix(text, "0"):
		base, allowed = 8, "01234567"
	}
	digits = strings.TrimPrefix(digits, "+")
	end := len(digits) - len(strings.TrimLeft(digits, allowed))
	value, err := strconv.ParseInt(digits[:end], base, 64)
	if err != nil {
		return 0, false, false
	}
	suffix := digits[end:]
	if suffix == "" {
		return value, false, true
	}
	if suffix == "b" {
		return value * 512, false, value < 1<<53
	}
	power, unit := strings.IndexByte("KMGTPE", suffix[0]&^0x20)+1, int64(1024)
	switch suffix[1:] {
	case "", "iB":
	case "B":
		unit = 1000
	default:
		power = 0
	}
	if power == 0 {
		return 0, true, false
	}
	for range power {
		if math.MaxInt64/unit < value {
			return 0, false, false
		}
		value *= unit
	}
	return value, false, true
}

// One way od shows the bytes of a block.
type dumpForm struct {
	letter byte
	// how many bytes one field stands for, and how wide it is without the space before it
	size, width int
	// whether the text stands beside it
	isTexted bool
	// spaces shared out before the fields of a block, so that several forms stand below each other
	pad int
}

var (
	octalWidths    = map[int]int{1: 3, 2: 6, 4: 11, 8: 22}
	unsignedWidths = map[int]int{1: 3, 2: 5, 4: 10, 8: 20}
	signedWidths   = map[int]int{1: 4, 2: 6, 4: 11, 8: 20}
)

// Reads od -t's text, as x1z or dL.
func (self *Call) dumpForms(text string) ([]dumpForm, bool) {
	forms := []dumpForm{}
	for rest := text; rest != ""; {
		one := dumpForm{letter: rest[0], size: 4}
		rest = rest[1:]
		sizes := map[byte]int{'C': 1, 'S': 2, 'I': 4, 'L': 8}
		switch one.letter {
		case 'a', 'c':
			one.size, one.width, sizes = 1, 3, nil
		case 'd', 'o', 'u', 'x':
		case 'f':
			one.size, sizes = 8, map[byte]int{'B': -2, 'H': 2, 'F': 4, 'D': 8, 'L': 16}
		default:
			self.Fail("invalid character '%c' in type string %s", one.letter, quoteOperand(text))
			return nil, false
		}
		if sizes != nil && rest != "" {
			digits := rest[:len(rest)-len(strings.TrimLeft(rest, digitLetters))]
			if size := sizes[rest[0]]; size != 0 {
				one.size, rest = size, rest[1:]
			} else if digits != "" {
				one.size, _ = strconv.Atoi(digits[:min(len(digits), 9)])
				rest = rest[len(digits):]
			}
		}
		if one.letter == 'f' {
			one.width = map[int]int{-2: 15, 2: 15, 4: 15, 8: 24}[one.size]
		} else if one.width == 0 {
			one.width = map[byte]int{'d': signedWidths[one.size], 'o': octalWidths[one.size], 'u': unsignedWidths[one.size], 'x': 2 * one.size}[one.letter]
		}
		if one.width == 0 || one.letter == 'x' && octalWidths[one.size] == 0 {
			kind := "integral"
			if one.letter == 'f' {
				kind = "floating point"
			}
			self.Fail("invalid type string %s;\nthis system doesn't provide a %d-byte %s type", quoteOperand(text), one.size, kind)
			return nil, false
		}
		if one.size < 0 {
			// the short number of machine learning
			one.letter, one.size = 'B', 2
		}
		if strings.HasPrefix(rest, "z") {
			one.isTexted, rest = true, rest[1:]
		}
		forms = append(forms, one)
	}
	return forms, true
}

// Writes the fields of a block, of which the last ones may be missing.
func (self *dumpForm) write(out *bufio.Writer, block []byte, missing int, order binary.ByteOrder) {
	fields, left := len(block)/self.size, self.pad
	for i := fields; missing < i; i-- {
		next := self.pad * (i - 1) / fields
		at := (fields - i) * self.size
		fmt.Fprintf(out, " %*s", left-next+self.width, self.field(block[at:at+self.size], order))
		left = next
	}
}

var asciiNames = []string{"nul", "soh", "stx", "etx", "eot", "enq", "ack", "bel", "bs", "ht", "nl", "vt", "ff", "cr", "so", "si", "dle", "dc1", "dc2", "dc3", "dc4", "nak", "syn", "etb", "can", "em",
	"sub", "esc", "fs", "gs", "rs", "us", "sp"}

// A byte as C writes it: itself, an escape or three digits.
func dumpedLetter(c byte) string {
	if at := strings.IndexByte("\x00\a\b\f\n\r\t\v", c); 0 <= at {
		return `\` + `0abfnrtv`[at:at+1]
	}
	if c < 0x20 || 0x7f <= c {
		return fmt.Sprintf("%03o", c)
	}
	return string(rune(c))
}

func (self *dumpForm) field(cell []byte, order binary.ByteOrder) string {
	value := uint64(0)
	switch len(cell) {
	case 1:
		value = uint64(cell[0])
	case 2:
		value = uint64(order.Uint16(cell))
	case 4:
		value = uint64(order.Uint32(cell))
	default:
		value = order.Uint64(cell)
	}
	switch self.letter {
	case 'a':
		c := cell[0] & 0x7f
		if int(c) < len(asciiNames) {
			return asciiNames[c]
		}
		if c == 0x7f {
			return "del"
		}
		return string(rune(c))
	case 'c':
		return dumpedLetter(cell[0])
	case 'o':
		return fmt.Sprintf("%0*o", self.width, value)
	case 'x':
		return fmt.Sprintf("%0*x", self.width, value)
	case 'u':
		return strconv.FormatUint(value, 10)
	case 'd':
		shift := 64 - 8*len(cell)
		return strconv.FormatInt(int64(value<<shift)>>shift, 10)
	case 'B':
		return shortFloat(float64(math.Float32frombits(uint32(value)<<16)), 32)
	}
	switch self.size {
	case 2:
		return shortFloat(halfFloat(uint16(value)), 32)
	case 4:
		return shortFloat(float64(math.Float32frombits(uint32(value))), 32)
	}
	return shortFloat(math.Float64frombits(value), 64)
}

func halfFloat(value uint16) float64 {
	sign, exponent, fraction := 1.0, int(value>>10&0x1f), float64(value&0x3ff)
	if value>>15 != 0 {
		sign = -1
	}
	switch exponent {
	case 0:
		return sign * math.Ldexp(fraction, -24)
	case 0x1f:
		if fraction != 0 {
			return math.Copysign(math.NaN(), sign)
		}
		return math.Inf(int(sign))
	}
	return sign * math.Ldexp(1024+fraction, exponent-25)
}

// A number with as few digits as say which it is.
func shortFloat(value float64, bits int) string {
	digits := map[int]int{32: 6, 64: 15}[bits]
	if size := math.Abs(value); size < map[int]float64{32: 0x1p-126, 64: 0x1p-1022}[bits] {
		// the smallest numbers have fewer
		digits = 1
	}
	for ; ; digits++ {
		text := (&conversion{letter: 'g', precision: digits}).float(value)
		if read, _ := strconv.ParseFloat(text, bits); read == value || digits == 17 || math.IsNaN(value) {
			return text
		}
	}
}

// The options of od that stand for a form.
var dumpShort = map[string]string{"a": "a", "b": "oC", "c": "c", "d": "u2", "f": "fF", "h": "x2", "i": "dI", "l": "dL", "o": "o2", "s": "d2", "x": "x2", "B": "o2", "D": "u4", "F": "fD", "H": "x4", "I": "dL",
	"L": "dL", "O": "o4", "X": "x4", "e": "fD"}

type octalDumper struct {
	forms []dumpForm
	order binary.ByteOrder
	// o, d, x or n for none
	radix string
	// how many bytes stand on one line
	width int
	isAll bool
	// what is added for the second number of a place, where there is one
	isLabeled bool
	label     int64
}

func (self *octalDumper) address(at int64) string {
	shown := func(at int64) string {
		switch self.radix {
		case "x":
			return fmt.Sprintf("%06x", at)
		case "d":
			return fmt.Sprintf("%07d", at)
		case "n":
			return ""
		}
		return fmt.Sprintf("%07o", at)
	}
	if self.isLabeled {
		return shown(at) + " (" + shown(at+self.label) + ")"
	}
	return shown(at)
}

// Reads the old way to say where to begin, as +10, 20. or 0x1b.
func parseOldOffset(text string) (int64, bool) {
	digits, base := strings.TrimPrefix(text, "+"), 8
	unit := int64(1)
	if strings.HasPrefix(digits, "0x") || strings.HasPrefix(digits, "0X") {
		digits, base = digits[2:], 16
	}
	if rest, ok := strings.CutSuffix(digits, "b"); ok && base == 8 {
		digits, unit = rest, 512
	}
	value, err := strconv.ParseInt(digits, base, 64)
	return value * unit, err == nil && 0 <= value && value < 1<<53
}

func octalDump(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "A:aBbcDdeFfHhIij:LlN:OoS:st:vw::Xx", long: map[string]string{"address-radix=": "A", "skip-bytes=": "j", "read-bytes=": "N", "format=": "t",
		"output-duplicates": "v", "width?": "w", "strings?": "strings", "endian=": "endian", "traditional": "traditional"}})
	if parsed == nil {
		return status
	}
	dumper := &octalDumper{order: binary.LittleEndian, radix: "o"}
	skip, most, width, least := int64(0), int64(-1), int64(0), int64(-1)
	isModern, isOld := false, parsed.has("traditional")
	for _, given := range parsed.given {
		count := func(name string) (int64, bool) {
			value, isSuffix, ok := parseByteCount(given.value)
			if isSuffix {
				call.Fail("invalid suffix in %s argument %s", name, quoteOperand(given.value))
			} else if !ok {
				call.Fail("invalid %s argument %s", name, quoteOperand(given.value))
			}
			return value, ok
		}
		ok, form := true, dumpShort[given.name]
		switch given.name {
		case "A":
			if dumper.radix = given.value[:min(1, len(given.value))]; dumper.radix == "" || !strings.Contains("doxn", dumper.radix) {
				return call.Fail("invalid output address radix '%s'; it must be one character from [doxn]", dumper.radix)
			}
			isModern = true
		case "j":
			skip, ok = count("-j")
			isModern = true
		case "N":
			most, ok = count("-N")
			isModern = true
		case "S", "strings":
			if least = 3; given.value != "" || given.name == "S" {
				least, ok = count("-S")
			}
			isModern = true
		case "t":
			form, isModern = given.value, true
		case "v":
			dumper.isAll, isModern = true, true
		case "w":
			if width = 32; given.value != "" {
				if width, ok = count("-w"); ok && (width == 0 || int64(call.Settings.LineByteCount) < width) {
					ok = false
					call.Fail("invalid -w argument %s", quoteOperand(given.value))
				}
			}
			isModern = true
		case "endian":
			kind := ""
			if kind, ok = call.matchArgument("--endian", given.value, [][]string{{"little"}, {"big"}}); kind == "big" {
				dumper.order = binary.BigEndian
			}
		}
		if !ok {
			return 1
		}
		if form != "" {
			forms, ok := call.dumpForms(form)
			if !ok {
				return 1
			}
			dumper.forms = append(dumper.forms, forms...)
		}
	}
	names := parsed.operands
	if !isModern || isOld {
		last := len(names) - 1
		isPlace := func(at int) bool {
			return isOld || strings.HasPrefix(names[at], "+") || 0 < at && '0' <= names[at][0] && names[at][0] <= '9'
		}
		switch {
		case isOld && 1 <= last && last <= 2:
			begin, isBegin := parseOldOffset(names[last-1])
			label, isLabel := parseOldOffset(names[last])
			if isBegin && isLabel {
				skip, dumper.isLabeled, dumper.label, names = begin, true, label-begin, names[:last-1]
			} else if isLabel && last == 1 {
				skip, names = label, names[:last]
			}
		case 0 <= last && last <= 1 && names[last] != "" && isPlace(last):
			if begin, ok := parseOldOffset(names[last]); ok {
				skip, names = begin, names[:last]
			}
		}
		if isOld && 1 < len(names) {
			call.Fail("extra operand %s", quoteOperand(names[1]))
			return call.Fail("compatibility mode supports at most one file")
		}
	}
	if len(names) == 0 {
		names = []string{"-"}
	}
	input := &joinedInput{call: call, ctx: ctx, names: names}
	defer input.close()
	if !input.open() && !input.isAny {
		return 1
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	if skipped, _ := io.CopyN(io.Discard, input, skip); skipped < skip {
		return call.Fail("cannot skip past end of combined input")
	}
	var reader io.Reader = input
	if 0 <= most {
		reader = io.LimitReader(input, most)
	}
	if 0 <= least {
		return max(input.status, dumper.strings(call, bufio.NewReaderSize(reader, call.Settings.CopyByteCount), out, skip, int(min(least, int64(call.Settings.LineByteCount)))))
	}
	if len(dumper.forms) == 0 {
		dumper.forms, _ = call.dumpForms("o2")
	}
	multiple := 1
	for _, one := range dumper.forms {
		multiple = max(multiple, one.size)
	}
	if dumper.width = max(16, multiple); width != 0 {
		if dumper.width = int(width); dumper.width%multiple != 0 {
			call.Fail("warning: invalid width %d; using %d instead", width, multiple)
			dumper.width = multiple
		}
	}
	widest := 0
	for _, one := range dumper.forms {
		widest = max(widest, (one.width+1)*(dumper.width/one.size))
	}
	for i := range dumper.forms {
		one := &dumper.forms[i]
		one.pad = widest - (one.width+1)*(dumper.width/one.size)
	}
	dumper.write(ctx, reader, out, skip)
	return input.status
}

func (self *octalDumper) write(ctx context.Context, reader io.Reader, out *bufio.Writer, at int64) {
	block, before := make([]byte, self.width), make([]byte, self.width)
	isFirst, isStarred := true, false
	for ctx.Err() == nil {
		count, _ := io.ReadFull(reader, block)
		if count == 0 {
			break
		}
		clear(block[count:])
		if !self.isAll && !isFirst && count == len(block) && bytes.Equal(before, block) {
			if !isStarred {
				out.WriteString("*\n")
			}
			isStarred = true
			at += int64(count)
			continue
		}
		isFirst, isStarred = false, false
		for i := range self.forms {
			one := &self.forms[i]
			place := self.address(at)
			if i != 0 {
				place = strings.Repeat(" ", len(place))
			}
			out.WriteString(place)
			missing := (len(block) - count) / one.size
			one.write(out, block, missing, self.order)
			if one.isTexted {
				fields := len(block) / one.size
				out.WriteString(strings.Repeat(" ", missing*(one.width+1)+one.pad*missing/fields) + "  >")
				for _, c := range block[:count] {
					out.WriteByte(dottedByte(c))
				}
				out.WriteByte('<')
			}
			if out.WriteByte('\n') != nil {
				return
			}
		}
		at += int64(count)
		block, before = before, block
		if count < len(block) {
			break
		}
	}
	if self.radix != "n" {
		out.WriteString(self.address(at) + "\n")
	}
}

// Writes the texts of at least so many letters that a zero byte ends.
func (self *octalDumper) strings(call *Call, reader *bufio.Reader, out *bufio.Writer, at int64, least int) int {
	text := []byte{}
	for {
		c, err := reader.ReadByte()
		if err != nil {
			return 0
		}
		at += 1
		switch {
		case 0x20 <= c && c < 0x7f:
			if text = append(text, c); call.Settings.HoldByteCount < int64(len(text)) {
				return call.Fail("%s", errorText(errHoldLimit))
			}
			continue
		case c == 0 && least <= len(text):
			place := self.address(at - 1 - int64(len(text)))
			if place != "" {
				place += " "
			}
			out.WriteString(place + string(text) + "\n")
		}
		text = text[:0]
	}
}

// A byte as a dump shows it beside its digits.
func dottedByte(c byte) byte {
	if c < 0x20 || 0x7f <= c {
		return '.'
	}
	return c
}

package bash

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// xxd: a dump of bytes, and the way back.

const xxdUsage = `Usage:
       xxd [options] [infile [outfile]]
    or
       xxd -r [-s [-]offset] [-c cols] [-ps] [infile [outfile]]
Options:
    -a          toggle autoskip: A single '*' replaces nul-lines. Default off.
    -b          binary digit dump (incompatible with -ps). Default hex.
    -C          capitalize variable names in C include file style (-i).
    -c cols     format <cols> octets per line. Default 16 (-i: 12, -ps: 30).
    -E          show characters in EBCDIC. Default ASCII.
    -e          little-endian dump (incompatible with -ps,-i,-r).
    -g bytes    number of octets per group in normal output. Default 2 (-e: 4).
    -h          print this summary.
    -i          output in C include file style.
    -l len      stop after <len> octets.
    -n name     set the variable name used in C include output (-i).
    -o off      add <off> to the displayed file position.
    -ps         output in postscript plain hexdump style.
    -r          reverse operation: convert (or patch) hexdump into binary.
    -r -s off   revert with <off> added to file positions found in hexdump.
    -d          show offset in decimal instead of hex.
    -s [+][-]seek  start at <seek> bytes abs. (or +: rel.) infile offset.
    -u          use upper case hex letters.
    -R when     colorize the output; <when> can be 'always', 'auto' or 'never'. Default: 'auto'.
    -v          show version: "xxd 2024-12-07 by Juergen Weigert et al.".
`

// The letters of EBCDIC from 64 on, a point where ASCII has none.
const ebcdicLetters = " ...........<(+|&.........!$*);~-/.........,%_>?.........`:#@'=\".abcdefghi.......jklmnopqr^....." +
	"..stuvwxyz...[...............]..{ABCDEFGHI......}JKLMNOPQR......\\.STUVWXYZ......0123456789......"

type xxdDump struct {
	// b for bits, e for the other order, p for plain or i for C, which may stand with b
	isBits, isTurned, isPlain, isSource  bool
	isUpper, isDecimal, isEbcdic, isSkip bool
	isColored, isCapital                 bool
	name                                 string
	columns, group                       int
	// -1 for no end
	most int64
	// what is added to the places that are shown
	added int64
}

// A number as C's strtol reads it: what is at the beginning, or 0.
func leadingCount(text string) int64 {
	sign := int64(1)
	if rest, ok := strings.CutPrefix(text, "-"); ok {
		sign, text = -1, rest
	}
	for end := len(text); 0 < end; end-- {
		if value, err := strconv.ParseInt(text[:end], 0, 64); err == nil && !strings.Contains(text[:end], "_") {
			return sign * value
		}
	}
	return 0
}

func xxd(ctx context.Context, call *Call) int {
	usage := func() int {
		fmt.Fprint(call.Stderr, xxdUsage)
		return 1
	}
	dump := &xxdDump{most: -1, group: -1}
	kindError := func() int { return call.Fail("only one of -b, -e, -u, -p, -i can be used") }
	isRevert, isRelative, isFromEnd, seek := false, false, false, int64(0)
	columns, isColumned := int64(0), false
	args := call.Args
	for ; 0 < len(args) && 1 < len(args[0]) && args[0][0] == '-'; args = args[1:] {
		if args[0] == "--" {
			args = args[1:]
			break
		}
		word := args[0]
		if strings.HasPrefix(word, "--") {
			word = word[1:]
		}
		// a value stands in the same word, or in the next one after the option's whole name
		value := func(name string) (string, bool) {
			if rest := word[2:]; rest != "" && !strings.HasPrefix(rest, name) {
				return rest, true
			}
			if len(args) < 2 {
				return "", false
			}
			args = args[1:]
			return args[0], true
		}
		text, ok := "", true
		switch word[1] {
		case 'a':
			dump.isSkip = !dump.isSkip
		case 'b':
			if dump.isTurned || dump.isPlain {
				return kindError()
			}
			dump.isBits = true
		case 'e':
			if dump.isBits || dump.isPlain || dump.isSource {
				return kindError()
			}
			dump.isTurned = true
		case 'u':
			dump.isUpper = true
		case 'p':
			if dump.isBits || dump.isTurned || dump.isSource {
				return kindError()
			}
			dump.isPlain = true
		case 'i':
			if dump.isTurned || dump.isPlain {
				return kindError()
			}
			dump.isSource = true
		case 'C':
			dump.isCapital = true
		case 'd':
			dump.isDecimal = true
		case 'r':
			isRevert = true
		case 'E':
			dump.isEbcdic = true
		case 'v':
			fmt.Fprint(call.Stderr, "xxd 2024-12-07 by Juergen Weigert et al.\n")
			return 0
		case 'c':
			if strings.HasPrefix(word[2:], "apitalize") {
				dump.isCapital = true
				break
			}
			text, ok = value("ols")
			columns, isColumned = leadingCount(text), true
		case 'g':
			text, ok = value("roup")
			dump.group = int(max(-1, min(leadingCount(text), 256)))
		case 'o':
			text, ok = value("ffset")
			dump.added = leadingCount(text)
		case 's':
			if strings.HasPrefix(word, "-seek") {
				word = "-s"
			}
			text, ok = value("kip")
			text, isRelative = strings.CutPrefix(text, "+")
			text, isFromEnd = strings.CutPrefix(text, "-")
			seek = leadingCount(text)
		case 'l':
			text, ok = value("en")
			dump.most = leadingCount(text)
		case 'n':
			dump.name, ok = value("ame")
		case 'R':
			if text, ok = value(""); text != "always" && text != "auto" && text != "never" {
				ok = false
			}
			dump.isColored = text == "always"
		default:
			ok = false
		}
		if !ok {
			return usage()
		}
	}
	isBlock := !dump.isPlain && !dump.isSource
	if !isColumned || columns == 0 && !dump.isPlain {
		switch {
		case dump.isPlain:
			columns = 30
		case dump.isBits:
			columns = 6
		case dump.isSource:
			columns = 12
		default:
			columns = 16
		}
	}
	if columns < 0 || isBlock && 256 < columns {
		return call.Fail("invalid number of columns (max. 256).")
	}
	dump.columns = int(min(columns, int64(call.Settings.LineByteCount)))
	if dump.group < 0 {
		dump.group = 2
		if dump.isBits {
			dump.group = 1
		} else if dump.isTurned {
			dump.group = 4
		}
	}
	if dump.group < 1 || dump.columns < dump.group {
		dump.group = dump.columns
	} else if dump.isTurned && dump.group&(dump.group-1) != 0 {
		return call.Fail("number of octets per group must be a power of 2 with -e.")
	}
	if 2 < len(args) {
		return usage()
	}
	name, input := "-", call.Stdin
	if 0 < len(args) {
		name = args[0]
	}
	if name != "-" {
		file, err := call.openStream(ctx, name, readOnly)
		if err != nil {
			call.Fail("%s%s", strings.TrimPrefix(name+": ", ": "), errorText(err))
			return 2
		}
		defer file.Close()
		input = file
	}
	reader := bufio.NewReaderSize(input, call.Settings.CopyByteCount)
	if _, err := reader.Peek(1); err != nil && err != io.EOF && !isRevert {
		call.Fail("%s", errorText(err))
		return 2
	}
	if isRevert && (dump.isTurned || dump.isSource) {
		call.Fail("Sorry, cannot revert this type of hexdump")
		return 255
	}
	finish := func(write func(out *bufio.Writer) int) int {
		if len(args) < 2 || args[1] == "-" {
			out := bufio.NewWriter(call.Stdout)
			defer out.Flush()
			return write(out)
		}
		file, err := call.openStream(ctx, args[1], writeNew)
		if err != nil {
			call.Fail("%s: %s", args[1], errorText(err))
			return 3
		}
		out := bufio.NewWriter(file)
		status := write(out)
		if err := errors.Join(out.Flush(), file.Close()); err != nil {
			call.Fail("%s: %s", args[1], errorText(err))
			return 3
		}
		return status
	}
	if isRevert {
		if isFromEnd {
			seek = -seek
		}
		return dump.revert(ctx, call, reader, args, seek, finish)
	}
	shared, isFile := input.(*sharedInput)
	isFile = isFile || name != "-"
	at := seek
	switch {
	case isFromEnd:
		// the last bytes of a file
		if !isFile {
			call.Fail("Sorry, cannot seek.")
			return 4
		}
		content, err := call.hold(reader)
		if err != nil {
			call.Fail("%s", errorText(err))
			return 2
		}
		if at = int64(len(content)) - seek; at < 0 {
			call.Fail("Sorry, cannot seek.")
			return 4
		}
		reader = bufio.NewReader(bytes.NewReader(content[at:]))
	default:
		if skipped, _ := io.CopyN(io.Discard, reader, seek); skipped < seek && !isFile {
			call.Fail("Sorry, cannot seek.")
			return 4
		}
		if isRelative && shared != nil {
			at += shared.offset(reader.Buffered()) - seek
		}
	}
	dump.added += at
	if dump.isSource && dump.name == "" && name != "-" {
		dump.name = name
	}
	return finish(func(out *bufio.Writer) int {
		var limited io.Reader = reader
		if 0 <= dump.most {
			limited = io.LimitReader(reader, dump.most)
		}
		bytesIn := bufio.NewReaderSize(limited, call.Settings.CopyByteCount)
		switch {
		case dump.isSource:
			dump.writeSource(ctx, bytesIn, out)
		case dump.isPlain:
			dump.writePlain(ctx, bytesIn, out)
		default:
			dump.write(ctx, bytesIn, out)
		}
		return 0
	})
}

// The digits of a byte.
func (self *xxdDump) digits(c byte) string {
	switch {
	case self.isBits:
		return fmt.Sprintf("%08b", c)
	case self.isUpper:
		return fmt.Sprintf("%02X", c)
	}
	return fmt.Sprintf("%02x", c)
}

// Writes the bytes as a list for a program in C.
func (self *xxdDump) writeSource(ctx context.Context, reader *bufio.Reader, out *bufio.Writer) {
	name, long, mark := "", "_len", "0x"
	for i, c := range self.name {
		if i == 0 && '0' <= c && c <= '9' {
			name = "__"
		}
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z') {
			c = '_'
		}
		name += string(c)
	}
	if self.isCapital {
		name, long = strings.ToUpper(name), "_LEN"
	}
	if self.isBits {
		mark = "0b"
	} else if self.isUpper {
		mark = "0X"
	}
	if name != "" {
		fmt.Fprintf(out, "unsigned char %s[] = {\n", name)
	}
	count := 0
	for ctx.Err() == nil {
		c, err := reader.ReadByte()
		if err != nil {
			break
		}
		switch {
		case count == 0:
			out.WriteString("  ")
		case count%self.columns == 0:
			out.WriteString(",\n  ")
		default:
			out.WriteString(", ")
		}
		if _, err := out.WriteString(mark + self.digits(c)); err != nil {
			return
		}
		count += 1
	}
	if 0 < count {
		out.WriteByte('\n')
	}
	if name != "" {
		fmt.Fprintf(out, "};\nunsigned int %s%s = %d;\n", name, long, count)
	}
}

func (self *xxdDump) writePlain(ctx context.Context, reader *bufio.Reader, out *bufio.Writer) {
	left := self.columns
	for ctx.Err() == nil {
		c, err := reader.ReadByte()
		if err != nil {
			break
		}
		if _, err := out.WriteString(self.digits(c)); err != nil {
			return
		}
		if left -= 1; left == 0 {
			out.WriteByte('\n')
			left = self.columns
		}
	}
	if self.columns == 0 || left < self.columns {
		out.WriteByte('\n')
	}
}

// The colour of a byte: letters green, ends and tabs yellow, 0 white, 255 blue and the others red.
func (self *xxdDump) colored(c byte, text string) string {
	shown, color := self.letter(c), '1'
	switch {
	case c == '\n' || c == '\t' || c == '\r':
		color = '3'
	case c == 0:
		color = '7'
	case c == 0xff:
		color = '4'
	case shown != '.' || c == '.' && !self.isEbcdic:
		color = '2'
	}
	return fmt.Sprintf("\x1b[1;3%cm%s\x1b[0m", color, text)
}

func (self *xxdDump) letter(c byte) byte {
	if self.isEbcdic {
		if c < 64 {
			return '.'
		}
		return ebcdicLetters[c-64]
	}
	return dottedByte(c)
}

func (self *xxdDump) line(row []byte, at int64) string {
	size := 2
	if self.isBits {
		size = 8
	}
	groupWidth := size*self.group + 1
	place := fmt.Sprintf("%08x:", uint64(at))
	if self.isDecimal {
		place = fmt.Sprintf("%08d:", at)
	}
	// each byte's digits by where they begin
	cells, width := map[int]string{}, (groupWidth*self.columns-1)/self.group+2
	for i, c := range row {
		column := i
		if self.isTurned {
			column, width = i^(self.group-1), groupWidth*((self.columns+self.group-1)/self.group)+1
		}
		text := self.digits(c)
		if self.isColored && !self.isBits {
			text = self.colored(c, text)
		}
		cells[1+groupWidth*column/self.group] = text
	}
	line := strings.Builder{}
	line.WriteString(place)
	for column := 0; column <= width; {
		if text, ok := cells[column]; ok {
			line.WriteString(text)
			column += size
			continue
		}
		if self.isColored && !self.isBits && width-(self.columns-len(row)) <= column && column < width {
			line.WriteString("\x1b[1;31m \x1b[0m")
		} else {
			line.WriteByte(' ')
		}
		column += 1
	}
	for _, c := range row {
		text := string(rune(self.letter(c)))
		if self.isColored {
			text = self.colored(c, text)
		}
		line.WriteString(text)
	}
	return line.String() + "\n"
}

func (self *xxdDump) write(ctx context.Context, reader *bufio.Reader, out *bufio.Writer) {
	at, row := self.added, make([]byte, self.columns)
	// with -a, how many rows of zeros came one after another, and the last of them
	zeros, held := 0, ""
	flush := func() {
		if zeros == 2 {
			out.WriteString(held)
		} else if 2 < zeros {
			out.WriteString("*\n")
		}
	}
	for ctx.Err() == nil {
		count, _ := io.ReadFull(reader, row)
		if count == 0 {
			if 1 < zeros {
				// the last row is shown whatever it is
				if zeros -= 1; 1 < zeros {
					out.WriteString("*\n")
				}
				out.WriteString(held)
			}
			break
		}
		line := self.line(row[:count], at)
		at += int64(count)
		isZero := !slices.ContainsFunc(row[:count], func(c byte) bool { return c != 0 })
		if self.isSkip && isZero && count == len(row) {
			if zeros += 1; 1 < zeros {
				held = line
				continue
			}
		} else {
			flush()
			zeros = 0
		}
		if _, err := out.WriteString(line); err != nil {
			return
		}
		if count < len(row) {
			break
		}
	}
}

// Reads a dump and writes its bytes, each line at the place it names. finish opens what is written to.
func (self *xxdDump) revert(ctx context.Context, call *Call, reader *bufio.Reader, args []string, base int64, finish func(write func(out *bufio.Writer) int) int) int {
	// a file that is there is changed where the dump has bytes, and kept elsewhere
	kept := []byte(nil)
	isFile := 1 < len(args) && args[1] != "-"
	if isFile {
		if file, err := call.openStream(ctx, args[1], readOnly); err == nil {
			kept, err = call.hold(file)
			_ = file.Close()
			if err != nil {
				call.Fail("%s: %s", args[1], errorText(err))
				return 3
			}
		}
	}
	return finish(func(out *bufio.Writer) int {
		at := int64(0)
		reach := func(place int64) bool {
			if isFile {
				return true
			}
			if place < at {
				call.Fail("Sorry, cannot seek backwards.")
				return false
			}
			for ; at < place && ctx.Err() == nil; at++ {
				if out.WriteByte(0) != nil {
					return false
				}
			}
			return true
		}
		write := func(place int64, c byte) bool {
			if isFile {
				if place < 0 || call.Settings.HoldByteCount <= place {
					call.Fail("Sorry, cannot seek backwards.")
					return false
				}
				if missing := place + 1 - int64(len(kept)); 0 < missing {
					kept = append(kept, make([]byte, missing)...)
				}
				kept[place] = c
				return true
			}
			if !reach(place) {
				return false
			}
			at += 1
			return out.WriteByte(c) == nil
		}
		status := 0
		if self.isPlain {
			// two digits after each other, with nothing between but spaces
			pairs, place := newHexPairs(), base
			for isBad := false; ctx.Err() == nil; {
				c, err := reader.ReadByte()
				if err != nil {
					break
				}
				if isBad = isBad && c != '\n'; isBad || strings.IndexByte(" \n\t\r", c) >= 0 {
					continue
				}
				value, isByte, isGood := pairs.add(c)
				if isBad = !isGood; isByte {
					if !write(place, value) {
						status = 5
						break
					}
					place += 1
				}
			}
		} else {
			err := call.lines(reader, '\n').each(func(line []byte, _ bool) error {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				place, row, isBegun := self.revertLine(line)
				if isBegun && !reach(base+place) {
					return errDumpPlace
				}
				for i, c := range row {
					if !write(base+place+int64(i), c) {
						return errDumpPlace
					}
				}
				return nil
			})
			if err != nil {
				status = 5
			}
		}
		if isFile {
			out.Write(kept)
		}
		return status
	})
}

var errDumpPlace = errors.New("a place before the last one")

func lowerByte(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c | 0x20
	}
	return c
}

func hexDigit(c byte) int { return strings.IndexByte("0123456789abcdef", lowerByte(c)) }

// Digits that make a byte by two, and the signs between them.
type hexPairs struct {
	// the last three, -1 for what is no digit or was used
	last [3]int
	// what comes before the first digit says nothing
	isBegun bool
}

func newHexPairs() *hexPairs { return &hexPairs{last: [3]int{-1, 0, -1}} }

// Takes the next sign, and answers a byte where it ends one. isGood is false where too many signs are no digits, so that
// the rest of the line is a text beside the bytes.
func (self *hexPairs) add(c byte) (value byte, isByte bool, isGood bool) {
	digit := hexDigit(c)
	if digit < 0 && !self.isBegun {
		return 0, false, true
	}
	self.isBegun = true
	self.last = [3]int{digit, self.last[0], self.last[1]}
	if 0 <= digit && 0 <= self.last[1] {
		self.last[0] = -1
		return byte(self.last[1]<<4 | digit), true, true
	}
	return 0, false, 0 <= digit || 0 <= self.last[1] || 0 <= self.last[2]
}

// The place and the bytes of one line of a dump, and whether anything stands after the place.
func (self *xxdDump) revertLine(line []byte) (place int64, row []byte, isBegun bool) {
	line = bytes.ReplaceAll(line, []byte("\r"), nil)
	for 0 < len(line) && hexDigit(line[0]) < 0 {
		line = line[1:]
	}
	for 0 < len(line) && 0 <= hexDigit(line[0]) {
		place, line = place<<4|int64(hexDigit(line[0])), line[1:]
	}
	if len(line) < 2 {
		return place, nil, false
	}
	if self.isBits {
		value, count := 0, 0
		for _, c := range line[1:] {
			if c != '0' && c != '1' && c != ' ' || len(row) == self.columns {
				break
			}
			if c == ' ' {
				continue
			}
			value, count = value<<1|int(c-'0'), count+1
			if count == 8 {
				row, value, count = append(row, byte(value)), 0, 0
			}
		}
		return place, row, true
	}
	pairs := &hexPairs{last: [3]int{-1, 0, -1}, isBegun: true}
	for _, c := range line[1:] {
		value, isByte, isGood := pairs.add(c)
		if !isGood || len(row) == self.columns {
			break
		}
		if isByte {
			row = append(row, value)
		}
	}
	return place, row, true
}

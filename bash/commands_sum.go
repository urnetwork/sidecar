package bash

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/blake2b"
)

// Commands for the bytes of a file: sums, encodings and dumps.
var sumCommands = map[string]Command{
	"md5sum":    sums("MD5", md5.New),
	"sha1sum":   sums("SHA1", sha1.New),
	"sha224sum": sums("SHA224", sha256.New224),
	"sha256sum": sums("SHA256", sha256.New),
	"sha384sum": sums("SHA384", sha512.New384),
	"sha512sum": sums("SHA512", sha512.New),
	"b2sum":     sums("BLAKE2b", newBlake),
	"sum":       blockSum,
	"base64":    encodes("base64"),
	"base32":    encodes("base32"),
	"basenc":    encodes(""),
	"od":        octalDump,
	"xxd":       xxd,
	"hexdump":   hexdump,
	"hd":        hexdump,
	"strings":   visibleStrings,
	"file":      fileKinds,
}

// Two that find the sum they are asked for by its command.
func init() {
	sumCommands["shasum"] = shasum
	sumCommands["cksum"] = cksum
}

func newBlake() hash.Hash {
	// without a key there is no error
	sum, _ := blake2b.New512(nil)
	return sum
}

func (self *Call) sumOf(ctx context.Context, name string, make func() hash.Hash) (string, error) {
	reader, err := self.openInput(ctx, name)
	if err != nil {
		return "", err
	}
	defer reader.Close()
	sum := make()
	if _, err := io.CopyBuffer(sum, struct{ io.Reader }{reader}, bytes.Repeat([]byte{0}, self.Settings.CopyByteCount)); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

func sums(kind string, make func() hash.Hash) Command {
	return func(ctx context.Context, call *Call) int {
		parsed, status := call.options(optionSpec{short: "bctwz", long: map[string]string{"binary": "b", "check": "c", "text": "t", "warn": "w", "zero": "z", "tag": "tag",
			"quiet": "quiet", "status": "status", "strict": "strict", "ignore-missing": "ignore"}})
		if parsed == nil {
			return status
		}
		names := parsed.operands
		if len(names) == 0 {
			names = []string{"-"}
		}
		if parsed.has("c") {
			for _, name := range names {
				status = max(status, call.checkSums(ctx, name, parsed, make))
			}
			return status
		}
		for _, name := range names {
			if info, err := call.Files.Stat(ctx, call.Path(name)); name != "-" && err == nil && info.IsDir() {
				status = call.FailFile(name, ErrIsDirectory)
				continue
			}
			sum, err := call.sumOf(ctx, name, make)
			if err != nil {
				status = call.FailFile(name, err)
				continue
			}
			if parsed.has("tag") {
				call.print("%s (%s) = %s\n", kind, name, sum)
				continue
			}
			mark := " "
			if parsed.has("b") {
				mark = "*"
			}
			call.print("%s %s%s%s", sum, mark, name, map[bool]string{true: "\x00", false: "\n"}[parsed.has("z")])
		}
		return status
	}
}

func (self *Call) checkSums(ctx context.Context, list string, parsed *options, make func() hash.Hash) int {
	reader, err := self.openInput(ctx, list)
	if err != nil {
		return self.FailFile(list, err)
	}
	defer reader.Close()
	badLineCount, failedCount, missingCount, goodCount := 0, 0, 0, 0
	length := 2 * make().Size()
	err = self.lines(reader, '\n').each(func(line []byte, _ bool) error {
		text := string(line)
		sum, name, ok := strings.Cut(text, " ")
		if tag, rest, tagged := strings.Cut(text, " ("); tagged && !strings.Contains(tag, " ") {
			if at := strings.LastIndex(rest, ") = "); 0 <= at {
				sum, name, ok = rest[at+4:], " "+rest[:at], true
			}
		}
		if !ok || len(sum) != length || name == "" {
			badLineCount += 1
			return nil
		}
		name = name[1:]
		found, err := self.sumOf(ctx, name, make)
		if err != nil {
			if parsed.has("ignore") {
				return nil
			}
			missingCount += 1
			self.FailFile(name, err)
			if !parsed.has("status") {
				self.print("%s: FAILED open or read\n", name)
			}
			return nil
		}
		if strings.EqualFold(sum, found) {
			goodCount += 1
			if !parsed.has("quiet", "status") {
				self.print("%s: OK\n", name)
			}
			return nil
		}
		failedCount += 1
		if !parsed.has("status") {
			self.print("%s: FAILED\n", name)
		}
		return nil
	})
	if err != nil {
		return self.FailFile(list, err)
	}
	if failedCount+missingCount+goodCount == 0 && 0 <= badLineCount {
		return self.Fail("%s: no properly formatted checksum lines found", list)
	}
	warn := func(count int, one string, many string) {
		if count == 0 || parsed.has("status") {
			return
		}
		text := many
		if count == 1 {
			text = one
		}
		self.Fail("WARNING: %d %s", count, text)
	}
	warn(badLineCount, "line is improperly formatted", "lines are improperly formatted")
	warn(missingCount, "listed file could not be read", "listed files could not be read")
	warn(failedCount, "computed checksum did NOT match", "computed checksums did NOT match")
	if 0 < failedCount+missingCount || 0 < badLineCount && parsed.has("strict") {
		return 1
	}
	return 0
}

// Perl's shasum, which a Mac has in place of sha256sum: -a names the sum.
func shasum(ctx context.Context, call *Call) int {
	kind, rest := "1", []string{}
	for at := 0; at < len(call.Args); at++ {
		word := call.Args[at]
		switch {
		case (word == "-a" || word == "--algorithm") && at+1 < len(call.Args):
			at += 1
			kind = call.Args[at]
		case strings.HasPrefix(word, "-a") && 2 < len(word):
			kind = word[2:]
		default:
			rest = append(rest, word)
		}
	}
	command := sumCommands["sha"+kind+"sum"]
	if command == nil {
		return call.Fail("Unrecognized algorithm")
	}
	call.Args = rest
	return command(ctx, call)
}

func cksum(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "a:", long: map[string]string{"algorithm=": "a", "untagged": "untagged"}})
	if parsed == nil {
		return status
	}
	if kind := parsed.value("a", "crc"); kind != "crc" {
		command := sumCommands[map[string]string{"md5": "md5sum", "sha1": "sha1sum", "sha224": "sha224sum", "sha256": "sha256sum", "sha384": "sha384sum", "sha512": "sha512sum", "blake2b": "b2sum"}[kind]]
		if command == nil {
			return call.Fail("invalid argument '%s' for '--algorithm'", kind)
		}
		call.Args = parsed.operands
		if !parsed.has("untagged") {
			call.Args = append([]string{"--tag", "--"}, parsed.operands...)
		}
		return command(ctx, call)
	}
	table := [256]uint32{}
	for i := range table {
		value := uint32(i) << 24
		for range 8 {
			if value&(1<<31) != 0 {
				value = value<<1 ^ 0x04c11db7
			} else {
				value <<= 1
			}
		}
		table[i] = value
	}
	return call.eachInput(ctx, parsed.operands, func(name string, reader io.Reader) error {
		sum, length := uint32(0), uint64(0)
		buffered := bufio.NewReaderSize(reader, call.Settings.CopyByteCount)
		for {
			c, err := buffered.ReadByte()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			length += 1
			sum = sum<<8 ^ table[byte(sum>>24)^c]
		}
		for left := length; left != 0; left >>= 8 {
			sum = sum<<8 ^ table[byte(sum>>24)^byte(left)]
		}
		if name = " " + name; len(parsed.operands) == 0 {
			name = ""
		}
		call.print("%d %d%s\n", ^sum, length, name)
		return nil
	})
}

func blockSum(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "rs", long: map[string]string{"sysv": "s"}})
	if parsed == nil {
		return status
	}
	return call.eachInput(ctx, parsed.operands, func(name string, reader io.Reader) error {
		sum, total, length := uint16(0), uint32(0), int64(0)
		buffered := bufio.NewReaderSize(reader, call.Settings.CopyByteCount)
		for {
			c, err := buffered.ReadByte()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			length += 1
			total += uint32(c)
			sum = sum>>1 | sum<<15
			sum += uint16(c)
		}
		if name = " " + name; len(parsed.operands) == 0 {
			name = ""
		}
		if parsed.last("r", "s") == "s" {
			total = total&0xffff + total>>16
			total = total&0xffff + total>>16
			call.print("%d %d%s\n", total, (length+511)/512, name)
			return nil
		}
		call.print("%05d %5d%s\n", sum, (length+1023)/1024, name)
		return nil
	})
}

func encodes(kind string) Command {
	return func(ctx context.Context, call *Call) int {
		kind := kind
		parsed, status := call.options(optionSpec{short: "diw:D", long: map[string]string{"decode": "d", "ignore-garbage": "i", "wrap=": "w", "base64": "base64", "base64url": "base64url",
			"base32": "base32", "base32hex": "base32hex", "base16": "base16"}})
		if parsed == nil {
			return status
		}
		if given := parsed.last("base64", "base64url", "base32", "base32hex", "base16"); given != "" {
			kind = given
		}
		if kind == "" {
			return call.Fail("missing encoding type")
		}
		if 1 < len(parsed.operands) {
			return call.Fail("extra operand %s", quoteOperand(parsed.operands[1]))
		}
		width, err := strconv.Atoi(parsed.value("w", "76"))
		if err != nil || width < 0 {
			return call.Fail("invalid wrap size: '%s'", parsed.value("w", ""))
		}
		encode := map[string]func([]byte) string{"base64": base64.StdEncoding.EncodeToString, "base64url": base64.URLEncoding.EncodeToString, "base32": base32.StdEncoding.EncodeToString,
			"base32hex": base32.HexEncoding.EncodeToString, "base16": func(content []byte) string { return strings.ToUpper(hex.EncodeToString(content)) }}[kind]
		decode := map[string]func(string) ([]byte, error){"base64": base64.StdEncoding.DecodeString, "base64url": base64.URLEncoding.DecodeString, "base32": base32.StdEncoding.DecodeString,
			"base32hex": base32.HexEncoding.DecodeString, "base16": hex.DecodeString}[kind]
		failed := 0
		status = call.eachInput(ctx, parsed.operands, func(_ string, reader io.Reader) error {
			content, err := call.hold(reader)
			if err != nil {
				return err
			}
			if parsed.has("d", "D") {
				text := strings.Map(func(c rune) rune {
					letter := '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || strings.ContainsRune("+/-_=", c)
					if c == '\n' || parsed.has("i") && !letter {
						return -1
					}
					return c
				}, string(content))
				decoded, err := decode(text)
				if err != nil {
					// what came before the mistake is still written, as GNU's does
					for end := len(text) - 1; 0 <= end && err != nil && 0 < len(text); end-- {
						if part, partErr := decode(text[:end]); partErr == nil {
							call.Stdout.Write(part)
							break
						}
						if len(text)-end > 64 {
							break
						}
					}
					failed = call.Fail("invalid input")
					return nil
				}
				_, err = call.Stdout.Write(decoded)
				return err
			}
			text := encode(content)
			out := bufio.NewWriter(call.Stdout)
			for 0 < width && width < len(text) {
				out.WriteString(text[:width])
				out.WriteByte('\n')
				text = text[width:]
			}
			out.WriteString(text)
			if 0 < width && text != "" {
				out.WriteByte('\n')
			}
			return out.Flush()
		})
		return max(status, failed)
	}
}

// Reads the inputs of a dump as one, past what is skipped and up to what is asked for.
func (self *Call) dumped(ctx context.Context, names []string, skip int64, most int64) ([]byte, int) {
	content := []byte{}
	status := self.eachInput(ctx, names, func(_ string, reader io.Reader) error {
		part, err := self.hold(reader)
		content = append(content, part...)
		return err
	})
	content = content[min(skip, int64(len(content))):]
	if 0 <= most {
		content = content[:min(most, int64(len(content)))]
	}
	return content, status
}

func octalDump(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "A:j:N:t:vw::abcdfilosxS:", long: map[string]string{"address-radix=": "A", "skip-bytes=": "j", "read-bytes=": "N", "format=": "t",
		"output-duplicates": "v", "width?": "w", "strings?": "", "endian=": ""}})
	if parsed == nil {
		return status
	}
	kinds := []string{}
	for _, given := range parsed.given {
		switch given.name {
		case "t":
			for rest := given.value; rest != ""; {
				end := 1
				for end < len(rest) && (strings.IndexByte("0123456789CSILFDz", rest[end]) >= 0) {
					end += 1
				}
				kinds = append(kinds, rest[:end])
				rest = rest[end:]
			}
		case "a", "b", "c", "d", "f", "i", "l", "o", "s", "x":
			kinds = append(kinds, map[string]string{"a": "a", "b": "o1", "c": "c", "d": "u2", "f": "f4", "i": "d4", "l": "d8", "o": "o2", "s": "d2", "x": "x2"}[given.name])
		}
	}
	if len(kinds) == 0 {
		kinds = []string{"o2"}
	}
	skip, err := parseSize(parsed.value("j", "0"))
	if err != nil {
		return call.Fail("invalid -j argument '%s'", parsed.value("j", ""))
	}
	most := int64(-1)
	if parsed.has("N") {
		if most, err = parseSize(parsed.value("N", "")); err != nil {
			return call.Fail("invalid -N argument '%s'", parsed.value("N", ""))
		}
	}
	width := 16
	if parsed.has("w") {
		if width, err = strconv.Atoi(parsed.value("w", "32")); err != nil || width < 1 {
			width = 32
		}
	}
	radix := parsed.value("A", "o")
	address := func(at int64) string {
		switch radix {
		case "x":
			return fmt.Sprintf("%06x", at)
		case "d":
			return fmt.Sprintf("%07d", at)
		case "n":
			return ""
		}
		return fmt.Sprintf("%07o", at)
	}
	content, status := call.dumped(ctx, parsed.operands, skip, most)
	type form struct {
		letter      byte
		size, field int
	}
	forms := []form{}
	for _, kind := range kinds {
		one := form{letter: kind[0], size: 4}
		if one.letter == 'a' || one.letter == 'c' {
			one.size = 1
		}
		if one.letter == 'f' {
			one.size = 8
		}
		text := strings.TrimSuffix(kind[1:], "z")
		if named := map[string]int{"C": 1, "S": 2, "I": 4, "L": 8, "F": 4, "D": 8}[text]; named != 0 {
			one.size = named
		} else if size, err := strconv.Atoi(text); err == nil {
			one.size = size
		}
		if strings.IndexByte("acdfoux", one.letter) < 0 || one.size != 1 && one.size != 2 && one.size != 4 && one.size != 8 {
			return call.Fail("invalid type string '%s'", kind)
		}
		switch one.letter {
		case 'a', 'c':
			one.field = 3
		case 'o':
			one.field = map[int]int{1: 3, 2: 6, 4: 11, 8: 22}[one.size]
		case 'x':
			one.field = 2 * one.size
		case 'u':
			one.field = map[int]int{1: 3, 2: 5, 4: 10, 8: 20}[one.size]
		case 'd':
			one.field = map[int]int{1: 4, 2: 6, 4: 11, 8: 20}[one.size]
		case 'f':
			one.field = map[int]int{4: 15, 8: 24}[one.size]
		}
		forms = append(forms, one)
	}
	// several forms share the width of the widest, byte for byte
	perByte := 0
	for _, one := range forms {
		perByte = max(perByte, (one.field+1+one.size-1)/one.size)
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	var before []byte
	starred := false
	for at := 0; at < len(content); at += width {
		row := content[at:min(at+width, len(content))]
		if !parsed.has("v") && before != nil && len(row) == width && bytes.Equal(before, row) {
			if !starred {
				out.WriteString("*\n")
			}
			starred = true
			continue
		}
		before, starred = row, false
		for i, one := range forms {
			if i == 0 {
				out.WriteString(address(skip + int64(at)))
			} else if radix != "n" {
				out.WriteString(strings.Repeat(" ", len(address(0))))
			}
			field := one.field + 1
			if 1 < len(forms) {
				field = perByte * one.size
			}
			for from := 0; from < len(row); from += one.size {
				cell := make([]byte, 8)
				copy(cell, row[from:min(from+one.size, len(row))])
				fmt.Fprintf(out, "%*s", field, dumpCell(one.letter, one.size, cell))
			}
			out.WriteByte('\n')
		}
	}
	if radix != "n" {
		fmt.Fprintf(out, "%s\n", address(skip+int64(len(content))))
	}
	return status
}

func dumpCell(letter byte, size int, cell []byte) string {
	value := binary.LittleEndian.Uint64(cell)
	switch letter {
	case 'a':
		names := []string{"nul", "soh", "stx", "etx", "eot", "enq", "ack", "bel", "bs", "ht", "nl", "vt", "ff", "cr", "so", "si", "dle", "dc1", "dc2", "dc3", "dc4", "nak", "syn", "etb", "can", "em",
			"sub", "esc", "fs", "gs", "rs", "us", "sp"}
		c := cell[0] & 0x7f
		if int(c) < len(names) {
			return names[c]
		}
		if c == 0x7f {
			return "del"
		}
		return string(rune(c))
	case 'c':
		if at := strings.IndexByte("\x00\a\b\f\n\r\t\v", cell[0]); 0 <= at {
			return `\` + `0abfnrtv`[at:at+1]
		}
		if cell[0] < 0x20 || 0x7f <= cell[0] {
			return fmt.Sprintf("%03o", cell[0])
		}
		return string(rune(cell[0]))
	case 'o':
		return fmt.Sprintf("%0*o", map[int]int{1: 3, 2: 6, 4: 11, 8: 22}[size], value)
	case 'x':
		return fmt.Sprintf("%0*x", 2*size, value)
	case 'u':
		return strconv.FormatUint(value, 10)
	case 'd':
		shift := 64 - 8*size
		return strconv.FormatInt(int64(value<<shift)>>shift, 10)
	}
	if size == 4 {
		return (&conversion{letter: 'g', precision: 8}).float(float64(math.Float32frombits(uint32(value))))
	}
	return (&conversion{letter: 'g', precision: 17}).float(math.Float64frombits(value))
}

// A byte as a dump shows it beside its digits.
func dottedByte(c byte) byte {
	if c < 0x20 || 0x7f <= c {
		return '.'
	}
	return c
}

func xxd(ctx context.Context, call *Call) int {
	// its options are words of one dash
	args := []string{}
	for _, word := range call.Args {
		if long := map[string]string{"-ps": "-p", "-plain": "-p", "-postscript": "-p", "-revert": "-r", "-cols": "-c", "-len": "-l", "-seek": "-s", "-include": "-i", "-bits": "-b"}[word]; long != "" {
			word = long
		}
		args = append(args, word)
	}
	call.Args = args
	parsed, status := call.options(optionSpec{short: "bc:g:il:prs:u"})
	if parsed == nil {
		return status
	}
	number := func(name string, otherwise int64) int64 {
		value, err := strconv.ParseInt(parsed.value(name, ""), 0, 64)
		if err != nil {
			return otherwise
		}
		return value
	}
	names := parsed.operands
	if 1 < len(names) {
		names = names[:1]
	}
	if parsed.has("r") {
		content, status := call.dumped(ctx, names, 0, -1)
		out := bufio.NewWriter(call.Stdout)
		defer out.Flush()
		for _, line := range strings.Split(string(content), "\n") {
			if !parsed.has("p") {
				_, rest, ok := strings.Cut(line, ":")
				if !ok {
					continue
				}
				// the text beside the bytes is two spaces away
				line, _, _ = strings.Cut(strings.TrimPrefix(rest, " "), "  ")
			}
			line = strings.ReplaceAll(strings.TrimSpace(line), " ", "")
			decoded, _ := hex.DecodeString(line[:len(line)/2*2])
			out.Write(decoded)
		}
		return status
	}
	skip := number("s", 0)
	content, status := call.dumped(ctx, names, skip, number("l", -1))
	columns, group := int(number("c", 16)), int(number("g", 2))
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	digits := "%02x"
	if parsed.has("u") {
		digits = "%02X"
	}
	switch {
	case parsed.has("p"):
		if columns = int(number("c", 30)); columns == 0 {
			columns = max(1, len(content))
		}
		for at := 0; at < len(content); at += columns {
			for _, c := range content[at:min(at+columns, len(content))] {
				fmt.Fprintf(out, digits, c)
			}
			out.WriteByte('\n')
		}
		return status
	case parsed.has("i"):
		columns = int(number("c", 12))
		name := ""
		if len(names) == 1 && names[0] != "-" {
			name = strings.Map(func(c rune) rune {
				if '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' {
					return c
				}
				return '_'
			}, names[0])
			fmt.Fprintf(out, "unsigned char %s[] = {\n", name)
		}
		for at := 0; at < len(content); at += columns {
			row := []string{}
			for _, c := range content[at:min(at+columns, len(content))] {
				row = append(row, fmt.Sprintf("0x"+digits, c))
			}
			end := ",\n"
			if len(content) <= at+columns {
				end = "\n"
			}
			fmt.Fprintf(out, "  %s%s", strings.Join(row, ", "), end)
		}
		if name != "" {
			fmt.Fprintf(out, "};\nunsigned int %s_len = %d;\n", name, len(content))
		}
		return status
	}
	cell := 2
	if parsed.has("b") {
		columns, group, digits, cell = int(number("c", 6)), int(number("g", 1)), "%08b", 8
	}
	if group <= 0 {
		group = columns
	}
	for at := 0; at < len(content); at += columns {
		row := content[at:min(at+columns, len(content))]
		fmt.Fprintf(out, "%08x:", skip+int64(at))
		for i := range columns {
			if i%group == 0 {
				out.WriteByte(' ')
			}
			if i < len(row) {
				fmt.Fprintf(out, digits, row[i])
			} else {
				out.WriteString(strings.Repeat(" ", cell))
			}
		}
		out.WriteString("  ")
		for _, c := range row {
			out.WriteByte(dottedByte(c))
		}
		out.WriteByte('\n')
	}
	return status
}

func hexdump(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "bcCdn:os:vx", long: map[string]string{"canonical": "C", "length=": "n", "skip=": "s", "no-squeezing": "v", "one-byte-octal": "b", "two-bytes-hex": "x"}})
	if parsed == nil {
		return status
	}
	skip, err := parseSize(parsed.value("s", "0"))
	most, mostErr := parseSize(parsed.value("n", "0"))
	if err != nil || mostErr != nil {
		return call.Fail("bad length value")
	}
	if !parsed.has("n") {
		most = -1
	}
	content, status := call.dumped(ctx, parsed.operands, skip, most)
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	canonical := parsed.has("C") || call.Name == "hd"
	form := parsed.last("b", "c", "d", "o", "x")
	var before []byte
	starred := false
	for at := 0; at < len(content); at += 16 {
		row := content[at:min(at+16, len(content))]
		if !parsed.has("v") && before != nil && len(row) == 16 && bytes.Equal(before, row) {
			if !starred {
				out.WriteString("*\n")
			}
			starred = true
			continue
		}
		before, starred = row, false
		if canonical {
			fmt.Fprintf(out, "%08x ", skip+int64(at))
			for i := range 16 {
				if i == 8 {
					out.WriteByte(' ')
				}
				if i < len(row) {
					fmt.Fprintf(out, " %02x", row[i])
				} else {
					out.WriteString("   ")
				}
			}
			out.WriteString("  |")
			for _, c := range row {
				out.WriteByte(dottedByte(c))
			}
			out.WriteString("|\n")
			continue
		}
		fmt.Fprintf(out, "%07x", skip+int64(at))
		if form == "b" || form == "c" {
			for _, c := range row {
				if form == "b" {
					fmt.Fprintf(out, " %03o", c)
				} else {
					fmt.Fprintf(out, "%4s", dumpCell('c', 1, []byte{c, 0, 0, 0, 0, 0, 0, 0}))
				}
			}
			out.WriteString(strings.Repeat("    ", 16-len(row)))
		} else {
			layout, cells := map[string]string{"": " %04x", "x": "    %04x", "d": "   %05d", "o": "  %06o"}[form], 0
			for from := 0; from < len(row); from += 2 {
				pair := []byte{row[from], 0}
				if from+1 < len(row) {
					pair[1] = row[from+1]
				}
				fmt.Fprintf(out, layout, binary.LittleEndian.Uint16(pair))
				cells += 1
			}
			out.WriteString(strings.Repeat(" ", (8-cells)*len(fmt.Sprintf(layout, 0))))
		}
		out.WriteByte('\n')
	}
	if 0 < len(content) {
		if canonical {
			fmt.Fprintf(out, "%08x\n", skip+int64(len(content)))
		} else {
			fmt.Fprintf(out, "%07x\n", skip+int64(len(content)))
		}
	}
	return status
}

const stringsUsage = `Usage: strings [option(s)] [file(s)]
 Display printable strings in [file(s)] (stdin by default)
 The options are:
  -a - --all                Scan the entire file, not just the data section [default]
  -d --data                 Only scan the data sections in the file
  -f --print-file-name      Print the name of the file before each string
  -n <number>               Locate & print any sequence of at least <number>
    --bytes=<number>         displayable characters.  (The default is 4).
  -t --radix={o,d,x}        Print the location of the string in base 8, 10 or 16
  -w --include-all-whitespace Include all whitespace as valid string characters
  -o                        An alias for --radix=o
  -T --target=<BFDNAME>     Specify the binary file format
  -e --encoding={s,S,b,l,B,L} Select character size and endianness:
                            s = 7-bit, S = 8-bit, {b,l} = 16-bit, {B,L} = 32-bit
  --unicode={default|locale|invalid|hex|escape|highlight}
  -U {d|l|i|x|e|h}          Specify how to treat UTF-8 encoded unicode characters
  -s --output-separator=<string> String used to separate strings in output.
  @<file>                   Read options from <file>
  -h --help                 Display this information
`

// What strings looks for and how it shows what it finds.
type stringSearch struct {
	least int64
	// How a character is held: s and S are bytes, b and l two of them, B and L four, the greatest first in b and B.
	encoding string
	// The base of the places it says, "" for none.
	radix     string
	unicode   string
	blanks    bool
	separator string
	// A character of several bytes is shown as its first, as binutils does in a locale of bytes.
	firstBytes bool
}

// The character at a place and how many bytes it has, 0 for one that can't be seen.
func (self *stringSearch) letter(content []byte, at int) (text []byte, size int) {
	size = cmp.Or(map[string]int{"b": 2, "l": 2, "B": 4, "L": 4}[self.encoding], 1)
	if len(content) < at+size {
		return nil, 0
	}
	// the lowest byte is the character, and the others are 0
	low := at
	if self.encoding == "b" || self.encoding == "B" {
		low = at + size - 1
	}
	c, high := content[low], byte(0)
	for i, part := range content[at : at+size] {
		if at+i != low {
			high |= part
		}
	}
	if high == 0 && (c == '\t' || 0x20 <= c && c < 0x7f || self.blanks && isSpaceByte(int(c)) || self.encoding == "S" && 0x80 <= c) {
		return []byte{c}, size
	}
	if self.unicode == "" || high != 0 || c < 0x80 || 1 < size {
		return nil, 0
	}
	r, count := utf8.DecodeRune(content[at:])
	if count < 2 {
		return nil, 0
	}
	switch self.unicode {
	case "x":
		return fmt.Appendf(nil, "<0x%x>", content[at:at+count]), count
	case "e", "h":
		return fmt.Appendf(nil, `\u%04x`, r), count
	}
	if self.firstBytes {
		return content[at : at+1], count
	}
	return content[at : at+count], count
}

func (self *stringSearch) write(out *bufio.Writer, title string, content []byte) error {
	for at := 0; at < len(content); at++ {
		begin, count, found := at, int64(0), []byte{}
		for at < len(content) {
			text, size := self.letter(content, at)
			if size == 0 {
				break
			}
			found = append(found, text...)
			count += 1
			at += size
		}
		if count < self.least {
			continue
		}
		out.WriteString(title)
		if self.radix != "" {
			fmt.Fprintf(out, map[string]string{"d": "%7d ", "o": "%7o ", "x": "%7x "}[self.radix], begin)
		}
		out.Write(found)
		if _, err := out.WriteString(self.separator); err != nil {
			return err
		}
	}
	return out.Flush()
}

func visibleStrings(ctx context.Context, call *Call) int {
	usage := func() int {
		fmt.Fprint(call.Stderr, stringsUsage)
		return 1
	}
	words := []string{}
	for _, word := range call.Args {
		// @name stands for the words in a file
		if list, ok := strings.CutPrefix(word, "@"); ok {
			if text, err := call.scriptFile(ctx, list); err == nil {
				words = append(words, strings.Fields(text)...)
				continue
			}
		}
		words = append(words, word)
	}
	call.Args = words
	parsed, status := call.options(optionSpec{short: "adfhn:ot:e:T:s:U:w0123456789", order: "all bytes data encoding help include-all-whitespace output-separator print-file-name radix target unicode",
		long: map[string]string{"all": "a", "data": "d", "print-file-name": "f", "bytes=": "n", "radix=": "t", "include-all-whitespace": "w", "encoding=": "e", "target=": "T", "output-separator=": "s", "unicode=": "U", "help": "h"}})
	if parsed == nil {
		usage()
		return status
	}
	self, digits := &stringSearch{least: 4, encoding: "s", separator: "\n", blanks: parsed.has("w"), firstBytes: call.isByteLocale()}, ""
	for _, given := range parsed.given {
		switch given.name {
		case "n":
			digits = ""
			value, err := strconv.ParseInt(strings.TrimPrefix(strings.TrimLeft(given.value, " "), "+"), 0, 64)
			switch {
			case errors.Is(err, strconv.ErrRange) || value < 0 || math.MaxUint32-1 < value:
				return call.Fail("minimum string length is too big: %s", given.value)
			case err != nil && given.value != "":
				return call.Fail("invalid integer argument %s", given.value)
			case value == 0:
				return call.Fail("minimum string length is too small: %s", given.value)
			}
			self.least = value
		case "o":
			self.radix = "o"
		case "t":
			if self.radix = given.value; len(given.value) != 1 || !strings.Contains("odx", given.value) {
				return usage()
			}
		case "e":
			if self.encoding = given.value; len(given.value) != 1 || !strings.Contains("sSblBL", given.value) {
				return usage()
			}
		case "s":
			self.separator = given.value
		case "U":
			letter, ok := map[string]string{"default": "", "d": "", "invalid": "", "i": "", "locale": "l", "l": "l", "hex": "x", "x": "x", "escape": "e", "e": "e", "highlight": "h", "h": "h"}[given.value]
			if !ok {
				return call.Fail("invalid argument to -U/--unicode: %s", given.value)
			}
			self.unicode = letter
		case "h":
			call.print("%s", stringsUsage)
			return 0
		default:
			if isDigits(given.name) {
				digits += given.name
				value, _, _ := parseUnits(digits, "")
				if self.least = value; value == 0 {
					return call.Fail("minimum string length is too small: %s", digits)
				}
			}
		}
	}
	names := slices.DeleteFunc(slices.Clone(parsed.operands), func(name string) bool { return name == "-" })
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	if len(names) == 0 {
		if 0 < len(parsed.operands) {
			return usage()
		}
		names = []string{"-"}
	}
	for _, name := range names {
		if ctx.Err() != nil {
			return 1
		}
		title := name + ": "
		if name == "-" {
			title = "{standard input}: "
		}
		if !parsed.has("f") {
			title = ""
		}
		reader, err := call.openInput(ctx, name)
		if info, infoErr := call.Files.Stat(ctx, call.Path(name)); err != nil && infoErr == nil && info.IsDir() && name != "" {
			err = ErrIsDirectory
		}
		if errors.Is(err, ErrIsDirectory) {
			status = call.Fail("Warning: '%s' is a directory", name)
			continue
		}
		if err != nil {
			if status = 1; errors.Is(err, fs.ErrNotExist) {
				call.Fail("'%s': No such file", name)
			} else {
				call.Fail("Warning: could not locate '%s'.  reason: %s", name, errorText(err))
			}
			continue
		}
		content, err := call.hold(reader)
		_ = reader.Close()
		if errors.Is(err, ErrIsDirectory) {
			if name != "-" {
				status = call.Fail("Warning: '%s' is a directory", name)
			}
			continue
		}
		if err != nil {
			status = call.FailFile(name, err)
			continue
		}
		if self.write(out, title, content) != nil {
			return 1
		}
	}
	return status
}

func fileKinds(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "biLhNs", long: map[string]string{"brief": "b", "mime": "i", "mime-type": "type", "dereference": "L"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) == 0 {
		return call.Fail("missing operand")
	}
	width := 0
	for _, name := range parsed.operands {
		width = max(width, len(name))
	}
	for _, name := range parsed.operands {
		kind, mime := call.fileKind(ctx, name, parsed.has("L"))
		if parsed.has("i", "type") {
			kind = mime
			if parsed.has("type") {
				kind, _, _ = strings.Cut(mime, ";")
			}
		}
		if parsed.has("b") {
			call.print("%s\n", kind)
		} else {
			call.print("%-*s %s\n", width+1, name+":", kind)
		}
	}
	return 0
}

// What a file is, by its first bytes.
func (self *Call) fileKind(ctx context.Context, name string, follow bool) (kind string, mime string) {
	ask := self.Files.Lstat
	if follow {
		ask = self.Files.Stat
	}
	info, err := ask(ctx, self.Path(name))
	switch {
	case err != nil:
		text := fmt.Sprintf("cannot open `%s' (%s)", name, errorText(err))
		return text, text
	case info.IsDir():
		return "directory", "inode/directory; charset=binary"
	case !info.Mode().IsRegular() && info.Mode().Type() != 0:
		if target, err := self.Files.Readlink(ctx, self.Path(name)); err == nil {
			return "symbolic link to " + target, "inode/symlink; charset=binary"
		}
		return "character special", "inode/chardevice; charset=binary"
	case info.Size() == 0:
		return "empty", "inode/x-empty; charset=binary"
	}
	reader, err := self.openInput(ctx, name)
	if err != nil {
		return "cannot open", "cannot open"
	}
	defer reader.Close()
	head := make([]byte, self.Settings.CopyByteCount)
	count, _ := io.ReadFull(reader, head)
	head = head[:count]
	for _, one := range []struct{ mark, kind, mime string }{
		{"\x89PNG\r\n\x1a\n", "PNG image data", "image/png"}, {"\xff\xd8\xff", "JPEG image data", "image/jpeg"}, {"GIF8", "GIF image data", "image/gif"}, {"%PDF-", "PDF document", "application/pdf"},
		{"PK\x03\x04", "Zip archive data", "application/zip"}, {"\x1f\x8b", "gzip compressed data", "application/gzip"}, {"\x7fELF", "ELF", "application/x-executable"}, {"BZh", "bzip2 compressed data", "application/x-bzip2"},
		{"\xfd7zXZ\x00", "XZ compressed data", "application/x-xz"}, {"\x28\xb5\x2f\xfd", "Zstandard compressed data", "application/zstd"}, {"SQLite format 3\x00", "SQLite 3.x database", "application/vnd.sqlite3"},
		{"\x00asm", "WebAssembly (wasm) binary module", "application/wasm"}, {"\xcf\xfa\xed\xfe", "Mach-O 64-bit", "application/x-mach-binary"}, {"RIFF", "RIFF (little-endian) data", "application/octet-stream"},
	} {
		if bytes.HasPrefix(head, []byte(one.mark)) {
			return one.kind, one.mime + "; charset=binary"
		}
	}
	if 262 < len(head) && string(head[257:262]) == "ustar" {
		return "POSIX tar archive", "application/x-tar; charset=binary"
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return "data", "application/octet-stream; charset=binary"
	}
	charset, words := "us-ascii", "ASCII text"
	if bytes.ContainsFunc(head, func(c rune) bool { return 0x7f < c }) {
		charset, words = "utf-8", "Unicode text, UTF-8 text"
		if !validUtf8(head) {
			charset, words = "iso-8859-1", "ISO-8859 text"
		}
	}
	text, mime := string(head), "text/plain"
	first, _, _ := strings.Cut(text, "\n")
	switch {
	case strings.HasPrefix(first, "#!"):
		program := strings.Fields(strings.TrimPrefix(first, "#!") + " sh")
		words = baseName(program[0]) + " script, " + words + " executable"
		if strings.HasSuffix(program[0], "sh") {
			mime = "text/x-shellscript"
		}
	case strings.HasPrefix(strings.TrimSpace(text), "{") || strings.HasPrefix(strings.TrimSpace(text), "["):
		if count < len(head) || validJson(head) {
			words, mime = "JSON text data", "application/json"
		}
	case strings.HasPrefix(strings.ToLower(strings.TrimSpace(text)), "<!doctype html") || strings.HasPrefix(strings.ToLower(strings.TrimSpace(text)), "<html"):
		words, mime = "HTML document, "+words, "text/html"
	}
	if strings.Contains(text, "\r\n") {
		words += ", with CRLF line terminators"
	} else if !strings.Contains(text, "\n") && words != "JSON text data" {
		words += ", with no line terminators"
	}
	return words, mime + "; charset=" + charset
}

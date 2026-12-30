package bash

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Commands for the bytes of a file: sums, encodings and dumps.
var sumCommands = map[string]Command{
	"md5sum":    sums("md5"),
	"sha1sum":   sums("sha1"),
	"sha224sum": sums("sha224"),
	"sha256sum": sums("sha256"),
	"sha384sum": sums("sha384"),
	"sha512sum": sums("sha512"),
	"b2sum":     sums("blake2b"),
	"shasum":    shasum,
	"cksum":     cksum,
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

package bash

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"strconv"
	"strings"
)

// Commands that compare files, and patch, which puts in what diff found.
var compareCommands = map[string]Command{
	"diff":  diff,
	"cmp":   compareBytes,
	"patch": patch,
}

// The text of one side of a comparison.
type compared struct {
	name    string
	content []byte
	lines   []string
	ended   bool
	info    fs.FileInfo
}

func (self *Call) compared(ctx context.Context, name string) (*compared, error) {
	one := &compared{name: name}
	if name != "-" {
		info, err := self.Files.Stat(ctx, self.Path(name))
		if err != nil && !strings.HasPrefix(name, deviceFolder+"/") {
			return nil, err
		}
		one.info = info
	}
	reader, err := self.openInput(ctx, name)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	if one.content, err = self.hold(reader); err != nil {
		return nil, err
	}
	lines, ended := splitLines(one.content, '\n')
	one.ended = ended
	for _, line := range lines {
		one.lines = append(one.lines, string(line))
	}
	return one, nil
}

// A count of bytes with a unit after it, as cmp takes it: from 0x in base 16, and from 0 in base 8.
func comparedByteCount(text string) (int64, bool) {
	digits := text[:len(text)-len(strings.TrimLeft(text, "0123456789"))]
	if strings.HasPrefix(text, "0x") {
		digits = text[:2+len(text[2:])-len(strings.TrimLeft(text[2:], "0123456789abcdefABCDEF"))]
	}
	value, err := strconv.ParseInt(digits, 0, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return 0, false
	}
	unit := text[len(digits):]
	if unit == "" {
		return value, true
	}
	power := strings.IndexByte("kMGTPE", unit[0]) + 1
	if unit[0] == 'K' {
		power = 1
	}
	base := int64(1024)
	switch unit[1:] {
	case "", "iB":
	case "B":
		base = 1000
	default:
		return 0, false
	}
	if power == 0 {
		return 0, false
	}
	for range power {
		if math.MaxInt64/base < value {
			value = math.MaxInt64
			break
		}
		value *= base
	}
	return value, true
}

// A byte as cmp -b shows it.
func visibleByte(c byte) string {
	text := ""
	if 0x80 <= c {
		text, c = "M-", c-0x80
	}
	switch {
	case c < ' ':
		return text + "^" + string(rune(c+'@'))
	case c == 0x7f:
		return text + "^?"
	}
	return text + string(rune(c))
}

var compareOptions = optionSpec{usage: 2, short: "bci:ln:sv", long: map[string]string{"print-bytes": "b", "print-chars": "b", "ignore-initial=": "i", "verbose": "l", "bytes=": "n", "quiet": "s", "silent": "s",
	"version": "v", "help": "help"}}

func compareBytes(ctx context.Context, call *Call) int {
	usage := func(format string, values ...any) int {
		call.Fail(format, values...)
		call.Fail("Try '%s --help' for more information.", call.Name)
		return 2
	}
	parsed, err := parseOptions(call.Args, compareOptions)
	if err != nil {
		return usage("%s", err)
	}
	if parsed.has("help", "v") {
		return call.about(parsed, compareOptions, "Usage: cmp [OPTION]... FILE1 [FILE2 [SKIP1 [SKIP2]]]\nCompare two files byte by byte.", "diffutils 3.10")
	}
	names := parsed.operands
	skips, most := [2]int64{}, int64(-1)
	skip := func(side int, text string) bool {
		value, ok := comparedByteCount(text)
		skips[side] = max(skips[side], value)
		return ok
	}
	for _, given := range parsed.given {
		switch given.name {
		case "i":
			first, second, both := strings.Cut(given.value, ":")
			if !both {
				second = first
			}
			for side, text := range []string{first, second} {
				if !skip(side, text) {
					return usage("invalid --ignore-initial value '%s'", text)
				}
			}
		case "n":
			value, ok := comparedByteCount(given.value)
			if !ok {
				return usage("invalid --bytes value '%s'", given.value)
			}
			if most < 0 || value < most {
				most = value
			}
		}
	}
	shows, lists, silent := parsed.has("b", "c"), parsed.has("l"), parsed.has("s")
	if lists && silent {
		return usage("options -l and -s are incompatible")
	}
	switch {
	case len(names) == 0:
		return usage("missing operand after '%s'", call.Name)
	case 4 < len(names):
		return usage("extra operand '%s'", names[4])
	case len(names) == 1:
		names = append(names, "-")
	}
	for side, text := range names[2:] {
		if !skip(side, text) {
			return usage("invalid --ignore-initial value '%s'", text)
		}
	}
	names = names[:2]
	if names[0] == "-" && names[1] == "-" || names[0] != "-" && names[1] != "-" && skips[0] == skips[1] && call.isOneFile(ctx, names[0], names[1]) {
		return 0
	}
	readers, sizes := [2]*bufio.Reader{}, [2]int64{math.MaxInt64, math.MaxInt64}
	for i, name := range names {
		reader, err := call.openInput(ctx, name)
		if err != nil {
			// a folder opens, and can't be read
			if !silent || err == ErrIsDirectory {
				call.Fail("%s: %s", name, errorText(err))
			}
			return 2
		}
		defer reader.Close()
		readers[i] = bufio.NewReaderSize(reader, call.Settings.CopyByteCount)
		if info, err := call.Files.Stat(ctx, call.Path(name)); name != "-" && err == nil && info.Mode().IsRegular() {
			sizes[i] = max(0, info.Size()-skips[i])
		}
		if _, err := io.CopyN(io.Discard, readers[i], skips[i]); err != nil && err != io.EOF {
			call.Fail("%s: %s", name, errorText(err))
			return 2
		}
	}
	// places are as wide as the last one can be
	width := len(strconv.FormatInt(min(sizes[0], sizes[1]), 10))
	if 0 <= most {
		width = min(width, len(strconv.FormatInt(most, 10)))
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	line, status, last := 1, 0, byte(0)
	for at := int64(1); at <= most || most < 0; at++ {
		if at%(1024*1024) == 0 && ctx.Err() != nil {
			return 2
		}
		x, errX := readers[0].ReadByte()
		y, errY := readers[1].ReadByte()
		if errX != nil || errY != nil {
			if errX == io.EOF && errY == io.EOF {
				return status
			}
			for i, err := range []error{errX, errY} {
				if err != nil && err != io.EOF {
					out.Flush()
					call.Fail("%s: %s", names[i], errorText(err))
					return 2
				}
			}
			if !silent {
				out.Flush()
				name := names[0]
				if errX == nil {
					name = names[1]
				}
				switch {
				case at == 1:
					call.Fail("EOF on %s which is empty", name)
				case lists:
					call.Fail("EOF on %s after byte %d", name, at-1)
				case last == '\n':
					call.Fail("EOF on %s after byte %d, line %d", name, at-1, line-1)
				default:
					call.Fail("EOF on %s after byte %d, in line %d", name, at-1, line)
				}
			}
			return 1
		}
		if x != y {
			status = 1
			switch {
			case silent:
				return 1
			case lists && shows:
				fmt.Fprintf(out, "%*d %3o %-4s %3o %s\n", width, at, x, visibleByte(x), y, visibleByte(y))
			case lists:
				fmt.Fprintf(out, "%*d %3o %3o\n", width, at, x, y)
			case shows:
				fmt.Fprintf(out, "%s %s differ: byte %d, line %d is %3o %s %3o %s\n", names[0], names[1], at, line, x, visibleByte(x), y, visibleByte(y))
				return 1
			default:
				fmt.Fprintf(out, "%s %s differ: char %d, line %d\n", names[0], names[1], at, line)
				return 1
			}
		}
		if last = x; x == '\n' {
			line += 1
		}
	}
	return status
}

// Whether two names lead to one file that is there.
func (self *Call) isOneFile(ctx context.Context, x string, y string) bool {
	info, err := self.Files.Stat(ctx, self.Path(x))
	if err != nil || !(info.Mode().IsRegular() || info.IsDir()) {
		return false
	}
	return self.realName(ctx, x) == self.realName(ctx, y) && self.folderError(ctx, x) == ErrIsDirectory
}

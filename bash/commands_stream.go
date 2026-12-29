package bash

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
)

// Commands that pass an input through: cat, head, tail, tac, rev, nl, wc and tee.
var streamCommands = map[string]Command{
	"cat":  cat,
	"head": func(ctx context.Context, call *Call) int { return headOrTail(ctx, call, false) },
	"tail": func(ctx context.Context, call *Call) int { return headOrTail(ctx, call, true) },
	"tac":  tac,
	"rev":  rev,
	"nl":   nl,
	"wc":   wc,
	"tee":  tee,
}

func cat(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "AbeEnstTuv", long: map[string]string{
		"show-all": "A", "number-nonblank": "b", "show-ends": "E", "number": "n", "squeeze-blank": "s", "show-tabs": "T", "show-nonprinting": "v"}})
	if parsed == nil {
		return status
	}
	showEnds, showTabs := parsed.has("A", "e", "E"), parsed.has("A", "t", "T")
	showControls := parsed.has("A", "e", "t", "v")
	numberFilled, squeeze := parsed.has("b"), parsed.has("s")
	number := parsed.has("n") || numberFilled
	if !showEnds && !showTabs && !showControls && !number && !squeeze {
		return call.eachInput(ctx, parsed.operands, func(name string, reader io.Reader) error {
			if call.isOutput(ctx, name) {
				return errOutputInput
			}
			_, err := io.CopyBuffer(struct{ io.Writer }{call.Stdout}, struct{ io.Reader }{reader}, make([]byte, call.Settings.CopyByteCount))
			return err
		})
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	// a file's last line without an end goes on in the next file's first
	count, blank, begun := 0, 0, false
	return call.eachInput(ctx, parsed.operands, func(name string, reader io.Reader) error {
		if call.isOutput(ctx, name) {
			return errOutputInput
		}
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
			out.Write(visible(line, showControls, showTabs))
			begun = !ended
			if ended {
				if showEnds {
					out.WriteByte('$')
				}
				out.WriteByte('\n')
			}
			return out.Flush()
		})
	})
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

// A count as head and tail take one: a sign, digits and a multiplier.
func parseCount(text string) (sign byte, count int64, err error) {
	digits := text
	if digits != "" && (digits[0] == '-' || digits[0] == '+') {
		sign, digits = digits[0], digits[1:]
	}
	count, err = parseSize(digits)
	return sign, count, err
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

const defaultLineCount = "10"

func headOrTail(ctx context.Context, call *Call, last bool) int {
	long := map[string]string{"bytes=": "c", "lines=": "n", "quiet": "q", "silent": "q", "verbose": "v", "zero-terminated": "z"}
	spec := optionSpec{short: "c:n:qvz", long: long, number: "n"}
	if last {
		long["follow?"], long["retry"], long["pid="], long["sleep-interval="] = "f", "F", "", ""
		spec.short += "fF"
		if 0 < len(call.Args) && 1 < len(call.Args[0]) && call.Args[0][0] == '+' && isDigits(call.Args[0][1:]) {
			call.Args = append([]string{"-n", call.Args[0]}, call.Args[1:]...)
		}
	}
	parsed, status := call.options(spec)
	if parsed == nil {
		return status
	}
	if parsed.has("f", "F") {
		return call.Fail("a file can't be followed here, since the script would never end")
	}
	unit, end := parsed.last("c", "n"), byte('\n')
	if unit == "" {
		unit = "n"
	}
	if parsed.has("z") {
		end = 0
	}
	text := parsed.value(unit, defaultLineCount)
	sign, count, err := parseCount(text)
	if err != nil {
		what := "lines"
		if unit == "c" {
			what = "bytes"
		}
		return call.Fail("invalid number of %s: '%s'", what, strings.TrimLeft(text, "+-"))
	}
	titles := 1 < len(parsed.operands)
	if at := parsed.last("q", "v"); at != "" {
		titles = at == "v"
	}
	first := true
	out := bufio.NewWriterSize(call.Stdout, call.Settings.CopyByteCount)
	defer out.Flush()
	return call.eachInput(ctx, parsed.operands, func(name string, reader io.Reader) error {
		if titles {
			title := name
			if name == "-" {
				title = "standard input"
			}
			if !first {
				out.WriteByte('\n')
			}
			fmt.Fprintf(out, "==> %s <==\n", title)
		}
		first = false
		var err error
		switch {
		case !last && sign != '-':
			err = copyFirst(call, out, reader, unit == "c", count, end)
		case !last:
			err = copyLast(call, out, reader, unit == "c", count, end, true)
		case sign == '+':
			err = copyFrom(call, out, reader, unit == "c", count, end)
		default:
			err = copyLast(call, out, reader, unit == "c", count, end, false)
		}
		return errors.Join(err, out.Flush())
	})
}

func copyFirst(call *Call, out *bufio.Writer, reader io.Reader, bytesUnit bool, count int64, end byte) error {
	if bytesUnit {
		_, err := io.CopyN(out, reader, count)
		if err == io.EOF {
			return nil
		}
		return err
	}
	if count == 0 {
		return nil
	}
	errEnough := io.EOF
	err := call.lines(reader, end).each(func(line []byte, ended bool) error {
		out.Write(line)
		if ended {
			out.WriteByte(end)
		}
		if count -= 1; count == 0 {
			return errEnough
		}
		return nil
	})
	if err == errEnough {
		return nil
	}
	return err
}

// From the count-th on, the first being 1.
func copyFrom(call *Call, out *bufio.Writer, reader io.Reader, bytesUnit bool, count int64, end byte) error {
	if bytesUnit {
		if _, err := io.CopyN(io.Discard, reader, max(0, count-1)); err != nil && err != io.EOF {
			return err
		}
		_, err := io.Copy(out, reader)
		return err
	}
	number := int64(0)
	return call.lines(reader, end).each(func(line []byte, ended bool) error {
		if number += 1; number < count {
			return nil
		}
		out.Write(line)
		if ended {
			out.WriteByte(end)
		}
		return nil
	})
}

// The last count, or with but all before them.
func copyLast(call *Call, out *bufio.Writer, reader io.Reader, bytesUnit bool, count int64, end byte, but bool) error {
	if bytesUnit {
		content, err := call.hold(reader)
		if err != nil {
			return err
		}
		at := max(0, int64(len(content))-count)
		if but {
			_, err = out.Write(content[:at])
		} else {
			_, err = out.Write(content[at:])
		}
		return err
	}
	type kept struct {
		line  []byte
		ended bool
	}
	held, heldByteCount := []kept{}, int64(0)
	write := func(one kept) {
		out.Write(one.line)
		if one.ended {
			out.WriteByte(end)
		}
	}
	err := call.lines(reader, end).each(func(line []byte, ended bool) error {
		held = append(held, kept{line: line, ended: ended})
		heldByteCount += int64(len(line)) + 1
		if count < int64(len(held)) {
			if but {
				write(held[0])
			}
			heldByteCount -= int64(len(held[0].line)) + 1
			held = held[1:]
		}
		if call.Settings.HoldByteCount < heldByteCount {
			return errHoldLimit
		}
		return nil
	})
	if err != nil {
		return err
	}
	if !but {
		for _, one := range held {
			write(one)
		}
	}
	return nil
}

func tac(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "s:b", long: map[string]string{"separator=": "s", "before": "b", "regex": ""}})
	if parsed == nil {
		return status
	}
	separator := parsed.value("s", "\n")
	if separator == "" {
		separator = "\x00"
	}
	return call.eachInput(ctx, parsed.operands, func(_ string, reader io.Reader) error {
		content, err := call.hold(reader)
		if err != nil {
			return err
		}
		var parts [][]byte
		if parsed.has("b") {
			for rest := content; 0 < len(rest); {
				at := bytes.LastIndex(rest, []byte(separator))
				parts = append(parts, rest[max(0, at):])
				rest = rest[:max(0, at)]
			}
		} else {
			parts = bytes.SplitAfter(content, []byte(separator))
			if len(parts[len(parts)-1]) == 0 {
				parts = parts[:len(parts)-1]
			}
			slices.Reverse(parts)
		}
		_, err = call.Stdout.Write(bytes.Join(parts, nil))
		return err
	})
}

func rev(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{})
	if parsed == nil {
		return status
	}
	return call.eachInput(ctx, parsed.operands, func(_ string, reader io.Reader) error {
		return call.lines(reader, '\n').each(func(line []byte, ended bool) error {
			turned := []rune(string(line))
			slices.Reverse(turned)
			text := string(turned)
			if ended {
				text += "\n"
			}
			_, err := io.WriteString(call.Stdout, text)
			return err
		})
	})
}

func nl(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "b:i:n:s:v:w:pl:h:f:d:", long: map[string]string{"body-numbering=": "b", "line-increment=": "i",
		"number-format=": "n", "number-separator=": "s", "starting-line-number=": "v", "number-width=": "w", "no-renumber": "p", "join-blank-lines=": "l",
		"header-numbering=": "h", "footer-numbering=": "f", "section-delimiter=": "d"}})
	if parsed == nil {
		return status
	}
	style := parsed.value("b", "t")
	if style != "a" && style != "t" && style != "n" {
		return call.Fail("invalid body numbering style: '%s'", style)
	}
	numbers := map[string]int{"v": 1, "i": 1, "w": 6, "l": 1}
	for name, otherwise := range numbers {
		value, err := strconv.Atoi(parsed.value(name, strconv.Itoa(otherwise)))
		if err != nil {
			return call.Fail("invalid number: '%s'", parsed.value(name, ""))
		}
		numbers[name] = value
	}
	format := map[string]string{"ln": "%-*d", "rn": "%*d", "rz": "%0*d"}[parsed.value("n", "rn")]
	if format == "" {
		return call.Fail("invalid line numbering format: '%s'", parsed.value("n", ""))
	}
	separator, number, blank := parsed.value("s", "\t"), numbers["v"], 0
	return call.eachInput(ctx, parsed.operands, func(_ string, reader io.Reader) error {
		return call.lines(reader, '\n').each(func(line []byte, ended bool) error {
			counts := style == "a" || style == "t" && 0 < len(line)
			if len(line) == 0 && style == "a" {
				blank += 1
				counts = blank%max(1, numbers["l"]) == 0
			} else {
				blank = 0
			}
			prefix := strings.Repeat(" ", numbers["w"]+len(separator))
			if counts {
				prefix = fmt.Sprintf(format, numbers["w"], number) + separator
				number += numbers["i"]
			}
			_, err := fmt.Fprintf(call.Stdout, "%s%s\n", prefix, line)
			return err
		})
	})
}

func wc(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "clmwL", long: map[string]string{"bytes": "c", "lines": "l", "chars": "m", "words": "w",
		"max-line-length": "L", "files0-from=": "", "total=": "total"}})
	if parsed == nil {
		return status
	}
	order := []string{"l", "w", "m", "c", "L"}
	shown := slices.DeleteFunc(slices.Clone(order), func(name string) bool { return !parsed.has(name) })
	if len(shown) == 0 {
		shown = []string{"l", "w", "c"}
	}
	type counted struct {
		name   string
		counts map[string]int64
	}
	rows, total := []counted{}, counted{name: "total", counts: map[string]int64{}}
	// GNU's width is that of the files' sizes together, 7 where one is no plain file, and 1 for one count of one file
	width, sizes := 1, int64(0)
	for _, name := range parsed.operands {
		info, err := call.Files.Stat(ctx, call.Path(name))
		if name == "-" || err == nil && !info.Mode().IsRegular() {
			width = 7
		} else if err == nil {
			sizes += info.Size()
		}
	}
	if len(parsed.operands) == 0 {
		width = 7
	}
	width = max(width, len(strconv.FormatInt(sizes, 10)))
	if len(parsed.operands) <= 1 && len(shown) == 1 {
		width = 1
	}
	status = call.eachInput(ctx, parsed.operands, func(name string, reader io.Reader) error {
		row := counted{name: name, counts: map[string]int64{}}
		if len(parsed.operands) == 0 {
			row.name = ""
		}
		err := countInput(reader, row.counts, make([]byte, call.Settings.CopyByteCount))
		if err != nil && !errors.Is(err, ErrIsDirectory) {
			return err
		}
		for _, unit := range order {
			if unit == "L" {
				total.counts[unit] = max(total.counts[unit], row.counts[unit])
			} else {
				total.counts[unit] += row.counts[unit]
			}
		}
		rows = append(rows, row)
		return err
	})
	if 1 < len(parsed.operands) {
		rows = append(rows, total)
	}
	for _, row := range rows {
		fields := []string{}
		for _, unit := range shown {
			fields = append(fields, fmt.Sprintf("%*d", width, row.counts[unit]))
		}
		line := strings.Join(fields, " ")
		if row.name != "" {
			line += " " + row.name
		}
		if call.print("%s\n", line) != 0 {
			return 1
		}
	}
	return status
}

func countInput(reader io.Reader, counts map[string]int64, buffer []byte) error {
	inWord, column := false, int64(0)
	var lines, words, chars, all, longest int64
	defer func() {
		counts["l"], counts["w"], counts["m"], counts["c"], counts["L"] = lines, words, chars, all, max(longest, column)
	}()
	for {
		count, err := reader.Read(buffer)
		all += int64(count)
		for _, c := range buffer[:count] {
			// a character begins at every byte that doesn't go on one of UTF-8's
			if c&0xc0 != 0x80 {
				chars += 1
			}
			switch c {
			case '\n':
				lines += 1
				longest, column = max(longest, column), 0
			case '\t':
				column += 8 - column%8
			case '\r', '\f':
				longest, column = max(longest, column), 0
			default:
				if 0x20 <= c && c != 0x7f && c&0xc0 != 0x80 {
					column += 1
				}
			}
			space := c == ' ' || '\t' <= c && c <= '\r'
			if !space && !inWord {
				words += 1
			}
			inWord = !space
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func tee(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "aip", long: map[string]string{"append": "a", "ignore-interrupts": "i", "output-error?": "p"}})
	if parsed == nil {
		return status
	}
	flag := writeNew
	if parsed.has("a") {
		flag = writeAppend
	}
	type target struct {
		name string
		file File
	}
	targets := []target{}
	for _, name := range parsed.operands {
		file, err := call.openStream(ctx, name, flag)
		if err != nil {
			status = call.FailFile(name, err)
			continue
		}
		targets = append(targets, target{name: name, file: file})
	}
	buffer := make([]byte, call.Settings.CopyByteCount)
	for {
		count, err := call.Stdin.Read(buffer)
		if 0 < count {
			if _, err := call.Stdout.Write(buffer[:count]); err != nil && !isPipeClosed(err) {
				status = 1
			}
			targets = slices.DeleteFunc(targets, func(one target) bool {
				_, err := one.file.Write(buffer[:count])
				if err != nil {
					status = call.FailFile(one.name, err)
					_ = one.file.Close()
				}
				return err != nil
			})
		}
		if err != nil {
			if err != io.EOF && !errors.Is(err, fs.ErrClosed) {
				status = call.Fail("read error: %s", errorText(err))
			}
			break
		}
	}
	for _, one := range targets {
		if err := one.file.Close(); err != nil {
			status = call.FailFile(one.name, err)
		}
	}
	return status
}

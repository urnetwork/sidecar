package bash

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
)

// Commands that lay text out, put it in another order or cut it into files: column, fmt, pr, shuf, tsort, ptx, split,
// csplit, dd, install, shred and df.
var layoutCommands = map[string]Command{
	"column":  column,
	"fmt":     refill,
	"pr":      pages,
	"shuf":    shuffle,
	"tsort":   topologicalSort,
	"split":   split,
	"csplit":  contextSplit,
	"dd":      copyBlocks,
	"install": install,
	"df":      freeSpace,
	"shred": func(ctx context.Context, call *Call) int {
		return call.Fail("overwriting doesn't erase these files, whose history is kept; ur evs erase does")
	},
	"ptx": func(ctx context.Context, call *Call) int { return call.Fail("isn't supported here") },
}

// Every line of the inputs, held.
func (self *Call) allLines(ctx context.Context, names []string, end byte) ([]string, int) {
	lines, held := []string{}, int64(0)
	status := self.eachInput(ctx, names, func(_ string, reader io.Reader) error {
		return self.lines(reader, end).each(func(line []byte, _ bool) error {
			if held += int64(len(line)) + 1; self.Settings.HoldByteCount < held {
				return errHoldLimit
			}
			lines = append(lines, string(line))
			return nil
		})
	})
	return lines, status
}

func column(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "c:es:to:xN:R:", long: map[string]string{"table": "t", "separator=": "s", "output-separator=": "o", "output-width=": "c", "fillrows": "x",
		"keep-empty-lines": "L", "table-columns=": "N", "table-right=": "R", "table-empty-lines": "L", "json": ""}})
	if parsed == nil {
		return status
	}
	lines, status := call.allLines(ctx, parsed.operands, '\n')
	if !parsed.has("L") {
		lines = slices.DeleteFunc(lines, func(line string) bool { return strings.TrimSpace(line) == "" })
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	length := func(text string) int { return len([]rune(text)) }
	if parsed.has("t") {
		rows, widths := [][]string{}, []int{}
		if parsed.has("N") {
			rows = append(rows, strings.Split(parsed.value("N", ""), ","))
		}
		for _, line := range lines {
			if set := parsed.value("s", ""); parsed.has("s") {
				fields, from := []string{}, 0
				for at := 0; at <= len(line); at++ {
					if at == len(line) || strings.IndexByte(set, line[at]) >= 0 {
						fields = append(fields, line[from:at])
						from = at + 1
					}
				}
				rows = append(rows, fields)
			} else {
				rows = append(rows, strings.Fields(line))
			}
		}
		for _, row := range rows {
			for i, field := range row {
				if len(widths) <= i {
					widths = append(widths, 0)
				}
				widths[i] = max(widths[i], length(field))
			}
		}
		right := strings.Split(parsed.value("R", ""), ",")
		between := parsed.value("o", "  ")
		for _, row := range rows {
			text := strings.Builder{}
			for i := range widths {
				field := ""
				if i < len(row) {
					field = row[i]
				}
				gap := strings.Repeat(" ", widths[i]-length(field))
				switch {
				case slices.Contains(right, strconv.Itoa(i+1)):
					text.WriteString(gap + field)
				case i+1 < len(widths):
					text.WriteString(field + gap)
				default:
					text.WriteString(field)
				}
				if i+1 < len(widths) {
					text.WriteString(between)
				}
			}
			out.WriteString(text.String() + "\n")
		}
		return status
	}
	width, err := strconv.Atoi(parsed.value("c", "80"))
	if err != nil || width < 1 {
		return call.Fail("invalid columns argument: '%s'", parsed.value("c", ""))
	}
	widest := 0
	for _, line := range lines {
		widest = max(widest, length(line))
	}
	// columns are whole tab stops wide
	step := (widest + 8) / 8 * 8
	count := max(1, width/step)
	if width <= widest {
		count = 1
	}
	rowCount := (len(lines) + count - 1) / count
	for row := range rowCount {
		for col := range count {
			at := col*rowCount + row
			if parsed.has("x") {
				at = row*count + col
			}
			if len(lines) <= at {
				break
			}
			out.WriteString(lines[at])
			next := (col+1)*rowCount + row
			if parsed.has("x") {
				next = at + 1
			}
			if col+1 < count && next < len(lines) {
				for filled := length(lines[at]); filled < step; filled = (filled + 8) / 8 * 8 {
					out.WriteByte('\t')
				}
			}
		}
		out.WriteByte('\n')
	}
	return status
}

func refill(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "cg:p:stuw:", number: "w", long: map[string]string{"crown-margin": "c", "goal=": "g", "prefix=": "p", "split-only": "s", "tagged-paragraph": "t",
		"uniform-spacing": "u", "width=": "w"}})
	if parsed == nil {
		return status
	}
	width, err := strconv.Atoi(parsed.value("w", "75"))
	if err != nil || width < 1 {
		return call.Fail("invalid width: '%s'", parsed.value("w", ""))
	}
	goal := width * 187 / 200
	if parsed.has("g") {
		if goal, err = strconv.Atoi(parsed.value("g", "")); err != nil {
			return call.Fail("invalid width: '%s'", parsed.value("g", ""))
		}
	}
	lines, status := call.allLines(ctx, parsed.operands, '\n')
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	indentOf := func(line string) string { return line[:len(line)-len(strings.TrimLeft(line, " \t"))] }
	for at := 0; at < len(lines); {
		if strings.TrimSpace(lines[at]) == "" {
			out.WriteByte('\n')
			at += 1
			continue
		}
		indent, words := indentOf(lines[at]), []string{}
		for end := at; ; end++ {
			if end == len(lines) || strings.TrimSpace(lines[end]) == "" || indentOf(lines[end]) != indent || parsed.has("s") && at < end {
				at = end
				break
			}
			words = append(words, strings.Fields(lines[end])...)
		}
		for _, row := range fillLines(words, width-len(indent), goal-len(indent)) {
			out.WriteString(indent + strings.Join(row, " ") + "\n")
		}
	}
	return status
}

// Breaks a paragraph so that its lines are near the goal, by the least sum of squares over all lines but the last.
func fillLines(words []string, width int, goal int) [][]string {
	const far = 1 << 60
	costs, nexts := make([]int, len(words)+1), make([]int, len(words)+1)
	for from := len(words) - 1; 0 <= from; from-- {
		costs[from] = far
		length := -1
		for to := from; to < len(words); to++ {
			length += 1 + len([]rune(words[to]))
			if width < length && from < to {
				break
			}
			cost := costs[to+1]
			if to+1 < len(words) {
				short := goal - length
				cost += short * short * 100
				if word := words[to]; strings.HasSuffix(word, ".") || strings.HasSuffix(word, "?") || strings.HasSuffix(word, "!") {
					cost -= 2500
				}
				// a line far longer or shorter than the one after it looks ragged
				next := -1
				for _, word := range words[to+1 : nexts[to+1]] {
					next += 1 + len([]rune(word))
				}
				if nexts[to+1] < len(words) {
					cost += (length - next) * (length - next) * 50
				}
			}
			if cost < costs[from] {
				costs[from], nexts[from] = cost, to+1
			}
		}
	}
	lines := [][]string{}
	for from := 0; from < len(words); from = nexts[from] {
		lines = append(lines, words[from:nexts[from]])
	}
	return lines
}

func pages(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "adfFh:l:mn::o:rs::tTw:W:", number: "columns", long: map[string]string{"columns=": "columns", "header=": "h", "length=": "l", "merge": "m",
		"number-lines?": "n", "indent=": "o", "separator?": "s", "omit-header": "t", "omit-pagination": "T", "width=": "w", "across": "a", "double-space": "d"}})
	if parsed == nil {
		return status
	}
	width, widthErr := strconv.Atoi(parsed.value("w", "72"))
	length, lengthErr := strconv.Atoi(parsed.value("l", "66"))
	count, countErr := strconv.Atoi(parsed.value("columns", "1"))
	margin, marginErr := strconv.Atoi(parsed.value("o", "0"))
	if err := errors.Join(widthErr, lengthErr, countErr, marginErr); err != nil || width < 1 || length < 1 || count < 1 {
		return call.Fail("invalid number")
	}
	out := bufio.NewWriter(call.Stdout)
	defer out.Flush()
	names, sources := parsed.operands, [][]string{}
	if len(names) == 0 {
		names = []string{"-"}
	}
	for _, name := range names {
		lines, oneStatus := call.allLines(ctx, []string{name}, '\n')
		status = max(status, oneStatus)
		if parsed.has("n") {
			for i, line := range lines {
				lines[i] = fmt.Sprintf("%5d\t%s", i+1, line)
			}
		}
		if parsed.has("d") {
			spaced := []string{}
			for _, line := range lines {
				spaced = append(spaced, line, "")
			}
			lines = spaced
		}
		sources = append(sources, lines)
	}
	columnWidth := (width - (max(count, len(sources)) - 1)) / max(count, len(sources))
	cell := func(text string, last bool) string {
		if parsed.has("s") {
			if last {
				return text
			}
			return text + cmp.Or(parsed.value("s", ""), "\t")
		}
		runes := []rune(text)
		runes = runes[:min(len(runes), columnWidth)]
		if last {
			return string(runes)
		}
		return string(runes) + tabbedGap(len(runes), columnWidth+1)
	}
	margined := strings.Repeat(" ", margin)
	write := func(name string, rows []string) {
		if parsed.has("t", "T") || length <= 10 {
			for _, row := range rows {
				out.WriteString(margined + row + "\n")
			}
			return
		}
		at := call.now()
		if info, err := call.Files.Stat(ctx, call.Path(name)); name != "-" && err == nil {
			at = info.ModTime()
		}
		title := name
		if name == "-" {
			title = ""
		}
		title = parsed.value("h", title)
		body := length - 10
		for page := 0; page*body < len(rows) || page == 0 && 0 < len(rows); page++ {
			date, number := at.In(call.zone()).Format("2006-01-02 15:04"), fmt.Sprintf("Page %d", page+1)
			gap := max(2, width-len(date)-len(title)-len(number))
			fmt.Fprintf(out, "\n\n%s%s%s%s%s\n\n\n", date, strings.Repeat(" ", gap/2), title, strings.Repeat(" ", gap-gap/2), number)
			for i := range body {
				if at := page*body + i; at < len(rows) {
					out.WriteString(margined + rows[at])
				}
				out.WriteByte('\n')
			}
			out.WriteString("\n\n\n\n\n")
		}
	}
	if parsed.has("m") {
		rows, longest := []string{}, 0
		for _, lines := range sources {
			longest = max(longest, len(lines))
		}
		for i := range longest {
			row := ""
			for side, lines := range sources {
				text := ""
				if i < len(lines) {
					text = lines[i]
				}
				row += cell(text, side+1 == len(sources))
			}
			rows = append(rows, row)
		}
		write("-", rows)
		return status
	}
	for side, lines := range sources {
		rows := lines
		if 1 < count {
			rows = []string{}
			body := len(lines)
			if !parsed.has("t", "T") {
				body = (length - 10) * count
			}
			for from := 0; from < len(lines); from += body {
				part := lines[from:min(from+body, len(lines))]
				height := (len(part) + count - 1) / count
				for i := range height {
					row := ""
					for col := range count {
						// the first columns take a line more where they don't come out even
						each, more := len(part)/count, len(part)%count
						at, size := col*each+min(col, more)+i, each
						if col < more {
							size += 1
						}
						if parsed.has("a") {
							at, size = i*count+col, height
						}
						if i < size && at < len(part) {
							row += cell(part[at], col+1 == count)
						}
					}
					rows = append(rows, strings.TrimRight(row, " \t"))
				}
			}
		}
		write(names[side], rows)
	}
	return status
}

// From one column to another in tabs and then spaces, as pr writes a gap.
func tabbedGap(from int, to int) string {
	out := strings.Builder{}
	for next := (from + 8) / 8 * 8; next <= to; next += 8 {
		out.WriteByte('\t')
		from = next
	}
	out.WriteString(strings.Repeat(" ", to-from))
	return out.String()
}

func shuffle(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "ei:n:o:rz", long: map[string]string{"echo": "e", "input-range=": "i", "head-count=": "n", "output=": "o", "repeat": "r", "zero-terminated": "z", "random-source=": "source"}})
	if parsed == nil {
		return status
	}
	end := byte('\n')
	if parsed.has("z") {
		end = 0
	}
	lines := []string{}
	switch {
	case parsed.has("e"):
		lines = parsed.operands
	case parsed.has("i"):
		first, last, ok := strings.Cut(parsed.value("i", ""), "-")
		from, fromErr := strconv.Atoi(first)
		to, toErr := strconv.Atoi(last)
		if !ok || fromErr != nil || toErr != nil || to < from || call.Settings.LineCount < to-from {
			return call.Fail("invalid input range: %s", quoteOperand(parsed.value("i", "")))
		}
		for i := from; i <= to; i++ {
			lines = append(lines, strconv.Itoa(i))
		}
	default:
		if lines, status = call.allLines(ctx, parsed.operands, end); status != 0 {
			return status
		}
	}
	lines = slices.Clone(lines)
	most := len(lines)
	if parsed.has("n") {
		count, err := strconv.Atoi(parsed.value("n", ""))
		if err != nil || count < 0 {
			return call.Fail("invalid line count: %s", quoteOperand(parsed.value("n", "")))
		}
		if most = min(most, count); parsed.has("r") {
			most = count
		}
	}
	if parsed.has("r") {
		if len(lines) == 0 {
			return call.Fail("no lines to repeat")
		}
		if !parsed.has("n") {
			return call.Fail("-r needs -n here, since it has no end without it")
		}
		drawn := []string{}
		for range min(most, call.Settings.LineCount) {
			drawn = append(drawn, lines[rand.IntN(len(lines))])
		}
		lines = drawn
	} else {
		rand.Shuffle(len(lines), func(i int, j int) { lines[i], lines[j] = lines[j], lines[i] })
	}
	out := strings.Builder{}
	for _, line := range lines[:most] {
		out.WriteString(line)
		out.WriteByte(end)
	}
	if parsed.has("o") {
		if err := call.writeFile(ctx, parsed.value("o", ""), []byte(out.String())); err != nil {
			return call.FailFile(parsed.value("o", ""), err)
		}
		return 0
	}
	call.print("%s", out.String())
	return 0
}

func topologicalSort(ctx context.Context, call *Call) int {
	lines, status := call.allLines(ctx, call.Args, '\n')
	words := strings.Fields(strings.Join(lines, " "))
	if len(words)%2 != 0 {
		return call.Fail("-: input contains an odd number of tokens")
	}
	names, beforeCounts, after := []string{}, map[string]int{}, map[string][]string{}
	add := func(name string) {
		if _, ok := beforeCounts[name]; !ok {
			beforeCounts[name] = 0
			names = append(names, name)
		}
	}
	for i := 0; i < len(words); i += 2 {
		add(words[i])
		add(words[i+1])
		if words[i] != words[i+1] {
			beforeCounts[words[i+1]] += 1
			after[words[i]] = append([]string{words[i+1]}, after[words[i]]...)
		}
	}
	slices.Sort(names)
	ready := []string{}
	for _, name := range names {
		if beforeCounts[name] == 0 {
			ready = append(ready, name)
		}
	}
	left := len(names)
	for 0 < left {
		if len(ready) == 0 {
			status = call.Fail("-: input contains a loop:")
			for _, name := range names {
				if 0 < beforeCounts[name] {
					call.Fail("%s", name)
					beforeCounts[name] = 0
					ready = append(ready, name)
					break
				}
			}
		}
		name := ready[0]
		ready = ready[1:]
		beforeCounts[name] = -1
		left -= 1
		call.print("%s\n", name)
		for _, next := range after[name] {
			if beforeCounts[next] -= 1; beforeCounts[next] == 0 {
				ready = append(ready, next)
			}
		}
	}
	return status
}

// The name of a split's part: letters, or digits.
func partName(prefix string, number int, digits int, base int, suffix string) (string, bool) {
	text := make([]byte, digits)
	for i := digits - 1; 0 <= i; i-- {
		value := number % base
		number /= base
		switch {
		case base == 26:
			text[i] = byte('a' + value)
		default:
			text[i] = "0123456789abcdef"[value]
		}
	}
	return prefix + string(text) + suffix, number == 0
}

func split(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "a:b:C:dl:n:xt:u", number: "l", long: map[string]string{"suffix-length=": "a", "additional-suffix=": "suffix", "bytes=": "b", "line-bytes=": "C",
		"numeric-suffixes?": "d", "hex-suffixes?": "x", "lines=": "l", "number=": "n", "verbose": "verbose", "filter=": ""}})
	if parsed == nil {
		return status
	}
	digits, err := strconv.Atoi(parsed.value("a", "2"))
	if err != nil || digits < 1 || 32 < digits {
		return call.Fail("invalid suffix length: %s", quoteOperand(parsed.value("a", "")))
	}
	base, first := 26, 0
	if form := parsed.last("d", "x"); form != "" {
		base = map[string]int{"d": 10, "x": 16}[form]
		first, _ = strconv.Atoi(parsed.value(form, ""))
	}
	input, prefix := "-", "x"
	if 0 < len(parsed.operands) {
		input = parsed.operands[0]
	}
	if 1 < len(parsed.operands) {
		prefix = parsed.operands[1]
	}
	reader, err := call.openInput(ctx, input)
	if err != nil {
		return call.Fail("cannot open %s for reading: %s", quoteOperand(input), errorText(err))
	}
	content, err := call.hold(reader)
	reader.Close()
	if err != nil {
		return call.FailFile(input, err)
	}
	parts := [][]byte{}
	switch parsed.last("b", "C", "l", "n") {
	case "b":
		size, err := parseSize(parsed.value("b", ""))
		if err != nil || size < 1 {
			return call.Fail("invalid number of bytes: %s", quoteOperand(parsed.value("b", "")))
		}
		for from := int64(0); from < int64(len(content)); from += size {
			parts = append(parts, content[from:min(from+size, int64(len(content)))])
		}
	case "C":
		size, err := parseSize(parsed.value("C", ""))
		if err != nil || size < 1 {
			return call.Fail("invalid number of bytes: %s", quoteOperand(parsed.value("C", "")))
		}
		for 0 < len(content) {
			end := min(size, int64(len(content)))
			if at := bytes.LastIndexByte(content[:end], '\n'); 0 <= at && end < int64(len(content)) {
				end = int64(at) + 1
			}
			parts = append(parts, content[:end])
			content = content[end:]
		}
	case "n":
		text := parsed.value("n", "")
		byLines := strings.HasPrefix(text, "l/")
		count, err := strconv.Atoi(strings.TrimPrefix(text, "l/"))
		if err != nil || count < 1 {
			return call.Fail("invalid number of chunks: %s", quoteOperand(text))
		}
		from := 0
		for i := range count {
			// the first parts take what doesn't divide
			end := len(content) / count * (i + 1)
			if extra := len(content) % count; !byLines {
				end += min(i+1, extra)
			}
			if i+1 == count {
				end = len(content)
			}
			if byLines && 0 < end && end < len(content) {
				end = max(end, from)
				if at := bytes.IndexByte(content[max(0, end-1):], '\n'); 0 <= at {
					end = max(0, end-1) + at + 1
				} else {
					end = len(content)
				}
			}
			end = max(end, from)
			parts = append(parts, content[from:end])
			from = end
		}
	default:
		count, err := strconv.Atoi(parsed.value("l", "1000"))
		if err != nil || count < 1 {
			return call.Fail("invalid number of lines: %s", quoteOperand(parsed.value("l", "")))
		}
		from, lines := 0, 0
		for at, c := range content {
			if c == '\n' {
				if lines += 1; lines == count {
					parts = append(parts, content[from:at+1])
					from, lines = at+1, 0
				}
			}
		}
		if from < len(content) {
			parts = append(parts, content[from:])
		}
	}
	for i, part := range parts {
		// more parts than two letters name take longer names, as GNU's do
		name, ok := partName(prefix, first+i, digits, base, parsed.value("suffix", ""))
		if !ok {
			return call.Fail("output file suffixes exhausted")
		}
		if parsed.has("verbose") {
			call.print("creating file %s\n", quoteOperand(name))
		}
		if err := call.writeFile(ctx, name, part); err != nil {
			return call.FailFile(name, err)
		}
	}
	return 0
}

func contextSplit(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "b:f:kn:szq", long: map[string]string{"suffix-format=": "b", "prefix=": "f", "keep-files": "k", "digits=": "n", "quiet": "s", "silent": "s", "elide-empty-files": "z"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) < 2 {
		return call.Fail("missing operand")
	}
	digits, err := strconv.Atoi(parsed.value("n", "2"))
	if err != nil {
		return call.Fail("invalid number: %s", quoteOperand(parsed.value("n", "")))
	}
	lines, status := call.allLines(ctx, parsed.operands[:1], '\n')
	if status != 0 {
		return status
	}
	prefix, made, from, searched := parsed.value("f", "xx"), []string{}, 0, 0
	number := 0
	fail := func(format string, values ...any) int {
		call.Fail(format, values...)
		if !parsed.has("k") {
			for _, name := range made {
				_ = call.Files.Remove(ctx, call.Path(name))
			}
		}
		return 1
	}
	put := func(part []string) error {
		text := strings.Join(part, "\n")
		if 0 < len(part) {
			text += "\n"
		}
		if text == "" && parsed.has("z") {
			return nil
		}
		name := fmt.Sprintf("%s%0*d", prefix, digits, number)
		number += 1
		if err := call.writeFile(ctx, name, []byte(text)); err != nil {
			return err
		}
		made = append(made, name)
		if !parsed.has("s", "q") {
			call.print("%d\n", len(text))
		}
		return nil
	}
	patterns := parsed.operands[1:]
	for i, pattern := range patterns {
		if strings.HasPrefix(pattern, "{") {
			continue
		}
		repeats := 0
		if i+1 < len(patterns) && strings.HasPrefix(patterns[i+1], "{") {
			if text := strings.Trim(patterns[i+1], "{}"); text == "*" {
				repeats = -1
			} else if repeats, err = strconv.Atoi(text); err != nil {
				return fail("%s: invalid pattern", patterns[i+1])
			}
		}
		for turn := 0; repeats < 0 || turn <= repeats; turn++ {
			end, skips := -1, false
			if line, err := strconv.Atoi(pattern); err == nil {
				if end = line*(turn+1) - 1; len(lines) < end || end < from {
					return fail("%s: line number out of range", quoteOperand(pattern))
				}
			} else {
				if len(pattern) < 2 || pattern[0] != '/' && pattern[0] != '%' {
					return fail("%s: invalid pattern", quoteOperand(pattern))
				}
				skips = pattern[0] == '%'
				last := strings.LastIndexByte(pattern, pattern[0])
				offset, _ := strconv.Atoi(pattern[last+1:])
				compiled, err := compileRegex(pattern[1:last], regexBasic, false, false)
				if last == 0 || err != nil {
					return fail("%s: closing delimiter '%c' missing", pattern, pattern[0])
				}
				for at := searched; at < len(lines); at++ {
					if compiled.MatchString(lines[at]) && (0 < turn || i == 0 || searched <= at) {
						end = at + offset
						searched = at + 1
						break
					}
				}
				if end < 0 {
					if repeats < 0 {
						break
					}
					return fail("%s: match not found", quoteOperand(pattern))
				}
			}
			if !skips {
				if err := put(lines[from:end]); err != nil {
					return fail("%s", errorText(err))
				}
			}
			from = end
			searched = max(searched, end+1)
		}
	}
	if err := put(lines[from:]); err != nil {
		return fail("%s", errorText(err))
	}
	return 0
}

func copyBlocks(ctx context.Context, call *Call) (status int) {
	settings := map[string]string{}
	for _, word := range call.Args {
		name, value, ok := strings.Cut(word, "=")
		if !ok || !slices.Contains([]string{"if", "of", "bs", "ibs", "obs", "count", "skip", "seek", "status", "conv", "iflag", "oflag"}, name) {
			return call.Fail("unrecognized operand %s", quoteOperand(word))
		}
		settings[name] = value
	}
	sizes := map[string]int64{"bs": 512, "count": -1, "skip": 0, "seek": 0}
	for _, name := range []string{"bs", "ibs", "count", "skip", "seek"} {
		if settings[name] == "" {
			continue
		}
		size, err := parseSize(settings[name])
		if err != nil {
			return call.Fail("invalid number: %s", quoteOperand(settings[name]))
		}
		if name == "ibs" {
			name = "bs"
		}
		sizes[name] = size
	}
	if sizes["bs"] < 1 || call.Settings.HoldByteCount < sizes["bs"] {
		return call.Fail("invalid number: %s", quoteOperand(settings["bs"]))
	}
	reader, err := call.openInput(ctx, cmp.Or(settings["if"], "-"))
	if err != nil {
		return call.Fail("failed to open %s: %s", quoteOperand(settings["if"]), errorText(err))
	}
	defer reader.Close()
	buffered := bufio.NewReader(reader)
	_, _ = io.CopyN(io.Discard, buffered, sizes["skip"]*sizes["bs"])
	writer := io.Writer(call.Stdout)
	if name := settings["of"]; name != "" {
		flag := writeNew
		if strings.Contains(settings["conv"], "notrunc") || strings.Contains(settings["oflag"], "append") || 0 < sizes["seek"] {
			if strings.Contains(settings["oflag"], "append") {
				flag = writeAppend
			} else {
				// what is there stays, so the whole is held and written again
				old := []byte{}
				if side, err := call.compared(ctx, name); err == nil {
					old = side.content
				}
				patched := &overwriter{content: old, at: int(sizes["seek"] * sizes["bs"]), limit: int(call.Settings.HoldByteCount), cut: !strings.Contains(settings["conv"], "notrunc")}
				writer = patched
				defer func() {
					if err := call.writeFile(ctx, name, patched.result()); err != nil {
						status = call.Fail("failed to open %s: %s", quoteOperand(name), errorText(err))
					}
				}()
				flag = 0
			}
		}
		if flag != 0 {
			file, err := call.openStream(ctx, name, flag)
			if err != nil {
				return call.Fail("failed to open %s: %s", quoteOperand(name), errorText(err))
			}
			defer func() {
				if err := file.Close(); err != nil {
					status = call.Fail("closing output file %s: %s", quoteOperand(name), errorText(err))
				}
			}()
			writer = file
		}
	}
	full, partial, byteCount := 0, 0, int64(0)
	block := make([]byte, sizes["bs"])
	for sizes["count"] < 0 || int64(full+partial) < sizes["count"] {
		if ctx.Err() != nil {
			return 1
		}
		count, err := io.ReadFull(buffered, block)
		if count == 0 {
			break
		}
		if count == len(block) {
			full += 1
		} else {
			partial += 1
		}
		data := block[:count]
		if strings.Contains(settings["conv"], "ucase") {
			data = bytes.ToUpper(data)
		}
		if strings.Contains(settings["conv"], "lcase") {
			data = bytes.ToLower(data)
		}
		if _, writeErr := writer.Write(data); writeErr != nil {
			if !isPipeClosed(writeErr) {
				status = call.Fail("error writing: %s", errorText(writeErr))
			}
			break
		}
		byteCount += int64(count)
		if err != nil {
			break
		}
	}
	if settings["status"] != "none" {
		fmt.Fprintf(call.Stderr, "%d+%d records in\n%d+%d records out\n", full, partial, full, partial)
		if settings["status"] != "noxfer" {
			fmt.Fprintf(call.Stderr, "%d bytes copied\n", byteCount)
		}
	}
	return status
}

// Writes over a content from a place on.
type overwriter struct {
	content []byte
	at      int
	limit   int
	cut     bool
}

func (self *overwriter) Write(data []byte) (int, error) {
	if self.limit < self.at+len(data) {
		return 0, errHoldLimit
	}
	if missing := self.at + len(data) - len(self.content); 0 < missing {
		self.content = append(self.content, make([]byte, missing)...)
	}
	copy(self.content[self.at:], data)
	self.at += len(data)
	return len(data), nil
}

func (self *overwriter) result() []byte {
	if self.cut {
		return self.content[:min(self.at, len(self.content))]
	}
	return self.content
}

func install(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{short: "bcCdDg:m:o:pst:Tv", long: map[string]string{"directory": "d", "mode=": "m", "owner=": "o", "group=": "g", "target-directory=": "t", "no-target-directory": "T",
		"verbose": "v", "preserve-timestamps": "p", "strip": "s", "compare": "C"}})
	if parsed == nil {
		return status
	}
	if parsed.has("d") {
		for _, name := range parsed.operands {
			call.makeParents(ctx, joinName(name, "x"))
			if info, err := call.Files.Stat(ctx, call.Path(name)); err != nil || !info.IsDir() {
				status = call.Fail("cannot create directory %s: %s", quoteOperand(name), errorText(cmp.Or(err, ErrNotDirectory)))
			}
		}
		return status
	}
	if parsed.has("D") && 1 < len(parsed.operands) && !parsed.has("t") {
		call.makeParents(ctx, parsed.operands[len(parsed.operands)-1])
	}
	sources, target, folder, status := call.targets(ctx, parsed)
	if sources == nil {
		return status
	}
	copies := &copier{call: call, follow: true, keepTimes: parsed.has("p"), verbose: parsed.has("v")}
	for _, source := range sources {
		status = max(status, copies.copy(ctx, source, placeOf(source, target, folder)))
	}
	return status
}

func freeSpace(ctx context.Context, call *Call) int {
	return call.Fail("these files have no disk of their own; ur status tells what is used")
}

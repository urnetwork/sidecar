package bash

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Commands that compare files, and patch, which puts in what diff found.
var compareCommands = map[string]Command{
	"diff":  diff,
	"cmp":   compareBytes,
	"patch": patch,
}

// Lines of a that became lines of b: a[from:to] and b[fromB:toB], one of them maybe empty.
type change struct {
	from, to, fromB, toB int
}

// The changes between two lists of lines, by Myers' algorithm over their middle snakes. costMax bounds the search, past
// which it takes the furthest way found, so that unlike files don't take their product in time.
func changesBetween(a []string, b []string, costMax int) []change {
	taken, added := make([]bool, len(a)), make([]bool, len(b))
	var search func(fromA int, toA int, fromB int, toB int)
	search = func(fromA int, toA int, fromB int, toB int) {
		for fromA < toA && fromB < toB && a[fromA] == b[fromB] {
			fromA, fromB = fromA+1, fromB+1
		}
		for fromA < toA && fromB < toB && a[toA-1] == b[toB-1] {
			toA, toB = toA-1, toB-1
		}
		if fromA == toA || fromB == toB {
			for i := fromA; i < toA; i++ {
				taken[i] = true
			}
			for i := fromB; i < toB; i++ {
				added[i] = true
			}
			return
		}
		x, y := middle(a[fromA:toA], b[fromB:toB], costMax)
		search(fromA, fromA+x, fromB, fromB+y)
		search(fromA+x, toA, fromB+y, toB)
	}
	search(0, len(a), 0, len(b))
	settle(a, taken, added)
	settle(b, added, taken)
	changes := []change{}
	for i, j := 0, 0; i < len(a) || j < len(b); {
		if i < len(a) && taken[i] || j < len(b) && added[j] {
			one := change{from: i, fromB: j}
			for i < len(a) && taken[i] {
				i += 1
			}
			for j < len(b) && added[j] {
				j += 1
			}
			one.to, one.toB = i, j
			changes = append(changes, one)
			continue
		}
		i, j = i+1, j+1
	}
	return changes
}

// A place on a shortest way from the start of both to their end.
func middle(a []string, b []string, costMax int) (int, int) {
	most := (len(a) + len(b) + 1) / 2
	size := 2*most + 2
	forward, backward := make([]int, size+1), make([]int, size+1)
	delta := len(a) - len(b)
	odd := delta%2 != 0
	at := func(k int) int { return k + most }
	for d := 0; d <= most; d++ {
		best, bestX := -1, 0
		for k := -d; k <= d; k += 2 {
			x := 0
			if k == -d || k != d && forward[at(k-1)] < forward[at(k+1)] {
				if d != 0 {
					x = forward[at(k+1)]
				}
			} else {
				x = forward[at(k-1)] + 1
			}
			y := x - k
			for x < len(a) && 0 <= y && y < len(b) && a[x] == b[y] {
				x, y = x+1, y+1
			}
			forward[at(k)] = x
			if x <= len(a) && 0 <= y && y <= len(b) && best < x+y {
				best, bestX = x+y, x
			}
			if back := delta - k; odd && -(d-1) <= back && back <= d-1 && len(a) <= x+backward[at(back)] && 0 <= y && y <= len(b) && x <= len(a) {
				return x, y
			}
		}
		if costMax <= d && 0 < best && best < len(a)+len(b) {
			return bestX, best - bestX
		}
		for k := -d; k <= d; k += 2 {
			x := 0
			if k == -d || k != d && backward[at(k-1)] < backward[at(k+1)] {
				if d != 0 {
					x = backward[at(k+1)]
				}
			} else {
				x = backward[at(k-1)] + 1
			}
			y := x - k
			for x < len(a) && 0 <= y && y < len(b) && a[len(a)-1-x] == b[len(b)-1-y] {
				x, y = x+1, y+1
			}
			backward[at(k)] = x
			if ahead := delta - k; !odd && -d <= ahead && ahead <= d && len(a) <= x+forward[at(ahead)] && 0 <= y && y <= len(b) && x <= len(a) {
				return len(a) - x, len(b) - y
			}
		}
	}
	return len(a), 0
}

// Moves each run of changed lines as far down as equal lines let it, joining the runs it meets, where GNU's puts them:
// but beside a change of the other file where there is one.
func settle(lines []string, changed []bool, other []bool) {
	j := 0
	for i := 0; i < len(lines); {
		if !changed[i] {
			for j < len(other) && other[j] {
				j += 1
			}
			i, j = i+1, j+1
			continue
		}
		start, end := i, i
		for end < len(lines) && changed[end] {
			end += 1
		}
		for {
			length := end - start
			// up, to join the run before
			for 0 < start && lines[start-1] == lines[end-1] {
				start, end = start-1, end-1
				changed[start], changed[end] = true, false
				for 0 < start && changed[start-1] {
					start -= 1
				}
				for j -= 1; 0 < j && other[j]; j-- {
				}
			}
			beside := -1
			if j < len(other) && other[j] || 0 < j && other[j-1] {
				beside = end
			}
			for end < len(lines) && lines[start] == lines[end] {
				changed[start], changed[end] = false, true
				start, end = start+1, end+1
				for end < len(lines) && changed[end] {
					end += 1
				}
				for j += 1; j < len(other) && other[j]; j++ {
					beside = end
				}
			}
			if end-start == length {
				for 0 <= beside && beside < end {
					start, end = start-1, end-1
					changed[start], changed[end] = true, false
					for j -= 1; 0 < j && other[j]; j-- {
					}
				}
				break
			}
		}
		i = end
	}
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

type differ struct {
	call           *Call
	parsed         *options
	context        int
	unified, plain bool
	out            *bufio.Writer
}

func diff(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{usage: 2, short: "abBcC:deEiI:L:nNpqrstuU:wW:x:yZ", long: map[string]string{"text": "a", "ignore-space-change": "b", "ignore-blank-lines": "B",
		"context?": "C", "minimal": "d", "ignore-tab-expansion": "E", "ignore-case": "i", "ignore-matching-lines=": "I", "label=": "L", "new-file": "N", "brief": "q", "recursive": "r",
		"report-identical-files": "s", "expand-tabs": "t", "unified?": "U", "ignore-all-space": "w", "width=": "W", "exclude=": "x", "side-by-side": "y", "ignore-trailing-space": "Z",
		"color?": "a", "strip-trailing-cr": "cr", "normal": "normal", "show-c-function": "p", "ed": "", "rcs": "", "no-dereference": "a", "suppress-common-lines": "common"}})
	if parsed == nil {
		return status
	}
	if len(parsed.operands) != 2 {
		if len(parsed.operands) < 2 {
			call.Fail("missing operand after %s", quoteOperand(append([]string{"diff"}, call.Args...)[len(call.Args)]))
		} else {
			call.Fail("extra operand %s", quoteOperand(parsed.operands[2]))
		}
		return 2
	}
	if parsed.has("y", "e", "n") {
		call.Fail("only the normal, -u and -c forms are supported here")
		return 2
	}
	differ := &differ{call: call, parsed: parsed, context: 3, out: bufio.NewWriter(call.Stdout)}
	defer differ.out.Flush()
	form := parsed.last("u", "U", "c", "C", "normal")
	if value := parsed.value(form, ""); (form == "U" || form == "C") && value != "" {
		count, err := strconv.Atoi(value)
		if err != nil || count < 0 {
			call.Fail("invalid context length '%s'", value)
			return 2
		}
		differ.context = count
	}
	differ.unified = form == "u" || form == "U"
	differ.plain = form == "" || form == "normal"
	x, y := parsed.operands[0], parsed.operands[1]
	folder := func(name string) bool {
		info, err := call.Files.Stat(ctx, call.Path(name))
		return name != "-" && err == nil && info.IsDir()
	}
	switch {
	case folder(x) && folder(y):
		return differ.folders(ctx, x, y, "")
	case folder(x):
		x = joinName(x, baseName(y))
	case folder(y):
		y = joinName(y, baseName(x))
	}
	return differ.files(ctx, x, y, false)
}

func (self *differ) folders(ctx context.Context, x string, y string, _ string) int {
	names := map[string][2]fs.DirEntry{}
	for side, name := range []string{x, y} {
		entries, err := self.call.Files.ReadDir(ctx, self.call.Path(name))
		if err != nil {
			self.call.Fail("%s: %s", name, errorText(err))
			return 2
		}
		for _, entry := range entries {
			if info, err := entry.Info(); err == nil && isGenerated(info) {
				continue
			}
			if slices.ContainsFunc(self.parsed.given, func(given option) bool {
				matched, _ := path.Match(given.value, entry.Name())
				return given.name == "x" && matched
			}) {
				continue
			}
			pair := names[entry.Name()]
			pair[side] = entry
			names[entry.Name()] = pair
		}
	}
	sorted := []string{}
	for name := range names {
		sorted = append(sorted, name)
	}
	slices.Sort(sorted)
	status := 0
	for _, name := range sorted {
		if ctx.Err() != nil {
			return 2
		}
		pair := names[name]
		one, two := joinName(x, name), joinName(y, name)
		switch {
		case pair[0] == nil && !self.parsed.has("N") || pair[1] == nil && !self.parsed.has("N"):
			side := x
			if pair[0] == nil {
				side = y
			}
			fmt.Fprintf(self.out, "Only in %s: %s\n", side, name)
			status = max(status, 1)
		case pair[0] != nil && pair[0].IsDir() && pair[1] != nil && pair[1].IsDir():
			if self.parsed.has("r") {
				status = max(status, self.folders(ctx, one, two, name))
			} else {
				fmt.Fprintf(self.out, "Common subdirectories: %s and %s\n", one, two)
			}
		case pair[0] != nil && pair[1] != nil && pair[0].IsDir() != pair[1].IsDir():
			kind := func(entry fs.DirEntry) string {
				if entry.IsDir() {
					return "directory"
				}
				return "regular file"
			}
			fmt.Fprintf(self.out, "File %s is a %s while file %s is a %s\n", one, kind(pair[0]), two, kind(pair[1]))
			status = max(status, 1)
		default:
			status = max(status, self.files(ctx, one, two, true))
		}
	}
	return status
}

func (self *differ) files(ctx context.Context, x string, y string, titled bool) int {
	sides := [2]*compared{}
	for i, name := range []string{x, y} {
		one, err := self.call.compared(ctx, name)
		if errors.Is(err, fs.ErrNotExist) && self.parsed.has("N") {
			one, err = &compared{name: name, ended: true}, nil
		}
		if err != nil {
			self.out.Flush()
			self.call.Fail("%s: %s", name, errorText(err))
			return 2
		}
		sides[i] = one
	}
	same := bytes.Equal(sides[0].content, sides[1].content)
	binary := func(content []byte) bool { return bytes.IndexByte(content[:min(len(content), 32*1024)], 0) >= 0 }
	switch {
	case same:
		if self.parsed.has("s") {
			fmt.Fprintf(self.out, "Files %s and %s are identical\n", x, y)
		}
		return 0
	case !self.parsed.has("a") && (binary(sides[0].content) || binary(sides[1].content)):
		fmt.Fprintf(self.out, "Binary files %s and %s differ\n", x, y)
		return 1
	}
	keys := [2][]string{}
	for i, side := range sides {
		for at, line := range side.lines {
			key := self.key(line)
			if at == len(side.lines)-1 && !side.ended && !self.parsed.has("b", "w", "Z") {
				// a last line without its end isn't the same line
				key += "\x00"
			}
			keys[i] = append(keys[i], key)
		}
	}
	changes := changesBetween(keys[0], keys[1], self.call.Settings.DifferenceCost)
	if self.parsed.has("B") {
		changes = slices.DeleteFunc(changes, func(one change) bool {
			blank := func(line string) bool { return line == "" }
			return !slices.ContainsFunc(sides[0].lines[one.from:one.to], func(line string) bool { return !blank(line) }) &&
				!slices.ContainsFunc(sides[1].lines[one.fromB:one.toB], func(line string) bool { return !blank(line) })
		})
	}
	if self.parsed.has("I") {
		pattern, err := compileRegex(self.parsed.value("I", ""), regexBasic, false, false)
		if err != nil {
			self.call.Fail("%s: %s", self.parsed.value("I", ""), err)
			return 2
		}
		changes = slices.DeleteFunc(changes, func(one change) bool {
			unlike := func(line string) bool { return !pattern.MatchString(line) }
			return !slices.ContainsFunc(sides[0].lines[one.from:one.to], unlike) && !slices.ContainsFunc(sides[1].lines[one.fromB:one.toB], unlike)
		})
	}
	if len(changes) == 0 {
		return 0
	}
	if self.parsed.has("q") {
		fmt.Fprintf(self.out, "Files %s and %s differ\n", x, y)
		return 1
	}
	if titled {
		words := []string{"diff"}
		for _, word := range self.call.Args {
			if strings.HasPrefix(word, "-") {
				words = append(words, quoteName(word))
			}
		}
		fmt.Fprintf(self.out, "%s %s %s\n", strings.Join(words, " "), quoteName(x), quoteName(y))
	}
	switch {
	case self.plain:
		self.normal(sides, changes)
	case self.unified:
		self.write(sides, changes, true)
	default:
		self.write(sides, changes, false)
	}
	return 1
}

// A line as it is compared.
func (self *differ) key(line string) string {
	if self.parsed.has("cr") {
		line = strings.TrimSuffix(line, "\r")
	}
	if self.parsed.has("i") {
		line = strings.ToLower(line)
	}
	switch {
	case self.parsed.has("w"):
		return strings.Join(strings.Fields(line), "")
	case self.parsed.has("b"):
		fields := strings.Join(strings.Fields(line), " ")
		if line != "" && isBlank(line[0]) && fields != "" {
			fields = " " + fields
		}
		return fields
	case self.parsed.has("Z"):
		return strings.TrimRight(line, " \t")
	}
	return line
}

func (self *differ) line(mark string, side *compared, at int) {
	fmt.Fprintf(self.out, "%s%s\n", mark, side.lines[at])
	if at == len(side.lines)-1 && !side.ended {
		self.out.WriteString("\\ No newline at end of file\n")
	}
}

func (self *differ) normal(sides [2]*compared, changes []change) {
	span := func(from int, to int) string {
		if to-from <= 1 {
			return strconv.Itoa(max(from+1, to))
		}
		return fmt.Sprintf("%d,%d", from+1, to)
	}
	for _, one := range changes {
		letter, left, right := "c", span(one.from, one.to), span(one.fromB, one.toB)
		if one.from == one.to {
			letter, left = "a", strconv.Itoa(one.from)
		}
		if one.fromB == one.toB {
			letter, right = "d", strconv.Itoa(one.fromB)
		}
		fmt.Fprintf(self.out, "%s%s%s\n", left, letter, right)
		for i := one.from; i < one.to; i++ {
			self.line("< ", sides[0], i)
		}
		if letter == "c" {
			self.out.WriteString("---\n")
		}
		for i := one.fromB; i < one.toB; i++ {
			self.line("> ", sides[1], i)
		}
	}
}

// The -u and -c forms: changes with lines around them, those that are near in one part.
func (self *differ) write(sides [2]*compared, changes []change, unified bool) {
	labels := []string{}
	for _, given := range self.parsed.given {
		if given.name == "L" {
			labels = append(labels, given.value)
		}
	}
	for i, side := range sides {
		mark := map[bool][2]string{true: {"---", "+++"}, false: {"***", "---"}}[unified][i]
		if i < len(labels) {
			fmt.Fprintf(self.out, "%s %s\n", mark, labels[i])
			continue
		}
		changed := time.Unix(0, 0)
		if side.info != nil {
			changed = side.info.ModTime()
		} else if side.name == "-" {
			changed = self.call.now()
		}
		layout := "2006-01-02 15:04:05.000000000 -0700"
		if !unified {
			layout = "Mon Jan _2 15:04:05 2006"
		}
		fmt.Fprintf(self.out, "%s %s\t%s\n", mark, side.name, changed.In(self.call.zone()).Format(layout))
	}
	for begin := 0; begin < len(changes); {
		end := begin + 1
		for end < len(changes) && changes[end].from-changes[end-1].to <= 2*self.context {
			end += 1
		}
		group := changes[begin:end]
		begin = end
		from := max(0, group[0].from-self.context)
		fromB := max(0, group[0].fromB-self.context)
		to := min(len(sides[0].lines), group[len(group)-1].to+self.context)
		toB := min(len(sides[1].lines), group[len(group)-1].toB+self.context)
		if unified {
			span := func(from int, to int) string {
				switch to - from {
				case 0:
					return fmt.Sprintf("%d,0", from)
				case 1:
					return strconv.Itoa(from + 1)
				}
				return fmt.Sprintf("%d,%d", from+1, to-from)
			}
			fmt.Fprintf(self.out, "@@ -%s +%s @@\n", span(from, to), span(fromB, toB))
			at := from
			for _, one := range group {
				for ; at < one.from; at++ {
					self.line(" ", sides[0], at)
				}
				for ; at < one.to; at++ {
					self.line("-", sides[0], at)
				}
				for i := one.fromB; i < one.toB; i++ {
					self.line("+", sides[1], i)
				}
			}
			for ; at < to; at++ {
				self.line(" ", sides[0], at)
			}
			continue
		}
		span := func(from int, to int) string {
			if to-from <= 1 {
				return strconv.Itoa(max(to, from))
			}
			return fmt.Sprintf("%d,%d", from+1, to)
		}
		takes := slices.ContainsFunc(group, func(one change) bool { return one.from < one.to })
		adds := slices.ContainsFunc(group, func(one change) bool { return one.fromB < one.toB })
		fmt.Fprintf(self.out, "***************\n*** %s ****\n", span(from, to))
		if takes {
			at := from
			for _, one := range group {
				for ; at < one.from; at++ {
					self.line("  ", sides[0], at)
				}
				mark := "- "
				if one.fromB < one.toB {
					mark = "! "
				}
				for ; at < one.to; at++ {
					self.line(mark, sides[0], at)
				}
			}
			for ; at < to; at++ {
				self.line("  ", sides[0], at)
			}
		}
		fmt.Fprintf(self.out, "--- %s ----\n", span(fromB, toB))
		if adds {
			at := fromB
			for _, one := range group {
				for ; at < one.fromB; at++ {
					self.line("  ", sides[1], at)
				}
				mark := "+ "
				if one.from < one.to {
					mark = "! "
				}
				for ; at < one.toB; at++ {
					self.line(mark, sides[1], at)
				}
			}
			for ; at < toB; at++ {
				self.line("  ", sides[1], at)
			}
		}
	}
}

func compareBytes(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{usage: 2, short: "bi:ln:s", long: map[string]string{"print-bytes": "b", "ignore-initial=": "i", "verbose": "l", "bytes=": "n", "quiet": "s", "silent": "s"}})
	if parsed == nil {
		return status
	}
	fail := func(format string, values ...any) int {
		call.Fail(format, values...)
		return 2
	}
	names := parsed.operands
	if len(names) == 0 {
		return fail("missing operand after 'cmp'")
	}
	if len(names) == 1 {
		names = append(names, "-")
	}
	skips, most := [2]int64{}, int64(-1)
	for i, text := range strings.SplitN(parsed.value("i", "0"), ":", 2) {
		value, err := parseSize(text)
		if err != nil {
			return fail("invalid --ignore-initial value '%s'", text)
		}
		if skips[i] = value; i == 0 {
			skips[1] = value
		}
	}
	if parsed.has("n") {
		value, err := parseSize(parsed.value("n", ""))
		if err != nil {
			return fail("invalid --bytes value '%s'", parsed.value("n", ""))
		}
		most = value
	}
	readers := [2]*bufio.Reader{}
	for i, name := range names[:2] {
		reader, err := call.openInput(ctx, name)
		if err != nil {
			if !parsed.has("s") {
				call.Fail("%s: %s", name, errorText(err))
			}
			return 2
		}
		defer reader.Close()
		readers[i] = bufio.NewReaderSize(reader, call.Settings.CopyByteCount)
		if _, err := io.CopyN(io.Discard, readers[i], skips[i]); err != nil && err != io.EOF {
			return fail("%s: %s", name, errorText(err))
		}
	}
	line, status := 1, 0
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
					return fail("%s: %s", names[i], errorText(err))
				}
			}
			if !parsed.has("s") {
				name := names[0]
				if errX == nil {
					name = names[1]
				}
				switch {
				case at == 1:
					fmt.Fprintf(call.Stderr, "cmp: EOF on %s which is empty\n", quoteOperand(name))
				case parsed.has("l"):
					fmt.Fprintf(call.Stderr, "cmp: EOF on %s after byte %d\n", quoteOperand(name), at-1)
				default:
					fmt.Fprintf(call.Stderr, "cmp: EOF on %s after byte %d, in line %d\n", quoteOperand(name), at-1, line)
				}
			}
			return 1
		}
		if x != y {
			status = 1
			switch {
			case parsed.has("s"):
				return 1
			case parsed.has("l"):
				call.print("%d %3o %3o\n", at, x, y)
			default:
				return max(1, call.print("%s %s differ: byte %d, line %d\n", names[0], names[1], at, line))
			}
		}
		if x == '\n' {
			line += 1
		}
	}
	return status
}

// One part of a unified diff.
type hunk struct {
	from  int
	lines []string
	// The last line of the old or the new text has no end.
	oldOpen, newOpen bool
	header           string
}

// What a diff says of one file.
type filePatch struct {
	oldName, newName string
	hunks            []*hunk
}

func parsePatch(content string) ([]*filePatch, error) {
	patches, lines := []*filePatch{}, strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	name := func(line string) string {
		text, _, _ := strings.Cut(line[4:], "\t")
		return strings.TrimSpace(text)
	}
	for at := 0; at < len(lines); {
		line := lines[at]
		if strings.HasPrefix(line, "--- ") && at+1 < len(lines) && strings.HasPrefix(lines[at+1], "+++ ") {
			patches = append(patches, &filePatch{oldName: name(line), newName: name(lines[at+1])})
			at += 2
			continue
		}
		if !strings.HasPrefix(line, "@@ -") {
			at += 1
			continue
		}
		if len(patches) == 0 {
			patches = append(patches, &filePatch{})
		}
		counts := [4]int{0, 1, 0, 1}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			return nil, fmt.Errorf("malformed patch at line %d: %s", at+1, line)
		}
		for i, field := range []string{strings.TrimPrefix(fields[1], "-"), strings.TrimPrefix(fields[2], "+")} {
			first, count, ranged := strings.Cut(field, ",")
			var err, countErr error
			counts[2*i], err = strconv.Atoi(first)
			if ranged {
				counts[2*i+1], countErr = strconv.Atoi(count)
			}
			if err != nil || countErr != nil {
				return nil, fmt.Errorf("malformed patch at line %d: %s", at+1, line)
			}
		}
		one := &hunk{from: counts[0], header: line}
		at += 1
		old, added := counts[1], counts[3]
		for (0 < old || 0 < added) && at < len(lines) {
			text := lines[at]
			if text == "" {
				text = " "
			}
			switch text[0] {
			case ' ':
				old, added = old-1, added-1
			case '-':
				old -= 1
			case '+':
				added -= 1
			case '\\':
				at += 1
				continue
			default:
				return nil, fmt.Errorf("malformed patch at line %d: %s", at+1, lines[at])
			}
			one.lines = append(one.lines, text)
			at += 1
			if at < len(lines) && strings.HasPrefix(lines[at], "\\") {
				one.oldOpen = one.oldOpen || text[0] != '+'
				one.newOpen = one.newOpen || text[0] != '-'
			}
		}
		if 0 < old || 0 < added {
			return nil, fmt.Errorf("unexpected end of file in patch")
		}
		patches[len(patches)-1].hunks = append(patches[len(patches)-1].hunks, one)
	}
	return patches, nil
}

// The same change the other way round.
func (self *filePatch) reverse() {
	self.oldName, self.newName = self.newName, self.oldName
	for _, one := range self.hunks {
		one.oldOpen, one.newOpen = one.newOpen, one.oldOpen
		fields := strings.Fields(one.header)
		first, _, _ := strings.Cut(strings.TrimPrefix(fields[2], "+"), ",")
		one.from, _ = strconv.Atoi(first)
		for i, line := range one.lines {
			switch line[0] {
			case '-':
				one.lines[i] = "+" + line[1:]
			case '+':
				one.lines[i] = "-" + line[1:]
			}
		}
		// what goes comes before what is added
		for i := 0; i < len(one.lines); {
			end := i
			for end < len(one.lines) && one.lines[end][0] != ' ' {
				end += 1
			}
			slices.SortStableFunc(one.lines[i:end], func(a string, b string) int { return int(b[0]) - int(a[0]) })
			i = end + 1
		}
	}
}

// Some of its parts as a patch of their own.
func (self *filePatch) text(parts []*hunk) string {
	out := strings.Builder{}
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", self.oldName, self.newName)
	for _, part := range parts {
		fmt.Fprintf(&out, "%s\n%s\n", part.header, strings.Join(part.lines, "\n"))
	}
	return out.String()
}

// One side of a part: the lines before it, or with sign + those after it.
func (self *hunk) side(sign byte) []string {
	lines := []string{}
	for _, line := range self.lines {
		if line[0] == ' ' || line[0] == sign {
			lines = append(lines, line[1:])
		}
	}
	return lines
}

// Whether the file already has what the first part makes, and not what it begins with.
func (self *filePatch) isAppliedTo(lineCount int, fits func(lines []string, at int) bool) bool {
	before, after := self.hunks[0].side('-'), self.hunks[0].side('+')
	if len(before) == 0 || len(after) == 0 {
		return false
	}
	applied := false
	for at := range lineCount {
		if fits(before, at) {
			return false
		}
		applied = applied || fits(after, at)
	}
	return applied
}

func patch(ctx context.Context, call *Call) int {
	parsed, status := call.options(optionSpec{usage: 2, short: "bd:i:lNo:p:r:RsuEftF:z:", long: map[string]string{"backup": "b", "directory=": "d", "input=": "i", "ignore-whitespace": "l", "forward": "N",
		"output=": "o", "strip=": "p", "reject-file=": "r", "reverse": "R", "quiet": "s", "silent": "s", "unified": "u", "dry-run": "dry", "force": "f", "batch": "t", "fuzz=": "F", "suffix=": "z", "remove-empty-files": "E",
		"verbose": "v", "no-backup-if-mismatch": "nobackup"}})
	if parsed == nil {
		return status
	}
	fail := func(format string, values ...any) int {
		fmt.Fprintf(call.Stderr, "patch: **** %s\n", fmt.Sprintf(format, values...))
		return 2
	}
	input := parsed.value("i", "-")
	if 1 < len(parsed.operands) {
		input = parsed.operands[1]
	}
	reader, err := call.openInput(ctx, input)
	if err != nil {
		return fail("Can't open patch file %s : %s", input, errorText(err))
	}
	content, err := call.hold(reader)
	reader.Close()
	if err != nil {
		return fail("%s", errorText(err))
	}
	if parsed.has("d") {
		call.Dir = call.Path(parsed.value("d", ""))
	}
	patches, err := parsePatch(string(content))
	if err != nil {
		return fail("%s", err)
	}
	if len(patches) == 0 || len(patches[0].hunks) == 0 {
		return fail("Only garbage was found in the patch input.")
	}
	strip := -1
	if parsed.has("p") {
		if strip, err = strconv.Atoi(parsed.value("p", "")); err != nil || strip < 0 {
			return fail("strip count %s is not a number", parsed.value("p", ""))
		}
	}
	fuzz, err := strconv.Atoi(parsed.value("F", "2"))
	if err != nil {
		return fail("fuzz factor %s is not a number", parsed.value("F", ""))
	}
	for _, one := range patches {
		if parsed.has("R") {
			one.reverse()
		}
		name := ""
		if 0 < len(parsed.operands) {
			name = parsed.operands[0]
		} else {
			name = call.patchTarget(ctx, one, strip)
		}
		if name == "" {
			call.print("can't find file to patch\n")
			status = 1
			continue
		}
		status = max(status, call.apply(ctx, one, name, parsed, fuzz))
	}
	return status
}

// The file a patch is for: of its two names, the one that is there. /dev/null is a file that isn't yet or no more.
func (self *Call) patchTarget(ctx context.Context, one *filePatch, strip int) string {
	names := []string{}
	for _, name := range []string{one.oldName, one.newName} {
		if name == "/dev/null" || name == "" {
			continue
		}
		if strip < 0 {
			name = path.Base(name)
		} else {
			for range strip {
				_, rest, ok := strings.Cut(name, "/")
				if !ok {
					break
				}
				name = strings.TrimLeft(rest, "/")
			}
		}
		names = append(names, name)
	}
	for _, name := range names {
		if _, err := self.Files.Stat(ctx, self.Path(name)); err == nil {
			return name
		}
	}
	if one.oldName == "/dev/null" && 0 < len(names) {
		return names[0]
	}
	if 0 < len(one.hunks) && one.hunks[0].from == 0 && 0 < len(names) {
		return names[len(names)-1]
	}
	return ""
}

func (self *Call) apply(ctx context.Context, one *filePatch, name string, parsed *options, fuzz int) int {
	lines, ended, content := []string{}, true, []byte{}
	side, err := self.compared(ctx, name)
	if err == nil {
		lines, ended, content = side.lines, side.ended, side.content
	} else if !errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(self.Stderr, "patch: **** Can't open file %s : %s\n", name, errorText(err))
		return 2
	}
	quiet, dry := parsed.has("s"), parsed.has("dry")
	if !quiet {
		self.print("%s file %s\n", map[bool]string{true: "checking", false: "patching"}[dry], quoteName(name))
	}
	key := func(line string) string {
		if parsed.has("l") {
			return strings.Join(strings.Fields(line), " ")
		}
		return line
	}
	fits := func(old []string, at int) bool {
		if at < 0 || len(lines) < at+len(old) {
			return false
		}
		for i, line := range old {
			if key(lines[at+i]) != key(line) {
				return false
			}
		}
		return true
	}
	if 0 < len(one.hunks) && !parsed.has("f") && one.isAppliedTo(len(lines), fits) {
		self.print("Reversed (or previously applied) patch detected!  %s", map[bool]string{true: "Skipping patch.\n", false: "Assume -R? [n] \nApply anyway? [n] \nSkipping patch.\n"}[parsed.has("N")])
		plural := "hunks"
		if len(one.hunks) == 1 {
			plural = "hunk"
		}
		text := fmt.Sprintf("%d out of %d %s ignored", len(one.hunks), len(one.hunks), plural)
		if reject := parsed.value("r", name+".rej"); !dry && reject != "-" {
			text += " -- saving rejects to file " + quoteName(reject)
			if err := self.writeFile(ctx, reject, []byte(one.text(one.hunks))); err != nil {
				self.FailFile(reject, err)
			}
		}
		self.print("%s\n", text)
		return 1
	}
	status, moved, rejected := 0, 0, []*hunk{}
	floor := 0
	for number, part := range one.hunks {
		old, added := []string{}, []string{}
		for _, line := range part.lines {
			if line[0] != '+' {
				old = append(old, line[1:])
			}
			if line[0] != '-' {
				added = append(added, line[1:])
			}
		}
		before, after := 0, 0
		for before < len(part.lines) && part.lines[before][0] == ' ' {
			before += 1
		}
		for after < len(part.lines) && part.lines[len(part.lines)-1-after][0] == ' ' {
			after += 1
		}
		wanted := max(0, part.from-1)
		if len(old) == 0 {
			wanted = part.from
		}
		wanted += moved
		place, used := -1, 0
		for used = 0; used <= fuzz && place < 0; used++ {
			// with fuzz, the outermost lines around the change needn't be the same
			cutBefore, cutAfter := max(0, min(before, used+before-max(before, after))), max(0, min(after, used+after-max(before, after)))
			if 0 < used && cutBefore == 0 && cutAfter == 0 {
				break
			}
			core := old[cutBefore : len(old)-cutAfter]
			for away := 0; away <= len(lines); away++ {
				for _, at := range []int{wanted + away, wanted - away} {
					if floor <= at && fits(core, at+cutBefore) {
						place = at
						break
					}
				}
				if 0 <= place {
					old, added = core, added[cutBefore:len(added)-cutAfter]
					place += cutBefore
					break
				}
			}
			if 0 <= place {
				break
			}
		}
		if place < 0 {
			status = 1
			rejected = append(rejected, part)
			self.print("Hunk #%d FAILED at %d.\n", number+1, max(1, part.from+moved))
			continue
		}
		offset := place - wanted
		if used != 0 {
			offset = 0
		}
		if (offset != 0 || used != 0) && !quiet {
			text := fmt.Sprintf("Hunk #%d succeeded at %d", number+1, place+1)
			if used != 0 {
				text += fmt.Sprintf(" with fuzz %d", used)
			}
			if offset != 0 {
				plural := "lines"
				if offset == 1 || offset == -1 {
					plural = "line"
				}
				text += fmt.Sprintf(" (offset %d %s)", offset, plural)
			}
			self.print("%s.\n", text)
		}
		if place+len(old) == len(lines) {
			if part.newOpen {
				ended = false
			} else if part.oldOpen {
				ended = true
			}
		}
		lines = slices.Concat(lines[:place], added, lines[place+len(old):])
		moved += offset + len(added) - len(old)
		floor = place + len(added)
	}
	if 0 < len(rejected) {
		plural := "hunks"
		if len(one.hunks) == 1 {
			plural = "hunk"
		}
		text := fmt.Sprintf("%d out of %d %s FAILED", len(rejected), len(one.hunks), plural)
		reject := parsed.value("r", name+".rej")
		if !dry && reject != "-" {
			text += " -- saving rejects to file " + quoteName(reject)
			if err := self.writeFile(ctx, reject, []byte(one.text(rejected))); err != nil {
				self.FailFile(reject, err)
			}
		}
		self.print("%s\n", text)
	}
	if dry || len(rejected) == len(one.hunks) {
		return status
	}
	if (parsed.has("b") || 0 < len(rejected) && !parsed.has("nobackup")) && side != nil {
		if err := self.writeFile(ctx, name+parsed.value("z", ".orig"), content); err != nil {
			return max(2, self.FailFile(name, err))
		}
	}
	target := parsed.value("o", name)
	if len(lines) == 0 && (one.newName == "/dev/null" || parsed.has("E")) {
		if err := self.Files.Remove(ctx, self.Path(target)); err != nil {
			return max(2, self.FailFile(target, err))
		}
		return status
	}
	text := strings.Join(lines, "\n")
	if ended && 0 < len(lines) {
		text += "\n"
	}
	if side == nil {
		self.makeParents(ctx, target)
	}
	if err := self.writeFile(ctx, target, []byte(text)); err != nil {
		return max(2, self.FailFile(target, err))
	}
	return status
}

// Makes the folders above a name that aren't there.
func (self *Call) makeParents(ctx context.Context, name string) {
	folder := path.Dir(self.Path(name))
	if _, err := self.Files.Stat(ctx, folder); err == nil || folder == "/" {
		return
	}
	self.makeParents(ctx, folder)
	// the write that follows says what went wrong
	_ = self.Files.Mkdir(ctx, folder)
}

func (self *Call) writeFile(ctx context.Context, name string, content []byte) error {
	file, err := self.openStream(ctx, name, writeNew)
	if err != nil {
		return err
	}
	_, err = file.Write(content)
	return errors.Join(err, file.Close())
}

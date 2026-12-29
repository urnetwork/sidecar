package bash

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The kinds of a diff that patch reads.
type patchKind int

const (
	patchNone patchKind = iota
	patchUnified
	patchContext
	patchNormal
	patchEd
	// A git header with no lines of a change, as for a file that was moved.
	patchGit
)

// One line of a part: kept ' ', taken '-' or added '+'.
type hunkLine struct {
	mark byte
	text string
	// It is a file's last, without an end.
	open bool
}

// One part of a diff: lines that become others.
type hunk struct {
	// The first line of each side, one more where a side has none.
	from, fromNew int
	lines         []hunkLine
	// What a header says after its numbers.
	note string
}

// The lines that the part begins from, or with sign + those it makes.
func (self *hunk) side(sign byte) []hunkLine {
	lines := []hunkLine{}
	for _, line := range self.lines {
		if line.mark == ' ' || line.mark == sign {
			lines = append(lines, line)
		}
	}
	return lines
}

// How many lines around the change are kept, before and after it.
func (self *hunk) around() (before int, after int) {
	for before < len(self.lines) && self.lines[before].mark == ' ' {
		before += 1
	}
	for after < len(self.lines)-before && self.lines[len(self.lines)-1-after].mark == ' ' {
		after += 1
	}
	return before, after
}

func (self *hunk) reversed() *hunk {
	turned := &hunk{from: self.fromNew, fromNew: self.from, note: self.note}
	added := []hunkLine{}
	flush := func() {
		turned.lines = append(turned.lines, added...)
		added = nil
	}
	for _, line := range self.lines {
		switch line.mark {
		case '-':
			// what goes comes before what is added
			line.mark = '+'
			added = append(added, line)
		case '+':
			line.mark = '-'
			turned.lines = append(turned.lines, line)
		default:
			flush()
			turned.lines = append(turned.lines, line)
		}
	}
	flush()
	return turned
}

// A name in a header, with what stands after it.
type patchName struct {
	name, stamp string
	// It is /dev/null, or its time says that there was no file.
	none bool
}

// What a diff says of one file, before its parts.
type filePatch struct {
	kind patchKind
	// The old name, the new one and that of an Index: line.
	names [3]patchName
	// The lines before the first part, for a person who is asked which file it is for, and the number of the next.
	header []string
	line   int
	// How sure it says that a side is no file: 1 for one without lines, 2 for none at all.
	missing [2]int
	// From git's header.
	git, renames, copies bool
	// A header names a file, though maybe one that has fewer folders than -p cuts off.
	named   bool
	dangers []string
}

// Reads a text of diffs, a part at a time, since a mistake in one leaves what was done before it.
type patchReader struct {
	lines []string
	// The last line has no end.
	open bool
	at   int
	// The command line names the file.
	hasTarget bool
	// How many folders are cut off the names, -1 for all.
	strip  int
	forced patchKind
	// The kind of the diff that is being read.
	kind patchKind
}

func newPatchReader(content string) *patchReader {
	reader := &patchReader{lines: strings.Split(content, "\n"), open: !strings.HasSuffix(content, "\n")}
	if !reader.open {
		reader.lines = reader.lines[:len(reader.lines)-1]
	}
	return reader
}

func (self *patchReader) peek(ahead int) string {
	if self.at+ahead < len(self.lines) {
		return self.lines[self.at+ahead]
	}
	return ""
}

func (self *patchReader) malformed(at int) error {
	return fmt.Errorf("malformed patch at line %d: %s\n", at+1, self.lines[min(at, len(self.lines)-1)])
}

// A name of a header with its time.
func readPatchName(text string) patchName {
	name, stamp, stamped := strings.Cut(text, "\t")
	if !stamped && strings.HasPrefix(name, `"`) {
		if unquoted, rest, ok := unquotePatchName(name); ok {
			name, stamp = unquoted, strings.TrimSpace(rest)
		}
	} else if unquoted, _, ok := unquotePatchName(name); ok && strings.HasPrefix(name, `"`) {
		name = unquoted
	} else if !stamped {
		// without a tab the name ends at a blank
		if plain, rest, ok := strings.Cut(name, " "); ok {
			name, stamp = plain, rest
		}
	}
	one := patchName{name: strings.TrimSpace(name), stamp: stamp}
	one.none = one.name == "/dev/null"
	for _, layout := range []string{"2006-01-02 15:04:05.999999999 -0700", "2006-01-02 15:04:05 -0700", "Mon Jan _2 15:04:05 2006"} {
		if at, err := time.Parse(layout, stamp); err == nil && at.Unix() == 0 {
			one.none = true
		}
	}
	return one
}

// A name between double quotes with C's escapes, and what comes after it.
func unquotePatchName(text string) (name string, rest string, ok bool) {
	if !strings.HasPrefix(text, `"`) {
		return "", "", false
	}
	for at := 1; at < len(text); at++ {
		switch text[at] {
		case '\\':
			at += 1
		case '"':
			return unescape(text[1:at]), text[at+1:], true
		}
	}
	return "", "", false
}

// A name without the folders that -p cuts off, "" for one that has fewer.
func (self *patchReader) stripped(name string) string {
	if self.strip < 0 {
		return path.Base(name)
	}
	for range self.strip {
		_, rest, ok := strings.Cut(name, "/")
		if !ok {
			return ""
		}
		name = strings.TrimLeft(rest, "/")
	}
	return name
}

func isNormalCommand(line string) bool {
	_, _, ok := parseNormalCommand(line)
	return ok
}

// The numbers of a normal diff's command: from, to, and those of the new file.
func parseNormalCommand(line string) (numbers [4]int, letter byte, ok bool) {
	at := strings.IndexAny(line, "acd")
	if at <= 0 {
		return numbers, 0, false
	}
	for i, side := range []string{line[:at], line[at+1:]} {
		first, last, ranged := strings.Cut(side, ",")
		x, err := strconv.Atoi(first)
		y := x
		if err == nil && ranged {
			y, err = strconv.Atoi(last)
		}
		if err != nil || !isDigits(first) {
			return numbers, 0, false
		}
		numbers[2*i], numbers[2*i+1] = x, y
	}
	return numbers, line[at], true
}

func isEdCommand(line string) bool {
	if line == "" || line[0] < '0' || '9' < line[0] {
		return false
	}
	rest := strings.TrimLeft(line, "0123456789,")
	return len(rest) == 1 && strings.IndexByte("acdis", rest[0]) >= 0
}

// Finds where the next file's diff begins, nil for none.
func (self *patchReader) next() *filePatch {
	one := &filePatch{}
	start := self.at
	git := [2]string{}
	found := func(kind patchKind, at int) *filePatch {
		one.kind, one.line = kind, min(at+1, len(self.lines))
		one.header = self.lines[start:at]
		self.at, self.kind = at, kind
		self.finish(one, git)
		return one
	}
	allows := func(kind patchKind) bool { return self.forced == patchNone || self.forced == kind }
	for ; self.at < len(self.lines); self.at++ {
		line := strings.TrimSuffix(self.lines[self.at], "\r")
		switch {
		case strings.HasPrefix(line, "diff --git "):
			if one.git && (one.renames || one.copies || git[0] != "") {
				if one.renames || one.copies || one.missing != [2]int{} {
					return found(patchGit, self.at)
				}
			}
			one.git = true
			git = gitNames(strings.TrimPrefix(line, "diff --git "))
		case one.git && strings.HasPrefix(line, "rename from "), one.git && strings.HasPrefix(line, "copy from "):
			one.renames, one.copies = strings.HasPrefix(line, "rename"), strings.HasPrefix(line, "copy")
			one.names[0] = patchName{name: strings.TrimPrefix(strings.TrimPrefix(line, "rename from "), "copy from ")}
		case one.git && strings.HasPrefix(line, "rename to "), one.git && strings.HasPrefix(line, "copy to "):
			one.names[1] = patchName{name: strings.TrimPrefix(strings.TrimPrefix(line, "rename to "), "copy to ")}
		case one.git && strings.HasPrefix(line, "new file mode "):
			one.missing[0] = 2
		case one.git && strings.HasPrefix(line, "deleted file mode "):
			one.missing[1] = 2
		case one.git && strings.HasPrefix(line, "index "):
			// a hash of zeros alone is of a file that isn't there
			hashes, _, _ := strings.Cut(strings.TrimPrefix(line, "index "), " ")
			old, added, _ := strings.Cut(hashes, "..")
			for i, hash := range []string{old, added} {
				if hash != "" && strings.Trim(hash, "0") == "" {
					one.missing[i] = 2
				}
			}
		case strings.HasPrefix(line, "Index:"):
			one.names[2] = readPatchName(strings.TrimSpace(strings.TrimPrefix(line, "Index:")))
		case strings.HasPrefix(line, "--- ") && strings.HasPrefix(self.peek(1), "+++ ") && allows(patchUnified):
			if !one.renames && !one.copies {
				one.names[0], one.names[1] = readPatchName(line[4:]), readPatchName(strings.TrimSuffix(self.peek(1)[4:], "\r"))
			}
			self.at += 1
		case strings.HasPrefix(line, "*** ") && strings.HasPrefix(self.peek(1), "--- ") && allows(patchContext):
			one.names[0], one.names[1] = readPatchName(line[4:]), readPatchName(strings.TrimSuffix(self.peek(1)[4:], "\r"))
			self.at += 1
		case strings.HasPrefix(line, "@@ -") && allows(patchUnified):
			one.missing = sayMissing(one, strings.HasPrefix(line, "@@ -0"), strings.Contains(line, " +0"))
			return found(patchUnified, self.at)
		case strings.HasPrefix(line, "***************") && strings.HasPrefix(self.peek(1), "*** ") && allows(patchContext):
			one.missing = sayMissing(one, strings.HasPrefix(self.peek(1), "*** 0 "), false)
			return found(patchContext, self.at)
		case isNormalCommand(line) && (strings.HasPrefix(self.peek(1), "< ") || strings.HasPrefix(self.peek(1), "> ")) && allows(patchNormal):
			return found(patchNormal, self.at)
		case isEdCommand(line) && (self.forced == patchEd || self.forced == patchNone && (one.names[0].name != "" || self.hasTarget)):
			return found(patchEd, self.at)
		}
	}
	if one.git && (one.renames || one.copies || one.missing != [2]int{} || git[0] != "") {
		return found(patchGit, len(self.lines))
	}
	one.kind, one.line, one.header = patchNone, self.at+1, self.lines[start:]
	return one
}

func sayMissing(one *filePatch, old bool, added bool) [2]int {
	missing := one.missing
	for i, empty := range []bool{old, added} {
		if empty {
			missing[i] = max(missing[i], 1)
			if one.names[i].none {
				missing[i] = 2
			}
		}
	}
	return missing
}

// The two names of git's first line, whose blanks aren't quoted.
func gitNames(text string) [2]string {
	if first, rest, ok := unquotePatchName(text); ok {
		if second, _, ok := unquotePatchName(strings.TrimSpace(rest)); ok {
			return [2]string{first, second}
		}
		return [2]string{first, strings.TrimSpace(rest)}
	}
	for at := range len(text) {
		if text[at] != ' ' {
			continue
		}
		_, x, _ := strings.Cut(text[:at], "/")
		if _, y, _ := strings.Cut(text[at+1:], "/"); x == y {
			return [2]string{text[:at], text[at+1:]}
		}
	}
	first, second, _ := strings.Cut(text, " ")
	return [2]string{first, second}
}

// The names as the files have them.
func (self *patchReader) finish(one *filePatch, git [2]string) {
	if one.git {
		for i, name := range git {
			if one.names[i].name == "" {
				one.names[i] = patchName{name: name, none: name == "/dev/null"}
			}
		}
	}
	for i := range one.names {
		name := &one.names[i]
		one.named = one.named || name.name != ""
		if name.name == "" || name.none {
			name.name = ""
			continue
		}
		// git's own words for a moved file have no folder before them to cut off
		if !(one.renames || one.copies) || self.strip < 0 {
			name.name = self.stripped(name.name)
		}
		if strings.HasPrefix(name.name, "/") || slices.Contains(strings.Split(name.name, "/"), "..") {
			one.dangers = append(one.dangers, name.name)
			name.name = ""
		}
	}
	if one.names[0].name != "" || one.names[1].name != "" {
		one.names[2].name = ""
	}
}

var errPatchEnd = errors.New("unexpected end of file in patch")

// The next part of the file's diff, nil after the last.
func (self *patchReader) part() (*hunk, error) {
	switch self.kind {
	case patchUnified:
		return self.unifiedPart()
	case patchContext:
		return self.contextPart()
	case patchNormal:
		return self.normalPart()
	}
	return nil, nil
}

// Whether the line that was just read is a last one without an end, which the next line says.
func (self *patchReader) endsOpen() bool {
	if strings.HasPrefix(self.peek(0), "\\") {
		self.at += 1
		return true
	}
	return self.at == len(self.lines) && self.open
}

func (self *patchReader) unifiedPart() (*hunk, error) {
	header := self.peek(0)
	if !strings.HasPrefix(header, "@@ -") || len(header) <= 7 {
		return nil, nil
	}
	start := self.at
	text := header[4:]
	number := func() (int, error) {
		digits := text[:len(text)-len(strings.TrimLeft(text, "0123456789"))]
		if digits == "" {
			return 0, fmt.Errorf("missing line number at line %d: %s\n", start+1, header)
		}
		text = text[len(digits):]
		value, err := strconv.Atoi(digits)
		if err != nil {
			return 0, fmt.Errorf("line number %s is too large at line %d: %s\n", digits, start+1, header)
		}
		return value, nil
	}
	takes := func(sign string) bool {
		rest, ok := strings.CutPrefix(text, sign)
		text = rest
		return ok
	}
	counts := [4]int{0, 1, 0, 1}
	for side := range 2 {
		var err error
		if counts[2*side], err = number(); err != nil {
			return nil, err
		}
		if strings.HasPrefix(text, ",") {
			takes(",")
			if counts[2*side+1], err = number(); err != nil {
				return nil, err
			}
		}
		if text = strings.TrimPrefix(text, " "); side == 0 && !takes("+") {
			return nil, self.malformed(start)
		}
	}
	if !takes("@@") {
		return nil, self.malformed(start)
	}
	one := &hunk{from: counts[0], fromNew: counts[2], note: text}
	old, added := counts[1], counts[3]
	if old == 0 {
		one.from += 1
	}
	if added == 0 {
		one.fromNew += 1
	}
	self.at += 1
	changes := false
	for 0 < old || 0 < added {
		line := " "
		if self.at < len(self.lines) {
			line = self.lines[self.at]
		} else if 2 < added {
			return nil, fmt.Errorf("%w at line %d", errPatchEnd, self.at)
		} else {
			// blank lines at the end that were cut off
			line = "  "
		}
		if line == "" || line[0] == '\t' {
			line = " " + line
		}
		at := self.at
		takesOld, takesNew := false, false
		switch line[0] {
		case ' ', '=':
			takesOld, takesNew = true, true
			line = " " + line[1:]
		case '-':
			takesOld, changes = true, true
		case '+':
			takesNew, changes = true, true
		default:
			return nil, self.malformed(self.at)
		}
		if takesOld && old == 0 || takesNew && added == 0 {
			if at == len(self.lines) {
				return nil, fmt.Errorf("malformed patch at line %d:  \n", at)
			}
			return nil, self.malformed(at)
		}
		if takesOld {
			old -= 1
		}
		if takesNew {
			added -= 1
		}
		self.at = min(self.at+1, len(self.lines))
		one.lines = append(one.lines, hunkLine{mark: line[0], text: line[1:], open: self.endsOpen()})
	}
	if !changes {
		if self.at == len(self.lines) {
			return nil, fmt.Errorf("malformed patch at line %d: %s\n", self.at, self.lines[self.at-1])
		}
		return nil, self.malformed(self.at)
	}
	return one, nil
}

// The numbers of a context diff's section, and how many lines it has.
func contextSpan(text string) (from int, count int, ok bool) {
	first, last, ranged := strings.Cut(strings.Trim(text, " *-"), ",")
	from, err := strconv.Atoi(first)
	if err != nil {
		return 0, 0, false
	}
	if !ranged {
		if from == 0 {
			return 1, 0, true
		}
		return from, 1, true
	}
	to, err := strconv.Atoi(last)
	return from, to - from + 1, err == nil && from <= to
}

func (self *patchReader) contextPart() (*hunk, error) {
	if !strings.HasPrefix(self.peek(0), "***************") {
		return nil, nil
	}
	one := &hunk{note: strings.TrimPrefix(self.peek(0), "***************")}
	self.at += 1
	sections, froms := [2][]hunkLine{}, [2]int{}
	counts := [2]int{}
	for side, mark := range []string{"*** ", "--- "} {
		if self.at == len(self.lines) {
			return nil, fmt.Errorf("%w at line %d", errPatchEnd, self.at)
		}
		from, count, ok := 0, 0, strings.HasPrefix(self.peek(0), mark)
		if ok {
			from, count, ok = contextSpan(strings.TrimPrefix(self.peek(0), mark))
		}
		if !ok {
			return nil, self.malformed(self.at)
		}
		froms[side], counts[side] = from, count
		self.at += 1
		for len(sections[side]) < count && self.at < len(self.lines) {
			line := self.lines[self.at]
			if line == "" {
				line = "  "
			}
			if side == 0 && strings.HasPrefix(line, "--- ") && strings.HasSuffix(strings.TrimRight(line, "\r"), " ----") || strings.HasPrefix(line, "***") || strings.HasPrefix(line, "diff ") {
				// the section was left out, as it only has lines that are kept
				break
			}
			if strings.IndexByte(" !-+", line[0]) < 0 {
				return nil, self.malformed(self.at)
			}
			text := strings.TrimPrefix(strings.TrimPrefix(line[1:], " "), "\t")
			if strings.HasPrefix(line[1:], " ") {
				text = line[2:]
			}
			self.at += 1
			sections[side] = append(sections[side], hunkLine{mark: line[0], text: text, open: self.endsOpen()})
		}
		if len(sections[side]) != 0 && len(sections[side]) != count {
			return nil, fmt.Errorf("%w at line %d", errPatchEnd, self.at)
		}
	}
	one.from, one.fromNew = froms[0], froms[1]
	for side := range sections {
		if len(sections[side]) == 0 && 0 < counts[side] {
			for _, line := range sections[1-side] {
				if line.mark == ' ' {
					sections[side] = append(sections[side], line)
				}
			}
		}
	}
	old, added := sections[0], sections[1]
	for 0 < len(old) || 0 < len(added) {
		switch {
		case 0 < len(old) && old[0].mark != ' ':
			one.lines = append(one.lines, hunkLine{mark: '-', text: old[0].text, open: old[0].open})
			old = old[1:]
		case 0 < len(added) && added[0].mark != ' ':
			one.lines = append(one.lines, hunkLine{mark: '+', text: added[0].text, open: added[0].open})
			added = added[1:]
		case 0 < len(old) && 0 < len(added):
			one.lines = append(one.lines, old[0])
			old, added = old[1:], added[1:]
		default:
			return nil, self.malformed(self.at)
		}
	}
	return one, nil
}

func (self *patchReader) normalPart() (*hunk, error) {
	numbers, letter, ok := parseNormalCommand(strings.TrimSuffix(self.peek(0), "\r"))
	if self.at == len(self.lines) || !ok {
		return nil, nil
	}
	self.at += 1
	one := &hunk{from: numbers[0], fromNew: numbers[2]}
	read := func(sign string, mark byte, count int) error {
		for range count {
			if self.at == len(self.lines) {
				return fmt.Errorf("%w at line %d", errPatchEnd, self.at)
			}
			line := self.lines[self.at]
			if !strings.HasPrefix(line, sign) {
				return fmt.Errorf("'%s' expected at line %d of patch", sign, self.at+1)
			}
			self.at += 1
			text := strings.TrimPrefix(line, sign)
			one.lines = append(one.lines, hunkLine{mark: mark, text: strings.TrimPrefix(text, " "), open: self.endsOpen()})
		}
		return nil
	}
	switch letter {
	case 'a':
		one.from += 1
	case 'd':
		one.fromNew += 1
	}
	if letter != 'a' {
		if err := read("<", '-', numbers[1]-numbers[0]+1); err != nil {
			return nil, err
		}
	}
	if letter == 'c' {
		if !strings.HasPrefix(self.peek(0), "---") {
			return nil, fmt.Errorf("'---' expected at line %d of patch", self.at+1)
		}
		self.at += 1
	}
	if letter != 'd' {
		if err := read(">", '+', numbers[3]-numbers[2]+1); err != nil {
			return nil, err
		}
	}
	return one, nil
}

// The parts of a file's diff as a text of their own, for a file of those that failed.
func (self *filePatch) text(parts []*hunk, reversed bool, unified bool) string {
	out := strings.Builder{}
	marks := [2]string{"***", "---"}
	if unified {
		marks = [2]string{"---", "+++"}
	}
	for side, mark := range marks {
		name := self.names[side]
		if reversed {
			name = self.names[1-side]
		}
		if name.name == "" && self.git {
			name.name = self.names[0].name + self.names[1].name
		}
		if name.name == "" {
			name.name = "/dev/null"
		}
		if name.stamp != "" {
			name.stamp = "\t" + name.stamp
		}
		fmt.Fprintf(&out, "%s %s%s\n", mark, name.name, name.stamp)
	}
	line := func(mark string, one hunkLine) {
		out.WriteString(mark + one.text + "\n")
		if one.open {
			out.WriteString("\\ No newline at end of file\n")
		}
	}
	for _, part := range parts {
		old, added := part.side('-'), part.side('+')
		if unified {
			span := func(from int, count int) string {
				switch count {
				case 0:
					return fmt.Sprintf("%d,0", from-1)
				case 1:
					return strconv.Itoa(from)
				}
				return fmt.Sprintf("%d,%d", from, count)
			}
			fmt.Fprintf(&out, "@@ -%s +%s @@%s\n", span(part.from, len(old)), span(part.fromNew, len(added)), part.note)
			for _, one := range part.lines {
				line(string(one.mark), one)
			}
			continue
		}
		span := func(from int, count int) string {
			switch count {
			case 0:
				return strconv.Itoa(from - 1)
			case 1:
				return strconv.Itoa(from)
			}
			return fmt.Sprintf("%d,%d", from, from+count-1)
		}
		// a line that goes where another comes is a changed one
		marksOf := func(sign byte) []string {
			signs := []string{}
			for i := 0; i < len(part.lines); {
				if part.lines[i].mark == ' ' {
					signs, i = append(signs, "  "), i+1
					continue
				}
				end, both := i, [2]bool{}
				for ; end < len(part.lines) && part.lines[end].mark != ' '; end++ {
					both[map[byte]int{'-': 0, '+': 1}[part.lines[end].mark]] = true
				}
				for ; i < end; i++ {
					if part.lines[i].mark == sign {
						if both[0] && both[1] && self.kind != patchNormal {
							signs = append(signs, "! ")
						} else {
							signs = append(signs, string(sign)+" ")
						}
					}
				}
			}
			return signs
		}
		plain := ""
		if self.kind != patchNormal {
			plain = " ****"
		}
		fmt.Fprintf(&out, "***************%s\n*** %s%s\n", part.note, span(part.from, len(old)), plain)
		if slices.ContainsFunc(old, func(one hunkLine) bool { return one.mark != ' ' }) {
			for i, mark := range marksOf('-') {
				line(mark, old[i])
			}
		}
		if plain = " ----"; self.kind == patchNormal {
			plain = " -----"
		}
		fmt.Fprintf(&out, "--- %s%s\n", span(part.fromNew, len(added)), plain)
		if slices.ContainsFunc(added, func(one hunkLine) bool { return one.mark != ' ' }) {
			for i, mark := range marksOf('+') {
				line(mark, added[i])
			}
		}
	}
	return out.String()
}

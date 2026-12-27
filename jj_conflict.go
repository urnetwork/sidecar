//go:build !ios_extension && !sidecar_http

// Conflicts as jj has them (DESIGN-THIRD-PASS.md 52.4): values that stand in a commit until somebody settles them. A
// conflict is an odd number of terms, the sides at the even places and a base between each two, read as the first side
// plus each change from a base to the side after it. A resolved value is one term. Merging merges is adding their terms,
// and terms that cancel go, so rebasing a commit there and back leaves nothing behind.
//
//	trivial    the terms after cancelling are one value, or every side made the same change: that value
//	simplify   a side equal to a base goes with it
//	lines      several versions of one text are cut where a run of whole lines stands in all of them. What lies between
//	           two such runs is settled by the trivial rule, else it is a hunk in conflict, and one makes the file so
//	matching   two texts are matched on the lines that stand equally often in both, the rarest first: their longest
//	           common order splits the texts, and each part between is matched the same way; with no such line, on the
//	           lines the part opens and closes with
//	markers    a conflict of two sides is written as git's diff3 markers, of more as a block for each term:
//
//	           <<<<<<< label          <<<<<<< conflict 1 of 2
//	           a side                 +++++++ label
//	           ||||||| label          a side
//	           the base               ------- label
//	           =======                a base
//	           the other side         +++++++ label
//	           >>>>>>> label          >>>>>>> conflict 1 of 2 ends
//
//	           each as long as makes it longer than any such run at a line's start in the file itself. A side without a
//	           line end is given one, which its label says. A snapshot reads both forms back
//
// These rules are stock jj's, whose merges come out as the same trees. Package functions are safe for concurrent use.

package sidecar

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// Joins a merge of merges into one, keeping each change from a base to a side together.
func jjFlatten[T any](outer [][]T) []T {
	flat := slices.Clone(outer[0])
	for at := 1; at+1 < len(outer); at += 2 {
		removed := outer[at]
		// a base's own sides are taken away and its bases given back: the pairs as they stood, each turned round
		turned := append(slices.Clone(removed[1:]), removed[0])
		for i := 0; i+1 < len(turned); i += 2 {
			turned[i], turned[i+1] = turned[i+1], turned[i]
		}
		flat = append(append(flat, turned...), outer[at+1]...)
	}
	return flat
}

// The places of the terms that stay once those that cancel are gone.
func jjSimplified[T comparable](values []T) []int {
	places := make([]int, len(values))
	for i := range places {
		places[i] = i
	}
	for at := 0; at < len(places); {
		remove := -1
		for i := 1; i < len(places); i += 2 {
			if values[places[i]] == values[places[at]] {
				remove = i
				break
			}
		}
		if remove < 0 {
			at += 2
			continue
		}
		places[remove+1], places[at] = places[at], places[remove+1]
		places = slices.Delete(places, remove, remove+2)
	}
	return places
}

// The values at places.
func jjPicked[T any](values []T, places []int) []T {
	picked := make([]T, len(places))
	for i, place := range places {
		picked[i] = values[place]
	}
	return picked
}

// The value a merge comes to without looking inside it, false for none.
func jjTrivial[T comparable](values []T) (T, bool) {
	counts := map[T]int{}
	for i, value := range values {
		counts[value] += 1 - 2*(i%2)
	}
	var none, side T
	sides, left := 0, 0
	for value, count := range counts {
		switch {
		case 0 < count:
			side = value
			sides += 1
			left += 1
		case count < 0:
			left += 1
		}
	}
	// one value is left, or one change from one base that every side made
	if sides == 1 && left <= 2 {
		return side, true
	}
	return none, false
}

// One stretch of a merged text: its one version, or each term's.
type jjHunk []string

// The hunks of a text of several versions, those settled joined together.
func jjMergeHunks(terms []string, settings *JjSettings) []jjHunk {
	if len(terms) == 1 {
		return []jjHunk{{terms[0]}}
	}
	// the bases first, the first of them what every other version is matched with
	order := []int{}
	for i := 1; i < len(terms); i += 2 {
		order = append(order, i)
	}
	for i := 0; i < len(terms); i += 2 {
		order = append(order, i)
	}
	classIds := map[string]int{}
	lines := make([][]string, len(order))
	classes := make([][]int, len(order))
	for i, term := range order {
		for line := range strings.Lines(terms[term]) {
			id, ok := classIds[line]
			if !ok {
				id = len(classIds)
				classIds[line] = id
			}
			lines[i] = append(lines[i], line)
			classes[i] = append(classes[i], id)
		}
	}
	// the lines of the first base that stand in every version, each with its place in each
	matched := [][]int{}
	for i := 1; i < len(order); i += 1 {
		matcher := &jjLineMatcher{left: classes[0], right: classes[i], occurrenceCount: settings.MatchOccurrenceCount}
		matcher.match(0, len(classes[0]), 0, len(classes[i]))
		if i == 1 {
			for _, pair := range matcher.pairs {
				matched = append(matched, []int{pair[0], pair[1]})
			}
			continue
		}
		places := map[int]int{}
		for _, pair := range matcher.pairs {
			places[pair[0]] = pair[1]
		}
		kept := [][]int{}
		for _, row := range matched {
			if place, ok := places[row[0]]; ok {
				kept = append(kept, append(row, place))
			}
		}
		matched = kept
	}
	ends := make([]int, len(order))
	for i := range order {
		ends[i] = len(lines[i])
	}
	hunks := []jjHunk{}
	add := func(hunk jjHunk) {
		if len(hunk) == 1 && hunk[0] == "" {
			return
		}
		if last := len(hunks) - 1; 0 <= last && len(hunk) == 1 && len(hunks[last]) == 1 {
			hunks[last][0] += hunk[0]
			return
		}
		hunks = append(hunks, hunk)
	}
	at := make([]int, len(order))
	for _, row := range append(matched, ends) {
		versions := make(jjHunk, len(terms))
		differs := false
		for i, term := range order {
			versions[term] = strings.Join(lines[i][at[i]:row[i]], "")
			differs = differs || versions[term] != ""
		}
		if differs {
			if value, ok := jjTrivial(versions); ok {
				versions = jjHunk{value}
			}
			add(versions)
		}
		if row[0] < len(lines[0]) {
			add(jjHunk{lines[0][row[0]]})
		}
		for i := range at {
			at[i] = row[i] + 1
		}
	}
	return hunks
}

// Matches the lines of two texts, given as a number for each distinct line: see the file header's matching row.
type jjLineMatcher struct {
	left            []int
	right           []int
	occurrenceCount int
	// Each matched line's place in both, in order.
	pairs [][2]int
}

// Matches the left's [leftStart, leftEnd) with the right's [rightStart, rightEnd).
func (self *jjLineMatcher) match(leftStart int, leftEnd int, rightStart int, rightEnd int) {
	for leftStart < leftEnd && rightStart < rightEnd {
		common := self.common(leftStart, leftEnd, rightStart, rightEnd)
		if len(common) == 0 {
			self.matchEnds(leftStart, leftEnd, rightStart, rightEnd)
			return
		}
		for _, pair := range common {
			self.match(leftStart, pair[0], rightStart, pair[1])
			self.pairs = append(self.pairs, pair)
			leftStart, rightStart = pair[0]+1, pair[1]+1
		}
	}
}

// Matches the lines both parts open with, then those they close with.
func (self *jjLineMatcher) matchEnds(leftStart int, leftEnd int, rightStart int, rightEnd int) {
	for leftStart < leftEnd && rightStart < rightEnd && self.left[leftStart] == self.right[rightStart] {
		self.pairs = append(self.pairs, [2]int{leftStart, rightStart})
		leftStart, rightStart = leftStart+1, rightStart+1
	}
	count := 0
	for count < leftEnd-leftStart && count < rightEnd-rightStart && self.left[leftEnd-1-count] == self.right[rightEnd-1-count] {
		count += 1
	}
	for ; 0 < count; count -= 1 {
		self.pairs = append(self.pairs, [2]int{leftEnd - count, rightEnd - count})
	}
}

// The longest common order of the rarest lines that stand equally often in both parts, none where there is no such
// line.
func (self *jjLineMatcher) common(leftStart int, leftEnd int, rightStart int, rightEnd int) [][2]int {
	placesOf := func(classes []int, start int, end int) map[int][]int {
		places := map[int][]int{}
		for i := start; i < end; i += 1 {
			// one past the limit tells a line that passes it
			if held := places[classes[i]]; len(held) <= self.occurrenceCount {
				places[classes[i]] = append(held, i)
			}
		}
		return places
	}
	left, right := placesOf(self.left, leftStart, leftEnd), placesOf(self.right, rightStart, rightEnd)
	least, rarest := 0, 0
	for class, held := range left {
		if rarest == 0 || len(held) < rarest {
			rarest = len(held)
		}
		if len(right[class]) == len(held) && (least == 0 || len(held) < least) {
			least = len(held)
		}
	}
	if least == 0 || self.occurrenceCount < rarest {
		return nil
	}
	pairs := [][2]int{}
	for class, held := range left {
		if len(held) != least || len(right[class]) != least {
			continue
		}
		for i, place := range held {
			pairs = append(pairs, [2]int{place, right[class][i]})
		}
	}
	slices.SortFunc(pairs, func(a [2]int, b [2]int) int { return cmp.Compare(a[1], b[1]) })
	return jjLongestOrder(pairs)
}

// The longest run of pairs, given in order of their second places, whose first places ascend too. Of several as long,
// the first to reach that length, each step from the nearest one before it.
func jjLongestOrder(pairs [][2]int) [][2]int {
	lengths, previous := make([]int, len(pairs)), make([]int, len(pairs))
	longest, last := 0, 0
	for at := range pairs {
		lengths[at], previous[at] = 1, -1
		for before := at - 1; 0 <= before; before -= 1 {
			if pairs[before][0] < pairs[at][0] && lengths[at] <= lengths[before] {
				lengths[at], previous[at] = lengths[before]+1, before
				if longest < lengths[at] {
					longest, last = lengths[at], at
					break
				}
			}
		}
	}
	order := [][2]int{}
	for at := last; 0 <= at; at = previous[at] {
		order = append(order, pairs[at])
	}
	slices.Reverse(order)
	return order
}

// The text every version merges to, false for one with a hunk in conflict.
func jjMergeText(terms []string, settings *JjSettings) (string, bool) {
	hunks := jjMergeHunks(terms, settings)
	switch {
	case len(hunks) == 0:
		return "", true
	case 1 < len(hunks) || 1 < len(hunks[0]):
		return "", false
	}
	return hunks[0][0], true
}

// The characters a marker is a run of.
const jjMarkerCharacters = "<>|=+-%\\"

// What a side's label says where the side's last line has no end of its own.
const jjNoLineEnd = " (no terminating newline)"

// How long the markers of a file of these versions are.
func jjMarkerLength(terms []string, settings *GitSettings) int {
	longest := 0
	for _, term := range terms {
		for line := range strings.Lines(term) {
			if strings.IndexByte(jjMarkerCharacters, line[0]) < 0 {
				continue
			}
			run := len(line) - len(strings.TrimLeft(line, line[:1]))
			if settings.MergeMarkerLength <= run {
				longest = max(longest, run)
			}
		}
	}
	if longest == 0 {
		return settings.MergeMarkerLength
	}
	return longest + settings.Jj.MarkerLengthStep
}

// The text of hunks with markers around those in conflict, each version called by its label.
func jjWriteConflicts(hunks []jjHunk, labels []string, length int) string {
	out := strings.Builder{}
	conflictCount := 0
	for _, hunk := range hunks {
		if 1 < len(hunk) {
			conflictCount += 1
		}
	}
	marker := func(c string, label string) {
		out.WriteString(strings.Repeat(c, length))
		if label != "" {
			out.WriteString(" " + label)
		}
		out.WriteByte('\n')
	}
	version := func(c string, label string, text string) {
		if text != "" && !strings.HasSuffix(text, "\n") {
			label = strings.TrimPrefix(label+jjNoLineEnd, " ")
			text += "\n"
		}
		marker(c, label)
		out.WriteString(text)
	}
	at := 0
	for _, hunk := range hunks {
		if len(hunk) == 1 {
			out.WriteString(hunk[0])
			continue
		}
		at += 1
		if len(hunk) == 3 {
			version("<", labels[0], hunk[0])
			version("|", labels[1], hunk[1])
			// the last side's label stands below it
			marker("=", "")
			label := labels[2]
			if text := hunk[2]; text != "" && !strings.HasSuffix(text, "\n") {
				out.WriteString(text + "\n")
				label = strings.TrimPrefix(label+jjNoLineEnd, " ")
			} else {
				out.WriteString(text)
			}
			marker(">", label)
			continue
		}
		name := fmt.Sprintf("conflict %d of %d", at, conflictCount)
		marker("<", name)
		for i, text := range hunk {
			c := "+"
			if i%2 == 1 {
				c = "-"
			}
			version(c, labels[i], text)
		}
		marker(">", name+" ends")
	}
	return out.String()
}

// The hunks of a text with conflict markers of length around conflicts of termCount versions, nil for a text with no
// whole one.
func jjReadConflicts(text string, termCount int, length int) []jjHunk {
	// the run of one character a line opens with, exactly length long, and whether its label says a line end was given
	markerOf := func(line string) (byte, bool) {
		if len(line) < length || strings.IndexByte(jjMarkerCharacters, line[0]) < 0 || strings.Trim(line[:length], line[:1]) != "" {
			return 0, false
		}
		rest := strings.TrimRight(line[length:], "\r\n")
		if rest != "" && rest[0] != ' ' {
			return 0, false
		}
		return line[0], strings.HasSuffix(rest, jjNoLineEnd)
	}
	hunks := []jjHunk{}
	add := func(text string) {
		if last := len(hunks) - 1; 0 <= last && len(hunks[last]) == 1 {
			hunks[last][0] += text
		} else {
			hunks = append(hunks, jjHunk{text})
		}
	}
	lines := slices.Collect(strings.Lines(text))
	found := false
	for at := 0; at < len(lines); {
		if c, _ := markerOf(lines[at]); c != '<' {
			add(lines[at])
			at += 1
			continue
		}
		end := at + 1
		for end < len(lines) {
			if c, _ := markerOf(lines[end]); c == '>' {
				break
			}
			end += 1
		}
		if hunk := jjReadConflict(lines[at:min(end+1, len(lines))], termCount, markerOf); hunk != nil {
			hunks = append(hunks, hunk)
			found = true
		} else {
			for _, line := range lines[at:min(end+1, len(lines))] {
				add(line)
			}
		}
		at = end + 1
	}
	if !found {
		return nil
	}
	return hunks
}

// One conflict's versions from its lines, its first and last markers among them, nil where they read as neither form.
func jjReadConflict(lines []string, termCount int, markerOf func(line string) (byte, bool)) jjHunk {
	last := len(lines) - 1
	if last < 1 {
		return nil
	}
	if c, _ := markerOf(lines[last]); c != '>' {
		return nil
	}
	hunk, given := jjHunk{}, []bool{}
	order := ""
	begin := func(c byte, givenEnd bool) {
		hunk, given = append(hunk, ""), append(given, givenEnd)
		order += string(c)
	}
	blocks := false
	if c, _ := markerOf(lines[1]); c == '+' {
		blocks = true
	} else {
		_, givenEnd := markerOf(lines[0])
		begin('<', givenEnd)
	}
	for _, line := range lines[1:last] {
		c, givenEnd := markerOf(line)
		if blocks && (c == '+' || c == '-') || !blocks && (c == '|' || c == '=') {
			begin(c, givenEnd)
			continue
		}
		hunk[len(hunk)-1] += line
	}
	if !blocks {
		_, given[len(given)-1] = markerOf(lines[last])
	}
	wanted := "<|="
	if blocks {
		wanted = "+" + strings.Repeat("-+", termCount/2)
	}
	if order != wanted || len(hunk) != termCount {
		return nil
	}
	for i := range hunk {
		if given[i] {
			hunk[i] = strings.TrimSuffix(hunk[i], "\n")
		}
	}
	return hunk
}

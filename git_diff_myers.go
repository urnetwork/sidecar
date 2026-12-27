//go:build !ios_extension && !sidecar_http

// The line diff (DESIGN-COMPUTE §13.5's diff row; GIT-M13-04): which lines of one text become which lines of another,
// placed where stock git places them. Git's default line diff is Myers's O(ND) search ("An O(ND) Difference
// Algorithm and Its Variations", 1986) with a fixed set of heuristics and git's indent heuristic (on by default since
// git 2.14). Each step is written here in this package's own terms from those rules and their published weights; none
// is a translation of git's C source:
//
//	lines      each text cut after every LF; a last line without one stays a line, so a missing newline at the end
//	           is a change of its own; lines are equal when their bytes are, one class number for each distinct line
//	ends       the lines both texts open with and close with are equal, and stay out of the search
//	thinning   of the rest, a line the other text never holds is changed outright; one the other text holds at
//	           least as many times as a power of two near the square root of its own text's line count (at most
//	           RepeatMax) is changed outright too where it sits in a stretch of such lines and absent ones, looking at
//	           most ThinWindow lines each way, with absent lines on both sides, and the stretch's absent lines
//	           outweigh ThinRunFactor times its repeated ones; every other line takes part in the search
//	search     the part between the ends halved at its middle snake, the furthest-reaching paths from both corners
//	           met. Unless the half must be minimal, once the cost passes SnakeCost a path whose reach is
//	           ReachFactor times the cost and that ends on SnakeLength equal lines is taken as the split, and once
//	           it reaches the larger of CostMax and a power of two near the square root of the diagonals the
//	           furthest-reaching point is; a half split at a met snake is searched minimal, so a large diff is not
//	           minimal, as stock git's is not
//	sliding    each text's runs of changed lines, against the other text's as they stand: a run moved up and then
//	           down as far as equal lines let it, joining the runs it meets; it settles at the lowest place where it
//	           lines up with changed lines of the other text, else where the indent rule scores best, looking at
//	           most IndentSlideMax lines and one run's length above its lowest place
//	indent     a place's score: the blank lines and the indentation around both its edges, each edge's penalties
//	           added (a split at the file's start or end, blank lines around it and after it, a line indented,
//	           outdented or dedented against the line above) and each edge's indent summed; lower indent, then
//	           lower penalty, wins, by IndentWeight to one, the lower of equal places taken
//	changes    the changed runs read out in order, each a start and a count in both texts
//
// Every bound and weight is a GitDiffSettings field whose default is stock git's: parity holds at those. Package
// functions are safe for concurrent use.

package sidecar

import (
	"bytes"
	"math"
	"math/bits"
	"slices"
)

// The line diff's bounds and weights, stock git's by default (see the file header), and the diff text's
// (git_diff_format.go). Parity with stock git holds at the defaults alone.
type GitDiffSettings struct {
	// The search's least cost bound: past the larger of 256 and a power of two near the square root of the
	// diagonals, the furthest-reaching point splits the box.
	CostMax int
	// The cost past which a far-reaching path on a long snake splits the box: 256.
	SnakeCost int
	// Equal lines that make a long snake, and that the far-reaching path must end on: 20.
	SnakeLength int
	// How far a path must reach to be taken, in multiples of the cost: 4.
	ReachFactor int
	// Thinning: a repeated line is changed outright where its stretch's absent lines outweigh this many times its
	// repeated ones: 4; a line counts as repeated from the smaller of 1,024 and a power of two near the square root
	// of its text's line count; and the stretch is looked at for at most 100 lines each way.
	ThinRunFactor int
	RepeatMax     int
	ThinWindow    int

	// The indent rule's bounds: an indent of 200 columns or more reads as 200, 20 blank lines or more as 20 and
	// then an indent of 0, a tab moves to the next multiple of 8 columns, and a run slides at most 100 lines.
	IndentMax      int
	BlankMax       int
	TabWidth       int
	IndentSlideMax int
	// The indent rule's weights, as git tuned them on a corpus of human-judged diffs, each positive as every
	// settings number is, the two that lower a penalty named bonuses: a split with nothing above it adds 1, at the
	// end of the file 21; each blank line around it takes off 30 and each blank line after it adds 6; a line
	// indented more than the one above it takes off 4 (adds 10 with blank lines around), indented less than the
	// line above but less than the line after it adds 24 (17 with blanks), otherwise indented less 23 (17 with
	// blanks); and a place's summed indent weighs 60 against its penalty.
	StartOfFilePenalty              int
	EndOfFilePenalty                int
	TotalBlankBonus                 int
	PostBlankWeight                 int
	RelativeIndentBonus             int
	RelativeIndentWithBlankPenalty  int
	RelativeOutdentPenalty          int
	RelativeOutdentWithBlankPenalty int
	RelativeDedentPenalty           int
	RelativeDedentWithBlankPenalty  int
	IndentWeight                    int

	// The diff's text (git_diff_format.go). Lines of context a hunk takes by default (-U): 3. With none, the common
	// tail is trimmed first in blocks of 1,024 bytes, as git does before diffing with no context.
	ContextLineCount   int
	TrimBlockByteCount int
	// The most of a function line a hunk header names: 80 bytes; and the most of the header line itself: 128, its
	// LF among them.
	FunctionByteCount   int
	HunkHeaderByteCount int
	// The hex digits an index line abbreviates an oid to, at the least: 7; and the fewest a revision may name an
	// object by: 4.
	AbbrevLength   int
	ShortOidLength int
	// The most objects of the worktree and of its store a prefix is looked for among, each: 64. Non-positive names none.
	ShortOidCandidateCount int
	// The columns --stat fits its lines to: 80, git's width with no terminal; never fewer than 16 for the name and the
	// graph together past the count and the framing; and when they do not fit, the graph's share of them, 3 eighths,
	// and its least columns, 6.
	StatWidth         int
	StatFitMinWidth   int
	StatGraphEighths  int
	StatGraphMinWidth int
}

// The line diff's defaults, stock git's.
func DefaultGitDiffSettings() *GitDiffSettings {
	return &GitDiffSettings{
		CostMax:                         256,
		SnakeCost:                       256,
		SnakeLength:                     20,
		ReachFactor:                     4,
		ThinRunFactor:                   4,
		RepeatMax:                       1024,
		ThinWindow:                      100,
		IndentMax:                       200,
		BlankMax:                        20,
		TabWidth:                        8,
		IndentSlideMax:                  100,
		StartOfFilePenalty:              1,
		EndOfFilePenalty:                21,
		TotalBlankBonus:                 30,
		PostBlankWeight:                 6,
		RelativeIndentBonus:             4,
		RelativeIndentWithBlankPenalty:  10,
		RelativeOutdentPenalty:          24,
		RelativeOutdentWithBlankPenalty: 17,
		RelativeDedentPenalty:           23,
		RelativeDedentWithBlankPenalty:  17,
		IndentWeight:                    60,
		ContextLineCount:                3,
		TrimBlockByteCount:              1024,
		FunctionByteCount:               80,
		HunkHeaderByteCount:             128,
		AbbrevLength:                    7,
		ShortOidLength:                  4,
		ShortOidCandidateCount:          64,
		StatWidth:                       80,
		StatFitMinWidth:                 16,
		StatGraphEighths:                3,
		StatGraphMinWidth:               6,
	}
}

// One run of changes: Count1 lines of the first text from Start1 replaced by Count2 of the second from Start2, both
// 0-based.
type gitDiffChange struct {
	Start1 int
	Start2 int
	Count1 int
	Count2 int
}

// Cuts content into lines after each LF, a last line without one kept.
func gitDiffRecords(content []byte) [][]byte {
	lines := make([][]byte, 0, bytes.Count(content, []byte{'\n'})+1)
	for len(content) != 0 {
		end := len(content)
		if at := bytes.IndexByte(content, '\n'); 0 <= at {
			end = at + 1
		}
		lines = append(lines, content[:end])
		content = content[end:]
	}
	return lines
}

// A power of two near n's square root: two to the number of base-4 digits n takes, 1 for 0.
func gitDiffRootPowerOfTwo(n int) int {
	return 1 << ((bits.Len(uint(n)) + 1) / 2)
}

// The two texts as the line diff works on them: index 0 the first text, 1 the second.
type gitLineTexts struct {
	settings *GitDiffSettings
	lines    [2][][]byte
	// each line's class: equal lines share one
	classes [2][]int
	// how many lines of each class each text holds
	counts [2][]int
	// whether each line changed, read and written through marked and mark
	changed [2][]bool
	// a run that lines up with nothing stays at its lowest place, as a merge's line matching leaves it (git's merges
	// run no indent heuristic, GIT-M13-06); false, the diff's, scores its places by the indent rule
	noIndentRule bool
}

// Whether line i of side is changed; any i outside the text answers false.
func (self *gitLineTexts) marked(side int, i int) bool {
	return 0 <= i && i < len(self.changed[side]) && self.changed[side][i]
}

// Marks line i of side changed or not.
func (self *gitLineTexts) mark(side int, i int, changed bool) {
	self.changed[side][i] = changed
}

// The changes that turn one into two, as stock git's default diff finds them (see the file header), with both texts'
// lines, which the hunks print.
func gitMyers(one []byte, two []byte, settings *GitDiffSettings) ([]gitDiffChange, [][]byte, [][]byte) {
	texts := &gitLineTexts{settings: settings}
	texts.lines = [2][][]byte{gitDiffRecords(one), gitDiffRecords(two)}
	classIds := map[string]int{}
	for side := range 2 {
		texts.classes[side] = make([]int, len(texts.lines[side]))
		texts.changed[side] = make([]bool, len(texts.lines[side]))
		for i, line := range texts.lines[side] {
			class, ok := classIds[string(line)]
			if !ok {
				class = len(classIds)
				classIds[string(line)] = class
				texts.counts[0], texts.counts[1] = append(texts.counts[0], 0), append(texts.counts[1], 0)
			}
			texts.classes[side][i] = class
			texts.counts[side][class] += 1
		}
	}
	texts.search()
	// the first text's runs slid against the second's, then the second's against the first's as they now stand
	texts.slide(0)
	texts.slide(1)
	return texts.changeRuns(), texts.lines[0], texts.lines[1]
}

// What thinning makes of a line between the ends (see the file header's thinning row).
type gitLineStanding int

const (
	gitLineTaken gitLineStanding = iota
	gitLineAbsent
	gitLineRepeated
)

// Marks every changed line: the ends left out, the rest thinned and searched.
func (self *gitLineTexts) search() {
	n0, n1 := len(self.classes[0]), len(self.classes[1])
	head := 0
	for head < min(n0, n1) && self.classes[0][head] == self.classes[1][head] {
		head += 1
	}
	tail := 0
	for tail < min(n0, n1)-head && self.classes[0][n0-1-tail] == self.classes[1][n1-1-tail] {
		tail += 1
	}
	takens := [2][]int{self.thin(0, head, n0-tail), self.thin(1, head, n1-tail)}
	snakes := newGitSnakeSearch(self, takens)
	snakes.settle(gitSnakeBox{a0: 0, a1: len(takens[0]), b0: 0, b1: len(takens[1])}, false)
}

// Thins side's lines from start to end (see the file header's thinning row): marks the ones changed outright and
// answers the rest, by index, in order.
func (self *gitLineTexts) thin(side int, start int, end int) []int {
	other := 1 - side
	repeatCount := min(self.settings.RepeatMax, gitDiffRootPowerOfTwo(len(self.classes[side])))
	standings := make([]gitLineStanding, end-start)
	for i := start; i < end; i += 1 {
		switch held := self.counts[other][self.classes[side][i]]; {
		case held == 0:
			standings[i-start] = gitLineAbsent
		case repeatCount <= held:
			standings[i-start] = gitLineRepeated
		}
	}
	// a repeated line's stretch: the absent and repeated lines on each side of it up to the nearest taken one, within
	// the window; it goes where absent lines lie on both sides and outweigh its repeated ones
	outweighed := func(at int) bool {
		window := self.settings.ThinWindow
		absents, repeats := [2]int{}, [2]int{1, 1}
		for direction, limit := range [2]int{max(0, at-window), min(len(standings)-1, at+window)} {
			step := 1
			if direction == 0 {
				step = -1
			}
			for j := at + step; (step < 0 && limit <= j) || (0 < step && j <= limit); j += step {
				if standings[j] == gitLineTaken {
					break
				}
				if standings[j] == gitLineAbsent {
					absents[direction] += 1
				} else {
					repeats[direction] += 1
				}
			}
			if absents[direction] == 0 {
				return false
			}
		}
		repeated, absent := repeats[0]+repeats[1], absents[0]+absents[1]
		return repeated*self.settings.ThinRunFactor < repeated+absent
	}
	takens := []int{}
	for i := start; i < end; i += 1 {
		switch standings[i-start] {
		case gitLineAbsent:
			self.mark(side, i, true)
		case gitLineRepeated:
			if outweighed(i - start) {
				self.mark(side, i, true)
				continue
			}
			takens = append(takens, i)
		default:
			takens = append(takens, i)
		}
	}
	return takens
}

// The search over the lines thinning took: their classes in both texts, where each lies in its text, and one
// frontier for each direction.
type gitSnakeSearch struct {
	texts  *gitLineTexts
	a      []int
	b      []int
	takens [2][]int
	ahead  *gitSnakeFrontier
	behind *gitSnakeFrontier
	// the cost at which the furthest-reaching point is taken
	costMax int
}

// A box of the search: the lines from a0 to a1 of the first text against b0 to b1 of the second, by index among the
// lines taken.
type gitSnakeBox struct {
	a0 int
	a1 int
	b0 int
	b1 int
}

// Where a box divides, and whether each half must be searched to a minimal diff.
type gitSnakeSplit struct {
	a             int
	b             int
	minimalBefore bool
	minimalAfter  bool
}

// The search for the lines thinning took (takens, by side).
func newGitSnakeSearch(texts *gitLineTexts, takens [2][]int) *gitSnakeSearch {
	classOf := func(side int) []int {
		classes := make([]int, len(takens[side]))
		for i, line := range takens[side] {
			classes[i] = texts.classes[side][line]
		}
		return classes
	}
	// every diagonal from one past the lowest to one past the highest
	diagonals := len(takens[0]) + len(takens[1]) + 3
	offset := len(takens[1]) + 1
	return &gitSnakeSearch{
		texts: texts, a: classOf(0), b: classOf(1), takens: takens,
		ahead:   &gitSnakeFrontier{reaches: make([]int, diagonals), offset: offset, forward: true},
		behind:  &gitSnakeFrontier{reaches: make([]int, diagonals), offset: offset},
		costMax: max(texts.settings.CostMax, gitDiffRootPowerOfTwo(diagonals)),
	}
}

// Marks the box's changed lines: its equal corners trimmed, an empty side's other lines all changed, else the box
// halved and each half settled.
func (self *gitSnakeSearch) settle(box gitSnakeBox, minimal bool) {
	for box.a0 < box.a1 && box.b0 < box.b1 && self.a[box.a0] == self.b[box.b0] {
		box.a0, box.b0 = box.a0+1, box.b0+1
	}
	for box.a0 < box.a1 && box.b0 < box.b1 && self.a[box.a1-1] == self.b[box.b1-1] {
		box.a1, box.b1 = box.a1-1, box.b1-1
	}
	switch {
	case box.a0 == box.a1:
		for j := box.b0; j < box.b1; j += 1 {
			self.texts.mark(1, self.takens[1][j], true)
		}
	case box.b0 == box.b1:
		for i := box.a0; i < box.a1; i += 1 {
			self.texts.mark(0, self.takens[0][i], true)
		}
	default:
		split := self.middle(box, minimal)
		self.settle(gitSnakeBox{a0: box.a0, a1: split.a, b0: box.b0, b1: split.b}, split.minimalBefore)
		self.settle(gitSnakeBox{a0: split.a, a1: box.a1, b0: split.b, b1: box.b1}, split.minimalAfter)
	}
}

// One direction's furthest reach on each diagonal k = x - y, as a first-text index: forward from the box's top left
// corner, backward from its bottom right. A frontier spans the diagonals from low to high of one parity; the one
// just past either end reads as no reach.
type gitSnakeFrontier struct {
	reaches []int
	offset  int
	forward bool
	low     int
	high    int
}

// The reach on diagonal k.
func (self *gitSnakeFrontier) reach(k int) int {
	return self.reaches[k+self.offset]
}

// Sets the reach on diagonal k.
func (self *gitSnakeFrontier) setReach(k int, x int) {
	self.reaches[k+self.offset] = x
}

// Whether diagonal k lies in the span.
func (self *gitSnakeFrontier) spans(k int) bool {
	return self.low <= k && k <= self.high
}

// The frontier at the box's corner: only its own diagonal, reaching the corner.
func (self *gitSnakeFrontier) start(k int, x int) {
	self.low, self.high = k, k
	self.setReach(k, x)
}

// One more edit: each end of the span moves out a diagonal where the box lets it and in a diagonal where it does not,
// so the span keeps its parity, and the diagonal just past each end reads as no reach.
func (self *gitSnakeFrontier) widen(lowest int, highest int) {
	none := -1
	if !self.forward {
		none = math.MaxInt
	}
	if lowest < self.low {
		self.low -= 1
		self.setReach(self.low-1, none)
	} else {
		self.low += 1
	}
	if self.high < highest {
		self.high += 1
		self.setReach(self.high+1, none)
	} else {
		self.high -= 1
	}
}

// Takes diagonal k one edit further, from whichever neighbor reaches further in this direction, then along its
// snake of equal lines within box; answers the reach and the snake's length.
func (self *gitSnakeFrontier) advance(k int, search *gitSnakeSearch, box gitSnakeBox) (int, int) {
	below, above := self.reach(k-1), self.reach(k+1)
	if self.forward {
		x := above
		if above <= below {
			x = below + 1
		}
		from := x
		for x < box.a1 && x-k < box.b1 && search.a[x] == search.b[x-k] {
			x += 1
		}
		self.setReach(k, x)
		return x, x - from
	}
	x := above - 1
	if below < above {
		x = below
	}
	from := x
	for box.a0 < x && box.b0 < x-k && search.a[x-1] == search.b[x-k-1] {
		x -= 1
	}
	self.setReach(k, x)
	return x, from - x
}

// Where box divides (see the file header's search row): the two frontiers advanced an edit at a time, forward and
// then backward, until they meet on a diagonal, or past their costs a heuristic picks the place.
func (self *gitSnakeSearch) middle(box gitSnakeBox, minimal bool) gitSnakeSplit {
	settings := self.texts.settings
	lowest, highest := box.a0-box.b1, box.a1-box.b0
	aheadMid, behindMid := box.a0-box.b0, box.a1-box.b1
	// the frontiers meet on the forward pass where the corners' diagonals differ by an odd count, else on the
	// backward pass
	oddDelta := (aheadMid-behindMid)&1 != 0
	self.ahead.start(aheadMid, box.a0)
	self.behind.start(behindMid, box.a1)
	for cost := 1; ; cost += 1 {
		longSnake := false
		for _, frontier := range []*gitSnakeFrontier{self.ahead, self.behind} {
			other := self.behind
			if !frontier.forward {
				other = self.ahead
			}
			frontier.widen(lowest, highest)
			for k := frontier.high; frontier.low <= k; k -= 2 {
				x, run := frontier.advance(k, self, box)
				if settings.SnakeLength < run {
					longSnake = true
				}
				if oddDelta != frontier.forward || !other.spans(k) {
					continue
				}
				if (frontier.forward && other.reach(k) <= x) || (!frontier.forward && x <= other.reach(k)) {
					return gitSnakeSplit{a: x, b: x - k, minimalBefore: true, minimalAfter: true}
				}
			}
		}
		if minimal {
			continue
		}
		if longSnake && settings.SnakeCost < cost {
			if split, ok := self.reachingSnake(box, cost, true); ok {
				return split
			}
			if split, ok := self.reachingSnake(box, cost, false); ok {
				return split
			}
		}
		if self.costMax <= cost {
			return self.furthest(box)
		}
	}
}

// The far-reaching path of one direction past the snake cost: on the diagonal whose reach, less its distance from
// the direction's middle diagonal, is the greatest past ReachFactor times the cost, and that ends on SnakeLength equal
// lines inside box. A forward one leaves the half before it minimal, a backward one the half after it.
func (self *gitSnakeSearch) reachingSnake(box gitSnakeBox, cost int, forward bool) (gitSnakeSplit, bool) {
	settings := self.texts.settings
	snake := settings.SnakeLength
	frontier, mid := self.ahead, box.a0-box.b0
	if !forward {
		frontier, mid = self.behind, box.a1-box.b1
	}
	best, found := 0, gitSnakeSplit{}
	for k := frontier.high; frontier.low <= k; k -= 2 {
		x := frontier.reach(k)
		y := x - k
		distance := k - mid
		if distance < 0 {
			distance = -distance
		}
		value, inside, equal := 0, false, false
		if forward {
			value = (x - box.a0) + (y - box.b0) - distance
			inside = box.a0+snake <= x && x < box.a1 && box.b0+snake <= y && y < box.b1
			equal = inside && slices.Equal(self.a[x-snake:x], self.b[y-snake:y])
		} else {
			value = (box.a1 - x) + (box.b1 - y) - distance
			inside = box.a0 < x && x <= box.a1-snake && box.b0 < y && y <= box.b1-snake
			equal = inside && slices.Equal(self.a[x:x+snake], self.b[y:y+snake])
		}
		if settings.ReachFactor*cost < value && best < value && equal {
			best = value
			found = gitSnakeSplit{a: x, b: y, minimalBefore: forward, minimalAfter: !forward}
		}
	}
	return found, 0 < best
}

// The furthest-reaching point once the cost bound is reached: forward, the point inside box with the greatest x + y;
// backward, the one with the least; whichever got further from its own corner, the backward one on a tie. The half
// on the found point's own side is searched minimal.
func (self *gitSnakeSearch) furthest(box gitSnakeBox) gitSnakeSplit {
	aheadSum, aheadX := -1, -1
	for k := self.ahead.high; self.ahead.low <= k; k -= 2 {
		x := min(self.ahead.reach(k), box.a1)
		y := x - k
		if box.b1 < y {
			x, y = box.b1+k, box.b1
		}
		if aheadSum < x+y {
			aheadSum, aheadX = x+y, x
		}
	}
	behindSum, behindX := math.MaxInt, math.MaxInt
	for k := self.behind.high; self.behind.low <= k; k -= 2 {
		x := max(box.a0, self.behind.reach(k))
		y := x - k
		if y < box.b0 {
			x, y = box.b0+k, box.b0
		}
		if x+y < behindSum {
			behindSum, behindX = x+y, x
		}
	}
	if (box.a1+box.b1)-behindSum < aheadSum-(box.a0+box.b0) {
		return gitSnakeSplit{a: aheadX, b: aheadSum - aheadX, minimalBefore: true}
	}
	return gitSnakeSplit{a: behindX, b: behindSum - behindX, minimalAfter: true}
}

// One run of a text's changed lines while it slides, from start to end, with the count of the text's unchanged lines
// above it: the other text's run in the same gap between paired unchanged lines is the one it lines up with.
type gitSlidingRun struct {
	start int
	end   int
	above int
}

// Moves the run up a line where the line above it equals its last, joining any run it then meets; false where it
// cannot move.
func (self *gitLineTexts) slideUp(side int, run *gitSlidingRun) bool {
	lines := self.lines[side]
	if run.start == 0 || string(lines[run.start-1]) != string(lines[run.end-1]) {
		return false
	}
	run.start, run.end = run.start-1, run.end-1
	self.mark(side, run.start, true)
	self.mark(side, run.end, false)
	run.above -= 1
	for self.marked(side, run.start-1) {
		run.start -= 1
	}
	return true
}

// Moves the run down a line where the line below it equals its first, joining any run it then meets; false where it
// cannot move.
func (self *gitLineTexts) slideDown(side int, run *gitSlidingRun) bool {
	lines := self.lines[side]
	if len(lines) <= run.end || string(lines[run.start]) != string(lines[run.end]) {
		return false
	}
	self.mark(side, run.start, false)
	self.mark(side, run.end, true)
	run.start, run.end = run.start+1, run.end+1
	run.above += 1
	for self.marked(side, run.end) {
		run.end += 1
	}
	return true
}

// Slides side's runs against the other text's (see the file header's sliding row).
func (self *gitLineTexts) slide(side int) {
	other := 1 - side
	// whether the other text holds changed lines after each count of its unchanged lines
	otherChanged := []bool{false}
	for i := range self.lines[other] {
		if self.marked(other, i) {
			otherChanged[len(otherChanged)-1] = true
		} else {
			otherChanged = append(otherChanged, false)
		}
	}
	count := len(self.lines[side])
	run := &gitSlidingRun{}
	for run.end < count && self.marked(side, run.end) {
		run.end += 1
	}
	for {
		if run.start < run.end {
			self.place(side, run, otherChanged)
		}
		if run.end == count {
			return
		}
		// the next gap: past one unchanged line
		run.start, run.end, run.above = run.end+1, run.end+1, run.above+1
		for run.end < count && self.marked(side, run.end) {
			run.end += 1
		}
	}
}

// Settles one run (see the file header's sliding and indent rows).
func (self *gitLineTexts) place(side int, run *gitSlidingRun, otherChanged []bool) {
	length, highestEnd, alignedEnd := 0, 0, -1
	for {
		length = run.end - run.start
		alignedEnd = -1
		for self.slideUp(side, run) {
		}
		highestEnd = run.end
		if otherChanged[run.above] {
			alignedEnd = run.end
		}
		for self.slideDown(side, run) {
			if otherChanged[run.above] {
				alignedEnd = run.end
			}
		}
		// a run that grew on the way may slide further: again until it holds still
		if length == run.end-run.start {
			break
		}
	}
	switch {
	case run.end == highestEnd:
		// it cannot move
	case alignedEnd != -1:
		for run.end != alignedEnd {
			self.slideUp(side, run)
		}
	case self.noIndentRule:
		// it stays at its lowest place
	default:
		lowestEnd := max(highestEnd, run.end-length-1, run.end-self.settings.IndentSlideMax)
		bestEnd, best := -1, gitSplitScore{}
		for end := lowestEnd; end <= run.end; end += 1 {
			score := self.splitScore(side, end).add(self.splitScore(side, end-length))
			if bestEnd == -1 || score.compare(best, self.settings) <= 0 {
				bestEnd, best = end, score
			}
		}
		for bestEnd < run.end {
			self.slideUp(side, run)
		}
	}
}

// A place's score under the indent rule: its summed indent and its penalty.
type gitSplitScore struct {
	indent  int
	penalty int
}

// Both edges' scores together.
func (self gitSplitScore) add(other gitSplitScore) gitSplitScore {
	return gitSplitScore{indent: self.indent + other.indent, penalty: self.penalty + other.penalty}
}

// Negative where this score is better than other's, 0 where they tie.
func (self gitSplitScore) compare(other gitSplitScore, settings *GitDiffSettings) int {
	sign := 0
	switch {
	case other.indent < self.indent:
		sign = 1
	case self.indent < other.indent:
		sign = -1
	}
	return settings.IndentWeight*sign + self.penalty - other.penalty
}

// A line's indent: its leading spaces and tabs as columns, IndentMax at most; -1 for a line of whitespace alone.
func (self *gitLineTexts) indentOf(line []byte) int {
	settings := self.settings
	columns := 0
	for _, c := range line {
		switch c {
		case ' ':
			columns += 1
		case '\t':
			columns += settings.TabWidth - columns%settings.TabWidth
		case '\n', '\r':
			// whitespace with no width
		default:
			return columns
		}
		if settings.IndentMax <= columns {
			return settings.IndentMax
		}
	}
	return -1
}

// The score of splitting side's lines just above line at (see the file header's indent row).
func (self *gitLineTexts) splitScore(side int, at int) gitSplitScore {
	settings := self.settings
	lines := self.lines[side]
	atEnd := len(lines) <= at
	indent := -1
	if !atEnd {
		indent = self.indentOf(lines[at])
	}
	// the blank lines next to the split's line in one direction, and the indent of the first line past them; a long
	// enough stretch of blanks reads as an indent of 0
	nearest := func(from int, step int) (int, int) {
		blanks := 0
		for i := from; 0 <= i && i < len(lines); i += step {
			if found := self.indentOf(lines[i]); found != -1 {
				return blanks, found
			}
			blanks += 1
			if blanks == settings.BlankMax {
				return blanks, 0
			}
		}
		return blanks, -1
	}
	blanksAbove, indentAbove := nearest(at-1, -1)
	blanksBelow, indentBelow := nearest(at+1, 1)
	penalty := 0
	if indentAbove == -1 && blanksAbove == 0 {
		penalty += settings.StartOfFilePenalty
	}
	if atEnd {
		penalty += settings.EndOfFilePenalty
	}
	blanksAfter := 0
	if indent == -1 {
		blanksAfter = 1 + blanksBelow
	}
	blanks := blanksAbove + blanksAfter
	penalty += settings.PostBlankWeight*blanksAfter - settings.TotalBlankBonus*blanks
	effective := indent
	if indent == -1 {
		effective = indentBelow
	}
	withBlanks := func(plain int, blank int) int {
		if blanks != 0 {
			return blank
		}
		return plain
	}
	switch {
	case effective == -1 || indentAbove == -1 || effective == indentAbove:
	case indentAbove < effective:
		penalty += withBlanks(-settings.RelativeIndentBonus, settings.RelativeIndentWithBlankPenalty)
	case indentBelow != -1 && effective < indentBelow:
		penalty += withBlanks(settings.RelativeOutdentPenalty, settings.RelativeOutdentWithBlankPenalty)
	default:
		penalty += withBlanks(settings.RelativeDedentPenalty, settings.RelativeDedentWithBlankPenalty)
	}
	return gitSplitScore{indent: effective, penalty: penalty}
}

// The changed runs in order: between each pair of unchanged lines the two texts hold, the changed lines of each.
func (self *gitLineTexts) changeRuns() []gitDiffChange {
	changes := []gitDiffChange{}
	n0, n1 := len(self.lines[0]), len(self.lines[1])
	for i, j := 0, 0; i < n0 || j < n1; {
		if !self.marked(0, i) && !self.marked(1, j) {
			i, j = i+1, j+1
			continue
		}
		change := gitDiffChange{Start1: i, Start2: j}
		for self.marked(0, i) {
			i += 1
		}
		for self.marked(1, j) {
			j += 1
		}
		change.Count1, change.Count2 = i-change.Start1, j-change.Start2
		changes = append(changes, change)
	}
	return changes
}

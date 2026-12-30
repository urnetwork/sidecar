package bash

import "context"

// Lines of a that became lines of b: a[from:to] and b[fromB:toB], one of them maybe empty.
type change struct {
	from, to, fromB, toB int
	// All that it takes and adds is lines that the options pass by.
	ignored bool
}

// Finds what differs between two lists of lines the way GNU's diff does, so that where several shortest answers are
// possible it is the same one: Myers' search from both ends, over the lines that can tell something, and each run of
// changes moved to where GNU's puts it.
type lineDiffer struct {
	ctx context.Context
	// The lines of each file as numbers, the same number for lines that count as the same.
	sides [2][]int
	// Which lines of each are changed, with one more at either end that never is.
	changed [2][]bool
	// How far the search goes for the shortest answer. Past it, it takes the furthest way found.
	costMax int
	// It looks at every line, and for ever for the shortest answer.
	minimal bool

	// The lines that are searched, with their places in the file.
	kept, places [2][]int
	// How far each diagonal was followed from the start and from the end.
	ahead, back []int
}

// The changes between two lists of lines. sameAhead and sameBehind are how many lines are the same bytes at the start and
// at the end, which are left out but for context of them.
func changesBetween(ctx context.Context, a []string, b []string, sameAhead int, sameBehind int, lineContext int, costMax int, minimal bool) []change {
	self := &lineDiffer{ctx: ctx, costMax: costMax, minimal: minimal}
	numbers := map[string]int{}
	begin := max(0, sameAhead-lineContext)
	cut := max(0, sameBehind-lineContext)
	for side, lines := range [][]string{a, b} {
		for _, line := range lines[begin : len(lines)-cut] {
			number, ok := numbers[line]
			if !ok {
				number = len(numbers)
				numbers[line] = number
			}
			self.sides[side] = append(self.sides[side], number)
		}
		self.changed[side] = make([]bool, len(self.sides[side])+2)
	}
	self.discard(len(numbers))
	diagonals := len(self.kept[0]) + len(self.kept[1]) + 3
	self.ahead, self.back = make([]int, diagonals), make([]int, diagonals)
	self.search(0, len(self.kept[0]), 0, len(self.kept[1]), minimal)
	self.settle(0)
	self.settle(1)
	changes := []change{}
	taken, added := self.changed[0][1:], self.changed[1][1:]
	for i, j := 0, 0; i < len(self.sides[0]) || j < len(self.sides[1]); {
		if !taken[i] && !added[j] {
			i, j = i+1, j+1
			continue
		}
		one := change{from: begin + i, fromB: begin + j}
		for taken[i] {
			i += 1
		}
		for added[j] {
			j += 1
		}
		one.to, one.toB = begin+i, begin+j
		changes = append(changes, one)
	}
	return changes
}

func (self *lineDiffer) mark(side int, at int) { self.changed[side][self.places[side][at]+1] = true }

// What a line is to the search.
const (
	lineCounts = iota
	// It has no like in the other file, and so is a change.
	lineAlone
	// It has very many there, and tells little where it stands among lines that are alone.
	lineCommon
)

// Leaves out of the search the lines that can't be matched, and in the midst of them those that match too much.
func (self *lineDiffer) discard(numberCount int) {
	counts := [2][]int{make([]int, numberCount), make([]int, numberCount)}
	for side, lines := range self.sides {
		for _, number := range lines {
			counts[side][number] += 1
		}
	}
	for side, lines := range self.sides {
		// about the square root of the lines, five at least
		many := 5
		for left := len(lines) / 64 >> 2; 0 < left; left >>= 2 {
			many *= 2
		}
		kinds := make([]int, len(lines))
		for i, number := range lines {
			switch count := counts[1-side][number]; {
			case count == 0:
				kinds[i] = lineAlone
			case many < count:
				kinds[i] = lineCommon
			}
		}
		for i := 0; i < len(kinds); i++ {
			if kinds[i] == lineCommon {
				// not among lines that are alone
				kinds[i] = lineCounts
			} else if kinds[i] == lineAlone {
				i += thinRun(kinds[i:]) - 1
			}
		}
		for i, number := range lines {
			if kinds[i] != lineCounts && !self.minimal {
				self.changed[side][i+1] = true
				continue
			}
			self.kept[side], self.places[side] = append(self.kept[side], number), append(self.places[side], i)
		}
	}
}

// Keeps in the search the common lines of a run that begins with one that is alone, where they are at its ends, many, or
// beside each other. It answers how long the run is.
func thinRun(kinds []int) int {
	length, commons := 0, 0
	for length < len(kinds) && kinds[length] != lineCounts {
		if kinds[length] == lineCommon {
			commons += 1
		}
		length += 1
	}
	for kinds[length-1] == lineCommon {
		length, commons = length-1, commons-1
		kinds[length] = lineCounts
	}
	run := kinds[:length]
	if length < commons*4 {
		for i, kind := range run {
			if kind == lineCommon {
				run[i] = lineCounts
			}
		}
		return length
	}
	// so many together that they aren't left out: about the square root of a quarter of the run
	together := 1
	for left := length >> 2 >> 2; 0 < left; left >>= 2 {
		together <<= 1
	}
	together += 1
	for i := 0; i < length; i++ {
		end := i
		for end < length && run[end] == lineCommon {
			end += 1
		}
		if together <= end-i {
			for ; i < end; i++ {
				run[i] = lineCounts
			}
		}
		i = max(i, end)
	}
	// from each end up to three alone in a row, or one that is alone after eight
	for _, place := range []func(i int) int{func(i int) int { return i }, func(i int) int { return length - 1 - i }} {
		alone := 0
		for i := 0; i < length && alone < 3; i++ {
			kind := &run[place(i)]
			if 8 <= i && *kind == lineAlone {
				break
			}
			switch *kind {
			case lineCommon:
				*kind, alone = lineCounts, 0
			case lineCounts:
				alone = 0
			default:
				alone += 1
			}
		}
	}
	return length
}

// Marks what differs between kept[0][fromA:toA] and kept[1][fromB:toB].
func (self *lineDiffer) search(fromA int, toA int, fromB int, toB int, minimal bool) {
	a, b := self.kept[0], self.kept[1]
	for fromA < toA && fromB < toB && a[fromA] == b[fromB] {
		fromA, fromB = fromA+1, fromB+1
	}
	for fromA < toA && fromB < toB && a[toA-1] == b[toB-1] {
		toA, toB = toA-1, toB-1
	}
	if fromA == toA || fromB == toB || self.ctx.Err() != nil {
		for ; fromB < toB; fromB++ {
			self.mark(1, fromB)
		}
		for ; fromA < toA; fromA++ {
			self.mark(0, fromA)
		}
		return
	}
	x, y, firstMinimal, secondMinimal := self.middle(fromA, toA, fromB, toB, minimal)
	self.search(fromA, x, fromB, y, firstMinimal)
	self.search(x, toA, y, toB, secondMinimal)
}

// A place that a shortest way from one corner to the other goes through, and whether each half of the way is to be the
// shortest too. A diagonal is a place in a less one in b.
func (self *lineDiffer) middle(fromA int, toA int, fromB int, toB int, minimal bool) (x int, y int, firstMinimal bool, secondMinimal bool) {
	const farthest = int(^uint(0) >> 1)
	a, b := self.kept[0], self.kept[1]
	zero := len(b) + 1
	ahead, back := self.ahead, self.back
	least, most := fromA-toB, toA-fromB
	start, end := fromA-fromB, toA-toB
	aheadLeast, aheadMost, backLeast, backMost := start, start, end, end
	odd := (start-end)%2 != 0
	ahead[zero+start], back[zero+end] = fromA, toA
	for cost := 1; ; cost++ {
		if least < aheadLeast {
			aheadLeast -= 1
			ahead[zero+aheadLeast-1] = -1
		} else {
			aheadLeast += 1
		}
		if aheadMost < most {
			aheadMost += 1
			ahead[zero+aheadMost+1] = -1
		} else {
			aheadMost -= 1
		}
		for diagonal := aheadMost; aheadLeast <= diagonal; diagonal -= 2 {
			x := max(ahead[zero+diagonal-1]+1, ahead[zero+diagonal+1])
			for x < toA && x-diagonal < toB && a[x] == b[x-diagonal] {
				x += 1
			}
			ahead[zero+diagonal] = x
			if odd && backLeast <= diagonal && diagonal <= backMost && back[zero+diagonal] <= x {
				return x, x - diagonal, true, true
			}
		}
		if least < backLeast {
			backLeast -= 1
			back[zero+backLeast-1] = farthest
		} else {
			backLeast += 1
		}
		if backMost < most {
			backMost += 1
			back[zero+backMost+1] = farthest
		} else {
			backMost -= 1
		}
		for diagonal := backMost; backLeast <= diagonal; diagonal -= 2 {
			x := min(back[zero+diagonal-1], back[zero+diagonal+1]-1)
			for fromA < x && fromB < x-diagonal && a[x-1] == b[x-diagonal-1] {
				x -= 1
			}
			back[zero+diagonal] = x
			if !odd && aheadLeast <= diagonal && diagonal <= aheadMost && x <= ahead[zero+diagonal] {
				return x, x - diagonal, true, true
			}
		}
		if self.ctx.Err() != nil {
			return toA, fromB, true, true
		}
		if minimal || cost < self.costMax {
			continue
		}
		// long enough: the end that got further
		aheadBest, aheadX := -1, 0
		for diagonal := aheadMost; aheadLeast <= diagonal; diagonal -= 2 {
			x := min(ahead[zero+diagonal], toA)
			y := x - diagonal
			if toB < y {
				x, y = toB+diagonal, toB
			}
			if aheadBest < x+y {
				aheadBest, aheadX = x+y, x
			}
		}
		backBest, backX := farthest, 0
		for diagonal := backMost; backLeast <= diagonal; diagonal -= 2 {
			x := max(fromA, back[zero+diagonal])
			y := x - diagonal
			if y < fromB {
				x, y = fromB+diagonal, fromB
			}
			if x+y < backBest {
				backBest, backX = x+y, x
			}
		}
		if toA+toB-backBest < aheadBest-(fromA+fromB) {
			return aheadX, aheadBest - aheadX, true, false
		}
		return backX, backBest - backX, false, true
	}
}

// Moves each run of changed lines of a side to the runs before it that it can join, then as far down as equal lines let
// it, and back beside a change of the other side where it met one.
func (self *lineDiffer) settle(side int) {
	lines, changed, other := self.sides[side], self.changed[side], self.changed[1-side]
	// places are one more than the lines', so that there is one before the first
	i, j, end := 1, 1, len(lines)+1
	equal := func(x int, y int) bool { return lines[x-1] == lines[y-1] }
	for {
		for i < end && !changed[i] {
			for other[j] {
				j += 1
			}
			i, j = i+1, j+1
		}
		if i == end {
			return
		}
		start := i
		for i += 1; changed[i]; i++ {
		}
		for other[j] {
			j += 1
		}
		beside := end
		for length := -1; length != i-start; {
			length = i - start
			for 1 < start && equal(start-1, i-1) {
				start, i = start-1, i-1
				changed[start], changed[i] = true, false
				for changed[start-1] {
					start -= 1
				}
				for j -= 1; other[j]; j-- {
				}
			}
			if beside = end; other[j-1] {
				beside = i
			}
			for i != end && equal(start, i) {
				changed[start], changed[i] = false, true
				start, i = start+1, i+1
				for changed[i] {
					i += 1
				}
				for j += 1; other[j]; j++ {
					beside = i
				}
			}
		}
		for beside < i {
			start, i = start-1, i-1
			changed[start], changed[i] = true, false
			for j -= 1; other[j]; j-- {
			}
		}
	}
}

// Lines of one text that are other lines in the next: [From:To] of the first and [FromB:ToB] of the second, one of them
// maybe empty.
type LineChange struct {
	From, To, FromB, ToB int
}

// What differs between two lists of lines, as diff finds it.
func LineChanges(ctx context.Context, a []string, b []string) []LineChange {
	changes := []LineChange{}
	for _, one := range changesBetween(ctx, a, b, 0, 0, 0, DefaultSettings().DifferenceCost, false) {
		changes = append(changes, LineChange{From: one.from, To: one.to, FromB: one.fromB, ToB: one.toB})
	}
	return changes
}

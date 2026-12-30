package bash

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"unicode"
	"unicode/utf8"
)

// Runs a regular expression that Go's engine can't: with back-references, looks to either side, words' edges in any
// script, or a text that isn't UTF-8. It tries one way after another. A place in the program is tried once at a place in
// the text, since it would end as it did before, so that the work grows as Go's does. Only a back-reference can't be held
// to that, for which the run asks its context whether to go on.
type regexProgram struct {
	steps []regexStep
	// How many places it keeps: two for each group, and those where repeats began.
	placeCount int
	references bool
	// The bytes that a match can begin with, nil for any.
	first *[256]bool
	// It matches at the text's start or nowhere.
	anchored bool
}

type regexStep struct {
	operation regexStepKind
	// Where it goes on, and for a fork where else.
	next, other int
	node        *regexNode
	place       int
}

type regexStepKind int

const (
	regexStepMatch regexStepKind = iota
	regexStepSet
	regexStepEdge
	regexStepFork
	regexStepPlace
	// A repeat that matched nothing goes no further.
	regexStepProgress
	regexStepReference
	// The steps from next on are a program of their own, up to a match.
	regexStepLook
	regexStepAtomic
	regexStepGo
)

var errRegexSize = errors.New("Regular expression too big")

type regexCompiler struct {
	program *regexProgram
	most    int
	err     error
}

func (self *regexNode) program(groupCount int, most int) (*regexProgram, error) {
	compiler := &regexCompiler{program: &regexProgram{placeCount: 2 * (groupCount + 1)}, most: most}
	compiler.node(self)
	compiler.add(regexStep{operation: regexStepMatch})
	if compiler.err != nil {
		return nil, compiler.err
	}
	program := compiler.program
	starts := &[256]bool{}
	if self.beginsWith(starts) {
		program.first = starts
	}
	program.anchored = self.isAnchored()
	return program, nil
}

func (self *regexNode) isAnchored() bool {
	switch self.operation {
	case regexOpTextStart:
		return true
	case regexOpSequence, regexOpGroup:
		return 0 < len(self.nodes) && self.nodes[0].isAnchored()
	}
	return false
}

// Notes the bytes that the node's match can begin with. It answers whether those are all there are.
func (self *regexNode) beginsWith(starts *[256]bool) bool {
	switch self.operation {
	case regexOpSet:
		for c := range 256 {
			if c < 0x80 && self.set.contains(rune(c)) || 0x80 <= c {
				starts[c] = true
			}
		}
		return true
	case regexOpGroup, regexOpAtomic:
		return self.nodes[0].beginsWith(starts)
	case regexOpRepeat:
		return 0 < self.least && self.nodes[0].beginsWith(starts)
	case regexOpChoice:
		for _, one := range self.nodes {
			if !one.beginsWith(starts) {
				return false
			}
		}
		return true
	case regexOpSequence:
		for _, one := range self.nodes {
			switch one.operation {
			case regexOpWordStart, regexOpBoundary, regexOpTextStart, regexOpLineStart, regexOpNoBoundary, regexOpWordEnd, regexOpWordStartHalf, regexOpWordEndHalf:
				// takes no character
				continue
			}
			return one.beginsWith(starts)
		}
	}
	return false
}

func (self *regexCompiler) add(step regexStep) int {
	if self.most < len(self.program.steps) {
		self.err = errRegexSize
		return 0
	}
	if step.next == 0 {
		step.next = len(self.program.steps) + 1
	}
	self.program.steps = append(self.program.steps, step)
	return len(self.program.steps) - 1
}

func (self *regexCompiler) node(node *regexNode) {
	if self.err != nil {
		return
	}
	steps := func() int { return len(self.program.steps) }
	switch node.operation {
	case regexOpEmpty:
	case regexOpSet:
		self.add(regexStep{operation: regexStepSet, node: node})
	case regexOpGroup:
		self.add(regexStep{operation: regexStepPlace, place: 2 * node.group})
		self.node(node.nodes[0])
		self.add(regexStep{operation: regexStepPlace, place: 2*node.group + 1})
	case regexOpKeep:
		self.add(regexStep{operation: regexStepPlace, place: 0})
	case regexOpReference:
		self.program.references = true
		self.add(regexStep{operation: regexStepReference, node: node})
	case regexOpSequence:
		for _, one := range node.nodes {
			self.node(one)
		}
	case regexOpChoice:
		ends := []int{}
		for i, one := range node.nodes {
			if i == len(node.nodes)-1 {
				self.node(one)
				break
			}
			fork := self.add(regexStep{operation: regexStepFork})
			self.node(one)
			ends = append(ends, self.add(regexStep{operation: regexStepGo}))
			if self.err != nil {
				return
			}
			self.program.steps[fork].other = steps()
		}
		for _, end := range ends {
			self.program.steps[end].next = steps()
		}
	case regexOpLook, regexOpAtomic:
		kind := regexStepLook
		if node.operation == regexOpAtomic {
			kind = regexStepAtomic
		}
		at := self.add(regexStep{operation: kind, node: node})
		self.node(node.nodes[0])
		self.add(regexStep{operation: regexStepMatch})
		if self.err == nil {
			self.program.steps[at].other = steps()
		}
	case regexOpRepeat:
		self.repeat(node)
	default:
		self.add(regexStep{operation: regexStepEdge, node: node})
	}
}

func (self *regexCompiler) repeat(node *regexNode) {
	if node.possessive {
		plain := *node
		plain.possessive = false
		self.node(&regexNode{operation: regexOpAtomic, nodes: []*regexNode{&plain}})
		return
	}
	inner := node.nodes[0]
	for range node.least {
		if self.node(inner); self.err != nil {
			return
		}
	}
	steps := func() int { return len(self.program.steps) }
	// a fork goes on with next first
	fork := func() int { return self.add(regexStep{operation: regexStepFork}) }
	lead := func(fork int, out int) {
		if self.err != nil {
			return
		}
		step := &self.program.steps[fork]
		if step.other = out; node.lazy {
			step.next, step.other = step.other, step.next
		}
	}
	if node.most < 0 {
		place := self.program.placeCount
		self.program.placeCount += 1
		start := fork()
		self.add(regexStep{operation: regexStepPlace, place: place})
		self.node(inner)
		progress := self.add(regexStep{operation: regexStepProgress, place: place})
		if self.err != nil {
			return
		}
		self.program.steps[progress].other = start
		lead(start, steps())
		return
	}
	forks := []int{}
	for i := node.least; i < node.most && self.err == nil; i++ {
		forks = append(forks, fork())
		self.node(inner)
	}
	for _, one := range forks {
		lead(one, steps())
	}
}

const regexPageBits = 12

// One search of a text.
type regexSearch struct {
	program *regexProgram
	regex   *regex
	text    []byte
	// Where the search began, for \G.
	from int
	// What was tried, a bit for each step at each place, in pages made as they are needed.
	pages     map[int]*[1 << regexPageBits / 64]uint64
	pageCount int
	*regexWork
}

// What a search has done, the parts of its program together.
type regexWork struct {
	tries   int
	stopped bool
}

type regexTry struct {
	step, at int
	// Not a try but a place's value to put back.
	place, value int
}

// Whether a step was tried at a place already. It notes that it is now.
func (self *regexSearch) tried(step int, at int) bool {
	bit := at*len(self.program.steps) + step
	page := self.pages[bit>>regexPageBits]
	if page == nil {
		if self.pageCount <= len(self.pages) {
			// no room to note more
			return false
		}
		page = &[1 << regexPageBits / 64]uint64{}
		self.pages[bit>>regexPageBits] = page
	}
	word, mask := bit&(1<<regexPageBits-1)/64, uint64(1)<<(bit%64)
	if page[word]&mask != 0 {
		return true
	}
	page[word] |= mask
	return false
}

// Whether the search goes on.
func (self *regexSearch) goes() bool {
	if self.tries += 1; self.tries%(16*1024) == 0 && !self.stopped {
		if self.regex.ctx != nil {
			self.stopped = self.regex.ctx.Err() != nil
		} else {
			self.stopped = self.regex.tryCount < self.tries
		}
	}
	return !self.stopped
}

func (self *regexSearch) character(at int) (c rune, size int) {
	if !self.regex.unicode {
		return rune(self.text[at]), 1
	}
	c, size = utf8.DecodeRune(self.text[at:])
	if c == utf8.RuneError && size == 1 {
		return -1, 1
	}
	return c, size
}

func (self *regexSearch) sizeBefore(at int) int {
	if !self.regex.unicode {
		return 1
	}
	_, size := utf8.DecodeLastRune(self.text[:at])
	return size
}

func (self *regexSearch) isWordBefore(at int) bool {
	if at == 0 {
		return false
	}
	if !self.regex.unicode {
		return self.regex.word.contains(rune(self.text[at-1]))
	}
	c, size := utf8.DecodeLastRune(self.text[:at])
	return !(c == utf8.RuneError && size == 1) && self.regex.word.contains(c)
}

func (self *regexSearch) isWordAfter(at int) bool {
	if at == len(self.text) {
		return false
	}
	c, _ := self.character(at)
	return self.regex.word.contains(c)
}

// Whether at is within a character, or beside a byte that is none: what Rust takes for no edge of a word at all.
func (self *regexSearch) isBroken(at int, isBefore bool) bool {
	if !self.regex.unicode || !self.regex.rust {
		return false
	}
	c, size := utf8.DecodeRune(self.text[at:])
	if isBefore {
		c, size = utf8.DecodeLastRune(self.text[:at])
	}
	return c == utf8.RuneError && size == 1
}

func (self *regexSearch) isEdge(node *regexNode, at int) bool {
	if node.bytes {
		isWord := func(at int) bool {
			return 0 <= at && at < len(self.text) && (self.text[at] == '_' || '0' <= self.text[at] && self.text[at] <= '9' || 'a' <= self.text[at]|0x20 && self.text[at]|0x20 <= 'z')
		}
		before, after := isWord(at-1), isWord(at)
		switch node.operation {
		case regexOpBoundary:
			return before != after
		case regexOpNoBoundary:
			return before == after
		case regexOpWordStart:
			return !before && after
		case regexOpWordEnd:
			return before && !after
		case regexOpWordStartHalf:
			return !before
		case regexOpWordEndHalf:
			return !after
		}
	}
	switch node.operation {
	case regexOpTextStart:
		return at == 0
	case regexOpTextEnd:
		return at == len(self.text)
	case regexOpLastLineEnd:
		return at == len(self.text) || at == len(self.text)-1 && self.text[at] == '\n'
	case regexOpLineStart:
		return at == 0 || self.text[at-1] == '\n'
	case regexOpLineEnd:
		return at == len(self.text) || self.text[at] == '\n'
	case regexOpBoundary:
		return self.isWordBefore(at) != self.isWordAfter(at)
	case regexOpNoBoundary:
		return self.isWordBefore(at) == self.isWordAfter(at) && !self.isBroken(at, true) && !self.isBroken(at, false)
	case regexOpWordStart:
		return !self.isWordBefore(at) && self.isWordAfter(at)
	case regexOpWordEnd:
		return self.isWordBefore(at) && !self.isWordAfter(at)
	case regexOpWordStartHalf:
		return !self.isWordBefore(at) && !self.isBroken(at, true)
	case regexOpWordEndHalf:
		return !self.isWordAfter(at) && !self.isBroken(at, false)
	case regexOpContinue:
		return at == self.from
	}
	return false
}

// How far a group's text goes from at, -1 where it isn't there.
func (self *regexSearch) again(node *regexNode, places []int, at int) int {
	from, to := places[2*node.group], places[2*node.group+1]
	if from < 0 || to < from {
		return -1
	}
	text := self.text[from:to]
	if !node.fold {
		if len(self.text)-at < len(text) || string(self.text[at:at+len(text)]) != string(text) {
			return -1
		}
		return at + len(text)
	}
	for 0 < len(text) {
		if at == len(self.text) {
			return -1
		}
		x, size := rune(text[0]), 1
		if self.regex.unicode {
			x, size = utf8.DecodeRune(text)
		}
		y, step := self.character(at)
		if x != y && !(self.regex.unicode || x < 0x80 && y < 0x80 && 0 <= y) || x != y && unicode.ToLower(unicode.ToUpper(x)) != unicode.ToLower(unicode.ToUpper(y)) {
			return -1
		}
		text, at = text[size:], at+step
	}
	return at
}

// Tries the steps from one on at a place of the text. It answers where the match ends, -1 for none, and leaves the
// groups' places in places. end is where it has to end, -1 for anywhere.
func (self *regexSearch) run(step int, at int, places []int, longest bool, end int) int {
	notes := !self.program.references && end < 0
	best, kept := -1, []int(nil)
	tries := []regexTry{{step: step, at: at, place: -1}}
	set := func(place int, value int) {
		tries = append(tries, regexTry{place: place, value: places[place]})
		places[place] = value
	}
	for 0 < len(tries) {
		try := tries[len(tries)-1]
		tries = tries[:len(tries)-1]
		if 0 <= try.place {
			places[try.place] = try.value
			continue
		}
		step, at := try.step, try.at
	along:
		for self.goes() {
			if notes && self.tried(step, at) {
				break
			}
			one := &self.program.steps[step]
			step = one.next
			switch one.operation {
			case regexStepSet:
				if at == len(self.text) {
					break along
				}
				c, size := self.character(at)
				if one.node.set.raw {
					c, size = rune(self.text[at]), 1
				}
				if !one.node.set.contains(c) {
					break along
				}
				at += size
			case regexStepEdge:
				if !self.isEdge(one.node, at) {
					break along
				}
			case regexStepFork:
				tries = append(tries, regexTry{step: one.other, at: at, place: -1})
			case regexStepPlace:
				set(one.place, at)
			case regexStepProgress:
				if places[one.place] != at {
					step = one.other
				}
			case regexStepReference:
				if at = self.again(one.node, places, at); at < 0 {
					break along
				}
			case regexStepLook, regexStepAtomic:
				inner := slices.Clone(places)
				found := -1
				if one.node.behind {
					// back by as many characters as it may have
					for from, count := at, 0; found < 0 && self.goes(); count++ {
						if one.node.least <= count {
							found = self.within().run(one.next, from, inner, false, at)
						}
						if from == 0 || 0 <= one.node.most && one.node.most <= count {
							break
						}
						from -= self.sizeBefore(from)
					}
				} else {
					found = self.within().run(one.next, at, inner, false, -1)
				}
				if (0 <= found) == one.node.negative {
					break along
				}
				if !one.node.negative {
					for place, value := range inner {
						if places[place] != value {
							set(place, value)
						}
					}
				}
				if step = one.other; one.operation == regexStepAtomic {
					at = found
				}
			case regexStepMatch:
				if 0 <= end && at != end {
					break along
				}
				if !longest {
					return at
				}
				if best < at {
					best, kept = at, slices.Clone(places)
				}
				if at == len(self.text) {
					tries = nil
				}
				break along
			}
		}
		if self.stopped {
			return -1
		}
	}
	if 0 <= best {
		copy(places, kept)
	}
	return best
}

// A search for a part of the program, which notes its own tries.
func (self *regexSearch) within() *regexSearch {
	inner := *self
	inner.pages = map[int]*[1 << regexPageBits / 64]uint64{}
	return &inner
}

// The first match from a place on: the places of it and its groups, nil for none.
func (self *regexSearch) find(from int, longest bool) []int {
	self.from = from
	places := make([]int, self.program.placeCount)
	for at := from; at <= len(self.text) && !self.stopped; {
		if self.program.anchored && 0 < at {
			break
		}
		if self.program.first != nil {
			for at < len(self.text) && !self.program.first[self.text[at]] {
				at += 1
			}
			if at == len(self.text) {
				break
			}
		}
		for i := range places {
			places[i] = -1
		}
		places[0] = at
		if end := self.run(0, at, places, longest, -1); 0 <= end {
			places[1] = end
			return places[:2*(self.regex.groupCount+1)]
		}
		if at == len(self.text) {
			break
		}
		at += self.step(at)
	}
	return nil
}

// How far the next place is where a match may begin. Rust's may begin within a character, where only an empty one does.
func (self *regexSearch) step(at int) int {
	if self.regex.rust {
		return 1
	}
	_, size := self.character(at)
	return size
}

// A pattern that is ready to match: by Go's engine wherever that finds the same.
type regex struct {
	node       *regexNode
	source     string
	groupCount int
	// The names of groups, by their numbers.
	groupNames map[int]string
	// What a person is told of the pattern, though it stands.
	warnings []string

	fast    *regexp.Regexp
	program *regexProgram
	// The text is UTF-8, and not bytes.
	unicode bool
	// Rust's, as ripgrep has it, and whether it takes a text of nothing.
	rust, mayBeEmpty bool
	word             *regexSet
	// POSIX's longest match, and not the first way that matches.
	longest bool
	// It asks for the edge of a word, which Go's engine knows in ASCII alone.
	edges bool

	// It has characters that stand for themselves, and capital ones.
	hasLiteral, hasUpper bool

	// Others, of which one that matches will do.
	either []*regex

	// The same pattern for whole numbers alone, nil where it is taken as it is written, and on which sides that one asks.
	whole                     *regex
	numberBefore, numberAfter bool

	ctx context.Context
	// How many steps a search may take where there is no ctx to end it, and how many pages note them.
	tryCount, pageCount int
}

// Whether Go's engine finds all matches of a text. It goes on from an empty one by a character, and Rust's by a byte.
func (self *regex) isFastForAll(text []byte) bool {
	return self.isFast(text) && (!self.mayBeEmpty || !slices.ContainsFunc(text, func(c byte) bool { return 0x80 <= c }))
}

// Whether Go's engine finds what is first in a text.
func (self *regex) isFast(text []byte) bool {
	if self.fast == nil {
		return false
	}
	ascii := true
	for _, c := range text {
		if 0x80 <= c {
			ascii = false
			break
		}
	}
	return ascii || self.unicode && !self.edges && utf8.Valid(text)
}

func (self *regex) search(text []byte) *regexSearch {
	return &regexSearch{program: self.program, regex: self, text: text, pages: map[int]*[1 << regexPageBits / 64]uint64{}, pageCount: self.pageCount, regexWork: &regexWork{}}
}

// Calls visit with each match, one after another, until it answers false. An empty one right after another isn't one.
func (self *regex) each(text []byte, visit func(places []int) bool) {
	last := -1
	for from := 0; from <= len(text); {
		search := self.search(text)
		places := search.find(from, self.longest)
		if places == nil {
			return
		}
		if places[0] != places[1] || places[1] != last {
			last = places[1]
			if !visit(slices.Clone(places)) {
				return
			}
		}
		if from < places[1] {
			from = places[1]
			continue
		}
		if from = places[1]; from == len(text) {
			return
		}
		from += search.step(from)
	}
}

func (self *regex) Match(text []byte) bool {
	for _, one := range self.either {
		if one.Match(text) {
			return true
		}
	}
	if self.isFast(text) {
		return self.fast.Match(text)
	}
	return self.search(text).find(0, false) != nil
}

func (self *regex) MatchString(text string) bool { return self.Match([]byte(text)) }

// The places of the first match and of its groups, -1 for a group that has none, and nil for no match.
func (self *regex) FindSubmatchIndex(text []byte) []int {
	if self.isFast(text) {
		return self.fast.FindSubmatchIndex(text)
	}
	return self.search(text).find(0, self.longest)
}

// Where the match is that begins last before the text's end, as far as it goes from there, and -1 for none.
func (self *regex) last(text []byte) (from int, to int) {
	search := self.search(text)
	places := make([]int, self.program.placeCount)
	for at := len(text) - 1; 0 <= at && !search.stopped; at-- {
		if self.program.anchored && 0 < at || self.program.first != nil && !self.program.first[text[at]] || self.unicode && !utf8.RuneStart(text[at]) {
			continue
		}
		for i := range places {
			places[i] = -1
		}
		if end := search.run(0, at, places, self.longest, -1); 0 <= end {
			return at, end
		}
	}
	return -1, -1
}

// The places of up to count matches, all for less than 0.
func (self *regex) FindAllSubmatchIndex(text []byte, count int) [][]int {
	if self.isFastForAll(text) {
		return self.fast.FindAllSubmatchIndex(text, count)
	}
	all := [][]int{}
	if count != 0 {
		self.each(text, func(places []int) bool {
			all = append(all, places)
			return len(all) != count
		})
	}
	return all
}

func (self *regex) FindAllIndex(text []byte, count int) [][]int {
	if self.isFastForAll(text) {
		return self.fast.FindAllIndex(text, count)
	}
	all := self.FindAllSubmatchIndex(text, count)
	for i := range all {
		all[i] = all[i][:2]
	}
	return all
}

func (self *regex) NumSubexp() int { return self.groupCount }

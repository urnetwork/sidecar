package bash

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// What a part of a regular expression is.
type regexOperation int

const (
	regexOpEmpty regexOperation = iota
	// One character of a set.
	regexOpSet
	// The ends of the text, and of each line in it.
	regexOpTextStart
	regexOpTextEnd
	// The end, or before a newline that ends the text, as Perl's $ is.
	regexOpLastLineEnd
	regexOpLineStart
	regexOpLineEnd
	regexOpBoundary
	regexOpNoBoundary
	regexOpWordStart
	regexOpWordEnd
	// No word's character before, or after. Rust's alone.
	regexOpWordStartHalf
	regexOpWordEndHalf
	regexOpGroup
	// The text that a group matched, again.
	regexOpReference
	regexOpSequence
	regexOpChoice
	regexOpRepeat
	// What follows or stands before, which isn't part of the match.
	regexOpLook
	// Matched in one way alone, that is kept.
	regexOpAtomic
	// The match begins here, whatever came before.
	regexOpKeep
	// Where the last match ended.
	regexOpContinue
)

type regexNode struct {
	operation regexOperation
	set       *regexSet
	nodes     []*regexNode
	// The number of a group, or the one a reference means.
	group int
	// How often a repeat may be, -1 for no end.
	least, most      int
	lazy, possessive bool
	// Of a look: for what isn't there, and to the left.
	negative, behind bool
	fold             bool
	// Of a word's edge: in bytes of ASCII, whatever the text is.
	bytes bool
	// Where a reference stands in the pattern.
	place int
}

// A set of characters.
type regexSet struct {
	has func(c rune) bool
	// As Go's regexp writes it, "" for one that it can't.
	text string
	// It takes a byte, though the text is UTF-8.
	raw bool
	// The answers for the first 256.
	low [4]uint64
}

func newRegexSet(has func(c rune) bool, text string) *regexSet {
	set := &regexSet{has: has, text: text}
	for c := range rune(256) {
		if has(c) {
			set.low[c/64] |= 1 << (c % 64)
		}
	}
	return set
}

func (self *regexSet) contains(c rune) bool {
	switch {
	case c < 0:
		// a byte that is no character
		return false
	case c < 256:
		return self.low[c/64]&(1<<(c%64)) != 0
	}
	return self.has(c)
}

func (self *regexSet) negated() *regexSet {
	text := ""
	switch {
	case strings.HasPrefix(self.text, "[^"):
		text = "[" + self.text[2:]
	case strings.HasPrefix(self.text, "["):
		text = "[^" + self.text[1:]
	case self.text != "":
		text = "[^" + self.text + "]"
	}
	negated := newRegexSet(func(c rune) bool { return !self.has(c) }, text)
	negated.raw = self.raw
	return negated
}

// Sets together.
func joinRegexSets(sets ...*regexSet) *regexSet {
	if len(sets) == 1 {
		return sets[0]
	}
	text := strings.Builder{}
	for _, one := range sets {
		inner, ok := strings.CutPrefix(one.text, "[")
		if ok {
			inner = strings.TrimSuffix(inner, "]")
		}
		if one.text == "" || strings.HasPrefix(inner, "^") {
			text.Reset()
			break
		}
		text.WriteString(inner)
	}
	joined := ""
	if 0 < text.Len() {
		joined = "[" + text.String() + "]"
	}
	return newRegexSet(func(c rune) bool {
		return slices.ContainsFunc(sets, func(one *regexSet) bool { return one.contains(c) })
	}, joined)
}

func regexCharacter(c rune) *regexSet {
	return newRegexSet(func(other rune) bool { return other == c }, regexCharacterText(c))
}

func regexCharacterText(c rune) string {
	switch {
	case '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == ' ' || c == '_':
		return string(c)
	case ' ' < c && c < 0x7f:
		return `\` + string(c)
	}
	return `\x{` + strconv.FormatInt(int64(c), 16) + `}`
}

func regexRange(from rune, to rune) *regexSet {
	return newRegexSet(func(c rune) bool { return from <= c && c <= to }, "["+regexCharacterText(from)+"-"+regexCharacterText(to)+"]")
}

// The characters of some of Unicode's tables, with what stands beside them.
func regexTables(names string, tables ...*unicode.RangeTable) *regexSet {
	return newRegexSet(func(c rune) bool { return unicode.IsOneOf(tables, c) }, "["+names+"]")
}

// A set with the other case of each of its letters. Outside of Unicode only the first 128 have one.
func (self *regexSet) folded(inUnicode bool) *regexSet {
	text := ""
	if self.text != "" {
		text = "(?i:" + self.text + ")"
	}
	folded := newRegexSet(func(c rune) bool {
		if self.has(c) {
			return true
		}
		if !inUnicode {
			return 'a' <= c && c <= 'z' && self.has(c-'a'+'A') || 'A' <= c && c <= 'Z' && self.has(c-'A'+'a')
		}
		for other := unicode.SimpleFold(c); other != c; other = unicode.SimpleFold(other) {
			if self.has(other) {
				return true
			}
		}
		return false
	}, text)
	folded.raw = self.raw
	return folded
}

// The space of the C library, which leaves out those that don't break a line.
const regexWideSpaces = `\x{85}\x{1680}\x{2000}-\x{2006}\x{2008}-\x{200a}\x{2028}\x{2029}\x{205f}\x{3000}`

// A class by its POSIX name, nil for none of that name.
func regexClass(name string, inUnicode bool) *regexSet {
	ascii := func(text string, has func(c byte) bool) *regexSet {
		return newRegexSet(func(c rune) bool { return 0 <= c && c < 0x80 && has(byte(c)) }, "["+text+"]")
	}
	lower := func(c byte) bool { return 'a' <= c && c <= 'z' }
	upper := func(c byte) bool { return 'A' <= c && c <= 'Z' }
	digit := func(c byte) bool { return '0' <= c && c <= '9' }
	graph := func(c byte) bool { return ' ' < c && c < 0x7f }
	letter := func(c byte) bool { return lower(c) || upper(c) }
	switch name {
	case "digit":
		return ascii("0-9", digit)
	case "xdigit":
		return ascii("0-9A-Fa-f", func(c byte) bool { return digit(c) || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F' })
	case "blank":
		return ascii(`\t `, func(c byte) bool { return c == ' ' || c == '\t' })
	case "cntrl":
		return ascii(`\x00-\x1f\x7f`, func(c byte) bool { return c < ' ' || c == 0x7f })
	case "ascii":
		return ascii(`\x00-\x7f`, func(byte) bool { return true })
	}
	if inUnicode {
		switch name {
		case "alpha":
			return regexTables(`\p{L}\p{M}\p{Nl}`, unicode.L, unicode.M, unicode.Nl)
		case "alnum":
			return regexTables(`\p{L}\p{M}\p{Nl}\p{Nd}`, unicode.L, unicode.M, unicode.Nl, unicode.Nd)
		case "word":
			return regexTables(`_\p{L}\p{M}\p{Nl}\p{Nd}`, unicode.L, unicode.M, unicode.Nl, unicode.Nd, regexUnderline)
		case "upper":
			return regexTables(`\p{Lu}`, unicode.Lu)
		case "lower":
			return regexTables(`\p{Ll}`, unicode.Ll)
		case "punct":
			return regexTables(`\p{P}\p{S}\p{No}`, unicode.P, unicode.S, unicode.No)
		case "space":
			return newRegexSet(func(c rune) bool {
				return '\t' <= c && c <= '\r' || c == ' ' || 0x80 <= c && c != 0xa0 && c != 0x2007 && c != 0x202f && unicode.IsSpace(c)
			}, `[\t-\r `+regexWideSpaces+`]`)
		case "graph":
			return regexTables(`\p{L}\p{M}\p{N}\p{P}\p{S}`, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S)
		case "print":
			return regexTables(`\p{L}\p{M}\p{N}\p{P}\p{S}\p{Zs}`, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Zs)
		}
	}
	switch name {
	case "alpha":
		return ascii("a-zA-Z", letter)
	case "alnum":
		return ascii("0-9a-zA-Z", func(c byte) bool { return letter(c) || digit(c) })
	case "word":
		return ascii("_0-9a-zA-Z", func(c byte) bool { return letter(c) || digit(c) || c == '_' })
	case "upper":
		return ascii("A-Z", upper)
	case "lower":
		return ascii("a-z", lower)
	case "punct":
		return ascii(`!-/:-@\[-`+"`"+`{-~`, func(c byte) bool { return graph(c) && !letter(c) && !digit(c) })
	case "space":
		return ascii(`\t-\r `, func(c byte) bool { return c == ' ' || '\t' <= c && c <= '\r' })
	case "graph":
		return ascii("!-~", graph)
	case "print":
		return ascii(" -~", func(c byte) bool { return graph(c) || c == ' ' })
	}
	return nil
}

var regexUnderline = &unicode.RangeTable{R16: []unicode.Range16{{Lo: '_', Hi: '_', Stride: 1}}, LatinOffset: 1}

func regexSequence(nodes ...*regexNode) *regexNode {
	if len(nodes) == 1 {
		return nodes[0]
	}
	return &regexNode{operation: regexOpSequence, nodes: nodes}
}

func regexSetNode(set *regexSet) *regexNode { return &regexNode{operation: regexOpSet, set: set} }

// Calls visit with a node and all below it.
func (self *regexNode) each(visit func(node *regexNode)) {
	visit(self)
	for _, one := range self.nodes {
		one.each(visit)
	}
}

// Whether some match may have a character in it.
func (self *regexNode) takes(c rune) bool {
	found := false
	self.each(func(node *regexNode) {
		found = found || node.operation == regexOpSet && node.set.contains(c) || node.operation == regexOpReference
	})
	return found
}

// Whether a set has one character alone.
func (self *regexSet) isOnly(c rune) bool {
	if !self.contains(c) {
		return false
	}
	for other := range rune(unicode.MaxRune + 1) {
		if other != c && self.contains(other) {
			return false
		}
	}
	return true
}

// How many characters the node takes, most below 0 for no end.
func (self *regexNode) width() (least int, most int) {
	switch self.operation {
	case regexOpSet:
		return 1, 1
	case regexOpReference:
		return 0, -1
	case regexOpGroup, regexOpAtomic:
		return self.nodes[0].width()
	case regexOpSequence:
		for _, one := range self.nodes {
			x, y := one.width()
			least += x
			if most += y; y < 0 || most < y {
				return least, -1
			}
		}
	case regexOpChoice:
		for i, one := range self.nodes {
			x, y := one.width()
			if i == 0 {
				least, most = x, y
				continue
			}
			if least = min(least, x); y < 0 || most < 0 {
				most = -1
			} else {
				most = max(most, y)
			}
		}
	case regexOpRepeat:
		x, y := self.nodes[0].width()
		if y < 0 || self.most < 0 && y != 0 {
			return x * self.least, -1
		}
		return x * self.least, y * max(0, self.most)
	}
	return least, most
}

// Whether all that a node can begin with, or end with, is a character that words have.
func (self *regexNode) isWordAt(end bool, word *regexSet) bool {
	switch self.operation {
	case regexOpSet:
		if self.set.raw {
			return false
		}
		// Go's engine takes texts of ASCII alone where a word's edge matters
		for c := range rune(0x80) {
			if self.set.contains(c) && !word.contains(c) {
				return false
			}
		}
		return true
	case regexOpGroup, regexOpAtomic:
		return self.nodes[0].isWordAt(end, word)
	case regexOpRepeat:
		return 0 < self.least && self.nodes[0].isWordAt(end, word)
	case regexOpSequence:
		if len(self.nodes) == 0 {
			return false
		}
		if end {
			return self.nodes[len(self.nodes)-1].isWordAt(end, word)
		}
		return self.nodes[0].isWordAt(end, word)
	case regexOpChoice:
		return !slices.ContainsFunc(self.nodes, func(one *regexNode) bool { return !one.isWordAt(end, word) })
	}
	return false
}

// The node in the words of Go's regexp, "" with false where that has none for it.
func (self *regexNode) goText(word *regexSet) (string, bool) {
	switch self.operation {
	case regexOpEmpty:
		return "(?:)", true
	case regexOpSet:
		return self.set.text, self.set.text != "" && !self.set.raw
	case regexOpTextStart:
		return `\A`, true
	case regexOpTextEnd:
		return `\z`, true
	case regexOpLineStart:
		return `(?m:^)`, true
	case regexOpLineEnd:
		return `(?m:$)`, true
	case regexOpBoundary:
		return `\b`, true
	case regexOpNoBoundary:
		return `\B`, true
	case regexOpGroup:
		text, ok := self.nodes[0].goText(word)
		return "(" + text + ")", ok
	case regexOpChoice:
		parts := []string{}
		for _, one := range self.nodes {
			text, ok := one.goText(word)
			if !ok {
				return "", false
			}
			parts = append(parts, text)
		}
		return "(?:" + strings.Join(parts, "|") + ")", true
	case regexOpSequence:
		out := strings.Builder{}
		for i, one := range self.nodes {
			// a word's start is a boundary where a word's character comes next, and its end where one was
			isStart, isEnd := one.operation == regexOpWordStart || one.operation == regexOpWordStartHalf, one.operation == regexOpWordEnd || one.operation == regexOpWordEndHalf
			if isStart && i+1 < len(self.nodes) && self.nodes[i+1].isWordAt(false, word) || isEnd && 0 < i && self.nodes[i-1].isWordAt(true, word) {
				out.WriteString(`\b`)
				continue
			}
			text, ok := one.goText(word)
			if !ok {
				return "", false
			}
			out.WriteString(text)
		}
		return "(?:" + out.String() + ")", true
	case regexOpRepeat:
		text, ok := self.nodes[0].goText(word)
		if !ok || self.possessive {
			return "", false
		}
		text = "(?:" + text + ")"
		switch {
		case self.least == 0 && self.most < 0:
			text += "*"
		case self.least == 1 && self.most < 0:
			text += "+"
		case self.least == 0 && self.most == 1:
			text += "?"
		case self.most < 0:
			text += "{" + strconv.Itoa(self.least) + ",}"
		default:
			text += "{" + strconv.Itoa(self.least) + "," + strconv.Itoa(self.most) + "}"
		}
		if self.lazy {
			text += "?"
		}
		return text, true
	}
	return "", false
}

// Go's own engine for the node, nil where it can't be that.
func (self *regexNode) compileGo(longest bool, word *regexSet) *regexp.Regexp {
	text, ok := self.goText(word)
	if !ok {
		return nil
	}
	compiled, err := regexp.Compile(text)
	if err != nil {
		// more repeats than it takes
		return nil
	}
	if longest {
		compiled.Longest()
	}
	return compiled
}

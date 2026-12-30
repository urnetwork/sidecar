package bash

import (
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A mistake in Perl's or Rust's kind of pattern, with where in it that is.
type regexError struct {
	text     string
	from, to int
	// A place before that has part in it, 0 for none.
	other int
}

func (self *regexError) Error() string { return self.text }

// Reads the patterns of Perl's kind, as PCRE2 has them, and of Rust's, which rg takes.
type perlParser struct {
	args    regexArgs
	text    string
	at      int
	rust    bool
	unicode bool
	// The flags that are on at the place.
	flags perlFlags

	groupCount int
	groupNames map[int]string
	// How many groups the whole pattern has, for references ahead.
	allCount int
	depth    int
	// Characters that stand for themselves were read, and capital ones.
	hasLiteral, hasUpper bool
}

type perlFlags struct {
	fold, lines, dotAll, spaced, swapped, crlf, bytes bool
}

func (self *perlParser) fail(from int, to int, text string) error {
	return &regexError{text: text, from: from, to: to}
}

func (self *perlParser) parse() (*regexNode, error) {
	self.groupNames = map[int]string{}
	self.flags = perlFlags{fold: self.args.ignoreCase, lines: self.args.lines, dotAll: self.args.dotAll}
	self.allCount = strings.Count(self.text, "(")
	node, err := self.choice()
	if err != nil {
		return nil, err
	}
	if self.at < len(self.text) {
		if self.rust {
			return nil, self.fail(self.at, self.at+1, "unopened group")
		}
		return nil, self.fail(self.at, self.at, "unmatched closing parenthesis")
	}
	node.each(func(one *regexNode) {
		if one.operation == regexOpReference && self.groupCount < one.group && err == nil {
			err = self.fail(one.place, one.place, "reference to non-existent subpattern")
		}
	})
	return node, err
}

func (self *perlParser) peek() byte {
	if self.at < len(self.text) {
		return self.text[self.at]
	}
	return 0
}

func (self *perlParser) takes(text string) bool {
	if strings.HasPrefix(self.text[self.at:], text) {
		self.at += len(text)
		return true
	}
	return false
}

// Passes by the spaces and notes that the x flag allows.
func (self *perlParser) pass() {
	for self.flags.spaced && self.at < len(self.text) {
		c := self.text[self.at]
		switch {
		case c == ' ' || '\t' <= c && c <= '\r':
			self.at += 1
		case c == '#':
			end := strings.IndexByte(self.text[self.at:], '\n')
			if end < 0 {
				self.at = len(self.text)
			} else {
				self.at += end + 1
			}
		default:
			return
		}
	}
}

func (self *perlParser) choice() (*regexNode, error) {
	const deepest = 250
	if self.depth += 1; deepest < self.depth {
		return nil, self.fail(self.at, self.at, "parentheses are too deeply nested")
	}
	defer func() { self.depth -= 1 }()
	flags := self.flags
	defer func() { self.flags = flags }()
	ways := []*regexNode{}
	for {
		way, err := self.sequence()
		if err != nil {
			return nil, err
		}
		if ways = append(ways, way); !self.takes("|") {
			break
		}
	}
	if len(ways) == 1 {
		return ways[0], nil
	}
	return &regexNode{operation: regexOpChoice, nodes: ways}, nil
}

func (self *perlParser) note(c rune) {
	self.hasLiteral, self.hasUpper = true, self.hasUpper || unicode.IsUpper(c)
}

func (self *perlParser) literal(c rune) *regexNode {
	self.note(c)
	set := regexCharacter(c)
	if self.flags.fold {
		set = set.folded(self.inUnicode())
	}
	set.raw = self.flags.bytes && c < 0x80
	return regexSetNode(set)
}

func (self *perlParser) inUnicode() bool { return self.unicode && !self.flags.bytes }

func (self *perlParser) sequence() (*regexNode, error) {
	nodes := []*regexNode{}
	// what a repeat would repeat has begun
	repeats := false
	add := func(node *regexNode) { nodes, repeats = append(nodes, node), true }
	for {
		if self.pass(); self.at == len(self.text) {
			break
		}
		start := self.at
		c, size := regexCharacterAt(self.text, self.at, self.unicode)
		switch c {
		case '|', ')':
			return regexSequence(nodes...), nil
		case '(':
			node, err := self.group()
			if err != nil {
				return nil, err
			}
			if node != nil {
				add(node)
			}
			continue
		case '[':
			if !self.rust && (strings.HasPrefix(self.text[self.at:], "[[:<:]]") || strings.HasPrefix(self.text[self.at:], "[[:>:]]")) {
				edge := regexOpWordStart
				if self.text[self.at+3] == '>' {
					edge = regexOpWordEnd
				}
				self.at += 7
				add(&regexNode{operation: edge})
				continue
			}
			set, err := self.class()
			if err != nil {
				return nil, err
			}
			add(regexSetNode(set))
			continue
		case '*', '+', '?', '{':
			least, most, ok, err := self.count()
			if err != nil {
				return nil, err
			}
			if !ok {
				self.at = start + 1
				add(self.literal('{'))
				continue
			}
			if !repeats {
				if self.rust {
					return nil, self.fail(start, start+1, "repetition operator missing expression")
				}
				return nil, self.fail(start, start, "quantifier does not follow a repeatable item")
			}
			node := &regexNode{operation: regexOpRepeat, least: least, most: most, lazy: self.flags.swapped, nodes: []*regexNode{nodes[len(nodes)-1]}}
			switch {
			case self.takes("?"):
				node.lazy = !node.lazy
			case !self.rust && self.takes("+"):
				node.possessive = true
			}
			nodes[len(nodes)-1] = node
			// PCRE2 has no repeat of a repeat
			repeats = self.rust
			continue
		case '^':
			self.at += 1
			edge := regexOpTextStart
			if self.flags.lines {
				edge = regexOpLineStart
			}
			add(&regexNode{operation: edge})
			continue
		case '$':
			self.at += 1
			edge := regexOpLastLineEnd
			switch {
			case self.flags.lines:
				edge = regexOpLineEnd
			case self.rust:
				edge = regexOpTextEnd
			}
			add(&regexNode{operation: edge})
			continue
		case '.':
			self.at += 1
			set := newRegexSet(func(c rune) bool { return c != '\n' }, `[^\n]`)
			if self.flags.dotAll {
				set = newRegexSet(func(rune) bool { return true }, "(?s:.)")
			}
			set.raw = self.flags.bytes
			add(regexSetNode(set))
			continue
		case '\\':
			node, err := self.escape()
			if err != nil {
				return nil, err
			}
			if node != nil {
				add(node)
			}
			continue
		}
		self.at += size
		add(self.literal(c))
	}
	return regexSequence(nodes...), nil
}

// How often a repeat repeats. ok is false for a { that is itself.
func (self *perlParser) count() (least int, most int, ok bool, err error) {
	start := self.at
	c := self.text[self.at]
	self.at += 1
	switch c {
	case '*':
		return 0, -1, true, nil
	case '+':
		return 1, -1, true, nil
	case '?':
		return 0, 1, true, nil
	}
	if self.rust {
		if err := self.checkCount(start); err != nil {
			return 0, 0, false, err
		}
	}
	end := strings.IndexByte(self.text[self.at:], '}')
	if end < 0 {
		return 0, 0, false, nil
	}
	bounds := self.text[self.at : self.at+end]
	from, to, ranged := strings.Cut(bounds, ",")
	from, to = strings.TrimSpace(from), strings.TrimSpace(to)
	valid := isDigits(from) && (to == "" || isDigits(to)) || from == "" && ranged && isDigits(to)
	if !valid {
		return 0, 0, false, nil
	}
	self.at += end + 1
	const largest = 65535
	number := func(text string, otherwise int) int {
		if text == "" {
			return otherwise
		}
		value, err := strconv.Atoi(text)
		if err != nil {
			return largest + 1
		}
		return value
	}
	least = number(from, 0)
	if most = least; ranged {
		most = number(to, -1)
	}
	switch {
	case !self.rust && largest < max(least, most):
		return 0, 0, false, self.fail(self.at, self.at, "number too big in {} quantifier")
	case 0 <= most && most < least && self.rust:
		return 0, 0, false, self.fail(start, self.at, "invalid repetition count range, the start must be <= the end")
	case 0 <= most && most < least:
		return 0, 0, false, self.fail(self.at-1, self.at-1, "numbers out of order in {} quantifier")
	}
	return least, most, true, nil
}

// Reads what stands after a { as Rust does, which has no other meaning for one than a count.
func (self *perlParser) checkCount(start int) error {
	at := self.at
	number := func() bool {
		for at < len(self.text) && self.text[at] == ' ' {
			at += 1
		}
		from := at
		for at < len(self.text) && '0' <= self.text[at] && self.text[at] <= '9' {
			at += 1
		}
		has := from < at
		for at < len(self.text) && self.text[at] == ' ' {
			at += 1
		}
		return has
	}
	has := number()
	if has && strings.HasPrefix(self.text[at:], ",") {
		if at += 1; !strings.HasPrefix(self.text[at:], "}") && at < len(self.text) {
			has = number()
		}
	}
	switch {
	case !has:
		return self.fail(at, at+1, "repetition quantifier expects a valid decimal")
	case !strings.HasPrefix(self.text[at:], "}"):
		return self.fail(start, at, "unclosed counted repetition")
	}
	return nil
}

// A name of a group up to its end.
func (self *perlParser) name(end string) (string, error) {
	start := self.at
	if self.rust {
		for i, c := range self.text[start:] {
			if string(c) == end {
				break
			}
			if !(c == '_' || unicode.IsLetter(c) || 0 < i && (unicode.IsDigit(c) || strings.ContainsRune(".[]", c))) {
				return "", self.fail(start+i, start+i+utf8.RuneLen(c), "invalid capture group character")
			}
		}
	}
	at := strings.Index(self.text[self.at:], end)
	if at < 0 {
		if self.rust {
			return "", self.fail(start, len(self.text), "unclosed capture group name")
		}
		stop := start
		for stop < len(self.text) && (self.text[stop] == '_' || unicode.IsLetter(rune(self.text[stop])) || unicode.IsDigit(rune(self.text[stop]))) {
			stop += 1
		}
		return "", self.fail(stop, stop, "syntax error in subpattern name (missing terminator?)")
	}
	name := self.text[start : start+at]
	if name == "" {
		if self.rust {
			return "", self.fail(start, start, "empty capture group name")
		}
		return "", self.fail(start, start, "subpattern name expected")
	}
	for i, c := range name {
		if !(c == '_' || unicode.IsLetter(c) || 0 < i && unicode.IsDigit(c) || self.rust && 0 < i && strings.ContainsRune(".[]", c)) {
			if self.rust {
				return "", self.fail(start+i, start+i+utf8.RuneLen(c), "invalid capture group character")
			}
			return "", self.fail(start+i, start+i, "subpattern name must start with a non-digit")
		}
	}
	self.at = start + at + len(end)
	return name, nil
}

// The number of the group of a name, 0 for none.
func (self *perlParser) named(name string) int {
	for group, one := range self.groupNames {
		if one == name {
			return group
		}
	}
	return 0
}

// What stands in brackets, nil for flags that hold from here on.
func (self *perlParser) group() (*regexNode, error) {
	start := self.at
	self.at += 1
	close := func(node *regexNode) (*regexNode, error) {
		inner, err := self.choice()
		if err != nil {
			return nil, err
		}
		if !self.takes(")") {
			if self.rust {
				return nil, self.fail(start, start+1, "unclosed group")
			}
			return nil, self.fail(len(self.text), len(self.text), "missing closing parenthesis")
		}
		if node == nil {
			return regexSequence(regexSequence(), inner), nil
		}
		node.nodes = []*regexNode{inner}
		return node, nil
	}
	capture := func(name string) (*regexNode, error) {
		self.groupCount += 1
		if name != "" {
			if self.named(name) != 0 {
				if self.rust {
					first := strings.Index(self.text, "<"+name+">") + 1
					return nil, &regexError{text: "duplicate capture group name", from: self.at - 1 - len(name), to: self.at - 1, other: first}
				}
				return nil, self.fail(self.at, self.at, "two named subpatterns have the same name (PCRE2_DUPNAMES not set)")
			}
			self.groupNames[self.groupCount] = name
		}
		return close(&regexNode{operation: regexOpGroup, group: self.groupCount})
	}
	if !self.takes("?") {
		if !self.rust && strings.HasPrefix(self.text[self.at:], "*") {
			if next := self.text[self.at+1:]; next != "" && 'a' <= next[0] && next[0] <= 'z' {
				return nil, self.fail(self.at+1, self.at+1, "(*alpha_assertion) not recognized")
			}
			return nil, self.fail(self.at+1, self.at+1, "(*VERB) not recognized or malformed")
		}
		return capture("")
	}
	looks := []struct {
		mark             string
		negative, behind bool
	}{{mark: "="}, {mark: "!", negative: true}, {mark: "<=", behind: true}, {mark: "<!", negative: true, behind: true}}
	for _, look := range looks {
		if !self.takes(look.mark) {
			continue
		}
		if self.rust {
			return nil, self.fail(start, self.at, "look-around, including look-ahead and look-behind, is not supported")
		}
		node, err := close(&regexNode{operation: regexOpLook, negative: look.negative, behind: look.behind, least: 0, most: -1})
		if err != nil || !look.behind {
			return node, err
		}
		if node.least, node.most = node.nodes[0].width(); node.most < 0 {
			return nil, self.fail(start, start, "length of lookbehind assertion is not limited")
		}
		return node, nil
	}
	for _, mark := range []string{"P<", "<", "'"} {
		if mark == "'" && self.rust || !self.takes(mark) {
			continue
		}
		end := ">"
		if mark == "'" {
			end = "'"
		}
		name, err := self.name(end)
		if err != nil {
			return nil, err
		}
		return capture(name)
	}
	if !self.rust {
		switch {
		case self.takes(">"):
			return close(&regexNode{operation: regexOpAtomic})
		case self.takes("#"):
			end := strings.IndexByte(self.text[self.at:], ')')
			if end < 0 {
				return nil, self.fail(len(self.text), len(self.text), "missing ) after (?# comment")
			}
			self.at += end + 1
			return nil, nil
		case self.takes("P="):
			name, err := self.name(")")
			if err != nil {
				return nil, err
			}
			return self.reference(name)
		case self.takes("|"), strings.IndexByte("R&P(0123456789", self.peek()) >= 0 && self.peek() != 0:
			return nil, self.fail(self.at, self.at, "a pattern that calls itself or asks for a group isn't supported here")
		}
	}
	// flags, for the group or from here on
	on, any := true, false
	flags, begins := self.flags, self.at
	if !self.rust && self.takes("^") {
		flags = perlFlags{}
	}
	for {
		at := self.at
		c := self.peek()
		self.at += 1
		if self.rust && at < len(self.text) {
			if first := strings.IndexByte(self.text[begins:at], c); 0 <= first {
				text := "duplicate flag"
				if c == '-' {
					text = "flag negation operator repeated"
				}
				return nil, &regexError{text: text, from: at, to: at + 1, other: begins + first}
			}
			if !on && (c == ')' || c == ':') && self.text[at-1] == '-' {
				return nil, self.fail(at-1, at, "dangling flag negation operator")
			}
		}
		switch {
		case c == ')' && (any || !self.rust):
			self.flags = flags
			return nil, nil
		case c == ':':
			outer := self.flags
			self.flags = flags
			node, err := close(nil)
			self.flags = outer
			return node, err
		case c == '-' && on:
			on = false
			continue
		case c == 'i':
			flags.fold = on
		case c == 'm':
			flags.lines = on
		case c == 's':
			flags.dotAll = on
		case c == 'x':
			flags.spaced = on
		case c == 'U':
			flags.swapped = on
		case c == 'R' && self.rust:
			flags.crlf = on
		case c == 'u' && self.rust:
			flags.bytes = !on
		case (c == 'n' || c == 'J' || c == 'a') && !self.rust:
		case at == len(self.text):
			if self.rust {
				return nil, self.fail(start, start+1, "unclosed group")
			}
			return nil, self.fail(at, at, "missing closing parenthesis")
		case self.rust && c == ')':
			return nil, self.fail(start+1, start+2, "repetition operator missing expression")
		case self.rust:
			_, size := utf8.DecodeRuneInString(self.text[at:])
			return nil, self.fail(at, at+size, "unrecognized flag")
		default:
			return nil, self.fail(at, at, "unrecognized character after (? or (?-")
		}
		any = true
	}
}

func (self *perlParser) reference(name string) (*regexNode, error) {
	group := self.named(name)
	if number, err := strconv.Atoi(name); group == 0 && err == nil {
		if group = number; group < 0 {
			group += self.groupCount + 1
		}
	}
	place := max(0, self.at-len(name))
	if group <= 0 || self.allCount < group {
		return nil, self.fail(place, place, "reference to non-existent subpattern")
	}
	return &regexNode{operation: regexOpReference, group: group, fold: self.flags.fold, place: place}, nil
}

// The set that a letter after a backslash stands for, nil for none.
func (self *perlParser) letterSet(c byte) *regexSet {
	inUnicode := self.inUnicode() && (self.rust || self.args.wide)
	name, tables := "", []*unicode.RangeTable(nil)
	switch c | 0x20 {
	case 'd':
		if name = "digit"; inUnicode {
			name, tables = `\p{Nd}`, []*unicode.RangeTable{unicode.Nd}
		}
	case 'w':
		if name = "word"; inUnicode {
			name, tables = `_\p{L}\p{M}\p{Nd}\p{Nl}\p{Pc}\x{200c}\x{200d}`, []*unicode.RangeTable{unicode.L, unicode.M, unicode.Nd, unicode.Nl, unicode.Pc, unicode.Join_Control}
		}
	case 's':
		if name = "space"; inUnicode {
			name, tables = `\t-\r \x{85}\x{a0}\p{Z}`, []*unicode.RangeTable{unicode.White_Space}
		}
	case 'h':
		name, tables = `\t \x{a0}\x{1680}\x{180e}\x{2000}-\x{200a}\x{202f}\x{205f}\x{3000}`, []*unicode.RangeTable{unicode.Zs}
	case 'v':
		name, tables = `\n-\r\x{85}\x{2028}\x{2029}`, []*unicode.RangeTable{}
	default:
		return nil
	}
	var set *regexSet
	switch {
	case c|0x20 == 'h':
		set = newRegexSet(func(c rune) bool { return c == '\t' || c == 0x180e || unicode.Is(unicode.Zs, c) }, "["+name+"]")
	case c|0x20 == 'v':
		set = newRegexSet(func(c rune) bool { return '\n' <= c && c <= '\r' || c == 0x85 || c == 0x2028 || c == 0x2029 }, "["+name+"]")
	case tables != nil:
		set = regexTables(name, tables...)
	default:
		// PCRE2's are of ASCII, as grep -P asks for them
		set = regexClass(name, false)
	}
	if set.raw = self.flags.bytes; c < 'a' {
		raw := set.raw
		set = set.negated()
		set.raw = raw
	}
	return set
}

// A character that a backslash writes: by a number, or one of the letters for those that don't print. ok is false for
// another.
func (self *perlParser) character(start int) (c rune, ok bool, err error) {
	letter := self.text[self.at]
	digits := func(base int, most int) (string, bool) {
		if self.takes("{") {
			end := strings.IndexByte(self.text[self.at:], '}')
			if end < 0 {
				return "", false
			}
			text := strings.TrimSpace(self.text[self.at : self.at+end])
			self.at += end + 1
			return text, true
		}
		from := self.at
		for self.at < len(self.text) && self.at < from+most && strings.Contains("0123456789abcdef"[:base], strings.ToLower(self.text[self.at:self.at+1])) {
			self.at += 1
		}
		return self.text[from:self.at], true
	}
	number := func(base int, most int) (rune, bool, error) {
		from := self.at
		text, closed := digits(base, most)
		value, parseErr := strconv.ParseUint("0"+text, base, 32)
		braced := closed && strings.HasPrefix(self.text[from:], "{")
		if self.rust && !braced && len(text) < most && self.at < len(self.text) {
			return 0, true, self.fail(self.at, self.at+1, "invalid hexadecimal digit")
		}
		if self.rust && braced {
			if text == "" {
				return 0, true, self.fail(from, self.at, "hexadecimal literal empty")
			}
			from += 1
		}
		switch {
		case self.rust && (!closed || text == ""):
			return 0, true, self.fail(start, min(len(self.text), self.at+1), "incomplete escape sequence, reached end of pattern prematurely")
		case self.rust && parseErr != nil:
			bad := strings.IndexFunc(text, func(c rune) bool { return !strings.ContainsRune("0123456789abcdefABCDEF", c) })
			return 0, true, self.fail(from+max(0, bad), from+max(0, bad)+1, "invalid hexadecimal digit")
		case self.rust && !utf8.ValidRune(rune(value)):
			return 0, true, self.fail(from, from+len(text), "hexadecimal literal is not a Unicode scalar value")
		case !closed:
			return 0, true, self.fail(self.at, self.at, "missing terminating } for \\x{ or \\o{")
		case parseErr != nil:
			return 0, true, self.fail(from+1, from+1, "non-hex character in \\x{} (closing brace missing?)")
		case self.unicode && !utf8.ValidRune(rune(value)), !self.unicode && 0xff < value:
			return 0, true, self.fail(self.at, self.at, "character code point value in \\x{} or \\o{} is too large")
		}
		return rune(value), true, nil
	}
	self.at += 1
	switch letter {
	case 'n':
		return '\n', true, nil
	case 't':
		return '\t', true, nil
	case 'r':
		return '\r', true, nil
	case 'f':
		return '\f', true, nil
	case 'a':
		return '\a', true, nil
	case 'x':
		return number(16, 2)
	}
	if self.rust {
		switch letter {
		case 'v':
			return '\v', true, nil
		case 'u':
			return number(16, 4)
		case 'U':
			return number(16, 8)
		}
	} else {
		switch letter {
		case 'e':
			return 0x1b, true, nil
		case 'o':
			return number(8, 0)
		case '0':
			self.at -= 1
			return number(8, 3)
		case 'c':
			if self.at == len(self.text) || self.text[self.at] < ' ' || 0x7e < self.text[self.at] {
				return 0, true, self.fail(self.at, self.at, "\\c at end of pattern")
			}
			self.at += 1
			return rune(strings.ToUpper(self.text[self.at-1 : self.at])[0] ^ 0x40), true, nil
		}
	}
	self.at -= 1
	return 0, false, nil
}

// The set of a Unicode property, as \p{Greek} and \pL name it.
func (self *perlParser) property(start int) (*regexSet, error) {
	negative := self.text[self.at] == 'P'
	self.at += 1
	name := ""
	if self.takes("{") {
		end := strings.IndexByte(self.text[self.at:], '}')
		if end < 0 {
			return nil, self.fail(start, len(self.text), "malformed \\P or \\p sequence")
		}
		name = self.text[self.at : self.at+end]
		self.at += end + 1
	} else if self.at < len(self.text) {
		name = self.text[self.at : self.at+1]
		self.at += 1
	}
	if inner, ok := strings.CutPrefix(name, "^"); ok {
		name, negative = inner, !negative
	}
	if _, value, ok := strings.Cut(name, "="); ok {
		name = value
	}
	plain := func(name string) string {
		return strings.ToLower(strings.NewReplacer("_", "", " ", "", "-", "").Replace(name))
	}
	long := map[string]string{"letter": "L", "uppercaseletter": "Lu", "lowercaseletter": "Ll", "titlecaseletter": "Lt", "mark": "M", "number": "N", "decimalnumber": "Nd", "digit": "Nd",
		"punctuation": "P", "punct": "P", "symbol": "S", "separator": "Z", "spaceseparator": "Zs", "other": "C", "control": "Cc", "currencysymbol": "Sc", "mathsymbol": "Sm"}
	if short, ok := long[plain(name)]; ok {
		name = short
	}
	var set *regexSet
	for _, tables := range []map[string]*unicode.RangeTable{unicode.Categories, unicode.Scripts, unicode.Properties} {
		for known, table := range tables {
			if plain(known) == plain(name) && set == nil {
				text := `\p{` + known + `}`
				if _, ok := unicode.Properties[known]; ok {
					set = newRegexSet(func(c rune) bool { return unicode.Is(table, c) }, "")
				} else {
					set = regexTables(text, table)
				}
			}
		}
	}
	switch plain(name) {
	case "any":
		set = newRegexSet(func(rune) bool { return true }, `[\x00-\x{10FFFF}]`)
	case "alphabetic", "alpha":
		set = regexClass("alpha", true)
	case "uppercase", "upper":
		set = regexClass("upper", true)
	case "lowercase", "lower":
		set = regexClass("lower", true)
	case "l&", "lc":
		set = regexTables(`\p{Lu}\p{Ll}\p{Lt}`, unicode.Lu, unicode.Ll, unicode.Lt)
	}
	if set == nil {
		if self.rust {
			return nil, self.fail(start, self.at, "Unicode property not found")
		}
		return nil, self.fail(self.at, self.at, "unknown property after \\P or \\p")
	}
	if negative {
		set = set.negated()
	}
	return set, nil
}

func (self *perlParser) escape() (*regexNode, error) {
	start := self.at
	self.at += 1
	if self.at == len(self.text) {
		if self.rust {
			return nil, self.fail(start, self.at, "incomplete escape sequence, reached end of pattern prematurely")
		}
		return nil, self.fail(self.at, self.at, "\\ at end of pattern")
	}
	letter := self.text[self.at]
	edges := map[byte]regexOperation{'b': regexOpBoundary, 'B': regexOpNoBoundary, 'A': regexOpTextStart, 'z': regexOpTextEnd}
	if self.rust {
		edges['<'], edges['>'] = regexOpWordStart, regexOpWordEnd
	} else {
		edges['Z'], edges['K'], edges['G'] = regexOpLastLineEnd, regexOpKeep, regexOpContinue
	}
	if edge, ok := edges[letter]; ok {
		self.at += 1
		if letter == 'b' && self.rust {
			switch {
			case self.takes("{start}"):
				edge = regexOpWordStart
			case self.takes("{end}"):
				edge = regexOpWordEnd
			case self.takes("{start-half}"):
				return &regexNode{operation: regexOpLook, negative: true, behind: true, least: 1, most: 1, nodes: []*regexNode{regexSetNode(self.letterSet('w'))}}, nil
			case self.takes("{end-half}"):
				return &regexNode{operation: regexOpLook, negative: true, nodes: []*regexNode{regexSetNode(self.letterSet('w'))}}, nil
			case strings.HasPrefix(self.text[self.at:], "{"):
				inner, _, closed := strings.Cut(self.text[self.at+1:], "}")
				if closed && inner != "" && strings.IndexFunc(inner, func(c rune) bool { return c != '-' && !unicode.IsLetter(c) }) < 0 {
					return nil, self.fail(self.at+1, self.at+1+len(inner), "unrecognized special word boundary assertion, valid choices are: start, end, start-half or end-half")
				}
			}
		}
		return &regexNode{operation: edge}, nil
	}
	if set := self.letterSet(letter); set != nil && !(self.rust && strings.IndexByte("hHvV", letter) >= 0) {
		self.at += 1
		return regexSetNode(set), nil
	}
	if letter == 'p' || letter == 'P' {
		set, err := self.property(start)
		if err != nil {
			return nil, err
		}
		return regexSetNode(set), nil
	}
	if self.rust && '0' <= letter && letter <= '9' {
		return nil, self.fail(start, self.at+1, "backreferences are not supported")
	}
	if !self.rust {
		switch {
		case '1' <= letter && letter <= '9':
			end := self.at
			for end < len(self.text) && '0' <= self.text[end] && self.text[end] <= '9' {
				end += 1
			}
			number := self.text[self.at:end]
			value, _ := strconv.Atoi(number)
			if 10 <= value && self.allCount < value && letter < '8' {
				// a number that no group has is a character's, in base 8
				from := self.at
				for self.at < len(self.text) && self.at < from+3 && '0' <= self.text[self.at] && self.text[self.at] <= '7' {
					self.at += 1
				}
				code, _ := strconv.ParseInt(self.text[from:self.at], 8, 32)
				return self.literal(rune(code)), nil
			}
			self.at = end
			return self.reference(number)
		case letter == 'g' || letter == 'k':
			self.at += 1
			for _, pair := range []string{"{}", "<>", "''"} {
				if self.takes(pair[:1]) {
					name, err := self.name(pair[1:])
					if err != nil && strings.IndexByte("-+0123456789", self.peek()) >= 0 {
						name, _, _ = strings.Cut(self.text[self.at:], pair[1:])
						self.at += len(name) + 1
						err = nil
					}
					if err != nil {
						return nil, err
					}
					return self.reference(name)
				}
			}
			end := self.at
			for end < len(self.text) && strings.IndexByte("-0123456789", self.text[end]) >= 0 {
				end += 1
			}
			name := self.text[self.at:end]
			self.at = end
			return self.reference(name)
		case letter == 'Q':
			text, _, closed := strings.Cut(self.text[self.at+1:], `\E`)
			self.at += 1 + len(text)
			if closed {
				self.at += 2
			}
			nodes := []*regexNode{}
			for at := 0; at < len(text); {
				c, size := regexCharacterAt(text, at, self.unicode)
				nodes = append(nodes, self.literal(c))
				at += size
			}
			return regexSequence(nodes...), nil
		case letter == 'E':
			self.at += 1
			return nil, nil
		case letter == 'N':
			self.at += 1
			if self.takes("{U+") {
				if !self.unicode {
					return nil, self.fail(self.at-2, self.at-2, "\\N{U+dddd} is supported only in Unicode (UTF) mode")
				}
				digits, _, closed := strings.Cut(self.text[self.at:], "}")
				value, err := strconv.ParseUint(digits, 16, 32)
				if !closed || err != nil || !utf8.ValidRune(rune(value)) {
					return nil, self.fail(self.at, self.at, "character code point value in \\x{} or \\o{} is too large")
				}
				self.at += len(digits) + 1
				return self.literal(rune(value)), nil
			}
			return regexSetNode(newRegexSet(func(c rune) bool { return c != '\n' }, `[^\n]`)), nil
		case letter == 'R':
			self.at += 1
			line := newRegexSet(func(c rune) bool { return '\n' <= c && c <= '\r' || c == 0x85 || c == 0x2028 || c == 0x2029 }, `[\n-\r\x{85}\x{2028}\x{2029}]`)
			return &regexNode{operation: regexOpChoice, nodes: []*regexNode{regexSequence(self.literal('\r'), self.literal('\n')), regexSetNode(line)}}, nil
		}
	}
	c, ok, err := self.character(start)
	if err != nil {
		return nil, err
	}
	if ok {
		node := self.literal(c)
		node.set.raw = self.flags.bytes
		return node, nil
	}
	c, size := regexCharacterAt(self.text, self.at, self.unicode)
	if c < 0x80 && (c == '_' && !self.rust || 'a' <= c|0x20 && c|0x20 <= 'z' || '0' <= c && c <= '9') || self.rust && (0x80 <= c || c == '_') {
		if self.at += size; self.rust {
			return nil, self.fail(start, self.at, "unrecognized escape sequence")
		}
		if c != '_' {
			return nil, self.fail(self.at, self.at, "unrecognized character follows \\")
		}
		return self.literal(c), nil
	}
	self.at += size
	return self.literal(c), nil
}

// A class in brackets. Rust's holds others inside, and takes &&, -- and ~~ between them.
func (self *perlParser) class() (*regexSet, error) {
	start := self.at
	self.at += 1
	negative := self.takes("^")
	opened := self.at
	for opened < len(self.text) && self.text[opened] == '-' {
		opened += 1
	}
	if opened == self.at && strings.HasPrefix(self.text[opened:], "]") {
		opened += 1
	}
	unclosed := func() error {
		if self.rust {
			return self.fail(start, opened, "unclosed character class")
		}
		return self.fail(len(self.text), len(self.text), "missing terminating ] for character class")
	}
	sets := []*regexSet{}
	// what && and its like join: the set so far, with the sign after it
	var left *regexSet
	sign := ""
	empty := newRegexSet(func(rune) bool { return false }, `[^\x00-\x{10FFFF}]`)
	whole := func() *regexSet {
		right := empty
		if 0 < len(sets) {
			right = joinRegexSets(sets...)
		}
		if self.flags.fold {
			right = right.folded(self.inUnicode())
		}
		if left == nil {
			return right
		}
		x, y, joined := left, right, sign
		return newRegexSet(func(c rune) bool {
			switch joined {
			case "&&":
				return x.has(c) && y.has(c)
			case "--":
				return x.has(c) && !y.has(c)
			}
			return x.has(c) != y.has(c)
		}, "")
	}
	for first := true; ; first = false {
		if self.rust {
			self.pass()
		}
		if self.at == len(self.text) {
			return nil, unclosed()
		}
		rest := self.text[self.at:]
		if rest[0] == ']' && !first {
			self.at += 1
			break
		}
		if self.rust && 0 < len(sets) && (strings.HasPrefix(rest, "&&") || strings.HasPrefix(rest, "--") || strings.HasPrefix(rest, "~~")) {
			left, sign, sets = whole(), rest[:2], nil
			self.at += 2
			continue
		}
		set, c, err := self.member(start)
		if err != nil {
			return nil, err
		}
		if set == nil {
			self.note(c)
		}
		rest = self.text[self.at:]
		ranged := strings.HasPrefix(rest, "-") && !strings.HasPrefix(rest, "-]") && rest != "-"
		if set != nil {
			if ranged && !self.rust {
				return nil, self.fail(self.at+1, self.at+1, "invalid range in character class")
			}
			sets = append(sets, set)
			continue
		}
		if !strings.HasPrefix(rest, "-") || strings.HasPrefix(rest, "-]") || self.rust && strings.HasPrefix(rest, "--") {
			sets = append(sets, regexCharacter(c))
			continue
		}
		from := self.at - utf8.RuneLen(c)
		if self.at += 1; self.at == len(self.text) {
			return nil, unclosed()
		}
		last := self.at
		set, end, err := self.member(start)
		if err != nil {
			return nil, err
		}
		self.note(end)
		if set != nil {
			if self.rust {
				return nil, self.fail(last, self.at, "invalid range boundary, must be a literal")
			}
			return nil, self.fail(self.at-1, self.at-1, "invalid range in character class")
		}
		if end < c {
			if self.rust {
				return nil, self.fail(from, self.at, "invalid character class range, the start must be <= the end")
			}
			return nil, self.fail(self.at-1, self.at-1, "range out of order in character class")
		}
		sets = append(sets, regexRange(c, end))
	}
	set := whole()
	if negative {
		set = set.negated()
	}
	set.raw = self.flags.bytes && !slices.ContainsFunc(sets, func(one *regexSet) bool { return one.has(0x80) && !one.raw && !negative })
	return set, nil
}

// One member of a class: a set, or a character that may begin a range.
func (self *perlParser) member(start int) (set *regexSet, c rune, err error) {
	rest := self.text[self.at:]
	if strings.HasPrefix(rest, "[:") {
		if name, _, ok := strings.Cut(rest[2:], ":]"); ok && strings.IndexFunc(strings.TrimPrefix(name, "^"), func(c rune) bool { return !unicode.IsLetter(c) }) < 0 {
			plain, negative := strings.CutPrefix(name, "^")
			set := regexClass(plain, false)
			if set == nil && !self.rust {
				return nil, 0, self.fail(self.at+len(name)+4, self.at+len(name)+4, "unknown POSIX class name")
			}
			if set != nil {
				if self.at += len(name) + 4; negative {
					set = set.negated()
				}
				return set, 0, nil
			}
		}
	}
	if self.rust && rest[0] == '[' {
		set, err := self.class()
		return set, 0, err
	}
	if rest[0] != '\\' {
		c, size := regexCharacterAt(self.text, self.at, self.unicode)
		self.at += size
		return nil, max(0, c), nil
	}
	at := self.at
	if self.at += 1; self.at == len(self.text) {
		if self.rust {
			return nil, 0, self.fail(at, self.at, "incomplete escape sequence, reached end of pattern prematurely")
		}
		return nil, 0, self.fail(self.at, self.at, "\\ at end of pattern")
	}
	letter := self.text[self.at]
	if set := self.letterSet(letter); set != nil && !(self.rust && strings.IndexByte("hHvV", letter) >= 0) {
		self.at += 1
		return set, 0, nil
	}
	if letter == 'p' || letter == 'P' {
		set, err := self.property(at)
		return set, 0, err
	}
	if letter == 'b' && !self.rust {
		self.at += 1
		return nil, '\b', nil
	}
	c, ok, err := self.character(at)
	if ok || err != nil {
		return nil, c, err
	}
	c, size := regexCharacterAt(self.text, self.at, self.unicode)
	self.at += size
	if 'a' <= c|0x20 && c|0x20 <= 'z' || '0' <= c && c <= '9' {
		if self.rust {
			return nil, 0, self.fail(at, self.at, "invalid escape sequence found in character class")
		}
		if '0' <= c && c <= '9' {
			return nil, c - '0', nil
		}
		return nil, 0, self.fail(self.at, self.at, "unrecognized character follows \\")
	}
	return nil, c, nil
}

package bash

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// What the C library says of a pattern that isn't one.
var (
	errRegexBracket   = errors.New("Unmatched [, [^, [:, [., or [=")
	errRegexPattern   = errors.New("Invalid regular expression")
	errRegexGroup     = errors.New(`Unmatched ( or \(`)
	errRegexGroupEnd  = errors.New(`Unmatched ) or \)`)
	errRegexInterval  = errors.New(`Unmatched \{`)
	errRegexCounts    = errors.New(`Invalid content of \{\}`)
	errRegexRepeat    = errors.New("Invalid preceding regular expression")
	errRegexRange     = errors.New("Invalid range end")
	errRegexCollation = errors.New("Invalid collation character")
	errRegexClass     = errors.New("Invalid character class name")
	errRegexReference = errors.New("Invalid back reference")
	errRegexEnd       = errors.New("Trailing backslash")
	// grep and sed say this one without more
	errRegexClassPlace = errors.New("character class syntax is [[:space:]], not [:space:]")
)

// Reads POSIX's patterns, basic and extended, with what GNU's C library adds and as each command has it read them.
type posixParser struct {
	args     regexArgs
	text     string
	at       int
	unicode  bool
	warnings []string

	groupCount int
	// How many groups the patterns before this one have.
	groupBase int
	// The groups that are closed, which a back-reference may mean.
	closed map[int]bool
}

func (self *posixParser) extended() bool {
	return self.args.kind == regexExtended || self.args.kind == regexSedExtended || self.args.kind == regexGrepExtended
}

func (self *posixParser) lacks(part string) bool { return strings.Contains(self.args.without, part) }

func (self *posixParser) isGrep() bool {
	return self.args.kind == regexGrepBasic || self.args.kind == regexGrepExtended
}

// The sign at the place: "(" and its like however the kind writes it, "" for a character that is itself.
func (self *posixParser) sign() (sign string, size int) {
	if self.at == len(self.text) {
		return "", 0
	}
	c := self.text[self.at]
	escaped := c == '\\' && self.at+1 < len(self.text)
	if escaped {
		c = self.text[self.at+1]
	}
	signs, plain := "(){}|+?", "(){}|+?"
	switch {
	case self.args.kind == regexEmacs:
		signs, plain = "()|", "+?"
	case !self.extended():
		if plain = ""; self.args.posix || self.lacks("repeats") {
			signs = "(){}"
		}
	default:
		if signs = ""; self.lacks("intervals") {
			plain = "()|+?"
		}
	}
	switch {
	case escaped && strings.IndexByte(signs, c) >= 0 && !(c == '}'):
		return string(c), 2
	case !escaped && (c == '*' || strings.IndexByte(plain, c) >= 0 && c != '}'):
		return string(c), 1
	}
	return "", 0
}

func (self *posixParser) parse() (*regexNode, error) {
	self.closed, self.groupBase = map[int]bool{}, self.groupCount
	node, err := self.choice(0)
	if err == nil && self.at < len(self.text) {
		err = errRegexGroupEnd
	}
	return node, err
}

func (self *posixParser) choice(depth int) (*regexNode, error) {
	const deepest = 1000
	if deepest < depth {
		return nil, errRegexSize
	}
	ways := []*regexNode{}
	for {
		way, err := self.sequence(depth)
		if err != nil {
			return nil, err
		}
		ways = append(ways, way)
		sign, size := self.sign()
		if sign != "|" {
			break
		}
		self.at += size
	}
	if len(ways) == 1 {
		return ways[0], nil
	}
	return &regexNode{operation: regexOpChoice, nodes: ways}, nil
}

func (self *posixParser) sequence(depth int) (*regexNode, error) {
	nodes := []*regexNode{}
	// where an expression begins, a * is itself and in a basic one ^ is an anchor
	begin, first := true, true
	add := func(node *regexNode) {
		nodes = append(nodes, node)
		begin, first = false, false
	}
	edge := func(operation regexOperation) {
		nodes = append(nodes, &regexNode{operation: operation})
		// what repeats can't repeat an edge
		begin, first = true, false
	}
	for self.at < len(self.text) {
		sign, size := self.sign()
		switch sign {
		case "|":
			return regexSequence(nodes...), nil
		case ")":
			if 0 < depth {
				return regexSequence(nodes...), nil
			}
			if self.args.kind != regexGrepExtended {
				return nil, errRegexGroupEnd
			}
			self.at += size
			add(self.args.literal(')'))
			continue
		case "(":
			self.at += size
			self.groupCount += 1
			group := self.groupCount
			inner, err := self.choice(depth + 1)
			if err != nil {
				return nil, err
			}
			end, size := self.sign()
			if end != ")" {
				return nil, errRegexGroup
			}
			self.at += size
			self.closed[group] = true
			add(&regexNode{operation: regexOpGroup, group: group, nodes: []*regexNode{inner}})
			continue
		case "*", "+", "?", "{":
			if begin {
				taken, err := self.beginning(sign, size)
				if err != nil {
					return nil, err
				}
				if taken {
					add(self.args.literal(rune(sign[0])))
				}
				continue
			}
			least, most, literal, err := self.count(sign, size)
			if err != nil {
				return nil, err
			}
			if literal {
				self.at += size
				add(self.args.literal('{'))
				continue
			}
			inner := nodes[len(nodes)-1]
			if inner.operation == regexOpRepeat && !self.extended() && self.args.kind == regexSedBasic && (sign == "*" || sign == "{") {
				return nil, errRegexRepeat
			}
			if inner.operation == regexOpRepeat && least == 0 && most < 0 && inner.least <= 1 && inner.most < 0 {
				// a repeat of a repeat means the same as one
				inner.least = 0
				continue
			}
			nodes[len(nodes)-1] = &regexNode{operation: regexOpRepeat, least: least, most: most, nodes: []*regexNode{inner}}
			continue
		}
		c, size := regexCharacterAt(self.text, self.at, self.unicode)
		switch {
		case c == '\\':
			if self.at+1 == len(self.text) {
				return nil, errRegexEnd
			}
			next, size := regexCharacterAt(self.text, self.at+1, self.unicode)
			self.at += 1 + size
			switch {
			case (self.args.posix || self.lacks("letters")) && strings.ContainsRune("wWsSbB<>`'", next):
				add(self.args.literal(next))
			case '1' <= next && next <= '9':
				group := self.groupBase + int(next-'0')
				if !self.closed[group] {
					return nil, errRegexReference
				}
				add(&regexNode{operation: regexOpReference, group: group, fold: self.args.ignoreCase})
			case next == 'w':
				add(regexSetNode(regexClass("word", self.unicode)))
			case next == 'W':
				add(regexSetNode(regexClass("word", self.unicode).negated()))
			case next == 's':
				add(regexSetNode(regexClass("space", self.unicode)))
			case next == 'S':
				add(regexSetNode(regexClass("space", self.unicode).negated()))
			case next == '<':
				edge(regexOpWordStart)
			case next == '>':
				edge(regexOpWordEnd)
			case next == 'b':
				edge(regexOpBoundary)
			case next == 'B':
				edge(regexOpNoBoundary)
			case next == '`':
				edge(regexOpTextStart)
			case next == '\'':
				edge(regexOpTextEnd)
			default:
				add(self.args.literal(next))
			}
		case c == '[':
			set, err := self.bracket()
			if err != nil {
				return nil, err
			}
			add(regexSetNode(set))
		case c == '^' && (self.extended() || first):
			self.at += 1
			if edge(regexOpTextStart); self.args.lines {
				nodes[len(nodes)-1].operation = regexOpLineStart
			}
		case c == '$' && (self.extended() || self.isLast()):
			self.at += 1
			if edge(regexOpTextEnd); self.args.lines {
				nodes[len(nodes)-1].operation = regexOpLineEnd
			}
		case c == '.':
			self.at += 1
			any := newRegexSet(func(c rune) bool { return true }, "(?s:.)")
			if self.args.lines {
				any = regexCharacter('\n').negated()
			}
			add(regexSetNode(any))
		default:
			self.at += size
			add(self.args.literal(c))
		}
	}
	return regexSequence(nodes...), nil
}

// Whether a $ at the place ends an expression.
func (self *posixParser) isLast() bool {
	rest := self.text[self.at+1:]
	return rest == "" || strings.HasPrefix(rest, `\)`) || strings.HasPrefix(rest, `\|`)
}

// A repeat where there is nothing to repeat: a character of its own, a mistake, or no more than a warning.
func (self *posixParser) beginning(sign string, size int) (taken bool, err error) {
	start := self.at
	switch {
	case self.args.kind == regexExtended || self.args.kind == regexSedExtended || sign == "{" && self.args.kind == regexSedBasic:
		return false, errRegexRepeat
	case self.args.kind == regexGrepExtended:
		_, _, literal, err := self.count(sign, size)
		if literal || err != nil {
			self.at = start + size
			return literal, err
		}
		if sign == "{" {
			sign = "{...}"
		}
		self.warnings = append(self.warnings, sign+" at start of expression")
		return false, nil
	}
	self.at += size
	return true, nil
}

// How often a repeat repeats. literal is a { that begins no count.
func (self *posixParser) count(sign string, size int) (least int, most int, literal bool, err error) {
	start := self.at
	self.at += size
	switch sign {
	case "*":
		return 0, -1, false, nil
	case "+":
		return 1, -1, false, nil
	case "?":
		return 0, 1, false, nil
	}
	// as the library reads it: a number, and one more after a comma
	const missing, wrong = -1, -2
	const largest = 32767
	number := func() (value int) {
		digits := self.at
		for self.at < len(self.text) && self.text[self.at] != ',' && !self.isCountEnd() {
			self.at += 1
		}
		text := self.text[digits:self.at]
		switch {
		case self.at == len(self.text):
			return wrong
		case text == "":
			return missing
		case !isDigits(text):
			return wrong
		}
		if value, err := strconv.Atoi(text); err == nil {
			return min(value, largest+1)
		}
		return largest + 1
	}
	least = number()
	if most = least; self.at < len(self.text) && self.text[self.at] == ',' {
		self.at += 1
		if most = number(); least == missing {
			least = 0
		}
	} else if least == missing {
		least = wrong
	}
	if least == wrong || most == wrong {
		if self.args.kind == regexGrepExtended {
			self.at = start
			return 0, 0, true, nil
		}
		if self.at == len(self.text) {
			return 0, 0, false, errRegexInterval
		}
		return 0, 0, false, errRegexCounts
	}
	if !self.isCountEnd() || most != missing && most < least {
		return 0, 0, false, errRegexCounts
	}
	if self.at += 1; !self.extended() {
		self.at += 1
	}
	if largest < max(least, most) {
		return 0, 0, false, errRegexSize
	}
	return least, most, false, nil
}

func (self *posixParser) isCountEnd() bool {
	if self.extended() {
		return self.at < len(self.text) && self.text[self.at] == '}'
	}
	return strings.HasPrefix(self.text[self.at:], `\}`)
}

// A bracket expression, where POSIX takes a backslash as itself and ] first as itself.
func (self *posixParser) bracket() (*regexSet, error) {
	start := self.at
	self.at += 1
	negative := false
	if self.at < len(self.text) && self.text[self.at] == '^' {
		negative = true
		self.at += 1
	}
	if self.at == len(self.text) {
		return nil, errRegexPattern
	}
	sets, plain := []*regexSet{}, true
	for first := true; ; first = false {
		if self.at == len(self.text) {
			return nil, errRegexBracket
		}
		if self.text[self.at] == ']' && !first {
			break
		}
		class, c, err := self.bracketPart(true)
		if err != nil {
			return nil, err
		}
		if class != nil {
			sets, plain = append(sets, class), false
			continue
		}
		rest := self.text[self.at:]
		if !strings.HasPrefix(rest, "-") || strings.HasPrefix(rest, "-]") {
			sets = append(sets, regexCharacter(c))
			continue
		}
		self.at += 1
		if self.at == len(self.text) {
			return nil, errRegexBracket
		}
		class, end, err := self.bracketPart(false)
		if err != nil {
			return nil, err
		}
		if plain = false; class != nil || end < c && self.args.kind != regexBasic {
			return nil, errRegexRange
		}
		if c <= end {
			sets = append(sets, regexRange(c, end))
		}
	}
	inner := strings.TrimPrefix(self.text[start+1:self.at], "^")
	self.at += 1
	if plain && 2 < len(inner) && inner[0] == ':' && inner[len(inner)-1] == ':' && (self.isGrep() || self.args.kind == regexSedBasic || self.args.kind == regexSedExtended) {
		return nil, errRegexClassPlace
	}
	if len(sets) == 0 {
		// a range that holds nothing
		sets = append(sets, newRegexSet(func(rune) bool { return false }, `[^\x00-\x{10FFFF}]`))
	}
	set := self.args.fold(joinRegexSets(sets...))
	if negative {
		if self.args.lines {
			// what isn't in the brackets is on the same line
			set = joinRegexSets(set, regexCharacter('\n'))
		}
		set = set.negated()
	}
	return set, nil
}

// One member of a bracket expression: a class, or a character that may begin a range.
func (self *posixParser) bracketPart(classes bool) (class *regexSet, c rune, err error) {
	rest := self.text[self.at:]
	if 1 < len(rest) && rest[0] == '[' && strings.IndexByte(":.=", rest[1]) >= 0 {
		kind := rest[1:2]
		name, _, ok := strings.Cut(rest[2:], kind+"]")
		if !ok {
			if kind == ":" {
				// as the characters they are, where the brackets end
				self.at += 1
				return nil, '[', nil
			}
			return nil, 0, errRegexBracket
		}
		if kind == ":" && self.lacks("classes") {
			self.at += 1
			return nil, '[', nil
		}
		self.at += len(name) + 4
		if kind == ":" {
			if self.args.ignoreCase && (name == "upper" || name == "lower") {
				name = "alpha"
			}
			if class = regexClass(name, self.unicode); class == nil || name == "ascii" || name == "word" {
				return nil, 0, errRegexClass
			}
			return class, 0, nil
		}
		c, size := regexCharacterAt(name+"\x00", 0, self.unicode)
		if name == "" || size != len(name) {
			return nil, 0, errRegexCollation
		}
		return nil, c, nil
	}
	c, size := regexCharacterAt(self.text, self.at, self.unicode)
	self.at += size
	if c < 0 {
		c = utf8.MaxRune
	}
	return nil, c, nil
}

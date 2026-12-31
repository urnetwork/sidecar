package bash

import (
	"context"
	"regexp"
	"strings"
	"unicode/utf8"
)

// How a command's regular expression is written.
type regexKind int

const (
	// POSIX's as sed reads it, and as csplit and expr do, which let one repeat follow another.
	regexBasic regexKind = iota
	regexExtended
	// Perl's, as grep -P takes it.
	regexPerl
	regexFixed
	// sed's, which refuses [:alpha:] without the brackets around it.
	regexSedBasic
	regexSedExtended
	// grep's, which takes signs that can't be what they are as themselves.
	regexGrepBasic
	regexGrepExtended
	// Emacs', which find -regex takes: + and ? are signs, and { is none.
	regexEmacs
	// Rust's, as rg takes it.
	regexRust
)

// A shell's file pattern as find -name and -path match it: * and ? take a slash and a dot too.
func globPattern(pattern string) (*regexp.Regexp, error) {
	out := strings.Builder{}
	out.WriteString(`(?s)^`)
	for at := 0; at < len(pattern); {
		switch pattern[at] {
		case '*':
			out.WriteString(`.*`)
		case '?':
			out.WriteByte('.')
		case '[':
			class := pattern[at:]
			if 1 < len(class) && class[1] == '!' {
				class = "[^" + class[2:]
			}
			parser := &posixParser{text: class, unicode: true}
			if set, err := parser.bracket(); err == nil && set.text != "" {
				out.WriteString(set.text)
				at += parser.at
				continue
			}
			out.WriteString(`\[`)
		case '\\':
			if at+1 < len(pattern) {
				at += 1
			}
			_, size := utf8.DecodeRuneInString(pattern[at:])
			out.WriteString(regexp.QuoteMeta(pattern[at : at+size]))
			at += size
			continue
		default:
			_, size := utf8.DecodeRuneInString(pattern[at:])
			out.WriteString(regexp.QuoteMeta(pattern[at : at+size]))
			at += size
			continue
		}
		at += 1
	}
	out.WriteByte('$')
	return regexp.Compile(out.String())
}

// How a pattern is compiled.
type regexArgs struct {
	kind       regexKind
	ignoreCase bool
	// ^ and $ are at each line of the text, and not at its ends alone.
	lines bool
	// Matches are words, or whole texts, or begin where the text does.
	words, whole, begins bool
	// POSIX's signs alone, without those that GNU's adds.
	posix bool
	// What this kind lacks, for find -regextype: "letters" as \w, "classes" as [:alpha:], "intervals" as {2}, and the
	// "repeats" \+ and \?, with \|.
	without string
	// Bytes, as in the C locale, and not UTF-8.
	bytes bool
	// In Perl's kind \w, \d and \s take all of Unicode's.
	wide bool
	// No digit, nor a point and a digit, stands right before or after a match.
	numberBefore, numberAfter bool
	// A dot takes a newline in Perl's and Rust's kind.
	dotAll bool
	// Ends a match that goes on for too long.
	ctx      context.Context
	settings *Settings
}

// Compiles a pattern as grep, sed, find and expr mean it: POSIX's leftmost longest match, and GNU's \w \b \< \> \+ \?
// and \|. A match takes time in proportion to the text whatever the pattern, but for one with a back-reference.
func compileRegex(pattern string, kind regexKind, ignoreCase bool, lines bool) (*regex, error) {
	return regexArgs{kind: kind, ignoreCase: ignoreCase, lines: lines}.compile(pattern)
}

// Compiles a pattern for a call: in its locale, and ended with ctx.
func (self *Call) compileRegex(ctx context.Context, pattern string, kind regexKind, ignoreCase bool, lines bool) (*regex, error) {
	return regexArgs{kind: kind, ignoreCase: ignoreCase, lines: lines, bytes: !self.unicode(), ctx: ctx, settings: self.Settings}.compile(pattern)
}

// Compiles patterns, of which any may match.
func (self regexArgs) compile(patterns ...string) (*regex, error) {
	settings := self.settings
	if settings == nil {
		settings = DefaultSettings()
	}
	compiled := &regex{source: strings.Join(patterns, "\n"), unicode: !self.bytes, word: regexClass("word", !self.bytes && (self.kind != regexPerl || self.wide)), rust: self.kind == regexRust, ctx: self.ctx,
		tryCount: settings.PatternTryCount, pageCount: int(settings.HoldByteCount / (1 << regexPageBits / 8)), longest: self.kind != regexPerl && self.kind != regexRust}
	ways := []*regexNode{}
	for _, pattern := range patterns {
		node, err := self.parse(pattern, compiled)
		if err != nil {
			return nil, err
		}
		ways = append(ways, node)
	}
	if compiled.node = ways[0]; 1 < len(ways) {
		compiled.node = &regexNode{operation: regexOpChoice, nodes: ways}
	}
	switch {
	case self.whole && self.lines:
		compiled.node = regexSequence(&regexNode{operation: regexOpLineStart}, compiled.node, &regexNode{operation: regexOpLineEnd})
	case self.whole:
		compiled.node = regexSequence(&regexNode{operation: regexOpTextStart}, compiled.node, &regexNode{operation: regexOpTextEnd})
	case self.begins:
		compiled.node = regexSequence(&regexNode{operation: regexOpTextStart}, compiled.node)
	case self.words && self.kind == regexRust:
		compiled.node = regexSequence(&regexNode{operation: regexOpWordStartHalf}, compiled.node, &regexNode{operation: regexOpWordEndHalf})
	case self.words && compiled.node.isWordAt(false, compiled.word) && compiled.node.isWordAt(true, compiled.word):
		compiled.node = regexSequence(&regexNode{operation: regexOpWordStart}, compiled.node, &regexNode{operation: regexOpWordEnd})
	case self.words:
		// nothing of a word stands right before or after it
		beside := func(behind bool) *regexNode {
			return &regexNode{operation: regexOpLook, negative: true, behind: behind, least: 1, most: 1, nodes: []*regexNode{regexSetNode(compiled.word)}}
		}
		compiled.node = regexSequence(beside(true), compiled.node, beside(false))
	case self.numberBefore, self.numberAfter:
		compiled.node = self.besideNumbers(compiled.node)
	}
	compiled.numberBefore, compiled.numberAfter = self.numberBefore, self.numberAfter
	compiled.node.each(func(node *regexNode) {
		switch node.operation {
		case regexOpBoundary, regexOpNoBoundary, regexOpWordStart, regexOpWordEnd, regexOpWordStartHalf, regexOpWordEndHalf:
			compiled.edges = true
		}
	})
	var err error
	if compiled.program, err = compiled.node.program(compiled.groupCount, settings.PatternStepCount); err != nil {
		return nil, err
	}
	compiled.fast = compiled.node.compileGo(compiled.longest, compiled.word)
	compiled.mayBeEmpty = compiled.rust && compiled.fast != nil && compiled.fast.MatchString("")
	return compiled, nil
}

// Reads one pattern, whose groups count on from those before.
func (self regexArgs) parse(pattern string, compiled *regex) (*regexNode, error) {
	switch self.kind {
	case regexFixed:
		nodes := []*regexNode{}
		for at := 0; at < len(pattern); {
			c, size := regexCharacterAt(pattern, at, compiled.unicode)
			nodes = append(nodes, self.literal(c))
			at += size
		}
		return regexSequence(nodes...), nil
	case regexPerl, regexRust:
		parser := &perlParser{args: self, text: pattern, rust: self.kind == regexRust, unicode: compiled.unicode}
		node, err := parser.parse()
		compiled.groupCount, compiled.groupNames = parser.groupCount, parser.groupNames
		compiled.hasLiteral, compiled.hasUpper = parser.hasLiteral, parser.hasUpper
		return node, err
	}
	parser := &posixParser{text: pattern, unicode: compiled.unicode, args: self, groupCount: compiled.groupCount}
	node, err := parser.parse()
	compiled.groupCount, compiled.warnings = parser.groupCount, append(compiled.warnings, parser.warnings...)
	return node, err
}

// One character as itself, or in either case.
func (self regexArgs) literal(c rune) *regexNode {
	return regexSetNode(self.fold(regexCharacter(c)))
}

func (self regexArgs) fold(set *regexSet) *regexSet {
	if self.ignoreCase {
		return set.folded(!self.bytes)
	}
	return set
}

// The character of a pattern at a place: a byte, or one of UTF-8.
func regexCharacterAt(text string, at int, unicode bool) (c rune, size int) {
	if !unicode {
		return rune(text[at]), 1
	}
	c, size = utf8.DecodeRuneInString(text[at:])
	if c == utf8.RuneError && size == 1 {
		// matches nothing, as it is no character
		return -1, 1
	}
	return c, size
}

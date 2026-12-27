//go:build !ios_extension

// Lowers GNU basic, extended, and fixed patterns in the C locale to the shared rg byte program.
// The caller supplies individual search records and owns command options, traversal, and output.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"regexp/syntax"
	"strconv"
	"strings"
)

// The pattern language selected by grep's default mode, -E, or -F.
type rgGnuPatternMode uint8

const (
	rgGnuBasic rgGnuPatternMode = iota
	rgGnuExtended
	rgGnuFixed
)

// The command's matching options that affect the accepted spans.
type rgGnuPatternOptions struct {
	Mode       rgGnuPatternMode
	IgnoreCase bool
	WholeWord  bool
	WholeLine  bool
}

// Compiles newline-delimited operands to the same bounded byte program used by rg. An empty
// operand matches an empty span. An empty set, as from an empty pattern file, matches nothing.
func rgCompileGnuPatterns(ctx context.Context, patterns []string, options rgGnuPatternOptions, settings rgPatternSettings, gnu rgGnuSettings) (*rgPatternProgram, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if options.Mode > rgGnuFixed {
		return nil, &rgPatternError{Reason: "unsupported grep pattern mode"}
	}
	if settings.MaxNestingDepth <= 0 || settings.MaxSyntaxNodeCount <= 0 || settings.MaxRangeWorkCount <= 0 || settings.MaxInstructionCount <= 0 {
		return nil, &rgPatternError{Kind: rgPatternLimitError, Reason: "pattern budgets must be positive"}
	}
	bounds := defaultRgArgsSettings()
	remaining := bounds.MaxArgByteCount
	build := &rgPatternBuild{ctx: ctx, settings: settings}
	var alternatives []*syntax.Regexp
	for index, operand := range patterns {
		if len(operand) > remaining {
			return nil, &rgPatternError{Kind: rgPatternLimitError, PatternIndex: index, Reason: "patterns exceed the argument byte limit"}
		}
		remaining -= len(operand)
		offset := 0
		for text := range strings.SplitSeq(operand, "\n") {
			if len(alternatives) >= bounds.MaxArgCount {
				return nil, &rgPatternError{Kind: rgPatternLimitError, PatternIndex: index, ByteOffset: offset, Reason: "too many patterns"}
			}
			parser := rgGnuPatternParser{
				rgPatternParser: rgPatternParser{
					build:        build,
					flags:        rgPatternFlags{foldCase: options.IgnoreCase},
					text:         text,
					patternIndex: index,
					allowLf:      true,
				},
				mode: options.Mode,
				gnu:  gnu,
			}
			expression, err := parser.parse()
			if err != nil {
				var patternError *rgPatternError
				if errors.As(err, &patternError) {
					patternError.Pattern = operand
					patternError.ByteOffset += offset
				}
				return nil, err
			}
			alternatives = append(alternatives, expression)
			offset += len(text) + 1
		}
	}

	expression := &syntax.Regexp{Op: syntax.OpNoMatch}
	if len(alternatives) != 0 {
		expression = rgJoinPattern(syntax.OpAlternate, alternatives)
	}
	switch {
	case options.WholeLine:
		expression = rgJoinPattern(syntax.OpConcat, []*syntax.Regexp{
			{Op: syntax.OpBeginText}, expression, {Op: syntax.OpEndText},
		})
	case options.WholeWord:
		expression = rgJoinPattern(syntax.OpConcat, []*syntax.Regexp{
			build.annotate(rgPatternAnnotation{assertion: rgAssertWordStartHalfAscii}),
			expression,
			build.annotate(rgPatternAnnotation{assertion: rgAssertWordEndHalfAscii}),
		})
	}
	if err := rgCheckPatternDepth(ctx, expression, 0, settings.MaxNestingDepth); err != nil {
		return nil, err
	}
	if !rgPatternExpansionFits(ctx, expression, settings.MaxInstructionCount) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, &rgPatternError{Kind: rgPatternLimitError, Reason: "compiled regex exceeds the instruction limit"}
	}
	lowered, err := build.annotateRepeats(expression)
	if err != nil {
		return nil, err
	}
	program, err := syntax.Compile(lowered.Simplify())
	if err != nil {
		return nil, err
	}
	compiled, err := rgBuildPatternProgram(ctx, program, build.annotations, settings.MaxInstructionCount)
	if err == nil {
		compiled.expression = expression
	}
	return compiled, err
}

// The GNU grammar shares rg's byte-class, ASCII folding, and syntax budget helpers.
type rgGnuPatternParser struct {
	rgPatternParser
	mode rgGnuPatternMode
	gnu  rgGnuSettings
}

// The kind of an operator or literal at the current grammar position.
type rgGnuTokenKind uint8

const (
	rgGnuEnd rgGnuTokenKind = iota
	rgGnuLiteral
	rgGnuEscape
	rgGnuDanglingEscape
	rgGnuOpenGroup
	rgGnuCloseGroup
	rgGnuAlternate
	rgGnuStar
	rgGnuPlus
	rgGnuOptional
	rgGnuOpenInterval
	rgGnuCloseInterval
	rgGnuOpenClass
	rgGnuDot
	rgGnuBegin
	rgGnuFinish
)

// An operator or byte with its size in the original pattern.
type rgGnuToken struct {
	kind  rgGnuTokenKind
	value byte
	width int
}

// BRE and ERE give opposite spellings to group, alternation, and interval operators.
func (self *rgGnuPatternParser) tokenAt(offset int) rgGnuToken {
	if offset >= len(self.text) {
		return rgGnuToken{kind: rgGnuEnd}
	}
	token := rgGnuToken{kind: rgGnuLiteral, value: self.text[offset], width: 1}
	escaped := token.value == '\\'
	if escaped {
		if offset+1 == len(self.text) {
			token.kind = rgGnuDanglingEscape
			return token
		}
		token = rgGnuToken{kind: rgGnuEscape, value: self.text[offset+1], width: 2}
	}
	if escaped == (self.mode == rgGnuBasic) {
		switch token.value {
		case '(':
			token.kind = rgGnuOpenGroup
		case ')':
			token.kind = rgGnuCloseGroup
		case '|':
			token.kind = rgGnuAlternate
		case '+':
			token.kind = rgGnuPlus
		case '?':
			token.kind = rgGnuOptional
		case '{':
			token.kind = rgGnuOpenInterval
		case '}':
			token.kind = rgGnuCloseInterval
		}
	}
	if !escaped {
		switch token.value {
		case '*':
			token.kind = rgGnuStar
		case '[':
			token.kind = rgGnuOpenClass
		case '.':
			token.kind = rgGnuDot
		case '^':
			token.kind = rgGnuBegin
		case '$':
			token.kind = rgGnuFinish
		}
	}
	return token
}

// Parses an operand using its selected grammar. Fixed strings are literal byte sequences.
func (self *rgGnuPatternParser) parse() (*syntax.Regexp, error) {
	if err := self.step(0); err != nil {
		return nil, err
	}
	if self.mode != rgGnuFixed {
		return self.alternation(0)
	}
	var parts []*syntax.Regexp
	for self.pos < len(self.text) {
		if err := self.step(0); err != nil {
			return nil, err
		}
		node, err := self.byteLiteral(self.text[self.pos], self.pos)
		if err != nil {
			return nil, err
		}
		parts = append(parts, node)
		self.pos++
	}
	return rgJoinPattern(syntax.OpConcat, parts), nil
}

// Parses a sequence of alternatives, including empty alternatives.
func (self *rgGnuPatternParser) alternation(depth int) (*syntax.Regexp, error) {
	var alternatives []*syntax.Regexp
	for {
		node, err := self.concatenation(depth)
		if err != nil {
			return nil, err
		}
		alternatives = append(alternatives, node)
		token := self.tokenAt(self.pos)
		if token.kind != rgGnuAlternate {
			return rgJoinPattern(syntax.OpAlternate, alternatives), nil
		}
		if err := self.step(depth); err != nil {
			return nil, err
		}
		self.pos += token.width
	}
}

// Parses a branch up to the next separator or the end of its group.
func (self *rgGnuPatternParser) concatenation(depth int) (*syntax.Regexp, error) {
	var parts []*syntax.Regexp
	for {
		token := self.tokenAt(self.pos)
		if token.kind == rgGnuEnd || token.kind == rgGnuAlternate || token.kind == rgGnuCloseGroup && depth != 0 {
			return rgJoinPattern(syntax.OpConcat, parts), nil
		}
		branchStart := len(parts) == 0
		afterBegin := len(parts) == 1 && parts[0].Op == syntax.OpBeginText
		node, err := self.atom(token, depth, branchStart, afterBegin)
		if err != nil {
			return nil, err
		}
		directAnchor := token.kind == rgGnuBegin && node.Op == syntax.OpBeginText || token.kind == rgGnuFinish && node.Op == syntax.OpEndText
		if !directAnchor {
			node, err = self.quantifiers(node, depth)
			if err != nil {
				return nil, err
			}
		}
		parts = append(parts, node)
	}
}

// Lowers one atom in its branch context, including BRE's positional anchors.
func (self *rgGnuPatternParser) atom(token rgGnuToken, depth int, branchStart, afterBegin bool) (*syntax.Regexp, error) {
	if err := self.step(depth); err != nil {
		return nil, err
	}
	start := self.pos
	self.pos += token.width
	switch token.kind {
	case rgGnuOpenGroup:
		group, err := self.alternation(depth + 1)
		if err != nil {
			return nil, err
		}
		close := self.tokenAt(self.pos)
		if close.kind != rgGnuCloseGroup {
			return nil, self.failure(rgPatternSyntaxError, start, "unclosed subexpression")
		}
		self.pos += close.width
		return group, nil
	case rgGnuCloseGroup:
		if self.mode == rgGnuBasic {
			return nil, self.failure(rgPatternSyntaxError, start, "unmatched closing subexpression")
		}
	case rgGnuBegin:
		if self.mode == rgGnuExtended || branchStart {
			return &syntax.Regexp{Op: syntax.OpBeginText}, nil
		}
	case rgGnuFinish:
		next := self.tokenAt(self.pos)
		if self.mode == rgGnuExtended || next.kind == rgGnuEnd || next.kind == rgGnuAlternate || next.kind == rgGnuCloseGroup {
			return &syntax.Regexp{Op: syntax.OpEndText}, nil
		}
	case rgGnuOpenClass:
		return self.bracket(start, depth)
	case rgGnuDot:
		return self.classNode([]rgRuneRange{{lo: 0, hi: 0xff}}), nil
	case rgGnuEscape:
		return self.escapedByte(token.value, start)
	case rgGnuDanglingEscape:
		return nil, self.failure(rgPatternSyntaxError, start, "trailing backslash")
	case rgGnuOpenInterval:
		if self.mode == rgGnuBasic {
			return nil, self.failure(rgPatternSyntaxError, start, "counted repetition has no preceding expression")
		}
	case rgGnuPlus, rgGnuOptional, rgGnuStar:
		if self.mode != rgGnuBasic || token.kind != rgGnuStar || !branchStart && !afterBegin {
			return nil, self.failure(rgPatternSyntaxError, start, "repetition has no preceding expression")
		}
	}
	return self.byteLiteral(token.value, start)
}

// Uses rg's literal lowering for ASCII and represents high bytes as single-byte classes.
func (self *rgGnuPatternParser) byteLiteral(value byte, offset int) (*syntax.Regexp, error) {
	if value < 0x80 {
		return self.literal(rune(value), offset)
	}
	return self.classNode([]rgRuneRange{{lo: rune(value), hi: rune(value)}}), nil
}

// Handles the documented GNU character and word escapes, and identifies back-references.
func (self *rgGnuPatternParser) escapedByte(value byte, offset int) (*syntax.Regexp, error) {
	var assertion rgPatternAssertion
	switch value {
	case 'b':
		assertion = rgAssertWordAscii
	case 'B':
		assertion = rgAssertNotWordAscii
	case '<':
		assertion = rgAssertWordStartAscii
	case '>':
		assertion = rgAssertWordEndAscii
	case 'w', 'W', 's', 'S':
		ranges, err := self.shorthand(rune(value))
		if err != nil {
			return nil, err
		}
		return self.classNode(ranges), nil
	case '.', '?', '*', '+', '{', '}', '|', '(', ')', '[', ']', '\\', '^', '$':
		return self.byteLiteral(value, offset)
	default:
		if '1' <= value && value <= '9' {
			return nil, self.failure(rgPatternSyntaxError, offset, "grep back-references are not supported")
		}
		return nil, self.failure(rgPatternSyntaxError, offset, fmt.Sprintf("unsupported grep escape %q", self.text[offset:self.pos]))
	}
	return self.build.annotate(rgPatternAnnotation{assertion: assertion}), nil
}

// Applies postfix repetition operators under the shared node and depth limits.
func (self *rgGnuPatternParser) quantifiers(node *syntax.Regexp, depth int) (*syntax.Regexp, error) {
	for {
		token := self.tokenAt(self.pos)
		end := self.pos + token.width
		var op syntax.Op
		var low, high int
		switch token.kind {
		case rgGnuStar:
			op = syntax.OpStar
		case rgGnuPlus:
			op = syntax.OpPlus
		case rgGnuOptional:
			op = syntax.OpQuest
		case rgGnuOpenInterval:
			var err error
			low, high, end, err = self.interval(token)
			if err != nil {
				return nil, err
			}
			if end == self.pos {
				return node, nil
			}
			op = syntax.OpRepeat
		default:
			return node, nil
		}
		if err := self.step(depth); err != nil {
			return nil, err
		}
		self.pos = end
		node = &syntax.Regexp{Op: op, Min: low, Max: high, Sub: []*syntax.Regexp{node}}
		depth++
	}
}

// Reads exact, closed, open, or upper-only intervals. GNU also accepts {,} with
// both defaults. An ERE brace outside an interval remains a literal.
func (self *rgGnuPatternParser) interval(token rgGnuToken) (int, int, int, error) {
	start := self.pos
	left := start + token.width
	leftEnd := rgGnuDigitsEnd(self.text, left)
	right, rightEnd := leftEnd, leftEnd
	hasComma := leftEnd < len(self.text) && self.text[leftEnd] == ','
	if hasComma {
		right = leftEnd + 1
		rightEnd = rgGnuDigitsEnd(self.text, right)
	}
	close := self.tokenAt(rightEnd)
	if close.kind != rgGnuCloseInterval || left == leftEnd && !hasComma {
		if self.mode == rgGnuExtended {
			return 0, 0, start, nil
		}
		return 0, 0, start, self.failure(rgPatternSyntaxError, start, "invalid counted repetition")
	}
	low, high := 0, -1
	var err error
	if left < leftEnd {
		low, err = strconv.Atoi(self.text[left:leftEnd])
		if err != nil || low > self.gnu.MaxIntervalCount {
			return 0, 0, start, self.failure(rgPatternSyntaxError, left, "repetition count exceeds GNU grep's interval limit")
		}
	}
	switch {
	case !hasComma:
		high = low
	case right < rightEnd:
		high, err = strconv.Atoi(self.text[right:rightEnd])
		if err != nil || high > self.gnu.MaxIntervalCount {
			return 0, 0, start, self.failure(rgPatternSyntaxError, right, "repetition count exceeds GNU grep's interval limit")
		}
		if high < low {
			return 0, 0, start, self.failure(rgPatternSyntaxError, start, "invalid repetition count range")
		}
	}
	return low, high, rightEnd + close.width, nil
}

// Advances across the decimal digits of one interval endpoint.
func rgGnuDigitsEnd(text string, start int) int {
	for start < len(text) && '0' <= text[start] && text[start] <= '9' {
		start++
	}
	return start
}

// Reads raw bracket members and POSIX ranges, folding before a negation.
func (self *rgGnuPatternParser) bracket(start, depth int) (*syntax.Regexp, error) {
	negated := self.pos < len(self.text) && self.text[self.pos] == '^'
	if negated {
		self.pos++
	}
	first := self.pos
	plainLiterals := true
	hasNonColon := false
	var ranges []rgRuneRange
	for self.pos < len(self.text) {
		if self.text[self.pos] == ']' && self.pos != first {
			// GNU grep diagnoses an omitted outer bracket for a colon-delimited
			// list of literal bytes with at least one non-colon.
			if plainLiterals && hasNonColon && self.text[first] == ':' && self.text[self.pos-1] == ':' {
				return nil, self.failure(rgPatternSyntaxError, start, "POSIX character class requires an outer bracket expression")
			}
			self.pos++
			ranges = rgNormalizeRanges(ranges)
			if self.flags.foldCase {
				var err error
				ranges, err = self.foldRanges(ranges)
				if err != nil {
					return nil, err
				}
			}
			if negated {
				ranges = rgSubtractRanges(self.domain(), ranges)
			}
			return self.classNode(ranges), nil
		}
		memberStart := self.pos
		item, err := self.bracketItem(depth)
		if err != nil {
			return nil, err
		}
		if self.pos+1 < len(self.text) && self.text[self.pos] == '-' && self.text[self.pos+1] != ']' {
			dash := self.pos
			self.pos++
			end, err := self.bracketItem(depth)
			if err != nil {
				return nil, err
			}
			if !item.isLiteral || !end.isLiteral || end.literal < item.literal {
				return nil, self.failure(rgPatternSyntaxError, dash, "invalid bracket range")
			}
			if self.pos+1 < len(self.text) && self.text[self.pos] == '-' && self.text[self.pos+1] != ']' {
				return nil, self.failure(rgPatternSyntaxError, self.pos, "invalid bracket range")
			}
			ranges = append(ranges, rgRuneRange{lo: item.literal, hi: end.literal})
		} else if item.isLiteral {
			ranges = append(ranges, rgRuneRange{lo: item.literal, hi: item.literal})
		} else {
			ranges = append(ranges, item.ranges...)
		}
		// Ranges and POSIX bracket members consume more than one source byte.
		plainLiterals = plainLiterals && self.pos == memberStart+1
		hasNonColon = hasNonColon || item.isLiteral && item.literal != ':'
	}
	return nil, self.failure(rgPatternSyntaxError, start, "unclosed bracket expression")
}

// Reads a literal bracket byte or a POSIX class, collating byte, or equivalence class.
func (self *rgGnuPatternParser) bracketItem(depth int) (rgPatternAtomValue, error) {
	if err := self.step(depth); err != nil {
		return rgPatternAtomValue{}, err
	}
	// Charge source members and range endpoints before coalescing collapses duplicates.
	if err := self.chargeRanges(1); err != nil {
		return rgPatternAtomValue{}, err
	}
	start := self.pos
	value := self.text[self.pos]
	self.pos++
	if value != '[' || self.pos == len(self.text) {
		return rgPatternAtomValue{isLiteral: true, literal: rune(value)}, nil
	}
	switch self.text[self.pos] {
	case ':':
		name := self.text[self.pos+1:]
		if strings.HasPrefix(name, "^") || strings.HasPrefix(name, "ascii:]") || strings.HasPrefix(name, "word:]") {
			return rgPatternAtomValue{}, self.failure(rgPatternSyntaxError, start, "unrecognized POSIX character class")
		}
		// Named class expansion has its own range cost. Fold the combined bracket once.
		foldCase := self.flags.foldCase
		self.flags.foldCase = false
		ranges, named, err := self.posixClass()
		self.flags.foldCase = foldCase
		if !named {
			reason := "unrecognized ASCII character class"
			if !strings.Contains(name, ":]") {
				reason = "unclosed ASCII character class"
			}
			return rgPatternAtomValue{}, self.failure(rgPatternSyntaxError, start, reason)
		}
		return rgPatternAtomValue{ranges: ranges}, err
	case '.', '=':
		delimiter := self.text[self.pos]
		end := self.pos + 2
		if end+1 >= len(self.text) || self.text[end] != delimiter || self.text[end+1] != ']' {
			return rgPatternAtomValue{}, self.failure(rgPatternSyntaxError, start, "expected a single-byte collating element in the C locale")
		}
		collating := rune(self.text[self.pos+1])
		self.pos = end + 2
		if delimiter == '.' {
			return rgPatternAtomValue{isLiteral: true, literal: collating}, nil
		}
		return rgPatternAtomValue{ranges: []rgRuneRange{{lo: collating, hi: collating}}}, nil
	default:
		return rgPatternAtomValue{isLiteral: true, literal: rune(value)}, nil
	}
}

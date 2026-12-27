//go:build !ios_extension

// Lowers the bundled rg's Rust regex dialect onto regexp/syntax and scans borrowed
// file text. The matcher and the index can use the same parsed expression.

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"regexp/syntax"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Bounds the syntax work and compiled program before either can grow with a repeat.
type rgPatternSettings struct {
	MaxNestingDepth     int
	MaxSyntaxNodeCount  int
	MaxRangeWorkCount   int
	MaxInstructionCount int
}

// Starts with fixed budgets on every leg. The instruction budget accounts for the
// local machine's byte transitions and queues. Its upstream parity needs qualification.
func defaultRgPatternSettings() rgPatternSettings {
	return rgPatternSettings{
		MaxNestingDepth:     250,
		MaxSyntaxNodeCount:  128 * 1024,
		MaxRangeWorkCount:   1024 * 1024,
		MaxInstructionCount: 256 * 1024,
	}
}

// The source diagnostic's category, before formatting the command's result.
type rgPatternErrorKind uint8

const (
	rgPatternSyntaxError rgPatternErrorKind = iota
	rgPatternLimitError
	rgPatternUnsupportedByte
)

// The pattern ordinal and byte position refer to the original argv operands.
// Synthetic punctuation maps to the adjacent original operand boundary.
// The pipe diagnostic retains absolute spans in the effective source.
type rgPatternError struct {
	Kind         rgPatternErrorKind
	PatternIndex int
	ByteOffset   int
	Pattern      string
	Reason       string
	diagnostic   *rgPatternDiagnostic
}

// Renders the source line and caret. The caller supplies stderr and the exit status.
func (self *rgPatternError) Error() string {
	switch self.Kind {
	case rgPatternUnsupportedByte:
		return "not supported by ur rg: " + self.Reason
	case rgPatternLimitError:
		return "rg: " + self.Reason
	default:
		offset := min(max(self.ByteOffset, 0), len(self.Pattern))
		lineStart := strings.LastIndexByte(self.Pattern[:offset], '\n') + 1
		lineEnd := len(self.Pattern)
		if end := strings.IndexByte(self.Pattern[offset:], '\n'); end >= 0 {
			lineEnd = offset + end
		}
		column := utf8.RuneCountInString(self.Pattern[lineStart:offset])
		return fmt.Sprintf("regex parse error:\n    %s\n    %s^\nerror: %s",
			self.Pattern[lineStart:lineEnd], strings.Repeat(" ", column), self.Reason)
	}
}

// ErrSearchRegexPattern, by which a caller that shows no pattern knows it (I-7): the text above quotes it.
func (self *rgPatternError) Is(target error) bool {
	return target == ErrSearchRegexPattern
}

// A pattern error is a command error.
func (self *rgPatternError) ExitCode() int {
	return 2
}

// One absolute half-open byte range in the pattern source or decoded search text.
type rgPatternSpan struct {
	Start int
	End   int
}

// One selected line region and one match in it. Text includes any line terminator.
// Several matches can share a region. An inverted selection has no raw match span.
type rgPatternHit struct {
	LineNumber      uint64
	Text            rgPatternSpan
	Match           rgPatternSpan
	HasMatch        bool
	StartsSelection bool
}

// An immutable compiled pattern set. The syntax is retained for conservative
// candidate extraction. Synthetic captures only carry assertions or byte classes.
type rgCompiledPatterns struct {
	expression  *syntax.Regexp
	program     *rgPatternProgram
	multiline   bool
	invertMatch bool
	hasMaxCount bool
	maxCount    uint64
	// A line's CR before its LF is no part of the text a match may take.
	crlf bool
	// What -r replaces with, and nil without it.
	replacement *rgPatternReplacement
	// An assertion of the pattern tells the beginning of the text from that of a later line.
	looksForStart bool
}

// One scoped Rust-dialect flag set.
type rgPatternFlags struct {
	foldCase  bool
	unicode   bool
	multiLine bool
	dotAll    bool
	extended  bool
	ungreedy  bool
	crlf      bool
}

// The private annotations replace Go's capture instructions after syntax compilation.
// The companion end-capture instruction becomes a no-op.
type rgPatternAnnotation struct {
	assertion rgPatternAssertion
	byteClass []rgRuneRange
	repeat    *rgPatternRepeat
	// Where a capture group begins (2n) or ends (2n+1), for group n.
	slot int
}

// A closed counted repetition with an optional suffix, linked by the byte compiler.
type rgPatternRepeat struct {
	operand   *syntax.Regexp
	min       int
	max       int
	nongreedy bool
}

// Work and data shared by the operands of one compile pass.
type rgPatternBuild struct {
	ctx            context.Context
	settings       rgPatternSettings
	nodeCount      int
	rangeWorkCount int
	annotations    []rgPatternAnnotation
	properties     map[string][]rgRuneRange
	anyLiteral     bool
	upperLiteral   bool
	// The capture groups are kept, each between two marks, for -r (rg_pattern_replace.go).
	captures     bool
	captureCount int
	captureNames map[string]int
}

// The patterns of files that hold none.
func rgCompileNoPattern(ctx context.Context, args *rgArgs, settings rgPatternSettings) (*rgCompiledPatterns, error) {
	expression := &syntax.Regexp{Op: syntax.OpNoMatch}
	executable, err := rgCompileLowered(ctx, &rgPatternBuild{ctx: ctx, settings: settings}, expression, settings)
	if err != nil {
		return nil, err
	}
	return rgCompiledPatternsOf(args, expression, executable), nil
}

// Constructs a bounded set. Pattern order is observable for equal-start matches.
func rgCompilePatterns(ctx context.Context, args *rgArgs, settings rgPatternSettings) (*rgCompiledPatterns, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if args != nil && len(args.Patterns) == 0 && len(args.PatternFiles) != 0 {
		// files with no line in them hold no pattern, which matches nothing
		return rgCompileNoPattern(ctx, args, settings)
	}
	if args == nil || len(args.Patterns) == 0 {
		return nil, &rgPatternError{Reason: "ripgrep requires at least one pattern to execute a search"}
	}
	argBounds := defaultRgArgsSettings()
	remaining := argBounds.MaxArgByteCount
	if len(args.Patterns) > argBounds.MaxArgCount {
		return nil, &rgPatternError{Kind: rgPatternLimitError, Reason: "too many patterns"}
	}
	for index, text := range args.Patterns {
		if len(text) > remaining {
			return nil, &rgPatternError{Kind: rgPatternLimitError, PatternIndex: index, Reason: "patterns exceed the argument byte limit"}
		}
		remaining -= len(text)
		if !utf8.ValidString(text) {
			return nil, &rgPatternError{PatternIndex: index, Reason: "pattern given is not valid UTF-8"}
		}
	}
	if settings.MaxNestingDepth <= 0 || settings.MaxSyntaxNodeCount <= 0 || settings.MaxRangeWorkCount <= 0 || settings.MaxInstructionCount <= 0 {
		return nil, &rgPatternError{Kind: rgPatternLimitError, Reason: "pattern budgets must be positive"}
	}

	foldCase := args.Case == rgArgsCaseInsensitive
	build, expression, err := rgLowerPatterns(ctx, args, settings, foldCase)
	if err != nil {
		return nil, err
	}
	if args.Case == rgArgsCaseSmart && build.anyLiteral && !build.upperLiteral {
		foldCase = true
		build, expression, err = rgLowerPatterns(ctx, args, settings, true)
		if err != nil {
			return nil, err
		}
	}
	executable, err := rgCompileLowered(ctx, build, expression, settings)
	if err != nil {
		return nil, err
	}
	compiled := rgCompiledPatternsOf(args, expression, executable)
	if args.Replace != nil {
		compiled.replacement, err = rgCompileReplacement(ctx, args, settings, foldCase)
		if err != nil {
			return nil, err
		}
	}
	return compiled, nil
}

// Turns a lowered expression into the byte program, within the settings' bounds.
func rgCompileLowered(ctx context.Context, build *rgPatternBuild, expression *syntax.Regexp, settings rgPatternSettings) (*rgPatternProgram, error) {
	if err := rgCheckPatternDepth(ctx, expression, 0, settings.MaxNestingDepth); err != nil {
		return nil, err
	}
	if !rgPatternExpansionFits(ctx, expression, settings.MaxInstructionCount) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return nil, &rgPatternError{Kind: rgPatternLimitError, Reason: "compiled regex exceeds the instruction limit"}
	}
	machineExpression, err := build.annotateRepeats(expression)
	if err != nil {
		return nil, err
	}
	program, err := syntax.Compile(machineExpression.Simplify())
	if err != nil {
		return nil, err
	}
	return rgBuildPatternProgram(ctx, program, build.annotations, settings.MaxInstructionCount)
}

// Settles how a compiled program is searched with.
func rgCompiledPatternsOf(args *rgArgs, expression *syntax.Regexp, executable *rgPatternProgram) *rgCompiledPatterns {
	// Ripgrep's multiline strategy treats LF as possible if a match can
	// consume it or the pattern contains a line or text anchor.
	usesMultilineSearch := func() bool {
		for _, instruction := range executable.instructions {
			switch instruction.op {
			case rgPatternByte:
				if instruction.byteRange.lo <= '\n' && '\n' <= instruction.byteRange.hi {
					return true
				}
			case rgPatternAssert:
				switch instruction.assertion {
				case rgAssertBeginText, rgAssertEndText, rgAssertBeginLine, rgAssertEndLine, rgAssertBeginCrLf, rgAssertEndCrLf,
					rgAssertBeginSwappedLine, rgAssertEndSwappedLine:
					return true
				}
			}
		}
		return false
	}
	compiled := &rgCompiledPatterns{
		expression: expression, program: executable, invertMatch: args.InvertMatch,
		multiline: args.Multiline && usesMultilineSearch(), crlf: args.Crlf,
	}
	if args.MaxCount != nil {
		compiled.hasMaxCount = true
		compiled.maxCount = *args.MaxCount
	}
	compiled.looksForStart = slices.ContainsFunc(executable.instructions, func(instruction rgPatternInstruction) bool {
		return instruction.op == rgPatternAssert && (instruction.assertion == rgAssertBeginText || instruction.assertion == rgAssertBeginSwappedLine)
	})
	return compiled
}

// One distinct operand and the location of its opening group in the effective source.
type rgPatternOperand struct {
	pattern string
	index   int
	start   int
}

// A lowerer calls the same literal and class logic for all occurrences of a flag scope.
type rgPatternParser struct {
	build        *rgPatternBuild
	flags        rgPatternFlags
	text         string
	pos          int
	patternIndex int
	operands     []rgPatternOperand
	allowLf      bool
	// Every line ends in CR LF or LF, so without -U no pattern takes either.
	crlf bool
	// Lines end in NUL. The searched text has NUL and LF in each other's place, and so has every pattern
	// (rgSwapLineEnds), so that LF ends a line everywhere in this engine.
	nullData         bool
	captureNames     map[string]rgPatternSpan
	translationError *rgPatternError
	terminatorError  *rgPatternError
}

// The top level sits outside the source wrappers. An ordinary operand
// retains depth zero, with its synthetic group and joining bar uncharged.
// Real atoms exposed at the top by premature closure start at depth zero.
const rgPatternWrappedTopDepth = -1

// Lowers distinct patterns in argument order. Regex operands share one
// wrapped source with separate flag scopes and a common capture namespace.
// The compiler admits operand count, bytes, and UTF-8 before lowering.
func rgLowerPatterns(ctx context.Context, args *rgArgs, settings rgPatternSettings, foldCase bool) (*rgPatternBuild, *syntax.Regexp, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	return rgLowerPatternsInto(&rgPatternBuild{ctx: ctx, settings: settings, properties: map[string][]rgRuneRange{}}, args, foldCase)
}

// The same into a build that says what else to keep.
func rgLowerPatternsInto(build *rgPatternBuild, args *rgArgs, foldCase bool) (*rgPatternBuild, *syntax.Regexp, error) {
	parser := &rgPatternParser{
		build: build, flags: rgPatternFlags{
			foldCase: foldCase, unicode: !args.NoUnicode, multiLine: true, crlf: args.Crlf, dotAll: args.Multiline && args.MultilineDotAll,
		},
		allowLf: args.Multiline, crlf: args.Crlf, nullData: args.NullData,
	}
	seen := make(map[string]bool, len(args.Patterns))
	var literals []*syntax.Regexp
	var wrapped strings.Builder
	for index, pattern := range args.Patterns {
		if seen[pattern] {
			continue
		}
		seen[pattern] = true
		if args.FixedStrings {
			parser.text, parser.patternIndex = pattern, index
			literal, err := parser.fixed()
			if err != nil {
				return nil, nil, err
			}
			literals = append(literals, literal)
			continue
		}
		if wrapped.Len() != 0 {
			wrapped.WriteByte('|')
		}
		parser.operands = append(parser.operands, rgPatternOperand{pattern: pattern, index: index, start: wrapped.Len()})
		wrapped.WriteString("(?:")
		wrapped.WriteString(pattern)
		wrapped.WriteByte(')')
	}
	var expression *syntax.Regexp
	if args.FixedStrings {
		expression = rgJoinPattern(syntax.OpAlternate, literals)
	} else {
		parser.text = wrapped.String()
		parser.captureNames = map[string]rgPatternSpan{}
		var err error
		expression, err = parser.alternate(rgPatternWrappedTopDepth)
		if err == nil && parser.pos != len(parser.text) {
			span := rgPatternSpan{Start: parser.pos, End: parser.pos + 1}
			err = parser.syntaxFailure(span, nil, "unopened group")
		}
		if err != nil {
			return nil, nil, err
		}
		if parser.translationError != nil {
			return nil, nil, parser.translationError
		}
		if parser.terminatorError != nil {
			return nil, nil, parser.terminatorError
		}
	}

	begin, end := rgAssertNone, rgAssertNone
	switch {
	case args.WordRegexp && args.NoUnicode:
		begin, end = rgAssertWordStartHalfAscii, rgAssertWordEndHalfAscii
	case args.WordRegexp:
		begin, end = rgAssertWordStartHalfUnicode, rgAssertWordEndHalfUnicode
	case args.LineRegexp && args.Crlf:
		begin, end = rgAssertBeginCrLf, rgAssertEndCrLf
	case args.LineRegexp && args.NullData:
		// a record ends in NUL, and a line in it still at LF
		begin, end = rgAssertBeginSwappedLine, rgAssertEndSwappedLine
	case args.LineRegexp:
		begin, end = rgAssertBeginLine, rgAssertEndLine
	}
	if begin != rgAssertNone {
		expression = rgJoinPattern(syntax.OpConcat, []*syntax.Regexp{
			build.annotate(rgPatternAnnotation{assertion: begin}), expression, build.annotate(rgPatternAnnotation{assertion: end}),
		})
	}
	return build, expression, nil
}

// An annotation reserves a capture number in the Go syntax program without exposing a textual sentinel.
func (self *rgPatternBuild) annotate(note rgPatternAnnotation) *syntax.Regexp {
	self.annotations = append(self.annotations, note)
	return &syntax.Regexp{Op: syntax.OpCapture, Cap: len(self.annotations), Sub: []*syntax.Regexp{{Op: syntax.OpEmptyMatch}}}
}

// Leaves the expression used for candidate extraction intact. A closed repeat
// with optional copies gets its own marker so Go's simplifier cannot build a
// deep suffix from a shallow source expression.
func (self *rgPatternBuild) annotateRepeats(expression *syntax.Regexp) (*syntax.Regexp, error) {
	if err := self.ctx.Err(); err != nil {
		return nil, err
	}
	children := expression.Sub
	changed := false
	for index, child := range expression.Sub {
		lowered, err := self.annotateRepeats(child)
		if err != nil {
			return nil, err
		}
		if child != lowered {
			if !changed {
				children = slices.Clone(expression.Sub)
				changed = true
			}
			children[index] = lowered
		}
	}
	if expression.Op == syntax.OpRepeat && expression.Max > expression.Min {
		return self.annotate(rgPatternAnnotation{repeat: &rgPatternRepeat{
			operand: children[0], min: expression.Min, max: expression.Max,
			nongreedy: expression.Flags&syntax.NonGreedy != 0,
		}}), nil
	}
	if !changed {
		return expression, nil
	}
	lowered := *expression
	lowered.Sub = children
	return &lowered, nil
}

// Gives concatenation and alternation no unnecessary wrapper around a single child.
func rgJoinPattern(op syntax.Op, parts []*syntax.Regexp) *syntax.Regexp {
	switch len(parts) {
	case 0:
		return &syntax.Regexp{Op: syntax.OpEmptyMatch}
	case 1:
		return parts[0]
	default:
		return &syntax.Regexp{Op: op, Sub: parts}
	}
}

// Bounds the complete lowered tree before the recursive lowering and Go
// compilation steps. An open repeat with a prefix gains one level when Go
// lowers the last mandatory copy to a plus inside the concatenation.
func rgCheckPatternDepth(ctx context.Context, expression *syntax.Regexp, depth, limit int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > limit {
		return &rgPatternError{Kind: rgPatternLimitError, Reason: "regex nests too deeply"}
	}
	childDepth := depth + 1
	if expression.Op == syntax.OpRepeat && expression.Max < 0 && expression.Min > 1 {
		childDepth++
	}
	for _, child := range expression.Sub {
		if err := rgCheckPatternDepth(ctx, child, childDepth, limit); err != nil {
			return err
		}
	}
	return nil
}

// Catches repeat expansion before calling the Go simplifier and compiler.
func rgPatternExpansionFits(ctx context.Context, expression *syntax.Regexp, limit int) bool {
	// Compilation also emits a leading fail instruction and an accepting instruction.
	remaining := limit - 2
	charge := func(count, copies int) bool {
		if remaining < 0 || count > remaining/copies {
			return false
		}
		remaining -= count * copies
		return true
	}
	var visit func(*syntax.Regexp, int) bool
	visit = func(node *syntax.Regexp, copies int) bool {
		if ctx.Err() != nil {
			return false
		}
		count := 1
		switch node.Op {
		case syntax.OpLiteral:
			count = max(1, len(node.Rune))
		case syntax.OpCapture, syntax.OpStar:
			count = 2
		case syntax.OpAlternate:
			count = max(1, len(node.Sub)-1)
		case syntax.OpRepeat:
			repeat := node.Max
			if repeat < 0 {
				repeat = max(1, node.Min)
			}
			if repeat == 0 {
				return charge(1, copies)
			}
			if !charge(repeat, copies) {
				return false
			}
			// Even when the child compiles to no instructions, Simplify allocates
			// the repetitions. The remaining budget therefore bounds the product.
			copies *= repeat
			count = 0
		}
		if !charge(count, copies) {
			return false
		}
		for _, child := range node.Sub {
			if !visit(child, copies) {
				return false
			}
		}
		return true
	}
	return visit(expression, 1)
}

// Finds the operand at an effective-source offset. The wrappers belong to
// the operand inside them, and a joining bar belongs to the preceding one.
func (self *rgPatternParser) operandAt(offset int) *rgPatternOperand {
	index := sort.Search(len(self.operands), func(index int) bool {
		return self.operands[index].start > offset
	}) - 1
	if index < 0 {
		return nil
	}
	return &self.operands[index]
}

// Keeps the original argument origin separately from an exact pipe span.
func (self *rgPatternParser) failure(kind rgPatternErrorKind, offset int, reason string) *rgPatternError {
	failure := &rgPatternError{Kind: kind, PatternIndex: self.patternIndex, ByteOffset: offset, Pattern: self.text, Reason: reason}
	if operand := self.operandAt(offset); operand != nil {
		failure.PatternIndex = operand.index
		failure.Pattern = operand.pattern
		failure.ByteOffset = min(max(offset-operand.start-len("(?:"), 0), len(operand.pattern))
	}
	return failure
}

// Supplies the validated effective-source locations for an exact diagnostic.
func (self *rgPatternParser) syntaxFailure(primary rgPatternSpan, secondary *rgPatternSpan, reason string) *rgPatternError {
	failure := self.failure(rgPatternSyntaxError, primary.Start, reason)
	failure.diagnostic = &rgPatternDiagnostic{
		kind: rgPatternDiagnosticSyntax, pattern: self.text, primary: primary, secondary: secondary, reason: reason,
	}
	return failure
}

// Captures the first semantic failure from a complete token. The caller
// checks all remaining syntax before returning it and discards any lowered tree.
func (self *rgPatternParser) deferTranslationFailure(start int, reason string) {
	if self.translationError == nil {
		self.translationError = self.syntaxFailure(rgPatternSpan{Start: start, End: self.pos}, nil, reason)
	}
}

// The line terminator is a matcher constraint with a plain pipe diagnostic.
func (self *rgPatternParser) lineTerminatorFailure(start int) *rgPatternError {
	failure := self.failure(rgPatternSyntaxError, start, "the literal '\\n' is not allowed in a regex")
	failure.diagnostic = &rgPatternDiagnostic{kind: rgPatternDiagnosticLineTerminator, terminator: '\n'}
	return failure
}

// Charges for syntax nodes and nesting, including groups and class operations.
func (self *rgPatternParser) step(depth int) error {
	if err := self.build.ctx.Err(); err != nil {
		return err
	}
	self.build.nodeCount++
	if depth > self.build.settings.MaxNestingDepth {
		return self.failure(rgPatternLimitError, self.pos, "regex nests too deeply")
	}
	if self.build.nodeCount > self.build.settings.MaxSyntaxNodeCount {
		return self.failure(rgPatternLimitError, self.pos, "regex exceeds the syntax node limit")
	}
	return nil
}

// Records literal statistics for smart case without counting class/property names.
func (self *rgPatternParser) recordLiteral(value rune) {
	self.build.anyLiteral = true
	self.build.upperLiteral = self.build.upperLiteral || unicode.IsUpper(value) || unicode.Is(unicode.Other_Uppercase, value)
}

// Extended mode elides whitespace and line comments before the next token.
func (self *rgPatternParser) skipSpace() {
	if !self.flags.extended {
		return
	}
	for self.pos < len(self.text) {
		r, width := utf8.DecodeRuneInString(self.text[self.pos:])
		if unicode.IsSpace(r) {
			self.pos += width
			continue
		}
		if r != '#' {
			return
		}
		next := strings.IndexByte(self.text[self.pos:], '\n')
		if next < 0 {
			self.pos = len(self.text)
			return
		}
		self.pos += next + 1
	}
}

// Reads a literal operand without applying regex operations to any of its characters.
func (self *rgPatternParser) fixed() (*syntax.Regexp, error) {
	if self.nullData {
		self.text = strings.ReplaceAll(self.text, "\n", "\x00")
	}
	if at := strings.IndexFunc(self.text, self.endsLine); at >= 0 && !self.allowLf {
		return nil, self.lineTerminatorFailure(at)
	}
	for _, r := range self.text {
		if err := self.step(0); err != nil {
			return nil, err
		}
		self.recordLiteral(r)
	}
	if self.text == "" {
		return &syntax.Regexp{Op: syntax.OpEmptyMatch}, nil
	}
	var flags syntax.Flags
	if self.flags.foldCase {
		flags = syntax.FoldCase
	}
	return &syntax.Regexp{Op: syntax.OpLiteral, Rune: []rune(self.text), Flags: flags}, nil
}

// Reads alternatives left to right, retaining their match priority.
func (self *rgPatternParser) alternate(depth int) (*syntax.Regexp, error) {
	parts := []*syntax.Regexp{}
	for {
		part, err := self.concat(depth)
		if err != nil {
			return nil, err
		}
		parts = append(parts, part)
		if self.pos == len(self.text) || self.text[self.pos] != '|' {
			return rgJoinPattern(syntax.OpAlternate, parts), nil
		}
		operand := self.operandAt(self.pos)
		wrappedBar := depth == rgPatternWrappedTopDepth && operand != nil &&
			self.pos == operand.start+len("(?:)")+len(operand.pattern)
		if !wrappedBar {
			if err := self.step(max(depth, 0)); err != nil {
				return nil, err
			}
		}
		self.pos++
	}
}

// Reads the atoms and repetitions of one alternative.
func (self *rgPatternParser) concat(depth int) (*syntax.Regexp, error) {
	parts := []*syntax.Regexp{}
	for {
		self.skipSpace()
		if self.pos == len(self.text) || self.text[self.pos] == '|' || self.text[self.pos] == ')' {
			return rgJoinPattern(syntax.OpConcat, parts), nil
		}
		node, err := self.atom(depth)
		if err != nil {
			return nil, err
		}
		// Bare inline flags affect the parse and consume no part of the match.
		if node == nil {
			continue
		}
		node, err = self.repetition(node, max(depth, 0))
		if err != nil {
			return nil, err
		}
		if last := len(parts) - 1; last >= 0 && parts[last].Op == syntax.OpLiteral &&
			node.Op == syntax.OpLiteral && parts[last].Flags == node.Flags {
			parts[last].Rune = append(parts[last].Rune, node.Rune...)
		} else {
			parts = append(parts, node)
		}
	}
}

// One consuming or empty-width expression before any repetition.
func (self *rgPatternParser) atom(depth int) (*syntax.Regexp, error) {
	start := self.pos
	r, width := utf8.DecodeRuneInString(self.text[self.pos:])
	if r == '(' && depth == rgPatternWrappedTopDepth {
		if operand := self.operandAt(start); operand != nil && operand.start == start {
			self.pos += width
			return self.group(start, depth+1, true)
		}
	}
	depth = max(depth, 0)
	if err := self.step(depth); err != nil {
		return nil, err
	}
	self.pos += width
	switch r {
	case '(':
		return self.group(start, depth+1, false)
	case '[':
		ranges, err := self.characterClass(start, depth+1)
		if err != nil {
			return nil, err
		}
		return self.classNode(ranges), nil
	case '\\':
		value, err := self.escape(start, false)
		if err != nil {
			return nil, err
		}
		if value.assertion != rgAssertNone {
			return self.build.annotate(rgPatternAnnotation{assertion: value.assertion}), nil
		}
		if value.isLiteral {
			return self.literal(value.literal, start)
		}
		return self.classNode(value.ranges), nil
	case '.':
		return self.dot(), nil
	case '^':
		if !self.flags.multiLine {
			return &syntax.Regexp{Op: syntax.OpBeginText}, nil
		}
		if self.flags.crlf {
			return self.build.annotate(rgPatternAnnotation{assertion: rgAssertBeginCrLf}), nil
		}
		if self.nullData {
			return self.build.annotate(rgPatternAnnotation{assertion: rgAssertBeginSwappedLine}), nil
		}
		return &syntax.Regexp{Op: syntax.OpBeginLine}, nil
	case '$':
		if !self.flags.multiLine {
			return &syntax.Regexp{Op: syntax.OpEndText}, nil
		}
		if self.flags.crlf {
			return self.build.annotate(rgPatternAnnotation{assertion: rgAssertEndCrLf}), nil
		}
		if self.nullData {
			return self.build.annotate(rgPatternAnnotation{assertion: rgAssertEndSwappedLine}), nil
		}
		return &syntax.Regexp{Op: syntax.OpEndLine}, nil
	case '*', '+', '?', '{':
		return nil, self.syntaxFailure(rgPatternSpan{Start: start, End: start + 1}, nil, "repetition operator missing expression")
	default:
		return self.literal(r, start)
	}
}

// The Rust dialect treats unescaped regex literals as scalars even within an ASCII scope.
func (self *rgPatternParser) literal(r rune, start int) (*syntax.Regexp, error) {
	if self.nullData {
		r = rgSwapLineEnd(r)
	}
	if self.endsLine(r) && !self.allowLf && self.terminatorError == nil {
		self.terminatorError = self.lineTerminatorFailure(start)
		self.terminatorError.diagnostic.terminator = byte(r)
		if self.nullData {
			self.terminatorError.diagnostic.terminator = 0
		}
	}
	self.recordLiteral(r)
	var flags syntax.Flags
	if self.flags.foldCase {
		switch {
		case self.flags.unicode:
			flags = syntax.FoldCase
		case 'A' <= r && r <= 'Z' || 'a' <= r && r <= 'z':
			lower := r | 0x20
			return self.classNode([]rgRuneRange{{lo: lower - 0x20, hi: lower - 0x20}, {lo: lower, hi: lower}}), nil
		}
	}
	return &syntax.Regexp{Op: syntax.OpLiteral, Rune: []rune{r}, Flags: flags}, nil
}

// Expands dot according to the file line terminator and the active regex scope.
func (self *rgPatternParser) dot() *syntax.Regexp {
	domain := self.domain()
	var excluded []rgRuneRange
	if self.nullData && !self.flags.dotAll {
		// the LF of a record, where NUL stands
		excluded = append(excluded, rgRuneRange{lo: 0, hi: 0})
	}
	if !self.allowLf || !self.flags.dotAll && !self.nullData {
		excluded = append(excluded, rgRuneRange{lo: '\n', hi: '\n'})
	}
	if self.flags.crlf && !self.flags.dotAll {
		excluded = append(excluded, rgRuneRange{lo: '\r', hi: '\r'})
	}
	return self.classNodeOf(rgSubtractRanges(domain, excluded))
}

// Whether no pattern may take r, since it ends a line.
func (self *rgPatternParser) endsLine(r rune) bool {
	return r == '\n' || self.crlf && r == '\r'
}

// LF for NUL and NUL for LF, and any other scalar as it is.
func rgSwapLineEnd(r rune) rune {
	switch r {
	case 0:
		return '\n'
	case '\n':
		return 0
	}
	return r
}

// Handles captures, noncapturing groups, flag scopes, and bare flag changes.
func (self *rgPatternParser) group(start int, depth int, wrapped bool) (*syntax.Regexp, error) {
	if !wrapped {
		if err := self.step(depth); err != nil {
			return nil, err
		}
	}
	saved := self.flags
	capture := 0
	self.skipSpace()
	if self.build.captures && !wrapped && !(self.pos < len(self.text) && self.text[self.pos] == '?') {
		self.build.captureCount += 1
		capture = self.build.captureCount
	}
	if self.pos < len(self.text) && self.text[self.pos] == '?' {
		self.pos++
		remaining := self.text[self.pos:]
		named := func() {
			if self.build.captures {
				self.build.captureCount += 1
				capture = self.build.captureCount
				if self.build.captureNames == nil {
					self.build.captureNames = map[string]int{}
				}
				begin := strings.LastIndexByte(self.text[:self.pos-1], '<') + 1
				self.build.captureNames[self.text[begin:self.pos-1]] = capture
			}
		}
		switch {
		case strings.HasPrefix(remaining, ":"):
			self.pos++
		case strings.HasPrefix(remaining, "P<"):
			self.pos += 2
			if err := self.captureName(); err != nil {
				return nil, err
			}
			named()
		case strings.HasPrefix(remaining, "<") && !strings.HasPrefix(remaining, "<=") && !strings.HasPrefix(remaining, "<!"):
			self.pos++
			if err := self.captureName(); err != nil {
				return nil, err
			}
			named()
		case strings.HasPrefix(remaining, "="), strings.HasPrefix(remaining, "!"),
			strings.HasPrefix(remaining, "<="), strings.HasPrefix(remaining, "<!"):
			end := self.pos + 1
			if remaining[0] == '<' {
				end++
			}
			return nil, self.syntaxFailure(rgPatternSpan{Start: start, End: end}, nil,
				"look-around, including look-ahead and look-behind, is not supported")
		default:
			bare, err := self.flagGroup(start)
			if err != nil || bare {
				return nil, err
			}
		}
	}
	expression, err := self.alternate(depth)
	if err != nil {
		return nil, err
	}
	if self.pos == len(self.text) || self.text[self.pos] != ')' {
		return nil, self.syntaxFailure(rgPatternSpan{Start: start, End: start + 1}, nil, "unclosed group")
	}
	self.pos++
	self.flags = saved
	if capture != 0 {
		expression = rgJoinPattern(syntax.OpConcat, []*syntax.Regexp{
			self.build.annotate(rgPatternAnnotation{slot: 2 * capture}), expression, self.build.annotate(rgPatternAnnotation{slot: 2*capture + 1}),
		})
	}
	return expression, nil
}

// Validates named captures across the whole source and retains the first span.
func (self *rgPatternParser) captureName() error {
	start := self.pos
	for self.pos < len(self.text) && self.text[self.pos] != '>' {
		r, width := utf8.DecodeRuneInString(self.text[self.pos:])
		if r != '_' && !rgUnicodeIsAlphabetic(r) &&
			!(self.pos != start && (unicode.IsNumber(r) || r == '.' || r == '[' || r == ']')) {
			return self.syntaxFailure(rgPatternSpan{Start: self.pos, End: self.pos + width}, nil,
				"invalid capture group character")
		}
		self.pos += width
	}
	span := rgPatternSpan{Start: start, End: self.pos}
	if self.pos == len(self.text) {
		return self.syntaxFailure(rgPatternSpan{Start: self.pos, End: self.pos}, nil, "unclosed capture group name")
	}
	if span.Start == span.End {
		return self.syntaxFailure(span, nil, "empty capture group name")
	}
	name := self.text[start:self.pos]
	if previous, found := self.captureNames[name]; found {
		return self.syntaxFailure(span, &previous, "duplicate capture group name")
	}
	self.captureNames[name] = span
	self.pos++
	return nil
}

// Applies the Rust flag letters through a colon or closing parenthesis.
func (self *rgPatternParser) flagGroup(start int) (bool, error) {
	enable := true
	var seen uint16
	var negated bool
	var dash rgPatternSpan
	places := map[byte]rgPatternSpan{}
	for self.pos < len(self.text) {
		at := self.pos
		letter := self.text[at]
		self.pos++
		switch letter {
		case ':', ')':
			if !enable && !negated {
				return false, self.syntaxFailure(dash, nil, "dangling flag negation operator")
			}
			if seen == 0 && letter == ')' {
				// as an operator with nothing before it
				return false, self.syntaxFailure(rgPatternSpan{Start: start + 1, End: start + 2}, nil, "repetition operator missing expression")
			}
			return letter == ')', nil
		case '-':
			if !enable {
				return false, self.syntaxFailure(rgPatternSpan{Start: at, End: at + 1}, &dash, "flag negation operator repeated")
			}
			enable, dash = false, rgPatternSpan{Start: at, End: at + 1}
			continue
		}
		index := strings.IndexByte("imsUuxR", letter)
		if index < 0 {
			_, width := utf8.DecodeRuneInString(self.text[at:])
			return false, self.syntaxFailure(rgPatternSpan{Start: at, End: at + width}, nil, "unrecognized flag")
		}
		flag := uint16(1) << index
		if seen&flag != 0 {
			previous := places[letter]
			return false, self.syntaxFailure(rgPatternSpan{Start: at, End: at + 1}, &previous, "duplicate flag")
		}
		seen |= flag
		places[letter] = rgPatternSpan{Start: at, End: at + 1}
		negated = negated || !enable
		switch letter {
		case 'i':
			self.flags.foldCase = enable
		case 'm':
			self.flags.multiLine = enable
		case 's':
			self.flags.dotAll = enable
		case 'U':
			self.flags.ungreedy = enable
		case 'u':
			self.flags.unicode = enable
		case 'x':
			self.flags.extended = enable
		case 'R':
			self.flags.crlf = enable
		}
	}
	return false, self.failure(rgPatternSyntaxError, start, "unclosed group")
}

// Reads any quantifiers of an atom, including a lazy suffix on each.
func (self *rgPatternParser) repetition(node *syntax.Regexp, depth int) (*syntax.Regexp, error) {
	for {
		self.skipSpace()
		if self.pos == len(self.text) {
			return node, nil
		}
		start := self.pos
		var op syntax.Op
		var low, high int
		switch self.text[self.pos] {
		case '*':
			op = syntax.OpStar
		case '+':
			op = syntax.OpPlus
		case '?':
			op = syntax.OpQuest
		case '{':
			op = syntax.OpRepeat
		default:
			return node, nil
		}
		if err := self.step(depth); err != nil {
			return nil, err
		}
		self.pos++
		if op == syntax.OpRepeat {
			var err error
			low, high, err = self.repeatBounds(start)
			if err != nil {
				return nil, err
			}
		}
		self.skipSpace()
		lazy := self.flags.ungreedy
		if self.pos < len(self.text) && self.text[self.pos] == '?' {
			lazy = !lazy
			self.pos++
		}
		var flags syntax.Flags
		if lazy {
			flags = syntax.NonGreedy
		}
		node = &syntax.Regexp{Op: op, Flags: flags, Min: low, Max: high, Sub: []*syntax.Regexp{node}}
		// Nested quantifiers grow the Go simplifier's recursion depth even without groups.
		depth++
	}
}

// Reads either an exact, closed range, or open-ended repeat and checks numeric overflow.
func (self *rgPatternParser) repeatBounds(start int) (int, int, error) {
	readCount := func() (int, bool, error) {
		self.skipSpace()
		begin := self.pos
		for self.pos < len(self.text) && '0' <= self.text[self.pos] && self.text[self.pos] <= '9' {
			self.pos++
		}
		if begin == self.pos {
			return 0, false, nil
		}
		count, err := strconv.ParseUint(self.text[begin:self.pos], 10, 32)
		if err != nil {
			return 0, false, self.syntaxFailure(rgPatternSpan{Start: begin, End: self.pos}, nil, "decimal literal invalid")
		}
		if count > uint64(self.build.settings.MaxInstructionCount) {
			return 0, false, self.failure(rgPatternLimitError, begin, "compiled regex exceeds the instruction limit")
		}
		return int(count), true, nil
	}
	const missing = "repetition quantifier expects a valid decimal"
	low, ok, err := readCount()
	if err != nil {
		return 0, 0, err
	}
	if !ok {
		return 0, 0, self.syntaxFailure(rgPatternSpan{Start: self.pos, End: self.pos}, nil, missing)
	}
	high := low
	self.skipSpace()
	if self.pos < len(self.text) && self.text[self.pos] == ',' {
		self.pos++
		high, ok, err = readCount()
		if err != nil {
			return 0, 0, err
		}
		if !ok {
			if self.pos < len(self.text) && self.text[self.pos] != '}' {
				return 0, 0, self.syntaxFailure(rgPatternSpan{Start: self.pos, End: self.pos}, nil, missing)
			}
			high = -1
		}
	}
	self.skipSpace()
	if self.pos == len(self.text) || self.text[self.pos] != '}' {
		return 0, 0, self.syntaxFailure(rgPatternSpan{Start: start, End: self.pos}, nil, "unclosed counted repetition")
	}
	self.pos++
	if high >= 0 && high < low {
		return 0, 0, self.syntaxFailure(rgPatternSpan{Start: start, End: self.pos}, nil,
			"invalid repetition count range, the start must be <= the end")
	}
	return low, high, nil
}

// A canonical interval is inclusive at both ends. Scalar classes omit surrogates.
type rgRuneRange struct {
	lo rune
	hi rune
}

// The active universe of a character class.
func (self *rgPatternParser) domain() []rgRuneRange {
	if !self.flags.unicode {
		return []rgRuneRange{{lo: 0, hi: 0xff}}
	}
	return []rgRuneRange{{lo: 0, hi: 0xd7ff}, {lo: 0xe000, hi: unicode.MaxRune}}
}

// Sorts and coalesces a range set owned by the caller.
func rgNormalizeRanges(ranges []rgRuneRange) []rgRuneRange {
	slices.SortFunc(ranges, func(a, b rgRuneRange) int {
		return int(a.lo - b.lo)
	})
	size := 0
	for _, bounds := range ranges {
		if size != 0 && bounds.lo <= ranges[size-1].hi+1 {
			ranges[size-1].hi = max(ranges[size-1].hi, bounds.hi)
		} else {
			ranges[size] = bounds
			size++
		}
	}
	return ranges[:size]
}

// Keeps the overlap of two canonical range sets.
func rgIntersectRanges(left, right []rgRuneRange) []rgRuneRange {
	var result []rgRuneRange
	for len(left) != 0 && len(right) != 0 {
		a, b := left[0], right[0]
		lo, hi := max(a.lo, b.lo), min(a.hi, b.hi)
		if lo <= hi {
			result = append(result, rgRuneRange{lo: lo, hi: hi})
		}
		if a.hi <= b.hi {
			left = left[1:]
		} else {
			right = right[1:]
		}
	}
	return result
}

// Removes the right set from the left set.
func rgSubtractRanges(left, right []rgRuneRange) []rgRuneRange {
	if len(right) == 0 {
		return left
	}
	var result []rgRuneRange
	for _, a := range left {
		lo := a.lo
		for len(right) != 0 && right[0].hi < lo {
			right = right[1:]
		}
		for _, b := range right {
			if a.hi < b.lo {
				break
			}
			if lo < b.lo {
				result = append(result, rgRuneRange{lo: lo, hi: b.lo - 1})
			}
			lo = max(lo, b.hi+1)
			if a.hi < lo {
				break
			}
		}
		if lo <= a.hi {
			result = append(result, rgRuneRange{lo: lo, hi: a.hi})
		}
	}
	return result
}

// Whether a value is in a canonical range set.
func rgRangesContain(ranges []rgRuneRange, value rune) bool {
	left, right := 0, len(ranges)
	for left < right {
		middle := left + (right-left)/2
		bounds := ranges[middle]
		switch {
		case value < bounds.lo:
			right = middle
		case bounds.hi < value:
			left = middle + 1
		default:
			return true
		}
	}
	return false
}

// Converts a Go Unicode table into canonical intervals, expanding strided rows.
func rgRangesOfTable(table *unicode.RangeTable) []rgRuneRange {
	var result []rgRuneRange
	add := func(lo, hi, stride rune) {
		if stride == 1 {
			result = append(result, rgRuneRange{lo: lo, hi: hi})
			return
		}
		for value := lo; value <= hi; value += stride {
			result = append(result, rgRuneRange{lo: value, hi: value})
		}
	}
	for _, bounds := range table.R16 {
		add(rune(bounds.Lo), rune(bounds.Hi), rune(bounds.Stride))
	}
	for _, bounds := range table.R32 {
		add(rune(bounds.Lo), rune(bounds.Hi), rune(bounds.Stride))
	}
	return result
}

// The derived UCD Alphabetic property.
func rgUnicodeIsAlphabetic(r rune) bool {
	return unicode.IsLetter(r) || unicode.Is(unicode.Nl, r) || unicode.Is(unicode.Other_Alphabetic, r)
}

// The Unicode Perl word class includes letters, marks, decimal numbers,
// connector punctuation, and the two join controls.
func rgUnicodeIsWord(r rune) bool {
	return rgUnicodeIsAlphabetic(r) || unicode.IsMark(r) || unicode.Is(unicode.Nd, r) || unicode.Is(unicode.Pc, r) || unicode.Is(unicode.Join_Control, r)
}

// The same word class expressed as intervals for consuming instructions.
var rgUnicodeWordRanges = sync.OnceValue(func() []rgRuneRange {
	var ranges []rgRuneRange
	for _, table := range []*unicode.RangeTable{
		unicode.L, unicode.Nl, unicode.Other_Alphabetic, unicode.M, unicode.Nd, unicode.Pc, unicode.Join_Control,
	} {
		ranges = append(ranges, rgRangesOfTable(table)...)
	}
	return rgNormalizeRanges(ranges)
})

// Simple-fold groups with at least two runes. Each cycle begins at its least rune.
var rgPatternFoldGroups = sync.OnceValue(func() [][]rune {
	var groups [][]rune
	for r := rune(0); r <= unicode.MaxRune; r++ {
		next := unicode.SimpleFold(r)
		if next <= r {
			continue
		}
		group := []rune{r}
		for next > r {
			group = append(group, next)
			next = unicode.SimpleFold(next)
		}
		if next == r {
			groups = append(groups, group)
		}
	}
	return groups
})

// Keeps cumulative interval work bounded when an expression reuses large classes.
func (self *rgPatternParser) chargeRanges(count int) error {
	if count > self.build.settings.MaxRangeWorkCount-self.build.rangeWorkCount {
		return self.failure(rgPatternLimitError, self.pos, "regex exceeds the character class work limit")
	}
	self.build.rangeWorkCount += count
	return nil
}

// Applies case folding to a positive operand before complement or binary set operations.
func (self *rgPatternParser) foldRanges(ranges []rgRuneRange) ([]rgRuneRange, error) {
	if err := self.chargeRanges(len(ranges)); err != nil {
		return nil, err
	}
	if !self.flags.foldCase || len(ranges) == 0 {
		return ranges, nil
	}
	if !self.flags.unicode {
		var folded []rgRuneRange
		for upper := rune('A'); upper <= 'Z'; upper++ {
			lower := upper + ('a' - 'A')
			if rgRangesContain(ranges, upper) || rgRangesContain(ranges, lower) {
				folded = append(folded, rgRuneRange{lo: upper, hi: upper}, rgRuneRange{lo: lower, hi: lower})
			}
		}
		return rgNormalizeRanges(append(folded, ranges...)), nil
	}
	if len(ranges) == 1 && ranges[0].lo == ranges[0].hi {
		start := ranges[0].lo
		folded := slices.Clone(ranges)
		for r := unicode.SimpleFold(start); r != start; r = unicode.SimpleFold(r) {
			folded = append(folded, rgRuneRange{lo: r, hi: r})
		}
		return rgNormalizeRanges(folded), nil
	}
	groups := rgPatternFoldGroups()
	if err := self.chargeRanges(len(groups)); err != nil {
		return nil, err
	}
	var folded []rgRuneRange
	for _, group := range groups {
		for _, r := range group {
			if !rgRangesContain(ranges, r) {
				continue
			}
			for _, member := range group {
				folded = append(folded, rgRuneRange{lo: member, hi: member})
			}
			break
		}
	}
	if err := self.chargeRanges(len(folded)); err != nil {
		return nil, err
	}
	return rgNormalizeRanges(append(folded, ranges...)), nil
}

// Lowers scalar ranges to Go's class representation and byte classes to private annotations.
func (self *rgPatternParser) classNode(ranges []rgRuneRange) *syntax.Regexp {
	if lf, nul := rgRangesContain(ranges, '\n'), rgRangesContain(ranges, 0); self.nullData && lf != nul {
		had, has := '\n', rune(0)
		if nul {
			had, has = has, had
		}
		ranges = rgNormalizeRanges(append(rgSubtractRanges(ranges, []rgRuneRange{{lo: had, hi: had}}), rgRuneRange{lo: has, hi: has}))
	}
	return self.classNodeOf(ranges)
}

// The same for ranges that already have NUL and LF in their places.
func (self *rgPatternParser) classNodeOf(ranges []rgRuneRange) *syntax.Regexp {
	if !self.allowLf {
		ranges = rgSubtractRanges(ranges, []rgRuneRange{{lo: '\n', hi: '\n'}})
		if self.crlf {
			ranges = rgSubtractRanges(ranges, []rgRuneRange{{lo: '\r', hi: '\r'}})
		}
	}
	if len(ranges) == 0 {
		return &syntax.Regexp{Op: syntax.OpNoMatch}
	}
	if !self.flags.unicode && slices.ContainsFunc(ranges, func(bounds rgRuneRange) bool { return unicode.MaxASCII < bounds.hi }) {
		// an ASCII byte is its character in either mode, and a class of characters tells an index what a match holds
		return self.build.annotate(rgPatternAnnotation{byteClass: ranges})
	}
	runes := make([]rune, 0, 2*len(ranges))
	for _, bounds := range ranges {
		runes = append(runes, bounds.lo, bounds.hi)
	}
	return &syntax.Regexp{Op: syntax.OpCharClass, Rune: runes}
}

// A class operand or an escaped literal/assertion before contextual validation.
type rgPatternAtomValue struct {
	ranges    []rgRuneRange
	literal   rune
	isLiteral bool
	assertion rgPatternAssertion
}

// Parses the Rust class operator precedence. Ranges bind first, then union,
// then the three binary operators left to right, and finally leading negation.
func (self *rgPatternParser) characterClass(start int, depth int) ([]rgRuneRange, error) {
	if err := self.step(depth); err != nil {
		return nil, err
	}
	self.skipSpace()
	negate := self.pos < len(self.text) && self.text[self.pos] == '^'
	if negate {
		self.pos++
	}
	left, err := self.classUnion(depth, true)
	if err != nil {
		return nil, err
	}
	for self.pos < len(self.text) && self.text[self.pos] != ']' {
		operator := self.classOperator()
		if operator == "" {
			return nil, self.failure(rgPatternSyntaxError, self.pos, "invalid character class operator")
		}
		if err := self.step(depth); err != nil {
			return nil, err
		}
		self.pos += len(operator)
		right, err := self.classUnion(depth, false)
		if err != nil {
			return nil, err
		}
		if err := self.chargeRanges(len(left) + len(right)); err != nil {
			return nil, err
		}
		switch operator {
		case "&&":
			left = rgIntersectRanges(left, right)
		case "--":
			left = rgSubtractRanges(left, right)
		case "~~":
			left = rgNormalizeRanges(append(rgSubtractRanges(left, right), rgSubtractRanges(right, left)...))
		}
	}
	if self.pos == len(self.text) || self.text[self.pos] != ']' {
		return nil, self.unclosedClass(start)
	}
	self.pos++
	if negate {
		left = rgSubtractRanges(self.domain(), left)
	}
	return left, nil
}

// An unclosed class points to its opening, including an initial negation,
// leading hyphens or an initial closing bracket consumed as a literal.
func (self *rgPatternParser) unclosedClass(start int) *rgPatternError {
	opening := rgPatternParser{text: self.text, pos: start + 1, flags: self.flags}
	opening.skipSpace()
	if opening.pos < len(opening.text) && opening.text[opening.pos] == '^' {
		opening.pos++
		opening.skipSpace()
	}
	leadingHyphen := false
	for opening.pos < len(opening.text) && opening.text[opening.pos] == '-' {
		leadingHyphen = true
		opening.pos++
		opening.skipSpace()
		if opening.pos == len(opening.text) {
			return self.syntaxFailure(rgPatternSpan{Start: start, End: start}, nil, "unclosed character class")
		}
	}
	if !leadingHyphen && opening.pos < len(opening.text) && opening.text[opening.pos] == ']' {
		opening.pos++
		opening.skipSpace()
	}
	return self.syntaxFailure(rgPatternSpan{Start: start, End: opening.pos}, nil, "unclosed character class")
}

// A binary operator between two union operands.
func (self *rgPatternParser) classOperator() string {
	if len(self.text)-self.pos < 2 {
		return ""
	}
	operator := self.text[self.pos : self.pos+2]
	switch operator {
	case "&&", "--", "~~":
		return operator
	default:
		return ""
	}
}

// Reads contiguous class atoms and ranges. In its first position a class
// may take a literal closing bracket, including after a leading negation.
func (self *rgPatternParser) classUnion(depth int, leadingCloseIsLiteral bool) ([]rgRuneRange, error) {
	var ranges []rgRuneRange
	var hasOperand bool
	if self.skipSpace(); leadingCloseIsLiteral {
		// each hyphen that opens a class is a literal
		for self.pos < len(self.text) && self.text[self.pos] == '-' {
			ranges, hasOperand = append(ranges, rgRuneRange{lo: '-', hi: '-'}), true
			self.pos++
			self.skipSpace()
		}
	}
	for {
		self.skipSpace()
		atClose := self.pos < len(self.text) && self.text[self.pos] == ']'
		if self.pos == len(self.text) || atClose && (!leadingCloseIsLiteral || hasOperand) || self.classOperator() != "" {
			// a side of an operator may be empty
			return rgNormalizeRanges(ranges), nil
		}
		lowerStart := self.pos
		nested := self.text[lowerStart] == '['
		item, err := self.classAtom(depth)
		if err != nil {
			return nil, err
		}
		lowerEnd := self.pos
		hasOperand = true
		self.skipSpace()
		// after a class in the class a hyphen begins no range
		if !nested && self.pos+1 < len(self.text) && self.text[self.pos] == '-' && self.classOperator() == "" {
			dash := self.pos
			self.pos++
			self.skipSpace()
			if self.pos == len(self.text) || self.text[self.pos] == ']' {
				self.pos = dash
			} else {
				upperStart := self.pos
				var upper rgPatternAtomValue
				if self.text[upperStart] == '[' {
					// no class begins here
					self.pos++
					upper, err = self.classLiteral(upperStart, '[')
				} else {
					upper, err = self.classAtom(depth)
				}
				if err != nil {
					return nil, err
				}
				const notLiteral = "invalid range boundary, must be a literal"
				switch {
				case !item.isLiteral:
					return nil, self.syntaxFailure(rgPatternSpan{Start: lowerStart, End: lowerEnd}, nil, notLiteral)
				case !upper.isLiteral:
					return nil, self.syntaxFailure(rgPatternSpan{Start: upperStart, End: self.pos}, nil, notLiteral)
				case upper.literal < item.literal:
					return nil, self.syntaxFailure(rgPatternSpan{Start: lowerStart, End: self.pos}, nil,
						"invalid character class range, the start must be <= the end")
				}
				item.ranges, err = self.foldRanges(rgIntersectRanges(self.domain(), []rgRuneRange{{lo: item.literal, hi: upper.literal}}))
				if err != nil {
					return nil, err
				}
				item.isLiteral = false
			}
		}
		if item.isLiteral {
			item.ranges, err = self.foldRanges([]rgRuneRange{{lo: item.literal, hi: item.literal}})
			if err != nil {
				return nil, err
			}
		}
		if err := self.chargeRanges(len(item.ranges)); err != nil {
			return nil, err
		}
		ranges = append(ranges, item.ranges...)
	}
}

// Reads a nested class, POSIX class, escape or raw class literal.
func (self *rgPatternParser) classAtom(depth int) (rgPatternAtomValue, error) {
	if err := self.step(depth); err != nil {
		return rgPatternAtomValue{}, err
	}
	start := self.pos
	r, width := utf8.DecodeRuneInString(self.text[start:])
	self.pos += width
	switch r {
	case '\\':
		value, err := self.escape(start, true)
		if err != nil {
			return rgPatternAtomValue{}, err
		}
		if value.isLiteral {
			return self.classLiteral(start, value.literal)
		}
		return value, nil
	case '[':
		if self.pos < len(self.text) && self.text[self.pos] == ':' {
			if ranges, named, err := self.posixClass(); named {
				return rgPatternAtomValue{ranges: ranges}, err
			}
		}
		ranges, err := self.characterClass(start, depth+1)
		return rgPatternAtomValue{ranges: ranges}, err
	default:
		return self.classLiteral(start, r)
	}
}

// Checks that a literal is representable in the current class alphabet.
func (self *rgPatternParser) classLiteral(start int, r rune) (rgPatternAtomValue, error) {
	if !self.flags.unicode && r > 0x7f {
		return rgPatternAtomValue{}, self.failure(rgPatternUnsupportedByte, start, fmt.Sprintf("non-ASCII byte class operand %q", self.text[start:self.pos]))
	}
	self.recordLiteral(r)
	return rgPatternAtomValue{literal: r, isLiteral: true}, nil
}

// Reads the ASCII/POSIX class names carried inside bracket expressions; false, with nothing read, where none stands
// here, so that the bracket opens a class of its own.
func (self *rgPatternParser) posixClass() ([]rgRuneRange, bool, error) {
	end := strings.Index(self.text[self.pos+1:], ":]")
	if end < 0 {
		return nil, false, nil
	}
	name := self.text[self.pos+1 : self.pos+1+end]
	name, negate := strings.CutPrefix(name, "^")
	alpha := []rgRuneRange{{lo: 'A', hi: 'Z'}, {lo: 'a', hi: 'z'}}
	digits := []rgRuneRange{{lo: '0', hi: '9'}}
	var ranges []rgRuneRange
	switch name {
	case "alnum":
		ranges = append(digits, alpha...)
	case "alpha":
		ranges = alpha
	case "ascii":
		ranges = []rgRuneRange{{lo: 0, hi: 0x7f}}
	case "blank":
		ranges = []rgRuneRange{{lo: '\t', hi: '\t'}, {lo: ' ', hi: ' '}}
	case "cntrl":
		ranges = []rgRuneRange{{lo: 0, hi: 0x1f}, {lo: 0x7f, hi: 0x7f}}
	case "digit":
		ranges = digits
	case "graph":
		ranges = []rgRuneRange{{lo: '!', hi: '~'}}
	case "lower":
		ranges = alpha[1:]
	case "print":
		ranges = []rgRuneRange{{lo: ' ', hi: '~'}}
	case "punct":
		ranges = []rgRuneRange{{lo: '!', hi: '/'}, {lo: ':', hi: '@'}, {lo: '[', hi: 0x60}, {lo: '{', hi: '~'}}
	case "space":
		ranges = []rgRuneRange{{lo: '\t', hi: '\r'}, {lo: ' ', hi: ' '}}
	case "upper":
		ranges = alpha[:1]
	case "word":
		ranges = []rgRuneRange{{lo: '0', hi: '9'}, {lo: 'A', hi: 'Z'}, {lo: '_', hi: '_'}, {lo: 'a', hi: 'z'}}
	case "xdigit":
		ranges = []rgRuneRange{{lo: '0', hi: '9'}, {lo: 'A', hi: 'F'}, {lo: 'a', hi: 'f'}}
	default:
		return nil, false, nil
	}
	self.pos += len(":") + end + len(":]")
	ranges, err := self.foldRanges(ranges)
	if err == nil && negate {
		ranges = rgSubtractRanges(self.domain(), ranges)
	}
	return ranges, true, err
}

// Reads Unicode/ASCII shorthand classes and cases their positive operands before negation.
func (self *rgPatternParser) shorthand(code rune) ([]rgRuneRange, error) {
	var ranges []rgRuneRange
	switch unicode.ToLower(code) {
	case 'd':
		if self.flags.unicode {
			ranges = self.tableRanges("category:Nd", unicode.Nd)
		} else {
			ranges = []rgRuneRange{{lo: '0', hi: '9'}}
		}
	case 's':
		if self.flags.unicode {
			ranges = self.tableRanges("property:White_Space", unicode.White_Space)
		} else {
			ranges = []rgRuneRange{{lo: '\t', hi: '\r'}, {lo: ' ', hi: ' '}}
		}
	case 'w':
		if self.flags.unicode {
			ranges = rgUnicodeWordRanges()
		} else {
			ranges = []rgRuneRange{{lo: '0', hi: '9'}, {lo: 'A', hi: 'Z'}, {lo: '_', hi: '_'}, {lo: 'a', hi: 'z'}}
		}
	}
	ranges, err := self.foldRanges(ranges)
	if err == nil && unicode.IsUpper(code) {
		ranges = rgSubtractRanges(self.domain(), ranges)
	}
	return ranges, err
}

// Reuses the already enumerated ranges for this compile. No user-provided table is installed.
func (self *rgPatternParser) tableRanges(key string, table *unicode.RangeTable) []rgRuneRange {
	if ranges, ok := self.build.properties[key]; ok {
		return ranges
	}
	ranges := rgRangesOfTable(table)
	self.build.properties[key] = ranges
	return ranges
}

// Reads a Rust escape without passing extensions through Go's regex parser.
func (self *rgPatternParser) escape(start int, inClass bool) (rgPatternAtomValue, error) {
	if self.pos == len(self.text) {
		return rgPatternAtomValue{}, self.syntaxFailure(rgPatternSpan{Start: start, End: self.pos}, nil,
			"incomplete escape sequence, reached end of pattern prematurely")
	}
	letter, width := utf8.DecodeRuneInString(self.text[self.pos:])
	self.pos += width
	switch letter {
	case 'd', 'D', 's', 'S', 'w', 'W':
		ranges, err := self.shorthand(letter)
		return rgPatternAtomValue{ranges: ranges}, err
	case 'p', 'P':
		ranges, err := self.propertyEscape(start, letter == 'P')
		return rgPatternAtomValue{ranges: ranges}, err
	case 'A', 'z', 'b', 'B', '<', '>':
		if inClass {
			return rgPatternAtomValue{}, self.syntaxFailure(rgPatternSpan{Start: start, End: self.pos}, nil,
				"invalid escape sequence found in character class")
		}
		assertion, err := self.escapeAssertion(start, letter)
		return rgPatternAtomValue{assertion: assertion}, err
	case 'x', 'u', 'U':
		value, err := self.hexEscape(start, letter)
		return rgPatternAtomValue{literal: value, isLiteral: true}, err
	case 'a':
		letter = '\a'
	case 'f':
		letter = '\f'
	case 't':
		letter = '\t'
	case 'n':
		letter = '\n'
	case 'r':
		letter = '\r'
	case 'v':
		letter = '\v'
	default:
		if '0' <= letter && letter <= '9' {
			return rgPatternAtomValue{}, self.syntaxFailure(rgPatternSpan{Start: start, End: self.pos}, nil,
				"backreferences are not supported")
		}
		asciiPunctuation := 0x21 <= letter && letter <= 0x7e && !unicode.IsLetter(letter)
		if !asciiPunctuation && !unicode.IsSpace(letter) {
			return rgPatternAtomValue{}, self.syntaxFailure(rgPatternSpan{Start: start, End: self.pos}, nil,
				"unrecognized escape sequence")
		}
	}
	return rgPatternAtomValue{literal: letter, isLiteral: true}, nil
}

// Reads the boundary and anchor escapes, including Rust's directional and half boundaries.
func (self *rgPatternParser) escapeAssertion(start int, letter rune) (rgPatternAssertion, error) {
	var kind rgPatternAssertion
	switch letter {
	case 'A':
		return rgAssertBeginText, nil
	case 'z':
		return rgAssertEndText, nil
	case 'B':
		kind = rgAssertNotWordUnicode
	case '<':
		kind = rgAssertWordStartUnicode
	case '>':
		kind = rgAssertWordEndUnicode
	case 'b':
		kind = rgAssertWordUnicode
		if self.pos+1 < len(self.text) && self.text[self.pos] == '{' &&
			'a' <= self.text[self.pos+1] && self.text[self.pos+1] <= 'z' {
			end := 1
			for self.pos+end < len(self.text) && ('a' <= self.text[self.pos+end] && self.text[self.pos+end] <= 'z' ||
				'A' <= self.text[self.pos+end] && self.text[self.pos+end] <= 'Z' || self.text[self.pos+end] == '-') {
				end++
			}
			if self.pos+end == len(self.text) || self.text[self.pos+end] != '}' {
				return rgAssertNone, self.syntaxFailure(rgPatternSpan{Start: self.pos, End: self.pos + end}, nil,
					"special word boundary assertion is either unclosed or contains an invalid character")
			}
			switch self.text[self.pos+1 : self.pos+end] {
			case "start":
				kind = rgAssertWordStartUnicode
			case "end":
				kind = rgAssertWordEndUnicode
			case "start-half":
				kind = rgAssertWordStartHalfUnicode
			case "end-half":
				kind = rgAssertWordEndHalfUnicode
			default:
				return rgAssertNone, self.syntaxFailure(rgPatternSpan{Start: self.pos + 1, End: self.pos + end}, nil,
					"unrecognized special word boundary assertion, valid choices are: start, end, start-half or end-half")
			}
			self.pos += end + 1
		}
	}
	if !self.flags.unicode {
		kind += rgAssertWordAscii - rgAssertWordUnicode
	}
	return kind, nil
}

// Reads fixed-width or braced hexadecimal escapes. Fixed-width x escapes
// name raw bytes in ASCII mode, and braced escapes name Unicode scalars.
func (self *rgPatternParser) hexEscape(start int, letter rune) (rune, error) {
	count := 2
	switch letter {
	case 'u':
		count = 4
	case 'U':
		count = 8
	}
	begin := self.pos
	end := begin
	braced := begin < len(self.text) && self.text[begin] == '{'
	if braced {
		begin++
		end = begin
	}
	for braced || end-begin < count {
		if end == len(self.text) {
			return 0, self.syntaxFailure(rgPatternSpan{Start: end, End: end}, nil,
				"incomplete escape sequence, reached end of pattern prematurely")
		}
		if braced && self.text[end] == '}' {
			break
		}
		if strings.IndexByte("0123456789abcdefABCDEF", self.text[end]) < 0 {
			_, width := utf8.DecodeRuneInString(self.text[end:])
			return 0, self.syntaxFailure(rgPatternSpan{Start: end, End: end + width}, nil, "invalid hexadecimal digit")
		}
		end++
	}
	next := end
	if braced {
		next++
	}
	if begin == end {
		return 0, self.syntaxFailure(rgPatternSpan{Start: begin - 1, End: next}, nil, "hexadecimal literal empty")
	}
	value, err := strconv.ParseUint(self.text[begin:end], 16, 32)
	if err != nil || value > unicode.MaxRune || !utf8.ValidRune(rune(value)) {
		return 0, self.syntaxFailure(rgPatternSpan{Start: begin, End: end}, nil, "hexadecimal literal is not a Unicode scalar value")
	}
	self.pos = next
	if !self.flags.unicode && letter == 'x' && !braced && 0x7f < value {
		return 0, self.failure(rgPatternUnsupportedByte, start, fmt.Sprintf("non-UTF-8 byte escape %q", self.text[start:next]))
	}
	return rune(value), nil
}

// Reads a property operand, respecting verbose mode inside its braces.
func (self *rgPatternParser) propertyEscape(start int, negate bool) ([]rgRuneRange, error) {
	const incomplete = "incomplete escape sequence, reached end of pattern prematurely"
	self.skipSpace()
	if self.pos == len(self.text) {
		return nil, self.syntaxFailure(rgPatternSpan{Start: self.pos, End: self.pos}, nil, incomplete)
	}
	var name strings.Builder
	if self.text[self.pos] == '{' {
		self.pos++
		for {
			self.skipSpace()
			if self.pos == len(self.text) {
				return nil, self.syntaxFailure(rgPatternSpan{Start: self.pos, End: self.pos}, nil, incomplete)
			}
			r, width := utf8.DecodeRuneInString(self.text[self.pos:])
			self.pos += width
			if r == '}' {
				break
			}
			name.WriteRune(r)
		}
	} else {
		r, width := utf8.DecodeRuneInString(self.text[self.pos:])
		if r == '\\' {
			return nil, self.failure(rgPatternSyntaxError, self.pos, "invalid Unicode character class")
		}
		self.pos += width
		name.WriteRune(r)
	}
	if self.translationError != nil {
		return nil, nil
	}
	if !self.flags.unicode {
		self.deferTranslationFailure(start, "Unicode not allowed here")
		return nil, nil
	}
	if unicode.Version != rgUnicodeVersion {
		return nil, self.failure(rgPatternLimitError, start, "named Unicode classes require Unicode "+rgUnicodeVersion+" tables")
	}
	catalog := rgPatternUnicodeCatalog()
	class, reason := catalog.lookup(name.String())
	if reason != "" {
		self.deferTranslationFailure(start, reason)
		return nil, nil
	}
	ranges, err := self.foldRanges(catalog.ranges(self, class))
	if err != nil {
		return nil, err
	}
	if negate != class.inverted {
		ranges = rgSubtractRanges(self.domain(), ranges)
	}
	return ranges, nil
}

// Reuses a derived binary property whose union is defined by the Unicode tables.
func (self *rgPatternParser) unionProperty(key string, tables ...*unicode.RangeTable) []rgRuneRange {
	if ranges, ok := self.build.properties[key]; ok {
		return ranges
	}
	var ranges []rgRuneRange
	for _, table := range tables {
		ranges = append(ranges, rgRangesOfTable(table)...)
	}
	ranges = rgNormalizeRanges(ranges)
	self.build.properties[key] = ranges
	return ranges
}

// Visits ordered matches without materializing a match slice. Empty matches
// abutting a previous match are skipped, and an empty match advances input.
type rgPatternMatches struct {
	machine *rgPatternMachine
	text    []byte
	next    int
	prevEnd int
}

// Reads one match, or finishes when no later nonoverlapping match remains.
func (self *rgPatternMatches) take(ctx context.Context) (rgPatternSpan, bool, error) {
	for self.next <= len(self.text) {
		span, ok, err := self.machine.find(ctx, self.text, self.next)
		if err != nil || !ok {
			return rgPatternSpan{}, false, err
		}
		self.next = span.End
		if span.Start == span.End {
			self.next++
			if span.Start == self.prevEnd {
				continue
			}
		}
		self.prevEnd = span.End
		return span, true, nil
	}
	return rgPatternSpan{}, false, nil
}

// Text coordinates for one physical line, including its LF when present.
type rgPatternLine struct {
	number uint64
	text   rgPatternSpan
}

// Reads the extent of a physical line without trimming CR or creating a
// phantom line after the final terminator.
func rgPatternLineAt(text []byte, start int, number uint64) rgPatternLine {
	end := len(text)
	if lf := bytes.IndexByte(text[start:], '\n'); lf >= 0 {
		end = start + lf + 1
	}
	return rgPatternLine{number: number, text: rgPatternSpan{Start: start, End: end}}
}

// Supplies absolute byte ranges to the caller. Returning false from the
// visitor stops work, so file/result limits can stop without buffering hits.
func (self *rgCompiledPatterns) scan(ctx context.Context, text []byte, visit func(rgPatternHit) bool) error {
	_, err := self.scanWithProgress(ctx, text, visit, nil)
	return err
}

// Reports settled nonselected lines in physical order before proceeding to
// later selections. The optional line visitor can stop the scan like the hit
// visitor. The returned limit reflects the primary search quota.
func (self *rgCompiledPatterns) scanWithProgress(ctx context.Context, text []byte, visitHit func(rgPatternHit) bool, visitNonselectedLine func(rgPatternLine) bool) (limited bool, err error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if self.hasMaxCount && self.maxCount == 0 {
		return true, nil
	}
	if len(text) == 0 {
		return false, nil
	}
	machine := newRgPatternMachine(self.program)
	if self.multiline {
		return self.scanMultiline(ctx, machine, text, visitHit, visitNonselectedLine)
	}
	return self.scanLines(ctx, machine, text, visitHit, visitNonselectedLine)
}

// Runs a line search with one limit unit per selected line.
func (self *rgCompiledPatterns) scanLines(ctx context.Context, machine *rgPatternMachine, text []byte, visitHit func(rgPatternHit) bool, visitNonselectedLine func(rgPatternLine) bool) (limited bool, err error) {
	var count uint64
	for start, number := 0, uint64(1); start < len(text) && !limited; number++ {
		if err := ctx.Err(); err != nil {
			return limited, err
		}
		line := rgPatternLineAt(text, start, number)
		start = line.text.End
		end := line.text.End
		if text[end-1] == '\n' {
			end--
			if self.crlf && line.text.Start < end && text[end-1] == '\r' {
				end--
			}
		}
		matches := rgPatternMatches{machine: machine, text: text[line.text.Start:end], prevEnd: -1}
		span, found, err := matches.take(ctx)
		if err != nil {
			return limited, err
		}
		if trimmed := line.text.End - end; !found && trimmed == len("\r\n") {
			// The reference looks for the line with its CR LF still there, so an empty match between the two selects it.
			// It is none of the line's own matches, which are looked for without them.
			ends := rgPatternMatches{machine: machine, text: text[line.text.Start:line.text.End], next: end - line.text.Start, prevEnd: -1}
			empty, between, err := ends.take(ctx)
			if err != nil {
				return limited, err
			}
			if between = between && empty.Start <= end+1-line.text.Start; between && !self.invertMatch {
				count++
				limited = self.hasMaxCount && count == self.maxCount
				if !visitHit(rgPatternHit{LineNumber: line.number, Text: line.text, StartsSelection: true}) {
					return limited, nil
				}
				continue
			}
			found = between
		}
		if found == self.invertMatch {
			if visitNonselectedLine != nil && !visitNonselectedLine(line) {
				return limited, ctx.Err()
			}
			continue
		}
		count++
		limited = self.hasMaxCount && count == self.maxCount
		hit := rgPatternHit{LineNumber: line.number, Text: line.text, StartsSelection: true}
		if self.invertMatch {
			if !visitHit(hit) {
				return limited, nil
			}
			continue
		}
		hit.HasMatch = true
		for found {
			hit.Match = rgPatternSpan{Start: line.text.Start + span.Start, End: line.text.Start + span.End}
			if !visitHit(hit) {
				return limited, nil
			}
			hit.StartsSelection = false
			span, found, err = matches.take(ctx)
			if err != nil {
				return limited, err
			}
		}
	}
	return limited, ctx.Err()
}

// Restarts each primary lookup on the remaining suffix. Positive searches
// advance by raw matches while inversion skips each matched physical region.
func (self *rgCompiledPatterns) scanMultiline(ctx context.Context, machine *rgPatternMachine, text []byte, visitHit func(rgPatternHit) bool, visitNonselectedLine func(rgPatternLine) bool) (limited bool, err error) {
	searchStart := 0
	lineStart, lineNumber := 0, uint64(1)
	checked := 0
	var previousLine rgPatternLine
	var count uint64

	visitGapLine := visitNonselectedLine
	if self.invertMatch {
		visitGapLine = func(line rgPatternLine) bool {
			return visitHit(rgPatternHit{LineNumber: line.number, Text: line.text, StartsSelection: true})
		}
	}
	// Search only the proved prefix for terminators. A pending final line
	// without LF is settled separately when the search ends.
	visitGap := func(before int) bool {
		for checked < before {
			if ctx.Err() != nil {
				return false
			}
			lf := bytes.IndexByte(text[checked:before], '\n')
			if lf < 0 {
				checked = before
				break
			}
			checked += lf + 1
			line := rgPatternLine{number: lineNumber, text: rgPatternSpan{Start: lineStart, End: checked}}
			if visitGapLine != nil && !visitGapLine(line) {
				return false
			}
			lineStart, lineNumber = checked, lineNumber+1
		}
		return ctx.Err() == nil
	}

	stopped := false
	var visitBefore func(int) bool
	if visitGapLine != nil {
		visitBefore = func(before int) bool {
			stopped = !visitGap(searchStart + before)
			return !stopped
		}
	}
	for searchStart < len(text) && !limited {
		span, found, err := machine.findWithProgress(ctx, text[searchStart:], 0, visitBefore)
		if err != nil || stopped {
			return limited, err
		}
		if !found {
			break
		}
		span.Start += searchStart
		span.End += searchStart
		// Each positive raw match is charged before its lines are selected
		// or excluded, including an empty match abutting a previous one.
		count++
		limited = self.hasMaxCount && count == self.maxCount
		if !visitGap(span.Start) || span.Start == len(text) && text[len(text)-1] == '\n' {
			return limited, ctx.Err()
		}
		first := previousLine
		if lineStart <= span.Start && lineStart < len(text) {
			first = rgPatternLineAt(text, lineStart, lineNumber)
		}
		last := first
		for matchLastByte := max(span.Start, span.End-1); last.text.End <= matchLastByte && last.text.End < len(text); {
			last = rgPatternLineAt(text, last.text.End, last.number+1)
		}
		lineStart, lineNumber, checked = last.text.End, last.number+1, last.text.End

		if self.invertMatch {
			if visitNonselectedLine != nil {
				for start, number := first.text.Start, first.number; start < last.text.End; number++ {
					if ctx.Err() != nil {
						return limited, ctx.Err()
					}
					line := rgPatternLineAt(text[:last.text.End], start, number)
					if !visitNonselectedLine(line) {
						return limited, ctx.Err()
					}
					start = line.text.End
				}
			}
			searchStart = last.text.End
			continue
		}
		if !visitHit(rgPatternHit{
			LineNumber: first.number, Text: rgPatternSpan{Start: first.text.Start, End: last.text.End},
			Match: span, HasMatch: true, StartsSelection: previousLine.text.End <= first.text.Start,
		}) {
			return limited, nil
		}
		previousLine = last
		searchStart = max(span.End, span.Start+1)
	}

	// Inversion selects the whole remaining gap once positive lookups end,
	// including when the raw quota prevents looking for another match.
	if visitGapLine != nil && (!limited || self.invertMatch) && visitGap(len(text)) && lineStart < len(text) {
		visitGapLine(rgPatternLine{number: lineNumber, text: rgPatternSpan{Start: lineStart, End: len(text)}})
	}
	return limited, ctx.Err()
}

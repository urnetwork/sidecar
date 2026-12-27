//go:build !ios_extension

// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in
// third_party/go-regexp/LICENSE. See that directory for upstream provenance.

// Adapts Go regexp's ordered sparse-queue NFA to the bundled rg. Every consuming
// instruction advances one byte, so UTF-8 and scoped ASCII operations share
// the same match ordering on the original input.

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"regexp/syntax"
	"unicode"
	"unicode/utf8"
)

// Empty-width predicates checked against the original input at an instruction.
type rgPatternAssertion uint8

const (
	rgAssertNone rgPatternAssertion = iota
	rgAssertBeginText
	rgAssertEndText
	rgAssertBeginLine
	rgAssertEndLine
	rgAssertBeginCrLf
	rgAssertEndCrLf
	// A line's ends in a text that has NUL and LF in each other's place (rgSwapLineEnds).
	rgAssertBeginSwappedLine
	rgAssertEndSwappedLine

	rgAssertWordUnicode
	rgAssertNotWordUnicode
	rgAssertWordStartUnicode
	rgAssertWordEndUnicode
	rgAssertWordStartHalfUnicode
	rgAssertWordEndHalfUnicode

	rgAssertWordAscii
	rgAssertNotWordAscii
	rgAssertWordStartAscii
	rgAssertWordEndAscii
	rgAssertWordStartHalfAscii
	rgAssertWordEndHalfAscii
)

// One operation in the byte program.
type rgPatternOp uint8

const (
	rgPatternFail rgPatternOp = iota
	rgPatternJump
	rgPatternBranch
	rgPatternAssert
	rgPatternByte
	rgPatternAccept
	// Notes where a capture group begins or ends, in a program made for -r alone.
	rgPatternSave
)

// An inclusive byte range at one position in a consuming instruction.
type rgPatternByteRange struct {
	lo byte
	hi byte
}

// One program instruction. The primary branch retains Go syntax's priority.
type rgPatternInstruction struct {
	op          rgPatternOp
	out         int
	alternative int
	assertion   rgPatternAssertion
	byteRange   rgPatternByteRange
	slot        int
}

// The compiled byte NFA. Zero is the fail instruction.
type rgPatternProgram struct {
	// GNU grep retains the parsed tree for the same safe-run extraction.
	expression   *syntax.Regexp
	instructions []rgPatternInstruction
	start        int
}

// Converts the bounded Go syntax program while retaining branch ordering.
func rgBuildPatternProgram(ctx context.Context, program *syntax.Prog, annotations []rgPatternAnnotation, limit int) (*rgPatternProgram, error) {
	result := &rgPatternProgram{instructions: []rgPatternInstruction{{op: rgPatternFail}}}
	build := &rgPatternProgramBuilder{
		ctx: ctx, program: result, limit: limit, annotations: annotations,
		repeatPrograms: map[*rgPatternRepeat]*syntax.Prog{},
	}
	result.start = build.install(program, -1)
	if build.err != nil {
		return nil, build.err
	}
	return result, nil
}

// Builds the byte program and reuses Go syntax instruction templates for repeated operands.
type rgPatternProgramBuilder struct {
	ctx            context.Context
	program        *rgPatternProgram
	limit          int
	err            error
	annotations    []rgPatternAnnotation
	repeatPrograms map[*rgPatternRepeat]*syntax.Prog
}

// Links a Go syntax fragment into the byte program. Its terminal instruction
// is either the whole-program accept or a jump to the given continuation.
func (self *rgPatternProgramBuilder) install(fragment *syntax.Prog, continuation int) int {
	if self.err != nil {
		return 0
	}
	if err := self.ctx.Err(); err != nil {
		self.err = err
		return 0
	}
	terminal := len(fragment.Inst) - 1
	if terminal < 1 || fragment.Inst[0].Op != syntax.InstFail || fragment.Inst[terminal].Op != syntax.InstMatch {
		self.err = fmt.Errorf("rg: invalid syntax program")
		return 0
	}
	count := terminal
	if continuation >= 0 {
		count--
	}
	if count > self.limit-len(self.program.instructions) {
		self.err = &rgPatternError{Kind: rgPatternLimitError, Reason: "compiled regex exceeds the instruction limit"}
		return 0
	}
	base := len(self.program.instructions) - 1
	self.program.instructions = append(self.program.instructions, make([]rgPatternInstruction, count)...)
	link := func(pc int) int {
		switch {
		case pc == 0:
			return 0
		case continuation >= 0 && pc == terminal:
			return continuation
		default:
			return base + pc
		}
	}
	for relative := 1; relative <= count; relative++ {
		if err := self.ctx.Err(); err != nil {
			self.err = err
			return 0
		}
		instruction := fragment.Inst[relative]
		pc, out := link(relative), link(int(instruction.Out))
		switch instruction.Op {
		case syntax.InstFail:
		case syntax.InstMatch:
			self.program.instructions[pc] = rgPatternInstruction{op: rgPatternAccept}
		case syntax.InstNop:
			self.program.instructions[pc] = rgPatternInstruction{op: rgPatternJump, out: out}
		case syntax.InstAlt, syntax.InstAltMatch:
			self.program.instructions[pc] = rgPatternInstruction{op: rgPatternBranch, out: out, alternative: link(int(instruction.Arg))}
		case syntax.InstCapture:
			index := int(instruction.Arg/2) - 1
			if index < 0 || len(self.annotations) <= index {
				self.err = fmt.Errorf("rg: invalid pattern annotation")
				return 0
			}
			note := self.annotations[index]
			switch {
			case instruction.Arg%2 != 0:
				self.program.instructions[pc] = rgPatternInstruction{op: rgPatternJump, out: out}
			case note.assertion != rgAssertNone:
				self.program.instructions[pc] = rgPatternInstruction{op: rgPatternAssert, out: out, assertion: note.assertion}
			case note.slot != 0:
				self.program.instructions[pc] = rgPatternInstruction{op: rgPatternSave, out: out, slot: note.slot}
			case note.repeat != nil:
				begin := self.repeat(note.repeat, out)
				self.program.instructions[pc] = rgPatternInstruction{op: rgPatternJump, out: begin}
			default:
				self.class(pc, out, note.byteClass, true)
			}
		case syntax.InstEmptyWidth:
			assertion := rgAssertNone
			switch syntax.EmptyOp(instruction.Arg) {
			case syntax.EmptyBeginText:
				assertion = rgAssertBeginText
			case syntax.EmptyEndText:
				assertion = rgAssertEndText
			case syntax.EmptyBeginLine:
				assertion = rgAssertBeginLine
			case syntax.EmptyEndLine:
				assertion = rgAssertEndLine
			}
			if assertion == rgAssertNone {
				self.err = fmt.Errorf("rg: invalid empty-width pattern instruction")
				return 0
			}
			self.program.instructions[pc] = rgPatternInstruction{op: rgPatternAssert, out: out, assertion: assertion}
		case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
			if len(instruction.Rune) == 1 {
				r := instruction.Rune[0]
				if syntax.Flags(instruction.Arg)&syntax.FoldCase == 0 {
					self.scalar(pc, out, r)
				} else {
					ranges := []rgRuneRange{{lo: r, hi: r}}
					for folded := unicode.SimpleFold(r); folded != r; folded = unicode.SimpleFold(folded) {
						ranges = append(ranges, rgRuneRange{lo: folded, hi: folded})
					}
					self.class(pc, out, rgNormalizeRanges(ranges), false)
				}
			} else {
				ranges := make([]rgRuneRange, 0, len(instruction.Rune)/2)
				for index := 0; index+1 < len(instruction.Rune); index += 2 {
					ranges = append(ranges, rgRuneRange{lo: instruction.Rune[index], hi: instruction.Rune[index+1]})
				}
				self.class(pc, out, ranges, false)
			}
		default:
			self.err = fmt.Errorf("rg: invalid pattern instruction")
			return 0
		}
		if self.err != nil {
			return 0
		}
	}
	return link(fragment.Start)
}

// Installs one bounded counted suffix in reverse link order. Skipping any
// optional copy leaves the repeat, preserving greedy and lazy branch priority
// without the recursive optional/concat AST produced by Go's simplifier.
func (self *rgPatternProgramBuilder) repeat(repeat *rgPatternRepeat, out int) int {
	fragment := self.repeatPrograms[repeat]
	if fragment == nil {
		var err error
		fragment, err = syntax.Compile(repeat.operand.Simplify())
		if err != nil {
			self.err = err
			return 0
		}
		self.repeatPrograms[repeat] = fragment
	}
	next := out
	for count := repeat.max; 0 < count; count-- {
		body := self.install(fragment, next)
		if self.err != nil {
			return 0
		}
		switch {
		case count <= repeat.min:
			next = body
		case repeat.nongreedy:
			next = self.append(rgPatternInstruction{op: rgPatternBranch, out: out, alternative: body})
		default:
			next = self.append(rgPatternInstruction{op: rgPatternBranch, out: body, alternative: out})
		}
	}
	return next
}

// Appends one instruction or records a bounded compile failure.
func (self *rgPatternProgramBuilder) append(instruction rgPatternInstruction) int {
	if self.err != nil {
		return 0
	}
	if len(self.program.instructions) == self.limit {
		self.err = &rgPatternError{Kind: rgPatternLimitError, Reason: "compiled regex exceeds the instruction limit"}
		return 0
	}
	pc := len(self.program.instructions)
	self.program.instructions = append(self.program.instructions, instruction)
	return pc
}

// Installs a single Unicode scalar without adding an epsilon branch for ASCII.
func (self *rgPatternProgramBuilder) scalar(pc, out int, r rune) {
	var encoded [utf8.UTFMax]byte
	width := utf8.EncodeRune(encoded[:], r)
	for index := width - 1; index > 0; index-- {
		value := encoded[index]
		out = self.append(rgPatternInstruction{op: rgPatternByte, out: out, byteRange: rgPatternByteRange{lo: value, hi: value}})
	}
	value := encoded[0]
	self.program.instructions[pc] = rgPatternInstruction{op: rgPatternByte, out: out, byteRange: rgPatternByteRange{lo: value, hi: value}}
}

// Installs disjoint byte paths for a scalar or byte interval set.
func (self *rgPatternProgramBuilder) class(pc, out int, ranges []rgRuneRange, rawBytes bool) {
	if len(ranges) == 1 && 0 <= ranges[0].lo && (rawBytes || ranges[0].hi < utf8.RuneSelf) {
		self.program.instructions[pc] = rgPatternInstruction{
			op: rgPatternByte, out: out, byteRange: rgPatternByteRange{lo: byte(ranges[0].lo), hi: byte(ranges[0].hi)},
		}
		return
	}
	start := 0
	emit := func(sequence []rgPatternByteRange) bool {
		if err := self.ctx.Err(); err != nil {
			self.err = err
			return false
		}
		next := out
		for index := len(sequence) - 1; index >= 0; index-- {
			next = self.append(rgPatternInstruction{op: rgPatternByte, out: next, byteRange: sequence[index]})
		}
		if start == 0 {
			start = next
		} else {
			start = self.append(rgPatternInstruction{op: rgPatternBranch, out: start, alternative: next})
		}
		return self.err == nil
	}
	for _, interval := range ranges {
		if rawBytes {
			if !emit([]rgPatternByteRange{{lo: byte(interval.lo), hi: byte(interval.hi)}}) {
				return
			}
		} else if !rgPatternScalarSequences(interval, emit) {
			return
		}
	}
	self.program.instructions[pc] = rgPatternInstruction{op: rgPatternJump, out: start}
}

// Splits a scalar interval at UTF-8 widths and the surrogate gap. Within
// each piece the endpoint encodings delimit exactly the valid byte strings.
func rgPatternScalarSequences(interval rgRuneRange, emit func([]rgPatternByteRange) bool) bool {
	for _, domain := range [...]rgRuneRange{
		{lo: 0, hi: 0x7f}, {lo: 0x80, hi: 0x7ff}, {lo: 0x800, hi: 0xd7ff},
		{lo: 0xe000, hi: 0xffff}, {lo: 0x10000, hi: unicode.MaxRune},
	} {
		lo, hi := max(interval.lo, domain.lo), min(interval.hi, domain.hi)
		if lo > hi {
			continue
		}
		var low, high [utf8.UTFMax]byte
		width := utf8.EncodeRune(low[:], lo)
		utf8.EncodeRune(high[:], hi)
		var sequence [utf8.UTFMax]rgPatternByteRange
		if !rgPatternByteSequences(low, high, sequence, 0, width, emit) {
			return false
		}
	}
	return true
}

// Breaks a lexicographic UTF-8 range into equal prefixes and disjoint suffix intervals.
func rgPatternByteSequences(low, high [utf8.UTFMax]byte, sequence [utf8.UTFMax]rgPatternByteRange, index, width int, emit func([]rgPatternByteRange) bool) bool {
	if index+1 == width {
		sequence[index] = rgPatternByteRange{lo: low[index], hi: high[index]}
		return emit(sequence[:width])
	}
	if low[index] == high[index] {
		sequence[index] = rgPatternByteRange{lo: low[index], hi: high[index]}
		return rgPatternByteSequences(low, high, sequence, index+1, width, emit)
	}

	lowEnd, highStart := low, high
	for suffix := index + 1; suffix < width; suffix++ {
		lowEnd[suffix], highStart[suffix] = 0xbf, 0x80
		sequence[suffix] = rgPatternByteRange{lo: 0x80, hi: 0xbf}
	}
	sequence[index] = rgPatternByteRange{lo: low[index], hi: low[index]}
	if !rgPatternByteSequences(low, lowEnd, sequence, index+1, width, emit) {
		return false
	}
	if low[index]+1 < high[index] {
		sequence[index] = rgPatternByteRange{lo: low[index] + 1, hi: high[index] - 1}
		if !emit(sequence[:width]) {
			return false
		}
	}
	sequence[index] = rgPatternByteRange{lo: high[index], hi: high[index]}
	return rgPatternByteSequences(highStart, high, sequence, index+1, width, emit)
}

// A live thread or a sparse-queue marker for an epsilon instruction.
type rgPatternThread struct {
	pc    int
	start int
}

// The ordered sparse queue gives the first thread at each instruction priority.
type rgPatternQueue struct {
	sparse []int
	dense  []rgPatternThread
}

// Execution scratch. It has no ownership of the input bytes or match results.
type rgPatternMachine struct {
	program *rgPatternProgram
	first   rgPatternQueue
	second  rgPatternQueue
	stack   []rgPatternThread
}

// Allocates work proportional to the bounded program, independent of input length.
func newRgPatternMachine(program *rgPatternProgram) *rgPatternMachine {
	size := len(program.instructions)
	return &rgPatternMachine{
		program: program,
		first:   rgPatternQueue{sparse: make([]int, size), dense: make([]rgPatternThread, 0, size)},
		second:  rgPatternQueue{sparse: make([]int, size), dense: make([]rgPatternThread, 0, size)},
		stack:   make([]rgPatternThread, 0, size),
	}
}

// Follows empty operations in branch order and queues each runnable state once.
func (self *rgPatternMachine) add(queue *rgPatternQueue, offered rgPatternThread, text []byte, pos int) {
	self.stack = append(self.stack[:0], offered)
	for len(self.stack) != 0 {
		last := len(self.stack) - 1
		thread := self.stack[last]
		self.stack = self.stack[:last]
		if thread.pc == 0 {
			continue
		}
		slot := queue.sparse[thread.pc]
		if slot < len(queue.dense) && queue.dense[slot].pc == thread.pc {
			continue
		}
		queue.sparse[thread.pc] = len(queue.dense)
		queue.dense = append(queue.dense, thread)

		instruction := self.program.instructions[thread.pc]
		switch instruction.op {
		case rgPatternJump:
			thread.pc = instruction.out
			self.stack = append(self.stack, thread)
		case rgPatternBranch:
			other := thread
			other.pc = instruction.alternative
			thread.pc = instruction.out
			self.stack = append(self.stack, other, thread)
		case rgPatternAssert:
			if instruction.assertion.matches(text, pos) {
				thread.pc = instruction.out
				self.stack = append(self.stack, thread)
			}
		}
	}
}

// Finds the next leftmost-first match. Like Go regexp, an accepting thread
// discards lower priorities while earlier branches can still extend a match.
// Like ripgrep, a match can start at any byte position. Unicode consuming
// instructions use valid UTF-8 encodings to match complete scalars.
func (self *rgPatternMachine) find(ctx context.Context, text []byte, start int) (rgPatternSpan, bool, error) {
	return self.findWithProgress(ctx, text, start, nil)
}

// At proved line boundaries, optionally report a lower bound on the next
// match start, in the same coordinates as the input.
func (self *rgPatternMachine) findWithProgress(ctx context.Context, text []byte, start int, visitBefore func(int) bool) (rgPatternSpan, bool, error) {
	run, next := &self.first, &self.second
	run.dense, next.dense = run.dense[:0], next.dense[:0]
	var result rgPatternSpan
	found := false
	proved := start
	for pos := start; pos <= len(text); pos++ {
		if err := ctx.Err(); err != nil {
			return rgPatternSpan{}, false, err
		}
		if found && len(run.dense) == 0 {
			break
		}
		if !found {
			self.add(run, rgPatternThread{pc: self.program.start, start: pos}, text, pos)
		}

		for _, thread := range run.dense {
			instruction := self.program.instructions[thread.pc]
			if instruction.op == rgPatternAccept {
				result, found = rgPatternSpan{Start: thread.start, End: pos}, true
				break
			}
			if instruction.op == rgPatternByte && pos < len(text) &&
				instruction.byteRange.lo <= text[pos] && text[pos] <= instruction.byteRange.hi {
				thread.pc = instruction.out
				self.add(next, thread, text, pos+1)
			}
		}
		if visitBefore != nil {
			before := min(pos+1, len(text))
			// Queues preserve offer order, so their first thread has
			// the earliest start. A tentative match also holds back
			// progress until it is discarded or delivered.
			if len(next.dense) != 0 {
				before = min(before, next.dense[0].start)
			}
			if found {
				before = min(before, result.Start)
			}
			if proved < before {
				crossedLine := text[before-1] == '\n' ||
					proved+1 < before && bytes.IndexByte(text[proved:before-1], '\n') >= 0
				if crossedLine && !visitBefore(before) {
					return rgPatternSpan{}, false, ctx.Err()
				}
				proved = before
			}
		}
		run.dense = run.dense[:0]
		run, next = next, run
	}
	return result, found, nil
}

// ASCII word classes look at bytes, including positions inside a UTF-8 scalar.
func rgPatternAsciiWord(value byte) bool {
	return 'A' <= value && value <= 'Z' || 'a' <= value && value <= 'z' ||
		'0' <= value && value <= '9' || value == '_'
}

// Checks an anchoring or word predicate at this byte position.
func (self rgPatternAssertion) matches(text []byte, pos int) bool {
	var before, after byte
	hasBefore, hasAfter := pos != 0, pos != len(text)
	if hasBefore {
		before = text[pos-1]
	}
	if hasAfter {
		after = text[pos]
	}
	switch self {
	case rgAssertBeginText:
		return !hasBefore
	case rgAssertEndText:
		return !hasAfter
	case rgAssertBeginLine:
		return !hasBefore || before == '\n'
	case rgAssertEndLine:
		return !hasAfter || after == '\n'
	case rgAssertBeginCrLf:
		return !hasBefore || before == '\n' || before == '\r' && after != '\n'
	case rgAssertEndCrLf:
		return !hasAfter || after == '\r' || after == '\n' && before != '\r'
	case rgAssertBeginSwappedLine:
		return !hasBefore || before == 0
	case rgAssertEndSwappedLine:
		return !hasAfter || after == 0
	}
	beforeValid, afterValid := true, true
	leftWord, rightWord := false, false
	kind := self
	if rgAssertWordAscii <= self {
		kind -= rgAssertWordAscii - rgAssertWordUnicode
		leftWord, rightWord = rgPatternAsciiWord(before), rgPatternAsciiWord(after)
	} else {
		if hasBefore {
			r, width := utf8.DecodeLastRune(text[:pos])
			beforeValid = r != utf8.RuneError || width != 1
			leftWord = beforeValid && rgUnicodeIsWord(r)
		}
		if hasAfter {
			r, width := utf8.DecodeRune(text[pos:])
			afterValid = r != utf8.RuneError || width != 1
			rightWord = afterValid && rgUnicodeIsWord(r)
		}
	}
	switch kind {
	case rgAssertWordUnicode:
		return leftWord != rightWord
	case rgAssertNotWordUnicode:
		return beforeValid && afterValid && leftWord == rightWord
	case rgAssertWordStartUnicode:
		return !leftWord && rightWord
	case rgAssertWordEndUnicode:
		return leftWord && !rightWord
	case rgAssertWordStartHalfUnicode:
		return beforeValid && !leftWord
	case rgAssertWordEndHalfUnicode:
		return afterValid && !rightWord
	default:
		return false
	}
}

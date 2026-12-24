//go:build !ios_extension

// What ripgrep's -r needs of a match: where its capture groups lie, and the replacement with them put in. The search
// itself runs without groups, and only a line about to be printed is matched again here.

package sidecar

import (
	"bytes"
	"context"
	"slices"
	"strconv"
)

// The program that keeps groups, and the text they go into.
type rgPatternReplacement struct {
	program *rgPatternProgram
	// Two slots a group, the whole match's first.
	slotCount int
	names     map[string]int
	text      []byte
}

// Compiles args's patterns again with their groups.
func rgCompileReplacement(ctx context.Context, args *rgArgs, settings rgPatternSettings, foldCase bool) (*rgPatternReplacement, error) {
	build := &rgPatternBuild{ctx: ctx, settings: settings, properties: map[string][]rgRuneRange{}, captures: true}
	build, expression, err := rgLowerPatternsInto(build, args, foldCase)
	if err != nil {
		return nil, err
	}
	program, err := rgCompileLowered(ctx, build, expression, settings)
	if err != nil {
		return nil, err
	}
	text := []byte(*args.Replace)
	if args.NullData {
		text = rgSwapLineEnds(text)
	}
	return &rgPatternReplacement{program: program, slotCount: 2 * (build.captureCount + 1), names: build.captureNames, text: text}, nil
}

// One thread with the groups it has passed, where -1 is a place it has not.
type rgPatternCaptureThread struct {
	pc    int
	slots []int
}

// The groups of the match that begins at start, which the search found there: the same ordered walk as the search's,
// with each thread's places beside it.
func (self *rgPatternReplacement) captures(ctx context.Context, text []byte, start int) ([]int, error) {
	seen := make([]int, len(self.program.instructions))
	var add func(threads []rgPatternCaptureThread, thread rgPatternCaptureThread, pos int) []rgPatternCaptureThread
	add = func(threads []rgPatternCaptureThread, thread rgPatternCaptureThread, pos int) []rgPatternCaptureThread {
		for thread.pc != 0 && seen[thread.pc] != pos+1 {
			seen[thread.pc] = pos + 1
			instruction := self.program.instructions[thread.pc]
			switch instruction.op {
			case rgPatternJump:
				thread.pc = instruction.out
			case rgPatternSave:
				thread.slots = slices.Clone(thread.slots)
				thread.slots[instruction.slot] = pos
				thread.pc = instruction.out
			case rgPatternBranch:
				threads = add(threads, rgPatternCaptureThread{pc: instruction.out, slots: thread.slots}, pos)
				thread.pc = instruction.alternative
			case rgPatternAssert:
				if !instruction.assertion.matches(text, pos) {
					return threads
				}
				thread.pc = instruction.out
			default:
				return append(threads, thread)
			}
		}
		return threads
	}
	slots := slices.Repeat([]int{-1}, self.slotCount)
	slots[0] = start
	run := add(nil, rgPatternCaptureThread{pc: self.program.start, slots: slots}, start)
	var found []int
	for pos := start; pos <= len(text) && len(run) != 0; pos++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		next := []rgPatternCaptureThread{}
		for _, thread := range run {
			instruction := self.program.instructions[thread.pc]
			if instruction.op == rgPatternAccept {
				found = slices.Clone(thread.slots)
				found[1] = pos
				break
			}
			if instruction.op == rgPatternByte && pos < len(text) && instruction.byteRange.lo <= text[pos] && text[pos] <= instruction.byteRange.hi {
				next = add(next, rgPatternCaptureThread{pc: instruction.out, slots: thread.slots}, pos+1)
			}
		}
		run = next
	}
	return found, nil
}

// The replacement of one match, by ripgrep's rules: $1, $name and ${name} are groups, $$ is a dollar, and a group that
// took no part or does not exist is empty.
func (self *rgPatternReplacement) expand(dst []byte, text []byte, slots []int) []byte {
	self.parts(text, slots, func(part []byte) { dst = append(dst, part...) })
	return dst
}

// How long the replacement of one match is, before any of it is made.
func (self *rgPatternReplacement) byteCount(text []byte, slots []int) uint64 {
	count := uint64(0)
	self.parts(text, slots, func(part []byte) { count += uint64(len(part)) })
	return count
}

// Visits the replacement of one match in its parts.
func (self *rgPatternReplacement) parts(text []byte, slots []int, visit func(part []byte)) {
	group := func(number int) {
		if 0 <= number && 2*number+1 < len(slots) && 0 <= slots[2*number] && slots[2*number] <= slots[2*number+1] {
			visit(text[slots[2*number]:slots[2*number+1]])
		}
	}
	rest := self.text
	for {
		at := bytes.IndexByte(rest, '$')
		if at < 0 {
			visit(rest)
			return
		}
		visit(rest[:at])
		rest = rest[at:]
		if 1 < len(rest) && rest[1] == '$' {
			visit(rest[:1])
			rest = rest[2:]
			continue
		}
		begin := 1
		brace := 1 < len(rest) && rest[1] == '{'
		if brace {
			begin = 2
		}
		end := begin
		for end < len(rest) && rgPatternAsciiWord(rest[end]) {
			end++
		}
		if end == begin || brace && (end == len(rest) || rest[end] != '}') {
			visit(rest[:1])
			rest = rest[1:]
			continue
		}
		name := string(rest[begin:end])
		if brace {
			end++
		}
		rest = rest[end:]
		if number, err := strconv.ParseUint(name, 10, 31); err == nil {
			group(int(number))
		} else if number, ok := self.names[name]; ok {
			group(number)
		}
	}
}

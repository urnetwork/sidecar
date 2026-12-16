//go:build !ios_extension

// Selects GNU grep's leftmost-longest spans using the same byte instructions and queues as rg.

package sidecar

import (
	"context"
	"errors"
)

// Finds the next match in one borrowed record, starting at the supplied byte offset. Keep
// the original record so word and line assertions see its real neighbors at every restart.
func (self *rgPatternMachine) findGnuLongest(ctx context.Context, record []byte, start int) (rgPatternSpan, bool, error) {
	return self.findGnuSpan(ctx, record, start, true)
}

// Searches for a printable span without restarting the NFA at each empty acceptance.
func (self *rgPatternMachine) findGnuLongestNonempty(ctx context.Context, record []byte, start int) (rgPatternSpan, bool, error) {
	return self.findGnuSpan(ctx, record, start, false)
}

// Uses the same start order and longest-span rule for both selection and printable spans.
func (self *rgPatternMachine) findGnuSpan(ctx context.Context, record []byte, start int, allowEmpty bool) (rgPatternSpan, bool, error) {
	if err := ctx.Err(); err != nil {
		return rgPatternSpan{}, false, err
	}
	if start < 0 || len(record) < start {
		return rgPatternSpan{}, false, errors.New("grep: match offset outside the record")
	}
	if self.program.start == 0 {
		return rgPatternSpan{}, false, nil
	}

	run, next := &self.first, &self.second
	run.dense, next.dense = run.dense[:0], next.dense[:0]
	var result rgPatternSpan
	found := false
	for pos := start; pos <= len(record); pos++ {
		if err := ctx.Err(); err != nil {
			return rgPatternSpan{}, false, err
		}
		if found && len(run.dense) == 0 {
			break
		}
		if !found {
			self.add(run, rgPatternThread{pc: self.program.start, start: pos}, record, pos)
		}
		// Add preserves start order and an earlier thread dominates a later one
		// at the same instruction. Once a span is found, keep every live branch
		// that can tie or beat its start, including branches after an accept.
		for _, thread := range run.dense {
			if found && result.Start < thread.start {
				break
			}
			instruction := self.program.instructions[thread.pc]
			switch instruction.op {
			case rgPatternAccept:
				if allowEmpty || thread.start < pos {
					result, found = rgPatternSpan{Start: thread.start, End: pos}, true
				}
			case rgPatternByte:
				if pos < len(record) && instruction.byteRange.lo <= record[pos] && record[pos] <= instruction.byteRange.hi {
					thread.pc = instruction.out
					self.add(next, thread, record, pos+1)
				}
			}
		}
		run.dense = run.dense[:0]
		run, next = next, run
	}
	return result, found, nil
}

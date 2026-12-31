//go:build !ios_extension && !sidecar_http

// What is still wrong at a run's end with a file that its prompt wrote, by the file as it is now and by what the run read
// (DESIGN-COMPUTE §36.10). The answers said it of each write (harness_changed.go, harness_source_tables.go), and it was passed
// over there.

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"slices"
	"sync"
	"unicode/utf8"
)

// How many files are looked at.
const harnessFlawFileCount = 20

// The flaws of the files of the network that the prompt wrote, in the order in which the run first changed them: headers that
// are counted as rows; a line that took its neighbour's words in place of its own, which nobody means; and one that was added
// a second time, which they may have meant. No line of a file is in them.
func (self *harnessRunMemory) flawsLeft(ctx context.Context, look *harnessOpenLook, isPlain func(name string) bool) []*harnessEndFact {
	facts := []*harnessEndFact{}
	files, sources := []*harnessRemembered{}, self.tablesRead()
	self.stateLock.Lock()
	for _, file := range self.files {
		if self.written[file.name] && !file.isGone && isEvsPlaceText(file.name) && isPlain(file.name) && len(files) < harnessFlawFileCount {
			held := *file
			files = append(files, &held)
		}
	}
	self.stateLock.Unlock()
	for _, file := range files {
		read := look.read(ctx, file.name)
		if read == nil || !utf8.Valid(read.content) {
			continue
		}
		now := string(read.content)
		if fact := harnessTableFlawLeft(&harnessChange{path: file.name, after: &now, sources: sources}, file); fact != "" {
			facts = append(facts, &harnessEndFact{text: fact, file: file.name})
		}
		if file.before != nil && *file.before != now {
			if first := harnessTwinLeft(file.name, *file.before, now); 0 <= first {
				before, after := harnessTextLines(*file.before), harnessTextLines(now)
				facts = append(facts, &harnessEndFact{isWeighed: len(before) != len(after), file: file.name,
					text: fmt.Sprintf("lines %d and %d of %s are the same now, and weren't before this run", first+1, first+2, file.name)})
			}
		}
	}
	return facts
}

// A line that is an item of a list or a row of a table, by itself.
var harnessItemPattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^\s*(?:(?:[-*+•–]|\d+[.)]|\[[ xX]?\])\s+\S|\|.*\|\s*$)`)
})

// The first line of a list or a table that a change made the same as the one after it, where one of the two stood there before:
// a line that was to go and got its neighbour's words instead, or one that was added a second time. -1 for none. Two alike that
// are both new were asked for as two, and a line of a program may well be the same as the next.
func harnessTwinLeft(name string, before string, now string) int {
	compared := harnessCompare(before, now)
	for _, pair := range compared.pairs {
		first := harnessSameNow([]*harnessChangedPair{pair}, compared.beforeLines, compared.afterLines)
		if first < 0 || !slices.ContainsFunc(compared.beforeLines, func(line []byte) bool {
			return bytes.Equal(bytes.TrimSpace(line), bytes.TrimSpace(compared.afterLines[first]))
		}) {
			continue
		}
		if harnessItemPattern().Match(compared.afterLines[first]) || ToolTableOf(name, []byte(now)) != nil {
			return first
		}
	}
	return -1
}

// A header that is counted as a row of a table, "" for none and for what was so before the run. That a table has no header at
// all is said by the answer alone: some are wanted without one.
func harnessTableFlawLeft(change *harnessChange, file *harnessRemembered) string {
	flaw := change.tableFlaw()
	if flaw == nil || flaw.named < 0 {
		return ""
	}
	if file.before != nil {
		if before := (&harnessChange{path: change.path, after: file.before, sources: change.sources}).tableFlaw(); before != nil && 0 <= before.named {
			return ""
		}
	}
	switch {
	case flaw.isOwn:
		return fmt.Sprintf("line %d of %s is its header once more, counted as a row", flaw.table.Lines[flaw.named], change.path)
	case flaw.isHeadless:
		return fmt.Sprintf("line %d of %s is the header of a file that you read, counted as a row, and it has no header of its own", flaw.table.Lines[flaw.named], change.path)
	}
	return fmt.Sprintf("line %d of %s is the header of a file that you read, counted as a row", flaw.table.Lines[flaw.named], change.path)
}

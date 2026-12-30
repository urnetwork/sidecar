//go:build !ios_extension && !sidecar_http

// What is still wrong at a run's end with a file that its prompt wrote, by the file as it is now and by what the run read
// (DESIGN-COMPUTE §36.10). The answers said it of each write (harness_changed.go, harness_source_tables.go), and it was passed
// over there.

package sidecar

import (
	"context"
	"fmt"
	"unicode/utf8"
)

// How many files are looked at.
const harnessFlawFileCount = 20

// The flaws of the files of the network that the prompt wrote, in the order in which the run first changed them. No line of
// a file is in them.
func (self *harnessRunMemory) flawsLeft(ctx context.Context, look *harnessOpenLook, isPlain func(name string) bool) []string {
	files, sources, facts := []*harnessRemembered{}, self.tablesRead(), []string{}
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
			facts = append(facts, fact)
		}
		if file.before != nil && *file.before != now {
			compared := harnessCompare(*file.before, now)
			if first := harnessSameNow(compared.pairs, compared.beforeLines, compared.afterLines); 0 <= first {
				facts = append(facts, fmt.Sprintf("lines %d and %d of %s are the same now, and weren't before this run", first+1, first+2, file.name))
			}
		}
	}
	return facts
}

// What is wrong with the names of a table's columns, "" for nothing, and for what was so before the run.
func harnessTableFlawLeft(change *harnessChange, file *harnessRemembered) string {
	flaw := change.tableFlaw()
	if flaw == nil || flaw.named < 0 && (!file.isMade || flaw.source == nil) {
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
	case flaw.named < 0:
		return fmt.Sprintf("%s has no header: its line 1 is a row already", change.path)
	case flaw.isHeadless:
		return fmt.Sprintf("line %d of %s is the header of a file that you read, counted as a row, and it has no header of its own", flaw.table.Lines[flaw.named], change.path)
	}
	return fmt.Sprintf("line %d of %s is the header of a file that you read, counted as a row", flaw.table.Lines[flaw.named], change.path)
}

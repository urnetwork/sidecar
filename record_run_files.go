//go:build !ios_extension

// What a run did with files, counted for its Coverage (DESIGN-COMPUTE §39.21; D-FILE-9): its finds, by how the first
// result's name matched and whether a link from history served one, and what the person did with files they opened from
// it. Counts alone, kept in the run's file so that they go on across a restart: never a path, a word of a find or a
// file's text, here or in the entry.
//
// The iOS extension runs no harness and counts nothing: the counts' form is record_run.go's, and the rule a stored entry
// is held to record_body.go's, which every leg reads.
package sidecar

import (
	"context"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// A copy that shares no find with the original; nil for nil.
func (self *RunFileCounts) clone() *RunFileCounts {
	if self == nil {
		return nil
	}
	cloned := *self
	cloned.Finds = slices.Clone(self.Finds)
	return &cloned
}

// Counts one more find.
func (self *RunFileCounts) addFind(tier uint32, linked bool) {
	find := RunFindCount{Tier: tier, Linked: linked, Count: 1}
	at, held := slices.BinarySearchFunc(self.Finds, find, compareRunFindCount)
	if held {
		self.Finds[at].Count++
		return
	}
	self.Finds = slices.Insert(self.Finds, at, find)
}

// The counts as a Coverage entry holds them, nil for none.
func (self *RunFileCounts) Coverage() *protocol.FileCounts {
	if self == nil {
		return nil
	}
	counts := &protocol.FileCounts{Opens: self.Opens, Saves: self.Saves, Merges: self.Merges, Conflicts: self.Conflicts, Drafts: self.Drafts, Exports: self.Exports}
	for _, find := range self.Finds {
		counts.Finds = append(counts.Finds, &protocol.FileFindCount{Tier: find.Tier, Linked: find.Linked, Count: find.Count})
	}
	return counts
}

// The counts a Coverage entry holds, nil for none.
func runFileCountsOf(counts *protocol.FileCounts) *RunFileCounts {
	if counts == nil {
		return nil
	}
	held := &RunFileCounts{Opens: counts.GetOpens(), Saves: counts.GetSaves(), Merges: counts.GetMerges(), Conflicts: counts.GetConflicts(),
		Drafts: counts.GetDrafts(), Exports: counts.GetExports()}
	for _, find := range counts.GetFinds() {
		held.Finds = append(held.Finds, RunFindCount{Tier: find.GetTier(), Linked: find.GetLinked(), Count: find.GetCount()})
	}
	return held
}

// Changes the run's counts.
func (self *RunStore) countFiles(ctx context.Context, runId Id, count func(counts *RunFileCounts)) error {
	return self.update(ctx, runId, func(run *RunFile) {
		if run.Files == nil {
			run.Files = &RunFileCounts{}
		}
		count(run.Files)
	})
}

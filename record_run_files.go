// What a run did with files, counted for its Coverage (DESIGN-COMPUTE §39.21; D-FILE-9): its finds, by how the first
// result's name matched and whether a link from history served one, and what the person did with files they opened from
// it. Counts alone, kept in the run's file so that they go on across a restart: never a path, a word of a find or a
// file's text, here or in the entry.
package sidecar

import (
	"cmp"
	"context"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// The best tier a find's first result can have, its whole path.
const runFindTierMax = 6

// A run's counts, zero for nothing yet.
type RunFileCounts struct {
	// Each tier and linked once, ascending.
	Finds     []RunFindCount `json:"finds,omitempty"`
	Opens     uint64         `json:"opens,omitempty"`
	Saves     uint64         `json:"saves,omitempty"`
	Merges    uint64         `json:"merges,omitempty"`
	Conflicts uint64         `json:"conflicts,omitempty"`
	Drafts    uint64         `json:"drafts,omitempty"`
	Exports   uint64         `json:"exports,omitempty"`
}

// The finds of one tier.
type RunFindCount struct {
	// How the first result's name matched: 6 the whole path, 5 the name, 4 its start, 3 words in it, 2 a part of it, 1
	// the characters in order; 0 a pattern's match, one by history alone, or no result.
	Tier uint32 `json:"tier"`
	// Whether a link from history served one of the results.
	Linked bool   `json:"linked,omitempty"`
	Count  uint64 `json:"count"`
}

// A copy that shares no find with the original; nil for nil.
func (self *RunFileCounts) clone() *RunFileCounts {
	if self == nil {
		return nil
	}
	cloned := *self
	cloned.Finds = slices.Clone(self.Finds)
	return &cloned
}

// Orders by tier, and in one tier the finds that are not linked first.
func compareRunFindCount(a, b RunFindCount) int {
	linked := func(count RunFindCount) int {
		if count.Linked {
			return 1
		}
		return 0
	}
	return cmp.Or(cmp.Compare(a.Tier, b.Tier), cmp.Compare(linked(a), linked(b)))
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

// Whether every find is one the writer counts, each tier and linked once, ascending.
func runFindCountsValid(finds []*protocol.FileFindCount) bool {
	for index, find := range finds {
		if find.GetCount() == 0 || runFindTierMax < find.GetTier() {
			return false
		}
		held := RunFindCount{Tier: find.GetTier(), Linked: find.GetLinked()}
		if 0 < index && 0 <= compareRunFindCount(RunFindCount{Tier: finds[index-1].GetTier(), Linked: finds[index-1].GetLinked()}, held) {
			return false
		}
	}
	return true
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

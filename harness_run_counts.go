//go:build !ios_extension && !sidecar_http

// Counts what a run does, for its views (agents_work_counts.go; DESIGN-COMPUTE.md §34.12, CO-289).
//
//	written    a file of the network that a call saved, one of the workspace that write or edit wrote, and one of a folder
//	           that the person gave: what the record of the run's changes holds (harness_outcome_written.go), noted with it.
//	           A file that was removed isn't written
//	read       a file of the network that evs_read or a script read, one of the workspace that read read, and one of a given
//	           folder. A script that adds to a file reads what is there first
//	open       a file of the network that a running script has open, as the shell itself says
//	/tmp       what a script does there is the script's own, and in neither count
//	calls      each call that a turn announces, whatever becomes of it. The commands of a script are parts of its one call
//	approvals  waiting while a call of the run waits for one; given and refused by the person's decision alone. One that this
//	           device's own check decided, that expired or was taken back is neither
//	tree       a sub-agent's counts are its own, and are in those of every agent above it, also once it closed
//	unknown    a command of a shell that isn't sidecar's may have touched files that nobody saw, whether in a container, on
//	           another computer or by another harness: from then on the run has no count of files
//	git        what git itself puts into a working copy is the repository's, and in no count. The files that a push changed
//	           on the network are written
//	reopened   a run that is opened again goes on from the numbers of its last settled turn. Which files those were isn't
//	           kept, so one that is read once more after that counts once more
//
// It holds sums of names and no name. Safe for concurrent use; a nil one counts nothing.

package sidecar

import (
	"hash/maphash"
	"sync"
)

// What a file's sum is made with, the same for every run of this process, so that an agent and those above it agree.
var harnessRunCountSeed = maphash.MakeSeed()

type harnessRunCounts struct {
	// The counts of the agent that launched this one, nil for none. Set before the run's first call.
	parent *harnessRunCounts

	stateLock sync.Mutex
	// By the sum of each file's place.
	readFiles    map[uint64]bool
	writtenFiles map[uint64]bool
	// How often each open file is open.
	openFiles map[uint64]int
	// Files were touched that nobody can name.
	isHidden  bool
	callCount int64
	// The person's decisions, true for a yes, and how many calls wait for each open approval.
	approvalDecisions map[Id]bool
	approvalWaits     map[string]int
	// The numbers that the run had when it was opened again.
	base AgentWorkCounts
}

func harnessCountedFile(place harnessWrittenChange) uint64 {
	return maphash.Comparable(harnessRunCountSeed, place)
}

// Makes one change to these counts and to those of every agent above.
func (self *harnessRunCounts) each(change func(counts *harnessRunCounts)) {
	for counts := self; counts != nil; counts = counts.parent {
		func() {
			counts.stateLock.Lock()
			defer counts.stateLock.Unlock()
			change(counts)
		}()
	}
}

func (self *harnessRunCounts) read(place harnessWrittenChange) {
	file := harnessCountedFile(place)
	self.each(func(counts *harnessRunCounts) {
		if counts.readFiles == nil {
			counts.readFiles = map[uint64]bool{}
		}
		counts.readFiles[file] = true
	})
}

func (self *harnessRunCounts) wrote(place harnessWrittenChange) {
	file := harnessCountedFile(place)
	self.each(func(counts *harnessRunCounts) {
		if counts.writtenFiles == nil {
			counts.writtenFiles = map[uint64]bool{}
		}
		counts.writtenFiles[file] = true
	})
}

// A script opened a file, or closed it.
func (self *harnessRunCounts) opened(place harnessWrittenChange, isOpen bool) {
	file := harnessCountedFile(place)
	self.each(func(counts *harnessRunCounts) {
		if isOpen {
			if counts.openFiles == nil {
				counts.openFiles = map[uint64]int{}
			}
			counts.openFiles[file] += 1
		} else if count := counts.openFiles[file] - 1; 0 < count {
			counts.openFiles[file] = count
		} else {
			delete(counts.openFiles, file)
		}
	})
}

// Files were touched that nobody can name.
func (self *harnessRunCounts) hide() {
	self.each(func(counts *harnessRunCounts) { counts.isHidden = true })
}

func (self *harnessRunCounts) called() {
	self.each(func(counts *harnessRunCounts) { counts.callCount += 1 })
}

// The person decided an approval.
func (self *harnessRunCounts) decided(approvalId Id, isGiven bool) {
	self.each(func(counts *harnessRunCounts) {
		if counts.approvalDecisions == nil {
			counts.approvalDecisions = map[Id]bool{}
		}
		counts.approvalDecisions[approvalId] = isGiven
	})
}

// A call waits for an approval until the answer is called.
func (self *harnessRunCounts) waits(approvalId string) func() {
	self.each(func(counts *harnessRunCounts) {
		if counts.approvalWaits == nil {
			counts.approvalWaits = map[string]int{}
		}
		counts.approvalWaits[approvalId] += 1
	})
	return sync.OnceFunc(func() {
		self.each(func(counts *harnessRunCounts) {
			if count := counts.approvalWaits[approvalId] - 1; 0 < count {
				counts.approvalWaits[approvalId] = count
			} else {
				delete(counts.approvalWaits, approvalId)
			}
		})
	})
}

// Goes on from the numbers that the run had before it was opened again.
func (self *harnessRunCounts) restore(counts *AgentWorkCounts) {
	if self == nil || !counts.valid() {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.base, self.isHidden = *counts.copy(), self.isHidden || counts.Files == nil
}

// The numbers as they stand, nil from nothing that counts.
func (self *harnessRunCounts) numbers() *AgentWorkCounts {
	if self == nil {
		return nil
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	counts := &AgentWorkCounts{V: AgentWorkCountsVersion, ToolCalls: self.base.ToolCalls + self.callCount, ApprovalsWaiting: int64(len(self.approvalWaits)),
		ApprovalsGiven: self.base.ApprovalsGiven, ApprovalsRefused: self.base.ApprovalsRefused}
	for _, isGiven := range self.approvalDecisions {
		if isGiven {
			counts.ApprovalsGiven += 1
		} else {
			counts.ApprovalsRefused += 1
		}
	}
	if !self.isHidden {
		counts.Files = &AgentWorkFileCounts{Read: int64(len(self.readFiles)), Written: int64(len(self.writtenFiles)), Open: int64(len(self.openFiles))}
		if base := self.base.Files; base != nil {
			counts.Files.Read, counts.Files.Written = counts.Files.Read+base.Read, counts.Files.Written+base.Written
		}
	}
	return counts
}

// The run's counts, nil without a run.
func (self *HarnessRun) runCounts() *harnessRunCounts {
	if self == nil {
		return nil
	}
	return self.counts
}

// The numbers as the journal keeps them: what is open or waits now says nothing of a run that is opened again.
func (self *harnessRunCounts) settled() *AgentWorkCounts {
	counts := self.numbers()
	if counts == nil {
		return nil
	}
	counts.ApprovalsWaiting = 0
	if counts.Files != nil {
		counts.Files.Open = 0
	}
	return counts
}

// The counts of the run that a call is of, nil for a call that no agent made.
func (self *HarnessCall) runCounts() *harnessRunCounts {
	if self == nil || self.agent == nil {
		return nil
	}
	return self.run.runCounts()
}

// A script read a file of the network. A repository's own .git is made for the reader and no file of it.
func (self *HarnessCall) readScripted(params any, result any) {
	read, isRead := params.(*ScriptReadParams)
	reply, isAnswer := result.(*ScriptReadReply)
	if isRead && isAnswer && reply.Refusal == nil && reply.Version != nil && !scriptIsGitPath(read.Path) {
		self.runCounts().read(harnessWrittenChange{place: EvsPlace{RepoId: read.RepoId, Ref: read.Ref, Path: read.Path}})
	}
}

// The tools that hand work to a shell which isn't sidecar's: another computer's, and another harness with its own.
// The container's bash says so itself, once its command started.
var harnessHidesFiles = map[string]bool{"ssh_exec": true, "harness_run": true, "harness_run_steer": true}

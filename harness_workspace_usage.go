//go:build !ios_extension && !sidecar_http && !js

// What a workspace holds against its cap, kept as a running total (DESIGN-THIRD-PASS 53.5's byte count). The file
// tools, the editor and the bundled git's worktrees all write against the one total, so an edit costs no walk of the
// tree and a second writer never works from a count the first has passed.
//
//	count    every regular file beneath the root, walked once before the first write, again after a command that can
//	         write behind the total, and once an hour (HarnessSettings.WorkspaceRecountInterval). What the cap counts
//	         is decided in countUsage alone: a store the worktrees share stands outside the workspace, so it is
//	         written through a file system of its own and is in neither the count nor the total
//	refusal  a write past the cap is refused only on a count just taken, since another program may have freed what the
//	         total still holds
//	exact    a change runs beneath a count's gate, which a count closes, so no count sees half of a write. What a
//	         program writes behind the total passes the cap until the next count
//
// Safe for concurrent use.

package sidecar

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"strings"
	"sync"
	"time"
)

// When something last read the whole tree. The zero value has read none.
type workspaceSurvey struct {
	stateLock sync.Mutex
	known     bool
	at        time.Time
	// How often another read was asked for, so that one under way then does not answer for it.
	forgetCount int
}

// A read of the whole tree under way.
type workspaceSurveyRead struct {
	at          time.Time
	forgetCount int
}

// Whether the tree must be read again by now; a non-positive interval never asks for it by time.
func (self *workspaceSurvey) due(now time.Time, interval time.Duration) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return !self.known || 0 < interval && interval <= now.Sub(self.at)
}

// Begins a read of the whole tree.
func (self *workspaceSurvey) begin(now time.Time) workspaceSurveyRead {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return workspaceSurveyRead{at: now, forgetCount: self.forgetCount}
}

// Records a read that ended, unless another was asked for since it began, which may be for what it had passed.
func (self *workspaceSurvey) taken(read workspaceSurveyRead) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if read.forgetCount == self.forgetCount {
		self.known, self.at = true, read.at
	}
}

// Asks for another before the next use.
func (self *workspaceSurvey) forget() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.known = false
	self.forgetCount += 1
}

// The running total: see the file header.
type workspaceUsage struct {
	// Held shared by a change from before it takes its bytes until they land, and alone by a count. A change never
	// begins another inside it.
	gate   sync.RWMutex
	survey workspaceSurvey

	stateLock     sync.Mutex
	usedByteCount int64
	// How often each file stands open to be written here, by its name in lower case. A count asks these for their size:
	// Windows' listings give the one a file had as it was last closed, none for a new one.
	writtenNameCounts map[string]int
}

// Notes that the file name stands open to be written, until done.
func (self *workspaceUsage) writes(name string) (done func()) {
	name = strings.ToLower(name)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.writtenNameCounts == nil {
		self.writtenNameCounts = map[string]int{}
	}
	self.writtenNameCounts[name] += 1
	return sync.OnceFunc(func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.writtenNameCounts[name] -= 1; self.writtenNameCounts[name] == 0 {
			delete(self.writtenNameCounts, name)
		}
	})
}

// The files that stand open to be written.
func (self *workspaceUsage) written() map[string]int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return maps.Clone(self.writtenNameCounts)
}

// Takes byteCount more where the total stays within capByteCount, answering what it held before.
func (self *workspaceUsage) take(byteCount int64, capByteCount int64) (int64, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.usedByteCount
	if 0 < byteCount && capByteCount < held+byteCount {
		return held, false
	}
	self.usedByteCount = max(0, held+byteCount)
	return held, true
}

// Moves the total by what a change did, whatever the cap.
func (self *workspaceUsage) move(byteCount int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.usedByteCount = max(0, self.usedByteCount+byteCount)
}

// What the total holds.
func (self *workspaceUsage) used() int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.usedByteCount
}

// A count's answer.
func (self *workspaceUsage) set(byteCount int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.usedByteCount = byteCount
}

// What the workspace holds now, counted where a count is due.
func (self *harnessWorkspace) Usage() (int64, error) {
	if err := self.usable(); err != nil {
		return 0, err
	}
	if self.container != nil {
		// the container's shell writes at any time, and its volume holds the limit
		return self.walkUsage()
	}
	if err := self.countUsage(false); err != nil {
		return 0, err
	}
	return self.usage.used(), nil
}

// What the workspace holds, counted now: for a caller that acts on the whole tree next.
func (self *harnessWorkspace) Recount() (int64, error) {
	if err := self.usable(); err != nil {
		return 0, err
	}
	if self.container != nil {
		return self.walkUsage()
	}
	if err := self.countUsage(true); err != nil {
		return 0, err
	}
	return self.usage.used(), nil
}

// Counts the tree where one is due, or whatever stands where again is set, with no change under way.
func (self *harnessWorkspace) countUsage(again bool) error {
	now := clockOrReal(self.clock).Now
	if !again && !self.usage.survey.due(now(), self.recountInterval) {
		return nil
	}
	self.usage.gate.Lock()
	defer self.usage.gate.Unlock()
	// another change may have counted while this one waited
	if !again && !self.usage.survey.due(now(), self.recountInterval) {
		return nil
	}
	read := self.usage.survey.begin(now())
	held, err := self.walkUsage()
	if err != nil {
		return err
	}
	self.usage.set(held)
	self.usage.survey.taken(read)
	return nil
}

// The files the cap counts, walked: every regular file beneath the root, the bundled git's worktrees among them.
func (self *harnessWorkspace) walkUsage() (int64, error) {
	written := self.usage.written()
	total := int64(0)
	err := fs.WalkDir(self.walkFS(), ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			// a file gone since the listing counts nothing
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if entry.Type().IsRegular() {
			info, err := entry.Info()
			if err == nil && 0 < written[strings.ToLower(name)] {
				info, err = self.root.Lstat(harnessWorkspaceHostName(name))
			}
			if err == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total, err
}

// Something may have written behind the total and the names: both read the tree again before their next use.
func (self *harnessWorkspace) wroteBehind() {
	self.usage.survey.forget()
	self.namesSurvey.forget()
}

// Runs one change of the workspace's files, which takes and gives back its bytes through the total, with no count
// under way. A change the cap refuses, having written nothing, is asked once more after a count that found less.
func (self *harnessWorkspace) changeFiles(change func() error) error {
	run := func() error {
		if err := self.usable(); err != nil {
			return err
		}
		if err := self.countUsage(false); err != nil {
			return err
		}
		self.usage.gate.RLock()
		defer self.usage.gate.RUnlock()
		return change()
	}
	err := run()
	if !errors.Is(err, ErrHarnessWorkspaceFull) && !errors.Is(err, ErrGitWorkspaceFull) {
		return err
	}
	held := self.usage.used()
	if countErr := self.countUsage(true); countErr != nil {
		return countErr
	}
	if held <= self.usage.used() {
		return err
	}
	return run()
}

// Replaces a file by byteCount bytes, or makes it, through write: what it grows by is taken first, so a write past
// the cap never begins, and a write that failed part way leaves what it left counted.
func (self *harnessWorkspace) replaceFile(held string, byteCount int64, write func() error) error {
	name := harnessWorkspaceHostName(held)
	size := func() int64 {
		// through a link that stays inside, as the write goes
		if info, err := self.root.Stat(name); err == nil && info.Mode().IsRegular() {
			return info.Size()
		}
		return 0
	}
	return self.changeFiles(func() error {
		before := size()
		grown := max(0, byteCount-before)
		if used, ok := self.usage.take(grown, self.capByteCount); !ok {
			return fmt.Errorf("%w: %d bytes held, %d asked, %d allowed", ErrHarnessWorkspaceFull, used-before, byteCount, self.capByteCount)
		}
		err := write()
		self.usage.move(size() - before - grown)
		return err
	})
}

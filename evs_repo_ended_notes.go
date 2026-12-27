package sidecar

import (
	"slices"
	"sync"
	"time"
)

// How long after a look at an ended repo an answer of evs's alone begins the next.
const evsEndedRepoLookInterval = 10 * time.Minute

// The repos that evs said are gone, and the run that looks at them.
type evsEndedRepos struct {
	stateLock sync.Mutex
	// by id, when each was last looked at, zero for never
	lookTimes map[Id]time.Time
	running   bool
}

// Notes repoId as gone at now, and whether a run is to begin.
func (self *evsEndedRepos) note(repoId Id, now time.Time) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if lookTime, noted := self.lookTimes[repoId]; noted && (lookTime.IsZero() || now.Sub(lookTime) < evsEndedRepoLookInterval) {
		return false
	}
	if self.lookTimes == nil {
		self.lookTimes = map[Id]time.Time{}
	}
	self.lookTimes[repoId] = time.Time{}
	return self.beginLocked()
}

// Whether a run is to begin that looks at every noted repo again.
func (self *evsEndedRepos) wake() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for repoId := range self.lookTimes {
		self.lookTimes[repoId] = time.Time{}
	}
	return 0 < len(self.lookTimes) && self.beginLocked()
}

// Whether the caller begins the run: the one that goes on takes what was noted since, before it ends.
func (self *evsEndedRepos) beginLocked() bool {
	begins := !self.running
	self.running = true
	return begins
}

// The repos to look at now, by id; false at the run's end.
func (self *evsEndedRepos) next(now time.Time) (repoIds []Id, more bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for repoId, lookTime := range self.lookTimes {
		if lookTime.IsZero() {
			repoIds = append(repoIds, repoId)
			self.lookTimes[repoId] = now
		}
	}
	if len(repoIds) == 0 {
		self.running = false
		return nil, false
	}
	slices.SortFunc(repoIds, Id.Cmp)
	return repoIds, true
}

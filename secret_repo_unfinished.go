package sidecar

import (
	"sync"
	"time"
)

// When this process first found each of the member's secret repos half made (oauth_seal_unfinished.go), for all the
// stores that read them, and which of them this process is making now. The zero value holds none.
type unfinishedSecretRepos struct {
	stateLock sync.Mutex
	sinces    map[Id]time.Time
	making    map[Id]bool
}

// This process makes repoId until settled or stopped.
func (self *unfinishedSecretRepos) begin(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.beginWithLock(repoId)
}

// Notes that this process is making repoId, for a caller that holds the lock.
func (self *unfinishedSecretRepos) beginWithLock(repoId Id) {
	if self.making == nil {
		self.making = map[Id]bool{}
	}
	self.making[repoId] = true
}

// Takes repoId, found half made at now, to finish it, until settled or stopped: where it was found so wait ago or
// longer, for a creation under way elsewhere ends in less, and nothing in this process is making it, for as long as that
// takes. Two creations of one repo at a time would refuse each other. One that is neither settled nor stopped is not
// taken again.
func (self *unfinishedSecretRepos) take(repoId Id, now time.Time, wait time.Duration) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.making[repoId] {
		return false
	}
	since, found := self.sinces[repoId]
	if !found {
		if self.sinces == nil {
			self.sinces = map[Id]time.Time{}
		}
		since = now
		self.sinces[repoId] = since
	}
	if now.Sub(since) < wait {
		return false
	}
	self.beginWithLock(repoId)
	return true
}

// repoId reads, or is nothing of this device's.
func (self *unfinishedSecretRepos) settled(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.sinces, repoId)
	delete(self.making, repoId)
}

// A creation of repoId ended in an error, maybe with its RepoCreate filed: no creation is under way that a finish would
// race, so the next read that finds it half made finishes it.
func (self *unfinishedSecretRepos) stopped(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.sinces == nil {
		self.sinces = map[Id]time.Time{}
	}
	self.sinces[repoId] = time.Time{}
	delete(self.making, repoId)
}

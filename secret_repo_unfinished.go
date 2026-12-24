package sidecar

import (
	"sync"
	"time"
)

// When this process first found each of the member's secret repos half made (oauth_seal_unfinished.go), for all the
// stores that read them. The zero value holds none.
type unfinishedSecretRepos struct {
	stateLock sync.Mutex
	sinces    map[Id]time.Time
}

// Whether repoId, found half made at now, was found so wait ago or longer: a creation under way ends in less.
func (self *unfinishedSecretRepos) due(repoId Id, now time.Time, wait time.Duration) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	since, found := self.sinces[repoId]
	if !found {
		if self.sinces == nil {
			self.sinces = map[Id]time.Time{}
		}
		since = now
		self.sinces[repoId] = since
	}
	return wait <= now.Sub(since)
}

// repoId reads.
func (self *unfinishedSecretRepos) settled(repoId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.sinces, repoId)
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
}

// The newest push time this client has verified in a repo, by its reads: when the repo last changed by its writers' own
// clocks. A device whose clock is behind that time knows it is, which is what a mail flag written away from our server is
// dated by (mail_trash_dates.go). It is kept in memory alone: a start reads what it works on again.
//
// Safe for concurrent use.

package sidecar

import (
	"time"
)

// Keeps the time of a push of the repo this client just verified, where it is the newest.
func (self *EvsClient) notePushTime(repoId Id, pushTime time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.repoIdPushTimes[repoId].Before(pushTime) {
		if self.repoIdPushTimes == nil {
			self.repoIdPushTimes = map[Id]time.Time{}
		}
		self.repoIdPushTimes[repoId] = pushTime
	}
}

// The newest push time verified in the repo, zero where this client has read nothing of it.
func (self *EvsClient) newestPushTime(repoId Id) time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.repoIdPushTimes[repoId]
}

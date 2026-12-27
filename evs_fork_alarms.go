// The forks a client has alarmed (§6.4's alarms row, §11.9). A head that does not extend its ref's pin is refused at
// every read, and a page that shows the file, a search and a mount read a ref many times a second. The fork is one:
//
//	raised   head_alarm (fork) at once, at the first read that meets a served head this client has not alarmed against
//	         that pin, with both RefHeads as evidence
//	again    the same served head against the same pin raises nothing more: the reads stay refused, and the alarm stands
//	other    another served head, or one off a pin the ref has stood at since, is a fork of its own and raised as one
//	bound    a store that answers another head at each read raises EvsSettings.HeadForkAlarmCount of them at one pin; a
//	         pin that moved has a count of its own, so no later fork goes unsaid for an earlier one
//
// Held in memory: a client that starts again meets a standing fork again and says so once.

package sidecar

import (
	"crypto/sha256"
	"sync"
)

// A ref's head at a version of it.
type evsForkHead struct {
	version uint64
	chain   [sha256.Size]byte
}

// The pin a served head does not extend.
type evsForkPin struct {
	repoId Id
	refId  Id
	head   evsForkHead
}

// The heads a client has alarmed against each pin, one set shared by every verifier of the client.
type evsForkAlarms struct {
	stateLock sync.Mutex
	raised    map[evsForkPin]map[evsForkHead]bool
}

// No fork alarmed yet.
func newEvsForkAlarms() *evsForkAlarms {
	return &evsForkAlarms{raised: map[evsForkPin]map[evsForkHead]bool{}}
}

// Whether served is to be alarmed against pin, which counts it as alarmed: at most count at one pin, and a non-positive
// count bounds nothing.
func (self *evsForkAlarms) raises(pin evsForkPin, served evsForkHead, count int) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	raised := self.raised[pin]
	if raised[served] || (0 < count && count <= len(raised)) {
		return false
	}
	if raised == nil {
		raised = map[evsForkHead]bool{}
		self.raised[pin] = raised
	}
	raised[served] = true
	return true
}

// The forks a client has alarmed (§6.4's alarms row, §11.9). A head that does not extend its ref's pin is refused at
// every read, and a page that shows the file, a search and a mount read a ref many times a second. The fork is one:
//
//	raised   head_alarm (fork) at once, at the first read that meets a served head this client has not alarmed against
//	         that pin, with both RefHeads as evidence
//	again    the same served head against the same pin raises nothing more: the reads stay refused, and the alarm stands
//	other    another served head, or a fork off a pin raised since, is a fork of its own and raised as one
//	bound    a store that answers another head at each read raises EvsSettings.HeadForkAlarmCount of them at one pin; the
//	         count starts anew once an honest head has raised the pin, so no later fork goes unsaid for an earlier one
//
// Held in memory: a client that starts again meets a standing fork again and says so once.

package sidecar

import (
	"crypto/sha256"
	"sync"
)

// One contradiction: the head this device holds of a ref, and the one it was served.
type evsForkPair struct {
	pinVersion    uint64
	pinChain      [sha256.Size]byte
	servedVersion uint64
	servedChain   [sha256.Size]byte
}

// What was alarmed of one ref since its pin stood at pinVersion.
type evsRefForkAlarms struct {
	pinVersion uint64
	raised     map[evsForkPair]bool
}

// The alarmed forks of a client's refs, one set shared by every verifier of the client.
type evsForkAlarms struct {
	stateLock sync.Mutex
	refs      map[evsMovedRef]*evsRefForkAlarms
}

func newEvsForkAlarms() *evsForkAlarms {
	return &evsForkAlarms{refs: map[evsMovedRef]*evsRefForkAlarms{}}
}

// Whether the fork is to be raised, which counts it as raised. At most count at one pin; a non-positive count bounds
// nothing.
func (self *evsForkAlarms) raises(repoId Id, refId Id, pair evsForkPair, count int) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ref := evsMovedRef{repoId: repoId, refId: refId}
	alarms := self.refs[ref]
	if alarms == nil || alarms.pinVersion < pair.pinVersion {
		alarms = &evsRefForkAlarms{pinVersion: pair.pinVersion, raised: map[evsForkPair]bool{}}
		self.refs[ref] = alarms
	}
	if alarms.raised[pair] || (0 < count && count <= len(alarms.raised)) {
		return false
	}
	alarms.raised[pair] = true
	return true
}

//go:build !ios_extension

package sidecar

import (
	"bytes"
	"cmp"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// What this device committed about its drops, for the moment evs's drop table does not say it yet. evs answers a DROP
// or a cancel once it is committed and writes the table after that (§11.13's who row), off the reply's path, so a
// listing asked right after the command could lack the drop the person just made, refuse its cancel, or show as pending
// one they just cancelled. The device knows better: its own push committed.

// This device's last word on one drop of a repo.
type evsDropWord struct {
	repoId Id
	status *protocol.EvsDropStatus
	// when the table's silence is the answer: evs appends a committed DROP the table lacks before then
	until time.Time
}

// Keeps status, a drop's as this device's commit left it, until the table says as much.
func (self *EvsRepo) keepDropWord(status *protocol.EvsDropStatus) {
	dropId, err := IdFromBytes(status.GetDropId())
	if err != nil {
		return
	}
	drops := self.client.dropClient()
	word := &evsDropWord{repoId: self.repoId, status: status, until: self.client.clock.Now().Add(self.client.settings.DropWordKeepDuration)}
	drops.stateLock.Lock()
	defer drops.stateLock.Unlock()
	if drops.dropIdWords == nil {
		drops.dropIdWords = map[Id]*evsDropWord{}
	}
	drops.dropIdWords[dropId] = word
}

// The table's listing with this device's words where they are ahead of it: a drop it lacks is added after the ones it
// lists, and one it still has pending is cancelled where this device cancelled it. A word the table has caught up with
// is forgotten, and the table is the one to read from then on.
func (self *EvsRepo) withDropWords(listed []*protocol.EvsDropStatus) []*protocol.EvsDropStatus {
	now := self.client.clock.Now()
	drops := self.client.dropClient()
	drops.stateLock.Lock()
	defer drops.stateLock.Unlock()
	statuses := make([]*protocol.EvsDropStatus, 0, len(listed))
	for _, status := range listed {
		dropId, err := IdFromBytes(status.GetDropId())
		word := drops.dropIdWords[dropId]
		if err == nil && word != nil && word.repoId == self.repoId {
			if word.status.GetState() == protocol.EvsDropState_EVS_DROP_CANCELLED && status.GetState() == protocol.EvsDropState_EVS_DROP_PENDING && now.Before(word.until) {
				status = proto.CloneOf(word.status)
			} else {
				delete(drops.dropIdWords, dropId)
			}
		}
		statuses = append(statuses, status)
	}
	unlisted := []*protocol.EvsDropStatus{}
	for dropId, word := range drops.dropIdWords {
		if !now.Before(word.until) {
			delete(drops.dropIdWords, dropId)
			continue
		}
		if word.repoId == self.repoId && !slices.ContainsFunc(listed, func(status *protocol.EvsDropStatus) bool {
			return bytes.Equal(status.GetDropId(), dropId.Bytes())
		}) {
			unlisted = append(unlisted, proto.CloneOf(word.status))
		}
	}
	slices.SortFunc(unlisted, func(a *protocol.EvsDropStatus, b *protocol.EvsDropStatus) int {
		return cmp.Compare(a.GetVersion(), b.GetVersion())
	})
	return append(statuses, unlisted...)
}

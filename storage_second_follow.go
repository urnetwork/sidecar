//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"context"
)

// How a device that gave its own store over comes to follow the network's log. What ran until then follows the log of its
// own store, by the anchor of its enrollment, and reads no other. It is retired with the clients built over it, and what
// takes its place anchors on the network's log as the merge's mark has it (storage_merge_anchor.go), as after a restart.
// It goes on where an error left it, for as long as the Sidecar runs.
type storageFollowerChange struct {
	retired *SidecarConfigFollower
	// starts what takes its place, nil until the retired one ended
	start   func() error
	started bool
}

// Replaces the follower where it reads another log than the one with this Genesis. Called by the change-over alone, once
// the hosted store is the one in use.
func (self *storageTeamMover) changeFollower(ctx context.Context, genesisSha256 []byte) error {
	sidecar := self.sidecar
	if self.change == nil {
		follower := sidecar.ConfigFollower()
		if follower == nil {
			return ErrStorageMoveAway
		}
		if followed, refused := follower.followedGenesis(); bytes.Equal(followed, genesisSha256) || followed == nil && !refused {
			return nil
		}
		// a key client built for the store that was given over seals nothing any more
		sidecar.pauseStoreJoinSealing()
		self.change = &storageFollowerChange{retired: follower}
	}
	if self.change.started {
		return nil
	}
	join := sidecar.storageJoin()
	func() {
		join.stateLock.Lock()
		defer join.stateLock.Unlock()
		join.beginSwitchingWithLock(sidecar)
	}()
	join.switchingChanged()
	defer join.endSwitching()
	if self.change.start == nil {
		start, err := sidecar.prepareStorageJoinFollower(ctx, self.change.retired)
		if err != nil {
			return err
		}
		self.change.start = start
	}
	if err := self.change.start(); err != nil {
		return err
	}
	self.change.started = true
	sidecar.memberReplicaChanged()
	return nil
}

// The new follower verified the network's log: its clients seal again.
func (self *storageTeamMover) followerChanged() {
	if self.change == nil {
		return
	}
	self.change = nil
	self.sidecar.finishStoreJoinSealing(false)
}

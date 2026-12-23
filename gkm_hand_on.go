//go:build !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
)

// Hands the newest generation this sidecar holds of the repo to the holders still without it, as a sync's late answer
// does (answerLateInFlow), and says whether another person's device or another of this one's holds that generation now:
// the claim's STAGED deliveries went to it, or this sidecar answered it. False where nothing here tells, as on a device
// that only reads the repo, whose late asks others answer. What a device signing itself out asks first (§5.6), since
// nobody can hand on a key only it held once it is gone.
func (self *GkmGroupClient) HandOnRepoKey(ctx context.Context, repoId Id) (bool, error) {
	syncErr := self.SyncRepo(ctx, repoId)
	manager := self.manager(repoId)
	if err := manager.flowLock.LockWithin(ctx); err != nil {
		return false, err
	}
	defer manager.flowLock.Unlock()
	// a sync hands on only in KeyDelivery mode: a leaf's group brings its other leaves in by commits, which may come
	// after this device is gone
	syncErr = errors.Join(syncErr, manager.answerLateInFlow(ctx))
	late, err := manager.lateDeliveryInFlow()
	if err != nil {
		return false, errors.Join(syncErr, err)
	}
	if late == nil {
		return false, syncErr
	}
	staged, err := manager.stagedHoldersInFlow(late)
	if err != nil {
		return false, errors.Join(syncErr, err)
	}
	answered, err := self.lateAnswered(repoId, late.top.generation.Rotate.GetGeneration())
	if err != nil {
		return false, errors.Join(syncErr, err)
	}
	for _, holder := range late.holders {
		if holder.Kind != GkmHolderLeaf || bytes.Equal(holder.Id, self.args.SidecarId.Bytes()) {
			continue
		}
		if staged(holder) || answered["s:"+hex.EncodeToString(holder.Id)] {
			// one sync's failure to reach a further device takes nothing from this answer
			return true, nil
		}
	}
	return false, syncErr
}

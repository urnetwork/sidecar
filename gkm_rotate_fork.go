// A rotation made while a fork stops the log behind this device's states (AuthFork). It goes on, since a removal has
// to take effect, but it hands the repo's key to nobody who had none: a newer entry, which this device doesn't see,
// may have revoked a reader admitted since the generation before.
//
// Whoever a rotation leaves out is recorded with its generation. So they count as without its key: the next rotation
// at the fork leaves them out again, the first sync after the fork hands them the key, and a device that signs itself
// out doesn't take them for one that holds it.
package sidecar

import (
	"context"
	"encoding/hex"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The deliveries of a rotation from parent at a state and time, holders being KeyHolders there: deliverySet's, at a
// fork without the holders that parent's claim didn't reach. leftOut names those as their wrap paths would.
func (self *gkmGroupManager) rotationDeliverySet(ctx context.Context, state GkmAuthView, pins *gkmRepoPins, parent *gkmHeldGeneration, holders GkmHolders, at time.Time) (targets []*gkmDeliveryTarget, leftOut []string, err error) {
	if self.client.authForked() {
		holders, leftOut, err = self.holdersKeptAtFork(state, pins, parent, holders)
		if err != nil {
			return nil, nil, err
		}
	}
	targets, err = self.deliverySet(ctx, state, holders, at)
	return targets, leftOut, err
}

// The holders at state that parent's claim reached, and the wrap path names of the others. For a parent that a merge
// moved here, whose own pin lies in the source store's log, its claim's state is the one at the form's pin. A recovery
// holder always stays: gkm refuses a claim that doesn't cover every member's current recovery key.
func (self *gkmGroupManager) holdersKeptAtFork(state GkmAuthView, pins *gkmRepoPins, parent *gkmHeldGeneration, holders GkmHolders) (kept GkmHolders, leftOut []string, err error) {
	rotate := parent.generation.Rotate
	auth := rotate.GetAuth()
	floor, _, moved, err := self.movedFloor(pins, rotate.GetGeneration())
	if err != nil {
		return nil, nil, err
	}
	if moved {
		auth = floor
	}
	staged, err := self.stagedHoldersAt(state, rotate, auth)
	if err != nil {
		return nil, nil, err
	}
	for _, holder := range holders {
		if holder.Kind == GkmHolderRecovery || staged(holder) {
			kept = append(kept, holder)
		} else {
			leftOut = append(leftOut, gkmHolderRecipient(holder))
		}
	}
	return kept, leftOut, nil
}

// Whether a holder at state is one that the claim of rotate, made at auth, staged a delivery for: claimHoldersAt's
// answer, but false for whom this device left out of it at a fork.
func (self *gkmGroupManager) stagedHoldersAt(state GkmAuthView, rotate *protocol.GenRotate, auth *bridge.AuthPin) (func(holder GkmHolder) bool, error) {
	staged, err := self.claimHoldersAt(state, rotate, auth)
	if err != nil {
		return nil, err
	}
	leftOut, err := self.client.recordedRecipients(gkmForkLeftOutRecordName(self.repoId), rotate.GetGeneration())
	if err != nil {
		return nil, err
	}
	return func(holder GkmHolder) bool {
		return !leftOut[gkmHolderRecipient(holder)] && staged(holder)
	}, nil
}

// The keychain's record of the recipients that this device's newest rotation at a fork left out, in the form of the
// late-answered record. One of a claim that another device won names recipients that may have their delivery: a sync's
// late answer then finds it at gkm.
func gkmForkLeftOutRecordName(repoId Id) string {
	return gkmRepoRecordName(repoId, "fork-left-out")
}

// A holder as its wrap path names it; a recovery holder has none.
func gkmHolderRecipient(holder GkmHolder) string {
	switch holder.Kind {
	case GkmHolderLeaf, GkmHolderAgent:
		return "s:" + hex.EncodeToString(holder.Id)
	case GkmHolderDelegation:
		return "d:" + hex.EncodeToString(holder.Id)
	case GkmHolderForwarding:
		return "d:" + hex.EncodeToString(holder.ForwardDelegationId)
	}
	return ""
}

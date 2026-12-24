//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A repo/ in each state, with the fields the codec holds that state to.
func evsTestRepoInEveryState(t *testing.T) []*protocol.EvsRepoObject {
	t.Helper()
	objects := []*protocol.EvsRepoObject{}
	for number := range protocol.EvsRepoState_name {
		state := protocol.EvsRepoState(number)
		if state == 0 {
			continue
		}
		object := evsTestRepoObject(state, "")
		object.MovedGkmFloor = 3
		switch state {
		case protocol.EvsRepoState_EVS_REPO_DELETED, protocol.EvsRepoState_EVS_REPO_SHREDDING, protocol.EvsRepoState_EVS_REPO_SHREDDED:
			object = evsTestRepoObject(state, "deletion 1")
		case protocol.EvsRepoState_EVS_REPO_ACTIVE:
			object.MigrationActivationReceipt = bytes.Repeat([]byte{1}, EvsMergeActivationReceiptByteCount)
		case protocol.EvsRepoState_EVS_REPO_ARRIVING:
			object.MigrationId = evsTestId("m1").Bytes()
		case protocol.EvsRepoState_EVS_REPO_MOVING, protocol.EvsRepoState_EVS_REPO_MOVED:
			object.MigrationId = evsTestId("m1").Bytes()
			object.MigrationSourceCut = evsTestId("cut").Bytes()
			if state == protocol.EvsRepoState_EVS_REPO_MOVED {
				object.MovedTo = protocol.EvsStoreMode_EVS_STORE_NETWORK
			}
		case protocol.EvsRepoState_EVS_REPO_MERGE_ARRIVING, protocol.EvsRepoState_EVS_REPO_MERGE_SEALED:
			object.MigrationId = evsTestId("m1").Bytes()
			object.MigrationSourceGenesis = bytes.Repeat([]byte{2}, sha256.Size)
			object.MigrationWitnessUpdate = bytes.Repeat([]byte{3}, len(Id{})+sha256.Size+1)
		case protocol.EvsRepoState_EVS_REPO_WHOLE_ARRIVING, protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED:
			// as bound to no source yet, and closed after it was
			object.MovedGkmFloor = 0
			object.MigrationId = evsTestId("m1").Bytes()
			if state == protocol.EvsRepoState_EVS_REPO_WHOLE_SEALED {
				object.MovedGkmFloor = 3
				object.MigrationGroupForms = bytes.Repeat([]byte{4}, GkmWholeFormsInventoryByteCount)
			}
		}
		objects = append(objects, object)
	}
	slices.SortFunc(objects, func(a *protocol.EvsRepoObject, b *protocol.EvsRepoObject) int { return int(a.State) - int(b.State) })
	return objects
}

// The end of a gone network's repo: every state whose content or keys may still be there goes to shredding, under the
// network's one deletion, naming no signer and no migration, in bytes the codec takes; one already ending or moved
// away, and one that names another network or none, is refused.
func TestEvsRepoShreddingOfGoneNetworkTakesEveryOpenState(t *testing.T) {
	networkId, at := evsTestId("network"), time.UnixMilli(1_700_000_000_123)
	taken := []protocol.EvsRepoState{}
	for _, prior := range evsTestRepoInEveryState(t) {
		if _, err := MarshalEvsRepoObject(prior); err != nil {
			t.Fatalf("the test's own %s: %v", prior.GetState(), err)
		}
		before := proto.Clone(prior)
		next, err := EvsRepoShreddingOfGoneNetwork(prior, networkId, at)
		if !proto.Equal(before, prior) {
			t.Errorf("%s: the prior object changed", prior.GetState())
		}
		if err != nil {
			if !errors.Is(err, ErrEvsRepoTransition) || next != nil {
				t.Errorf("%s: %v %v", prior.GetState(), next, err)
			}
			continue
		}
		taken = append(taken, prior.GetState())
		want := &protocol.EvsRepoObject{
			RepoId: prior.GetRepoId(), Kind: prior.GetKind(), OwnerMemberId: prior.GetOwnerMemberId(), NetworkId: prior.GetNetworkId(),
			Format: prior.GetFormat(), SealedName: prior.GetSealedName(), MovedGkmFloor: prior.GetMovedGkmFloor(),
			State: protocol.EvsRepoState_EVS_REPO_SHREDDING, StateMs: at.UnixMilli(), DeletionId: EvsGoneNetworkDeletionId(networkId).Bytes(),
		}
		if !proto.Equal(next, want) {
			t.Errorf("%s became %v", prior.GetState(), next)
		}
		if nextBytes, err := MarshalEvsRepoObject(next); err != nil {
			t.Errorf("%s: %v", prior.GetState(), err)
		} else if _, err := ParseEvsRepoObject(evsTestId("repo"), nextBytes); err != nil {
			t.Errorf("%s: %v", prior.GetState(), err)
		}
		// the shred's last step is the machine's, and it takes a deletion of this id as any other
		shredded := proto.Clone(next).(*protocol.EvsRepoObject)
		shredded.State = protocol.EvsRepoState_EVS_REPO_SHREDDED
		if err := CheckEvsRepoTransition(next, shredded); err != nil {
			t.Errorf("%s: the tombstone: %v", prior.GetState(), err)
		}
		for _, other := range []Id{evsTestId("other network"), {}} {
			if _, err := EvsRepoShreddingOfGoneNetwork(prior, other, at); !errors.Is(err, ErrEvsRepoTransition) {
				t.Errorf("%s taken for network %s: %v", prior.GetState(), other, err)
			}
		}
		unnamed := proto.Clone(prior).(*protocol.EvsRepoObject)
		unnamed.NetworkId = nil
		if _, err := EvsRepoShreddingOfGoneNetwork(unnamed, networkId, at); !errors.Is(err, ErrEvsRepoTransition) {
			t.Errorf("%s naming no network: %v", prior.GetState(), err)
		}
	}
	if len(taken) != len(protocol.EvsRepoState_name)-1-3 || slices.Contains(taken, protocol.EvsRepoState_EVS_REPO_SHREDDING) ||
		slices.Contains(taken, protocol.EvsRepoState_EVS_REPO_SHREDDED) || slices.Contains(taken, protocol.EvsRepoState_EVS_REPO_MOVED) {
		t.Errorf("taken from %v", taken)
	}
	if EvsGoneNetworkDeletionId(networkId) != EvsGoneNetworkDeletionId(networkId) ||
		EvsGoneNetworkDeletionId(networkId) == EvsGoneNetworkDeletionId(evsTestId("other network")) {
		t.Error("the deletion id is not the network's own")
	}
}

// The state machine did not get the step: what evs checks every write by refuses it from each state that has no way to
// shredding for a network that exists.
func TestEvsRepoTransitionsRefuseAGoneNetworksStep(t *testing.T) {
	refused := 0
	for _, prior := range evsTestRepoInEveryState(t) {
		next, err := EvsRepoShreddingOfGoneNetwork(prior, evsTestId("network"), time.UnixMilli(5))
		if err != nil {
			continue
		}
		err = CheckEvsRepoTransition(prior, next)
		if deletable := prior.GetState() == protocol.EvsRepoState_EVS_REPO_ACTIVE || prior.GetState() == protocol.EvsRepoState_EVS_REPO_DELETED; deletable {
			if err != nil {
				t.Errorf("%s, which a delete with now takes: %v", prior.GetState(), err)
			}
			continue
		}
		refused += 1
		if !errors.Is(err, ErrEvsRepoTransition) {
			t.Errorf("%s to shredding: %v", prior.GetState(), err)
		}
	}
	if refused != 7 {
		t.Errorf("%d states refused, want 7", refused)
	}
}

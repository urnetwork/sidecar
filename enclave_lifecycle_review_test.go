//go:build !ios_extension && !sidecar_http && !js

// The keeper's local test clock and member fixture also cover the reviews.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A confirmed stop is local to one exact subject and never files a removal.
// An administrator who lost their role cannot reuse an older review.
func TestEnclaveLifecycleReviewStop(t *testing.T) {
	world := newTestKeeperWorld(t, true, EnclaveProviderCathedral)
	count := 0
	lifecycle := &EnclaveLifecycle{
		Store: world.keeper.Store, Keeper: world.keeper,
		RecordStop: func(ctx context.Context, target EnclaveLifecycleTarget, reason EnclaveStopRecord) error {
			if reason != (EnclaveStopRecord{Cause: EnclaveStopPerson}) || target.EnclaveId != world.enclaveId {
				t.Fatal("wrong attribution")
			}
			count++
			return nil
		},
		RequestStop: func(ctx context.Context, target EnclaveLifecycleTarget) error {
			if count != 1 || target.EnclaveId != world.enclaveId {
				t.Fatal("wrong subject or missing record")
			}
			count++
			return nil
		},
	}
	review, err := lifecycle.ReviewChange(t.Context(), world.enclaveId, false)
	if err != nil || review.Remove || review.Role != "indexer" || review.Provider != EnclaveProviderCathedral {
		t.Fatal("stop review", review, err)
	}
	moved := *review
	moved.Target.Incarnation++
	if err := lifecycle.ConfirmChange(t.Context(), moved, SidecarActConfirmed); !errors.Is(err, ErrEnclaveSettingsConflict) || count != 0 {
		t.Fatal("new subject", err)
	}
	world.facts.Administrator = false
	if err := lifecycle.ConfirmChange(t.Context(), *review, SidecarActConfirmed); !errors.Is(err, ErrSidecarGateDenied) || count != 0 {
		t.Fatal("lost administrator", err)
	}
	world.facts.Administrator = true
	if err := lifecycle.ConfirmChange(t.Context(), *review, SidecarActConfirmed); err != nil || count != 2 {
		t.Fatal("confirmed stop", err, count)
	}
	saved, err := world.keeper.Store.Read(t.Context(), world.enclaveId)
	if err != nil || saved.File == nil || saved.File.Name != review.Name {
		t.Fatal("stop lost the settings", err)
	}
}

// The person reviews a removal and an approver signs the corresponding kind
// 22 action. A changed subject before the gate or no decision has no effects.
func TestEnclaveLifecycleReviewRemoval(t *testing.T) {
	world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
	device := newSidecarBase(nil, cheapKeychainSettings())
	key := sha256.Sum256([]byte("reviewed removal"))
	gate := &testEnclaveRemovalGate{effectKey: key[:]}
	defer device.InstallGate(gate)()
	status := EnclaveRemovalStatus{Known: true}
	ready := false
	replace := false
	lifecycle := &EnclaveLifecycle{
		Store: world.keeper.Store, Keeper: world.keeper, Sidecar: device,
		DecideRemoval: func(ctx context.Context, canonical []byte) (*bridge.Signed, error) {
			target, err := enclaveRemovalTarget(canonical)
			if err != nil || target.EnclaveId != world.enclaveId {
				t.Fatal("wrong deletion approval", err)
			}
			gate.canonical = bytes.Clone(canonical)
			if !ready {
				return nil, nil
			}
			if replace {
				world.facts.View.Incarnation++
			}
			return &bridge.Signed{}, nil
		},
		Status: func(ctx context.Context, target EnclaveLifecycleTarget) (EnclaveRemovalStatus, error) {
			return status, nil
		},
		Revoke: func(ctx context.Context, target EnclaveLifecycleTarget, key []byte) error {
			status.Revoked = true
			return nil
		},
		Destroy: func(ctx context.Context, target EnclaveLifecycleTarget, key []byte) error {
			status.VmGone = true
			return nil
		},
		Retire: func(ctx context.Context, target EnclaveLifecycleTarget, key []byte) error {
			status.CardsRetired = true
			return nil
		},
	}
	unregister, err := lifecycle.RegisterRemoval()
	if err != nil {
		t.Fatal(err)
	}
	defer unregister()
	review, err := lifecycle.ReviewChange(t.Context(), world.enclaveId, true)
	if err != nil || !review.Remove {
		t.Fatal("removal review", review, err)
	}
	if err := lifecycle.ConfirmChange(t.Context(), *review, SidecarActUnconfirmed); !errors.Is(err, ErrSidecarGateDenied) || gate.canonical != nil {
		t.Fatal("unconfirmed request reached approval", err)
	}
	if err := lifecycle.ConfirmChange(t.Context(), *review, SidecarActConfirmed); !errors.Is(err, ErrSidecarGateDenied) || status.Revoked {
		t.Fatal("unsigned removal", err)
	}
	ready, replace = true, true
	if err := lifecycle.ConfirmChange(t.Context(), *review, SidecarActConfirmed); !errors.Is(err, ErrEnclaveSettingsConflict) || status.Revoked {
		t.Fatal("changed subject", err)
	}
	replace = false
	world.facts.View.Incarnation--
	if err := lifecycle.ConfirmChange(t.Context(), *review, SidecarActConfirmed); err != nil || !status.CardsRetired {
		t.Fatal("approved removal", err)
	}
}

// §11.11: an enclave whose newest incarnation never ran has no keeper's card, and is removed under the same signed
// decision as any other. It is not stopped, not removed while its room is on its way or unknown, and not by a device
// that may not approve or, for the network's indexer, by one that is no administrator.
func TestEnclaveLifecycleRemovesAnEnclaveThatNeverRan(t *testing.T) {
	owner := newTestEnclaveStoreWorld()
	owner.vault.writer = owner.phone
	store := owner.storeOf(t, owner.phone)
	device := newSidecarBase(nil, cheapKeychainSettings())
	ctx := t.Context()
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepCreate)
	first, err := store.Read(ctx, file.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write(ctx, first, file); err != nil {
		t.Fatal(err)
	}
	key := sha256.Sum256([]byte("reviewed removal"))
	gate := &testEnclaveRemovalGate{effectKey: key[:]}
	defer device.InstallGate(gate)()
	status := EnclaveRemovalStatus{Known: true, Revoked: true, CardsRetired: true}
	decided := 0
	lifecycle := &EnclaveLifecycle{
		Store: store, Sidecar: device,
		Keeper: &EnclaveKeeper{Store: store, Clock: newMailReceiverTestClock(), Observe: func(context.Context, EnclaveLifecycleTarget) (*EnclaveKeeperObservation, error) {
			t.Error("a keeper observed an incarnation that never ran")
			return nil, ErrEnclaveSettingsUnavailable
		}},
		RequestStop: func(context.Context, EnclaveLifecycleTarget) error { return nil },
		DecideRemoval: func(ctx context.Context, canonical []byte) (*bridge.Signed, error) {
			decided++
			gate.canonical = bytes.Clone(canonical)
			return &bridge.Signed{}, nil
		},
		Status: func(context.Context, EnclaveLifecycleTarget) (EnclaveRemovalStatus, error) { return status, nil },
		Revoke: func(context.Context, EnclaveLifecycleTarget, []byte) error {
			t.Error("revoked an enclave that nothing was admitted to")
			return nil
		},
		Destroy: func(ctx context.Context, target EnclaveLifecycleTarget, key []byte) error {
			status.VmGone = true
			return nil
		},
		Retire: func(context.Context, EnclaveLifecycleTarget, []byte) error { return nil },
	}
	unregister, err := lifecycle.RegisterRemoval()
	if err != nil {
		t.Fatal(err)
	}
	defer unregister()
	if review, err := lifecycle.ReviewChange(ctx, file.EnclaveId, false); err == nil {
		t.Errorf("a stop of an enclave that never ran: %+v", review)
	}
	for name, c := range map[string]struct {
		status EnclaveRemovalStatus
		err    error
	}{
		"on its way": {status: EnclaveRemovalStatus{Known: true, Starting: true}, err: ErrEnclaveLaunchPending},
		"unknown":    {err: ErrSidecarGateDenied},
	} {
		kept := status
		status = c.status
		if review, err := lifecycle.ReviewChange(ctx, file.EnclaveId, true); !errors.Is(err, c.err) {
			t.Errorf("%s: %+v, %v", name, review, err)
		}
		status = kept
	}
	owner.authority.approvalCapable[owner.phone] = false
	if review, err := lifecycle.ReviewChange(ctx, file.EnclaveId, true); !errors.Is(err, ErrSidecarGateDenied) {
		t.Errorf("a device that may not approve: %+v, %v", review, err)
	}
	owner.authority.approvalCapable[owner.phone] = true
	review, err := lifecycle.ReviewChange(ctx, file.EnclaveId, true)
	if err != nil || !review.Remove || review.Name != file.Name || review.Target != (EnclaveLifecycleTarget{EnclaveId: file.EnclaveId, SidecarId: file.EnclaveId, Incarnation: 1}) {
		t.Fatalf("the removal's review: %+v, %v", review, err)
	}
	if err := lifecycle.ConfirmChange(ctx, *review, SidecarActUnconfirmed); !errors.Is(err, ErrSidecarGateDenied) || decided != 0 {
		t.Errorf("an unconfirmed removal: %v after %d decisions", err, decided)
	}
	if err := lifecycle.ConfirmChange(ctx, *review, SidecarActConfirmed); err != nil || decided != 1 || !status.VmGone {
		t.Errorf("the approved removal: %v after %d decisions, %+v", err, decided, status)
	}
	if read, err := store.Read(ctx, file.EnclaveId); err != nil || read.File != nil {
		t.Errorf("its settings after the removal: %+v, %v", read, err)
	}
}

// §11.11: a removal cut off while the seller deletes the machine, or once it is deleted, is asked for again. Such an
// incarnation can be removed, and neither stopped nor started.
func TestEnclaveDeletedIncarnationCanStillBeRemoved(t *testing.T) {
	for _, state := range []protocol.EnclaveState{
		protocol.EnclaveState_ENCLAVE_STATE_DELETING, protocol.EnclaveState_ENCLAVE_STATE_DELETED,
	} {
		world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
		world.facts.View.State, world.facts.Revoked = state, true
		card, err := world.keeper.Card(t.Context(), world.enclaveId)
		if err != nil || !card.CanRemove || card.CanStop || card.CanStart || card.Running {
			t.Errorf("the card of an incarnation at %s: %+v, %v", state, card, err)
		}
		indexer := newTestKeeperWorld(t, true, EnclaveProviderCathedral)
		indexer.facts.View.State, indexer.facts.Administrator = state, false
		if card, err := indexer.keeper.Card(t.Context(), indexer.enclaveId); err != nil || card.CanRemove {
			t.Errorf("the indexer's at %s, to a member who is no administrator: %+v, %v", state, card, err)
		}
	}
}

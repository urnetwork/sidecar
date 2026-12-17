//go:build !ios_extension && !sidecar_http && !js

// The keeper's local test clock and member fixture also cover the reviews.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"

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

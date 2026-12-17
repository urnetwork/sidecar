//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A synthetic decision on one exact action. The ordinary Sidecar gate
// dispatches the call and the registered lookup checks completion.
type testEnclaveRemovalGate struct {
	canonical []byte
	effectKey []byte
}

// No other review or risk level is accepted.
func (self *testEnclaveRemovalGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	if action.Kind != SidecarActionEnclaveDelete || !bytes.Equal(self.canonical, action.Canonical) ||
		action.Risk != SidecarRiskHigh || action.Effect == nil {
		return ErrSidecarGateDenied
	}
	spend := &ApprovalSpend{ApprovalId: testConfigId("removal decision"), Action: self.canonical, Decisions: [][]byte{[]byte("confirmed")}}
	ref, err := action.Effect.Run(withApprovalSpend(ctx, spend), self.effectKey)
	if err == nil {
		action.Outcome = &SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: ref}
	}
	return err
}

// The first attempt loses card retirement after the real settings removal.
// A retry from the decision bytes completes only that outstanding effect.
func TestEnclaveRemoveFourEffects(t *testing.T) {
	world := newTestEnclaveStoreWorld()
	store := world.storeOf(t, world.phone)
	ctx := t.Context()
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	_, bootstrap := testEnclaveBootstrap(t)
	file.Incarnations[0].SidecarId = &bootstrap.SidecarId
	world.vault.writer = world.phone
	first, err := store.Read(ctx, file.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write(ctx, first, file); err != nil {
		t.Fatal(err)
	}
	device := newSidecarBase(nil, cheapKeychainSettings())
	want := EnclaveLifecycleTarget{EnclaveId: file.EnclaveId, SidecarId: bootstrap.SidecarId, Incarnation: file.Incarnations[0].Incarnation}
	status := EnclaveRemovalStatus{Known: true}
	key := sha256.Sum256([]byte("test removal"))
	var calls []string
	offline := errors.New("card inventory offline")
	lifecycle := &EnclaveLifecycle{
		Sidecar: device, Store: store,
		Status: func(ctx context.Context, target EnclaveLifecycleTarget) (EnclaveRemovalStatus, error) {
			if target != want {
				t.Fatalf("status for another incarnation: %+v", target)
			}
			return status, nil
		},
		Revoke: func(ctx context.Context, target EnclaveLifecycleTarget, effectKey []byte) error {
			if target != want || !bytes.Equal(effectKey, key[:]) || status.Revoked {
				t.Fatal("unexpected revocation")
			}
			calls = append(calls, "revoke")
			status.Revoked = true
			return nil
		},
		Destroy: func(ctx context.Context, target EnclaveLifecycleTarget, effectKey []byte) error {
			if target != want || !bytes.Equal(effectKey, key[:]) || !status.Revoked || status.VmGone {
				t.Fatal("unexpected VM removal")
			}
			calls = append(calls, "destroy")
			status.VmGone = true
			return nil
		},
		Retire: func(ctx context.Context, target EnclaveLifecycleTarget, effectKey []byte) error {
			read, err := store.Read(ctx, target.EnclaveId)
			if err != nil || read.Version != 2 || read.File != nil || !status.VmGone || target != want || !bytes.Equal(effectKey, key[:]) {
				t.Fatal("retired before the settings were gone")
			}
			calls = append(calls, "retire")
			if len(calls) == 3 {
				return offline
			}
			status.CardsRetired = true
			return nil
		},
	}
	unregister, err := lifecycle.RegisterRemoval()
	if err != nil {
		t.Fatal(err)
	}
	defer unregister()
	lookup := device.effectLookup(SidecarActionEnclaveDelete)
	plan, err := lifecycle.RemovalPlan(ctx, file.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	if err := lifecycle.Remove(ctx, plan.Bytes, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarGateDenied) {
		t.Fatal("missing gate", err)
	}
	defer device.InstallGate(&testEnclaveRemovalGate{canonical: plan.Bytes, effectKey: key[:]})()
	if err := lifecycle.Remove(ctx, plan.Bytes, SidecarActUnconfirmed, nil); !errors.Is(err, ErrSidecarGateDenied) || len(calls) != 0 {
		t.Fatal("unconfirmed request changed state", err)
	}
	if result, err := lookup(ctx, plan.Bytes, key[:]); err != nil || result.State != ApprovalOutcomeUncertain {
		t.Fatal("initial removal status", result, err)
	}
	if err := lifecycle.Remove(ctx, plan.Bytes, SidecarActConfirmed, nil); !errors.Is(err, offline) {
		t.Fatal("card retirement failure lost", err)
	}
	if result, err := lookup(ctx, plan.Bytes, key[:]); err != nil || result.State != ApprovalOutcomeUncertain {
		t.Fatal("three effects counted as four", result, err)
	}
	if err := lifecycle.Remove(ctx, plan.Bytes, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if result, err := lookup(ctx, plan.Bytes, key[:]); err != nil || result.State != ApprovalOutcomeDone ||
		!bytes.Equal(result.EffectRef, file.EnclaveId.Bytes()) || !slices.Equal(calls, []string{"revoke", "destroy", "retire", "retire"}) {
		t.Fatal("retry", result, calls, err)
	}
	status.Known = false
	if result, err := lookup(ctx, plan.Bytes, key[:]); err != nil || result.State != ApprovalOutcomeUncertain {
		t.Fatal("lost evidence counted as completion", result, err)
	}
}

// A person's original decision cannot address a different incarnation,
// even if its stable id, name and requested shape still match the review.
func TestEnclaveRemoveRefusesChangedIncarnation(t *testing.T) {
	world := newTestEnclaveStoreWorld()
	store := world.storeOf(t, world.phone)
	world.vault.writer = world.phone
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	_, bootstrap := testEnclaveBootstrap(t)
	file.Incarnations[0].SidecarId = &bootstrap.SidecarId
	read, err := store.Read(t.Context(), file.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write(t.Context(), read, file); err != nil {
		t.Fatal(err)
	}
	otherId := NewId()
	file.Incarnations[0].SidecarId = &otherId
	if _, err := enclaveRemovalPlan(file, world.settings); !errors.Is(err, ErrEnclaveSettingsConflict) {
		t.Fatalf("admission did not match bootstrap: %v", err)
	}
	bootstrap.SidecarId = otherId
	file.Incarnations[0].Bootstrap, err = NewEnclaveBootstrap(bootstrap, world.settings.Formats)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := enclaveRemovalPlan(file, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	target, err := enclaveRemovalTarget(plan.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	effect := &enclaveRemovalEffect{
		lifecycle: &EnclaveLifecycle{Store: store}, canonical: plan.Bytes, target: target,
	}
	if _, err := effect.Run(t.Context(), nil); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Fatalf("accepted a standing grant: %v", err)
	}
	if _, _, err := effect.observe(t.Context()); !errors.Is(err, ErrEnclaveSettingsConflict) {
		t.Fatalf("acted on another incarnation: %v", err)
	}
}

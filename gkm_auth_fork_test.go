//go:build !sidecar_http

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"maps"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A device whose log stopped at a fork still rotates for a removal it verified, with no delivery to the device removed:
// a rotation only shrinks who reads.
func TestADeviceStoppedAtAForkStillRotatesForARemoval(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	a := world.flows[world.a]
	world.revoke(world.x)
	second := world.stateFor()
	a.authFork = sidecar.ErrConfigFork
	if err := a.client.RunPending(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if gen2 := world.storedGeneration(second, 2); sidecar.GkmCause(gen2.Rotate.GetCause()) != sidecar.GkmCauseRemove {
		t.Errorf("the rotation while stopped: cause %d", gen2.Rotate.GetCause())
	}
	want := map[string]sidecar.GkmDeliveryKind{"s:b": sidecar.GkmDeliveryStaged, "s:c": sidecar.GkmDeliveryStaged, "s:p": sidecar.GkmDeliveryStaged}
	if recipients := world.deliveryRecipients(2); !maps.Equal(recipients, want) {
		t.Errorf("deliveries of generation 2: %v", recipients)
	}
}

// Readers admitted since the last generation get no key by a rotation that a device makes while its log is stopped at a
// fork, the second one there included, since a newer entry may have revoked them. Whoever held the key and the member's
// recovery key keep their deliveries, and every member accepts the claim. Once the device follows again, the new readers
// get the newest key, by their ask or by the device's next sync.
func TestARotationAtAForkHandsNoKeyToAReaderThatHadNone(t *testing.T) {
	world := newGkmEngineWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	recoveryKeySha256 := sha256.Sum256([]byte("the member's recovery key"))
	recoveryKey, err := sidecar.LoadGkmDelegationKey(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	world.members[0].RecoveryKeySha256 = recoveryKeySha256[:]
	world.members[0].Bindings = []*bridge.RecoveryBindingRow{{KeySha256: recoveryKeySha256[:], Signer: world.a.id.Bytes(), At: 1}}
	world.recoveryKeys[world.memberId] = &sidecar.GkmRecoveryKey{XwingPublicKey: recoveryKey.PublicKey().Bytes(), BindingKeySha256: recoveryKeySha256[:]}
	a := world.flows[world.a]
	asks, waits := world.admitReader("asks"), world.admitReader("waits")
	world.stateFor()
	world.revoke(world.x)
	state := world.stateFor()
	a.authFork = sidecar.ErrConfigFork
	if err := a.client.RunPending(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	world.rotations(world.a, 1)
	want := map[string]sidecar.GkmDeliveryKind{"s:b": sidecar.GkmDeliveryStaged, "s:c": sidecar.GkmDeliveryStaged, "s:p": sidecar.GkmDeliveryStaged}
	for _, generation := range []uint64{2, 3} {
		if recipients := world.deliveryRecipients(generation); !maps.Equal(recipients, want) {
			t.Errorf("deliveries of generation %d at the fork: %v", generation, recipients)
		}
		if paths := world.store.recoveryWrapPaths(world.groupId, generation); len(paths) != 1 {
			t.Errorf("recovery wraps of generation %d at the fork: %v", generation, paths)
		}
		if count := world.storedGeneration(state, generation).Rotate.GetWrapCount(); count != 4 {
			t.Errorf("generation %d counts %d deliveries", generation, count)
		}
		if verdict := world.memberAccepts(state, generation); !verdict.Passed() {
			t.Errorf("a member's check of generation %d: %+v", generation, verdict)
		}
	}

	a.authFork = nil
	if err := a.client.DeliverLate(world.ctx, world.repoId, gkmHintRecipient(asks)); err != nil || len(world.deliveriesTo(state, 3, asks)) != 1 {
		t.Errorf("a new reader's ask after the fork: %v", err)
	}
	if err := a.client.SyncRepo(world.ctx, world.repoId); err != nil || len(world.deliveriesTo(state, 3, waits)) != 1 {
		t.Errorf("a sync after the fork: %v", err)
	}
	for _, device := range []*gkmWorldDevice{asks, waits} {
		if err := world.flows[device].client.SyncRepo(world.ctx, world.repoId); err != nil {
			t.Fatal(err)
		}
	}
	world.requireHeld(state, 3, asks, waits)
}

// A device that left the one other reader out of a rotation at a fork doesn't count it as one that holds the key: before
// it signs itself out it hands the key on.
func TestAReaderLeftOutAtAForkDoesNotCountAsAHolder(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.holdAll()
	a := world.flows[world.a]
	for _, device := range world.devices {
		if device != world.a && device != world.x {
			world.drop(device)
		}
	}
	joiner := world.admit("joiner")
	world.grant(false, joiner)
	world.revoke(world.x)
	state := world.stateFor()
	a.authFork = sidecar.ErrConfigFork
	world.rotations(world.a, 1)
	a.authFork = nil
	if handed, _ := a.client.HandOnRepoKey(world.ctx, world.repoId); handed {
		t.Fatal("a reader left out at the fork counts as one that holds the key")
	}
	world.flow(joiner)
	if handed, err := a.client.HandOnRepoKey(world.ctx, world.repoId); err != nil || !handed || len(world.deliveriesTo(state, 2, joiner)) != 1 {
		t.Errorf("the key handed on after the fork: %t %v", handed, err)
	}
}

// A device whose log stopped at a fork seals no key to a reader that has none, at its ask, at a sync or for a
// migration, since a newer entry may have revoked that reader. It does once it follows again.
func TestADeviceStoppedAtAForkDeliversNoKeyLate(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	world.holdAll()
	a := world.flows[world.a]
	late := world.admit("late", sidecar.NewId())
	world.grant(false, late)
	state := world.stateFor()
	world.flow(late)
	a.authFork = sidecar.ErrConfigFork
	if err := a.client.DeliverLate(world.ctx, world.repoId, gkmHintRecipient(late)); err != nil || len(world.deliveriesTo(state, 1, late)) != 0 {
		t.Errorf("a late delivery while stopped: %v", err)
	}
	if err := a.client.SyncRepo(world.ctx, world.repoId); err != nil || len(world.deliveriesTo(state, 1, late)) != 0 {
		t.Errorf("a sync's delivery while stopped: %v", err)
	}
	if outcome, err := a.client.DeliverMigration(world.ctx, world.repoId, gkmHintRecipient(late)); err != nil || outcome != sidecar.GkmMigrationWaits ||
		len(world.deliveriesTo(state, 1, late)) != 0 {
		t.Errorf("a migration's delivery while stopped: %v %v", outcome, err)
	}
	a.authFork = nil
	if err := a.client.DeliverLate(world.ctx, world.repoId, gkmHintRecipient(late)); err != nil || len(world.deliveriesTo(state, 1, late)) != 1 {
		t.Errorf("a late delivery once it follows: %v", err)
	}
}

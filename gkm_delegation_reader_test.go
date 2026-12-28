//go:build !sidecar_http

package sidecar_test

// A device a Delegation admitted, reading by its own reader key.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §10.5's covered row on the reader's side: a device a pre-approved auth key's Delegation admitted opens the
// DelegationWraps of what the Delegation reaches with the reader key its bundle left, a rotation's staged one and a late
// one; what gkm does not hold yet it asks for under the Delegation, whom every holder seals to; and without that key, or
// once its Delegation ended, it asks under its own id, as any agent does.
func TestADelegationsAgentReadsByItsReaderKey(t *testing.T) {
	world := newGkmFlowWorld(t, protocol.RepoKind_REPO_KIND_GENERAL)
	tag := sidecar.NewId()
	delegationId := sha256.Sum256([]byte("a delegation"))
	delegationKey, err := sidecar.LoadGkmDelegationKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	world.delegations = []*bridge.DelegationRow{{
		DelegationId: delegationId[:], Signer: world.a.id.Bytes(), At: 1, TagAtoms: [][]byte{tag.Bytes()},
		NotAfter:             world.now.Add(30 * 24 * time.Hour).UnixMilli(),
		ReaderXwingPublicKey: delegationKey.PublicKey().Bytes(),
	}}
	world.atomRepos[tag] = []sidecar.Id{world.repoId}
	covered, keyless := world.admit("covered", tag), world.admit("keyless", tag)
	covered.row.DelegationId, keyless.row.DelegationId = delegationId[:], delegationId[:]
	world.grant(false, covered, keyless)
	world.stateFor()
	// the devices that read the repo before the agents came hold generation 1, and the agents have no delivery of it
	for _, device := range []*gkmWorldDevice{world.a, world.b, world.c, world.p, world.x} {
		world.hold(device, world.gen1)
	}
	agent, without := world.flow(covered), world.flow(keyless)
	agent.delegationPrivateKey = delegationKey
	a := world.flows[world.a]
	delegationAsk := "d:" + hex.EncodeToString(delegationId[:]) + ":1"

	// generation 1 has no delivery yet: each asks once, the covered one under its Delegation
	if key, err := agent.client.CurrentRepoKey(world.ctx, world.repoId); err == nil {
		t.Fatalf("the agent opened generation %d with no delivery", key.Generation())
	}
	if key, err := without.client.CurrentRepoKey(world.ctx, world.repoId); err == nil {
		t.Fatalf("an agent with no reader key opened generation %d", key.Generation())
	}
	want := []string{delegationAsk, "s:" + hex.EncodeToString(keyless.id.Bytes()) + ":1"}
	if !slices.Equal(world.store.lateAsks, want) {
		t.Fatalf("asked for %v, want %v", world.store.lateAsks, want)
	}

	// a holder's late wrap to the Delegation opens
	if err := a.client.DeliverDelegationWraps(world.ctx, delegationId[:]); err != nil {
		t.Fatal(err)
	}
	world.advance(time.Hour)
	key, err := agent.client.CurrentRepoKey(world.ctx, world.repoId)
	if err != nil || key.Generation() != 1 {
		t.Fatalf("the late DelegationWrap: %v", err)
	}
	// and so does a rotation's
	if _, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	if recipients := world.deliveryRecipients(2); recipients["d:delegation"] != sidecar.GkmDeliveryStaged || recipients["s:covered"] != 0 {
		t.Fatalf("the deliveries of generation 2: %v", recipients)
	}
	world.advance(time.Hour)
	if key, err = agent.client.RepoKey(world.ctx, world.repoId, 2); err != nil || key.Generation() != 2 {
		t.Fatalf("the staged DelegationWrap: %v", err)
	}

	// the Delegation ended: what it does not hold it asks for under its own id
	world.delegations[0].EndedAt, world.delegations[0].KeyDroppedAt = 3, 3
	world.stateFor()
	if _, err := a.client.RotateRepo(world.ctx, world.repoId); err != nil {
		t.Fatal(err)
	}
	for path := range world.store.pathWraps {
		delete(world.store.pathWraps, path)
	}
	world.store.lateAsks = nil
	world.advance(time.Hour)
	_, _ = agent.client.RepoKey(world.ctx, world.repoId, 3)
	if slices.ContainsFunc(world.store.lateAsks, func(ask string) bool { return ask[:2] == "d:" }) ||
		!slices.Contains(world.store.lateAsks, "s:"+hex.EncodeToString(covered.id.Bytes())+":3") {
		t.Errorf("after the Delegation ended it asked for %v", world.store.lateAsks)
	}
}

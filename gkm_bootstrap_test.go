//go:build !sidecar_http

// KF1 split at a network's bootstrap (QD-824) on the fake gkm: DraftGroup draws the config group's id and RK_1 before
// base 1 and keeps them, a kill drawing nothing new; CreateGroup at the genesis state still refuses GenRotate_1, whose
// auth pin must be past position 0, and sends nothing; past it, CreateGroup signs gen/1 over the drafted RK_1, so the
// C_1 a push sealed under the draft named is gen/1's, H(repo_id, 1, RK_1); and the drafted id is never drawn again.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/hpke"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A state at the genesis, position 0, with the rows of the view it wraps: what a network's first device holds before
// base 1, the only state there is then.
type gkmGenesisView struct {
	*sidecartest.FakeGkmAuthView
}

func (self gkmGenesisView) Pin() *bridge.AuthPin {
	return &bridge.AuthPin{Version: 0, Chain: bytes.Repeat([]byte{0xa0}, 32)}
}

func (self gkmGenesisView) At(pin *bridge.AuthPin) (sidecar.GkmAuthView, error) {
	if pin.GetVersion() == 0 && bytes.Equal(pin.GetChain(), self.Pin().GetChain()) {
		return self, nil
	}
	return nil, sidecar.ErrGkmAuthAhead
}

// A client of the device over its keychain that holds view as its newest state and no other, as the network's first
// device's holds the genesis state before base 1.
func (self *gkmFlowDevice) clientAt(view sidecar.GkmAuthView) *sidecar.GkmGroupClient {
	self.world.t.Helper()
	world := self.world
	client, err := sidecar.NewGkmGroupClient(&sidecar.GkmGroupClientArgs{
		SidecarId: self.id,
		Api:       self.api,
		Sign:      self.signer.Sign,
		Secrets:   self.secrets,
		ReaderPrivateKey: func(keySha256 []byte) (hpke.PrivateKey, error) {
			return nil, sidecar.ErrGkmKeyMissing
		},
		RecoveryKey: func(memberId sidecar.Id) (*sidecar.GkmRecoveryKey, error) {
			return world.recoveryKeys[memberId], nil
		},
		Jitter: func(max time.Duration) time.Duration { return 0 },
		Clock:  world.clock,
	})
	if err != nil {
		world.t.Fatal(err)
	}
	client.AuthAdvanced(view)
	return client
}

// The bootstrap draft survives a kill: a restart over the same keychain drafts the same group and the same RK_1, and
// nothing reaches gkm before base 1. Past base 1, CreateGroup forms the group under the drafted id, gen/1 naming the
// drafted C_1, which is SHA-256("UR evs 1.0 commit" || repo_id || u64be(1) || RK_1) of the drafted RK_1, signed at the
// state's pin; the draft goes, and a later draft answers the generation 1 held.
func TestDraftGroupResumesWithTheSameIdAndKeyAfterAKill(t *testing.T) {
	world := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_CONFIG)
	a := world.flows[world.a]
	drafted, err := a.client.DraftGroup(world.ctx, world.createArgs())
	if err != nil {
		t.Fatal(err)
	}
	if drafted.Generation() != 1 || drafted.GroupId() == (sidecar.Id{}) || drafted.RepoId() != world.repoId ||
		!bytes.Equal(drafted.Commitment(), drafted.TestCommitmentOfKey()) || !drafted.HoldsFirst() {
		t.Fatalf("the drafted key: generation %d, group %s", drafted.Generation(), drafted.GroupId())
	}
	if kept, signed, err := a.client.TestCreateDraft(world.repoId); err != nil || !kept || signed {
		t.Fatalf("the keychain's draft before base 1: kept %t, signed %t, %v", kept, signed, err)
	}
	if world.store.callCount("CreateGroup") != 0 || len(world.store.groupOwnerRepoIds) != 0 {
		t.Fatal("a draft reached gkm")
	}
	manifest, err := drafted.DeriveKey(sidecar.EvsKeyPurposeManifest, nil)
	if err != nil {
		t.Fatal(err)
	}

	// a kill: the same keychain, nothing else kept
	a.restart()
	again, err := a.client.DraftGroup(world.ctx, world.createArgs())
	if err != nil {
		t.Fatal(err)
	}
	againManifest, err := again.DeriveKey(sidecar.EvsKeyPurposeManifest, nil)
	if err != nil {
		t.Fatal(err)
	}
	if again.GroupId() != drafted.GroupId() || !bytes.Equal(again.TestCommitmentOfKey(), drafted.TestCommitmentOfKey()) ||
		!bytes.Equal(againManifest, manifest) {
		t.Fatal("the draft after a kill holds another group or RK_1")
	}

	formed, err := a.client.CreateGroup(world.ctx, world.createArgs())
	if err != nil {
		t.Fatal(err)
	}
	world.groupId = formed.GroupId()
	tip := world.log.Tip()
	first := world.storedGeneration(tip, 1)
	if formed.GroupId() != drafted.GroupId() || world.store.groupOwnerRepoIds[drafted.GroupId()] != world.repoId {
		t.Fatalf("the group formed is not the drafted one")
	}
	if !bytes.Equal(first.Rotate.GetCommitment(), drafted.TestCommitmentOfKey()) || !bytes.Equal(formed.Commitment(), drafted.Commitment()) {
		t.Fatal("gen/1's C_1 is not H(repo_id, 1, RK_1) of the drafted RK_1")
	}
	if auth := first.Rotate.GetAuth(); auth.GetVersion() != tip.Pin().GetVersion() || auth.GetVersion() == 0 || first.SignerId != world.a.id {
		t.Fatalf("gen/1 signed at %d by %s", auth.GetVersion(), first.SignerId)
	}
	if verdict := world.memberAccepts(tip, 1); !verdict.Passed() {
		t.Errorf("a member's check of gen/1: %+v", verdict)
	}
	if kept, _, err := a.client.TestCreateDraft(world.repoId); err != nil || kept {
		t.Errorf("the draft outlived the group's deliveries: %v", err)
	}
	if held, err := a.client.DraftGroup(world.ctx, world.createArgs()); err != nil || held.GroupId() != drafted.GroupId() ||
		!bytes.Equal(held.Commitment(), drafted.Commitment()) || held.Auth().GetVersion() != tip.Pin().GetVersion() {
		t.Errorf("a draft once the group stands: %v", err)
	}
}

// The device that makes a repo's key wraps it to nobody, itself included. A client of its own beside the first, whose
// records are apart as a migration's are, opens that generation by the key the first one's hold, and by no other key.
func TestAClientWithRecordsOfItsOwnOpensTheKeyItsDeviceMade(t *testing.T) {
	world := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_CONFIG)
	a := world.flows[world.a]
	formed, err := a.client.CreateGroup(world.ctx, world.createArgs())
	if err != nil {
		t.Fatal(err)
	}
	otherWorld := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_CONFIG)
	other, err := otherWorld.flows[otherWorld.a].client.CreateGroup(otherWorld.ctx, otherWorld.createArgs())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		heldKey func(repoId sidecar.Id, generation uint64) *sidecar.EvsRepoKey
		opens   bool
	}{
		{name: "no key elsewhere"},
		{name: "none of this repo's", heldKey: func(repoId sidecar.Id, generation uint64) *sidecar.EvsRepoKey { return nil }},
		{name: "another repo's key", heldKey: func(repoId sidecar.Id, generation uint64) *sidecar.EvsRepoKey { return other }},
		{name: "the key it made", opens: true, heldKey: func(repoId sidecar.Id, generation uint64) *sidecar.EvsRepoKey {
			if repoId != world.repoId || generation != 1 {
				t.Errorf("asked for generation %d of %s", generation, repoId)
			}
			return formed
		}},
	} {
		client, err := sidecar.NewGkmGroupClient(&sidecar.GkmGroupClientArgs{
			SidecarId: a.id, Api: a.api, Sign: a.signer.Sign, Secrets: newGkmFakeSecrets(), HeldKey: c.heldKey, Clock: world.clock,
			ReaderPrivateKey: func(keySha256 []byte) (hpke.PrivateKey, error) { return nil, sidecar.ErrGkmKeyMissing },
		})
		if err != nil {
			t.Fatal(err)
		}
		client.AuthAdvanced(world.log.Tip())
		key, err := client.CurrentRepoKey(world.ctx, world.repoId)
		switch {
		case !c.opens && !errors.Is(err, sidecar.ErrGkmKeyMissing):
			t.Errorf("%s: %v", c.name, err)
		case c.opens && (err != nil || !bytes.Equal(key.TestCommitmentOfKey(), formed.TestCommitmentOfKey())):
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// A key's reader or writer behind a flow that waits on gkm ends with its own context, as a record's loop must when its
// device closes while the lease of the same repo still asks for the first key.
func TestAKeyWaitsForAnotherFlowOnlyWhileItsContextLasts(t *testing.T) {
	world := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_CONFIG)
	client := world.flows[world.a].client
	defer client.TestHoldFlow(world.repoId)()
	for _, c := range []struct {
		name string
		take func(ctx context.Context) (*sidecar.EvsRepoKey, error)
	}{
		{name: "the newest key", take: func(ctx context.Context) (*sidecar.EvsRepoKey, error) {
			return client.CurrentRepoKey(ctx, world.repoId)
		}},
		{name: "a generation's key", take: func(ctx context.Context) (*sidecar.EvsRepoKey, error) { return client.RepoKey(ctx, world.repoId, 1) }},
		{name: "a key to seal to", take: func(ctx context.Context) (*sidecar.EvsRepoKey, error) {
			return client.EnsureWritable(ctx, world.repoId)
		}},
		{name: "a key to deposit to", take: func(ctx context.Context) (*sidecar.EvsRepoKey, error) {
			_, err := client.DropKey(ctx, world.repoId)
			return nil, err
		}},
		{name: "the first group", take: func(ctx context.Context) (*sidecar.EvsRepoKey, error) {
			return client.CreateGroup(ctx, world.createArgs())
		}},
	} {
		ctx, cancel := context.WithCancel(world.ctx)
		ended := make(chan error, 1)
		go func() {
			_, err := c.take(ctx)
			ended <- err
		}()
		cancel()
		select {
		case err := <-ended:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("%s: %v", c.name, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: still waiting after its context ended", c.name)
		}
	}
}

// GenRotate_1 at the genesis state's pin {0, A_0} is refused as KEYS's floor has it, nothing sent to gkm, and the
// draft kept unsigned; at a state past base 1 the same client forms the group over the same draft.
func TestCreateGroupAtTheGenesisStateStillRefusesGenRotateOne(t *testing.T) {
	world := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_CONFIG)
	a := world.flows[world.a]
	client := a.clientAt(gkmGenesisView{FakeGkmAuthView: world.log.Tip()})
	drafted, err := client.DraftGroup(world.ctx, world.createArgs())
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.CreateGroup(world.ctx, world.createArgs())
	if !errors.Is(err, sidecar.ErrGkmMalformed) || !strings.Contains(err.Error(), "auth pin") {
		t.Fatalf("KF1 at the genesis state: %v", err)
	}
	if world.store.callCount("CreateGroup") != 0 || len(world.store.groupOwnerRepoIds) != 0 {
		t.Fatal("a refused GenRotate_1 reached gkm")
	}
	if kept, signed, err := client.TestCreateDraft(world.repoId); err != nil || !kept || signed {
		t.Fatalf("the draft after the refusal: kept %t, signed %t, %v", kept, signed, err)
	}

	client.AuthAdvanced(world.log.Tip())
	formed, err := client.CreateGroup(world.ctx, world.createArgs())
	if err != nil {
		t.Fatalf("KF1 past base 1: %v", err)
	}
	world.groupId = formed.GroupId()
	if formed.GroupId() != drafted.GroupId() || !bytes.Equal(world.storedGeneration(world.log.Tip(), 1).Rotate.GetCommitment(), drafted.TestCommitmentOfKey()) {
		t.Fatal("the group formed past base 1 is not the drafted one")
	}
}

// A 409 for the config group's drafted id ends the creation with ErrGkmDraftTaken, once gkm has shown no form of the repo for
// CreateGroupAbsentTimeout, and draws no other, since a push base 1 names is sealed under it: the draft stays, and the next
// creation posts the same group.
func TestTheConfigGroupsDraftedIdIsNeverDrawnAgain(t *testing.T) {
	world := newGkmBareFlowWorld(t, protocol.RepoKind_REPO_KIND_CONFIG)
	a := world.flows[world.a]
	drafted, err := a.client.DraftGroup(world.ctx, world.createArgs())
	if err != nil {
		t.Fatal(err)
	}
	refused := func() error {
		t.Helper()
		world.store.refuseOnce("CreateGroup", http.StatusConflict)
		_, err := a.client.CreateGroup(world.ctx, world.createArgs())
		if kept, signed, err := a.client.TestCreateDraft(world.repoId); err != nil || !kept || !signed {
			t.Fatalf("the draft after the 409: kept %t, signed %t, %v", kept, signed, err)
		}
		return err
	}
	// a 404 that gkm kept may hide the repo's own group, so the creation waits before it says that the id is taken
	for _, wait := range []time.Duration{0, 5 * time.Second} {
		world.advance(wait)
		if err := refused(); !sidecar.IsGkmStatus(err, http.StatusNotFound) {
			t.Fatalf("a 409 on the drafted id, %v on: %v", wait, err)
		}
	}
	world.advance(sidecar.DefaultGkmSettings().CreateGroupAbsentTimeout)
	if err := refused(); !errors.Is(err, sidecar.ErrGkmDraftTaken) {
		t.Fatalf("a 409 on the drafted id for good: %v", err)
	}
	formed, err := a.client.CreateGroup(world.ctx, world.createArgs())
	if err != nil || formed.GroupId() != drafted.GroupId() || world.store.callCount("CreateGroup") != 4 {
		t.Fatalf("the creation after the 409: %v", err)
	}
}

// Only the config repo's group is drafted, by a device that holds its key, in the process that holds the network's
// state.
func TestDraftGroupRefusesWhatIsNoBootstrap(t *testing.T) {
	world, agent := newGkmCreateWorld(t, protocol.RepoKind_REPO_KIND_CONFIG)
	a := world.flows[world.a]
	general := &sidecar.GkmCreateGroupArgs{RepoId: world.repoId, Kind: protocol.RepoKind_REPO_KIND_GENERAL}
	if _, err := a.client.DraftGroup(world.ctx, general); !errors.Is(err, sidecar.ErrGkmMalformed) {
		t.Errorf("a draft of a general repo's group: %v", err)
	}
	first, err := world.flows[agent].client.DraftGroup(world.ctx, world.createArgs())
	if err != nil || first == nil || first.Generation() != 1 {
		t.Fatalf("an agent's bootstrap draft: %v", err)
	}
	a.stateless = true
	if _, err := a.client.DraftGroup(world.ctx, world.createArgs()); !errors.Is(err, sidecar.ErrGkmUnavailable) {
		t.Errorf("a draft in a process without the network's state: %v", err)
	}
	if kept, _, err := a.client.TestCreateDraft(world.repoId); err != nil || kept {
		t.Errorf("a refused draft was kept: %v", err)
	}
}

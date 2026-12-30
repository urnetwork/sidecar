//go:build !sidecar_http && !js

// BootstrapNetwork's order with the first head on evs's seams (QD-824), on T2's fake api with sidecartest's in-memory
// ref standing in for evs's prepare and commit: KF1's draft, the head's prepare at the genesis state, base 1, the
// device's own S(1) handed on, the repo with its group, and the push sent, in that order; a bootstrap cut short before
// base 1 leaves nothing after the prepare, and its retry runs the whole order again; and the seams' args are held.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The formats a network's first head turns on, as DESIGN-COMPUTE.md 16.6 (QD-1672) and DESIGN.md 7.9 name them, whatever
// else the release implements: a later one, such as implicit_tag_owners or address_moves, is off until it is turned on by
// its own act.
const testFirstHeadAuthFeatures = sidecar.AuthFeatureAgentRepos | sidecar.AuthFeatureComputePolicy |
	sidecar.AuthFeatureListeners | sidecar.AuthFeatureEnclaves | sidecar.AuthFeatureTeamRoles | sidecar.AuthFeatureAgentRequests |
	sidecar.AuthFeatureEnclaveMail | sidecar.AuthFeaturePublishUntilEnded | sidecar.AuthFeatureMailRules

// A publisher whose every base is lost before api takes it: a bootstrap cut short before base 1.
type testBootstrapLostPublisher struct{}

func (self testBootstrapLostPublisher) PublishConfigBase(ctx context.Context, base *sidecar.ConfigBasePublish) (*bridge.AuthPin, error) {
	return nil, errors.New("the base never reached api")
}

// What the first head's seams saw, in order.
type testBootstrapSeams struct {
	t     *testing.T
	world *testWriterWorld
	steps []string
	// the state BaseLanded was handed
	landed *sidecar.ConfigState
}

// First's seams over the world's in-memory ref for device, each step recorded: the draft a generation-1 key of the
// config repo, the prepare the ref's at version 0 held to the genesis state, the commit the ref's.
func (self *testBootstrapSeams) args(device testWriterDevice, publisher sidecar.ConfigBasePublisher) *sidecar.ConfigBootstrapArgs {
	world := self.world
	ref := world.heads.For(device.sidecarId, device.key)
	return &sidecar.ConfigBootstrapArgs{
		NetworkId:         world.networkId,
		OwnerMemberId:     device.memberId,
		SidecarId:         device.sidecarId,
		IdentityPublicKey: device.publicKey(),
		Sign:              device.sign(),
		ConfigRepoId:      world.repoId,
		First: &sidecar.ConfigFirstHead{
			Draft: func(ctx context.Context, genesis *sidecar.ConfigState) (*sidecar.EvsRepoKey, error) {
				self.steps = append(self.steps, "draft")
				if genesis.Pin().GetVersion() != 0 || !genesis.IsConfigWriter(device.sidecarId) {
					self.t.Errorf("the draft's state: %v", genesis.Pin())
				}
				key, _, err := sidecar.NewGkmFirstGeneration(world.repoId, testWriterId("config group"), &sidecar.GkmGenerationArgs{
					Cause: sidecar.GkmCauseRequest, Auth: &bridge.AuthPin{Version: 1, Chain: make([]byte, 32)}, Time: time.UnixMilli(1),
					HoldersSha256: make([]byte, 32),
				})
				return key, err
			},
			Prepare: func(ctx context.Context, key *sidecar.EvsRepoKey, genesis *sidecar.ConfigState, head *sidecar.ConfigHead) (*sidecar.ConfigHeadPush, error) {
				self.steps = append(self.steps, "prepare")
				if key == nil || key.RepoId() != world.repoId || genesis.Pin().GetVersion() != 0 ||
					!slices.Equal(genesis.Genesis().GetConfigRepoId(), world.repoId.Bytes()) {
					self.t.Errorf("the prepare's key or state")
				}
				return ref.PrepareConfigHead(ctx, head, 0)
			},
			Commit: func(ctx context.Context, push *sidecar.ConfigHeadPush) error {
				self.steps = append(self.steps, "commit")
				return ref.CommitConfigHead(ctx, push)
			},
		},
		Publisher:  publisher,
		Projection: world.reader(),
		BaseLanded: func(ctx context.Context, state *sidecar.ConfigState) error {
			self.steps = append(self.steps, "base 1")
			self.landed = state
			return nil
		},
		CreateRepo: func(ctx context.Context) error {
			self.steps = append(self.steps, "repo")
			return nil
		},
		Clock: world.clock,
	}
}

// The first head on evs's seams: draft, prepare at the genesis state, base 1 naming the prepared (1, C_1), the device's
// own S(1) at api's pin with the device a config writer there, the repo, then the push; a reader's catch-up checks
// base 1 over the head the ref holds.
func TestBootstrapNetworkDraftsAndPreparesBeforeBaseOne(t *testing.T) {
	world := newTestWriterWorld(t)
	seams := &testBootstrapSeams{t: t, world: world}
	result, err := sidecar.BootstrapNetwork(world.ctx, seams.args(world.owner, world.publisher()))
	if err != nil || !result.Won {
		t.Fatalf("bootstrap: %v", err)
	}
	if want := []string{"draft", "prepare", "base 1", "repo", "commit"}; !slices.Equal(seams.steps, want) {
		t.Fatalf("the steps %v, want %v", seams.steps, want)
	}
	if result.Pin.GetVersion() != 1 || result.Push == nil || result.Push.Version != 1 || result.State != seams.landed {
		t.Fatalf("the result: pin %v", result.Pin)
	}
	if pin := seams.landed.Pin(); pin.GetVersion() != 1 || !slices.Equal(pin.GetChain(), result.Pin.GetChain()) ||
		!seams.landed.IsConfigWriter(world.owner.sidecarId) || !slices.Equal(seams.landed.Base().GetConfigHeadSha256(), result.Push.Chain[:]) {
		t.Fatalf("the device's own S(1): %v", pin)
	}
	world.genesis = result
	client := world.client()
	if err := client.CatchUp(world.ctx); err != nil || client.Pin().GetVersion() != 1 {
		t.Fatalf("a reader's catch-up to base 1: %v", err)
	}
}

// A bootstrap cut short before base 1 runs nothing past the prepare; its retry drafts and prepares again and lands.
func TestBootstrapNetworkCutShortBeforeBaseOneRetries(t *testing.T) {
	world := newTestWriterWorld(t)
	seams := &testBootstrapSeams{t: t, world: world}
	if _, err := sidecar.BootstrapNetwork(world.ctx, seams.args(world.owner, testBootstrapLostPublisher{})); err == nil {
		t.Fatal("a bootstrap whose base never landed answered")
	}
	if want := []string{"draft", "prepare"}; !slices.Equal(seams.steps, want) {
		t.Fatalf("the steps of a bootstrap cut short %v, want %v", seams.steps, want)
	}
	seams.steps = nil
	result, err := sidecar.BootstrapNetwork(world.ctx, seams.args(world.owner, world.publisher()))
	if err != nil || !result.Won {
		t.Fatalf("the retry: %v", err)
	}
	if want := []string{"draft", "prepare", "base 1", "repo", "commit"}; !slices.Equal(seams.steps, want) {
		t.Fatalf("the retry's steps %v, want %v", seams.steps, want)
	}
}

// The first head goes through evs's seams or a ref, exactly one, and the seams come whole.
func TestBootstrapNetworkHoldsItsFirstHeadSeams(t *testing.T) {
	world := newTestWriterWorld(t)
	seams := &testBootstrapSeams{t: t, world: world}
	both := seams.args(world.owner, world.publisher())
	both.Heads = world.heads.For(world.owner.sidecarId, world.owner.key)
	neither := seams.args(world.owner, world.publisher())
	neither.First = nil
	partial := seams.args(world.owner, world.publisher())
	partial.First.Commit = nil
	for name, args := range map[string]*sidecar.ConfigBootstrapArgs{"both": both, "neither": neither, "no commit": partial} {
		if _, err := sidecar.BootstrapNetwork(world.ctx, args); err == nil {
			t.Errorf("%s: a bootstrap ran", name)
		}
	}
	if len(seams.steps) != 0 {
		t.Errorf("refused args ran %v", seams.steps)
	}
	if tip, err := world.api.Tip(world.ctx, world.networkId); err != nil || tip != nil {
		t.Errorf("a refused bootstrap reached api: %v %v", tip, err)
	}
}

// A first-head fixture whose supplied record has the exact inventory assertion and an authentic synthetic Owner.
type testBootstrapImplicitTagFixture struct {
	world          *testWriterWorld
	seams          *testBootstrapSeams
	calls          *testImplicitTagWriterCalls
	args           *sidecar.ConfigBootstrapArgs
	sealedSettings []byte
	assertion      []byte
	digest         []byte
	signedGenesis  int
	signedSettings int
}

// Prepares both bootstrap providers with counters and a synthetic prospective settings envelope.
func newTestBootstrapImplicitTagFixture(t *testing.T) *testBootstrapImplicitTagFixture {
	t.Helper()
	world := newTestWriterWorld(t)
	seams := &testBootstrapSeams{t: t, world: world}
	calls := &testImplicitTagWriterCalls{
		ConfigHeadRef: world.heads.For(world.owner.sidecarId, world.owner.key), ConfigBasePublisher: world.publisher(),
	}
	args := seams.args(world.owner, calls)
	tags := testImplicitTagWriterMarshal(t, &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
		{Name: "reviewed", AtomId: testWriterId("first head implicit tag fixture").Bytes()},
	}})
	args.Files = map[string][]byte{sidecar.ConfigHeadTagsPath: tags}
	review := append([]byte("urnetwork-sidecar-v1/implicit-tag-inventory\x00"), world.networkId.Bytes()...)
	review = append(review, 1)
	review = binary.BigEndian.AppendUint64(review, uint64(len(tags)))
	digest := sha256.Sum256(append(review, tags...))
	body := testImplicitTagWriterMarshal(t, &protocol.ServiceSettings{
		AuthFeatures: uint32(sidecar.AuthFeaturesImplemented()) | 16, MailStrict: true,
	})
	assertion := protowire.AppendBytes(protowire.AppendTag(nil, 12, protowire.BytesType), digest[:])
	record, err := world.owner.sign()(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SERVICE_SETTINGS, append(body, assertion...))
	if err != nil {
		t.Fatal(err)
	}
	fixture := &testBootstrapImplicitTagFixture{
		world: world, seams: seams, calls: calls, args: args,
		sealedSettings: testImplicitTagWriterMarshal(t, record), assertion: assertion, digest: digest[:],
	}
	sign := args.Sign
	args.Sign = func(purpose string, kind bridge.SignedType, body []byte) (*bridge.Signed, error) {
		signed, err := sign(purpose, kind, body)
		if err != nil {
			return nil, err
		}
		switch kind {
		case bridge.SignedType_SIGNED_GENESIS:
			fixture.signedGenesis++
			fixture.checkSignedGenesis(signed)
		case bridge.SignedType_SIGNED_SERVICE_SETTINGS:
			fixture.signedSettings++
		case bridge.SignedType_SIGNED_PROJECTION_HEADER:
			calls.signedBase.Add(1)
		}
		return signed, nil
	}
	return fixture
}

// Verifies the supplied fixture record against the Genesis Bootstrap actually signed in this attempt.
func (self *testBootstrapImplicitTagFixture) checkSignedGenesis(signed *bridge.Signed) {
	self.world.t.Helper()
	t := self.world.t
	genesis := &bridge.Genesis{}
	if err := proto.Unmarshal(signed.GetBody(), genesis); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(genesis.GetNetworkId(), self.args.NetworkId.Bytes()) ||
		!bytes.Equal(genesis.GetConfigRepoId(), self.args.ConfigRepoId.Bytes()) ||
		!bytes.Equal(genesis.GetOwnerSidecarId(), self.args.SidecarId.Bytes()) ||
		!bytes.Equal(genesis.GetOwnerSidecarId(), signed.GetSignerId()) ||
		!bytes.Equal(genesis.GetOwnerMemberId(), self.args.OwnerMemberId.Bytes()) ||
		!bytes.Equal(genesis.GetOwnerIdentityPublicKey(), self.args.IdentityPublicKey) {
		t.Fatal("the attempt's Genesis does not name its expected network and Owner")
	}
	if err := bridge.VerifySigned(signed, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_GENESIS,
		bridge.SignedKeyAlgDouble, genesis.GetOwnerIdentityPublicKey()); err != nil {
		t.Fatalf("the attempt did not sign its own Genesis: %v", err)
	}
	record := &bridge.Signed{}
	if err := proto.Unmarshal(self.sealedSettings, record); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(record.GetSignerId(), genesis.GetOwnerSidecarId()) {
		t.Fatal("the supplied settings were not signed by that Genesis Owner")
	}
	if err := bridge.VerifySigned(record, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SERVICE_SETTINGS,
		bridge.SignedKeyAlgDouble, genesis.GetOwnerIdentityPublicKey()); err != nil {
		t.Fatalf("the supplied settings signature does not verify: %v", err)
	}
	message, err := sidecar.ParseConfigStatement(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SERVICE_SETTINGS, record.GetBody())
	if err != nil {
		t.Fatal(err)
	}
	settings := message.(*protocol.ServiceSettings)
	if err := sidecar.CheckServiceSettings(settings); err != nil {
		t.Fatalf("the supplied known settings are invalid: %v", err)
	}
	// implicit_tag_inventory_sha256 is field 12 (QD-1801): the assertion reads as the known seal
	if settings.GetAuthFeatures() != uint32(sidecar.AuthFeaturesImplemented())|16 ||
		!bytes.Equal(settings.GetImplicitTagInventorySha256(), self.digest) || len(settings.ProtoReflect().GetUnknown()) != 0 {
		t.Fatal("the supplied record does not carry the reserved bit, supported defaults and exact inventory seal")
	}
}

// Checks the actual first-head refusal before either provider can draft, prepare, post a BASE or commit.
func (self *testBootstrapImplicitTagFixture) requireRefusal() {
	self.world.t.Helper()
	t := self.world.t
	result, err := sidecar.BootstrapNetwork(self.world.ctx, self.args)
	if result != nil || !errors.Is(err, sidecar.ErrConfigRule) || !strings.Contains(err.Error(), "requires separate confirmation after the first base") {
		t.Fatalf("the first settings did not get their provisioning refusal: %v", err)
	}
	if self.signedGenesis != 1 {
		t.Fatal("the fixture did not inspect the attempt's actual signed Genesis")
	}
	if calls := self.calls.counts(); calls != ([5]int64{}) || len(self.seams.steps) != 0 || self.seams.landed != nil {
		t.Fatalf("the refused bootstrap reached ref, BASE or activation operations: %v %v", calls, self.seams.steps)
	}
	tip, err := self.world.api.Tip(self.world.ctx, self.world.networkId)
	if err != nil || tip != nil || self.world.heads.Version() != 0 {
		t.Fatalf("the refused bootstrap created a BASE or ref: %v", err)
	}
}

// A flagged record supplied in Files cannot reach the initializer or either first-head provider.
func TestBootstrapNetworkRefusesImplicitTagSettingsInFiles(t *testing.T) {
	for _, native := range []bool{true, false} {
		fixture := newTestBootstrapImplicitTagFixture(t)
		fixture.args.Files[sidecar.ConfigHeadServiceSettingsPath] = fixture.sealedSettings
		if native {
			fixture.args.First.Initialize = func(_ context.Context, _ *sidecar.ConfigState, head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
				t.Error("bootstrap exposed a flagged supplied record to its initializer")
				return head, nil
			}
		} else {
			fixture.args.First = nil
			fixture.args.Heads = fixture.calls
		}
		fixture.requireRefusal()
		if fixture.signedSettings != 0 || !bytes.Equal(fixture.args.Files[sidecar.ConfigHeadServiceSettingsPath], fixture.sealedSettings) {
			t.Fatal("the supplied first record was signed again or changed")
		}
	}
}

// The native first-policy initializer cannot add bit 16 after receiving ordinary defaults.
func TestBootstrapNetworkRefusesInitializedImplicitTagSettings(t *testing.T) {
	fixture := newTestBootstrapImplicitTagFixture(t)
	called := 0
	// the first head's defaults, without implicit_tag_owners, which only a reviewed activation turns on (QD-1801)
	historic := uint32(testFirstHeadAuthFeatures)
	fixture.args.First.Initialize = func(_ context.Context, _ *sidecar.ConfigState, head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		called++
		settings, _, err := head.ServiceSettings()
		if err != nil || historic&16 != 0 || settings.GetAuthFeatures() != historic {
			t.Fatalf("the initializer saw %s, not the ordinary defaults %s: %v",
				sidecar.AuthFeature(settings.GetAuthFeatures()), sidecar.AuthFeature(historic), err)
		}
		return head.WithFile(sidecar.ConfigHeadServiceSettingsPath, fixture.sealedSettings)
	}
	fixture.requireRefusal()
	wantSettings := 0
	if historic != 0 {
		wantSettings = 1
	}
	if called != 1 || fixture.signedSettings != wantSettings {
		t.Fatal("the initializer's flagged record was not refused before another settings signature")
	}

	fixture.args.First.Initialize = func(_ context.Context, _ *sidecar.ConfigState, head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return head, nil
	}
	result, err := sidecar.BootstrapNetwork(fixture.world.ctx, fixture.args)
	if err != nil || result == nil || !result.Won || result.Pin.GetVersion() != 1 || uint32(result.State.AuthFeatures()) != historic {
		t.Fatalf("ordinary initialization did not reach BASE 1 with the supported defaults: %v", err)
	}
	if want := []string{"draft", "prepare", "base 1", "repo", "commit"}; !slices.Equal(fixture.seams.steps, want) {
		t.Fatalf("ordinary bootstrap ran %v, expected %v", fixture.seams.steps, want)
	}
}

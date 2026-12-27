//go:build !sidecar_http && !js

// ConfigWriter keeps implicit_tag_owners outside the config ref and BASE unless the head's settings seal its own tags
// file (QD-1801): a flagged record sealing no inventory, or another one, is refused before any head or BASE operation,
// and one sealing the head's exact inventory publishes a BASE that projects the list. The config ref and publisher are
// the in-process writer fixtures, using synthetic authority only.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"sync/atomic"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Records the ordinary ref and BASE operations before forwarding them to the writer's fixtures.
type testImplicitTagWriterCalls struct {
	sidecar.ConfigHeadRef
	sidecar.ConfigBasePublisher
	prepared   atomic.Int64
	committed  atomic.Int64
	readPushes atomic.Int64
	signedBase atomic.Int64
	published  atomic.Int64
}

// Records preparation before any fixture ref push is signed.
func (self *testImplicitTagWriterCalls) PrepareConfigHead(ctx context.Context, head *sidecar.ConfigHead, version uint64) (*sidecar.ConfigHeadPush, error) {
	self.prepared.Add(1)
	return self.ConfigHeadRef.PrepareConfigHead(ctx, head, version)
}

// Records a ref commit and lets the normal fixture apply it.
func (self *testImplicitTagWriterCalls) CommitConfigHead(ctx context.Context, push *sidecar.ConfigHeadPush) error {
	self.committed.Add(1)
	return self.ConfigHeadRef.CommitConfigHead(ctx, push)
}

// Records the push history read that supplies a BASE's config history.
func (self *testImplicitTagWriterCalls) ConfigHeadPushes(ctx context.Context, after uint64, through uint64) ([][]byte, error) {
	self.readPushes.Add(1)
	return self.ConfigHeadRef.ConfigHeadPushes(ctx, after, through)
}

// Records a BASE post before the in-process API checks it.
func (self *testImplicitTagWriterCalls) PublishConfigBase(ctx context.Context, base *sidecar.ConfigBasePublish) (*bridge.AuthPin, error) {
	self.published.Add(1)
	return self.ConfigBasePublisher.PublishConfigBase(ctx, base)
}

// Counts of the five operations the preflight must precede.
func (self *testImplicitTagWriterCalls) counts() [5]int64 {
	return [5]int64{self.prepared.Load(), self.committed.Load(), self.readPushes.Load(), self.signedBase.Load(), self.published.Load()}
}

// A normal full client, its writer, and the observed ref and API.
type testImplicitTagWriterWorld struct {
	world  *testWriterWorld
	client *sidecar.ConfigClient
	writer *sidecar.ConfigWriter
	calls  *testImplicitTagWriterCalls
}

// Starts the normal owner and writer against the in-process ref and sequencer, every base compiled by the writer
// world's pass-through compile.
func newTestImplicitTagWriterWorld(t *testing.T) *testImplicitTagWriterWorld {
	t.Helper()
	return newTestImplicitTagWriterWorldWith(t, nil)
}

// As newTestImplicitTagWriterWorld, every base from the network's first compiled by aclCompile, nil for the writer
// world's pass-through compile, which projects no list.
func newTestImplicitTagWriterWorldWith(t *testing.T, aclCompile sidecar.ConfigAclCompiler) *testImplicitTagWriterWorld {
	t.Helper()
	world := newTestWriterWorld(t)
	if aclCompile != nil {
		t.Cleanup(sidecar.RegisterConfigAclCompiler(aclCompile))
	}
	world.started()
	client := world.client()
	world.caughtUp(client)
	calls := &testImplicitTagWriterCalls{
		ConfigHeadRef: world.heads.For(world.owner.sidecarId, world.owner.key), ConfigBasePublisher: world.publisher(),
	}
	settings := sidecar.DefaultConfigWriterSettings()
	settings.Clock = world.clock
	settings.Log = sidecar.NewNoopLogger()
	settings.Random = func() float64 { return 0.5 }
	sign := world.owner.sign()
	writer, err := sidecar.NewConfigWriter(world.ctx, &sidecar.ConfigWriterArgs{
		Client: client, SidecarId: world.owner.sidecarId, Heads: calls, Publisher: calls, Settings: settings,
		Sign: func(purpose string, kind bridge.SignedType, body []byte) (*bridge.Signed, error) {
			if kind == bridge.SignedType_SIGNED_PROJECTION_HEADER {
				calls.signedBase.Add(1)
			}
			return sign(purpose, kind, body)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	return &testImplicitTagWriterWorld{world: world, client: client, writer: writer, calls: calls}
}

// Reads the exact head the ordinary ref serves.
func (self *testImplicitTagWriterWorld) head() (*sidecar.ConfigHead, uint64, [sha256.Size]byte) {
	self.world.t.Helper()
	head, version, chain, err := self.calls.CurrentConfigHead(self.world.ctx)
	if err != nil {
		self.world.t.Fatal(err)
	}
	return head, version, chain
}

// Edits a file through the real ordinary writer and waits for its full client to accept the BASE.
func (self *testImplicitTagWriterWorld) saveFile(path string, raw []byte) {
	self.world.t.Helper()
	if _, err := self.writer.SaveHead(self.world.ctx, func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return head.WithFile(path, raw)
	}); err != nil {
		self.world.t.Fatal(err)
	}
}

// Encodes a signed test body as received by the ordinary config head.
func (self *testImplicitTagWriterWorld) signSettings(body []byte) []byte {
	self.world.t.Helper()
	t := self.world.t
	kind := bridge.SignedType_SIGNED_SERVICE_SETTINGS
	purpose, ok := sidecar.ConfigStatementPurpose(kind)
	if !ok {
		t.Fatal("no registered purpose for a settings record")
	}
	signed, err := self.world.owner.sign()(purpose, kind, body)
	if err != nil {
		t.Fatal(err)
	}
	return testImplicitTagWriterMarshal(t, signed)
}

// The deterministic bytes the fixture signer receives or returns.
func testImplicitTagWriterMarshal(t *testing.T, message proto.Message) []byte {
	t.Helper()
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The ordinary tag id the canonical inventory names.
func testImplicitTagWriterReviewedId() sidecar.Id {
	return testWriterId("ordinary implicit tag fixture")
}

// A genuine record over a canonical inventory that this full client has already accepted: implicit_tag_owners on,
// and implicit_tag_inventory_sha256 holding seal's answer for the inventory's independently derived commitment.
func (self *testImplicitTagWriterWorld) prospectiveSettings(seal func(digest [sha256.Size]byte) []byte) []byte {
	self.world.t.Helper()
	t := self.world.t
	canonicalTags := testImplicitTagWriterMarshal(t, &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
		{Name: "reviewed", AtomId: testImplicitTagWriterReviewedId().Bytes()},
	}})
	if head, _, _ := self.head(); !bytes.Equal(head.File(sidecar.ConfigHeadTagsPath), canonicalTags) {
		self.saveFile(sidecar.ConfigHeadTagsPath, canonicalTags)
	}
	head, version, chain := self.head()
	state := self.client.State()
	if state.Base().GetConfigVersion() != version || !bytes.Equal(state.Base().GetConfigHeadSha256(), chain[:]) {
		t.Fatal("the tag inventory is outside the accepted BASE")
	}
	rawTags, err := head.ReadFile(sidecar.ConfigHeadTagsPath)
	if err != nil || !head.HasFile(sidecar.ConfigHeadTagsPath) || !bytes.Equal(rawTags, canonicalTags) {
		t.Fatal("the ref does not hold the exact reviewed canonical tags")
	}
	genesis, signedGenesis := head.Genesis()
	if !proto.Equal(genesis, state.Genesis()) || bridge.GenesisChain(signedGenesis) != self.world.genesis.GenesisChain {
		t.Fatal("the ref's Genesis did not match the client's authenticated network")
	}
	if head.HasFile(sidecar.ConfigHeadPolicyPath) ||
		state.Member(self.world.owner.memberId).GetRole() != bridge.MemberRole_MEMBER_ROLE_OWNER ||
		!state.IsConfigWriter(self.world.owner.sidecarId) {
		t.Fatal("the fixture does not hold a live writer on an implicit-policy network")
	}

	// Independently derive the seal from the exact accepted inventory, including the present flag.
	input := append([]byte("urnetwork-sidecar-v1/implicit-tag-inventory\x00"), genesis.GetNetworkId()...)
	input = append(input, 1)
	input = binary.BigEndian.AppendUint64(input, uint64(len(rawTags)))
	digest := sha256.Sum256(append(input, rawTags...))
	current, _, err := head.ServiceSettings()
	if err != nil || current == nil || current.GetAuthFeatures() != uint32(state.AuthFeatures()) ||
		current.GetAuthFeatures() != uint32(testFirstHeadAuthFeatures) ||
		current.GetAuthFeatures()&16 != 0 {
		t.Fatalf("the accepted head carries %s, not its normal mask %s: %v",
			sidecar.AuthFeature(current.GetAuthFeatures()), testFirstHeadAuthFeatures, err)
	}
	expected := proto.Clone(current).(*protocol.ServiceSettings)
	expected.AuthFeatures |= 16
	expected.ImplicitTagInventorySha256 = seal(digest)
	envelope := self.signSettings(testImplicitTagWriterMarshal(t, expected))
	candidate, err := head.WithFile(sidecar.ConfigHeadServiceSettingsPath, envelope)
	if err != nil {
		t.Fatal(err)
	}
	settings, signed, err := candidate.ServiceSettings()
	if err != nil {
		t.Fatal(err)
	}
	if signed == nil || !bytes.Equal(signed.GetSignerId(), genesis.GetOwnerSidecarId()) {
		t.Fatal("the prospective settings do not carry the authenticated Owner")
	}
	if err := bridge.VerifySigned(signed, bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_SERVICE_SETTINGS,
		bridge.SignedKeyAlgDouble, genesis.GetOwnerIdentityPublicKey()); err != nil {
		t.Fatalf("prospective settings signature: %v", err)
	}
	if err := sidecar.CheckServiceSettings(settings); err != nil {
		t.Fatalf("prospective known settings: %v", err)
	}
	if settings.GetAuthFeatures() != expected.GetAuthFeatures() ||
		!bytes.Equal(candidate.File(sidecar.ConfigHeadServiceSettingsPath), envelope) ||
		!bytes.Equal(candidate.File(sidecar.ConfigHeadTagsPath), rawTags) ||
		!bytes.Equal(settings.GetImplicitTagInventorySha256(), expected.GetImplicitTagInventorySha256()) ||
		len(settings.ProtoReflect().GetUnknown()) != 0 {
		t.Fatal("the prospective record does not carry the exact original envelope and seal")
	}
	return envelope
}

// The seal of the inventory reviewed.
func testImplicitTagWriterSealed(digest [sha256.Size]byte) []byte {
	return bytes.Clone(digest[:])
}

// No seal.
func testImplicitTagWriterUnsealed([sha256.Size]byte) []byte {
	return nil
}

// The seal of another inventory.
func testImplicitTagWriterOtherSeal(digest [sha256.Size]byte) []byte {
	other := sha256.Sum256(digest[:])
	return other[:]
}

// Verifies a refusal, want, happened before any head or BASE-producing operation and left both positions exact.
func (self *testImplicitTagWriterWorld) requireVeto(want error, publish func() (*bridge.AuthPin, error)) {
	self.world.t.Helper()
	self.requireVetoReading(0, want, publish)
}

// requireVeto's, of a writer that reads the push history readCount times first, which moves nothing.
func (self *testImplicitTagWriterWorld) requireVetoReading(readCount int64, want error, publish func() (*bridge.AuthPin, error)) {
	self.world.t.Helper()
	world := self.world
	before, version, chain := self.head()
	wantCalls := self.calls.counts()
	wantCalls[2] += readCount
	beforeState := self.client.State()
	oldTip, err := world.api.Tip(world.ctx, world.networkId)
	if err != nil {
		world.t.Fatal(err)
	}
	pin, refusal := publish()
	after, newVersion, newChain := self.head()
	newTip, err := world.api.Tip(world.ctx, world.networkId)
	if err != nil {
		world.t.Fatal(err)
	}
	if pin != nil || !errors.Is(refusal, want) {
		world.t.Errorf("the ordinary writer did not refuse the unsealed feature: %v", refusal)
	}
	if after != before || newVersion != version || newChain != chain || self.client.State() != beforeState || !proto.Equal(newTip, oldTip) {
		world.t.Error("the refused write moved the ref or authorization log")
	}
	if calls := self.calls.counts(); calls != wantCalls {
		world.t.Errorf("prepare, commit, push history, BASE signature, BASE post counts are %v, not %v", calls, wantCalls)
	}
}

// A valid Owner-signed flagged record sealing no inventory, or another one, cannot prepare or commit an ordinary head;
// one sealing the head's own inventory publishes a BASE whose rows list the reviewed id, and an edit of the tags file
// afterwards is refused until the new inventory is sealed (reviewed and activated again). Every base is ACL's own
// compile, which projects the list.
func TestConfigWriterPublishesOnlyASealedBit16(t *testing.T) {
	fixture := newTestImplicitTagWriterWorldWith(t, sidecartest.AclAdmissionCompile)
	for _, seal := range []func([sha256.Size]byte) []byte{testImplicitTagWriterUnsealed, testImplicitTagWriterOtherSeal} {
		signed := fixture.prospectiveSettings(seal)
		fixture.requireVeto(sidecar.ErrImplicitTagInventoryUnsealed, func() (*bridge.AuthPin, error) {
			return fixture.writer.SaveHead(fixture.world.ctx, func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
				return head.WithFile(sidecar.ConfigHeadServiceSettingsPath, signed)
			})
		})
	}

	signed := fixture.prospectiveSettings(testImplicitTagWriterSealed)
	fixture.saveFile(sidecar.ConfigHeadServiceSettingsPath, signed)
	_, version, chain := fixture.head()
	state := fixture.world.caughtUp(fixture.world.client())
	aclRows := &protocol.AclRows{}
	if err := proto.Unmarshal(state.Rows().GetAcl(), aclRows); err != nil {
		t.Fatal(err)
	}
	listed := aclRows.GetImplicitAdmissionTagIds()
	if !state.AuthFeatureOn(sidecar.AuthFeatureImplicitTagOwners) || state.Base().GetConfigVersion() != version ||
		!bytes.Equal(state.Base().GetConfigHeadSha256(), chain[:]) || len(listed) != 1 ||
		!bytes.Equal(listed[0], testImplicitTagWriterReviewedId().Bytes()) {
		t.Fatalf("the sealed activation did not land as a BASE listing the reviewed id: %x", listed)
	}

	edited := testImplicitTagWriterMarshal(t, &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
		{Name: "reviewed", AtomId: testImplicitTagWriterReviewedId().Bytes()},
		{Name: "unreviewed", AtomId: testWriterId("unreviewed implicit tag fixture").Bytes()},
	}})
	fixture.requireVeto(sidecar.ErrImplicitTagInventoryUnsealed, func() (*bridge.AuthPin, error) {
		return fixture.writer.SaveHead(fixture.world.ctx, func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
			return head.WithFile(sidecar.ConfigHeadTagsPath, edited)
		})
	})
}

// The fold writer cannot publish an existing flagged pending head sealing no inventory, and an ordinary repair can
// supersede it.
func TestConfigWriterRefusesPendingBit16AndAllowsRepair(t *testing.T) {
	fixture := newTestImplicitTagWriterWorld(t)
	signed := fixture.prospectiveSettings(testImplicitTagWriterUnsealed)
	accepted, version, chain := fixture.head()
	kept := accepted.File(sidecar.ConfigHeadServiceSettingsPath)
	mask := fixture.client.State().AuthFeatures()
	pending, err := accepted.WithFile(sidecar.ConfigHeadServiceSettingsPath, signed)
	if err != nil {
		t.Fatal(err)
	}
	ref := fixture.calls.ConfigHeadRef
	push, err := ref.PrepareConfigHead(fixture.world.ctx, pending, version)
	if err != nil {
		t.Fatal(err)
	}
	if err := ref.CommitConfigHead(fixture.world.ctx, push); err != nil {
		t.Fatal(err)
	}
	if _, current, _ := fixture.head(); current != version+1 || current != push.Version {
		t.Fatal("the fixture ref did not contain the pending head")
	}
	// the head is another push than the base's, so the writer reads who pushed it before it judges the head
	fixture.requireVetoReading(1, sidecar.ErrImplicitTagInventoryUnsealed, func() (*bridge.AuthPin, error) {
		return fixture.writer.PublishBase(fixture.world.ctx, false)
	})
	fixture.saveFile(sidecar.ConfigHeadServiceSettingsPath, kept)
	repaired, repairedVersion, repairedChain := fixture.head()
	state := fixture.world.caughtUp(fixture.world.client())
	if repairedVersion != push.Version+1 || state.Base().GetConfigVersion() != repairedVersion ||
		!bytes.Equal(state.Base().GetConfigHeadSha256(), repairedChain[:]) || state.AuthFeatures() != mask ||
		!bytes.Equal(repaired.File(sidecar.ConfigHeadServiceSettingsPath), kept) {
		t.Fatal("the repair did not land exactly as an ordinary unflagged BASE")
	}
	old, err := fixture.world.heads.ReadConfigHead(fixture.world.ctx, version, chain[:])
	if err != nil || !bytes.Equal(old.File(sidecar.ConfigHeadServiceSettingsPath), kept) {
		t.Fatalf("the accepted ancestor was not retained exactly: %v", err)
	}
	heldPending, err := fixture.world.heads.ReadConfigHead(fixture.world.ctx, push.Version, push.Chain[:])
	if err != nil || !bytes.Equal(heldPending.File(sidecar.ConfigHeadServiceSettingsPath), signed) {
		t.Fatalf("the repair discarded the unsupported pending head's original bytes: %v", err)
	}
}

// Absent settings and pre-feature opaque fields still work through ordinary publication and full replay.
func TestConfigWriterPreservesAbsentAndLegacySettings(t *testing.T) {
	sidecar.WithAuthFeaturesImplementedForTest(t, 0, nil)
	fixture := newTestImplicitTagWriterWorld(t)
	head, _, _ := fixture.head()
	if head.HasFile(sidecar.ConfigHeadServiceSettingsPath) {
		t.Fatal("the zero-bit fixture should start without a settings record")
	}
	beforeCalls := fixture.calls.counts()
	if _, err := fixture.writer.PublishBase(fixture.world.ctx, false); !errors.Is(err, sidecar.ErrConfigWriterNothing) ||
		fixture.calls.counts() != beforeCalls {
		t.Fatalf("the unchanged head did not keep its no-work path: %v", err)
	}
	fixture.saveFile(sidecar.ConfigHeadPolicyPath, []byte("{\"grants\": []}"))
	head, _, _ = fixture.head()
	if head.HasFile(sidecar.ConfigHeadServiceSettingsPath) || fixture.client.State().AuthFeatures() != 0 {
		t.Fatal("an ordinary edit introduced settings or features on the absent-settings head")
	}

	// A last explicit zero in known field 11 is effective. Field 12 carries its historical mixed bytes: its last
	// length-delimited occurrence, empty, is the known seal (none), and the varint occurrence stays unknown.
	body := testImplicitTagWriterMarshal(t, &protocol.ServiceSettings{AuthFeatures: 16, MailStrict: true})
	body = protowire.AppendBytes(protowire.AppendTag(body, 12, protowire.BytesType), []byte("legacy opaque value"))
	body = protowire.AppendVarint(protowire.AppendTag(body, 12, protowire.VarintType), 9)
	body = protowire.AppendVarint(protowire.AppendTag(body, 11, protowire.VarintType), 0)
	body = protowire.AppendBytes(protowire.AppendTag(body, 12, protowire.BytesType), []byte{})
	envelope := fixture.signSettings(body)
	digest := sha256.Sum256(envelope)
	fixture.saveFile(sidecar.ConfigHeadServiceSettingsPath, envelope)
	fixture.saveFile(sidecar.ConfigHeadPolicyPath, []byte("{\"grants\": [], \"requests\": []}"))
	final, version, chain := fixture.head()
	state := fixture.world.caughtUp(fixture.world.client())
	shown := state.TeamSettings()
	settings, _, err := final.ServiceSettings()
	retained, readErr := final.ReadFile(sidecar.ConfigHeadServiceSettingsPath)
	if err != nil || readErr != nil || !bytes.Equal(retained, envelope) || sha256.Sum256(retained) != digest ||
		!shown.Known || !shown.MailStrict || settings.GetAuthFeatures() != 0 || state.AuthFeatures() != 0 ||
		state.Base().GetConfigVersion() != version || !bytes.Equal(state.Base().GetConfigHeadSha256(), chain[:]) {
		t.Fatalf("the unrelated save changed the original wire record or its known settings: %v %v", err, readErr)
	}
}

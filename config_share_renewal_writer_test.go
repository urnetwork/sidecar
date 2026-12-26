//go:build !sidecar_http && !js && !ios_extension

// The one change of a network's config that nobody confirms, a share's renewed signer (config_share_renewal.go; decision
// 1438), through a real writer and real readers on the fake api: what it changes, what it waits for, and what it is
// refused for by the writer, by api and by a reader of the head.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A network whose owner's device took a share, with the base that holds its first signer, of generation 2.
type testRenewalWorld struct {
	*testWriterWorld
	client  *sidecar.ConfigClient
	judge   *sidecar.BridgeBodyJudge
	keyring *sidecar.BridgeShareKeyring
	shareId sidecar.Id
}

func newTestRenewalWorld(t *testing.T) *testRenewalWorld {
	t.Helper()
	world := &testRenewalWorld{testWriterWorld: newTestWriterWorld(t), keyring: sidecar.TestingBridgeShareKeyring(t), shareId: testWriterId("a renewed share")}
	world.started()
	world.client, world.judge = world.reads()
	header := world.header()
	sealed, err := sidecar.SealConfigBody(sidecar.TestingConfigSealKey(1), sidecar.NewConfigSealContext(bridge.SignedType_SIGNED_BRIDGE_ALIAS, header), &bridge.BridgeAliasBody{
		ShareId: world.shareId.Bytes(), AliasPrefix: &bridge.BridgeIpv4Prefix{Address: 100<<24 | 80<<16 | 200<<8, Length: 24},
		Host: testWriterId("the other network's host").Bytes(), SharingNetworkId: testWriterId("the other network").Bytes(),
	}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.api.AppendStatement(world.ctx, world.networkId, world.statement(world.owner, bridge.SignedType_SIGNED_BRIDGE_ALIAS, &bridge.BridgeAlias{Header: header, SealedBody: sealed})); err != nil {
		t.Fatal(err)
	}
	if _, err := world.keyring.Create(world.ctx, world.shareId); err != nil {
		t.Fatal(err)
	}
	world.caughtUp(world.client)
	writer := world.writes(world.owner, nil)
	if _, err := writer.SaveHead(world.ctx, world.edit(sidecar.ConfigHeadBridgeSharePath(world.shareId), world.signer(2))); err != nil {
		t.Fatal(err)
	}
	return world
}

// A full reader that opens bridge bodies.
func (self *testRenewalWorld) reads() (*sidecar.ConfigClient, *sidecar.BridgeBodyJudge) {
	self.t.Helper()
	client, judge := self.bridgeClient()
	judge.RepoKeyAt = func(generation uint64) *sidecar.EvsRepoKey {
		if generation != 1 {
			return nil
		}
		return sidecar.TestingConfigSealKey(generation)
	}
	return client, judge
}

// A writer of device's over the world's reader, publishing through publisher, the world's when nil.
func (self *testRenewalWorld) writes(device testWriterDevice, publisher sidecar.ConfigBasePublisher) *sidecar.ConfigWriter {
	self.t.Helper()
	settings := sidecar.DefaultConfigWriterSettings()
	settings.Clock = self.clock
	settings.Random = func() float64 { return 0 }
	settings.Log = sidecar.NewNoopLogger()
	if publisher == nil {
		publisher = self.publisher()
	}
	writer, err := sidecar.NewConfigWriter(self.ctx, &sidecar.ConfigWriterArgs{
		SidecarId: device.sidecarId, Sign: device.sign(), Client: self.client, Heads: self.heads.For(device.sidecarId, device.key),
		Publisher: publisher, Settings: settings, BridgeFold: self.judge.Fold,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(writer.Close)
	return writer
}

func (self *testRenewalWorld) signer(generation uint64) []byte {
	self.t.Helper()
	file, err := self.keyring.Certify(self.ctx, self.shareId, generation)
	if err != nil {
		self.t.Fatal(err)
	}
	fileBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(file)
	if err != nil {
		self.t.Fatal(err)
	}
	return fileBytes
}

func (self *testRenewalWorld) edit(path string, data []byte) func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
	return func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) { return head.WithFile(path, data) }
}

func (self *testRenewalWorld) head(state *sidecar.ConfigState) *sidecar.ConfigHead {
	self.t.Helper()
	head, err := self.heads.ReadConfigHead(self.ctx, state.Base().GetConfigVersion(), state.Base().GetConfigHeadSha256())
	if err != nil {
		self.t.Fatal(err)
	}
	return head
}

// Another owner, with a device of their own that they agreed to by the invite they came with.
func (self *testRenewalWorld) secondOwner() testWriterDevice {
	self.t.Helper()
	if _, err := self.admitMember("second owner"); err != nil {
		self.t.Fatal(err)
	}
	device := testWriterDeviceOf("second owner's device", testWriterId("second owner"))
	if _, err := self.api.AppendStatement(self.ctx, self.networkId, self.statement(self.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		Header: self.header(), NetworkId: self.networkId.Bytes(), SidecarId: device.sidecarId.Bytes(),
		IdentityPublicKey: device.publicKey(), IdentityAlg: "mldsa65-ed25519", MemberId: device.memberId.Bytes(),
		Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED),
	})); err != nil {
		self.t.Fatal(err)
	}
	if err := self.administered(self.owner, self.owner.memberId, device.memberId); err != nil {
		self.t.Fatal(err)
	}
	return device
}

// The Owners from now on, as signer says.
func (self *testRenewalWorld) administered(signer testWriterDevice, owners ...sidecar.Id) error {
	set := &protocol.AdminSet{Header: self.header()}
	for _, owner := range owners {
		set.Owners = append(set.Owners, owner.Bytes())
	}
	_, err := self.api.AppendStatement(self.ctx, self.networkId, self.statement(signer, bridge.SignedType_SIGNED_ADMIN_SET, set))
	return err
}

// A renewal lands as a base over the same fold and rows, whose head differs in the signer's file alone, and every reader
// takes it: the writer's, one that starts at it, and one that was there before with no writer. What the log did since
// the last base stays in its tail.
func TestAShareRenewalLandsAndChangesTheSignerAlone(t *testing.T) {
	world := newTestRenewalWorld(t)
	path := sidecar.ConfigHeadBridgeSharePath(world.shareId)
	bystander, _ := world.reads()
	world.caughtUp(bystander)
	if _, err := world.admitMember("since the base"); err != nil {
		t.Fatal(err)
	}
	before := world.caughtUp(world.client)
	headBefore := world.head(before)
	renewed := world.signer(3)
	writer := world.writes(world.owner, nil)
	if _, err := writer.RenewShareSigner(world.ctx, world.shareId, renewed); err != nil {
		t.Fatal(err)
	}
	after := world.caughtUp(world.client)
	base := after.Base()
	if !bytes.Equal(base.GetShareRenewal().GetShareId(), world.shareId.Bytes()) || base.GetFoldedThrough() != before.Base().GetFoldedThrough() ||
		!bytes.Equal(base.GetRowsSha256(), before.Base().GetRowsSha256()) || base.GetConfigVersion() != before.Base().GetConfigVersion()+1 {
		t.Fatalf("the renewal's base: %+v", base)
	}
	head := world.head(after)
	for _, name := range head.Paths() {
		if name != path && !bytes.Equal(head.File(name), headBefore.File(name)) {
			t.Errorf("the renewal changed %s", name)
		}
	}
	if len(head.Paths()) != len(headBefore.Paths()) || !bytes.Equal(head.File(path), renewed) {
		t.Error("the renewal's head holds other files, or another signer")
	}
	if after.Member(testWriterId("since the base")) == nil {
		t.Error("the member let in since the base is gone")
	}
	starter, _ := world.reads()
	for name, client := range map[string]*sidecar.ConfigClient{"a bystander": bystander, "a reader that starts now": starter} {
		if state := world.caughtUp(client); client.Fork() != nil || !proto.Equal(state.Pin(), after.Pin()) {
			t.Errorf("%s stands elsewhere: %v", name, client.Fork())
		}
	}
	// and again, over its own renewal
	if _, err := writer.RenewShareSigner(world.ctx, world.shareId, world.signer(3)); err != nil {
		t.Fatalf("a second renewal: %v", err)
	}
}

// The writer signs nothing for a share no person's yes put in the config, for another ShareKey's or an older signer, for
// a device that did not take the share, and while somebody's change of the config waits for its base.
func TestAShareRenewalSignsNothingElse(t *testing.T) {
	world := newTestRenewalWorld(t)
	second := world.secondOwner()
	world.caughtUp(world.client)
	tip, err := world.api.Tip(world.ctx, world.networkId)
	if err != nil {
		t.Fatal(err)
	}
	version := world.heads.Version()
	writer := world.writes(world.owner, nil)
	for _, c := range []struct {
		name    string
		writer  *sidecar.ConfigWriter
		shareId sidecar.Id
		file    []byte
	}{
		{name: "a share with no signer yet", writer: writer, shareId: testWriterId("another share"), file: world.signer(3)},
		{name: "an older generation", writer: writer, shareId: world.shareId, file: world.signer(1)},
		{name: "no signer at all", writer: writer, shareId: world.shareId},
		{name: "no share's file", writer: writer, shareId: world.shareId, file: []byte("a policy")},
		{name: "another admin's device", writer: world.writes(second, nil), shareId: world.shareId, file: world.signer(3)},
	} {
		if _, err := c.writer.RenewShareSigner(world.ctx, c.shareId, c.file); !errors.Is(err, sidecar.ErrConfigShareRenewal) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// somebody pushed a change whose base is not there yet
	ref := world.heads.For(second.sidecarId, second.key)
	head, held, _, err := ref.CurrentConfigHead(world.ctx)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := head.WithFile(sidecar.ConfigHeadNamesPath, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	push, err := ref.PrepareConfigHead(world.ctx, pending, held)
	if err != nil {
		t.Fatal(err)
	}
	if err := ref.CommitConfigHead(world.ctx, push); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.RenewShareSigner(world.ctx, world.shareId, world.signer(3)); !errors.Is(err, sidecar.ErrConfigShareRenewalWaits) {
		t.Errorf("over a change that waits for its base: %v", err)
	}
	now, err := world.api.Tip(world.ctx, world.networkId)
	if err != nil || !proto.Equal(now, tip) || world.heads.Version() != version+1 {
		t.Errorf("a refused renewal published or pushed: %v", err)
	}
}

// A person demoted between the renewal's plan and its landing: the base loses its position to the demotion, is planned
// again on the newest log, and is refused there, so no renewal follows a demotion.
func TestAShareRenewalLosesToADemotion(t *testing.T) {
	world := newTestRenewalWorld(t)
	second := world.secondOwner()
	world.caughtUp(world.client)
	publisher, demoted := world.publisher(), false
	publisher.Before = func(ctx context.Context) {
		if !demoted {
			demoted = true
			if err := world.administered(second, second.memberId); err != nil {
				t.Error(err)
			}
		}
	}
	before := world.client.State().Base().GetVersion()
	if _, err := world.writes(world.owner, publisher).RenewShareSigner(world.ctx, world.shareId, world.signer(3)); err == nil || !demoted {
		t.Fatalf("a renewal after its person was demoted: %v", err)
	}
	if state := world.caughtUp(world.client); state.Base().GetVersion() != before {
		t.Fatalf("a base landed at %d after the demotion", state.Base().GetVersion())
	}
}

// A changed writer that marks another change of the config as a renewal: api refuses one whose rows or fold moved, and a
// reader that opens the head holds one that changed another file for a fork, though its rows are the same.
func TestAChangeMarkedAsAShareRenewalIsRefused(t *testing.T) {
	world := newTestRenewalWorld(t)
	marks := &testRenewalMarks{world: world, next: world.publisher()}
	writer := world.writes(world.owner, marks)
	if _, err := world.admitMember("folded with it"); err != nil {
		t.Fatal(err)
	}
	world.caughtUp(world.client)
	if _, err := writer.PublishBase(world.ctx, true); !errors.Is(err, sidecar.ErrConfigRefused) || marks.count == 0 {
		t.Errorf("a fold marked as a renewal: %v", err)
	}

	world = newTestRenewalWorld(t)
	marks = &testRenewalMarks{world: world, next: world.publisher()}
	if _, err := world.writes(world.owner, marks).SaveHead(world.ctx, world.edit(sidecar.ConfigHeadNamesPath, []byte(`{}`))); err == nil || marks.count == 0 {
		t.Errorf("a name's change marked as a renewal: %v", err)
	}
	if world.client.Fork() == nil {
		t.Error("a reader took a name's change marked as a renewal")
	}
}

// A publisher that marks each base as a renewal of the world's share before it sends it, signed again by the owner.
type testRenewalMarks struct {
	world *testRenewalWorld
	next  sidecar.ConfigBasePublisher
	count int
}

func (self *testRenewalMarks) PublishConfigBase(ctx context.Context, base *sidecar.ConfigBasePublish) (*bridge.AuthPin, error) {
	signed, header := &bridge.Signed{}, &bridge.ProjectionHeader{}
	if err := proto.Unmarshal(base.SignedHeader, signed); err != nil {
		return nil, err
	}
	if err := proto.Unmarshal(signed.GetBody(), header); err != nil {
		return nil, err
	}
	previous, err := self.world.heads.ReadConfigHead(ctx, self.world.client.State().Base().GetConfigVersion(), self.world.client.State().Base().GetConfigHeadSha256())
	if err != nil {
		return nil, err
	}
	replaced := sha256.Sum256(previous.File(sidecar.ConfigHeadBridgeSharePath(self.world.shareId)))
	header.ShareRenewal = &bridge.ConfigShareRenewal{ShareId: self.world.shareId.Bytes(), ReplacedFileSha256: replaced[:]}
	headerBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(header)
	if err != nil {
		return nil, err
	}
	signed, err = self.world.owner.sign()(bridge.SignedPurposeAuthority, bridge.SignedType_SIGNED_PROJECTION_HEADER, headerBytes)
	if err != nil {
		return nil, err
	}
	marked := *base
	if marked.SignedHeader, err = proto.Marshal(signed); err != nil {
		return nil, err
	}
	self.count += 1
	return self.next.PublishConfigBase(ctx, &marked)
}

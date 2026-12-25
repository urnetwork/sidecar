//go:build !sidecar_http && !js

// A network an earlier release made, recorded: testdata/config/older_network.json holds what core 923e18c3f posted to
// api and committed to the config repo for a network that saved no policy document, and the log its Owner's device kept,
// so a test holds this build to bytes no code of its own wrote. The recording is that release's, from before mail_rules:
// base 1 with the features it turned on, a member and their laptop admitted, and base 4 folding both.
//
// TestConfigRecordOlderNetwork wrote it, run once in a tree of that commit with this file beside its own:
//
//	SIDECAR_RECORD_OLDER_NETWORK=<file> go test . -run '^TestConfigRecordOlderNetwork$'
//
// Never record it again with a newer build: it would then hold what this build writes. Its keys are the test world's.

package sidecar_test

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"os"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The older network as recorded. Exactly one field of each step is set.
type testOlderNetwork struct {
	Release string                  `json:"release"`
	Steps   []*testOlderNetworkStep `json:"steps"`
	// the tip the release's api stood at
	Version uint64 `json:"version"`
	Chain   []byte `json:"chain"`
	// the features its bases turned on
	AuthFeatures uint32 `json:"auth_features"`
	// base 4's AclRows
	AclRows []byte `json:"acl_rows"`
	// the Owner's device's authlog/, by path
	Store map[string][]byte `json:"store"`
}

type testOlderNetworkStep struct {
	Base      *testOlderNetworkBase `json:"base,omitempty"`
	Statement []byte                `json:"statement,omitempty"`
	Head      *testOlderNetworkHead `json:"head,omitempty"`
}

type testOlderNetworkBase struct {
	SignedHeader []byte   `json:"signed_header"`
	Rows         []byte   `json:"rows"`
	Genesis      []byte   `json:"genesis,omitempty"`
	ConfigPushes [][]byte `json:"config_pushes"`
}

type testOlderNetworkHead struct {
	Version    uint64            `json:"version"`
	Chain      []byte            `json:"chain"`
	SignedPush []byte            `json:"signed_push"`
	Files      map[string][]byte `json:"files"`
}

// The older network's member beside its Owner, with one laptop, a plain Member.
func testOlderNetworkMember() testWriterDevice {
	return testWriterDeviceOf("older member laptop", testWriterId("older member"))
}

// A full reader keeping its log in store, its events handed to emit.
func (self *testWriterWorld) storedClient(store *sidecartest.FakeStore, emit func(event sidecar.SidecarEvent)) *sidecar.ConfigClient {
	self.t.Helper()
	settings := sidecar.DefaultConfigClientSettings()
	settings.Log = sidecar.NewNoopLogger()
	settings.LogSettings = sidecar.DefaultConfigLogSettings()
	settings.LogSettings.Log = sidecar.NewNoopLogger()
	client, err := sidecar.NewConfigClient(self.ctx, &sidecar.ConfigClientArgs{
		NetworkId: self.networkId, GenesisChain: self.genesis.GenesisChain, Projection: self.reader(), Heads: self.heads,
		Store: store.Root(), Emit: emit, Clock: self.clock, Settings: settings,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return client
}

// A config publisher that keeps each base api took.
type testOlderNetworkPublisher struct {
	sidecar.ConfigBasePublisher
	landed func(base *sidecar.ConfigBasePublish)
}

func (self *testOlderNetworkPublisher) PublishConfigBase(ctx context.Context, base *sidecar.ConfigBasePublish) (*bridge.AuthPin, error) {
	pin, err := self.ConfigBasePublisher.PublishConfigBase(ctx, base)
	if err == nil {
		self.landed(base)
	}
	return pin, err
}

func TestConfigRecordOlderNetwork(t *testing.T) {
	path := os.Getenv("SIDECAR_RECORD_OLDER_NETWORK")
	if path == "" {
		t.Skip("records the older network, once, with an older build: see the file header")
	}
	world := newTestAclWriterWorld(t)
	recorded := &testOlderNetwork{Release: os.Getenv("SIDECAR_RECORD_RELEASE"), Store: map[string][]byte{}}
	ref := world.heads.For(world.owner.sidecarId, world.owner.key)
	// a base goes with the head it names, which is committed before the next step
	headVersion := uint64(0)
	publisher := &testOlderNetworkPublisher{ConfigBasePublisher: world.publisher(), landed: func(base *sidecar.ConfigBasePublish) {
		recorded.Steps = append(recorded.Steps, &testOlderNetworkStep{Base: &testOlderNetworkBase{
			SignedHeader: base.SignedHeader, Rows: base.Rows, Genesis: base.Genesis, ConfigPushes: base.ConfigPushes,
		}})
	}}
	recordHead := func() {
		t.Helper()
		head, version, chain, err := ref.CurrentConfigHead(world.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if version == headVersion {
			return
		}
		pushes, err := ref.ConfigHeadPushes(world.ctx, headVersion, version)
		if err != nil || len(pushes) != 1 {
			t.Fatalf("%d pushes after head %d: %v", len(pushes), headVersion, err)
		}
		headVersion = version
		recorded.Steps = append(recorded.Steps, &testOlderNetworkStep{Head: &testOlderNetworkHead{
			Version: version, Chain: chain[:], SignedPush: pushes[0], Files: head.Files(),
		}})
	}
	genesis, err := sidecar.BootstrapNetwork(world.ctx, &sidecar.ConfigBootstrapArgs{
		NetworkId: world.networkId, OwnerMemberId: world.owner.memberId, SidecarId: world.owner.sidecarId, IdentityPublicKey: world.owner.publicKey(),
		Sign: world.owner.sign(), ConfigRepoId: world.repoId, Heads: ref, Publisher: publisher, Projection: world.reader(), Clock: world.clock,
	})
	if err != nil || !genesis.Won {
		t.Fatalf("bootstrap: %v", err)
	}
	world.genesis = genesis
	recordHead()
	member := testOlderNetworkMember()
	post := func(signedType bridge.SignedType, body proto.Message) {
		t.Helper()
		signed := world.statement(world.owner, signedType, body)
		if _, err := world.api.AppendStatement(world.ctx, world.networkId, signed); err != nil {
			t.Fatal(err)
		}
		recorded.Steps = append(recorded.Steps, &testOlderNetworkStep{Statement: signed})
	}
	post(bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{
		Header: world.header(), MemberId: member.memberId.Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER,
	})
	post(bridge.SignedType_SIGNED_SIDECAR_ADMIT, testOlderNetworkAdmission(world, member))
	store := sidecartest.NewFakeStore()
	client := world.storedClient(store, nil)
	world.caughtUp(client)
	writer := world.writer(world.owner, client, publisher, 0, sidecartest.NewFakeClock(world.clock.Now()))
	if _, err := writer.PublishBase(world.ctx, true); err != nil {
		t.Fatal(err)
	}
	recordHead()
	state := world.caughtUp(client)
	recorded.Version, recorded.Chain = state.Pin().GetVersion(), state.Pin().GetChain()
	recorded.AuthFeatures, recorded.AclRows = uint32(state.AuthFeatures()), state.Rows().GetAcl()
	writer.Close()
	client.Close()
	for _, name := range store.Paths() {
		recorded.Store[name], _ = store.Contents(name)
	}
	encoded, err := json.MarshalIndent(recorded, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(encoded, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// A device's admission by the Owner's device.
func testOlderNetworkAdmission(world *testWriterWorld, device testWriterDevice) *protocol.SidecarAdmit {
	return &protocol.SidecarAdmit{
		Header: world.header(), NetworkId: world.networkId.Bytes(), SidecarId: device.sidecarId.Bytes(), MemberId: device.memberId.Bytes(),
		IdentityPublicKey: device.publicKey(), IdentityAlg: "mldsa65-ed25519",
	}
}

//go:embed testdata/config/older_network.json
var testOlderNetworkJson []byte

// The recorded network on a test api and config repo of its own, which take its bytes as they took them then. The world's
// Owner and testOlderNetworkMember are its two members.
func newTestOlderNetwork(t *testing.T) (*testWriterWorld, *testOlderNetwork) {
	t.Helper()
	recorded := &testOlderNetwork{}
	if err := json.Unmarshal(testOlderNetworkJson, recorded); err != nil {
		t.Fatal(err)
	}
	world := newTestAclWriterWorld(t)
	ref := world.heads.For(world.owner.sidecarId, world.owner.key)
	for i, step := range recorded.Steps {
		var err error
		switch {
		case step.Base != nil:
			if world.genesis == nil {
				world.genesis = &sidecar.ConfigBootstrapResult{GenesisChain: bridge.GenesisChain(step.Base.Genesis)}
			}
			_, err = world.api.AppendBase(world.ctx, world.networkId, step.Base.SignedHeader, step.Base.Rows, step.Base.Genesis, step.Base.ConfigPushes)
		case step.Head != nil:
			var head *sidecar.ConfigHead
			if head, err = sidecar.NewConfigHead(step.Head.Files); err == nil {
				err = ref.CommitConfigHead(world.ctx, &sidecar.ConfigHeadPush{
					Head: head, Version: step.Head.Version, Chain: [32]byte(step.Head.Chain), SignedPush: step.Head.SignedPush,
				})
			}
		default:
			world.nonce += 1
			_, err = world.api.AppendStatement(world.ctx, world.networkId, step.Statement)
		}
		if err != nil {
			t.Fatalf("step %d of the recorded network: %v", i, err)
		}
	}
	tip, err := world.api.Tip(world.ctx, world.networkId)
	if err != nil || tip.GetVersion() != recorded.Version || !bytes.Equal(tip.GetChain(), recorded.Chain) {
		t.Fatalf("the recorded network ends at %v: %v", tip, err)
	}
	return world, recorded
}

// A copy of the log the Owner's device kept.
func (self *testOlderNetwork) keptLog(t *testing.T) *sidecartest.FakeStore {
	t.Helper()
	store := sidecartest.NewFakeStore()
	for name, contents := range self.Store {
		if err := testOlderNetworkKeep(store, name, contents); err != nil {
			t.Fatal(err)
		}
	}
	return store
}

// Writes one file of the recorded log into store.
func testOlderNetworkKeep(store *sidecartest.FakeStore, name string, contents []byte) error {
	writer, err := store.Root().Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(contents); err != nil {
		return err
	}
	return writer.Commit()
}

// Turning a Team's own roles on in an older network folds through the tip, though its save asks for no fold, and again
// once a statement lands before the base: no reader applies an older entry by the feature's rules.
func TestAnOlderNetworkTurnsTeamRolesOnThroughTheTip(t *testing.T) {
	world, _ := newTestOlderNetwork(t)
	client := world.client()
	if state := world.caughtUp(client); state.AuthFeatureOn(sidecar.AuthFeatureTeamRoles) {
		t.Fatal("the recorded network has the feature already")
	}
	if _, err := world.admitMember("an unfolded member"); err != nil {
		t.Fatal(err)
	}
	world.caughtUp(client)
	publisher, lateCount := world.publisher(), 0
	publisher.Before = func(context.Context) {
		if lateCount == 0 {
			if _, err := world.admitMember("a late member"); err != nil {
				t.Error(err)
			}
		}
		lateCount += 1
	}
	writer := world.writer(world.owner, client, publisher, 0, sidecartest.NewFakeClock(world.clock.Now()))
	if err := sidecar.FileAuthFeatureForTest(world.ctx, writer, sidecar.AuthFeatureTeamRoles); err != nil {
		t.Fatal(err)
	}
	for name, reader := range map[string]*sidecar.ConfigClient{"the writer": client, "a new device": world.client()} {
		state := world.caughtUp(reader)
		header := state.Base()
		if !state.AuthFeatureOn(sidecar.AuthFeatureTeamRoles) || header.GetVersion() != state.Pin().GetVersion() ||
			header.GetFoldedThrough() != header.GetVersion()-1 || state.Member(testWriterId("a late member")) == nil {
			t.Errorf("%s: the base at %d folds through %d, on %t", name, header.GetVersion(), header.GetFoldedThrough(), state.AuthFeatureOn(sidecar.AuthFeatureTeamRoles))
		}
	}
	if lateCount != 2 {
		t.Errorf("%d bases were published, one of them after the late member", lateCount)
	}
}

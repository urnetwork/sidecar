//go:build !sidecar_http && !js

// TEAM-M2-09's writer on T2's fake api (TEAM-M2-12): BootstrapNetwork and the race of two first devices, a base that
// loses its position to a statement and lands re-signed carrying the tail's verdicts, the fold loop's cadence on a fake
// clock with a second writer's base cancelling the delay, a fold at start after being offline, and a pending head
// published after 10 min. The config repo is sidecartest's in-memory ref and the acl compile a test's (C-05), so each
// base's head and compile check run for real at every reader.

package sidecar_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One device of a writer test: its sidecar, member and identity key.
type testWriterDevice struct {
	sidecarId sidecar.Id
	memberId  sidecar.Id
	key       ed25519.PrivateKey
}

// A synthetic id from a label.
func testWriterId(label string) sidecar.Id {
	digest := sha256.Sum256([]byte("config writer test " + label))
	return sidecar.Id(digest[:16])
}

// A device of member from a label.
func testWriterDeviceOf(label string, memberId sidecar.Id) testWriterDevice {
	seed := sha256.Sum256([]byte("config writer test key " + label))
	return testWriterDevice{sidecarId: testWriterId(label), memberId: memberId, key: ed25519.NewKeyFromSeed(seed[:])}
}

// Its identity key's seam key (sidecartest.SigningKeyOf): the same bytes as key.
func (self testWriterDevice) signingKey() *bridge.SigningSeamKey {
	return sidecartest.SigningKeyOf(self.key)
}

// Its identity public key.
func (self testWriterDevice) publicKey() []byte {
	return self.signingKey().PublicKey()
}

// Its identity key's signer.
func (self testWriterDevice) sign() sidecar.ConfigSignFunction {
	return func(purpose string, signedType bridge.SignedType, body []byte) (*bridge.Signed, error) {
		return &bridge.Signed{
			Body:      body,
			SignerId:  self.sidecarId.Bytes(),
			Signature: self.signingKey().Sign(purpose, signedType, body),
			Type:      uint32(signedType),
		}, nil
	}
}

// A network on a fake api: its owner, its config repo's ref and the clock.
type testWriterWorld struct {
	t         *testing.T
	ctx       context.Context
	clock     *sidecartest.FakeClock
	api       *sidecartest.FakeApi
	networkId sidecar.Id
	owner     testWriterDevice
	repoId    sidecar.Id
	heads     *sidecartest.FakeConfigHeads
	nonce     uint64
	genesis   *sidecar.ConfigBootstrapResult
}

func newTestWriterWorld(t *testing.T) *testWriterWorld {
	t.Cleanup(sidecar.RegisterConfigAclCompiler(func(head *sidecar.ConfigHead, rows *sidecar.ConfigCompileRows) (*protocol.AclRows, error) {
		return rows.AclStatements, nil
	}))
	ctx := context.Background()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	faults := sidecartest.NewFaultQueue()
	blobs := sidecartest.NewFakeBlobs(clock, faults, nil, sidecartest.DefaultFakeBlobsSettings())
	cluster, err := blobs.FirstCluster()
	if err != nil {
		t.Fatal(err)
	}
	repoId := testWriterId("config repo")
	return &testWriterWorld{
		t:         t,
		ctx:       ctx,
		clock:     clock,
		api:       sidecartest.NewFakeApi(ctx, clock, faults, nil, cluster, nil),
		networkId: testWriterId("network"),
		owner:     testWriterDeviceOf("owner device", testWriterId("owner member")),
		repoId:    repoId,
		heads:     sidecartest.NewFakeConfigHeads(repoId),
	}
}

// The api's log as a reader reads it, and as a writer publishes to it.
func (self *testWriterWorld) reader() *sidecartest.FakeApiConfigReader {
	return &sidecartest.FakeApiConfigReader{Api: self.api, NetworkId: self.networkId}
}

func (self *testWriterWorld) publisher() *sidecartest.FakeApiConfigPublisher {
	return &sidecartest.FakeApiConfigPublisher{Api: self.api, NetworkId: self.networkId}
}

// device's BootstrapNetwork.
func (self *testWriterWorld) bootstrap(device testWriterDevice) (*sidecar.ConfigBootstrapResult, error) {
	return sidecar.BootstrapNetwork(self.ctx, &sidecar.ConfigBootstrapArgs{
		NetworkId:         self.networkId,
		OwnerMemberId:     device.memberId,
		SidecarId:         device.sidecarId,
		IdentityPublicKey: device.publicKey(),
		Sign:              device.sign(),
		ConfigRepoId:      self.repoId,
		Heads:             self.heads.For(device.sidecarId, device.key),
		Publisher:         self.publisher(),
		Projection:        self.reader(),
		Clock:             self.clock,
	})
}

// The owner's network bootstrapped.
func (self *testWriterWorld) started() {
	self.t.Helper()
	result, err := self.bootstrap(self.owner)
	if err != nil || !result.Won {
		self.t.Fatalf("bootstrap: %v", err)
	}
	self.genesis = result
}

// A full reader of the network, on the world's clock.
func (self *testWriterWorld) client() *sidecar.ConfigClient {
	self.t.Helper()
	settings := sidecar.DefaultConfigClientSettings()
	settings.Log = sidecar.NewNoopLogger()
	logSettings := sidecar.DefaultConfigLogSettings()
	logSettings.Log = sidecar.NewNoopLogger()
	settings.LogSettings = logSettings
	client, err := sidecar.NewConfigClient(self.ctx, &sidecar.ConfigClientArgs{
		NetworkId:    self.networkId,
		GenesisChain: self.genesis.GenesisChain,
		Projection:   self.reader(),
		Heads:        self.heads,
		Clock:        self.clock,
		Settings:     settings,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(client.Close)
	return client
}

// A writer of device's over client, its fold loop on clock (the world's when nil), its delays random's fraction.
func (self *testWriterWorld) writer(device testWriterDevice, client *sidecar.ConfigClient, publisher sidecar.ConfigBasePublisher, random float64, clock *sidecartest.FakeClock) *sidecar.ConfigWriter {
	self.t.Helper()
	settings := sidecar.DefaultConfigWriterSettings()
	settings.Clock = self.clock
	if clock != nil {
		settings.Clock = clock
	}
	settings.Random = func() float64 { return random }
	settings.Log = sidecar.NewNoopLogger()
	if publisher == nil {
		publisher = self.publisher()
	}
	writer, err := sidecar.NewConfigWriter(self.ctx, &sidecar.ConfigWriterArgs{
		SidecarId: device.sidecarId,
		Sign:      device.sign(),
		Client:    client,
		Heads:     self.heads.For(device.sidecarId, device.key),
		Publisher: publisher,
		Settings:  settings,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(writer.Close)
	return writer
}

// A statement signed by device at the api's tip.
func (self *testWriterWorld) statement(device testWriterDevice, signedType bridge.SignedType, body proto.Message) []byte {
	self.t.Helper()
	bodyBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(body)
	if err != nil {
		self.t.Fatal(err)
	}
	purpose, _ := sidecar.ConfigStatementPurpose(signedType)
	signed, _ := device.sign()(purpose, signedType, bodyBytes)
	signedBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		self.t.Fatal(err)
	}
	return signedBytes
}

// A StatementHeader at the api's tip, a fresh nonce, expiring in a day.
func (self *testWriterWorld) header() *bridge.StatementHeader {
	self.t.Helper()
	tip, err := self.api.Tip(self.ctx, self.networkId)
	if err != nil {
		self.t.Fatal(err)
	}
	self.nonce += 1
	nonce := make([]byte, 16)
	binary.BigEndian.PutUint64(nonce[8:], self.nonce)
	return &bridge.StatementHeader{NetworkId: self.networkId.Bytes(), At: tip, Nonce: nonce, NotAfterMs: self.clock.Now().Add(24 * time.Hour).UnixMilli()}
}

// The owner admits a member; the entry's pin, or the refusal.
func (self *testWriterWorld) admitMember(label string) (*bridge.AuthPin, error) {
	return self.api.AppendStatement(self.ctx, self.networkId, self.statement(self.owner, bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{
		Header: self.header(), MemberId: testWriterId(label).Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER,
	}))
}

// Waits for client to stand at the api's tip.
func (self *testWriterWorld) caughtUp(client *sidecar.ConfigClient) *sidecar.ConfigState {
	self.t.Helper()
	tip, err := self.api.Tip(self.ctx, self.networkId)
	if err != nil {
		self.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(self.ctx, sidecar.ScaledForTest(30*time.Second))
	defer cancel()
	state, err := client.WaitFor(ctx, tip.GetVersion())
	if err != nil {
		self.t.Fatalf("waiting for %d: %v", tip.GetVersion(), err)
	}
	return state
}

// §22.7's race: two first devices of the owner race base 1 at api, and one genesis stands; the loser learns it.
func TestTwoFirstDevicesRaceBaseOneAndOneGenesisStands(t *testing.T) {
	world := newTestWriterWorld(t)
	rival := testWriterDeviceOf("rival device", world.owner.memberId)
	results := make([]*sidecar.ConfigBootstrapResult, 2)
	errs := make([]error, 2)
	var group sync.WaitGroup
	for i, device := range []testWriterDevice{world.owner, rival} {
		group.Add(1)
		go func() {
			defer group.Done()
			results[i], errs[i] = world.bootstrap(device)
		}()
	}
	group.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("device %d: %v", i, err)
		}
	}
	if results[0].Won == results[1].Won {
		t.Fatalf("won: %v and %v", results[0].Won, results[1].Won)
	}
	if !bytes.Equal(results[0].SignedGenesis, results[1].SignedGenesis) {
		t.Error("the two devices hold other genesis")
	}
	read, err := world.api.ReadProjection(world.ctx, world.networkId, 0, false)
	if err != nil || !bytes.Equal(read.SignedGenesis, results[0].SignedGenesis) || len(read.Entries) != 1 {
		t.Fatalf("api holds %d entries: %v", len(read.Entries), err)
	}
	if world.heads.Version() != 1 {
		t.Errorf("the config repo holds %d heads", world.heads.Version())
	}
	// a reader of the winner's genesis follows base 1 and checks its head
	world.genesis = results[0]
	if results[1].Won {
		world.genesis = results[1]
	}
	state := world.caughtUp(world.client())
	if state.Base() == nil || state.Base().GetVersion() != 1 {
		t.Fatalf("the reader stands at %v", state.Pin())
	}
}

// FS-14's writer case: a base planned at tip n loses its position (409) to three entries, a statement, one a malicious
// sequencer landed that every reader refuses, and an AuthorityProposal completing at k = 1; it re-signs at the new tip
// keeping its fold and compile, and lands at n+4 carrying the tail's verdicts 1, 0 and 2; a reader that follows checks
// its head and compile, and the head's fold holds base 1's record.
func TestABaseLosesToAStatementAndLandsReSigned(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	for _, label := range []string{"a", "b"} {
		if _, err := world.admitMember(label); err != nil {
			t.Fatal(err)
		}
	}
	client := world.client()
	world.caughtUp(client)
	planned, err := world.api.Tip(world.ctx, world.networkId)
	if err != nil {
		t.Fatal(err)
	}
	lost := false
	publisher := world.publisher()
	publisher.Before = func(ctx context.Context) {
		if lost {
			return
		}
		lost = true
		// another appender's statement lands first, then what a malicious sequencer lands, then a completion
		if _, err := world.admitMember("late"); err != nil {
			t.Error(err)
		}
		stranger := testWriterDeviceOf("stranger", testWriterId("stranger member"))
		refused := world.statement(stranger, bridge.SignedType_SIGNED_MEMBER_ADMIT, &protocol.MemberAdmit{
			Header: world.header(), MemberId: testWriterId("by a stranger").Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER,
		})
		if _, err := world.api.SequenceAnyway(ctx, world.networkId, bridge.AuthEntryKindStatement, refused); err != nil {
			t.Error(err)
		}
		proposed, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.MemberAdmit{
			Header: world.header(), MemberId: testWriterId("by proposal").Bytes(), Role: bridge.MemberRole_MEMBER_ROLE_MEMBER,
		})
		if err != nil {
			t.Error(err)
		}
		proposal := world.statement(world.owner, bridge.SignedType_SIGNED_AUTHORITY_PROPOSAL, &protocol.AuthorityProposal{
			Header: world.header(), StatementType: uint32(bridge.SignedType_SIGNED_MEMBER_ADMIT), Statement: proposed,
		})
		if _, err := world.api.AppendStatement(ctx, world.networkId, proposal); err != nil {
			t.Error(err)
		}
	}
	writer := world.writer(world.owner, client, publisher, 0, sidecartest.NewFakeClock(world.clock.Now()))
	pin, err := writer.PublishBase(world.ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if pin.GetVersion() != planned.GetVersion()+4 {
		t.Fatalf("the base landed at %d, planned at %d", pin.GetVersion(), planned.GetVersion()+1)
	}
	state := world.caughtUp(client)
	header := state.Base()
	if header.GetFoldedThrough() != planned.GetVersion() || !bytes.Equal(header.GetTailVerdicts(), []byte{0x21}) {
		t.Errorf("the base folds through %d with verdicts %x", header.GetFoldedThrough(), header.GetTailVerdicts())
	}
	if state.Member(testWriterId("late")) == nil || state.Member(testWriterId("by proposal")) == nil || state.Member(testWriterId("by a stranger")) != nil {
		t.Error("the tail did not re-apply by its verdicts")
	}
	head, err := world.heads.ReadConfigHead(world.ctx, header.GetConfigVersion(), header.GetConfigHeadSha256())
	if err != nil {
		t.Fatal(err)
	}
	records, err := head.RecordsIn(0, header.GetFoldedThrough())
	if err != nil || len(records) == 0 || records[0].GetKind() != bridge.AuthEntryKindBase || records[0].GetN() != 1 {
		t.Errorf("the fold's records: %v", err)
	}
	// a second reader started now agrees
	second := world.client()
	if !proto.Equal(world.caughtUp(second).Pin(), state.Pin()) {
		t.Error("a second reader stands elsewhere")
	}
}

// The fold loop on fake clocks, each writer's its own so the test releases every wait: an unfolded statement past 24 h
// makes a fold due, which waits its random delay; a second writer's base landing first cancels the first writer's
// delay, which then finds nothing due and publishes nothing.
func TestTheFoldLoopFoldsByAgeAndAnotherBaseCancelsItsDelay(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	if _, err := world.admitMember("a"); err != nil {
		t.Fatal(err)
	}
	late := world.clock.Now().Add(25 * time.Hour)
	ctx, cancel := context.WithTimeout(world.ctx, sidecar.ScaledForTest(30*time.Second))
	defer cancel()

	// the first writer's delay is 9 min, the second's 1 min
	first := world.client()
	world.caughtUp(first)
	firstClock := sidecartest.NewFakeClock(late)
	world.writer(world.owner, first, nil, 0.9, firstClock)
	if err := firstClock.AwaitTimers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	second := world.client()
	world.caughtUp(second)
	secondClock := sidecartest.NewFakeClock(late)
	world.writer(world.owner, second, nil, 0.1, secondClock)
	if err := secondClock.AwaitTimers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if pending := firstClock.PendingTimers(); len(pending) != 1 || pending[0] != late.Add(9*time.Minute) {
		t.Fatalf("the first writer waits until %v", pending)
	}

	secondClock.Advance(time.Minute)
	if _, err := second.WaitFor(ctx, 3); err != nil {
		t.Fatal(err)
	}
	// the first writer's reader hears of the base, which cancels its delay
	first.ReceiveNotice(sidecar.PushNotice{Topic: sidecar.PushTopicTeam, Version: 3})
	if _, err := first.WaitFor(ctx, 3); err != nil {
		t.Fatal(err)
	}
	// its loop looks again at its check interval, the cancelled delay's timer left to fire unread
	for {
		pending, added := firstClock.WatchTimers()
		if slices.Contains(pending, late.Add(time.Minute)) {
			break
		}
		select {
		case <-added:
		case <-ctx.Done():
			t.Fatalf("the first writer still waits until %v", pending)
		}
	}
	for range 10 {
		firstClock.Advance(time.Minute)
		if err := firstClock.AwaitTimers(ctx, 1); err != nil {
			t.Fatal(err)
		}
	}
	tip, err := world.api.Tip(world.ctx, world.networkId)
	if err != nil || tip.GetVersion() != 3 {
		t.Fatalf("the log at %d after the first writer's delay: %v", tip.GetVersion(), err)
	}
	state := world.caughtUp(first)
	if base := state.Base(); base.GetVersion() != 3 || base.GetFoldedThrough() != 2 {
		t.Errorf("the base: %v", base)
	}
}

// A writer that starts after being offline past 24 h with an unfolded tail folds at start, after its delay.
func TestAnOfflineWriterFoldsAtStart(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	if _, err := world.admitMember("a"); err != nil {
		t.Fatal(err)
	}
	client := world.client()
	world.caughtUp(client)
	clock := sidecartest.NewFakeClock(world.clock.Now().Add(25 * time.Hour))
	world.writer(world.owner, client, nil, 0.5, clock)
	ctx, cancel := context.WithTimeout(world.ctx, sidecar.ScaledForTest(30*time.Second))
	defer cancel()
	if err := clock.AwaitTimers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	clock.Advance(5 * time.Minute)
	if _, err := client.WaitFor(ctx, 3); err != nil {
		t.Fatal(err)
	}
	if base := client.State().Base(); base.GetVersion() != 3 || base.GetFoldedThrough() != 2 {
		t.Errorf("the base at start: %v", base)
	}
}

// A head saved with no base is pending; past 10 min another config writer publishes its base.
func TestAPendingHeadGetsItsBaseAfterTenMinutes(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	client := world.client()
	world.caughtUp(client)
	// a writer saves a head with a policy and never publishes
	store := world.heads.For(world.owner.sidecarId, world.owner.key)
	head, version, _, err := store.CurrentConfigHead(world.ctx)
	if err != nil {
		t.Fatal(err)
	}
	next, err := head.WithFile(sidecar.ConfigHeadPolicyPath, []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	push, err := store.PrepareConfigHead(world.ctx, next, version)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CommitConfigHead(world.ctx, push); err != nil {
		t.Fatal(err)
	}
	clock := sidecartest.NewFakeClock(world.clock.Now())
	writer := world.writer(world.owner, client, nil, 0, clock)
	ctx, cancel := context.WithTimeout(world.ctx, sidecar.ScaledForTest(30*time.Second))
	defer cancel()
	if err := clock.AwaitTimers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if pending, since := writer.PendingHead(); pending != 2 || !since.Equal(clock.Now()) {
		t.Fatalf("pending %d since %v", pending, since)
	}
	if client.State().Base().GetConfigVersion() != 1 {
		t.Fatal("the pending head's base landed before its timeout")
	}
	// each minute the loop looks again; at 10 min it publishes
	for range 10 {
		clock.Advance(time.Minute)
		if err := clock.AwaitTimers(ctx, 1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := client.WaitFor(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if base := client.State().Base(); base.GetConfigVersion() != 2 || base.GetFoldedThrough() != 0 {
		t.Errorf("the pending head's base: %v", base)
	}
}

// A device that is no config writer publishes nothing.
func TestOnlyAConfigWriterPublishes(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	client := world.client()
	world.caughtUp(client)
	stranger := testWriterDeviceOf("stranger", testWriterId("stranger member"))
	writer := world.writer(stranger, client, nil, 0, sidecartest.NewFakeClock(world.clock.Now()))
	if _, err := writer.PublishBase(world.ctx, true); !errors.Is(err, sidecar.ErrConfigWriterNotWriter) {
		t.Errorf("a stranger's base: %v", err)
	}
}

// A writer world for QD-746: its compile takes the head's policy file, an AclRows holding atoms and rules, as the
// document over the log's rows; members a and b each have a member device, and the owner made repos a and b.
type testWriterPolicyWorld struct {
	*testWriterWorld
	a     testWriterDevice
	b     testWriterDevice
	repoA sidecar.Id
	repoB sidecar.Id
}

func newTestWriterPolicyWorld(t *testing.T) *testWriterPolicyWorld {
	world := newTestWriterWorld(t)
	t.Cleanup(sidecar.RegisterConfigAclCompiler(func(head *sidecar.ConfigHead, rows *sidecar.ConfigCompileRows) (*protocol.AclRows, error) {
		acl := rows.AclStatements
		if policyBytes := head.File(sidecar.ConfigHeadPolicyPath); policyBytes != nil {
			policy := &protocol.AclRows{}
			if err := proto.Unmarshal(policyBytes, policy); err != nil {
				return nil, err
			}
			acl.HasDocument, acl.Atoms, acl.Rules = true, policy.GetAtoms(), policy.GetRules()
		}
		return acl, nil
	}))
	world.started()
	admitDevice := func(label string) testWriterDevice {
		if _, err := world.admitMember(label); err != nil {
			t.Fatal(err)
		}
		device := testWriterDeviceOf(label+" device", testWriterId(label))
		_, err := world.api.AppendStatement(world.ctx, world.networkId, world.statement(world.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
			Header:            world.header(),
			NetworkId:         world.networkId.Bytes(),
			SidecarId:         device.sidecarId.Bytes(),
			IdentityPublicKey: device.publicKey(),
			IdentityAlg:       "mldsa65-ed25519",
			MemberId:          device.memberId.Bytes(),
		}))
		if err != nil {
			t.Fatal(err)
		}
		return device
	}
	createRepo := func(label string) sidecar.Id {
		repoId := testWriterId(label + " repo")
		_, err := world.api.AppendStatement(world.ctx, world.networkId, world.statement(world.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
			Header: world.header(), RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_GENERAL,
		}))
		if err != nil {
			t.Fatal(err)
		}
		return repoId
	}
	self := &testWriterPolicyWorld{testWriterWorld: world}
	self.a, self.b = admitDevice("a"), admitDevice("b")
	self.repoA, self.repoB = createRepo("a"), createRepo("b")
	return self
}

// A head edit whose policy lets each repo's group of members read it.
func (self *testWriterPolicyWorld) policy(groups map[sidecar.Id][]sidecar.Id) func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
	acl := &protocol.AclRows{}
	for _, repoId := range []sidecar.Id{self.repoA, self.repoB} {
		groupId := testWriterId("group of " + repoId.String())
		atom := &protocol.AclAtom{Atom: groupId.Bytes()}
		for _, memberId := range groups[repoId] {
			atom.MemberIds = append(atom.MemberIds, memberId.Bytes())
		}
		acl.Atoms = append(acl.Atoms, atom)
		acl.Rules = append(acl.Rules, &protocol.AclRule{
			RuleId:   testWriterId("rule of " + repoId.String()).Bytes(),
			SrcAtoms: [][]byte{groupId.Bytes()},
			Targets:  []*protocol.AclTarget{{RepoId: repoId.Bytes()}},
			Actions:  []uint32{uint32(protocol.AclAction_ACL_ACTION_READ)},
		})
	}
	return func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		policyBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(acl)
		if err != nil {
			return nil, err
		}
		return head.WithFile(sidecar.ConfigHeadPolicyPath, policyBytes)
	}
}

// QD-746 through a writer: a policy whose groups let members a and b read repo a and member b read repo b, saved as a
// head, then edited to drop b from repo a's group, each by SaveHead, which keeps the fold. The edit's base names repo a
// alone in its shrunk_repo_ids, which api took at its stamp and the client checked as a reader present before it; the
// client, and a second client started after it, hold its position as repo a's holders_shrunk_at and refuse the
// generation from before the edit at §10.6's gate; and a third head saved with the fold still below the edit keeps that
// position, since the edit's base in its tail lands its shrinks again.
func TestAWritersPolicyEditNamesTheRepoItShrinks(t *testing.T) {
	world := newTestWriterPolicyWorld(t)
	a, b, repoA, repoB := world.a, world.b, world.repoA, world.repoB
	client := world.client()
	world.caughtUp(client)
	writer := world.writer(world.owner, client, nil, 0, nil)
	before, err := writer.SaveHead(world.ctx, world.policy(map[sidecar.Id][]sidecar.Id{repoA: {a.memberId, b.memberId}, repoB: {b.memberId}}))
	if err != nil {
		t.Fatal(err)
	}
	holders, err := sidecar.KeyHolders(world.caughtUp(client), repoA, world.clock.Now())
	if err != nil || !holders.Contains(sidecar.GkmHolderLeaf, b.sidecarId.Bytes()) {
		t.Fatalf("b holds no key of repo a under the first policy: %v", err)
	}
	world.clock.Advance(time.Second)
	edited, err := writer.SaveHead(world.ctx, world.policy(map[sidecar.Id][]sidecar.Id{repoA: {a.memberId}, repoB: {b.memberId}}))
	if err != nil {
		t.Fatal(err)
	}
	state := world.caughtUp(client)
	if names := state.Base().GetShrunkRepoIds(); !slices.EqualFunc(names, [][]byte{repoA.Bytes()}, bytes.Equal) {
		t.Fatalf("the edit's base names %x", names)
	}
	now := world.clock.Now()
	for i, reader := range []*sidecar.ConfigState{state, world.caughtUp(world.client())} {
		if shrunk := reader.ShrunkAt(repoA); shrunk != edited.GetVersion() {
			t.Errorf("reader %d: repo a's holders_shrunk_at %d, the edit at %d", i, shrunk, edited.GetVersion())
		}
		if shrunk := reader.ShrunkAt(repoB); edited.GetVersion() <= shrunk {
			t.Errorf("reader %d: repo b shrank at %d", i, shrunk)
		}
		if err := sidecar.GkmGateCheck(reader, repoA, before, now, now); !errors.Is(err, sidecar.ErrGkmGateClosed) {
			t.Errorf("reader %d: the generation from before the edit: %v", i, err)
		}
	}

	// a head saved after it with the same policy, an unknown field added to the file, keeping the fold below the edit
	world.clock.Advance(time.Second)
	later, err := writer.SaveHead(world.ctx, func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return head.WithFile(sidecar.ConfigHeadPolicyPath, append(bytes.Clone(head.File(sidecar.ConfigHeadPolicyPath)), 0x78, 0x01))
	})
	if err != nil {
		t.Fatal(err)
	}
	state = world.caughtUp(client)
	if state.Base().GetVersion() != later.GetVersion() || edited.GetVersion() <= state.Base().GetFoldedThrough() || 0 < len(state.Base().GetShrunkRepoIds()) {
		t.Fatalf("the later base at %d folds through %d naming %x", state.Base().GetVersion(), state.Base().GetFoldedThrough(), state.Base().GetShrunkRepoIds())
	}
	for i, reader := range []*sidecar.ConfigState{state, world.caughtUp(world.client())} {
		if shrunk := reader.ShrunkAt(repoA); shrunk != edited.GetVersion() {
			t.Errorf("reader %d after the later base: repo a's holders_shrunk_at %d, the edit at %d", i, shrunk, edited.GetVersion())
		}
	}
}

// QD-746 at a re-sign: the writer plans the edit that drops b from repo a's group while a RepoGrant giving b repo a
// lands first, so its base meets api's 409 and signs again at the new tip; there the edit drops no holder, since b
// reads repo a by the grant, and the base lands naming none, api and the client taking it, repo a's holders_shrunk_at
// not moving to it.
func TestAWritersReSignComputesItsShrinksAgain(t *testing.T) {
	world := newTestWriterPolicyWorld(t)
	a, b, repoA, repoB := world.a, world.b, world.repoA, world.repoB
	client := world.client()
	world.caughtUp(client)
	setup := world.writer(world.owner, client, nil, 0, nil)
	if _, err := setup.SaveHead(world.ctx, world.policy(map[sidecar.Id][]sidecar.Id{repoA: {a.memberId, b.memberId}, repoB: {b.memberId}})); err != nil {
		t.Fatal(err)
	}
	setup.Close()
	world.caughtUp(client)
	granted := false
	publisher := world.publisher()
	publisher.Before = func(ctx context.Context) {
		if granted {
			return
		}
		granted = true
		grant := world.statement(world.owner, bridge.SignedType_SIGNED_REPO_GRANT, &protocol.RepoGrant{
			Header: world.header(), RepoId: repoA.Bytes(), Subject: b.sidecarId.Bytes(), Role: protocol.RepoGrantRole_REPO_GRANT_ROLE_READER,
		})
		if _, err := world.api.AppendStatement(ctx, world.networkId, grant); err != nil {
			t.Error(err)
		}
	}
	writer := world.writer(world.owner, client, publisher, 0, nil)
	shrunkBefore := client.State().ShrunkAt(repoA)
	edited, err := writer.SaveHead(world.ctx, world.policy(map[sidecar.Id][]sidecar.Id{repoA: {a.memberId}, repoB: {b.memberId}}))
	if err != nil {
		t.Fatal(err)
	}
	if !granted {
		t.Fatal("the grant never raced the base")
	}
	state := world.caughtUp(client)
	if state.Base().GetVersion() != edited.GetVersion() || 0 < len(state.Base().GetShrunkRepoIds()) {
		t.Fatalf("the re-signed base at %d names %x", state.Base().GetVersion(), state.Base().GetShrunkRepoIds())
	}
	if shrunk := state.ShrunkAt(repoA); shrunk != shrunkBefore {
		t.Errorf("repo a's holders_shrunk_at %d, %d before the edit", shrunk, shrunkBefore)
	}
	holders, err := sidecar.KeyHolders(state, repoA, world.clock.Now())
	if err != nil || !holders.Contains(sidecar.GkmHolderLeaf, b.sidecarId.Bytes()) {
		t.Errorf("b holds no key of repo a by its grant: %v", err)
	}
}

// The base that resumes a log its devices brought back (§7.9's site loss row) lands at the next position though the log
// ends at a base with nothing after it: api refuses a network its tokens until one does (LIFE-5).
func TestAWriterResumesALogAtRest(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	client := world.client()
	atRest := world.caughtUp(client)
	if atRest.Base() == nil {
		t.Fatal("the log at rest ends before its first base")
	}
	writer := world.writer(world.owner, client, nil, 0, sidecartest.NewFakeClock(world.clock.Now()))
	if _, err := writer.PublishBase(world.ctx, false); !errors.Is(err, sidecar.ErrConfigWriterNothing) {
		t.Fatalf("the log at rest has something to publish, so this shows nothing: %v", err)
	}
	tip := client.Pin().GetVersion()
	pin, err := writer.PublishResumeBase(world.ctx)
	if err != nil || pin.GetVersion() != tip+1 {
		t.Fatalf("the base that resumes the log is at %d, %v, want %d", pin.GetVersion(), err, tip+1)
	}
	base := client.State().Base()
	if base.GetFoldedThrough() != tip {
		t.Errorf("it folds through %d, want %d", base.GetFoldedThrough(), tip)
	}
}

// A base that would keep both the fold and the head says nothing new, and none is published.
func TestAWriterPublishesNothingNew(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	client := world.client()
	world.caughtUp(client)
	writer := world.writer(world.owner, client, nil, 0, sidecartest.NewFakeClock(world.clock.Now()))
	if _, err := writer.PublishBase(world.ctx, false); !errors.Is(err, sidecar.ErrConfigWriterNothing) {
		t.Errorf("a base with nothing new: %v", err)
	}
	pin, err := writer.SaveHead(world.ctx, func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		return head.WithFile(sidecar.ConfigHeadPolicyPath, []byte("{\"grants\": []}"))
	})
	if err != nil || pin.GetVersion() != 2 || client.State().Base().GetConfigVersion() != 2 {
		t.Fatalf("a head saved: %v %v", pin, err)
	}
}

// A scope's first binding for a member who joined after the newest base's fold: folded through the tip, the head compiles
// over rows that hold the member, and the base's readers take the binding (MERGE-14).
func TestAWriterBindsAMemberJoinedSinceTheFold(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	joined, err := world.admitMember("joined member")
	if err != nil {
		t.Fatal(err)
	}
	client := world.client()
	if state := world.caughtUp(client); state.Base().GetFoldedThrough() >= joined.GetVersion() {
		t.Fatalf("the base folds through %d, past the joining at %d", state.Base().GetFoldedThrough(), joined.GetVersion())
	}
	writer := world.writer(world.owner, client, nil, 0, sidecartest.NewFakeClock(world.clock.Now()))
	memberId := testWriterId("joined member")
	pin, err := writer.SaveHeadFolded(world.ctx, func(head *sidecar.ConfigHead) (*sidecar.ConfigHead, error) {
		settings, _, err := head.ServiceSettings()
		if err != nil {
			return nil, err
		}
		if settings == nil {
			settings = &protocol.ServiceSettings{}
		}
		settings = proto.Clone(settings).(*protocol.ServiceSettings)
		settings.TeamScopes = []*bridge.TeamScopeRow{{Label: "design", MemberId: memberId.Bytes()}}
		body, err := proto.MarshalOptions{Deterministic: true}.Marshal(settings)
		if err != nil {
			return nil, err
		}
		purpose, _ := sidecar.ConfigStatementPurpose(bridge.SignedType_SIGNED_SERVICE_SETTINGS)
		signed, err := world.owner.sign()(purpose, bridge.SignedType_SIGNED_SERVICE_SETTINGS, body)
		if err != nil {
			return nil, err
		}
		data, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
		if err != nil {
			return nil, err
		}
		return head.WithFile(sidecar.ConfigHeadServiceSettingsPath, data)
	})
	if err != nil {
		t.Fatalf("bind the scope: %v", err)
	}
	state := world.caughtUp(client)
	if scope, found := state.TeamScope("design"); !found || scope.MemberId != memberId || state.Base().GetVersion() != pin.GetVersion() {
		t.Errorf("the base at %d holds the scope %+v, %t", pin.GetVersion(), scope, found)
	}
}

// Whoever may push a head writes its folds too. One whose fold holds a record that isn't the log's gets no base, since every
// reader would stop at it: the next writer puts the log's folds in their place, keeps what else was pushed, and its base lands.
func TestAWriterNamesNoHeadWhoseFoldIsNotTheLogs(t *testing.T) {
	world := newTestWriterWorld(t)
	world.started()
	joined, err := world.admitMember("a member the fold misstates")
	if err != nil {
		t.Fatal(err)
	}
	client := world.client()
	world.caughtUp(client)
	projection, err := world.reader().ReadConfigProjection(world.ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	records := []sidecar.ConfigFoldRecord{}
	for _, entryBytes := range projection.Entries {
		entry, signed := &bridge.AuthEntry{}, &bridge.Signed{}
		if err := proto.Unmarshal(entryBytes, entry); err != nil {
			t.Fatal(err)
		}
		if err := proto.Unmarshal(entry.GetBody(), signed); err != nil {
			t.Fatal(err)
		}
		purpose, _ := sidecar.ConfigStatementPurpose(bridge.SignedType(signed.GetType()))
		id := bridge.SignedBytesSha256(purpose, bridge.SignedType(signed.GetType()), signed.GetBody())
		records = append(records, sidecar.ConfigFoldRecord{Id: id[:], N: entry.GetN(), TimeMs: entry.GetTimeMs(), Kind: entry.GetKind(), Body: entry.GetBody()})
	}
	if uint64(len(records)) != joined.GetVersion() {
		t.Fatalf("%d entries up to %d", len(records), joined.GetVersion())
	}
	records[len(records)-1].TimeMs += 1

	store := world.heads.For(world.owner.sidecarId, world.owner.key)
	head, version, _, err := store.CurrentConfigHead(world.ctx)
	if err != nil {
		t.Fatal(err)
	}
	policy := []byte("{\"grants\": []}")
	if head, err = head.WithFile(sidecar.ConfigHeadPolicyPath, policy); err != nil {
		t.Fatal(err)
	}
	if head, err = head.WithFold(records, joined.GetVersion()); err != nil {
		t.Fatal(err)
	}
	push, err := store.PrepareConfigHead(world.ctx, head, version)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CommitConfigHead(world.ctx, push); err != nil {
		t.Fatal(err)
	}

	writer := world.writer(world.owner, client, nil, 0, sidecartest.NewFakeClock(world.clock.Now()))
	pin, err := writer.PublishBase(world.ctx, true)
	if err != nil {
		t.Fatalf("a base after a fold that isn't the log's: %v", err)
	}
	base := client.State().Base()
	if fork := client.Fork(); fork != nil || base.GetVersion() != pin.GetVersion() || base.GetConfigVersion() != push.Version+1 || base.GetFoldedThrough() != joined.GetVersion() {
		t.Fatalf("the base %v, the reader's stop %v", base, fork)
	}
	if head, _, _, err = store.CurrentConfigHead(world.ctx); err != nil {
		t.Fatal(err)
	}
	if got := head.File(sidecar.ConfigHeadPolicyPath); string(got) != string(policy) {
		t.Errorf("the policy pushed with the fold is %q", got)
	}
	records[len(records)-1].TimeMs -= 1
	held, err := head.RecordsIn(0, joined.GetVersion())
	if err != nil || len(held) != len(records) {
		t.Fatalf("%d records: %v", len(held), err)
	}
	for i, record := range held {
		if record.GetN() != records[i].N || record.GetTimeMs() != records[i].TimeMs || !bytes.Equal(record.GetId(), records[i].Id) {
			t.Errorf("record %d is %d at %d", i, record.GetN(), record.GetTimeMs())
		}
	}
}

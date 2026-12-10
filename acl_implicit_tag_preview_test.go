//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The synthetic provider associates immutable heads with the signed test ref's coordinates.
type testImplicitTagPreviewHeadReader func(context.Context, uint64, []byte) (*ConfigHead, error)

// Reads the associated head when the requested coordinates are the ones the provider holds.
func (self testImplicitTagPreviewHeadReader) ReadConfigHead(ctx context.Context, version uint64, chain []byte) (*ConfigHead, error) {
	return self(ctx, version, chain)
}

// A signed log and its normally verified full reader, driven by explicit follows.
type testImplicitTagPreviewWorld struct {
	t           *testing.T
	net         *testConfigNet
	projection  *testConfigProjection
	client      *ConfigClient
	store       *testConfigClientStore
	clock       *testConfigClock
	head        *ConfigHead
	heads       map[uint64]*ConfigHead
	compileRuns int
}

// Installs a base through the normal moving reader before any review can be made.
func newTestImplicitTagPreviewWorld(t *testing.T, label string, tags []byte) *testImplicitTagPreviewWorld {
	t.Helper()
	fixture := newTestConfigNetOf(t, label)
	log, err := NewConfigLog(testConfigLogSettings(), fixture.signedGenesis)
	if err != nil {
		t.Fatal(err)
	}
	genesis := log.State()
	net := &testConfigNet{
		t: t, networkId: fixture.networkId, ownerMemberId: fixture.ownerMemberId, owner: fixture.owner,
		signedGenesis: fixture.signedGenesis, source: newTestConfigRowsSource(), chain: genesis.chain,
		timeMs: testConfigStartMs, log: log, statesAt: map[uint64]*ConfigState{0: genesis}, verdicts: map[uint64]ConfigVerdict{},
	}
	head := testConfigHead(t, net)
	world := &testImplicitTagPreviewWorld{
		t: t, net: net, store: newTestConfigClientStore(), clock: newTestConfigClock(),
		head: head, heads: map[uint64]*ConfigHead{1: head},
	}
	t.Cleanup(RegisterConfigAclCompiler(func(head *ConfigHead, rows *ConfigCompileRows) (*protocol.AclRows, error) {
		world.compileRuns++
		input, err := NewAclCompileInput(head, rows)
		if err != nil {
			return nil, err
		}
		return CompileAcl(input)
	}))
	rows := testImplicitTagPreviewCompile(t, head, configGenesisCompileRows(genesis.Genesis(), genesis.genesisChain))
	if verdict := net.pushBase(net.owner, rows, 0, 1, 0); !verdict.Accepted() {
		t.Fatalf("the sequencer refused the compiled bootstrap base: %v", verdict.Refusal)
	}
	world.projection = newTestConfigProjection(net)
	world.client = world.open(world.store, testImplicitTagPreviewHeadReader(world.readHead))
	world.follow()
	world.advanceHead(world.withFile(ConfigHeadTagsPath, tags))
	return world
}

// Opens a normal client with its recurring follower parked. The test runs each follow to completion.
func (self *testImplicitTagPreviewWorld) open(store SidecarStore, heads ConfigHeadReader) *ConfigClient {
	self.t.Helper()
	settings := DefaultConfigClientSettings()
	settings.RetainFullTail = true
	settings.LogSettings = testConfigLogSettings()
	settings.Log = NewNoopLogger()
	client, err := NewConfigClient(self.t.Context(), &ConfigClientArgs{
		NetworkId: self.net.networkId, GenesisChain: bridge.GenesisChain(self.net.signedGenesis),
		Projection: self.projection, Heads: heads, Store: store, Clock: self.clock, Settings: settings,
		beforeWork: func(ctx context.Context) (func(), error) {
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(client.Close)
	return client
}

// Resolves the raw head at the coordinates named by the fixture's signed base.
func (self *testImplicitTagPreviewWorld) readHead(_ context.Context, version uint64, chain []byte) (*ConfigHead, error) {
	head := self.heads[version]
	if head == nil || !bytes.Equal(chain, testConfigHeadSha256(version)) {
		return nil, ErrConfigHeadUnavailable
	}
	return head, nil
}

// Makes the published projection current on the client.
func (self *testImplicitTagPreviewWorld) follow() {
	self.t.Helper()
	if err := self.client.CatchUp(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	if state := self.client.State(); state == nil || state.n != self.net.n || state.chain != self.net.chain {
		self.t.Fatalf("client did not publish the signed tip %d: %v", self.net.n, self.client.Pin())
	}
}

// Publishes the sequencer's latest entries and follows them.
func (self *testImplicitTagPreviewWorld) publish() {
	self.t.Helper()
	self.projection.publish(self.net)
	self.follow()
}

// Makes a candidate head with one raw file.
func (self *testImplicitTagPreviewWorld) withFile(path string, raw []byte) *ConfigHead {
	self.t.Helper()
	head, err := self.head.WithFile(path, raw)
	if err != nil {
		self.t.Fatal(err)
	}
	return head
}

// Sequences a new base with the real compiler's exact rows and checks that the moving client recompiles them.
func (self *testImplicitTagPreviewWorld) advanceHead(head *ConfigHead) {
	self.t.Helper()
	state := self.net.log.State()
	version, foldedThrough := state.Base().GetConfigVersion()+1, state.n
	records, known := self.net.log.foldedRecords(head.FoldedThrough()+1, foldedThrough)
	if !known {
		self.t.Fatal("the sequencer lost the next fold's records")
	}
	head, err := head.WithFold(records, foldedThrough)
	if err != nil {
		self.t.Fatal(err)
	}
	compileRows, err := self.net.log.foldRows(state, &bridge.ProjectionHeader{FoldedThrough: foldedThrough})
	if err != nil {
		self.t.Fatal(err)
	}
	rows := testImplicitTagPreviewCompile(self.t, head, compileRows)
	settings, _, err := head.ServiceSettings()
	if err != nil {
		self.t.Fatal(err)
	}
	chain := [sha256.Size]byte(testConfigHeadSha256(version))
	self.net.source.settings[chain] = settings
	if verdict := self.net.pushBase(self.net.owner, rows, foldedThrough, version, state.threshold); !verdict.Accepted() {
		self.t.Fatalf("the sequencer refused the compiled base: %v", verdict.Refusal)
	}
	self.head = head
	self.heads[version] = head
	compiled := self.compileRuns
	self.publish()
	checked := self.client.localHead.Load()
	if checked == nil || checked.head != head || checked.version != version || checked.chain != chain || self.compileRuns != compiled+1 {
		self.t.Fatalf("the moving full reader did not check the raw head at config version %d", version)
	}
}

// Produces the rows the real compiler and a moving full reader both see.
func testImplicitTagPreviewCompile(t *testing.T, head *ConfigHead, input *ConfigCompileRows) *bridge.ProjectionRows {
	t.Helper()
	encoded, err := CompileProjectionRows(head, input)
	if err != nil {
		t.Fatal(err)
	}
	rows := &bridge.ProjectionRows{}
	if err := proto.Unmarshal(encoded, rows); err != nil {
		t.Fatal(err)
	}
	return rows
}

// Admits a second signer and gives that member an Admin role by signed entries.
func (self *testImplicitTagPreviewWorld) admitAdmin() testConfigDevice {
	self.t.Helper()
	admin := self.net.device("reviewing admin device", testConfigId("reviewing admin member"))
	self.net.admitMember(self.net.owner, admin.memberId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	self.net.admitDevice(self.net.owner, admin, 0)
	self.setAdmin(admin.memberId, true)
	self.publish()
	return admin
}

// Sequences an AdminSet without changing the main ref.
func (self *testImplicitTagPreviewWorld) setAdmin(memberId Id, enabled bool) {
	self.t.Helper()
	set := &protocol.AdminSet{Header: self.net.header(), Owners: [][]byte{self.net.ownerMemberId.Bytes()}}
	if enabled {
		set.Admins = [][]byte{memberId.Bytes()}
	}
	self.net.mustPost(self.net.owner, bridge.SignedType_SIGNED_ADMIN_SET, set)
}

// A canonical tag inventory for the preview fixtures.
func testImplicitTagPreviewTags(t *testing.T) []byte {
	t.Helper()
	return testConfigMarshal(t, &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
		{Name: "reviewed", AtomId: testConfigId("reviewed ordinary atom").Bytes()},
	}})
}

func testImplicitTagPreviewSidecar(world *testImplicitTagPreviewWorld, device testConfigDevice) *Sidecar {
	t := world.t
	t.Helper()
	networkId := world.client.NetworkId()
	instance := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	if _, err := instance.createKeychain(networkId); err != nil {
		t.Fatal(err)
	}
	keys := &sidecarIdentityKeys{
		identitySeed: device.key.Seed(), clientKeySeed: testConfigDeviceKey("preview binding client").Seed(),
	}
	defer keys.erase()
	clientId, connectId := testConfigId("preview client"), testConfigId("preview instance")
	binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: networkId, SidecarId: device.sidecarId, ClientId: clientId, Generation: 1, IssuedAt: world.clock.Now(),
	}, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := persistSidecarIdentity(instance.secrets(networkId, sidecarCoreSecretsNamespace), keys, binding)
	if err != nil {
		t.Fatal(err)
	}
	if err := instance.RecordNetwork(SidecarNetworkRecord{
		NetworkId: networkId, SidecarId: device.sidecarId, ClientId: clientId, Generation: 1, ConnectInstanceId: connectId,
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	running := &Sidecar{
		ctx: ctx, clock: world.clock, instance: instance, networkId: &networkId, identity: identity,
		generation: &sidecarGeneration{
			ctx: ctx, generation: 1, networkId: networkId, identity: identity.clone(),
			connectInstanceId: connectId, binding: binding,
		},
		lifecycle: sidecarLifecycle{state: SidecarStateOffline, generation: 1},
	}
	running.authorities.authority = world.client.Authority()
	followerCtx, stopFollower := context.WithCancel(ctx)
	t.Cleanup(stopFollower)
	running.configFollower.Store(&SidecarConfigFollower{
		sidecar: running, ctx: followerCtx, cancel: stopFollower,
		state: NewMonitorValue(SidecarConfigFollowerStanding), networkId: &networkId,
		client: world.client, removeAuthority: func() {},
	})
	return running
}

func TestImplicitTagInventoryPreviewUsesAcceptedLocalHead(t *testing.T) {
	tagId := testConfigId("preview ordinary tag")
	raw, err := proto.Marshal(&protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
		{Name: "build", AtomId: tagId.Bytes()},
		{Name: "enclave", AtomId: EnclaveTagAtom().Bytes()},
	}})
	if err != nil {
		t.Fatal(err)
	}
	world := newTestImplicitTagPreviewWorld(t, "local inventory preview", raw)
	running := testImplicitTagPreviewSidecar(world, world.net.owner)
	networkId := world.client.NetworkId()
	// The originally verified raw head must suffice while its former reader is unavailable.
	world.client.args.Heads = testImplicitTagPreviewHeadReader(func(context.Context, uint64, []byte) (*ConfigHead, error) {
		t.Error("preview fetched a config head")
		return nil, ErrConfigHeadUnavailable
	})
	world.store.failCommitCount = 1
	before := world.client.State()
	pin := world.client.Pin()
	projectionReads := world.projection.readCount()
	beforeInstance := backendSnapshot(t, running.instance.backend)
	preview, err := running.PreviewImplicitTagInventory(t.Context(), networkId)
	if err != nil {
		t.Fatal(err)
	}
	if preview.NetworkId != networkId || preview.ConfigVersion != before.Base().GetConfigVersion() ||
		preview.Dormant || len(preview.ReviewSha256) != 64 ||
		!slices.Equal(preview.Direct, []ImplicitTagInventoryEntry{{Name: "build", AtomId: tagId}}) ||
		!slices.Equal(preview.Reserved, []ImplicitTagInventoryEntry{{Name: "enclave", AtomId: EnclaveTagAtom()}}) {
		t.Fatalf("unexpected verified inventory: %+v", preview)
	}
	repeated, err := running.PreviewImplicitTagInventory(t.Context(), networkId)
	if err != nil || repeated == nil || repeated.ReviewSha256 != preview.ReviewSha256 {
		t.Fatalf("repeating the same preview changed its receipt: %+v, %v", repeated, err)
	}
	if world.client.State() != before || !proto.Equal(pin, world.client.Pin()) ||
		world.projection.readCount() != projectionReads || world.store.failCommitCount != 1 ||
		!snapshotsEqual(beforeInstance, backendSnapshot(t, running.instance.backend)) {
		t.Fatal("preview fetched projection data, changed the authorization state or tried a durable write")
	}
}

type testImplicitTagPreviewClock struct {
	Clock
	nowCalls  int
	onFirst   func()
	onFinal   func()
	onRelease func()
}

func (self *testImplicitTagPreviewClock) Now() time.Time {
	self.nowCalls++
	if self.nowCalls == 1 && self.onFirst != nil {
		self.onFirst()
	}
	if self.nowCalls == 2 && self.onFinal != nil {
		self.onFinal()
	}
	if self.nowCalls == 3 && self.onRelease != nil {
		self.onRelease()
	}
	return self.Clock.Now()
}

type testImplicitTagPreviewContext struct {
	context.Context
	onErr func()
}

func (self *testImplicitTagPreviewContext) Err() error {
	self.onErr()
	return self.Context.Err()
}

// Ordinary admissions omit an expiry. Give the fixture's copied row a boundary for the shared signer check.
func (self *testImplicitTagPreviewWorld) expireOwnerIn(lifetime time.Duration) time.Time {
	state := configCopyState(self.client.State())
	state.sidecars = maps.Clone(state.sidecars)
	ownerId := self.net.owner.sidecarId
	row := proto.Clone(state.SidecarRow(ownerId)).(*bridge.SidecarRow)
	expires := time.UnixMilli(max(state.TimeMs(), self.clock.Now().UnixMilli())).Add(lifetime)
	row.NotAfter = expires.UnixMilli()
	state.sidecars[ownerId] = row
	self.client.Log().state.Store(state)
	return expires
}

func TestImplicitTagInventoryPreviewChecksExpiryAfterFinalReviewWait(t *testing.T) {
	tag := &protocol.ConfigAtomName{Name: "build", AtomId: testConfigId("expiry preview tag").Bytes()}
	world := newTestImplicitTagPreviewWorld(t, "preview expiry", testConfigMarshal(t, &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{tag}}))
	running := testImplicitTagPreviewSidecar(world, world.net.owner)
	client := world.client
	networkId := client.NetworkId()
	expires := world.expireOwnerIn(time.Minute)
	state := client.State()
	checked := client.localHead.Load()
	client.args.Heads = testImplicitTagPreviewHeadReader(func(context.Context, uint64, []byte) (*ConfigHead, error) {
		t.Error("preview fetched the config head")
		return nil, ErrConfigHeadUnavailable
	})
	world.store.failCommitCount = 1
	before := backendSnapshot(t, running.instance.backend)
	pin, projectionReads := client.Pin(), world.projection.readCount()
	if result, err := running.PreviewImplicitTagInventory(t.Context(), networkId); err != nil || result == nil || len(result.Direct) != 1 {
		t.Fatalf("preview before expiry returned %+v, %v", result, err)
	}

	deadline, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	await := func(step <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-step:
		case <-deadline.Done():
			t.Fatalf("no %s", what)
		}
	}
	firstSample, followHeld, finalReview := make(chan struct{}), make(chan struct{}), make(chan struct{})
	clock := &testImplicitTagPreviewClock{Clock: world.clock, onFirst: func() {
		close(firstSample)
		select {
		case <-followHeld:
		case <-deadline.Done():
		}
	}}
	running.clock = clock
	samplesAtWait := 0
	ctx := &testImplicitTagPreviewContext{Context: deadline, onErr: func() {
		if clock.nowCalls > 0 && samplesAtWait == 0 {
			samplesAtWait = clock.nowCalls
			close(finalReview)
		}
	}}
	type response struct {
		inventory *ImplicitTagInventoryPreview
		err       error
	}
	answered := make(chan response, 1)
	go func() {
		inventory, err := running.PreviewImplicitTagInventory(ctx, networkId)
		answered <- response{inventory: inventory, err: err}
	}()
	await(firstSample, "preview's first clock read")
	func() {
		client.followLock.Lock()
		defer client.followLock.Unlock()
		close(followHeld)
		await(finalReview, "preview's final review at the held follow lock")
		world.clock.Advance(expires.Sub(world.clock.Now()))
	}()
	var result response
	select {
	case result = <-answered:
	case <-deadline.Done():
		t.Fatal("preview did not answer after the final review was released")
	}
	if result.inventory != nil || !errors.Is(result.err, ErrServiceSettingsSigner) || samplesAtWait != 1 {
		t.Fatalf("preview returned %+v, %v with %d clock reads before the wait", result.inventory, result.err, samplesAtWait)
	}
	if client.State() != state || client.localHead.Load() != checked || !proto.Equal(pin, client.Pin()) ||
		world.projection.readCount() != projectionReads || world.store.failCommitCount != 1 ||
		!snapshotsEqual(before, backendSnapshot(t, running.instance.backend)) {
		t.Fatal("preview fetched or changed the held authorization data")
	}
}

func TestImplicitTagInventoryPreviewChecksExpiryAfterFinalScopeRead(t *testing.T) {
	world := newTestImplicitTagPreviewWorld(t, "expiry during preview scope", testImplicitTagPreviewTags(t))
	running := testImplicitTagPreviewSidecar(world, world.net.owner)
	client := world.client
	networkId := client.NetworkId()
	expires := world.expireOwnerIn(time.Minute)
	if result, err := running.PreviewImplicitTagInventory(t.Context(), networkId); err != nil || result == nil || len(result.Direct) != 1 {
		t.Fatalf("preview before expiry returned %+v, %v", result, err)
	}

	instanceCtx := running.instance.ctx
	expiredDuringRead := false
	running.instance.ctx = &testImplicitTagPreviewContext{Context: instanceCtx, onErr: func() {
		// The preview holds the follow lock only on the final read of the local device scope.
		if client.followLock.TryLock() {
			client.followLock.Unlock()
			return
		}
		if !expiredDuringRead {
			world.clock.Advance(expires.Sub(world.clock.Now()))
			expiredDuringRead = true
		}
	}}
	defer func() { running.instance.ctx = instanceCtx }()
	result, err := running.PreviewImplicitTagInventory(t.Context(), networkId)
	if !expiredDuringRead || result != nil || !errors.Is(err, ErrServiceSettingsSigner) {
		t.Fatalf("preview returned %+v, %v with expiry during scope recheck %t", result, err, expiredDuringRead)
	}
}

func TestImplicitTagInventoryPreviewWithholdsAtReleaseAfterScopeEnds(t *testing.T) {
	for _, test := range []struct {
		name       string
		transition func(*Sidecar, context.CancelFunc)
		want       error
	}{
		{name: "instance locks", transition: func(core *Sidecar, _ context.CancelFunc) {
			core.instance.Lock()
		}, want: ErrConfigHeadUnavailable},
		{name: "follower changes state", transition: func(core *Sidecar, _ context.CancelFunc) {
			core.ConfigFollower().moveTo(SidecarConfigFollowerCatchingUp, "")
		}, want: ErrConfigHeadUnavailable},
		{name: "request is canceled", transition: func(_ *Sidecar, cancel context.CancelFunc) {
			cancel()
		}, want: context.Canceled},
	} {
		world := newTestImplicitTagPreviewWorld(t, "late preview "+test.name, testImplicitTagPreviewTags(t))
		running := testImplicitTagPreviewSidecar(world, world.net.owner)
		networkId := world.client.NetworkId()
		if result, err := running.PreviewImplicitTagInventory(t.Context(), networkId); err != nil || result == nil || len(result.Direct) != 1 {
			t.Fatalf("%s, before the transition: %+v, %v", test.name, result, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		clock := &testImplicitTagPreviewClock{Clock: world.clock, onRelease: func() { test.transition(running, cancel) }}
		running.clock = clock
		result, err := running.PreviewImplicitTagInventory(ctx, networkId)
		cancel()
		if result != nil || !errors.Is(err, test.want) || clock.nowCalls != 3 {
			t.Fatalf("%s returned %+v, %v after %d clock reads, want %v", test.name, result, err, clock.nowCalls, test.want)
		}
	}
}

func TestImplicitTagInventoryPreviewRechecksLateAuthorizationFrontier(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*ConfigClient, *ConfigState)
	}{
		{name: "team hint", change: func(client *ConfigClient, state *ConfigState) {
			client.ReceiveNotice(PushNotice{Topic: PushTopicTeam, Version: state.n + 1})
		}},
		{name: "newer retained floor", change: func(client *ConfigClient, state *ConfigState) {
			floor := state.Pin()
			floor.Version++
			client.stateLock.Lock()
			defer client.stateLock.Unlock()
			client.raiseFloorWithLock(floor)
		}},
		{name: "floor has another chain at this version", change: func(client *ConfigClient, state *ConfigState) {
			floor := state.Pin()
			floor.Chain[0] ^= 1
			client.stateLock.Lock()
			defer client.stateLock.Unlock()
			client.raiseFloorWithLock(floor)
		}},
		{name: "withheld frontier", change: func(client *ConfigClient, state *ConfigState) {
			client.stateLock.Lock()
			defer client.stateLock.Unlock()
			client.withheldSince = time.UnixMilli(state.TimeMs())
		}},
	} {
		tag := &protocol.ConfigAtomName{Name: "build", AtomId: testConfigId("frontier preview tag").Bytes()}
		world := newTestImplicitTagPreviewWorld(t, "preview frontier "+test.name, testConfigMarshal(t, &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{tag}}))
		running := testImplicitTagPreviewSidecar(world, world.net.owner)
		client := world.client
		networkId := client.NetworkId()
		state, checked := client.State(), client.localHead.Load()
		client.args.Heads = testImplicitTagPreviewHeadReader(func(context.Context, uint64, []byte) (*ConfigHead, error) {
			t.Errorf("%s fetched the config head", test.name)
			return nil, ErrConfigHeadUnavailable
		})
		world.store.failCommitCount = 1
		before := backendSnapshot(t, running.instance.backend)
		pin, projectionReads := client.Pin(), world.projection.readCount()
		if result, err := running.PreviewImplicitTagInventory(t.Context(), networkId); err != nil || result == nil || len(result.Direct) != 1 {
			t.Fatalf("%s, before the change: %+v, %v", test.name, result, err)
		}
		clock := &testImplicitTagPreviewClock{Clock: world.clock, onFinal: func() { test.change(client, state) }}
		running.clock = clock
		result, err := running.PreviewImplicitTagInventory(t.Context(), networkId)
		if result != nil || !errors.Is(err, ErrConfigHeadUnavailable) || clock.nowCalls != 2 {
			t.Fatalf("%s returned %+v, %v after %d clock reads", test.name, result, err, clock.nowCalls)
		}
		if client.State() != state || client.localHead.Load() != checked || !proto.Equal(pin, client.Pin()) ||
			world.projection.readCount() != projectionReads || world.store.failCommitCount != 1 ||
			!snapshotsEqual(before, backendSnapshot(t, running.instance.backend)) {
			t.Fatalf("%s: preview fetched or changed the held authorization data", test.name)
		}
	}
}

type testImplicitTagPreviewSpillStore struct {
	SidecarStore
	opens int
}

func (self *testImplicitTagPreviewSpillStore) Open(name string) (io.ReadCloser, error) {
	self.opens++
	return self.SidecarStore.Open(name)
}

func TestImplicitTagInventoryPreviewRefusesSpillBeforeStoreRead(t *testing.T) {
	tag := &protocol.ConfigAtomName{Name: "build", AtomId: testConfigId("spilled preview tag").Bytes()}
	world := newTestImplicitTagPreviewWorld(t, "spilled preview", testConfigMarshal(t, &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{tag}}))
	running := testImplicitTagPreviewSidecar(world, world.net.owner)
	client := world.client
	if result, err := running.PreviewImplicitTagInventory(t.Context(), client.NetworkId()); err != nil || result == nil || len(result.Direct) != 1 {
		t.Fatalf("the same head in memory returned %+v, %v", result, err)
	}
	checked := client.localHead.Load()
	for _, path := range []string{ConfigHeadTagsPath, ConfigHeadGenesisPath} {
		files := maps.Clone(checked.head.files)
		raw := files[path].data
		blob := blobTestWrite(t, newEvsTestStore(t), NewBlobBudget(0), raw, len(raw))
		if !blob.stored || blob.Size() == 0 {
			t.Fatalf("%s was not spilled", path)
		}
		store := &testImplicitTagPreviewSpillStore{SidecarStore: blob.store}
		blob.store = store
		files[path] = newConfigHeadBlobFile(blob, sha256.Sum256(raw))
		head, err := newConfigHead(files, checked.head)
		if err != nil {
			t.Fatal(err)
		}
		stored := *checked
		stored.head = head
		client.localHead.Store(&stored)
		opens := store.opens
		result, err := running.PreviewImplicitTagInventory(t.Context(), client.NetworkId())
		if result != nil || !errors.Is(err, ErrConfigHeadUnavailable) || store.opens != opens {
			t.Fatalf("%s returned %+v, %v and made %d store reads", path, result, err, store.opens-opens)
		}
	}
}

func TestImplicitTagInventoryPreviewWithholdsAfterDeviceOrFollowerChanges(t *testing.T) {
	for _, test := range []struct {
		name       string
		transition func(*Sidecar)
	}{
		{name: "instance locks", transition: func(core *Sidecar) { core.instance.Lock() }},
		{name: "running generation stops", transition: func(core *Sidecar) {
			core.stateLock.Lock()
			core.generation = nil
			core.stateLock.Unlock()
		}},
		{name: "genesis refused", transition: func(core *Sidecar) {
			follower := core.ConfigFollower()
			follower.stateLock.Lock()
			follower.genesisRefused = true
			follower.stateLock.Unlock()
		}},
		{name: "follower canceled", transition: func(core *Sidecar) { core.ConfigFollower().cancel() }},
		{name: "standing client closed", transition: func(core *Sidecar) { core.ConfigFollower().Client().Close() }},
		{name: "installed authority changed", transition: func(core *Sidecar) {
			core.authorities.stateLock.Lock()
			core.authorities.changes++
			core.authorities.stateLock.Unlock()
		}},
	} {
		tagId := testConfigId("late preview tag")
		raw := testConfigMarshal(t, &protocol.ConfigAtomTable{
			Atoms: []*protocol.ConfigAtomName{{Name: "standby", AtomId: tagId.Bytes()}},
		})
		world := newTestImplicitTagPreviewWorld(t, "late preview "+test.name, raw)
		running := testImplicitTagPreviewSidecar(world, world.net.owner)
		networkId := world.client.NetworkId()
		world.client.args.Heads = testImplicitTagPreviewHeadReader(func(context.Context, uint64, []byte) (*ConfigHead, error) {
			t.Errorf("%s fetched the config head", test.name)
			return nil, ErrConfigHeadUnavailable
		})
		world.store.failCommitCount = 1
		before := backendSnapshot(t, running.instance.backend)
		pin := world.client.Pin()
		projectionReads := world.projection.readCount()
		healthy, err := running.PreviewImplicitTagInventory(t.Context(), networkId)
		if err != nil || healthy == nil || len(healthy.Direct) != 1 {
			t.Fatalf("%s, before the transition: %+v, %v", test.name, healthy, err)
		}
		clock := &testImplicitTagPreviewClock{Clock: world.clock, onFinal: func() { test.transition(running) }}
		running.clock = clock
		result, err := running.PreviewImplicitTagInventory(t.Context(), networkId)
		if result != nil || err == nil || clock.nowCalls != 2 {
			t.Fatalf("%s returned a preview or missed the transition: %+v, %v", test.name, result, err)
		}
		if world.projection.readCount() != projectionReads || world.store.failCommitCount != 1 ||
			!proto.Equal(pin, world.client.Pin()) ||
			!snapshotsEqual(before, backendSnapshot(t, running.instance.backend)) {
			t.Fatalf("%s fetched projection data, changed the authorization pin or wrote local storage", test.name)
		}
	}
}

func TestImplicitTagInventoryPreviewRequiresAnAlreadyOpenMatchingKeychain(t *testing.T) {
	world := newTestImplicitTagPreviewWorld(t, "preview committed generation", nil)
	running := testImplicitTagPreviewSidecar(world, world.net.owner)
	networkId := world.client.NetworkId()
	record, ok := running.networkRecordOf(networkId)
	if !ok {
		t.Fatal("fixture has no committed record")
	}
	record.Generation = 0
	if err := running.instance.RecordNetwork(record); err != nil {
		t.Fatal(err)
	}
	if result, err := running.PreviewImplicitTagInventory(t.Context(), networkId); result == nil || err != nil {
		t.Fatalf("the open matching binding did not support a legacy row: %+v (%v)", result, err)
	}
	refuse := func(want error) {
		t.Helper()
		if result, err := running.PreviewImplicitTagInventory(t.Context(), networkId); result != nil || !errors.Is(err, want) {
			t.Fatalf("an unavailable binding returned %+v (%v), want %v", result, err, want)
		}
	}
	record.ClientId = testConfigId("superseded preview client")
	if err := running.instance.RecordNetwork(record); err != nil {
		t.Fatal(err)
	}
	refuse(ErrServiceSettingsSigner)
	record.ClientId = running.identity.ClientId
	if err := running.instance.RecordNetwork(record); err != nil {
		t.Fatal(err)
	}
	binding := running.generation.binding
	running.generation.binding = []byte("a different binding")
	refuse(ErrServiceSettingsSigner)
	running.generation.binding = binding
	before := backendSnapshot(t, running.instance.backend)
	running.instance.stateLock.Lock()
	opened := running.instance.networkIdKeychains[networkId]
	delete(running.instance.networkIdKeychains, networkId)
	running.instance.stateLock.Unlock()
	t.Cleanup(opened.close)
	refuse(ErrConfigHeadUnavailable)
	running.instance.stateLock.Lock()
	keychain := running.instance.networkIdKeychains[networkId]
	running.instance.stateLock.Unlock()
	if keychain != nil || !snapshotsEqual(before, backendSnapshot(t, running.instance.backend)) {
		t.Fatal("preview reopened a keychain or changed durable state")
	}
}

func TestImplicitTagInventoryPreviewRequiresCurrentDeviceAndRole(t *testing.T) {
	world := newTestImplicitTagPreviewWorld(t, "current preview role", nil)
	admin := world.admitAdmin()
	running := testImplicitTagPreviewSidecar(world, admin)
	networkId := world.client.NetworkId()
	if result, err := running.PreviewImplicitTagInventory(t.Context(), networkId); err != nil ||
		result == nil || result.Direct == nil || result.Reserved == nil || len(result.Direct)+len(result.Reserved) != 0 {
		t.Fatalf("a current Admin did not see explicit empty inventory: %+v, %v", result, err)
	}
	refuse := func(networkId Id) {
		t.Helper()
		if result, err := running.PreviewImplicitTagInventory(t.Context(), networkId); result != nil || !errors.Is(err, ErrServiceSettingsSigner) {
			t.Fatalf("preview returned names or the wrong refusal: %+v, %v", result, err)
		}
	}
	refuse(testConfigId("another network"))
	running.lifecycle.state = SidecarStateLocked
	refuse(networkId)
	running.lifecycle.state = SidecarStateOffline
	running.lifecycle.generation++
	refuse(networkId)
	running.lifecycle.generation--
	running.identity.IdentityPublicKey[0] ^= 1
	refuse(networkId)
	running.identity.IdentityPublicKey[0] ^= 1
	base := world.client.State().Base()
	world.setAdmin(admin.memberId, false)
	world.publish()
	if world.client.State().Base() != base {
		t.Fatal("the demotion was not in the live tail over the same base")
	}
	refuse(networkId)
}

func TestImplicitTagInventoryPreviewRefusesUnverifiedLocalFrontier(t *testing.T) {
	world := newTestImplicitTagPreviewWorld(t, "unverified preview frontier", nil)
	running := testImplicitTagPreviewSidecar(world, world.net.owner)
	networkId := world.client.NetworkId()
	checked := world.client.localHead.Load()
	refuse := func() {
		t.Helper()
		if result, err := running.PreviewImplicitTagInventory(t.Context(), networkId); result != nil ||
			!errors.Is(err, ErrConfigHeadUnavailable) {
			t.Fatalf("preview accepted an unverified frontier: %+v, %v", result, err)
		}
	}
	world.client.localHead.Store(nil)
	refuse()
	pending := *checked
	pending.version++
	world.client.localHead.Store(&pending)
	refuse()
	pending.version--
	pending.chain[0] ^= 1
	refuse()
	world.client.localHead.Store(checked)
	world.client.stateLock.Lock()
	world.client.hinted = world.client.State().Pin().GetVersion() + 1
	world.client.stateLock.Unlock()
	refuse()
}

func TestImplicitTagInventoryPreviewSeparatesMaterializedTagsAndSelectors(t *testing.T) {
	world := newTestImplicitTagPreviewWorld(t, "selector provenance", nil)
	unused := world.admitAdmin()
	buildId, mailId := testConfigId("owned build tag"), testConfigId("reserved mail tag")
	unusedId := AclDerivedAtom(AclDerivedAtomSidecar, unused.sidecarId.Bytes())
	tags := &protocol.ConfigAtomTable{Atoms: []*protocol.ConfigAtomName{
		{Name: "build", AtomId: buildId.Bytes()},
		{Name: "mail", AtomId: mailId.Bytes()},
		{Name: "standby", AtomId: unusedId.Bytes()},
	}}
	policyBytes := []byte(fmt.Sprintf(`{
		"tagOwners":{"tag:build":["autogroup:admin"]},
		"grants":[{"src":["sidecar:%s"],"dst":["autogroup:self"],"allow":["dial"]}]
	}`, world.net.owner.sidecarId))
	policy, err := ParseAclPolicy(policyBytes)
	if err != nil {
		t.Fatal(err)
	}
	rules, err := aclSaveRuleTable(nil, policy, bytes.NewReader(bytes.Repeat([]byte{9}, 16)))
	if err != nil {
		t.Fatal(err)
	}
	head := world.withFile(ConfigHeadTagsPath, testConfigMarshal(t, tags))
	head, err = head.WithFile(ConfigHeadPolicyPath, policyBytes)
	if err != nil {
		t.Fatal(err)
	}
	head, err = head.WithFile(ConfigHeadRulesPath, testConfigMarshal(t, rules))
	if err != nil {
		t.Fatal(err)
	}
	world.advanceHead(head)
	state := world.client.State()
	owner := testImplicitTagPreviewSidecar(world, world.net.owner)
	preview, err := owner.PreviewImplicitTagInventory(t.Context(), state.NetworkId())
	if err != nil || preview == nil || !preview.Dormant ||
		!slices.Equal(preview.Direct, []ImplicitTagInventoryEntry{{Name: "build", AtomId: buildId}, {Name: "standby", AtomId: unusedId}}) ||
		!slices.Equal(preview.Reserved, []ImplicitTagInventoryEntry{{Name: "mail", AtomId: mailId}}) {
		t.Fatalf("the accepted explicit document did not show dormant ordinary tags: %+v, %v", preview, err)
	}

	input, err := NewAclCompileInput(world.head, ConfigCompileRowsOf(state))
	if err != nil {
		t.Fatal(err)
	}
	stock, err := CompileAcl(input)
	if err != nil {
		t.Fatal(err)
	}
	optedIn, err := newAclCompilerTables(input)
	if err != nil {
		t.Fatal(err)
	}
	optedIn.observedDerivedAtoms = make(map[Id]struct{})
	if err := optedIn.compile(); err != nil {
		t.Fatal(err)
	}
	if err := optedIn.compileBridge(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(testConfigMarshal(t, stock), testConfigMarshal(t, optedIn.rows)) {
		t.Fatal("observing derived atoms changed projection bytes")
	}
	ownerAtom := AclDerivedAtom(AclDerivedAtomSidecar, world.net.owner.sidecarId.Bytes())
	if _, ok := optedIn.observedDerivedAtoms[ownerAtom]; !ok || len(optedIn.observedDerivedAtoms) != 1 ||
		optedIn.atoms[buildId] == nil || optedIn.atoms[mailId] == nil {
		t.Fatal("the observation lost the materialized selector or misclassified a tag or unused enrollment")
	}

	tags.Atoms = append(tags.Atoms, &protocol.ConfigAtomName{Name: "work", AtomId: ownerAtom.Bytes()})
	world.advanceHead(world.withFile(ConfigHeadTagsPath, testConfigMarshal(t, tags)))
	if preview, err := owner.PreviewImplicitTagInventory(t.Context(), state.NetworkId()); preview != nil || !errors.Is(err, ErrAclCompile) {
		t.Fatalf("preview disclosed an ordinary alias of a materialized sidecar selector: %+v, %v", preview, err)
	}
}

func TestImplicitTagInventoryPreviewChecksClaimAndGrantNamespaces(t *testing.T) {
	world := newTestImplicitTagPreviewWorld(t, "live namespaces", nil)
	state := world.client.State()
	enclaveId := testConfigId("enclave preview identity")
	claimId := EnclaveIdTagAtom(enclaveId)
	enclaveName := strings.TrimPrefix(EnclaveTagName(enclaveId), "tag:")
	otherEnclaveId := testConfigId("another enclave preview identity")
	otherEnclaveName := strings.TrimPrefix(EnclaveTagName(otherEnclaveId), "tag:")
	for _, test := range []struct {
		name        string
		tagName     string
		tagId       Id
		wantRefusal string
	}{
		{name: "claim bound to its reserved name", tagName: enclaveName, tagId: claimId},
		{name: "ordinary alias of a claim", tagName: "ordinary", tagId: claimId, wantRefusal: "conflicts with another selector"},
		{name: "different reserved name", tagName: otherEnclaveName, tagId: claimId, wantRefusal: "conflicts with another selector"},
		{name: "prefixed selector in the tag table", tagName: EnclaveTagName(enclaveId), tagId: claimId, wantRefusal: "malformed tag name"},
	} {
		view := configCopyState(state)
		view.tagClaims = map[Id]*bridge.TagClaimRow{claimId: {
			TagId: claimId.Bytes(), SidecarId: world.net.owner.sidecarId.Bytes(), At: state.n,
		}}
		head := world.withFile(ConfigHeadTagsPath, testConfigMarshal(t, &protocol.ConfigAtomTable{
			Atoms: []*protocol.ConfigAtomName{{Name: test.tagName, AtomId: test.tagId.Bytes()}},
		}))
		inventory, err := aclReadImplicitTagPreviewInventory(view, head)
		if test.wantRefusal != "" {
			if inventory != nil || !errors.Is(err, ErrAclCompile) || !strings.Contains(err.Error(), test.wantRefusal) {
				t.Fatalf("%s: inventory %+v, error %v, want %q", test.name, inventory, err, test.wantRefusal)
			}
			continue
		}
		if err != nil || inventory == nil {
			t.Fatalf("%s: the known namespace was refused: %v", test.name, err)
		}
		atoms := inventory.table.GetAtoms()
		if len(atoms) != 1 || atoms[0].GetName() != enclaveName || !bytes.Equal(atoms[0].GetAtomId(), claimId.Bytes()) ||
			len(inventory.admissionTagIds) != 0 {
			t.Fatalf("%s: reserved claim changed names or entered direct admission: %v, %v", test.name, atoms, inventory.admissionTagIds)
		}
	}
	net, _, _, activatedAt := testConfigGrantActivation(t, testConfigId("live preview grant request").Bytes())
	before, after := net.statesAt[activatedAt-1], net.log.State()
	if before == nil || before.Base() != after.Base() {
		t.Fatal("the fixture did not apply the grant above the same accepted base")
	}
	source := AclDerivedAtom(AclDerivedAtomSidecar, net.owner.sidecarId.Bytes())
	head, err := testConfigHead(t, net).WithFile(ConfigHeadTagsPath, testConfigMarshal(t, &protocol.ConfigAtomTable{
		Atoms: []*protocol.ConfigAtomName{{Name: "ordinary", AtomId: source.Bytes()}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if inventory, err := aclReadImplicitTagPreviewInventory(before, head); err != nil || inventory == nil {
		t.Fatalf("the unmaterialized source made the inventory unavailable: %v", err)
	}
	if inventory, err := aclReadImplicitTagPreviewInventory(after, head); inventory != nil || !errors.Is(err, ErrAclCompile) {
		t.Fatalf("inventory missed a source in the verified grant tail: %+v, %v", inventory, err)
	}
}

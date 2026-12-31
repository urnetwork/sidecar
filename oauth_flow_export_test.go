//go:build !ios_extension && !sidecar_http

// The bridge the connected-services tests of package sidecar_test reach a member's devices through (CONN-M13-05, -06):
// they need computetest's FakeOauthIssuer, and computetest imports this package, so they cannot be this package's own
// tests. A world is the seal's test world (oauth_seal_test.go: real HPKE-XWing seals to ReaderKeys signed by each
// device's identity key, secret repos held to the version each write read), its clock firing its waits as it moves, so
// a fake clock's Advance ends a request's or a wait's bound; each device has its connection store, keeper, Connector
// and ConnectionClient over the egress and definitions the test gives, a fake of CTRUST's check, an approval
// capability the test sets, and notes in memory that outlive a Restart.

package sidecar

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// A member's world for the connect tests: see the file header. Safe for concurrent use.
type ConnectWorldForTest struct {
	t           testing.TB
	world       *testDeviceSealWorld
	definitions ServiceDefinitionSource
	disclosures *ConnectDisclosuresForTest
	// The member every device of the world belongs to.
	Member Id

	stateLock sync.Mutex
	egress    *ServiceEgress
	policy    *ComputePolicyView
	watchers  map[Id]map[int]func()
	nextWatch int
	// runs after each write a device's store makes, landed or not; nil for none
	afterWrite func(repoId Id, writer Id, err error)
	// the log's newest position, each device's admission in it, and the member's devices revoked, for the lifecycles
	// (oauth_lifecycle_export_test.go)
	position   uint64
	admittedAt map[Id]uint64
	revoked    []*connectionRevokedDevice
	lifecycles []*ConnectionLifecycleForTest
}

// A world whose devices connect the services definitions lists, its policy the defaults (every service, auto egress)
// and every disclosure acknowledged.
func NewConnectWorldForTest(t testing.TB, definitions ServiceDefinitionSource) *ConnectWorldForTest {
	world := newTestDeviceSealWorld(t)
	world.clock.firesWaits = true
	return &ConnectWorldForTest{
		t:           t,
		world:       world,
		definitions: definitions,
		disclosures: &ConnectDisclosuresForTest{versions: map[string]uint32{}, acknowledged: map[string]uint32{}, acknowledgeAll: true},
		Member:      NewId(),
		policy:      NewComputePolicyView(nil, true),
		watchers:    map[Id]map[int]func(){},
		admittedAt:  map[Id]uint64{},
	}
}

// The world's clock, which the egress and the fake issuer read too.
func (self *ConnectWorldForTest) Clock() Clock {
	return self.world.clock
}

// Moves the world's clock, firing every wait it reaches.
func (self *ConnectWorldForTest) Advance(timeout time.Duration) {
	self.world.clock.Advance(timeout)
}

// How many waits have been set on the world's clock.
func (self *ConnectWorldForTest) WaitCount() int {
	return self.world.clock.waitCount.Value()
}

// Blocks until a wait past the clock's first count is set for timeout from now.
func (self *ConnectWorldForTest) AwaitWait(count int, timeout time.Duration) {
	at := self.world.clock.Now().Add(timeout)
	for {
		set, notify := self.world.clock.waitAt(count, at)
		if set {
			return
		}
		<-notify
	}
}

// The egress every device's calls take.
func (self *ConnectWorldForTest) SetEgress(egress *ServiceEgress) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.egress = egress
}

// The network's compute policy every device reads; nil is a policy not yet read.
func (self *ConnectWorldForTest) SetPolicy(policy *ComputePolicyView) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.policy = policy
}

// The fake of CTRUST's check every device reads.
func (self *ConnectWorldForTest) Disclosures() *ConnectDisclosuresForTest {
	return self.disclosures
}

// Every file of every repo, for a scan.
func (self *ConnectWorldForTest) Files() [][]byte {
	return self.world.everything()
}

// connection.json of repoId's connection as it stands, parsed; nil for none.
func (self *ConnectWorldForTest) Connection(repoId Id) *Connection {
	content := self.world.file(repoId, connectionFileName)
	if content == nil {
		return nil
	}
	connection, err := parseConnectionRecord(content)
	if err != nil {
		self.t.Fatalf("the connection of %s: %v", repoId, err)
	}
	return connection
}

// Runs hold before each write a device's store or keeper makes, with no lock held; nil runs none.
func (self *ConnectWorldForTest) HoldWrites(hold func(repoId Id, writer Id)) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	self.world.beforeWrite = hold
}

// Blocks until a wait set after the clock's first count waits is due within timeout from now, so an Advance by timeout
// fires it.
func (self *ConnectWorldForTest) AwaitWaitDue(count int, timeout time.Duration) {
	self.world.clock.awaitWaitDue(count, self.world.clock.Now().Add(timeout))
}

// Runs after once each write a device's store makes ends, landed or not, with its error; nil runs none.
func (self *ConnectWorldForTest) AfterWrites(after func(repoId Id, writer Id, err error)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.afterWrite = after
}

// Calls every watcher of repoId, as a repo change listener would.
func (self *ConnectWorldForTest) notify(repoId Id) {
	watchers := func() []func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		watchers := []func(){}
		for _, watcher := range self.watchers[repoId] {
			watchers = append(watchers, watcher)
		}
		return watchers
	}()
	for _, watcher := range watchers {
		watcher()
	}
}

// A watch of repoId's writes, as a Sidecar's repo change listener.
func (self *ConnectWorldForTest) watch(repoId Id, notify func()) func() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nextWatch += 1
	watchId := self.nextWatch
	if self.watchers[repoId] == nil {
		self.watchers[repoId] = map[int]func(){}
	}
	self.watchers[repoId][watchId] = notify
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.watchers[repoId], watchId)
	}
}

// A fake of CTRUST's check: each disclosure at a version, 1 unless set, acknowledged at another. Safe for concurrent
// use.
type ConnectDisclosuresForTest struct {
	stateLock      sync.Mutex
	versions       map[string]uint32
	acknowledged   map[string]uint32
	acknowledgeAll bool
	checkCount     int
}

// Every disclosure acknowledged at its version (all), or none but those Acknowledge names.
func (self *ConnectDisclosuresForTest) AcknowledgeAll(all bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.acknowledgeAll = all
}

// The person's acknowledgment of id at version.
func (self *ConnectDisclosuresForTest) Acknowledge(id string, version uint32) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.acknowledged[id] = version
}

// id's current version.
func (self *ConnectDisclosuresForTest) SetVersion(id string, version uint32) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.versions[id] = version
}

// How many checks were made.
func (self *ConnectDisclosuresForTest) CheckCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.checkCount
}

// See ConnectDisclosureSource: every id asks, the person's scope.
func (self *ConnectDisclosuresForTest) Check(ctx context.Context, id string) (*ComputeDisclosureVerdict, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.checkCount += 1
	version := self.versions[id]
	if version == 0 {
		version = 1
	}
	acknowledged := self.acknowledged[id]
	if self.acknowledgeAll {
		acknowledged = version
	}
	return &ComputeDisclosureVerdict{Id: id, Version: version, Asks: true, Scope: ComputeDisclosureScopePerson,
		Acknowledged: acknowledged, Covered: version <= acknowledged}, nil
}

// See ConnectDisclosureSource.
func (self *ConnectDisclosuresForTest) Require(ctx context.Context, id string, locale string) error {
	verdict, err := self.Check(ctx, id)
	if err != nil {
		return err
	}
	if verdict.Covered {
		return nil
	}
	return verdict.Required("")
}

// What a test device is.
type ConnectDeviceArgsForTest struct {
	// Desktop where empty.
	Platform DeviceSealPlatform
	// Neither approval-capable nor a writer: a tagged sidecar, its sponsor named and no consent.
	Tagged             bool
	ReadOnly           bool
	NotApprovalCapable bool
	// Nil takes the defaults.
	Settings *OauthSettings
	// Android's AuthorizationClient; nil for none.
	Authorizer ConnectAuthorizer
	// Nil logs nothing.
	Log Logger
	// Nil writes no support events.
	SupportLog SupportLogWriter
	// The person's answer in the key origin's sheet on a page: what is saved, its lines and what the passkey is over. Nil
	// has nobody answer.
	ConfirmSave func(save HarnessSave, facts []*ApprovalLine, content []byte) error
}

// One device of the world: see the file header.
type ConnectDeviceForTest struct {
	world  *ConnectWorldForTest
	device *testDeviceSealDevice
	repos  *connectReposForTest
	keeper *DeviceSealKeeper
	args   ConnectDeviceArgsForTest
	Id     Id
	Store  *ConnectionStore
	// Notes in memory that outlive a Restart; FailNoteWrites makes the next writes fail.
	Notes     *ConnectNotesForTest
	Connector *Connector
	Client    *ConnectionClient
	// nil until Lifecycle makes one
	lifecycle *ConnectionLifecycleForTest
}

// Has gkm hold no ReaderKey of the device's, as before its upkeep's first upload.
func (self *ConnectDeviceForTest) NoReaderKeyYet() {
	key := self.device.newestKey()
	self.device.world.stateLock.Lock()
	defer self.device.world.stateLock.Unlock()
	key.uploaded = false
}

// A device's repos that tell the world's watchers of each write that lands.
type connectReposForTest struct {
	*testConnectionRepos
	world *ConnectWorldForTest
}

// See connectionRepos.
func (self *connectReposForTest) write(ctx context.Context, repoId Id, writes []*deviceSealWrite, head *evsSecretWriteHead) error {
	err := self.testConnectionRepos.write(ctx, repoId, writes, head)
	if err == nil {
		self.world.notify(repoId)
	}
	after := func() func(repoId Id, writer Id, err error) {
		self.world.stateLock.Lock()
		defer self.world.stateLock.Unlock()
		return self.world.afterWrite
	}()
	if after != nil {
		after(repoId, self.id, err)
	}
	return err
}

// A new device of the member.
func (self *ConnectWorldForTest) Device(args *ConnectDeviceArgsForTest) *ConnectDeviceForTest {
	if args == nil {
		args = &ConnectDeviceArgsForTest{}
	}
	member := self.Member
	device := self.world.device(&testDeviceSealDeviceArgs{member: &member, consented: !args.Tagged, platform: args.Platform, readOnly: args.ReadOnly})
	if args.Platform == DeviceSealPlatformPage {
		device.sealer.pagePurpose = servicePagePurpose
	}
	repos := &connectReposForTest{
		testConnectionRepos: &testConnectionRepos{testDeviceSealDevice: device},
		world:               self,
	}
	connect := &ConnectDeviceForTest{
		world:  self,
		device: device,
		repos:  repos,
		args:   *args,
		Id:     device.id,
		Notes:  &ConnectNotesForTest{searchMemoryStore: newSearchMemoryStore()},
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.position += 1
		self.admittedAt[device.id] = self.position
	}()
	keeper, err := newDeviceSealKeeper(&deviceSealKeeperArgs{
		Sealer: device.sealer,
		Store:  device,
		Kinds:  []*DeviceSealRecordKind{testConnectionKind(self.t)},
		Clock:  self.world.clock,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	connect.keeper = keeper
	store, err := newConnectionStore(&connectionStoreArgs{
		Sealer:      device.sealer,
		Repos:       repos,
		Definitions: self.definitions,
		Settings:    args.Settings,
		Clock:       self.world.clock,
		Log:         args.Log,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	connect.Store = store
	connect.Restart()
	return connect
}

// A process's restart: a new Connector and ConnectionClient over the same store and notes, holding no access token.
func (self *ConnectDeviceForTest) Restart() {
	world := self.world
	args := self.args
	connector, err := newConnector(&connectorArgs{
		Store: func() (*ConnectionStore, error) { return self.Store, nil },
		Egress: func() (*ServiceEgress, error) {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			if world.egress == nil {
				return nil, errors.New("no egress in the test's world")
			}
			return world.egress, nil
		},
		Policy: func() (*ComputePolicyView, error) {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			if world.policy == nil {
				return nil, ErrComputePolicyUnread
			}
			return world.policy, nil
		},
		Disclosures: func() (ConnectDisclosureSource, error) { return world.disclosures, nil },
		ApprovalCapable: func() (bool, error) {
			return !args.Tagged && !args.ReadOnly && !args.NotApprovalCapable, nil
		},
		Authorizer: func() ConnectAuthorizer { return args.Authorizer },
		ConfirmSave: func(ctx context.Context, saving *harnessSaving) error {
			if args.ConfirmSave == nil {
				return ErrSidecarActPresence
			}
			return args.ConfirmSave(saving.save, saving.facts, saving.content)
		},
		Settings: args.Settings,
		Clock:    world.world.clock,
		Log:      args.Log,
	})
	if err != nil {
		world.t.Fatal(err)
	}
	client, err := newConnectionClient(&connectionClientArgs{
		Connector:  connector,
		Notes:      func() (SidecarStore, error) { return self.Notes, nil },
		Watch:      world.watch,
		SupportLog: args.SupportLog,
	})
	if err != nil {
		world.t.Fatal(err)
	}
	self.Connector, self.Client = connector, client
}

// Has each write the device's store makes answer err in place of landing, nil to land.
func (self *ConnectDeviceForTest) FailWrites(err error) {
	self.world.world.stateLock.Lock()
	defer self.world.world.stateLock.Unlock()
	self.repos.writeErr = err
}

// One sync of repoId by the device's keeper: it seals for the askers and drops what it should.
func (self *ConnectDeviceForTest) Sync(repoId Id) {
	if _, err := self.keeper.SyncRepo(context.Background(), repoId); err != nil {
		self.world.t.Fatalf("a sync by %s: %v", self.Id, err)
	}
}

// A new ReaderKey for the device, signed an hour after its last and uploaded: its newest.
func (self *ConnectDeviceForTest) NewReaderKey() {
	self.device.newReaderKey()
}

// Notes kept in memory, which outlive a Restart; FailNoteWrites makes the next writes fail before anything lands.
type ConnectNotesForTest struct {
	*searchMemoryStore
	stateLock  sync.Mutex
	failCount  int
	writeCount int
}

// The next count writes fail.
func (self *ConnectNotesForTest) FailNoteWrites(count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.failCount = count
}

// How many notes were written.
func (self *ConnectNotesForTest) WriteCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.writeCount
}

// Every note's bytes, for a scan.
func (self *ConnectNotesForTest) Everything() [][]byte {
	self.searchMemoryStore.stateLock.Lock()
	defer self.searchMemoryStore.stateLock.Unlock()
	everything := [][]byte{}
	for _, content := range self.searchMemoryStore.files {
		everything = append(everything, append([]byte{}, content...))
	}
	return everything
}

// See SidecarStore: a failing write fails here, before anything is taken.
func (self *ConnectNotesForTest) Create(name string) (SidecarStoreWriter, error) {
	failing := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if 0 < self.failCount {
			self.failCount -= 1
			return true
		}
		self.writeCount += 1
		return false
	}()
	if failing {
		return nil, ErrSidecarStoreFailed
	}
	return self.searchMemoryStore.Create(name)
}

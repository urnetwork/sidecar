//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// The network store's join (storage_join.go; STORAGE-814 T44; D-TEAM-35, D-TEAM-37; FS-129's join clauses): a
// Community device holding its island lists evs/store, reads each live entry marked network under its own
// store_genesis, holds the Signed Genesis to it and verifies the log as a keyless reader does, and joins nothing until
// the person compares the safety number and the store admits it; an entry marked island, none live, a Genesis that
// does not match, a log that designates another holder or a forged one the person's comparison refuses joins nothing,
// and a holder that answers local_store_moved names the holder the join takes once a later list names it. The holder
// source names this device where its own island designates it, the island becoming the network store in place.
// Synthetic values only; every pass runs on the test's goroutine.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A test network whose genesis owner's device is ownerLabel's, under networkLabel's id: two of the same network id
// and other owners are an honest store and a forged one.
func newStorageJoinTestNet(t testing.TB, networkLabel string, ownerLabel string, genesisFields ...[]byte) *testConfigNet {
	t.Helper()
	self := &testConfigNet{
		t:             t,
		networkId:     testConfigId(networkLabel),
		ownerMemberId: testConfigId("owner member"),
		source:        newTestConfigRowsSource(),
		timeMs:        testConfigStartMs,
		statesAt:      map[uint64]*ConfigState{},
		verdicts:      map[uint64]ConfigVerdict{},
	}
	self.owner = testConfigDevice{sidecarId: testConfigId(ownerLabel), memberId: self.ownerMemberId, key: testConfigDeviceKey(ownerLabel)}
	genesis := &bridge.Genesis{
		NetworkId:              self.networkId.Bytes(),
		ConfigRepoId:           testConfigId("config repo of " + ownerLabel).Bytes(),
		OwnerMemberId:          self.ownerMemberId.Bytes(),
		OwnerSidecarId:         self.owner.sidecarId.Bytes(),
		OwnerIdentityPublicKey: self.owner.publicKey(),
		TimeMs:                 testConfigStartMs,
	}
	self.signedGenesis = self.sign(self.owner, bridge.SignedType_SIGNED_GENESIS, genesis)
	for _, fields := range genesisFields {
		self.signedGenesis = append(self.signedGenesis, fields...)
	}
	self.chain = bridge.GenesisChain(self.signedGenesis)
	log, err := NewConfigLog(testConfigLogSettings(), self.signedGenesis)
	if err != nil {
		t.Fatal(err)
	}
	self.log = log
	self.statesAt[0] = log.State()
	head := testConfigHead(t, self)
	rows, err := CompileProjectionRows(head, configGenesisCompileRows(genesis, self.chain))
	if err != nil {
		t.Fatal(err)
	}
	if verdict := self.push(self.baseOverRows(self.owner, rows, 0, 1, 0)); !verdict.Accepted() {
		t.Fatalf("base 1: %v", verdict.Refusal)
	}
	return self
}

// The SHA-256 of net's Signed Genesis, the store_genesis its holder lists.
func storageJoinTestGenesis(net *testConfigNet) []byte {
	return slices.Clone(net.chain0())
}

// A_0.
func (self *testConfigNet) chain0() []byte {
	chain := bridge.GenesisChain(self.signedGenesis)
	return chain[:]
}

// One holder's evs/store as a join reads it: GET /network/config/projection over the log it last published, from the
// position asked, pageSize entries a page; or the refusal set.
type storageJoinTestStore struct {
	pageSize int
	// the entries it no longer holds, before the first it serves
	missing uint64
	padding []byte
	sample  func()
	// answers a posted statement, nil for a store that takes none
	post func(signed []byte) (*sidecarConfigPinReply, *ConfigSequencerError)

	stateLock     sync.Mutex
	signedGenesis []byte
	entries       [][]byte
	rows          [][]byte
	tip           *sidecarConfigPinReply
	log           *ConfigLog
	refusal       *ConfigSequencerError
	reads         int
}

func newStorageJoinTestStore(net *testConfigNet) *storageJoinTestStore {
	store := &storageJoinTestStore{pageSize: 1000}
	store.publish(net)
	return store
}

// Serves what net's log holds now.
func (self *storageJoinTestStore) publish(net *testConfigNet) {
	self.publishThrough(net, uint64(len(net.entries)))
}

// Serves net's log through position n alone: a copy short of the tip.
func (self *storageJoinTestStore) publishThrough(net *testConfigNet, n uint64) {
	rows := [][]byte{}
	digests := [][sha256.Size]byte{}
	for digest := range net.source.rows {
		digests = append(digests, digest)
	}
	slices.SortFunc(digests, func(a [sha256.Size]byte, b [sha256.Size]byte) int { return bytes.Compare(a[:], b[:]) })
	for _, digest := range digests {
		rows = append(rows, bytes.Clone(net.source.rows[digest]))
	}
	entries := [][]byte{}
	for _, entryBytes := range net.entries[:n] {
		entries = append(entries, bytes.Clone(entryBytes))
	}
	tip := &sidecarConfigPinReply{N: n}
	if state := net.statesAt[n]; state != nil {
		tip.Chain = bytes.Clone(state.Pin().GetChain())
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.signedGenesis = bytes.Clone(net.signedGenesis)
	self.entries, self.missing = entries, 0
	self.rows = rows
	self.tip = tip
	self.log = nil
	if n == uint64(len(net.entries)) {
		self.log = net.log
	}
}

// Answers each read refusal from now on, nil to serve the log again.
func (self *storageJoinTestStore) refuse(refusal *ConfigSequencerError) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refusal = refusal
}

func (self *storageJoinTestStore) readCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.reads
}

func (self *storageJoinTestStore) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if self.post != nil && request.Method == http.MethodPost && request.URL.Path == "/network/config/delta" {
		self.servePost(writer, request)
		return
	}
	if request.Method != http.MethodGet || request.URL.Path != "/network/config/projection" {
		http.NotFound(writer, request)
		return
	}
	after, err := strconv.ParseUint(request.URL.Query().Get("after"), 10, 64)
	if err != nil {
		http.Error(writer, "after", http.StatusBadRequest)
		return
	}
	self.stateLock.Lock()
	self.reads += 1
	refusal := self.refusal
	projection := &ConfigProjection{Rows: self.rows}
	if self.tip.N != 0 {
		projection.Tip = &bridge.AuthPin{Version: self.tip.N, Chain: self.tip.Chain}
	}
	if after == 0 {
		projection.SignedGenesis = self.signedGenesis
	}
	after -= min(after, self.missing)
	if after < uint64(len(self.entries)) {
		end := min(after+uint64(self.pageSize), uint64(len(self.entries)))
		projection.Entries = self.entries[after:end]
		projection.More = end < uint64(len(self.entries))
	}
	if len(self.padding) != 0 {
		projection.Rows = append(slices.Clone(projection.Rows), self.padding)
	}
	self.stateLock.Unlock()
	if self.sample != nil {
		self.sample()
	}
	writer.Header().Set("Content-Type", "application/json")
	if refusal != nil {
		writer.WriteHeader(refusal.Status)
		_ = json.NewEncoder(writer).Encode(refusal.HttpErrorResultBody())
		return
	}
	_ = writeConfigLogProjection(writer, projection)
}

// POST /network/config/delta, as post answers it.
func (self *storageJoinTestStore) servePost(writer http.ResponseWriter, request *http.Request) {
	statement := &sidecarConfigDeltaWire{}
	if err := json.NewDecoder(request.Body).Decode(statement); err != nil {
		http.Error(writer, "signed", http.StatusBadRequest)
		return
	}
	reply, refusal := self.post(statement.Signed)
	writer.Header().Set("Content-Type", "application/json")
	if refusal != nil {
		writer.WriteHeader(refusal.Status)
		_ = json.NewEncoder(writer).Encode(refusal.HttpErrorResultBody())
		return
	}
	_ = json.NewEncoder(writer).Encode(reply)
}

// The holders a join dials, by sidecar_id, through the remote store's dial seam; a holder with no store finds no
// listener. Records each holder a dial named.
type storageJoinTestHolders struct {
	stateLock sync.Mutex
	stores    map[Id]*storageJoinTestStore
	listeners map[Id]*storageStreamListener
	servers   map[Id]*http.Server
	dialed    []*StorageHolder
	// what a dial of a holder that serves nothing answers, nil for no listener
	dialErr error
}

func newStorageJoinTestHolders(t testing.TB) *storageJoinTestHolders {
	holders := &storageJoinTestHolders{stores: map[Id]*storageJoinTestStore{}, listeners: map[Id]*storageStreamListener{}, servers: map[Id]*http.Server{}}
	t.Cleanup(func() {
		holders.stateLock.Lock()
		defer holders.stateLock.Unlock()
		for _, listener := range holders.listeners {
			listener.Close()
		}
	})
	return holders
}

// holderId's evs/store serves store from now on.
func (self *storageJoinTestHolders) serve(holderId Id, store *storageJoinTestStore) {
	listener := newStorageStreamListener()
	server := &http.Server{Handler: store}
	go server.Serve(listener)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if previous := self.listeners[holderId]; previous != nil {
		previous.Close()
	}
	self.stores[holderId] = store
	self.listeners[holderId] = listener
	self.servers[holderId] = server
}

// holderId is switched off: nothing listens there, and the connections it had are gone.
func (self *storageJoinTestHolders) switchOff(holderId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if listener := self.listeners[holderId]; listener != nil {
		listener.Close()
		self.servers[holderId].Close()
		delete(self.listeners, holderId)
		delete(self.servers, holderId)
	}
}

func (self *storageJoinTestHolders) remoteDial(holder *StorageHolder) StorageHolderDial {
	self.stateLock.Lock()
	self.dialed = append(self.dialed, holder.clone())
	self.stateLock.Unlock()
	return func(ctx context.Context, kind protocol.StoreOpenKind) (net.Conn, error) {
		// As in the socket dialer, each attempt finds the listener the holder serves now.
		self.stateLock.Lock()
		listener, dialErr := self.listeners[holder.SidecarId], self.dialErr
		self.stateLock.Unlock()
		if listener == nil && dialErr != nil {
			return nil, dialErr
		}
		if listener == nil {
			return nil, &net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: ErrSocketNoListener}}
		}
		dialerEnd, holderEnd := net.Pipe()
		go func() {
			read, err := ReadStoreOpen(holderEnd)
			if err != nil || read != protocol.StoreOpenKind_STORE_OPEN_HTTP {
				holderEnd.Close()
				return
			}
			if err := listener.handoff(holderEnd); err != nil {
				holderEnd.Close()
			}
		}()
		if err := WriteStoreOpenHeader(dialerEnd, kind); err != nil {
			dialerEnd.Close()
			return nil, err
		}
		return dialerEnd, nil
	}
}

func (self *storageJoinTestHolders) log(holderId Id) *ConfigLog {
	self.stateLock.Lock()
	store := self.stores[holderId]
	self.stateLock.Unlock()
	if store == nil {
		return nil
	}
	store.stateLock.Lock()
	defer store.stateLock.Unlock()
	return store.log
}

func (self *storageJoinTestHolders) dials() []*StorageHolder {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.dialed)
}

// What the listeners list names, as a test sets it.
type storageJoinTestListing struct {
	stateLock sync.Mutex
	entries   []*SocketListenerInfo
	err       error
	lists     int
}

func (self *storageJoinTestListing) set(entries ...*SocketListenerInfo) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.entries = entries
	self.err = nil
}

func (self *storageJoinTestListing) fail(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.err = err
}

func (self *storageJoinTestListing) list(ctx context.Context) (*SocketListeners, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lists += 1
	if self.err != nil {
		return nil, self.err
	}
	listeners := &SocketListeners{Complete: true}
	for _, entry := range self.entries {
		copied := *entry
		copied.StoreGenesis = slices.Clone(entry.StoreGenesis)
		listeners.Listeners = append(listeners.Listeners, &copied)
	}
	return listeners, nil
}

// device's evs/store entry under mark and storeGenesis, live.
func storageJoinTestEntry(device testConfigDevice, mark string, storeGenesis []byte) *SocketListenerInfo {
	return &SocketListenerInfo{
		ListenerClientId:  testConfigId("client of " + device.sidecarId.String()),
		SidecarId:         device.sidecarId,
		ListenId:          NewId(),
		Protocol:          "evs-store",
		AppMode:           mark,
		StoreGenesis:      slices.Clone(storeGenesis),
		Serving:           true,
		IdentityPublicKey: device.publicKey(),
	}
}

// A device's own island as its installed authority shows it: an act authority with that log's verified state.
type storageJoinTestAuthority struct {
	*testActAuthority
	stateLock sync.Mutex
	state     *ConfigState
}

func (self *storageJoinTestAuthority) configVerifiedState() *ConfigState {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.state
}

func (self *storageJoinTestAuthority) setState(state *ConfigState) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.state = state
}

// A joining device of networkId on Community, its identity device's, holding its island, its list and dials the test's.
type storageJoinTestDevice struct {
	t         *testing.T
	sidecar   *Sidecar
	device    testConfigDevice
	networkId Id
	holders   *storageJoinTestHolders
	listing   *storageJoinTestListing
	instance  *SidecarInstance
	// the limits each Sidecar starts with, nil for none read yet
	limits *QuotaLimits
	// what api serves as the hosted log, nil for no api (serveHosted)
	hosted *storageJoinTestStore
}

// A device of a Community network whose limits each Sidecar has read.
func newStorageJoinTestDevice(t *testing.T, networkId Id, device testConfigDevice) *storageJoinTestDevice {
	t.Helper()
	return newStorageJoinTestDeviceWith(t, networkId, device, &QuotaLimits{Tier: storageTierCommunity})
}

// A device whose Sidecars start with limits, nil for none read yet.
func newStorageJoinTestDeviceWith(t *testing.T, networkId Id, device testConfigDevice, limits *QuotaLimits) *storageJoinTestDevice {
	t.Helper()
	return newStorageJoinTestDeviceWithBackend(t, networkId, device, limits, NewSidecarMemoryBackend())
}

func newStorageJoinTestDeviceWithBackend(t *testing.T, networkId Id, device testConfigDevice, limits *QuotaLimits, backend SidecarStoreBackend) *storageJoinTestDevice {
	t.Helper()
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, networkId)
	joining := &storageJoinTestDevice{
		t:         t,
		device:    device,
		networkId: networkId,
		holders:   newStorageJoinTestHolders(t),
		listing:   &storageJoinTestListing{},
		instance:  instance,
		limits:    limits,
	}
	joining.sidecar = joining.restart()
	return joining
}

// A new Sidecar of the same device on the same instance, as a restart makes it.
func (self *storageJoinTestDevice) restart() *Sidecar {
	self.t.Helper()
	sidecar := newTestSidecar(self.t)
	sidecar.instance = self.instance
	networkId := self.networkId
	sidecar.networkId = &networkId
	sidecar.setIdentity(nil, &SidecarIdentity{NetworkId: networkId, SidecarId: self.device.sidecarId, IdentityPublicKey: self.device.publicKey()})
	sidecar.setStorageRemoteDial(self.holders.remoteDial)
	storageCurrentTestCloseRemotes(self.t, sidecar)
	sidecar.setStorageJoinList(self.listing.list)
	sidecar.setStorageLimits(self.limits)
	self.sidecar = sidecar
	self.installFollower(sidecar)
	return sidecar
}

// Has this device's keychain hold its keys, as an enrolled one's does, so that it signs.
func (self *storageJoinTestDevice) keepsItsKeys() {
	self.t.Helper()
	secrets := self.instance.secrets(self.networkId, sidecarCoreSecretsNamespace)
	binding := testBindingFields()
	binding.NetworkId, binding.SidecarId = self.networkId, self.device.sidecarId
	keys := &sidecarIdentityKeys{identitySeed: self.device.key.Seed(), clientKeySeed: testConfigDeviceKey("client of a joining device").Seed()}
	defer keys.erase()
	signed, err := NewSidecarIdentityBinding(binding, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := persistSidecarIdentity(secrets, keys, signed); err != nil {
		self.t.Fatal(err)
	}
	self.sidecar.applyTransition(sidecarTransition{to: SidecarStateUnenrolled})
	if err := self.sidecar.adoptIdentity(secrets); err != nil {
		self.t.Fatal(err)
	}
}

// The fixture drives the host's follower lifecycle synchronously. Its full config log
// stands only after the selection and head checks a production follower makes.
func (self *storageJoinTestDevice) installFollower(sidecar *Sidecar) {
	ctx, cancel := context.WithCancel(self.t.Context())
	self.t.Cleanup(cancel)
	follower := &SidecarConfigFollower{
		sidecar: sidecar, ctx: ctx, cancel: cancel, settings: DefaultSidecarConfigFollowerSettings(),
		state: NewMonitorValue(SidecarConfigFollowerWaiting),
		args: &SidecarConfigFollowerArgs{
			PrepareStoreJoin: func() (func() error, error) {
				return func() error {
					self.installFollower(sidecar)
					return self.followJoinedStore(sidecar)
				}, nil
			},
		},
	}
	sidecar.configFollower.Store(follower)
}

func (self *storageJoinTestDevice) followJoinedStore(sidecar *Sidecar) error {
	follower := sidecar.ConfigFollower()
	if follower == nil || follower.Client() != nil || follower.args == nil || follower.args.PrepareStoreJoin == nil {
		return nil
	}
	handle := sidecar.CurrentStore()
	ref := handle.Ref()
	anchor, err := sidecar.storageLogAnchor(ref)
	if err != nil || anchor == nil {
		return err
	}
	var log *ConfigLog
	check := checkStorageJoinFollower
	if storageRefHosted(ref) {
		log, check = self.hosted.log, checkHostedJoinFollower
	} else {
		log = self.holders.log(*ref.HolderId)
	}
	if log == nil {
		return ErrStorageStoreUnreachable
	}
	if _, err := check(sidecar, anchor, log.State(), handle.selection); err != nil {
		return err
	}
	// a computer's client keeps the entries it reads, as the production follower has it
	settings := DefaultConfigClientSettings()
	settings.RetainFullTail = true
	client := &ConfigClient{cancel: follower.cancel, position: NewMonitorValue(uint64(0)), settings: settings}
	client.configLog.Store(log)
	follower.client, follower.storeSelection, follower.storeState = client, handle.selection, log.State()
	follower.moveTo(SidecarConfigFollowerStanding, "")
	return nil
}

// Installs own, the log of this device's own island, as its verified state.
func (self *storageJoinTestDevice) ownIsland(own *testConfigNet) *storageJoinTestAuthority {
	self.t.Helper()
	authority := &storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: own.log.State()}
	self.sidecar.InstallAuthority(authority)
	return authority
}

// The island own is in use with its log standing, and holds repos, or nothing that anybody saved where empty.
func (self *storageJoinTestDevice) islandHolds(own *testConfigNet, repos []*SidecarMigrationRepo, empty bool, err error) {
	self.t.Helper()
	self.ownIsland(own)
	self.sidecar.SetCurrentStoreGenesis(storageJoinTestGenesis(own))
	self.sidecar.storageJoin().islandRepos = func(ctx context.Context, source StorageStoreRef, sidecarId Id) ([]*SidecarMigrationRepo, bool, error) {
		if source.Mode != StorageModeIsland || !bytes.Equal(source.GenesisSha256, storageJoinTestGenesis(own)) {
			self.t.Errorf("the island was asked as %+v", source)
		}
		return repos, empty, err
	}
}

// One pass, a list forced as at a start.
func (self *storageJoinTestDevice) pass() *StorageJoinStatus {
	self.t.Helper()
	// On restart the saved selection can stand before the join pass republishes it.
	if err := self.followJoinedStore(self.sidecar); err != nil {
		self.t.Fatal(err)
	}
	self.sidecar.storageJoin().signal(true)
	self.sidecar.storageJoinPass(context.Background())
	return self.sidecar.StoreJoinStatus()
}

// The store in use.
func (self *storageJoinTestDevice) inUse() StorageStoreRef {
	_, inUse := self.sidecar.StorageStoreRefs()
	return inUse
}

// An honest Community network: its owner's device S, whose island holds the network's log, and H, a daemon S's log
// admits and designates the store indexer.
type storageJoinTestWorld struct {
	net    *testConfigNet
	holder testConfigDevice
	store  *storageJoinTestStore
}

func newStorageJoinTestWorld(t *testing.T, genesisFields ...[]byte) *storageJoinTestWorld {
	t.Helper()
	net := newStorageJoinTestNet(t, "joined network", "designating device", genesisFields...)
	holder := net.device("store indexer", net.ownerMemberId)
	net.admitDevice(net.owner, holder, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(holder))
	return &storageJoinTestWorld{net: net, holder: holder, store: newStorageJoinTestStore(net)}
}

// The joining device E's number for the world's store: the one a device of that store shows for E.
func (self *storageJoinTestWorld) number(t *testing.T, device testConfigDevice) string {
	t.Helper()
	number, err := SafetyNumber(storageJoinTestGenesis(self.net), bridge.SigningKeyHash(device.publicKey()))
	if err != nil {
		t.Fatal(err)
	}
	return number
}

// FS-129: the store verifies and waits for the person's comparison; nothing is joined before it, nor before the store
// admits the device; then InUse moves to the network store under the Genesis compared, which storage.state keeps.
func TestStorageJoinComparesThenJoinsOnceAdmitted(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	joiner := world.net.device("joining laptop", world.net.ownerMemberId)
	device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
	thisId := joiner.sidecarId

	status := device.pass()
	candidate := status.Candidate(world.holder.sidecarId)
	if status.Stage != StorageJoinCompare || status.Offline || candidate == nil || !candidate.Verified || candidate.Confirmed ||
		candidate.Admitted || candidate.Refused != "" {
		t.Fatalf("after the first list: %+v, %+v", status, candidate)
	}
	if candidate.SafetyNumber != world.number(t, joiner) || !bytes.Equal(candidate.GenesisSha256, storageJoinTestGenesis(world.net)) {
		t.Fatal("the candidate's number is not the one over the store's Genesis and this device's key")
	}
	for _, dialed := range device.holders.dials() {
		if dialed.SidecarId != world.holder.sidecarId || dialed.Mark != SocketStoreAppModeNetwork ||
			!bytes.Equal(dialed.StoreGenesis, storageJoinTestGenesis(world.net)) {
			t.Fatalf("a dial under %+v", dialed)
		}
	}
	if inUse := device.inUse(); !storageCurrentTestIs(inUse, StorageModeIsland, &thisId) {
		t.Fatalf("before the comparison InUse is %+v", inUse)
	}

	// MCP, a hook and an unconfirmed call compare nothing
	for _, origin := range []SidecarActOrigin{SidecarActMcp, SidecarActHook, SidecarActUnconfirmed} {
		if err := device.sidecar.ConfirmStoreJoin(world.holder.sidecarId, candidate.SafetyNumber, origin); !errors.Is(err, ErrSidecarActMode) {
			t.Fatalf("origin %v: %v", origin, err)
		}
	}
	if err := device.sidecar.ConfirmStoreJoin(NewId(), candidate.SafetyNumber, SidecarActConfirmed); !errors.Is(err, ErrStorageJoinUnknown) {
		t.Fatalf("an unlisted holder: %v", err)
	}
	// the digits as the store's device shows them, in groups and lines
	if err := device.sidecar.ConfirmStoreJoin(world.holder.sidecarId, FormatSafetyNumber(world.number(t, joiner)), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	status = device.pass()
	if status.Stage != StorageJoinAdmission || status.Joined != nil {
		t.Fatalf("confirmed and not admitted: %+v", status)
	}
	if inUse := device.inUse(); !storageCurrentTestIs(inUse, StorageModeIsland, &thisId) || device.sidecar.StorageMode() != StorageModeIsland {
		t.Fatalf("before the admission InUse is %+v", inUse)
	}

	// the store's device admits it by an ordinary SidecarAdmit
	world.net.admitDevice(world.net.owner, joiner, 0)
	world.store.publish(world.net)
	status = device.pass()
	if status.Stage != StorageJoinJoined || status.Joined == nil || status.Joined.HolderId != world.holder.sidecarId {
		t.Fatalf("once admitted: %+v", status)
	}
	holderId := world.holder.sidecarId
	inUse := device.inUse()
	if !storageCurrentTestIs(inUse, StorageModeNetwork, &holderId) || !bytes.Equal(inUse.GenesisSha256, storageJoinTestGenesis(world.net)) {
		t.Fatalf("once joined InUse is %+v", inUse)
	}
	if device.sidecar.StorageMode() != StorageModeNetwork {
		t.Fatalf("mode %s", device.sidecar.StorageMode())
	}
	record, err := device.sidecar.storageStateRecord()
	if err != nil || record.LastMode != string(StorageModeNetwork) || record.LastHolderId == nil || *record.LastHolderId != holderId {
		t.Fatalf("storage.state %+v, %v", record, err)
	}

	// a joined device holds no island: it lists no more
	lists := device.listing.lists
	device.pass()
	if device.listing.lists != lists {
		t.Fatal("a joined device listed again")
	}

	// With the limits unknown, the first refresh still reads the verified holder and Genesis from durable InUse.
	limits := device.limits
	device.limits = nil
	restarted := device.restart()
	if ref := restarted.RefreshCurrentStore(); !ref.Equal(inUse) {
		t.Fatalf("the selected store before the join is restored: %+v", ref)
	}
	if status := device.pass(); status.Joined == nil || status.Joined.HolderId != holderId {
		t.Fatalf("the kept join did not restore: %+v", status)
	}
	if ref := device.inUse(); !bytes.Equal(ref.GenesisSha256, storageJoinTestGenesis(world.net)) {
		t.Fatalf("the kept join's Genesis did not restore: %+v", ref)
	}
	device.limits = limits

	// The verified selection also survives a restart with known limits before the join installs its holder source.
	restarted = device.restart()
	selected := restarted.CurrentStore()
	if !selected.Ref().Equal(inUse) {
		t.Fatalf("the selected store with known limits: %+v", selected.Ref())
	}
	device.listing.lists = 0
	status = device.pass()
	if status.Joined == nil || status.Joined.HolderId != holderId || device.listing.lists != 0 {
		t.Fatalf("after a restart: %+v", status)
	}
	inUse = device.inUse()
	if !storageCurrentTestIs(inUse, StorageModeNetwork, &holderId) || !bytes.Equal(inUse.GenesisSha256, storageJoinTestGenesis(world.net)) {
		t.Fatalf("after a restart InUse is %+v", inUse)
	}
	if after := restarted.CurrentStore(); after.selection != selected.selection {
		t.Fatalf("resolving the same holder changed its active selection from %d to %d", selected.selection, after.selection)
	}
}

// A device that had an island of its own before it joined its network's store shows the store's numbers, the ones a
// machine asking that store shows for itself, and signs a recovery key over the store's Genesis. Numbers over the old
// island's would never match, and a code signed over it opens nothing.
func TestStorageJoinedDeviceSpeaksOfTheStoresGenesis(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	joiner := world.net.device("joining phone", world.net.ownerMemberId)
	device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
	island := sha256.Sum256([]byte("the island the phone had"))
	if err := device.sidecar.TrustFirstUse(island[:]); err != nil {
		t.Fatal(err)
	}
	third := world.net.device("third machine", world.net.ownerMemberId)
	asking := &sidecarApprovalRecord{Kind: SidecarApprovalAdmission, IdentityPublicKey: third.publicKey()}
	onIsland, err := SafetyNumber(island[:], bridge.SigningKeyHash(third.publicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if shown := device.sidecar.itemSafetyNumber(nil, asking); shown != onIsland {
		t.Fatalf("before the join the phone shows %q, not its own island's number", shown)
	}

	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
	device.pass()
	if err := device.sidecar.ConfirmStoreJoin(world.holder.sidecarId, world.number(t, joiner), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	world.net.admitDevice(world.net.owner, joiner, 0)
	world.store.publish(world.net)
	if status := device.pass(); status.Joined == nil {
		t.Fatalf("the phone did not join: %+v", status)
	}
	requireStores := func(when string) {
		t.Helper()
		if shown := device.sidecar.itemSafetyNumber(nil, asking); shown != world.number(t, third) {
			t.Fatalf("%s the phone shows %q for a machine that shows %q", when, shown, world.number(t, third))
		}
		if own, err := device.sidecar.SafetyNumber(); err != nil || own != world.number(t, joiner) {
			t.Fatalf("%s the phone's own number is %q, %v", when, own, err)
		}
		if _, genesis, err := device.sidecar.RecoveryAnchor(); err != nil || !bytes.Equal(genesis, storageJoinTestGenesis(world.net)) {
			t.Fatalf("%s a recovery key would sign another Genesis than the store's: %v", when, err)
		}
		if check, err := device.sidecar.storageImportCheck(); err != nil || !bytes.Equal(check.AnchorGenesisSha256, storageJoinTestGenesis(world.net)) {
			t.Fatalf("%s the phone holds an export of the store to another Genesis than the store's: %v", when, err)
		}
	}
	requireStores("once joined")
	if kept, err := device.sidecar.Anchor(); err != nil || !bytes.Equal(kept.GenesisSha256, island[:]) {
		t.Fatalf("the join changed the enrollment's anchor: %v", err)
	}
	device.restart()
	device.pass()
	requireStores("after a restart")
}

// A store that this device was told of: one that a pairing vouches for and that has yet to admit this device, and one
// that its holder handed over to a device that has yet to list it. Each is looked at from 1 s on, doubling to 30 s, once,
// and then on the long schedule, and anew when a person opens the app here.
func TestStorageJoinLooksSoonForAStoreItWasToldOf(t *testing.T) {
	paired := func(t *testing.T) *storageJoinTestDevice {
		world := newStorageJoinTestWorld(t)
		island := newStorageJoinTestNet(t, "joined network", "paired joiner")
		designating := world.net.owner
		designating.memberId = island.ownerMemberId
		island.admitDevice(island.owner, designating, configCapabilityPaired)
		device := newStorageJoinTestDevice(t, world.net.networkId, island.owner)
		device.ownIsland(island)
		device.holders.serve(world.holder.sidecarId, world.store)
		device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
		return device
	}
	handedOver := func(t *testing.T) *storageJoinTestDevice {
		world := newStorageJoinTestWorld(t)
		newHolder := world.net.device("the new holder", world.net.ownerMemberId)
		device := newStorageJoinTestDevice(t, world.net.networkId, world.net.device("joining phone", world.net.ownerMemberId))
		world.store.refuse(&ConfigSequencerError{Status: http.StatusConflict, Code: storageLogMovedCode, Holder: newHolder.sidecarId})
		device.holders.serve(world.holder.sidecarId, world.store)
		device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
		return device
	}
	for name, made := range map[string]func(t *testing.T) *storageJoinTestDevice{"paired": paired, "handed over": handedOver} {
		device := made(t)
		settings, bounds := device.sidecar.storageJoinSettings()
		schedule := func(when string) {
			waits := []time.Duration{}
			for wait := bounds.ListenRetryInterval; wait < settings.HolderRetryInterval; wait *= 2 {
				waits = append(waits, wait)
			}
			waits = append(waits, settings.HolderRetryInterval)
			for wait := settings.HolderRetryInterval; wait < settings.HolderRetryMaxInterval; wait *= 2 {
				waits = append(waits, wait)
			}
			waits = append(waits, settings.HolderRetryMaxInterval, settings.HolderRetryMaxInterval)
			for i, wait := range waits {
				device.sidecar.storageJoin().signal(true)
				if again := device.sidecar.storageJoinPass(t.Context()); again != min(wait, bounds.ListenersListInterval) {
					t.Fatalf("%s, %s: look %d comes after %v, not %v", name, when, i+1, again, wait)
				}
			}
		}
		schedule("at first")
		join := device.sidecar.storageJoin()
		join.stateLock.Lock()
		join.askLimits = true
		join.stateLock.Unlock()
		schedule("once a person opened the app")
	}
}

// The person said yes on the joining device and says it on the store's next, looking from one to the other: the joining
// device looks for its admission from 1 s on, doubling to 30 s, however long the other yes takes, and so does a switch
// that a change of this device's enrollment holds up when the admission is there.
func TestStorageJoinLooksForItsAdmissionSoonWhileThePersonWaits(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	joiner := world.net.device("joining phone", world.net.ownerMemberId)
	device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
	settings, bounds := device.sidecar.storageJoinSettings()
	asked := func() time.Duration {
		device.sidecar.storageJoin().signal(true)
		return device.sidecar.storageJoinPass(t.Context())
	}
	if wait := asked(); wait != bounds.ListenersListInterval {
		t.Fatalf("a store that nobody confirmed is looked at again in %v", wait)
	}
	if err := device.sidecar.ConfirmStoreJoin(world.holder.sidecarId, world.number(t, joiner), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	for wait := bounds.ListenRetryInterval; wait < settings.HolderRetryInterval; wait *= 2 {
		if again := asked(); again != wait {
			t.Fatalf("the admission is looked for again in %v, not %v", again, wait)
		}
	}
	for range 4 {
		if again := asked(); again != settings.HolderRetryInterval {
			t.Fatalf("the admission is looked for again in %v, not %v", again, settings.HolderRetryInterval)
		}
	}

	world.net.admitDevice(world.net.owner, joiner, 0)
	world.store.publish(world.net)
	device.sidecar.enrollLock.Lock()
	again := asked()
	device.sidecar.enrollLock.Unlock()
	if status := device.sidecar.StoreJoinStatus(); again != settings.HolderRetryInterval || status.Joined != nil {
		t.Fatalf("a switch that was held up goes on in %v: %+v", again, status)
	}
	// once it has begun, a step of its own that something holds up goes on as soon
	follower := device.sidecar.ConfigFollower()
	prepare := follower.args.PrepareStoreJoin
	follower.args.PrepareStoreJoin = func() (func() error, error) { return nil, errors.New("the clients still end") }
	for range 3 {
		again, begun := asked(), device.sidecar.storageJoin().transition
		if again != settings.HolderRetryInterval || begun == nil || begun.started {
			t.Fatalf("a switch whose clients still end goes on in %v: %+v", again, begun)
		}
	}
	follower.args.PrepareStoreJoin = prepare
	if status := device.pass(); status.Joined == nil || status.Joined.HolderId != world.holder.sidecarId {
		t.Fatalf("the join did not complete once nothing held it up: %+v", status)
	}
}

func TestStorageJoinWaitsForOpenMove(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	joiner := world.net.device("joining during a move", world.net.ownerMemberId)
	world.net.admitDevice(world.net.owner, joiner, 0)
	world.store.publish(world.net)
	device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))

	if status := device.pass(); status.Stage != StorageJoinCompare {
		t.Fatalf("before the comparison: %+v", status)
	}
	device.sidecar.BeginStoreMove()
	if err := device.sidecar.ConfirmStoreJoin(world.holder.sidecarId, world.number(t, joiner), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if status := device.pass(); status.Stage != StorageJoinAdmission || status.Joined != nil {
		t.Fatalf("a join completed during an open move: %+v", status)
	}
	if record, err := device.sidecar.readStorageJoinRecord(); record != nil || err != nil {
		t.Fatalf("a join was kept during an open move: %+v, %v", record, err)
	}
	if ref := device.sidecar.CompleteStoreMove(); !storageCurrentTestIs(ref, StorageModeIsland, &joiner.sidecarId) || len(ref.GenesisSha256) != 0 {
		t.Fatalf("the blocked join changed the store's ref: %+v", ref)
	}
	if status := device.pass(); status.Joined == nil || status.Joined.HolderId != world.holder.sidecarId {
		t.Fatalf("the join did not complete at retry: %+v", status)
	}
}

func TestStorageJoinRetiresAuthorityBeforeChangingGenesis(t *testing.T) {
	ctx := t.Context()
	island := newStorageJoinTestNet(t, "joined network", "device island")
	world := newStorageJoinTestWorld(t)
	joiner := island.owner
	world.net.admitDevice(world.net.owner, joiner, 0)
	device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
	sidecar := device.sidecar
	sidecar.installStorageJoinHolder()
	sidecar.SetCurrentStoreGenesis(storageJoinTestGenesis(island))
	// an island that holds something, or doesn't say, keeps its device (storage_join_keep.go)
	sidecar.storageJoin().islandRepos = func(context.Context, StorageStoreRef, Id) ([]*SidecarMigrationRepo, bool, error) {
		return nil, true, nil
	}
	if err := persistSidecarAnchor(sidecar.currentCoreSecrets(), &SidecarAnchor{
		Source: SidecarAnchorFirstUse, GenesisSha256: storageJoinTestGenesis(island),
	}); err != nil {
		t.Fatal(err)
	}
	oldAuthority := &storageJoinTestAuthority{testActAuthority: newTestActAuthority(), state: island.log.State()}
	oldCtx, cancelOld := context.WithCancel(ctx)
	newCtx, cancelNew := context.WithCancel(ctx)
	t.Cleanup(cancelOld)
	t.Cleanup(cancelNew)
	replacement := &SidecarConfigFollower{
		sidecar: sidecar, ctx: newCtx, cancel: cancelNew, state: NewMonitorValue(SidecarConfigFollowerCatchingUp),
	}
	previous := &SidecarConfigFollower{
		sidecar: sidecar, ctx: oldCtx, cancel: cancelOld, state: NewMonitorValue(SidecarConfigFollowerStanding),
		removeAuthority: sidecar.InstallAuthority(oldAuthority),
	}
	sidecar.configFollower.Store(previous)

	candidate := &StorageJoinCandidate{
		HolderId: world.holder.sidecarId, GenesisSha256: storageJoinTestGenesis(world.net), head: world.net.log.State().Pin(),
		networkId: world.net.networkId, joiningSidecarId: joiner.sidecarId, joiningKeySha256: sha256.Sum256(joiner.publicKey()),
		Verified: true, Confirmed: true, Admitted: true,
	}
	destination := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &candidate.HolderId, GenesisSha256: candidate.GenesisSha256}
	previous.args = &SidecarConfigFollowerArgs{
		PrepareStoreJoin: func() (func() error, error) {
			if sidecar.authority() != nil || previous.Client() != nil || oldCtx.Err() == nil {
				t.Fatal("the old composition still had authority during retirement")
			}
			if ref := device.inUse(); !storageCurrentTestIs(ref, StorageModeIsland, &joiner.sidecarId) {
				t.Fatalf("the destination was selected before retirement: %+v", ref)
			}
			anchor, err := sidecar.joinedStorageAnchor(destination)
			if err != nil || anchor == nil || !proto.Equal(anchor.Head, candidate.head) {
				t.Fatalf("no durable verified join pin before selecting the destination: %+v, %v", anchor, err)
			}
			return func() error {
				if ref := device.inUse(); !ref.Equal(destination) {
					t.Fatalf("the new follower started on another store: %+v", ref)
				}
				replacement.storeSelection = sidecar.CurrentStore().selection
				sidecar.configFollower.Store(replacement)
				return nil
			}, nil
		},
	}
	otherIdentity := candidate.clone()
	otherIdentity.joiningKeySha256[0] ^= 1
	if sidecar.storageJoinComplete(ctx, otherIdentity) || sidecar.authority() != oldAuthority || previous.isClosed() {
		t.Fatal("a join verified for another identity retired the island's authority")
	}
	checked := keepTestStorageJoinIdentity(sidecar, &SocketComponent{clock: newHarnessTestClock()})
	if sidecar.storageJoinComplete(ctx, candidate) || sidecar.StoreJoinStatus().Joined != nil || sidecar.authority() != nil {
		t.Fatal("the join became available before the new follower stood")
	}
	if !checked.closed.Load() {
		t.Fatal("the pending follower transition retained the island's listing scratch")
	}
	if anchor, err := sidecar.Anchor(); err != nil || !bytes.Equal(anchor.GenesisSha256, storageJoinTestGenesis(island)) {
		t.Fatalf("the enrollment anchor changed: %+v, %v", anchor, err)
	}

	// The production follower checks the saved pin and admission before it stands.
	anchor, err := sidecar.joinedStorageAnchor(destination)
	if err != nil {
		t.Fatal(err)
	}
	wrong := *anchor
	wrong.Head = proto.Clone(anchor.Head).(*bridge.AuthPin)
	wrong.Head.Chain[0] ^= 1
	if _, err := checkStorageJoinFollower(sidecar, &wrong, world.net.log.State(), replacement.storeSelection); !errors.Is(err, ErrSidecarAnchorMismatch) {
		t.Fatalf("an off-chain join pin was accepted: %v", err)
	}
	if _, err := checkStorageJoinFollower(sidecar, anchor, world.net.log.State(), replacement.storeSelection); err != nil {
		t.Fatal(err)
	}
	// A restart before the follower can publish the join uses the durable selection and its verified pin.
	device.limits = nil
	restarted := device.restart()
	if ref := restarted.RefreshCurrentStore(); !ref.Equal(destination) {
		t.Fatalf("the restart did not recover the exact joined store: %+v", ref)
	}
	follower := &SidecarConfigFollower{sidecar: restarted, settings: DefaultSidecarConfigFollowerSettings()}
	retained, err := follower.anchor(world.net.networkId)
	if err != nil || retained == nil || retained.Source != SidecarAnchorStoreJoin || !proto.Equal(retained.Head, candidate.head) {
		t.Fatalf("the selected store did not recover its join anchor: %+v, %v", retained, err)
	}
	if restarted.storageJoinRestore(); restarted.StoreJoinStatus().Joined != nil {
		t.Fatal("the restart published the join before its follower stood")
	}

	client := &ConfigClient{position: NewMonitorValue(uint64(0))}
	client.configLog.Store(world.net.log)
	replacement.client = client
	replacement.moveTo(SidecarConfigFollowerStanding, "")
	if !sidecar.advanceStorageJoin(ctx) || sidecar.StoreJoinStatus().Joined == nil || sidecar.StorageJoinRebinding() {
		t.Fatal("the verified follower did not complete the join")
	}
}

func TestStorageJoinKeepsSealingStoppedThroughFollowerReplacement(t *testing.T) {
	ctx := t.Context()
	world := newStorageJoinTestWorld(t)
	device := newStorageJoinTestDevice(t, world.net.networkId, world.net.owner)
	sidecar := device.sidecar
	identity := sidecar.currentIdentity().clone()
	identity.NetworkId = world.net.networkId
	sidecar.setIdentity(nil, identity)
	sidecar.SetCurrentStoreGenesis(storageJoinTestGenesis(world.net))
	device.ownIsland(world.net)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))

	dispatcher := newTestSubprotocol(t, nil)
	env := &SidecarEnv{Ctx: ctx, Identity: identity, Subprotocol: dispatcher.subprotocol, SidecarApi: &SidecarApi{}}
	attachWitness := func() *pageWitness {
		t.Helper()
		witness := newPageWitness(ctx, sidecar, newPageWitnessSources(sidecar), DefaultPageWitnessSettings())
		witness.native = true
		t.Cleanup(witness.close)
		if err := witness.attach(env); err != nil {
			t.Fatal(err)
		}
		awaitTestPage(t, "the store's HeadCheck state opened", witness.joinedCount, func(count int) bool { return count == 1 })
		return witness
	}
	stopped, unaffected := NewId(), NewId()
	witness := attachWitness()
	witness.ReportFork(HeadFork{Kind: HeadForkGen, GroupId: stopped})
	buildGroup := func() *GkmGroupClientArgs {
		t.Helper()
		args, err := sidecar.GkmGroupClientArgs(nil)
		if err != nil {
			t.Fatal(err)
		}
		return args
	}
	previousGroup := buildGroup()
	if err := previousGroup.SealAllowed(stopped); !errors.Is(err, ErrHeadStop) {
		t.Fatalf("the previous store's fork did not stop sealing: %v", err)
	}
	var failedGroup, replacementGroup *GkmGroupClientArgs
	previous := sidecar.ConfigFollower()
	previous.remove = witness.close
	prepare := previous.args.PrepareStoreJoin
	previous.args.PrepareStoreJoin = func() (func() error, error) {
		if sidecar.headCheckStops() != nil || !errors.Is(previousGroup.SealAllowed(stopped), ErrHeadStop) {
			t.Fatal("the retired witness left its group free to seal")
		}
		start, err := prepare()
		if err != nil {
			return nil, err
		}
		return func() error {
			group := buildGroup()
			if err := group.SealAllowed(unaffected); !errors.Is(err, ErrHeadStop) {
				t.Fatalf("a client under construction could seal: %v", err)
			}
			if failedGroup == nil {
				failedGroup = group
				return errors.New("the first replacement failed")
			}
			replacementGroup = group
			return start()
		}, nil
	}
	if status := device.pass(); status.Joined != nil || failedGroup == nil || !sidecar.StorageJoinRebinding() {
		t.Fatalf("the failed start was not kept pending: %+v", status)
	}
	if status := device.pass(); status.Joined == nil || replacementGroup == nil || sidecar.StorageJoinRebinding() {
		t.Fatalf("the verified replacement did not finish: %+v", status)
	}
	if err := replacementGroup.SealAllowed(unaffected); !errors.Is(err, ErrHeadStop) {
		t.Fatalf("the replacement sealed before its witness opened: %v", err)
	}
	attachWitness()
	if err := replacementGroup.SealAllowed(stopped); !errors.Is(err, ErrHeadStop) {
		t.Fatalf("the replacement lost the persisted fork stop: %v", err)
	}
	if err := replacementGroup.SealAllowed(unaffected); err != nil {
		t.Fatalf("the verified replacement could not seal in an unaffected group: %v", err)
	}
	for _, retired := range []*GkmGroupClientArgs{previousGroup, failedGroup} {
		if err := retired.SealAllowed(unaffected); !errors.Is(err, ErrHeadStop) {
			t.Fatalf("a retired key client regained sealing: %v", err)
		}
	}
}

func TestStorageJoinWaitsForHostFollower(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	joiner := world.net.device("join without a follower", world.net.ownerMemberId)
	world.net.admitDevice(world.net.owner, joiner, 0)
	device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
	sidecar := device.sidecar
	sidecar.ctx = t.Context()
	sidecar.configFollower.Store((*SidecarConfigFollower)(nil))
	before := sidecar.RefreshCurrentStore()
	candidate := &StorageJoinCandidate{
		HolderId: world.holder.sidecarId, GenesisSha256: storageJoinTestGenesis(world.net), head: world.net.log.State().Pin(),
		networkId: world.net.networkId, joiningSidecarId: joiner.sidecarId, joiningKeySha256: sha256.Sum256(joiner.publicKey()),
		Verified: true, Confirmed: true, Admitted: true,
	}
	if sidecar.storageJoinComplete(t.Context(), candidate) || sidecar.StoreJoinStatus().Joined != nil || !sidecar.RefreshCurrentStore().Equal(before) {
		t.Fatal("the joined store was selected without a host follower to rebuild its clients")
	}
}

func TestStorageJoinSameGenesisWaitsForActiveFollowerPin(t *testing.T) {
	ctx := t.Context()
	world := newStorageJoinTestWorld(t)
	joiner := world.net.owner
	device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
	sidecar := device.sidecar
	genesis := storageJoinTestGenesis(world.net)
	sidecar.SetCurrentStoreGenesis(genesis)
	device.ownIsland(world.net)
	oldLog, err := NewConfigLogRowsOnly(testConfigLogSettings(), world.net.signedGenesis)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oldLog.ApplyRun(world.net.entries, world.net.source); err != nil {
		t.Fatal(err)
	}
	world.net.admitDevice(world.net.owner, world.net.device("admitted at the newer pin", world.net.ownerMemberId), 0)
	world.store.publish(world.net)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, genesis))
	followerCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	replacement := &SidecarConfigFollower{
		sidecar: sidecar, ctx: followerCtx, cancel: cancel, state: NewMonitorValue(SidecarConfigFollowerStanding),
		client: &ConfigClient{cancel: cancel, position: NewMonitorValue(uint64(0))},
	}
	replacement.client.configLog.Store(oldLog)
	sidecar.ConfigFollower().args.PrepareStoreJoin = func() (func() error, error) {
		return func() error {
			replacement.storeSelection = sidecar.CurrentStore().selection
			sidecar.configFollower.Store(replacement)
			return nil
		}, nil
	}
	status := device.pass()
	if candidate := status.Candidate(world.holder.sidecarId); status.Joined != nil || candidate == nil ||
		candidate.ConfirmedBy != StorageJoinConfirmedOwn || !sidecar.StorageJoinRebinding() {
		t.Fatalf("a same-Genesis join used the old follower's pin: %+v", status)
	}
	ref := sidecar.CurrentStore().Ref()
	anchor, err := sidecar.joinedStorageAnchor(ref)
	if err != nil || anchor == nil || !proto.Equal(anchor.Head, world.net.log.State().Pin()) {
		t.Fatalf("the same-Genesis join did not persist its verified head: %+v, %v", anchor, err)
	}
	replacement.client.configLog.Store(world.net.log)
	active := replacement.storeSelection
	replacement.storeSelection = 0
	if sidecar.advanceStorageJoin(ctx) || sidecar.StoreJoinStatus().Joined != nil {
		t.Fatal("a follower from an inactive store selection completed the join")
	}
	replacement.storeSelection = active
	if !sidecar.advanceStorageJoin(ctx) || sidecar.StoreJoinStatus().Joined == nil {
		t.Fatal("the exact current follower could not complete the same-Genesis join")
	}
}

func TestStorageJoinTierChangeDuringRebind(t *testing.T) {
	for _, selected := range []bool{false, true} {
		func(t *testing.T) {
			ctx := t.Context()
			world := newStorageJoinTestWorld(t)
			joiner := world.net.owner
			device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
			sidecar := device.sidecar
			sidecar.installStorageJoinHolder()
			genesis := storageJoinTestGenesis(world.net)
			source := sidecar.SetCurrentStoreGenesis(genesis)
			device.ownIsland(world.net)
			candidate := &StorageJoinCandidate{
				HolderId: world.holder.sidecarId, GenesisSha256: genesis, head: world.net.log.Pin(),
				networkId: world.net.networkId, joiningSidecarId: joiner.sidecarId, joiningKeySha256: sha256.Sum256(joiner.publicKey()),
				Verified: true, Confirmed: true, Admitted: true,
			}
			followerCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			replacement := &SidecarConfigFollower{
				sidecar: sidecar, ctx: followerCtx, cancel: cancel, state: NewMonitorValue(SidecarConfigFollowerCatchingUp),
				client: &ConfigClient{cancel: cancel, position: NewMonitorValue(uint64(0))},
			}
			replacement.client.configLog.Store(world.net.log)
			sidecar.ConfigFollower().args.PrepareStoreJoin = func() (func() error, error) {
				if !selected {
					sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
				}
				return func() error {
					replacement.storeSelection = sidecar.CurrentStore().selection
					sidecar.configFollower.Store(replacement)
					return nil
				}, nil
			}
			if sidecar.storageJoinComplete(ctx, candidate) || !sidecar.StorageJoinRebinding() {
				t.Fatal("the join was available before the replacement follower stood")
			}
			if selected {
				sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
			}
			inUse := sidecar.RefreshCurrentStore()
			if selected && !storageCurrentTestIs(inUse, StorageModeNetwork, &candidate.HolderId) || !selected && !inUse.Equal(source) {
				t.Fatalf("tier change moved content outside the migration protocol: %+v", inUse)
			}
			sidecar.storageJoinPass(ctx)
			if !sidecar.StorageJoinRebinding() || sidecar.StoreJoinStatus().Joined != nil {
				t.Fatal("the tier change published an unverified selection")
			}
			replacement.moveTo(SidecarConfigFollowerStanding, "")
			sidecar.storageJoinPass(ctx)
			if status := sidecar.StoreJoinStatus(); sidecar.StorageJoinRebinding() || (status.Joined != nil) != selected {
				t.Fatalf("the tier change did not reconcile the verified selection: %+v", status)
			}
			record, err := sidecar.storageStateRecord()
			if err != nil || record.LastMode != string(StorageModeHosted) || record.StoreInUse == nil ||
				!inUse.Equal(StorageStoreRef(*record.StoreInUse)) {
				t.Fatalf("reconciliation changed the durable migration state: %+v, %v", record, err)
			}
		}(t)
	}
}

func TestStorageJoinFloorSurvivesCompactionAndRestart(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	log := world.net
	device := newStorageJoinTestDevice(t, log.networkId, log.owner)
	sidecar := device.sidecar
	device.ownIsland(log)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(log)))
	if status := device.pass(); status.Joined == nil {
		t.Fatalf("the test store did not join: %+v", status)
	}
	ref := sidecar.CurrentStore().Ref()
	initial, err := sidecar.joinedStorageAnchor(ref)
	if err != nil || initial == nil {
		t.Fatalf("the first join pin: %v, %v", initial, err)
	}
	before := log.log.State()
	for version := uint64(2); version <= 4; version++ {
		if verdict := log.fold(log.owner, log.log.Pin().GetVersion(), version); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
	}
	after := log.log.State()
	if after.OnChain(initial.Head) {
		t.Fatal("the fixture did not compact its original join pin")
	}
	follower := sidecar.ConfigFollower()
	selection := follower.storeJoinSelection()
	keep := newStorageJoinFloorKeeper(follower, initial)
	if err := keep(nil, after, selection); !errors.Is(err, ErrSidecarAnchorMismatch) {
		t.Fatalf("a retained projection without overlap advanced the join floor: %v", err)
	}
	if still, err := sidecar.joinedStorageAnchor(ref); err != nil || still == nil || !proto.Equal(still.Head, initial.Head) {
		t.Fatalf("the refusal changed the saved proof: %v, %v", still, err)
	}
	// The live verifier witnessed continuity even when enrollment blocked the first durable write.
	sidecar.enrollLock.Lock()
	err = keep(before, after, selection)
	sidecar.enrollLock.Unlock()
	if !errors.Is(err, ErrSidecarNoIdentity) {
		t.Fatalf("the held enrollment did not defer the write: %v", err)
	}
	if still, err := sidecar.joinedStorageAnchor(ref); err != nil || still == nil || !proto.Equal(still.Head, initial.Head) {
		t.Fatalf("the deferred write changed the saved proof: %v, %v", still, err)
	}
	if err := keep(nil, after, 0); err != nil {
		t.Fatalf("the deferred write lost the witnessed continuity: %v", err)
	}
	world.store.publish(log)
	restarted := device.restart()
	anchor, err := (&SidecarConfigFollower{sidecar: restarted, settings: DefaultSidecarConfigFollowerSettings()}).anchor(log.networkId)
	if err != nil || anchor == nil || !proto.Equal(anchor.Head, after.Pin()) {
		t.Fatalf("the restart lost the continuing proof: %v, %v", anchor, err)
	}
	if status := device.pass(); status.Joined == nil || status.Joined.HolderId != world.holder.sidecarId {
		t.Fatalf("the restart could not restore the verified join: %+v", status)
	}
}

func TestStorageJoinFloorFollowsVerifiedHolderHandoff(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	log := world.net
	device := newStorageJoinTestDevice(t, log.networkId, log.owner)
	sidecar := device.sidecar
	device.ownIsland(log)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(log)))
	if status := device.pass(); status.Joined == nil {
		t.Fatalf("the test store did not join: %+v", status)
	}
	original := sidecar.CurrentStore()
	initial, err := sidecar.joinedStorageAnchor(original.Ref())
	if err != nil || initial == nil {
		t.Fatalf("the original holder's join pin was absent: %v, %v", initial, err)
	}
	follower := sidecar.ConfigFollower()
	keep := newStorageJoinFloorKeeper(follower, initial)
	successor := log.device("continuing holder", log.ownerMemberId)
	log.admitDevice(log.owner, successor, 0)
	log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: log.header(), SidecarId: world.holder.sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	})
	log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, log.storeIndexerSet(successor))
	before := log.log.State()
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &successor.sidecarId, "", true })
	if _, err := sidecar.followStoreMoved(&original.selection, StorageMoveClaim{Mode: StorageModeNetwork, HolderId: &successor.sidecarId}); err != nil {
		t.Fatal(err)
	}
	for version := uint64(2); version <= 4; version++ {
		if verdict := log.fold(log.owner, log.log.Pin().GetVersion(), version); !verdict.Accepted() {
			t.Fatal(verdict.Refusal)
		}
	}
	device.holders.serve(successor.sidecarId, newStorageJoinTestStore(log))
	ready := make(chan struct{})
	close(ready)
	projection := &sidecarConfigFollowerProjection{
		follower: follower, genesisChain: [sha256.Size]byte(initial.GenesisSha256), kept: ready, source: original.Ref(),
		scratch: storageTestAuthlogStore(t, sidecar),
	}
	page, err := projection.ReadConfigProjection(t.Context(), before.Pin().GetVersion())
	if err != nil || page == nil || page.sourceSelection == original.selection || page.sourceSelection == 0 {
		t.Fatalf("the successor's projection lacked its new active proof: %v, %v", page, err)
	}
	after := log.log.State()
	if after.OnChain(initial.Head) {
		t.Fatal("the successor did not compact the original pin")
	}
	if err := keep(before, after, original.selection); !errors.Is(err, ErrStorageStoreUnreachable) {
		t.Fatalf("the old holder's selection advanced the pin: %v", err)
	}
	if err := keep(before, after, page.sourceSelection); err != nil || follower.storeJoinSelection() != page.sourceSelection {
		t.Fatalf("the verified successor did not bind the continuing floor: %v", err)
	}
	restarted := device.restart()
	retained, err := restarted.joinedStorageAnchor(restarted.CurrentStore().Ref())
	if err != nil || retained == nil || !proto.Equal(retained.Head, after.Pin()) {
		t.Fatalf("the successor's proof was lost at restart: %v, %v", retained, err)
	}
	if status := device.pass(); status.Joined == nil || status.Joined.HolderId != successor.sidecarId {
		t.Fatalf("the restart did not restore the verified successor: %+v", status)
	}
}

// A device that joined a store at its holder goes on with that log in the hosted store once it moved up whole, across a
// restart too: on that join's anchor, since its enrollment's names the island it had before. The device that founded the
// log keeps its enrollment's.
func TestStorageJoinAnchorsItsStoreOnceItMovedUp(t *testing.T) {
	for name, founded := range map[string]bool{"joined": false, "founded": true} {
		func() {
			defer nameTestCase(t, name)()
			world := newStorageJoinTestWorld(t)
			log := world.net
			device := newStorageJoinTestDevice(t, log.networkId, log.owner)
			enrolled := sha256.Sum256([]byte("the Genesis of the island before"))
			if founded {
				enrolled = [sha256.Size]byte(storageJoinTestGenesis(log))
			}
			if err := device.sidecar.TrustFirstUse(enrolled[:]); err != nil {
				t.Fatal(err)
			}
			device.ownIsland(log)
			device.holders.serve(world.holder.sidecarId, world.store)
			device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(log)))
			if status := device.pass(); status.Joined == nil {
				t.Fatalf("the test store did not join: %+v", status)
			}
			joined, err := device.sidecar.LogAnchor()
			if err != nil || joined.Source != SidecarAnchorStoreJoin {
				t.Fatalf("the join's anchor: %+v, %v", joined, err)
			}

			device.limits = &QuotaLimits{Tier: "pro"}
			before := device.sidecar
			before.setStorageLimits(device.limits)
			if ref, err := before.FollowStoreMoved(StorageMoveClaim{Mode: StorageModeHosted}); err != nil || ref.Mode != StorageModeHosted {
				t.Fatalf("the move to hosted: %+v, %v", ref, err)
			}
			for _, running := range []*Sidecar{before, device.restart()} {
				follower := &SidecarConfigFollower{sidecar: running, settings: DefaultSidecarConfigFollowerSettings()}
				anchor, err := follower.anchor(log.networkId)
				if err != nil || !bytes.Equal(anchor.GenesisSha256, storageJoinTestGenesis(log)) {
					t.Fatalf("the hosted store's anchor: %+v, %v", anchor, err)
				}
				if founded && anchor.Source != SidecarAnchorFirstUse ||
					!founded && (anchor.Source != SidecarAnchorStoreMoved || !proto.Equal(anchor.Head, joined.Head)) {
					t.Fatalf("the hosted store's anchor is of source %d at %v, the join's at %v", anchor.Source, anchor.Head, joined.Head)
				}
				if said, err := running.LogAnchor(); err != nil || said.Source != anchor.Source || !bytes.Equal(said.GenesisSha256, anchor.GenesisSha256) {
					t.Fatalf("the log's anchor is said to be %+v, %v", said, err)
				}
			}
		}()
	}
}

// A device that stopped after its clients took the hosted store and before its log was kept there starts from the copy
// beside the store it left, never below the position it had, and keeps the log in the new place from then on. A copy
// of another log's is none.
func TestAFollowerStartsFromTheLogItLeft(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	log := world.net
	device := newStorageJoinTestDevice(t, log.networkId, log.owner)
	genesisChain := bridge.GenesisChain(log.signedGenesis)
	if err := device.sidecar.TrustFirstUse(genesisChain[:]); err != nil {
		t.Fatal(err)
	}
	device.ownIsland(log)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, genesisChain[:]))
	if status := device.pass(); status.Joined == nil {
		t.Fatalf("the test store did not join: %+v", status)
	}
	running := device.sidecar
	running.sidecarApi = newTestSidecarApi(t, answerWith(503, `{}`))
	device.limits = &QuotaLimits{Tier: "pro"}
	running.setStorageLimits(device.limits)
	if ref, err := running.FollowStoreMoved(StorageMoveClaim{Mode: StorageModeHosted}); err != nil || ref.Mode != StorageModeHosted {
		t.Fatalf("the move to hosted: %+v, %v", ref, err)
	}
	pin := log.log.Pin()
	keep := func(directory string, signedGenesis []byte) SidecarStore {
		store, err := running.LocalStore().Directory(directory, sidecarAuthlogClass)
		if err != nil {
			t.Fatal(err)
		}
		writer, err := store.Create(configClientFileName)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(writeConfigClientDocument(writer, &configClientDocument{
			Version: configClientDocumentVersion, NetworkId: log.networkId, SignedGenesis: signedGenesis,
			Pin: &sidecarConfigPinReply{N: pin.GetVersion(), Chain: pin.GetChain()}, Entries: [][]byte{},
		}), writer.Commit(), writer.Close()); err != nil {
			t.Fatal(err)
		}
		return store
	}
	start := func() *ConfigClient {
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		follower := &SidecarConfigFollower{
			sidecar: running, ctx: ctx, cancel: cancel, settings: DefaultSidecarConfigFollowerSettings(), clock: running.clock,
			log: NewNoopLogger(), args: &SidecarConfigFollowerArgs{Heads: newTestConfigHeadReader(log)},
			state: NewMonitorValue(SidecarConfigFollowerAnchoring),
		}
		client, err := follower.startClient(log.networkId, &SidecarAnchor{GenesisSha256: genesisChain[:], Source: SidecarAnchorFirstUse})
		if err != nil {
			t.Fatal(err)
		}
		client.Close()
		// the last follow it had begun has ended
		client.followLock.Lock()
		defer client.followLock.Unlock()
		return client
	}
	floor := func(client *ConfigClient) *bridge.AuthPin {
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		return client.floor
	}
	keep(sidecarAuthlogDirectoryFor(StorageModeNetwork, genesisChain), []byte("another log's Genesis"))
	if client := start(); floor(client) != nil {
		t.Fatalf("another log's copy gave the floor %v", floor(client))
	}
	left := keep(sidecarAuthlogDirectoryFor(StorageModeIsland, genesisChain), log.signedGenesis)
	if client := start(); !proto.Equal(floor(client), pin) {
		t.Fatalf("the start after a stop stands on %v, not on its own %v", floor(client), pin)
	}
	if !configClientKeepsLogOf(left, genesisChain) {
		t.Fatal("the copy went before the log was kept anywhere else")
	}
	// a store it left before that holds a peer's veto still, which was never written to the next one
	joined, err := running.LocalStore().Directory(sidecarJoinedAuthlogDirectoryFor(genesisChain), sidecarAuthlogClass)
	if err != nil {
		t.Fatal(err)
	}
	vetoes, err := json.Marshal(&configVetoDocument{Version: configVetoDocumentVersion, NetworkId: log.networkId, GenesisSha256: genesisChain[:],
		Vetoes: []*configVetoRecord{{ProposalId: make([]byte, sha256.Size), Signed: []byte("a peer's veto")}}})
	if err != nil {
		t.Fatal(err)
	}
	writer, err := joined.Create(configVetoFileName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(vetoes); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(writer.Commit(), writer.Close()); err != nil {
		t.Fatal(err)
	}
	if client := start(); len(client.vetoes.held.all()) != 1 {
		t.Fatalf("%d vetoes are held of the one a store the log left still holds", len(client.vetoes.held.all()))
	}
}

func TestStorageJoinQuietSuccessorRebindsAtExactTip(t *testing.T) {
	ctx := t.Context()
	world := newStorageJoinTestWorld(t)
	log := world.net
	device := newStorageJoinTestDevice(t, log.networkId, log.owner)
	sidecar := device.sidecar
	device.ownIsland(log)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(log)))
	if status := device.pass(); status.Joined == nil {
		t.Fatalf("the test store did not join: %+v", status)
	}
	original := sidecar.CurrentStore()
	anchor, err := sidecar.joinedStorageAnchor(original.Ref())
	if err != nil || anchor == nil {
		t.Fatalf("the first holder's join anchor: %v, %v", anchor, err)
	}
	follower := sidecar.ConfigFollower()
	client := follower.Client()
	store, err := sidecar.LocalStore().Directory("quiet-store-authlog", sidecarAuthlogClass)
	if err != nil {
		t.Fatal(err)
	}
	client.args = &ConfigClientArgs{NetworkId: log.networkId, Store: store, keepJoinFloor: newStorageJoinFloorKeeper(follower, anchor)}
	client.settings = DefaultConfigClientSettings()
	client.callbacks = NewCallbackList[SidecarAuthorityEntryFunction]()
	entriesApplied := 0
	remove := client.AddEntryCallback(func(*SidecarAuthorityEntry) { entriesApplied++ })
	defer remove()

	successor := log.device("quiet successor", log.ownerMemberId)
	log.admitDevice(log.owner, successor, 0)
	log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: log.header(), SidecarId: world.holder.sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	})
	log.mustPost(log.owner, bridge.SignedType_SIGNED_INDEXER_SET, log.storeIndexerSet(successor))
	log.mustPost(log.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, log.revocation(world.holder, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	lastState, lastPin := log.log.State(), log.log.Pin()
	client.position = NewMonitorValue(lastPin.GetVersion())
	// This follower verified the successor designation at the old holder, which the log no longer lets hold the store.
	// Its last file write was pending.
	if err := client.args.keepJoinFloor(nil, lastState, original.selection); err == nil {
		t.Fatal("the revoked holder still satisfied the new designation")
	}
	client.saveDue = true
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &successor.sidecarId, "", true })
	if _, err := sidecar.followStoreMoved(&original.selection, StorageMoveClaim{Mode: StorageModeNetwork, HolderId: &successor.sidecarId}); err != nil {
		t.Fatal(err)
	}
	if err := client.save(nil, 0); !errors.Is(err, ErrStorageStoreUnreachable) {
		t.Fatalf("a save could still use the inactive holder: %v", err)
	}
	device.holders.serve(successor.sidecarId, newStorageJoinTestStore(log))
	ready := make(chan struct{})
	close(ready)
	projection := &sidecarConfigFollowerProjection{
		follower: follower, genesisChain: [sha256.Size]byte(anchor.GenesisSha256), kept: ready, source: original.Ref(), scratch: store,
	}
	follower.projection = projection
	selected := sidecar.CurrentStore().Ref()
	witness := newPageWitnessSourcesAtStore(sidecar, &selected)
	page, err := projection.ReadConfigProjection(ctx, lastPin.GetVersion())
	if err != nil || page == nil || len(page.Entries) != 0 || !proto.Equal(page.Tip, lastPin) {
		t.Fatalf("the successor did not acknowledge the exact tip without entries: %v, %v", page, err)
	}
	if witness.auth() != nil {
		t.Fatal("HeadCheck took the successor before its pin was verified")
	}
	wrong := *page
	wrong.Tip = proto.CloneOf(page.Tip)
	wrong.Tip.Chain[0] ^= 1
	if _, _, err := client.applyProjection(ctx, log.log, &wrong); err != nil {
		t.Fatal(err)
	}
	if follower.storeJoinSelection() != original.selection || !client.saveDue || witness.auth() != nil {
		t.Fatal("an empty page at another chain rebound the follower")
	}
	if more, _, err := client.applyProjection(ctx, log.log, page); err != nil || more {
		t.Fatalf("the exact quiet successor did not rebind: more %t, %v", more, err)
	}
	selection, state := follower.verifiedStoreSelection()
	auth := witness.auth()
	if selection != page.sourceSelection || state != lastState || client.saveDue || client.State() != lastState ||
		!proto.Equal(client.Pin(), lastPin) || entriesApplied != 0 || auth == nil || !proto.Equal(auth.Pin(), lastPin) {
		t.Fatal("the quiet successor changed the verified log or lost its pending save")
	}
	reader, err := store.Open(configClientFileName)
	if err != nil {
		t.Fatal(err)
	}
	reader.Close()
	sidecar.storageJoinKeep()
	if status := sidecar.StoreJoinStatus(); status.Joined == nil || status.Joined.HolderId != successor.sidecarId {
		t.Fatalf("the joined status did not follow its quiet successor: %+v", status)
	}
}

func TestStorageJoinRetainedProofWaitsForPublishedState(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	net := world.net
	device := newStorageJoinTestDevice(t, net.networkId, net.owner)
	sidecar := device.sidecar
	device.ownIsland(net)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(net)))
	if status := device.pass(); status.Joined == nil {
		t.Fatalf("the test store did not join: %+v", status)
	}
	original := sidecar.CurrentStore()
	originalRef := original.Ref()
	anchor, err := sidecar.joinedStorageAnchor(originalRef)
	if err != nil || anchor == nil {
		t.Fatalf("the join anchor is absent: %v", err)
	}
	follower := sidecar.ConfigFollower()
	client := follower.Client()
	oldLog, err := NewConfigLogRowsOnly(testConfigLogSettings(), net.signedGenesis)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oldLog.ApplyRun(net.entries, net.rowsOnlySource()); err != nil {
		t.Fatal(err)
	}
	client.configLog.Store(oldLog)
	oldState := oldLog.State()
	follower.setVerifiedStoreSelection(client, oldState, original.selection)
	keep := newStorageJoinFloorKeeper(follower, anchor)
	store, err := sidecar.LocalStore().Directory("coherent-store-authlog", sidecarAuthlogClass)
	if err != nil {
		t.Fatal(err)
	}
	client.args = &ConfigClientArgs{NetworkId: net.networkId, Store: store, keepJoinFloor: keep}
	client.settings = DefaultConfigClientSettings()
	follower.projection = &sidecarConfigFollowerProjection{follower: follower, source: originalRef}
	oldWitness := newPageWitnessSourcesAtStore(sidecar, &originalRef)
	previousAuth := oldWitness.auth()
	if previousAuth == nil || !proto.Equal(previousAuth.Pin(), oldState.Pin()) {
		t.Fatal("the old exact proof did not stand")
	}

	successor := net.device("retained successor", net.ownerMemberId)
	net.admitDevice(net.owner, successor, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: net.header(), SidecarId: world.holder.sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(successor))
	// T43 follows MOVED only after the old follower has verified the
	// successor's signed designation. The replacement log can then advance.
	if _, err := oldLog.ApplyRun(net.entries[oldState.Pin().GetVersion():], net.rowsOnlySource()); err != nil {
		t.Fatal(err)
	}
	beforePublish := oldLog.State()
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &successor.sidecarId, "", true })
	if _, err := sidecar.followStoreMoved(&original.selection, StorageMoveClaim{Mode: StorageModeNetwork, HolderId: &successor.sidecarId}); err != nil {
		t.Fatal(err)
	}
	active := sidecar.CurrentStore()
	activeRef := active.Ref()
	follower.projection.source = activeRef
	witness := newPageWitnessSourcesAtStore(sidecar, &activeRef)
	net.admitDevice(net.owner, net.device("after retained handoff", net.ownerMemberId), 0)
	next := net.log.State()
	// A retained replacement checks its durable floor before ConfigClient.publish.
	if err := keep(nil, next, active.selection); err != nil {
		t.Fatalf("the new retained proof was refused: %v", err)
	}
	if selection, state := follower.verifiedStoreSelection(); selection != 0 || state != nil ||
		follower.storeJoinSelection() != original.selection || client.State() != beforePublish {
		t.Fatalf("preflight changed the published epoch or state: %d, %v", selection, state)
	}
	if witness.auth() != nil || witness.state() != nil || oldWitness.auth() != nil {
		t.Fatal("HeadCheck used an old state under the successor's epoch")
	}
	if err := client.publish(net.log, nil, nil, active.selection); err != nil {
		t.Fatalf("publishing the verified successor: %v", err)
	}
	selection, state := follower.verifiedStoreSelection()
	if auth := witness.auth(); selection != active.selection || state != next || auth == nil || !proto.Equal(auth.Pin(), next.Pin()) {
		t.Fatal("the exact successor proof failed to advance")
	}
	if !proto.Equal(previousAuth.Pin(), oldState.Pin()) {
		t.Fatal("a captured old witness started reporting the new state's pin")
	}
	if _, err := previousAuth.AuthProof(oldState.Pin().GetVersion() - 1); !errors.Is(err, ErrHeadCheckProofNotFound) {
		t.Fatalf("an old witness served proofs from the replacement log: %v", err)
	}
	net.log.stopAtFork(&ConfigForkError{N: next.Pin().GetVersion(), Reason: "test fork"})
	if selection, state := follower.verifiedStoreSelection(); selection != 0 || state != nil || witness.fork() == nil {
		t.Fatal("the fork left an approval proof standing or hid its HeadCheck evidence")
	}
}

func TestStorageJoinRestoredProofNeedsSealedHolderAndTip(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	net := world.net
	device := newStorageJoinTestDevice(t, net.networkId, net.owner)
	sidecar := device.sidecar
	device.ownIsland(net)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(net)))
	if status := device.pass(); status.Joined == nil {
		t.Fatalf("the test store did not join: %+v", status)
	}
	old := sidecar.CurrentStore()
	anchor, err := sidecar.joinedStorageAnchor(old.Ref())
	if err != nil || anchor == nil {
		t.Fatalf("the original join proof is absent: %v", err)
	}
	follower := sidecar.ConfigFollower()
	client := follower.Client()
	successor := net.device("restored joined successor", net.ownerMemberId)
	net.admitDevice(net.owner, successor, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: net.header(), SidecarId: world.holder.sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	})
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(successor))
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &successor.sidecarId, "", true })
	if _, err := sidecar.followStoreMoved(&old.selection, StorageMoveClaim{Mode: StorageModeNetwork, HolderId: &successor.sidecarId}); err != nil {
		t.Fatal(err)
	}
	active, state := sidecar.CurrentStore(), client.State()
	follower.storeSelection, follower.storeState = active.selection, nil
	wrongHolder := *anchor
	wrongHolder.Head = state.Pin()
	follower.seedJoinedStoreSelection(client, state, &wrongHolder, active.Ref(), active.selection)
	olderTip := *anchor
	olderTip.joinedHolderId = successor.sidecarId
	follower.seedJoinedStoreSelection(client, state, &olderTip, active.Ref(), active.selection)
	if selection, proof := follower.verifiedStoreSelection(); selection != 0 || proof != nil {
		t.Fatal("an inexact sealed holder or tip attested the restored state")
	}
	follower.moveTo(SidecarConfigFollowerCatchingUp, "")
	client.args = &ConfigClientArgs{
		NetworkId: net.networkId, keepJoinFloor: newStorageJoinFloorKeeper(follower, anchor), noteStoreState: follower.noteJoinedStoreState,
	}
	page := &ConfigProjection{Tip: state.Pin(), sourceSelection: active.selection}
	if _, _, err := client.applyProjection(t.Context(), client.Log(), page); err != nil {
		t.Fatal(err)
	}
	follower.moveTo(SidecarConfigFollowerStanding, "")
	if selection, proof := follower.verifiedStoreSelection(); selection != active.selection || proof != state {
		t.Fatal("the exact selected-holder reply during catch-up did not bind the restored state")
	}
}

func TestStorageFollowerOrdinaryProofTracksPublishedState(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	net := world.net
	device := newStorageJoinTestDevice(t, net.networkId, net.owner)
	sidecar := device.sidecar
	sidecar.SetCurrentStoreGenesis(storageJoinTestGenesis(net))
	handle := sidecar.CurrentStore()
	follower := sidecar.ConfigFollower()
	client := &ConfigClient{
		args:     &ConfigClientArgs{NetworkId: net.networkId, noteStoreState: follower.noteOrdinaryStoreState},
		settings: DefaultConfigClientSettings(),
		position: NewMonitorValue(uint64(0)),
	}
	follower.client = client
	follower.moveTo(SidecarConfigFollowerStanding, "")
	if err := client.publish(net.log, nil, nil, handle.selection); err != nil {
		t.Fatal(err)
	}
	before := net.log.State()
	selection, state := follower.verifiedStoreSelection()
	if selection != handle.selection || state != before {
		t.Fatal("the ordinary island has no published proof")
	}
	net.admitDevice(net.owner, net.device("ordinary proof", net.ownerMemberId), 0)
	if selection, state := follower.verifiedStoreSelection(); selection != 0 || state != nil {
		t.Fatal("the advancing log still exposed its earlier proof")
	}
	if err := client.publish(net.log, before, nil, handle.selection); err != nil {
		t.Fatal(err)
	}
	if selection, state := follower.verifiedStoreSelection(); selection != handle.selection || state != net.log.State() {
		t.Fatal("the new state did not bind to the same verified island selection")
	}
}

func TestStorageFollowerUnprovenSuccessorPagesDoNotBind(t *testing.T) {
	for _, joined := range []bool{false, true} {
		func(t *testing.T) {
			world := newStorageJoinTestWorld(t)
			net := world.net
			device := newStorageJoinTestDevice(t, net.networkId, net.owner)
			sidecar := device.sidecar
			device.ownIsland(net)
			device.holders.serve(world.holder.sidecarId, world.store)
			device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(net)))
			if status := device.pass(); status.Joined == nil {
				t.Fatalf("the test store did not join: %+v", status)
			}
			old := sidecar.CurrentStore()
			anchor, err := sidecar.joinedStorageAnchor(old.Ref())
			if err != nil || anchor == nil {
				t.Fatalf("the join anchor is absent: %v", err)
			}
			follower := sidecar.ConfigFollower()
			client := follower.Client()
			client.args = &ConfigClientArgs{NetworkId: net.networkId, noteStoreState: follower.noteOrdinaryStoreState}
			if joined {
				client.args.noteStoreState = nil
				client.args.keepJoinFloor = newStorageJoinFloorKeeper(follower, anchor)
			}
			client.settings, client.log = DefaultConfigClientSettings(), loggerOrDefault(nil)
			client.position = NewMonitorValue(client.Pin().GetVersion())
			successor := net.device("unproven successor", net.ownerMemberId)
			net.admitDevice(net.owner, successor, 0)
			net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
				Header: net.header(), SidecarId: world.holder.sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
			})
			net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(successor))
			sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &successor.sidecarId, "", true })
			if _, err := sidecar.followStoreMoved(&old.selection, StorageMoveClaim{Mode: StorageModeNetwork, HolderId: &successor.sidecarId}); err != nil {
				t.Fatal(err)
			}
			active, state := sidecar.CurrentStore(), client.State()
			for _, test := range []struct {
				name      string
				malformed bool
			}{
				{name: "rejected", malformed: true},
				{name: "stale"},
			} {
				page := &ConfigProjection{Entries: [][]byte{net.entries[0]}, Tip: state.Pin(), sourceSelection: active.selection}
				if test.malformed {
					page.Entries = append(page.Entries, []byte{0xff})
				}
				_, _, err := client.applyProjection(t.Context(), net.log, page)
				if (err != nil) != test.malformed {
					t.Fatalf("%s projection, unexpected apply result: %v", test.name, err)
				}
				if selection, _ := follower.verifiedStoreSelection(); selection == active.selection || client.State() != state {
					t.Fatalf("%s projection established an unproven successor", test.name)
				}
			}
			terminal := &ConfigProjection{Entries: net.entries[len(net.entries)-1:], Tip: state.Pin(), sourceSelection: active.selection}
			if _, _, err := client.applyProjection(t.Context(), net.log, terminal); err != nil {
				t.Fatal(err)
			}
			if selection, verified := follower.verifiedStoreSelection(); selection != active.selection || verified != state {
				t.Fatal("a verified terminal entry did not bind the active selection")
			}
		}(t)
	}
}

func TestStorageFollowerRemoteRestartWaitsForSelectedHolderProof(t *testing.T) {
	func(t *testing.T) {
		storageFollowerRemoteRestartWaitsForSelectedHolderProof(t, StorageModeNetwork, false)
	}(t)
	func(t *testing.T) {
		storageFollowerRemoteRestartWaitsForSelectedHolderProof(t, StorageModeNetwork, true)
	}(t)
	func(t *testing.T) {
		storageFollowerRemoteRestartWaitsForSelectedHolderProof(t, StorageModeIsland, true)
	}(t)
}

func storageFollowerRemoteRestartWaitsForSelectedHolderProof(t *testing.T, mode StorageMode, localSuccessor bool) {
	t.Helper()
	world := newStorageJoinTestWorld(t)
	net := world.net
	device := newStorageJoinTestDevice(t, net.networkId, net.owner)
	sidecar := device.sidecar
	oldId := world.holder.sidecarId
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &oldId, "", true })
	genesis := bridge.GenesisChain(net.signedGenesis)
	if _, err := sidecar.completeStoreJoin(genesis[:], &oldId); err != nil {
		t.Fatal(err)
	}
	old := sidecar.CurrentStore()
	successor := net.owner
	if !localSuccessor {
		successor = net.device("remote restart successor", net.ownerMemberId)
		net.admitDevice(net.owner, successor, 0)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: net.header(), SidecarId: oldId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	})
	var holder func() (*Id, string, bool)
	if mode == StorageModeNetwork {
		net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(successor))
		holder = func() (*Id, string, bool) { return &successor.sidecarId, "", true }
	}
	// A live follower retains its original authlog directory when its
	// projection changes holders. Seed that directory from the old remote.
	directory := sidecarAuthlogDirectoryFor(mode, genesis)
	store, err := sidecar.LocalStore().Directory(directory, sidecarAuthlogClass)
	if err != nil {
		t.Fatal(err)
	}
	settings := DefaultConfigClientSettings()
	settings.RetainFullTail = true
	previous := &ConfigClient{args: &ConfigClientArgs{NetworkId: net.networkId, Store: store}, settings: settings, cancel: func() {}}
	previous.configLog.Store(net.log)
	if err := previous.save(nil, 0); err != nil {
		t.Fatal(err)
	}
	sidecar.ConfigFollower().client = previous
	sidecar.setStorageHolderSource(holder)
	if mode == StorageModeNetwork {
		if _, err := sidecar.followStoreMoved(&old.selection, StorageMoveClaim{Mode: mode, HolderId: &successor.sidecarId}); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := sidecar.BeginStoreMoveDurably(); err != nil {
			t.Fatal(err)
		}
		if _, err := sidecar.CompleteStoreMoveTo(StorageStoreRef{Mode: mode, HolderId: &successor.sidecarId, GenesisSha256: genesis[:]}); err != nil {
			t.Fatal(err)
		}
	}

	restarted := device.restart()
	restarted.setStorageHolderSource(holder)
	restarted.sidecarApi = newTestSidecarApi(t, &scriptedApiTransport{
		answer: func(request *http.Request, _ []byte) (*http.Response, error) {
			if request.Method == http.MethodPost && request.URL.Path == "/acl/ack" {
				return syntheticResponse(request, http.StatusOK, `{"recorded":true}`, nil), nil
			}
			return syntheticResponse(request, http.StatusNotFound, `{"error":"unexpected route"}`, nil), nil
		},
	})
	active := restarted.CurrentStore()
	ref := active.Ref()
	if ref.Mode != mode || ref.HolderId == nil || *ref.HolderId != successor.sidecarId {
		t.Fatal("the successor selection was not restored")
	}
	follower := restarted.ConfigFollower()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	client := &ConfigClient{
		args: &ConfigClientArgs{
			NetworkId: net.networkId, Store: store, GenesisChain: genesis, Heads: newTestConfigHeadReader(net),
			noteStoreState: follower.noteOrdinaryStoreState,
		},
		settings: settings, logSettings: testConfigLogSettings(), ctx: ctx, cancel: cancel, log: restarted.log, clock: restarted.clock,
		position: NewMonitorValue[uint64](0), stopped: NewMonitorValue[*ConfigForkError](nil),
		verifiedHeads: map[[sha256.Size]byte]*configVerifiedHead{},
		callbacks:     NewCallbackList[SidecarAuthorityEntryFunction](),
	}
	if err := client.restoreFromStore(); err != nil || client.State() == nil || !proto.Equal(client.Pin(), net.log.Pin()) {
		t.Fatalf("the old holder's saved state did not restore: %v", err)
	}
	follower.client, follower.storeSelection = client, active.selection
	follower.projection = &sidecarConfigFollowerProjection{follower: follower, source: ref}
	follower.log, follower.clock = restarted.log, restarted.clock
	follower.stand(net.networkId, net.owner.sidecarId, client, &SidecarAnchor{Source: SidecarAnchorFirstUse, GenesisSha256: genesis[:]}, nil)
	t.Cleanup(follower.Close)
	if selection, state := follower.verifiedStoreSelection(); selection != 0 || state != nil {
		t.Fatal("the cached log attested the successor before its first verified reply")
	}
	if witness := newPageWitnessSourcesAtStore(restarted, &ref); witness.auth() != client {
		t.Fatal("the ordinary HeadCheck follower should still read the restored log")
	}
	page := &ConfigProjection{Tip: client.Pin(), sourceSelection: active.selection}
	if _, _, err := client.applyProjection(t.Context(), client.Log(), page); err != nil {
		t.Fatal(err)
	}
	if selection, state := follower.verifiedStoreSelection(); selection != active.selection || state != client.State() {
		t.Fatal("the authenticated quiet successor did not bind the restored state")
	}
}

func TestStorageJoinLegacyRecordWaitsForVerifiedStartupAuthority(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	joiner := world.net.owner
	device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
	sidecar := device.sidecar
	holder := world.holder.sidecarId
	genesis := storageJoinTestGenesis(world.net)
	if err := persistSidecarAnchor(sidecar.currentCoreSecrets(), &SidecarAnchor{Source: SidecarAnchorFirstUse, GenesisSha256: genesis}); err != nil {
		t.Fatal(err)
	}
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &holder, "", true })
	if _, err := sidecar.CompleteStoreJoin(genesis); err != nil {
		t.Fatal(err)
	}
	if err := sidecar.writeStorageJoinRecord(&storageJoinRecord{HolderId: holder, GenesisSha256: genesis}); err != nil {
		t.Fatal(err)
	}
	restarted := device.restart()
	// A running Sidecar has an API client for its ACL acknowledgement after the follower stands.
	restarted.sidecarApi = newTestSidecarApi(t, &scriptedApiTransport{
		answer: func(request *http.Request, _ []byte) (*http.Response, error) {
			if request.Method == http.MethodPost && request.URL.Path == "/acl/ack" {
				return syntheticResponse(request, http.StatusOK, `{"recorded":true}`, nil), nil
			}
			return syntheticResponse(request, http.StatusNotFound, `{"error":"unexpected route"}`, nil), nil
		},
	})
	if ref := restarted.RefreshCurrentStore(); !storageCurrentTestIs(ref, StorageModeNetwork, &holder) {
		t.Fatalf("the legacy fixture did not retain its selected store: %+v", ref)
	}
	restarted.storageJoinRestore()
	if restarted.StoreJoinStatus().Joined != nil {
		t.Fatal("a legacy holder and Genesis declared admission without a verified join pin")
	}

	// The legacy holder serves the anchored Genesis and base. The designated holder has not appeared on that log.
	world.store.publishThrough(world.net, 1)
	device.holders.serve(holder, world.store)
	clock := &storageJoinTestRetryClock{Clock: restarted.clock, retry: make(chan struct{}, 1)}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	start := func(clock Clock) (*SidecarConfigFollower, <-chan struct{}) {
		followerCtx, stop := context.WithCancel(ctx)
		follower := &SidecarConfigFollower{
			sidecar: restarted, ctx: followerCtx, cancel: stop, clock: clock, log: restarted.log,
			settings: DefaultSidecarConfigFollowerSettings(), state: NewMonitorValue(SidecarConfigFollowerWaiting),
			args: &SidecarConfigFollowerArgs{Heads: newTestConfigHeadReader(world.net)},
		}
		restarted.configFollower.Store(follower)
		done := make(chan struct{})
		go func() {
			defer close(done)
			follower.run(world.net.networkId, joiner.sidecarId)
		}()
		return follower, done
	}
	follower, done := start(clock)
	t.Cleanup(follower.Close)
	select {
	case <-clock.retry:
	case <-done:
		t.Fatal("the follower finished startup on the unverified legacy selection")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if follower.Client() != nil || restarted.authority() != nil || restarted.StoreJoinStatus().Joined != nil {
		t.Fatal("the legacy record installed authority before the live holder verified")
	}
	follower.Close()
	<-done

	world.store.publish(world.net)
	verifiedFollower, _ := start(restarted.clock)
	t.Cleanup(verifiedFollower.Close)
	if _, err := verifiedFollower.WaitStanding(ctx); err != nil || restarted.authority() == nil {
		t.Fatalf("the repinned verified holder did not install authority: %v", err)
	}
	kept, err := restarted.joinedStorageAnchor(restarted.CurrentStore().Ref())
	if err != nil || kept == nil || !proto.Equal(kept.Head, world.net.log.Pin()) {
		t.Fatalf("the live holder's exact pin was not sealed: %v, %v", kept, err)
	}
}

type storageJoinTestRetryClock struct {
	Clock
	retry chan struct{}
}

func (self *storageJoinTestRetryClock) After(_ time.Duration) <-chan time.Time {
	select {
	case self.retry <- struct{}{}:
	default:
	}
	return nil
}

func TestStorageJoinListsOnForeground(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	device := newStorageJoinTestDevice(t, world.net.networkId, world.net.device("foreground joiner", world.net.ownerMemberId))
	device.pass()
	device.sidecar.SetForeground(false)
	device.sidecar.storageJoinPass(t.Context())
	if device.listing.lists != 1 {
		t.Fatalf("a background report refreshed discovery: %d lists", device.listing.lists)
	}
	device.sidecar.SetForeground(true)
	device.sidecar.storageJoinPass(t.Context())
	if device.listing.lists != 2 {
		t.Fatalf("a foreground report did not refresh discovery: %d lists", device.listing.lists)
	}
}

// A pass before the tier is known waits for a retry, which a restart soon doubles to a minute. The answer that gives the
// tier ends the wait, since no other device finds the store until its holder listens.
func TestStorageJoinPassesAgainAtTheLimitsAnswer(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	device := newStorageJoinTestDeviceWith(t, world.net.networkId, world.holder, nil)
	join := device.sidecar.storageJoin()
	component := newTestStorageComponent(t, device.sidecar, false)
	device.sidecar.storageJoinPass(t.Context())
	if wait := device.sidecar.storageJoinPass(t.Context()); wait != time.Minute {
		t.Fatalf("the second pass with no tier waits %v", wait)
	}
	select {
	case <-join.wake:
	default:
	}
	device.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	component.limitsAnswered()
	select {
	case <-join.wake:
	default:
		t.Fatal("the limits' answer did not wake the join")
	}
}

func TestStorageJoinAdvertisesOnlyTheReadyVerifiedHolder(t *testing.T) {
	func(t *testing.T) { testStorageJoinAdvertisesHolder(t, 0) }(t)
	func(t *testing.T) { testStorageJoinAdvertisesHolder(t, configCapabilityPaired) }(t)
}

func testStorageJoinAdvertisesHolder(t *testing.T, capabilities uint32) {
	ctx := t.Context()
	store := newStorageJoinTestNet(t, "advertised network", "store owner")
	signer := newTestSocketSigner("listener")
	holder := testConfigDevice{sidecarId: signer.sidecarId, memberId: store.ownerMemberId, key: signer.privateKey}
	store.admitDevice(store.owner, holder, capabilities)
	store.mustPost(store.owner, bridge.SignedType_SIGNED_INDEXER_SET, store.storeIndexerSet(holder))

	device := newStorageJoinTestDevice(t, store.networkId, holder)
	sidecar := device.sidecar
	socket := newTestListenFixtureIn(t, store.networkId)
	identity := socket.generation.identity
	sidecar.setIdentity(nil, identity)
	if capabilities == configCapabilityPaired {
		state := store.log.State()
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		repoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
		if err != nil {
			t.Fatal(err)
		}
		now := time.UnixMilli(store.timeMs)
		if access := acl.EvsAccess(AclSidecarSubject(holder.sidecarId), repoId, AclTokenAudienceEvs, now); access.Allowed || access.Rights != 0 ||
			storageJoinAdmits(state, identity, now) {
			t.Fatalf("the paired holder gained client access: %+v", access)
		}
	}
	component := newTestStorageComponent(t, sidecar, false)
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component, socket.component}}
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &holder.sidecarId, "", true })
	component.Opened(&SidecarStoreEnv{NetworkId: store.networkId})
	service := component.Service()
	if service == nil {
		t.Fatal("the network service did not open")
	}
	sequencer := service.ConfigSequencer()
	put := func(key string, body []byte) {
		t.Helper()
		if err := sequencer.putImmutable(ctx, store.networkId, key, body); err != nil {
			t.Fatal(err)
		}
	}
	put(ConfigEntryKey(store.networkId, 0), store.signedGenesis)
	for digest, rows := range store.source.rows {
		put(ConfigRowsKey(store.networkId, digest[:]), rows)
	}
	for i, entry := range store.entries {
		put(ConfigEntryKey(store.networkId, uint64(i)+1), entry)
	}

	waits := []time.Duration{}
	listen := func() bool {
		waits = append(waits, sidecar.storageJoinPass(ctx))
		return sidecar.storageJoin().networkListener != nil
	}
	if listen() {
		t.Fatal("a service whose gate is not ready advertised")
	}
	checked := keepTestStorageJoinIdentity(sidecar, socket.component)
	if listen() || !checked.closed.Load() {
		t.Fatal("waiting for the network listener retained the island's listing scratch")
	}
	gate := &storageAuthTestStates{}
	var source AclContractStateSource = gate
	service.states.source.Store(&source)
	other := newStorageJoinTestNet(t, "advertised network", "another store owner")
	other.admitDevice(other.owner, holder, 0)
	other.mustPost(other.owner, bridge.SignedType_SIGNED_INDEXER_SET, other.storeIndexerSet(holder))
	gate.install(t, other.log.State())
	if listen() {
		t.Fatal("a gate from another Genesis advertised")
	}
	// no other device finds the store until it listens, so it tries again soon
	if want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}; !slices.Equal(waits, want) {
		t.Fatalf("a store that does not listen yet tries again after %v, not %v", waits, want)
	}

	gate.install(t, store.log.State())
	wrong := identity.clone()
	wrong.IdentityPublicKey = store.owner.publicKey()
	sidecar.setIdentity(nil, wrong)
	if serves, _ := servesNetworkStore(sidecar); listen() || serves {
		t.Fatal("a holder under another identity key advertised")
	}
	sidecar.setIdentity(nil, identity)
	if !listen() {
		t.Fatal("the ready, designated network store did not advertise")
	}
	if serves, _ := servesNetworkStore(sidecar); !serves {
		t.Fatal("the device doesn't say that it serves the network's storage")
	}
	listener := sidecar.storageJoin().networkListener
	page := testSocketAwait(t, socket.service.pages, "the network store registration")
	if len(page.Registrations) != 1 || page.Registrations[0].Name != SocketStoreName ||
		page.Registrations[0].AppMode != SocketStoreAppModeNetwork ||
		!bytes.Equal(page.Registrations[0].StoreGenesis, storageJoinTestGenesis(store)) {
		t.Fatalf("the registered store: %+v", page.Registrations)
	}
	// an upgrade leaves the store with this device until its move completes, and its devices still find it
	sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	component.reconcile()
	if !listen() || component.Service() != service || sidecar.storageJoin().networkListener != listener {
		t.Fatal("the upgrade ended the network store's listener")
	}

	component.Locked()
	testAwait(t, listener.served, "the storage listener to stop with the closed service")
	page = testSocketAwait(t, socket.service.pages, "the unregistered network store")
	if len(page.Registrations) != 0 {
		t.Fatalf("the closed service's registration: %+v", page.Registrations)
	}
}

// A number that is not the one this device shows for the store declines it, whichever holder lists it: nothing is
// joined, even once the store admits the device; the person may decline a store outright too.
func TestStorageJoinMismatchDeclines(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	joiner := world.net.device("joining phone", world.net.ownerMemberId)
	world.net.admitDevice(world.net.owner, joiner, 0)
	world.store.publish(world.net)
	device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))

	status := device.pass()
	if candidate := status.Candidate(world.holder.sidecarId); status.Stage != StorageJoinCompare || candidate == nil || !candidate.Admitted || candidate.Confirmed {
		t.Fatalf("admitted, not compared: %+v %+v", status, candidate)
	}
	wrong := []byte(world.number(t, joiner))
	wrong[0] = '0' + (wrong[0]-'0'+1)%10
	if err := device.sidecar.ConfirmStoreJoin(world.holder.sidecarId, string(wrong), SidecarActConfirmed); !errors.Is(err, ErrStorageJoinMismatch) {
		t.Fatalf("a wrong number: %v", err)
	}
	status = device.pass()
	if candidate := status.Candidate(world.holder.sidecarId); status.Joined != nil || candidate == nil || !candidate.Declined || candidate.Confirmed {
		t.Fatalf("after a mismatch: %+v %+v", status, candidate)
	}
	// the right number no longer confirms a declined store
	if err := device.sidecar.ConfirmStoreJoin(world.holder.sidecarId, world.number(t, joiner), SidecarActConfirmed); !errors.Is(err, ErrStorageJoinUnknown) {
		t.Fatalf("a declined store confirmed: %v", err)
	}
	thisId := joiner.sidecarId
	if inUse := device.inUse(); !storageCurrentTestIs(inUse, StorageModeIsland, &thisId) {
		t.Fatalf("a declined store's InUse %+v", inUse)
	}

	// another device declines without a number
	other := newStorageJoinTestDevice(t, world.net.networkId, joiner)
	other.holders.serve(world.holder.sidecarId, world.store)
	other.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
	other.pass()
	if err := other.sidecar.DeclineStoreJoin(world.holder.sidecarId, SidecarActMcp); !errors.Is(err, ErrSidecarActMode) {
		t.Fatalf("MCP declined: %v", err)
	}
	if err := other.sidecar.DeclineStoreJoin(world.holder.sidecarId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if status := other.pass(); status.Joined != nil || !status.Candidate(world.holder.sidecarId).Declined {
		t.Fatalf("after a decline: %+v", status)
	}
}

// A store listed as serving whose holder does not answer, its listener coming up again, is asked again in the rhythm in
// which the holder tries to listen and is found then; one whose log refuses this device is asked at the list's own interval.
func TestStorageJoinAsksAStoreThatDidNotAnswerAgainSoon(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	joiner := world.net.device("joining phone", world.net.ownerMemberId)
	world.net.admitDevice(world.net.owner, joiner, 0)
	world.store.publish(world.net)
	device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
	_, bounds := device.sidecar.storageJoinSettings()
	asked := func() time.Duration {
		device.sidecar.storageJoin().signal(true)
		return device.sidecar.storageJoinPass(t.Context())
	}

	for _, want := range []time.Duration{bounds.ListenRetryInterval, 2 * bounds.ListenRetryInterval} {
		if wait := asked(); wait != want {
			t.Fatalf("a store that did not answer is asked again in %v, not %v", wait, want)
		}
		if status := device.sidecar.StoreJoinStatus(); status.Stage != StorageJoinOffline || len(status.Candidates) != 1 || status.Candidates[0].Verified {
			t.Fatalf("a store that did not answer: %+v", status)
		}
	}
	device.holders.serve(world.holder.sidecarId, world.store)
	asked()
	if status := device.sidecar.StoreJoinStatus(); status.Offline || len(status.Candidates) != 1 || !status.Candidates[0].Verified {
		t.Fatalf("the store once it answers: %+v", status)
	}

	forged := newStorageJoinTestNet(t, "joined network", "forger")
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(forged)))
	if wait := asked(); wait != bounds.ListenersListInterval {
		t.Fatalf("a store that was refused is asked again in %v", wait)
	}
}

// FS-129: no store indexer offline joins nothing: no entry, an entry marked island, none live, a store_genesis the
// served Signed Genesis does not match, a log that designates another holder, a holder whose listed key the log does
// not admit, and a list that fails each show the indexer offline.
func TestStorageJoinOfflineJoinsNothing(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	joiner := world.net.device("joining desktop", world.net.ownerMemberId)
	world.net.admitDevice(world.net.owner, joiner, 0)
	world.store.publish(world.net)
	forged := newStorageJoinTestNet(t, "joined network", "forger")
	other := world.net.device("another daemon", world.net.ownerMemberId)
	world.net.admitDevice(world.net.owner, other, 0)
	world.store.publish(world.net)

	notServing := storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net))
	notServing.Serving = false
	draining := storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net))
	draining.Draining = true
	otherKey := storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net))
	otherKey.IdentityPublicKey = other.publicKey()
	noKey := storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net))
	noKey.IdentityPublicKey = nil
	cases := []struct {
		name    string
		entries []*SocketListenerInfo
		fail    error
		refused string
		network int
		island  int
	}{
		{name: "no listener"},
		{name: "an island's mark", entries: []*SocketListenerInfo{storageJoinTestEntry(world.holder, SocketStoreAppModeIsland, storageJoinTestGenesis(world.net))}, island: 1},
		{name: "not serving", entries: []*SocketListenerInfo{notServing}, network: 1},
		{name: "draining", entries: []*SocketListenerInfo{draining}, network: 1},
		{name: "another Genesis listed", entries: []*SocketListenerInfo{storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(forged))},
			refused: "the store's Signed Genesis does not match its listing", network: 1},
		{name: "another holder designated", entries: []*SocketListenerInfo{storageJoinTestEntry(other, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net))},
			refused: "the store's log designates another store indexer, or none", network: 1},
		{name: "another key listed", entries: []*SocketListenerInfo{otherKey},
			refused: "the store's log admits its holder under another identity key", network: 1},
		{name: "no key listed", entries: []*SocketListenerInfo{noKey},
			refused: "the listing names no holder key", network: 1},
		{name: "the list fails", fail: errors.New("synthetic list failure")},
	}
	for _, c := range cases {
		device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
		device.holders.serve(world.holder.sidecarId, world.store)
		device.holders.serve(other.sidecarId, world.store)
		device.listing.set(c.entries...)
		if c.fail != nil {
			device.listing.fail(c.fail)
		}
		status := device.pass()
		if status.Stage != StorageJoinOffline || !status.Offline || status.Joined != nil ||
			status.NetworkEntries != c.network || status.IslandEntries != c.island {
			t.Errorf("%s: %+v", c.name, status)
			continue
		}
		if c.fail != nil && status.ListError == "" {
			t.Errorf("%s: no list error shown", c.name)
		}
		if c.refused != "" {
			if len(status.Candidates) != 1 || status.Candidates[0].Refused != c.refused || status.Candidates[0].Verified {
				t.Errorf("%s: %+v", c.name, status.Candidates)
			}
		}
		// nothing verified, so nothing confirms
		for _, entry := range c.entries {
			if err := device.sidecar.ConfirmStoreJoin(entry.SidecarId, world.number(t, joiner), SidecarActConfirmed); !errors.Is(err, ErrStorageJoinUnknown) {
				t.Errorf("%s: confirmed %v", c.name, err)
			}
		}
		thisId := joiner.sidecarId
		if inUse := device.inUse(); !storageCurrentTestIs(inUse, StorageModeIsland, &thisId) {
			t.Errorf("%s: InUse %+v", c.name, inUse)
		}
	}
}

// A device that lists the store over HTTPS and has no connection to reach it by says that, and no more, of the store.
func TestStorageJoinSaysThatTheDeviceIsOffline(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	device := newStorageJoinTestDevice(t, world.net.networkId, world.net.device("joining job", world.net.ownerMemberId))
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
	for _, test := range []struct {
		err     error
		offline bool
	}{
		{err: ErrSocketOffline, offline: true},
		{err: ErrSocketNoListener},
	} {
		device.holders.stateLock.Lock()
		device.holders.dialErr = &net.OpError{Op: "dial", Net: "ur", Err: &SocketCodeError{Err: test.err}}
		device.holders.stateLock.Unlock()
		candidate := device.pass().Candidate(world.holder.sidecarId)
		if candidate == nil || candidate.Verified || candidate.Offline != test.offline || candidate.Refused == "" ||
			(candidate.Refused == ErrSocketOffline.Error()) != test.offline {
			t.Errorf("%v: %+v", test.err, candidate)
		}
	}
}

// A store in use read before api answered the tier is hosted for want of an answer, provisionally: once the tier reads
// Community the join places it on this device's island and lists, never reading the guess as a hosted store to keep.
func TestStorageJoinListsOnceAProvisionalStoreIsPlaced(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	joiner := world.net.device("joining desktop", world.net.ownerMemberId)
	world.net.admitDevice(world.net.owner, joiner, 0)
	world.store.publish(world.net)
	device := newStorageJoinTestDeviceWith(t, world.net.networkId, joiner, nil)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))

	// a component reads the store before the tier: hosted, provisionally
	if inUse := device.inUse(); !storageRefHosted(inUse) {
		t.Fatalf("InUse before the tier %+v", inUse)
	}
	if status := device.pass(); status.Lists != 0 || status.Tier != "" {
		t.Fatalf("a pass with no tier listed: %+v", status)
	}
	device.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	status := device.pass()
	if status.Lists != 1 || status.Stage != StorageJoinCompare || status.Tier != storageTierCommunity {
		t.Fatalf("the first pass with the tier: %+v", status)
	}
	if candidate := status.Candidate(world.holder.sidecarId); candidate == nil || !candidate.Verified {
		t.Fatalf("the listed store %+v", candidate)
	}
	thisId := joiner.sidecarId
	if inUse := device.inUse(); !storageCurrentTestIs(inUse, StorageModeIsland, &thisId) {
		t.Fatalf("InUse once the tier read Community %+v", inUse)
	}
}

// FS-129: a forged store of the same network id, which designates and admits its own holder and this device, lists
// beside the honest one; both verify, and the number the person reads on the network's own device matches only the
// honest store's, so the forged one is declined and the honest one joined.
func TestStorageJoinForgedStoreStoppedAtTheSafetyNumber(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	joiner := world.net.device("joining tablet", world.net.ownerMemberId)
	forged := newStorageJoinTestNet(t, "joined network", "forger")
	forgedJoiner := joiner
	forgedJoiner.memberId = forged.ownerMemberId
	forged.admitDevice(forged.owner, forgedJoiner, 0)
	forged.mustPost(forged.owner, bridge.SignedType_SIGNED_INDEXER_SET, forged.storeIndexerSet(forged.owner))
	forgedStore := newStorageJoinTestStore(forged)

	device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.holders.serve(forged.owner.sidecarId, forgedStore)
	device.listing.set(
		storageJoinTestEntry(forged.owner, SocketStoreAppModeNetwork, storageJoinTestGenesis(forged)),
		storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)),
	)
	status := device.pass()
	forgery, honest := status.Candidate(forged.owner.sidecarId), status.Candidate(world.holder.sidecarId)
	if status.Stage != StorageJoinCompare || forgery == nil || honest == nil || !forgery.Verified || !honest.Verified || !forgery.Admitted {
		t.Fatalf("two stores listed: %+v", status)
	}
	if forgery.SafetyNumber == honest.SafetyNumber {
		t.Fatal("the forged store shows the honest store's number")
	}
	// the person reads, on their own device of the network, the number it shows for this device
	shown := world.number(t, joiner)
	if err := device.sidecar.ConfirmStoreJoin(forged.owner.sidecarId, shown, SidecarActConfirmed); !errors.Is(err, ErrStorageJoinMismatch) {
		t.Fatalf("the forged store: %v", err)
	}
	if status := device.pass(); status.Joined != nil || !status.Candidate(forged.owner.sidecarId).Declined {
		t.Fatalf("a forged store joined: %+v", status)
	}
	if err := device.sidecar.ConfirmStoreJoin(world.holder.sidecarId, shown, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	world.net.admitDevice(world.net.owner, joiner, 0)
	world.store.publish(world.net)
	status = device.pass()
	if status.Joined == nil || status.Joined.HolderId != world.holder.sidecarId {
		t.Fatalf("the honest store: %+v", status)
	}
	if inUse := device.inUse(); inUse.HolderId == nil || *inUse.HolderId != world.holder.sidecarId ||
		!bytes.Equal(inUse.GenesisSha256, storageJoinTestGenesis(world.net)) {
		t.Fatalf("InUse %+v", inUse)
	}
}

// FS-129: a holder that handed the store on answers local_store_moved naming the new holder, which the join shows and
// never follows on that word; once the list names the new holder under the store's Genesis and its log designates it,
// the store the person confirmed is joined there with no second comparison.
func TestStorageJoinMovedNamesTheNewHolder(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	joiner := world.net.device("joining workstation", world.net.ownerMemberId)
	world.net.admitDevice(world.net.owner, joiner, 0)
	world.store.publish(world.net)
	device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
	status := device.pass()
	if status.Stage != StorageJoinCompare {
		t.Fatalf("%+v", status)
	}
	// the person confirms, and meanwhile the store moved to newHolder
	if err := device.sidecar.ConfirmStoreJoin(world.holder.sidecarId, world.number(t, joiner), SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	newHolder := world.net.device("new store indexer", world.net.ownerMemberId)
	world.store.refuse(&ConfigSequencerError{Status: http.StatusConflict, Code: storageLogMovedCode, Holder: newHolder.sidecarId})
	settings, _ := device.sidecar.storageJoinSettings()
	device.sidecar.storageJoin().signal(true)
	wait := device.sidecar.storageJoinPass(context.Background())
	status = device.sidecar.StoreJoinStatus()
	moved := status.Candidate(world.holder.sidecarId)
	if moved == nil || moved.MovedTo == nil || *moved.MovedTo != newHolder.sidecarId || moved.Verified || status.Joined != nil {
		t.Fatalf("the moved answer: %+v", moved)
	}
	if settings.HolderRetryInterval < wait {
		t.Fatalf("a moved store is listed again in %s", wait)
	}
	thisId := joiner.sidecarId
	if inUse := device.inUse(); !storageCurrentTestIs(inUse, StorageModeIsland, &thisId) {
		t.Fatalf("followed a moved answer: %+v", inUse)
	}

	// the log designates the new holder (the move's designations), which lists the store's Genesis
	world.net.admitDevice(world.net.owner, newHolder, 0)
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: world.net.header(), SidecarId: world.holder.sidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	})
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, world.net.storeIndexerSet(newHolder))
	newStore := newStorageJoinTestStore(world.net)
	device.holders.serve(newHolder.sidecarId, newStore)
	device.listing.set(storageJoinTestEntry(newHolder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
	status = device.pass()
	if status.Joined == nil || status.Joined.HolderId != newHolder.sidecarId {
		t.Fatalf("the new holder: %+v", status)
	}
	newId := newHolder.sidecarId
	if inUse := device.inUse(); !storageCurrentTestIs(inUse, StorageModeNetwork, &newId) {
		t.Fatalf("InUse %+v", inUse)
	}
}

// A store whose Genesis is this device's own island's needs no comparison, once its log reaches what this device
// verified of its own; a copy short of it is refused. One whose Genesis owner this device's island admits paired, under
// that key, needs none either.
func TestStorageJoinOwnAndPairedStoresNeedNoComparison(t *testing.T) {
	func(t *testing.T) {
		world := newStorageJoinTestWorld(t)
		// an entry after the designation, which this device verified in its own island
		world.net.admitDevice(world.net.owner, world.net.device("a later device", world.net.ownerMemberId), 0)
		designating := world.net.owner
		device := newStorageJoinTestDevice(t, world.net.networkId, designating)
		device.ownIsland(world.net)
		device.holders.serve(world.holder.sidecarId, world.store)
		device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))

		// a copy of the log short of what this device verified, the designation in it
		world.store.publishThrough(world.net, uint64(len(world.net.entries)-1))
		status := device.pass()
		if candidate := status.Candidate(world.holder.sidecarId); status.Joined != nil || candidate == nil || candidate.Verified ||
			!strings.Contains(candidate.Refused, "behind") {
			t.Fatalf("a short copy: %+v %+v", status, candidate)
		}
		world.store.publish(world.net)
		status = device.pass()
		if status.Joined == nil || status.Joined.ConfirmedBy != StorageJoinConfirmedOwn || status.Joined.HolderId != world.holder.sidecarId {
			t.Fatalf("its own island's store: %+v", status)
		}
	}(t)
	func(t *testing.T) {
		world := newStorageJoinTestWorld(t)
		// E's own island, whose owner device E is, admits the designating device paired under its key
		island := newStorageJoinTestNet(t, "joined network", "paired joiner")
		designating := world.net.owner
		designating.memberId = island.ownerMemberId
		island.admitDevice(island.owner, designating, configCapabilityPaired)
		joiner := island.owner
		// the store's device admits E fully: its bit-5 admission's replacement is held (QD-1570), so E is new there
		joinerThere := joiner
		joinerThere.memberId = world.net.ownerMemberId
		world.net.admitDevice(world.net.owner, joinerThere, 0)
		world.store.publish(world.net)

		device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
		device.islandHolds(island, nil, true, nil)
		device.holders.serve(world.holder.sidecarId, world.store)
		device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
		status := device.pass()
		if status.Joined == nil || status.Joined.ConfirmedBy != StorageJoinConfirmedPaired {
			t.Fatalf("a paired device's join: %+v", status)
		}
	}(t)
	func(t *testing.T) {
		world := newStorageJoinTestWorld(t)
		island := newStorageJoinTestNet(t, "joined network", "unpaired joiner")
		impostor := island.device("designating device", island.ownerMemberId)
		impostor.key = testConfigDeviceKey("another key")
		island.admitDevice(island.owner, impostor, configCapabilityPaired)
		joiner := island.owner
		joinerThere := joiner
		joinerThere.memberId = world.net.ownerMemberId
		world.net.admitDevice(world.net.owner, joinerThere, 0)
		world.store.publish(world.net)

		device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
		device.islandHolds(island, nil, true, nil)
		device.holders.serve(world.holder.sidecarId, world.store)
		device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
		if status := device.pass(); status.Joined != nil || status.Stage != StorageJoinCompare {
			t.Fatalf("a pairing under another key confirmed: %+v", status)
		}
	}(t)
}

// A plan that ends leaves the hosted store in use, and the network's store is again the one its log designates: at its
// holder, which can then move it home, and at a device that never joined it there, across a restart too. A hosted store
// of another log than the verified one names nobody.
func TestStorageJoinHolderOnceThePlanEnded(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	holderId := world.holder.sidecarId
	for name, device := range map[string]testConfigDevice{"the holder": world.holder, "another device": world.net.owner} {
		func() {
			defer nameTestCase(t, name)()
			joining := newStorageJoinTestDeviceWith(t, world.net.networkId, device, &QuotaLimits{Tier: "pro"})
			state := joining.ownIsland(world.net)
			joining.sidecar.RefreshCurrentStore()
			joining.sidecar.SetCurrentStoreGenesis(storageJoinTestGenesis(world.net))
			joining.limits = &QuotaLimits{Tier: storageTierCommunity}
			for _, running := range []*Sidecar{joining.sidecar, joining.restart()} {
				running.InstallAuthority(state)
				running.installStorageJoinHolder()
				running.setStorageLimits(joining.limits)
				if mode, holder, _ := running.storageModeAndHolder(); mode != StorageModeNetwork || holder == nil || *holder != holderId {
					t.Fatalf("after the plan the store is %s at %v", mode, holder)
				}
				if _, inUse := running.StorageStoreRefs(); inUse.Mode != StorageModeHosted {
					t.Fatalf("the plan's end moved the store in use to %+v", inUse)
				}
			}
			other := sha256.Sum256([]byte("another log's Genesis"))
			joining.sidecar.SetCurrentStoreGenesis(other[:])
			if mode, _, _ := joining.sidecar.storageModeAndHolder(); mode != StorageModeIsland {
				t.Fatalf("with another log in the hosted store the mode is %s", mode)
			}
		}()
	}
}

// The holder source: an island whose own log designates another device stays an island; one whose own log designates
// this device is the network store in place; Pro and Team never read it.
func TestStorageJoinHolderSourceAndTier(t *testing.T) {
	world := newStorageJoinTestWorld(t)

	// the designating device, whose island designates H: still its island
	designating := newStorageJoinTestDevice(t, world.net.networkId, world.net.owner)
	designating.ownIsland(world.net)
	designating.sidecar.installStorageJoinHolder()
	ownerId := world.net.owner.sidecarId
	if mode, holder, _ := designating.sidecar.storageModeAndHolder(); mode != StorageModeIsland || holder == nil || *holder != ownerId {
		t.Fatalf("the designating device: %s %v", mode, holder)
	}

	// the store indexer, whose own island's log designates it: the island is the network store in place
	holder := newStorageJoinTestDevice(t, world.net.networkId, world.holder)
	authority := holder.ownIsland(world.net)
	holderId := world.holder.sidecarId
	holder.sidecar.RefreshCurrentStore()
	heard := &storageCurrentTestHeard{}
	heard.listen(holder.sidecar)
	holder.pass()
	inUse := holder.inUse()
	if !storageCurrentTestIs(inUse, StorageModeNetwork, &holderId) {
		t.Fatalf("the designated device's InUse %+v", inUse)
	}
	if refs := heard.heard(); len(refs) != 1 || !storageCurrentTestIs(refs[0], StorageModeNetwork, &holderId) {
		t.Fatalf("heard %+v", refs)
	}
	if holder.listing.lists != 0 {
		t.Fatal("the store's holder listed")
	}
	// a retire of its designation ends the designation, never the holding
	world.net.mustPost(world.net.owner, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: world.net.header(), SidecarId: holderId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	})
	authority.setState(world.net.log.State())
	holder.pass()
	if inUse := holder.inUse(); !storageCurrentTestIs(inUse, StorageModeNetwork, &holderId) {
		t.Fatalf("after a retire the holder's InUse %+v", inUse)
	}

	// Pro and Team: hosted, nothing listed
	team := newStorageJoinTestDevice(t, world.net.networkId, world.net.device("team device", world.net.ownerMemberId))
	team.sidecar.setStorageLimits(&QuotaLimits{Tier: "team"})
	team.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
	if status := team.pass(); status.Lists != 0 || team.listing.lists != 0 || team.sidecar.StorageMode() != StorageModeHosted {
		t.Fatalf("a team device: %+v", status)
	}
	// with the tier not known, nothing is listed either
	unknown := newStorageJoinTestDevice(t, world.net.networkId, world.net.device("new device", world.net.ownerMemberId))
	unknown.sidecar.storage.stateLock.Lock()
	unknown.sidecar.storage.limits.limits = nil
	unknown.sidecar.storage.stateLock.Unlock()
	if status := unknown.pass(); status.Lists != 0 || unknown.listing.lists != 0 {
		t.Fatalf("an unknown tier listed: %+v", status)
	}
}

func TestStorageJoinSelectionDoesNotReadDeviceHistoryDuringFollow(t *testing.T) {
	net := newStorageJoinTestNet(t, "selection during config follow", "owner")
	device := newStorageJoinTestDeviceWith(t, net.networkId, net.owner, &QuotaLimits{Tier: "pro"})
	running := device.sidecar
	driveOnline(t, running, 1)
	original := running.RefreshCurrentStore()
	running.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})

	client := &ConfigClient{position: NewMonitorValue(uint64(0))}
	client.configLog.Store(net.log)
	authority := &storageJoinTestHistoryAuthority{ConfigAuthority: client.Authority()}
	remove := running.setAuthority(authority)
	defer remove()
	if _, err := running.Devices(); err != nil || authority.entryTimeReads == 0 {
		t.Fatalf("the fixture did not read device history: %v", err)
	}
	authority.entryTimeReads = 0

	// The projection reader re-evaluates Current while the config client holds this lock.
	client.followLock.Lock()
	current, inUse := running.StorageStoreRefs()
	client.followLock.Unlock()
	if authority.entryTimeReads != 0 {
		t.Fatal("route selection queried admission times under the config follow lock")
	}
	if !storageCurrentTestIs(current, StorageModeIsland, &net.owner.sidecarId) ||
		original.Mode != StorageModeHosted || !inUse.Equal(original) {
		t.Fatalf("during the downgrade, Current is %+v and InUse is %+v", current, inUse)
	}
}

type storageJoinTestHistoryAuthority struct {
	*ConfigAuthority
	entryTimeReads int
}

// Counts the lookups of an entry's time.
func (self *storageJoinTestHistoryAuthority) EntryTime(uint64) (time.Time, bool) {
	self.entryTimeReads++
	return time.Time{}, false
}

// A read stops at Storage.Device.JoinReadPageCount pages and at pages that do not run forward; a log that starts past
// its first entry verifies from its newest base.
func TestStorageJoinReadsBoundedPages(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	joiner := world.net.device("joining server", world.net.ownerMemberId)
	world.net.admitDevice(world.net.owner, joiner, 0)
	world.store.pageSize = 1
	world.store.publish(world.net)
	device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
	device.sidecar.settings.Storage = DefaultSidecarStorageSettings()
	device.sidecar.settings.Storage.Device.JoinReadPageCount = 2
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
	status := device.pass()
	if candidate := status.Candidate(world.holder.sidecarId); candidate == nil || candidate.Verified || candidate.Refused != "the log is longer than a join reads" {
		t.Fatalf("a long log: %+v", candidate)
	}
	device.sidecar.settings.Storage.Device.JoinReadPageCount = len(world.net.entries) + 1
	status = device.pass()
	if candidate := status.Candidate(world.holder.sidecarId); candidate == nil || !candidate.Verified {
		t.Fatalf("a log in pages: %+v", candidate)
	}
	device.sidecar.settings.Storage.Device.JoinReadPageByteCount = 64
	if candidate := device.pass().Candidate(world.holder.sidecarId); candidate == nil || candidate.Verified {
		t.Fatalf("a projection page over the wire bound verified: %+v", candidate)
	}

	// pages that do not run forward
	base := world.net.baseHeader(world.net.entries[0])
	projection := &ConfigProjection{
		SignedGenesis: world.net.signedGenesis, Entries: world.net.entries[:1], More: true,
		Rows: [][]byte{world.net.source.rows[[sha256.Size]byte(base.GetRowsSha256())]},
	}
	limits := DefaultSidecarStorageSettings().Device
	entry := storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net))
	stuck := &storageJoinTestStuckReader{page: projection}
	if _, err := storageJoinVerifyTestProjection(t, context.Background(), world.net.networkId, entry, stuck, limits); err == nil ||
		!strings.Contains(err.Error(), "do not run forward") {
		t.Fatalf("a stuck log: %v", err)
	}
	empty := &storageJoinTestStuckReader{page: &ConfigProjection{SignedGenesis: world.net.signedGenesis, More: true}}
	if _, err := storageJoinVerifyTestProjection(t, context.Background(), world.net.networkId, entry, empty, limits); err == nil ||
		!strings.Contains(err.Error(), "empty page") {
		t.Fatalf("an empty page with more: %v", err)
	}

	other := newStorageJoinTestNet(t, "another network", "designating device")
	otherEntry := storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(other))
	otherReader := &storageJoinTestStuckReader{page: &ConfigProjection{SignedGenesis: other.signedGenesis, Entries: other.entries}}
	if _, err := storageJoinVerifyTestProjection(t, context.Background(), world.net.networkId, otherEntry, otherReader, limits); err == nil ||
		!strings.Contains(err.Error(), "another network") {
		t.Fatalf("another network's store: %v", err)
	}
	if _, err := storageJoinVerifyTestProjection(t, context.Background(), world.net.networkId, entry, &storageJoinTestStuckReader{page: &ConfigProjection{}}, limits); err == nil {
		t.Fatal("no Genesis verified")
	}
}

func TestStorageJoinVerifiesRetainedPrefixAndFinalPin(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	log := world.net
	log.admitDevice(log.owner, log.device("admitted in retained tail", log.ownerMemberId), 0)
	if verdict := log.fold(log.owner, 3, 2); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	log.admitDevice(log.owner, log.device("admitted after retained base", log.ownerMemberId), 0)
	entry := storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(log))
	reader := &storageJoinTestPagedReader{net: log, start: 4}
	limits := DefaultSidecarStorageSettings().Device
	verified, err := storageJoinVerifyTestProjection(t, t.Context(), log.networkId, entry, reader, limits)
	if err != nil || verified == nil || !proto.Equal(verified.state.Pin(), log.log.Pin()) {
		t.Fatalf("a retained log spanning pages did not verify: %v, %v", verified, err)
	}
	reader.wrongTip = true
	if verified, err := storageJoinVerifyTestProjection(t, t.Context(), log.networkId, entry, reader, limits); verified != nil || err == nil ||
		!strings.Contains(err.Error(), "reported tip") {
		t.Fatalf("a page claiming another final tip verified: %v, %v", verified, err)
	}
}

// A device that follows no log yet judges the store it would join as every follower does (§16.6): the dial a member
// approved is in force in the state it verified.
func TestStorageJoinHoldsAnApprovedGrant(t *testing.T) {
	net := newTestSpendNet(t)
	activate := net.approvedDial("join spend rule")
	if verdict := net.push(net.makeEntry(bridge.AuthEntryKindStatement, activate)); !verdict.Accepted() {
		t.Fatalf("the log refuses the approved grant: %v", verdict.Refusal)
	}
	holder := net.device("join spend holder", net.ownerMemberId)
	net.admitDevice(net.owner, holder, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(holder))
	device := newStorageJoinTestDevice(t, net.networkId, net.phone)
	device.sidecar.configFollower.Store((*SidecarConfigFollower)(nil))
	device.holders.serve(holder.sidecarId, newStorageJoinTestStore(net.testConfigNet))
	settings := DefaultSidecarStorageSettings()
	entry := storageJoinTestEntry(holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(net.testConfigNet))
	verified, err := device.sidecar.storageJoinRead(t.Context(), net.networkId, entry, settings, settings.Device)
	if err != nil {
		t.Fatal(err)
	}
	acl, err := verified.state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	if !net.dials(acl) {
		t.Fatal("the store's log as the join read it does not hold the approved grant")
	}
}

func storageJoinVerifyTestProjection(t *testing.T, ctx context.Context, networkId Id, entry *SocketListenerInfo,
	reader ConfigProjectionReader, limits *SidecarStorageDeviceSettings) (*storageJoinVerified, error) {
	t.Helper()
	store := newEvsTestStore(t)
	verified, err := storageJoinVerify(ctx, testConfigLogSettings(), networkId, entry, store,
		func(ctx context.Context, after uint64) (*ConfigProjectionBlobPage, error) {
			projection, err := reader.ReadConfigProjection(ctx, after)
			if err != nil || projection == nil {
				return nil, err
			}
			var body bytes.Buffer
			if err := writeConfigLogProjection(&body, projection); err != nil {
				return nil, err
			}
			return decodeLocalConfigProjectionBlobs(&body, store, limits.JoinReadPageByteCount, false)
		}, nil, limits, nil)
	if count := blobTestChunkFiles(t, store); count != 0 {
		t.Fatalf("the join left %d scratch chunks", count)
	}
	return verified, err
}

type storageJoinTestPagedReader struct {
	net      *testConfigNet
	start    uint64
	wrongTip bool
}

func (self *storageJoinTestPagedReader) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	position := after + 1
	if after == 0 {
		position = max(position, self.start)
	}
	body := self.net.entries[position-1]
	more := position < uint64(len(self.net.entries))
	page := &ConfigProjection{Entries: [][]byte{body}, Tip: self.net.statesAt[position].Pin(), More: more}
	if after == 0 {
		page.SignedGenesis = self.net.signedGenesis
	}
	entry := &bridge.AuthEntry{}
	if err := proto.Unmarshal(body, entry); err != nil {
		return nil, err
	}
	if entry.GetKind() == bridge.AuthEntryKindBase {
		_, header, err := configParseBase(entry)
		if err != nil {
			return nil, err
		}
		page.Rows = append(page.Rows, self.net.source.rows[[sha256.Size]byte(header.GetRowsSha256())])
	}
	if !more && self.wrongTip {
		page.Tip = &bridge.AuthPin{Version: page.Tip.GetVersion(), Chain: make([]byte, sha256.Size)}
	}
	return page, nil
}

// A reader that answers one page whatever is asked.
type storageJoinTestStuckReader struct {
	page *ConfigProjection
}

func (self *storageJoinTestStuckReader) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	return self.page, nil
}

// The status stage and WaitStoreJoin: a wait ends once its condition holds, or with its context.
func TestStorageJoinWaitEndsOnChange(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	joiner := world.net.device("waiting device", world.net.ownerMemberId)
	device := newStorageJoinTestDevice(t, world.net.networkId, joiner)
	device.holders.serve(world.holder.sidecarId, world.store)
	device.listing.set(storageJoinTestEntry(world.holder, SocketStoreAppModeNetwork, storageJoinTestGenesis(world.net)))
	if status := device.sidecar.StoreJoinStatus(); status.Stage != StorageJoinIdle || status.Lists != 0 {
		t.Fatalf("before a list: %+v", status)
	}
	done := make(chan *StorageJoinStatus, 1)
	go func() {
		status, _ := device.sidecar.WaitStoreJoin(context.Background(), func(status *StorageJoinStatus) bool {
			return status.Stage == StorageJoinCompare
		})
		done <- status
	}()
	device.pass()
	if status := <-done; status.Stage != StorageJoinCompare {
		t.Fatalf("waited for %+v", status)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := device.sidecar.WaitStoreJoin(ctx, func(*StorageJoinStatus) bool { return false }); !errors.Is(err, context.Canceled) {
		t.Fatalf("an ended wait: %v", err)
	}
}

// The store indexer's own network designation goes only with the store's move: `ur indexer rm` refuses it on Community
// and with the tier not known, and leaves it to the act on Pro and Team, whose readers ignore store.
func TestStorageJoinStoreIndexerRetireRefused(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	holder := newStorageJoinTestDevice(t, world.net.networkId, world.holder)
	holder.ownIsland(world.net)
	err := holder.sidecar.RetireIndexerScope(context.Background(), protocol.IndexerScope_INDEXER_SCOPE_NETWORK, SidecarActConfirmed, nil)
	if !errors.Is(err, ErrIndexerStoreRefused) || !strings.Contains(err.Error(), indexerStoreRefusedRetire) {
		t.Fatalf("the store indexer's retire: %v", err)
	}
	holder.sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
	err = holder.sidecar.RetireIndexerScope(context.Background(), protocol.IndexerScope_INDEXER_SCOPE_NETWORK, SidecarActConfirmed, nil)
	if errors.Is(err, ErrIndexerStoreRefused) {
		t.Fatalf("a pro network's retire: %v", err)
	}
	if id, ok := holder.sidecar.StoreIndexer(); ok {
		t.Fatalf("a pro network names a store indexer %v", id)
	}
	holder.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
	if id, ok := holder.sidecar.StoreIndexer(); !ok || id != world.holder.sidecarId {
		t.Fatalf("the store indexer %v, %v", id, ok)
	}
}

// While this device's clients change over to another store, the storage's status and the join's each tell the change, with
// the page about bringing files along among the status's sources: neither asks for the other without end.
func TestStorageStatusesTellAChangeOfStoresWithThePage(t *testing.T) {
	world := newStorageJoinTestWorld(t)
	device := newStorageJoinTestDevice(t, world.net.networkId, world.net.device("joiner", world.net.ownerMemberId))
	device.sidecar.installStorageBring()
	for _, switching := range []bool{true, false} {
		device.sidecar.storageJoin().rebinding.Store(switching)
		if state := device.sidecar.StorageStatus(); state.Switching != switching {
			t.Fatalf("the storage changes over %t: %+v", switching, state)
		}
		if status := device.sidecar.StoreJoinStatus(); status.Switching != switching {
			t.Fatalf("the join changes over %t: %+v", switching, status)
		}
	}
}

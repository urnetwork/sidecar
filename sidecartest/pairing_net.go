//go:build !sidecar_http && !sidecar_page && !ios_extension

// PairingNet: Community islands of one network, for island pairing at T2 (STORAGE-814 T50; §7.9's pair, unpair and
// retire rows; §11.13.1's pair row; FS-148). Each island is one device holding its own store:
//
//	real      the Sidecar's pairing engine and its route's handler and JSON (sidecar.IslandPairingHarness), mounted
//	          with StorageRoutePairing on a real storage service over a FakeFs, whose own classifier judges every
//	          caller at the island's verified log state; the island's log, which takes its Genesis, base 1 and each
//	          SidecarAdmit{bit 5} and SidecarRevoke{unpaired} the island's device signs as its Owner's device and
//	          posts in process, through the island's store handle; the pairing number, from the keys each side holds
//	stood in  the evs/store stream between two islands: StorageService.Transport as the calling device, the in-process
//	          stream stack with the peer the dialer names in place of sockets and the Hello that verifies its key; a
//	          relay that substitutes a key is Substitute; the listeners list is the net's own table of the islands
//	          that asked to be listed; api's tagged word is SetTagged; Pro, Team and a network store are SetRefusal
//	          and SetRetired; the reach answer's routes and sockets, which the island's policy decides on a Sidecar,
//	          are SetReach; the island's evs and gkm engines are inert
//
// A pairing in flight lives in the engine's memory alone, so Restart, a kill of the island's process, drops it and
// leaves the island's log as it was. Every wait is the harness's change signal or the net's clock: nothing sleeps.

package sidecartest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What a PairingNet runs on.
type PairingNetArgs struct {
	// The clock every island's engine, service and statements share. Required.
	Clock *FakeClock
	// The disk of each island's store; nil is a FakeFs of its own for each.
	NewFs func() sidecar.StorageFs
	// The pairing settings; nil for the defaults.
	Settings *sidecar.SidecarStoragePairingSettings
	// The network's id, so a world that runs the network's other parts beside its islands lines them up; zero makes
	// one.
	NetworkId sidecar.Id
}

// Community islands of one network and one person. See the file's comment.
type PairingNet struct {
	ctx       context.Context
	args      *PairingNetArgs
	networkId sidecar.Id
	memberId  sidecar.Id

	stateLock sync.Mutex
	islands   []*PairingIsland
	// the key a relay puts in place of each end's on the streams between two islands, by the pair's ids in order
	substituted map[[2]sidecar.Id][]byte
}

// One device and the island it holds.
type PairingIsland struct {
	net       *PairingNet
	name      string
	sidecarId sidecar.Id
	clientId  sidecar.Id
	world     *ConfigLogSuiteWorld
	service   *sidecar.StorageService
	handle    *sidecar.StorageStoreHandle
	genesis   []byte
	states    *pairingIslandStates

	// The current engine's waits, guarded by the shared clock's lock.
	retryClock *pairingRetryClock

	// one statement signed and posted at a time: the world signs at the tip it last saw
	logLock sync.Mutex

	stateLock sync.Mutex
	harness   *sidecar.IslandPairingHarness
	listed    bool
	offline   bool
	refusal   error
	retired   bool
	tagged    map[sidecar.Id]bool
	taggedErr error
	reach     map[sidecar.Id]*sidecar.PairReach
	heldCount int
	fileCount int
	unpairs   map[string]map[sidecar.Id][]byte
}

// The island's store's verified state as its classifier reads it: the newest the island's log gave.
type pairingIslandStates struct {
	stateLock sync.Mutex
	snapshot  *sidecar.AclGateSnapshot
}

func (self *pairingIslandStates) State(networkId sidecar.Id) (*sidecar.AclGateSnapshot, sidecar.AclGateStatus) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.snapshot == nil || self.snapshot.Config.NetworkId() != networkId {
		return nil, sidecar.AclGateUnknown
	}
	return self.snapshot, sidecar.AclGateLoaded
}

func (self *pairingIslandStates) Changed(networkId sidecar.Id) {}

func (self *pairingIslandStates) current() *sidecar.AclGateSnapshot {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.snapshot
}

// An engine that serves nothing: an island's evs and gkm are not pairing's.
type pairingInertEngine struct{}

func (pairingInertEngine) Ready() bool { return true }
func (pairingInertEngine) Drain()      {}
func (pairingInertEngine) Close()      {}
func (pairingInertEngine) Handler() http.Handler {
	return http.NotFoundHandler()
}

// The OS clock an island's service reads: the net's fake clock, its wall known.
type pairingOsClock struct {
	clock *FakeClock
}

func (self pairingOsClock) Read() sidecar.StorageOsClockReading {
	now := self.clock.Now()
	return sidecar.StorageOsClockReading{WallKnown: true, Wall: now, Monotonic: now.Sub(DefaultClockStart())}
}

// A network with no island yet. Its islands' services close when ctx ends, or at Close.
func NewPairingNet(ctx context.Context, args *PairingNetArgs) (*PairingNet, error) {
	if args == nil || args.Clock == nil {
		return nil, errors.New("a pairing net needs its clock")
	}
	networkId := args.NetworkId
	if networkId == (sidecar.Id{}) {
		networkId = sidecar.NewId()
	}
	return &PairingNet{
		ctx: ctx, args: args, networkId: networkId, memberId: sidecar.NewId(), substituted: map[[2]sidecar.Id][]byte{},
	}, nil
}

// The network's id.
func (self *PairingNet) NetworkId() sidecar.Id {
	return self.networkId
}

// Moves the net's clock, and each island's statement clock with it, so a statement signed after the move is not
// read as signed in the past.
func (self *PairingNet) Advance(timeout time.Duration) {
	self.args.Clock.Advance(timeout)
	for _, island := range self.islandsNow() {
		island.world.Clock().AdvanceTo(self.args.Clock.Now())
	}
}

// Only the hand-off loop calls After on an island's pairing engine. Its window
// uses AfterFunc and the store runs its own timers on the underlying clock.
type pairingRetryClock struct {
	*FakeClock
	retry *clockTimer
}

// Register the actual wait and its owner together before waking the schedule.
func (self *pairingRetryClock) After(timeout time.Duration) <-chan time.Time {
	if timeout <= 0 {
		return self.FakeClock.After(timeout)
	}
	fired := make(chan time.Time, 1)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.retry = self.addTimerWithLock(self.now.Add(timeout), func(at time.Time) {
		fired <- at
	})
	return fired
}

// A restarted engine cannot inherit a wait left on the clock by its predecessor.
func (self *PairingIsland) newHarness() *sidecar.IslandPairingHarness {
	clock := &pairingRetryClock{FakeClock: self.net.args.Clock}
	harness := sidecar.NewIslandPairingHarness(clock, self.net.args.Settings, &pairingIslandHost{island: self})
	clock.stateLock.Lock()
	defer clock.stateLock.Unlock()
	self.retryClock = clock
	return harness
}

// Wait until a hand-off parks before returning its peer to the network.
func (self *PairingNet) AwaitTimer(ctx context.Context, timeout time.Duration) error {
	return self.awaitRetries(ctx, timeout, 1)
}

// Count distinct islands at the retry barrier. A disk sample armed earlier
// can share the deadline even when its interval differs from every retry.
func (self *PairingNet) awaitRetries(ctx context.Context, timeout time.Duration, count int) error {
	islands := self.islandsNow()
	clock := self.args.Clock
	return clock.awaitTimers(ctx, func(timers []*clockTimer) bool {
		due := clock.now.Add(timeout)
		found := 0
		for _, island := range islands {
			retry := island.retryClock.retry
			if retry != nil && retry.at.Equal(due) && slices.Contains(timers, retry) {
				found++
			}
		}
		return count <= found
	})
}

// Wait for any timers at the deadline, including mail loops sharing the net's clock.
func (self *PairingNet) AwaitTimers(ctx context.Context, timeout time.Duration, count int) error {
	for {
		pending, added := self.args.Clock.WatchTimers()
		due := self.args.Clock.Now().Add(timeout)
		found := 0
		for _, at := range pending {
			if at.Equal(due) {
				found += 1
			}
		}
		if count <= found {
			return nil
		}
		select {
		case <-added:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (self *PairingNet) islandsNow() []*PairingIsland {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.islands)
}

func (self *PairingNet) island(sidecarId sidecar.Id) *PairingIsland {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, island := range self.islands {
		if island.sidecarId == sidecarId {
			return island
		}
	}
	return nil
}

func pairingNetPairKey(a sidecar.Id, b sidecar.Id) [2]sidecar.Id {
	if 0 < a.Cmp(b) {
		a, b = b, a
	}
	return [2]sidecar.Id{a, b}
}

// Puts a relay on the streams between a and b: each end's Hello verifies key in place of the other's own, as a
// modified sockets service that terminates both ends would have it. nil takes the relay away.
func (self *PairingNet) Substitute(a *PairingIsland, b *PairingIsland, key []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if key == nil {
		delete(self.substituted, pairingNetPairKey(a.sidecarId, b.sidecarId))
		return
	}
	self.substituted[pairingNetPairKey(a.sidecarId, b.sidecarId)] = bytes.Clone(key)
}

// The key one end verifies for other: other's own, or the relay's.
func (self *PairingNet) verifiedKey(one *PairingIsland, other *PairingIsland) []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if key := self.substituted[pairingNetPairKey(one.sidecarId, other.sidecarId)]; key != nil {
		return bytes.Clone(key)
	}
	return other.IdentityPublicKey()
}

// Ends every island's pairing and closes its service.
func (self *PairingNet) Close() {
	for _, island := range self.islandsNow() {
		island.Pairing().Close()
		_ = island.service.Close()
	}
}

// A new device of the network and the island it holds: its store opened, its Genesis and base 1 posted to its own
// log, and its pairing route mounted, with pairing closed.
func (self *PairingNet) Island(name string) (*PairingIsland, error) {
	island := &PairingIsland{
		net: self, name: name, sidecarId: sidecar.NewId(), clientId: sidecar.NewId(), states: &pairingIslandStates{},
		tagged: map[sidecar.Id]bool{}, reach: map[sidecar.Id]*sidecar.PairReach{},
		unpairs: map[string]map[sidecar.Id][]byte{},
	}
	fs := sidecar.StorageFs(NewFakeFs(nil, nil))
	if self.args.NewFs != nil {
		fs = self.args.NewFs()
	}
	service, err := sidecar.OpenStorageService(&sidecar.StorageServiceArgs{
		NetworkId: self.networkId,
		Fs:        fs,
		Engines: func(host *sidecar.ServiceHost) (sidecar.HttpEngine, sidecar.HttpEngine, error) {
			return pairingInertEngine{}, pairingInertEngine{}, nil
		},
		Clock:   self.args.Clock,
		OsClock: pairingOsClock{clock: self.args.Clock},
		States:  island.states,
	})
	if err != nil {
		return nil, fmt.Errorf("%s's store: %w", name, err)
	}
	context.AfterFunc(self.ctx, func() { _ = service.Close() })
	island.service = service
	holderId := island.sidecarId
	island.handle = sidecar.NewStorageInProcessStoreHandle(
		sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, HolderId: &holderId, Name: name}, service,
		&sidecar.StoragePeer{NetworkId: self.networkId, ClientId: island.clientId, SidecarId: island.sidecarId, InProcess: true})
	cluster, err := NewFakeBlobs(self.args.Clock, nil, nil, nil).FirstCluster()
	if err != nil {
		return nil, err
	}
	island.world = NewConfigLogSuiteWorldFor(self.ctx, cluster, self.networkId, self.memberId, island.sidecarId)
	island.world.Clock().AdvanceTo(self.args.Clock.Now())
	// the island's first use: its own Genesis and base 1, to its own log
	logClient, err := island.handle.LogClient()
	if err != nil {
		return nil, err
	}
	header, rows, genesis, pushes := island.world.BaseOne()
	pin, err := logClient.PostConfigProjection(self.ctx, &sidecar.ConfigBasePublish{SignedHeader: header, Rows: rows, Genesis: genesis, ConfigPushes: pushes})
	if err != nil {
		return nil, fmt.Errorf("%s's first use: %w", name, err)
	}
	island.world.SetTip(pin)
	island.genesis = genesis
	if err := island.refresh(); err != nil {
		return nil, err
	}
	island.harness = island.newHarness()
	// mounted once: a restarted island's route is its new engine's
	if err := service.Mount(sidecar.StorageStorePairRoute, sidecar.StorageRoutePairing, http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		island.Pairing().Handler().ServeHTTP(w, request)
	})); err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	self.islands = append(self.islands, island)
	self.stateLock.Unlock()
	return island, nil
}

// Takes the island's log's newest verified state as its store's, which its classifier and its pairing read.
func (self *PairingIsland) refresh() error {
	state, err := self.service.ConfigSequencer().State(self.net.ctx, self.net.networkId)
	if err != nil {
		return err
	}
	if state == nil {
		return fmt.Errorf("%s's log holds no state", self.name)
	}
	acl, err := state.Acl()
	if err != nil {
		return err
	}
	self.states.stateLock.Lock()
	defer self.states.stateLock.Unlock()
	self.states.snapshot = &sidecar.AclGateSnapshot{Pin: state.Pin(), Config: state, Acl: acl}
	return nil
}

// Posts a statement of the island's Owner's device to the island's own log, in process: signed, or where that is nil
// the one sign answers, signed at the log's tip under the log's lock. Answers the statement's Signed bytes.
func (self *PairingIsland) post(ctx context.Context, signed []byte, sign func() []byte) ([]byte, error) {
	self.logLock.Lock()
	defer self.logLock.Unlock()
	logClient, err := self.handle.LogClient()
	if err != nil {
		return nil, err
	}
	if signed == nil {
		signed = sign()
	}
	pin, err := logClient.PostConfigDelta(ctx, signed)
	if err != nil {
		return signed, err
	}
	self.world.SetTip(pin)
	return signed, self.refresh()
}

// The island's device's name in the net.
func (self *PairingIsland) Name() string {
	return self.name
}

// The island's device's sidecar.
func (self *PairingIsland) SidecarId() sidecar.Id {
	return self.sidecarId
}

// The island's device's client, which api's tagged word is asked of.
func (self *PairingIsland) ClientId() sidecar.Id {
	return self.clientId
}

// The island's device's identity key, its island's Genesis's owner key.
func (self *PairingIsland) IdentityPublicKey() []byte {
	return self.world.OwnerIdentityPublicKey()
}

// The island's store.
func (self *PairingIsland) Service() *sidecar.StorageService {
	return self.service
}

// The island's pairing: the person's acts on its device, and its listings.
func (self *PairingIsland) Pairing() *sidecar.IslandPairingHarness {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.harness
}

// Kills the island's process and starts it again: every pairing in flight, its open window and each admission
// signed and not yet filed are gone, and its store and log stand as they were.
func (self *PairingIsland) Restart() error {
	self.stateLock.Lock()
	stopped := self.harness
	self.listed = false
	self.harness = self.newHarness()
	started := self.harness
	self.stateLock.Unlock()
	stopped.Close()
	// as storage reconciliation restores the listing and resumes pending hand-offs
	return started.SyncListen()
}

// api's word on a client, as this island's ask reads it.
func (self *PairingIsland) SetTagged(clientId sidecar.Id, tagged bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.tagged[clientId] = tagged
}

// api does not answer this island's ask, where err is not nil.
func (self *PairingIsland) SetTaggedError(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.taggedErr = err
}

// The device is on Pro or Team, where err is sidecar.ErrIslandPairingRefused: every pairing call and form is refused.
// nil puts it back on its Community island.
func (self *PairingIsland) SetRefusal(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refusal = err
}

// A network store stands, its designation having retired the island's pairings.
func (self *PairingIsland) SetRetired(retired bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.retired = retired
}

// Takes the device off the network: it is listed still, as a stale listing is, and no stream to it opens.
func (self *PairingIsland) SetOffline(offline bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.offline = offline
}

// Whether the device is off the network (SetOffline): no stream to or from it opens.
func (self *PairingIsland) Offline() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.offline
}

// The island's standing bit-5 admissions, less the peers its pairing engine refuses at once: what Sidecar.PairedPeers
// answers on a Sidecar holding this island.
func (self *PairingIsland) PairedPeers() []sidecar.PairedPeer {
	pairing := self.Pairing()
	return slices.DeleteFunc((&pairingIslandHost{island: self}).Paired(), func(peer sidecar.PairedPeer) bool {
		return pairing.PeerRefused(peer.SidecarId)
	})
}

// What the island's policy lets peerId use of this device: the routes and sockets of its reach answer.
func (self *PairingIsland) SetReach(peerId sidecar.Id, routes []string, sockets []*sidecar.PairReachSocket) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.reach[peerId] = &sidecar.PairReach{Routes: slices.Clone(routes), Sockets: slices.Clone(sockets)}
}

// Whether the island asked to be on the listeners list.
func (self *PairingIsland) Listed() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.listed
}

// How many admissions the island's device signed and held, and how many of them it filed.
func (self *PairingIsland) Counts() (heldCount int, fileCount int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.heldCount, self.fileCount
}

// What the island's log holds of peerId: the identity key hash in its row, zero for no row, whether the row is a
// standing bit-5 admission, and whether it is revoked.
func (self *PairingIsland) Admission(peerId sidecar.Id) (identityKeySha256 [bridge.SigningKeyHashSize]byte, standing bool, revoked bool) {
	snapshot := self.states.current()
	if snapshot == nil {
		return
	}
	row := snapshot.Config.SidecarRow(peerId)
	if row == nil {
		return
	}
	if keySha256 := row.GetIdentityKeySha256(); len(keySha256) == bridge.SigningKeyHashSize {
		identityKeySha256 = [bridge.SigningKeyHashSize]byte(keySha256)
	}
	switch {
	case row.GetRevokedAt() != 0:
		revoked = true
	case row.GetCapabilities()&uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED) != 0:
		standing = true
	}
	return identityKeySha256, standing, revoked
}

// The island's log's position.
func (self *PairingIsland) LogPosition() uint64 {
	snapshot := self.states.current()
	if snapshot == nil {
		return 0
	}
	return snapshot.Pin.GetVersion()
}

// A stream from this island's device to to's store, as its evs/store dial would carry it: the caller to's store sees
// is this device, under the key the stream's Hello verified. Its caller closes its idle connections.
func (self *PairingIsland) StreamTo(to *PairingIsland) *http.Transport {
	// api's word on the caller's client, which to's stream server asks before its store judges the caller
	to.stateLock.Lock()
	tagged := to.tagged[self.clientId]
	to.stateLock.Unlock()
	transport, _ := to.service.Transport(&sidecar.StoragePeer{
		NetworkId: self.net.networkId, ClientId: self.clientId, SidecarId: self.sidecarId,
		IdentityPublicKey: self.net.verifiedKey(to, self), Tagged: tagged,
	}).(*http.Transport)
	return transport
}

// This device's derived overlay address, its first derivation (§17.4's Community addresses).
func (self *PairingIsland) DerivedAddress() (string, error) {
	hostBits, err := sidecar.CommunityBridgeAddress(self.net.networkId, self.sidecarId, 0)
	if err != nil {
		return "", err
	}
	ipv4 := sidecar.CommunityBridgeBlock(self.net.networkId).GetAddress() | hostBits
	return netip.AddrFrom4([4]byte{byte(ipv4 >> 24), byte(ipv4 >> 16), byte(ipv4 >> 8), byte(ipv4)}).String(), nil
}

// The island as the Sidecar's pairing engine reaches it (sidecar.IslandPairingHost).
type pairingIslandHost struct {
	island *PairingIsland
}

var _ sidecar.IslandPairingHost = (*pairingIslandHost)(nil)

func (self *pairingIslandHost) Identity() (sidecar.Id, sidecar.Id, []byte) {
	return self.island.net.networkId, self.island.sidecarId, self.island.IdentityPublicKey()
}

func (self *pairingIslandHost) Allowed() error {
	self.island.stateLock.Lock()
	defer self.island.stateLock.Unlock()
	if self.island.refusal != nil {
		return self.island.refusal
	}
	if self.island.retired {
		return fmt.Errorf("%w: a network store retires the pairings", sidecar.ErrIslandPairingRefused)
	}
	return nil
}

func (self *pairingIslandHost) Retired() bool {
	self.island.stateLock.Lock()
	defer self.island.stateLock.Unlock()
	return self.island.retired
}

func (self *pairingIslandHost) Admission(peerId sidecar.Id) ([bridge.SigningKeyHashSize]byte, bool, bool) {
	return self.island.Admission(peerId)
}

// The pairing harness reads the same verified log as the stream classifier.
func (self *pairingIslandHost) PairingConfig() *sidecar.ConfigState {
	snapshot := self.island.states.current()
	if snapshot == nil {
		return nil
	}
	return snapshot.Config
}

func (self *pairingIslandHost) Paired() []sidecar.PairedPeer {
	peers := []sidecar.PairedPeer{}
	snapshot := self.island.states.current()
	if snapshot == nil {
		return peers
	}
	for _, sidecarId := range snapshot.Config.SidecarIds() {
		if keySha256, standing, _ := self.island.Admission(sidecarId); standing {
			peers = append(peers, sidecar.PairedPeer{SidecarId: sidecarId, IdentityKeySha256: keySha256})
		}
	}
	return peers
}

func (self *pairingIslandHost) HoldAdmit(ctx context.Context, peerId sidecar.Id, peerKey []byte) (func(ctx context.Context) error, error) {
	island := self.island
	island.logLock.Lock()
	signed := island.world.SignAsOwner(bridge.SignedType_SIGNED_SIDECAR_ADMIT, &protocol.SidecarAdmit{
		Header:            island.world.Header(),
		NetworkId:         island.net.networkId.Bytes(),
		SidecarId:         peerId.Bytes(),
		IdentityPublicKey: bytes.Clone(peerKey),
		IdentityAlg:       "mldsa65-ed25519",
		MemberId:          island.world.OwnerMemberId().Bytes(),
		Capabilities:      uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED),
	})
	island.logLock.Unlock()
	island.stateLock.Lock()
	island.heldCount += 1
	island.stateLock.Unlock()
	return func(ctx context.Context) error {
		island.stateLock.Lock()
		island.fileCount += 1
		island.stateLock.Unlock()
		_, err := island.post(ctx, signed, nil)
		return err
	}, nil
}

func (self *pairingIslandHost) SignUnpair(peerId sidecar.Id) []byte {
	island := self.island
	island.logLock.Lock()
	defer island.logLock.Unlock()
	return island.world.SignAsOwner(bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: island.world.Header(), SidecarId: peerId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED,
	})
}

func (self *pairingIslandHost) ApplyUnpair(ctx context.Context, peerId sidecar.Id, signed []byte) error {
	_, err := self.island.post(ctx, signed, nil)
	return err
}

func (self *pairingIslandHost) KeepUnpair(prefix string, peerId sidecar.Id, record []byte) error {
	island := self.island
	island.stateLock.Lock()
	defer island.stateLock.Unlock()
	if island.unpairs[prefix] == nil {
		island.unpairs[prefix] = map[sidecar.Id][]byte{}
	}
	island.unpairs[prefix][peerId] = bytes.Clone(record)
	return nil
}

func (self *pairingIslandHost) DropUnpair(prefix string, peerId sidecar.Id) error {
	island := self.island
	island.stateLock.Lock()
	defer island.stateLock.Unlock()
	delete(island.unpairs[prefix], peerId)
	return nil
}

func (self *pairingIslandHost) LoadUnpairs(prefix string) (map[sidecar.Id][]byte, error) {
	island := self.island
	island.stateLock.Lock()
	defer island.stateLock.Unlock()
	records := make(map[sidecar.Id][]byte, len(island.unpairs[prefix]))
	for peerId, signed := range island.unpairs[prefix] {
		records[peerId] = bytes.Clone(signed)
	}
	return records, nil
}

func (self *pairingIslandHost) Tagged(ctx context.Context, clientId sidecar.Id) (bool, error) {
	self.island.stateLock.Lock()
	defer self.island.stateLock.Unlock()
	return self.island.tagged[clientId], self.island.taggedErr
}

func (self *pairingIslandHost) Listen(wanted bool) error {
	self.island.stateLock.Lock()
	defer self.island.stateLock.Unlock()
	self.island.listed = wanted
	return nil
}

func (self *pairingIslandHost) Candidates(ctx context.Context) ([]*sidecar.IslandPairingCandidate, error) {
	candidates := []*sidecar.IslandPairingCandidate{}
	for _, island := range self.island.net.islandsNow() {
		if !island.Listed() {
			continue
		}
		digest := sha256.Sum256(island.genesis)
		candidates = append(candidates, &sidecar.IslandPairingCandidate{
			SidecarId: island.sidecarId, DeviceName: island.name, ClientId: island.clientId, StoreGenesis: digest[:],
		})
	}
	return candidates, nil
}

func (self *pairingIslandHost) Dial(ctx context.Context, candidate *sidecar.IslandPairingCandidate) (http.RoundTripper, sidecar.Id, []byte, error) {
	peer := self.island.net.island(candidate.SidecarId)
	if peer == nil {
		return nil, sidecar.Id{}, nil, errors.New("no such island")
	}
	peer.stateLock.Lock()
	offline := peer.offline
	peer.stateLock.Unlock()
	self.island.stateLock.Lock()
	offline = offline || self.island.offline
	self.island.stateLock.Unlock()
	if offline {
		return nil, sidecar.Id{}, nil, errors.New("the stream did not open")
	}
	if digest := sha256.Sum256(peer.genesis); !bytes.Equal(digest[:], candidate.StoreGenesis) {
		return nil, sidecar.Id{}, nil, errors.New("the listener's claim does not cover the store the listing named")
	}
	return self.island.StreamTo(peer), peer.clientId, self.island.net.verifiedKey(self.island, peer), nil
}

func (self *pairingIslandHost) Reach(peerId sidecar.Id) (*sidecar.PairReach, error) {
	address, err := self.island.DerivedAddress()
	if err != nil {
		return nil, err
	}
	reach := &sidecar.PairReach{Address: address, Derivation: 0, Routes: []string{}, Sockets: []*sidecar.PairReachSocket{}}
	self.island.stateLock.Lock()
	defer self.island.stateLock.Unlock()
	if allowed := self.island.reach[peerId]; allowed != nil {
		reach.Routes = append(reach.Routes, allowed.Routes...)
		reach.Sockets = append(reach.Sockets, allowed.Sockets...)
	}
	return reach, nil
}

//go:build !ios_extension

// Island pairing's state machine on a fake clock (STORAGE-814 T50; §7.9's pair, unpair and retire rows; D-TEAM-41,
// D-TEAM-42, D-CORE-27): two engines wired back to back, each island's config, held admissions, api's tagged word and
// kept records scripted, the peer's key the one its "stream" verified. An unconfirmed offer admits nothing; a
// mismatch cancels both; a substituted key gives different numbers; the window's close and a kill before filing leave
// no admission; a tagged client, Pro and a network store are refused; unpair hands its revocation off, retrying, and
// the receiver refuses the peer at once, a restart included. The Sidecar's own halves, the held act and the unpaired
// revocation, run on a real Sidecar with a scripted log post.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A clock a test moves by hand, whose timers fire when it is moved past them.
type islandPairTestClock struct {
	stateLock sync.Mutex
	current   time.Time
	timers    []*islandPairTestTimer
	// closed and replaced at each timer added
	added chan struct{}
}

// One timer of a islandPairTestClock.
type islandPairTestTimer struct {
	at   time.Time
	fire func(at time.Time)
}

func newIslandPairTestClock() *islandPairTestClock {
	return &islandPairTestClock{current: time.Date(2026, time.May, 6, 7, 8, 9, 0, time.UTC), added: make(chan struct{})}
}

func (self *islandPairTestClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.current
}

func (self *islandPairTestClock) addTimer(timeout time.Duration, fire func(at time.Time)) *islandPairTestTimer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	timer := &islandPairTestTimer{at: self.current.Add(timeout), fire: fire}
	self.timers = append(self.timers, timer)
	close(self.added)
	self.added = make(chan struct{})
	return timer
}

func (self *islandPairTestClock) After(timeout time.Duration) <-chan time.Time {
	fired := make(chan time.Time, 1)
	self.addTimer(timeout, func(at time.Time) { fired <- at })
	return fired
}

func (self *islandPairTestClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	timer := self.addTimer(timeout, func(at time.Time) { function() })
	return func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		index := slices.Index(self.timers, timer)
		if index < 0 {
			return false
		}
		self.timers = slices.Delete(self.timers, index, index+1)
		return true
	}
}

// Sets the time read, firing no timer, as a device that wakes: its timers slept too.
func (self *islandPairTestClock) set(at time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.current = at
}

// Moves the clock, firing every timer it passes, outside its lock.
func (self *islandPairTestClock) advance(timeout time.Duration) {
	self.stateLock.Lock()
	self.current = self.current.Add(timeout)
	now := self.current
	due := []*islandPairTestTimer{}
	self.timers = slices.DeleteFunc(self.timers, func(timer *islandPairTestTimer) bool {
		if timer.at.After(now) {
			return false
		}
		due = append(due, timer)
		return true
	})
	self.stateLock.Unlock()
	for _, timer := range due {
		timer.fire(now)
	}
}

// Waits until a timer due within timeout stands: the barrier a retry loop parks at.
func (self *islandPairTestClock) awaitTimerWithin(t *testing.T, timeout time.Duration) {
	t.Helper()
	self.awaitTimers(t, 1, timeout)
}

// Waits until count timers due within timeout stand: the barrier count retry loops park at.
func (self *islandPairTestClock) awaitTimers(t *testing.T, count int, timeout time.Duration) {
	t.Helper()
	guard := time.After(testClockCheckGuardTimeout)
	for {
		self.stateLock.Lock()
		added := self.added
		self.stateLock.Unlock()
		found := self.timersWithin(timeout)
		if count <= found {
			return
		}
		select {
		case <-added:
		case <-guard:
			t.Fatalf("%d of %d timers were set", found, count)
		}
	}
}

// How many timers are due within timeout.
func (self *islandPairTestClock) timersWithin(timeout time.Duration) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	limit := self.current.Add(timeout)
	found := 0
	for _, timer := range self.timers {
		if !timer.at.After(limit) {
			found += 1
		}
	}
	return found
}

// Puts a real Sidecar on a Community island whose own store's log is the test's scripted post, as the device's storage
// service takes its holder's statements in process (storage_current.go), with no service opened.
func islandPairTestIslandMode(t *testing.T, sidecar *Sidecar) {
	t.Helper()
	previous := storageIslandStoreHandle
	storageIslandStoreHandle = func(asked *Sidecar, ref StorageStoreRef) *StorageStoreHandle {
		if asked != sidecar {
			if previous == nil {
				return unreachableStoreHandle(ref, nil)
			}
			return previous(asked, ref)
		}
		return &StorageStoreHandle{ref: ref.clone(), log: StorageEndpoint{PeerAuthenticated: true}, logClient: asked.sidecarApi}
	}
	t.Cleanup(func() { storageIslandStoreHandle = previous })
	// Pairing needs current limits for the enrolled network, even when the display already says island.
	networkId := sidecar.currentIdentity().NetworkId
	sidecar.stateLock.Lock()
	sidecar.networkId = &networkId
	sidecar.stateLock.Unlock()
	sidecar.storage.stateLock.Lock()
	sidecar.storage.limits.limits = &QuotaLimits{Tier: storageTierCommunity}
	sidecar.storage.limits.networkId = &networkId
	sidecar.storage.stateLock.Unlock()
	if mode := sidecar.StorageMode(); mode != StorageModeIsland {
		t.Fatalf("the sidecar's mode: %s", mode)
	}
}

// The islands of one network, by sidecar.
type islandPairTestWorld struct {
	t         *testing.T
	clock     *islandPairTestClock
	networkId Id
	islands   map[Id]*islandPairTestIsland
}

// One island's device: its engine and everything the engine's deps read, scripted.
type islandPairTestIsland struct {
	world     *islandPairTestWorld
	sidecarId Id
	clientId  Id
	key       *bridge.SigningSeamKey
	engine    *islandPairingEngine
	// changes the deps an engine starts with, nil for none
	onDeps func(deps *islandPairingDeps)

	stateLock  sync.Mutex
	admissions map[Id]islandPairingAdmission
	// api's word on each client, as this island's ask reads it
	tagged    map[Id]bool
	taggedErr error
	// Pro, Team: the refusal; a network store: retired
	allowedErr error
	retired    bool
	// the device is off the network: every post to it fails
	offline bool
	// how this island's store meets a device its config revoked, as §6.4's local stores rule has it: "" lets the
	// route answer it; islandPairTestDenied denies its stream at step 6; islandPairTestRefused answers 403 with no
	// route's body
	storeRefusesRevoked string
	// the key this island's streams "verify" for a peer in place of the peer's own, as it dials the peer and as the
	// peer dials it: a key substituted on the way
	substituted   map[Id][]byte
	listening     bool
	holdCount     int
	fileCount     int
	fileErr       error
	keepErr       error
	dropErr       error
	loadErr       error
	applyErr      error
	applyReplyErr error
	applyViewLag  bool
	revokeSigns   int
	revokeApplies int
	revokes       map[Id][]byte
	records       map[string][]byte
	posted        []string
	changes       chan struct{}
}

// How an island's store meets a device its config revoked (islandPairTestIsland.storeRefusesRevoked).
const (
	islandPairTestDenied  = "denied"
	islandPairTestRefused = "refused"
)

// A held admission of a islandPairTestIsland: filing it admits the peer in the island's config.
type islandPairTestHeld struct {
	island  *islandPairTestIsland
	peerId  Id
	peerKey []byte
}

func (self *islandPairTestHeld) File(ctx context.Context) error {
	self.island.stateLock.Lock()
	defer self.island.stateLock.Unlock()
	self.island.fileCount += 1
	if self.island.fileErr != nil {
		return self.island.fileErr
	}
	self.island.admissions[self.peerId] = islandPairingAdmission{standing: true, identityKeySha256: bridge.SigningKeyHash(self.peerKey)}
	return nil
}

func newIslandPairTestWorld(t *testing.T) *islandPairTestWorld {
	return &islandPairTestWorld{t: t, clock: newIslandPairTestClock(), networkId: NewId(), islands: map[Id]*islandPairTestIsland{}}
}

// A new island of the world, its engine on the world's clock.
func (self *islandPairTestWorld) island(label string) *islandPairTestIsland {
	island := &islandPairTestIsland{
		world:       self,
		sidecarId:   NewId(),
		clientId:    NewId(),
		key:         bridge.TestSigningKey("pair-test-" + label),
		admissions:  map[Id]islandPairingAdmission{},
		tagged:      map[Id]bool{},
		substituted: map[Id][]byte{},
		revokes:     map[Id][]byte{},
		records:     map[string][]byte{},
		changes:     make(chan struct{}, 1),
	}
	self.islands[island.sidecarId] = island
	island.start()
	return island
}

// Starts the island's engine, as at the Sidecar's start: a restart keeps its config and its records, nothing else.
func (self *islandPairTestIsland) start() {
	self.stateLock.Lock()
	stopped := self.engine
	self.stateLock.Unlock()
	if stopped != nil {
		stopped.close()
	}
	deps := self.deps()
	if self.onDeps != nil {
		self.onDeps(&deps)
	}
	engine := newIslandPairingEngine(deps)
	self.stateLock.Lock()
	self.engine = engine
	self.stateLock.Unlock()
	self.world.t.Cleanup(engine.close)
}

func (self *islandPairTestIsland) deps() islandPairingDeps {
	world := self.world
	return islandPairingDeps{
		clock: world.clock,
		settings: func() *SidecarStoragePairingSettings {
			return &SidecarStoragePairingSettings{PairingOpenTimeout: 5 * time.Minute, EndedRetention: time.Hour, UnpairRetryInterval: 30 * time.Second}
		},
		self: func() (Id, Id, []byte, error) {
			return world.networkId, self.sidecarId, self.key.PublicKey(), nil
		},
		allowed: func() error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.allowedErr
		},
		retired: func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.retired
		},
		admission: func(peerId Id) islandPairingAdmission {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.admissions[peerId]
		},
		admitted: func() []PairedPeer {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			peers := []PairedPeer{}
			for peerId, admission := range self.admissions {
				if admission.standing {
					peers = append(peers, PairedPeer{SidecarId: peerId, IdentityKeySha256: admission.identityKeySha256})
				}
			}
			return peers
		},
		hold: func(ctx context.Context, peerId Id, peerKey []byte, origin SidecarActOrigin, check SidecarPresenceCheck) (islandPairingHeld, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.holdCount += 1
			return &islandPairTestHeld{island: self, peerId: peerId, peerKey: bytes.Clone(peerKey)}, nil
		},
		signRevoke: func(ctx context.Context, peerId Id, origin SidecarActOrigin, check SidecarPresenceCheck) ([]byte, error) {
			self.stateLock.Lock()
			self.revokeSigns++
			attempt := self.revokeSigns
			self.stateLock.Unlock()
			return islandPairTestSignRevokeWithHeader(world.t, self.key, self.sidecarId, peerId, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED,
				&bridge.StatementHeader{
					NetworkId: world.networkId.Bytes(), Nonce: bytes.Repeat([]byte{byte(attempt)}, 16),
					NotAfterMs: world.clock.Now().Add(7 * 24 * time.Hour).UnixMilli(),
				}), nil
		},
		applyRevoke: func(ctx context.Context, peerId Id, signed []byte) error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			pending, err := decodeIslandPairingUnpair(self.records[sidecarPendingUnpairPrefix+peerId.String()])
			if err != nil || !bytes.Equal(pending.signed, signed) {
				return errors.New("unpair attempted before its exact journal record")
			}
			if self.applyErr != nil {
				return self.applyErr
			}
			if previous := self.revokes[peerId]; previous != nil {
				if !bytes.Equal(previous, signed) {
					return errors.New("an unpair retry attempted a different revoke")
				}
				return self.applyReplyErr
			}
			self.revokeApplies++
			if !self.applyViewLag {
				admission := self.admissions[peerId]
				admission.standing, admission.revoked, admission.unpaired = false, true, true
				self.admissions[peerId] = admission
			}
			self.revokes[peerId] = bytes.Clone(signed)
			return self.applyReplyErr
		},
		verifyRevoke: func(signedBytes []byte, peerId Id, peerKey []byte) error {
			return verifyIslandPairingRevoke(signedBytes, peerKey, world.networkId, peerId, self.sidecarId)
		},
		post: func(ctx context.Context, candidate *IslandPairingCandidate, request *IslandPairingRequest) (*islandPairingPosted, error) {
			peer := world.islands[candidate.SidecarId]
			if peer == nil {
				return nil, errors.New("no such island")
			}
			peer.stateLock.Lock()
			offline := peer.offline
			seen := peer.substituted[self.sidecarId]
			engine := peer.engine
			refusal := ""
			if peer.admissions[self.sidecarId].revoked {
				refusal = peer.storeRefusesRevoked
			}
			peer.stateLock.Unlock()
			self.stateLock.Lock()
			self.posted = append(self.posted, request.Form)
			verified := self.substituted[peer.sidecarId]
			self.stateLock.Unlock()
			if offline {
				return nil, errors.New("the stream did not open")
			}
			if seen == nil {
				seen = self.key.PublicKey()
			}
			if verified == nil {
				verified = peer.key.PublicKey()
			}
			if !candidate.acceptsKey(verified) {
				return nil, errIslandPairingPeerKey
			}
			switch refusal {
			case islandPairTestDenied:
				return nil, islandPairTestDeniedStream()
			case islandPairTestRefused:
				// as postIslandPairingForm reads the store's own 403
				return &islandPairingPosted{answer: &IslandPairingAnswer{Refusal: IslandPairingRefusalRefused}, clientId: peer.clientId, identityPublicKey: verified}, nil
			}
			answer := engine.serve(ctx, &islandPairingPeer{clientId: self.clientId, sidecarId: self.sidecarId, identityPublicKey: seen}, request)
			return &islandPairingPosted{answer: answer, clientId: peer.clientId, identityPublicKey: verified}, nil
		},
		candidates: func(ctx context.Context) ([]*IslandPairingCandidate, error) {
			candidates := []*IslandPairingCandidate{}
			for _, island := range world.islands {
				// a listing may be stale: a device that went away is still listed, and its stream does not open
				island.stateLock.Lock()
				listed := island.listening
				island.stateLock.Unlock()
				if listed {
					candidates = append(candidates, &IslandPairingCandidate{SidecarId: island.sidecarId, ClientId: island.clientId, StoreGenesis: bytes.Repeat([]byte{7}, 32)})
				}
			}
			return candidates, nil
		},
		tagged: func(ctx context.Context, clientId Id) (bool, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.tagged[clientId], self.taggedErr
		},
		listen: func(ctx context.Context, wanted bool) error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.listening = wanted
			return nil
		},
		reach: func(ctx context.Context, peerId Id) (*PairReach, error) {
			return &PairReach{Address: "100.64.0.9", Derivation: 0, Routes: []string{}, Sockets: []*PairReachSocket{}}, nil
		},
		keepUnpair: func(prefix string, peerId Id, signed []byte) error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.keepErr != nil {
				return self.keepErr
			}
			self.records[prefix+peerId.String()] = bytes.Clone(signed)
			return nil
		},
		dropUnpair: func(prefix string, peerId Id) error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.dropErr != nil {
				return self.dropErr
			}
			delete(self.records, prefix+peerId.String())
			return nil
		},
		loadUnpairs: func(prefix string) (map[Id][]byte, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.loadErr != nil {
				return nil, self.loadErr
			}
			loaded := map[Id][]byte{}
			for name, signed := range self.records {
				if peerText, ok := bytes.CutPrefix([]byte(name), []byte(prefix)); ok {
					peerId, err := ParseId(string(peerText))
					if err != nil {
						return nil, err
					}
					loaded[peerId] = bytes.Clone(signed)
				}
			}
			return loaded, nil
		},
		changed: func() {
			select {
			case self.changes <- struct{}{}:
			default:
			}
		},
	}
}

// This island's Signed SidecarRevoke{unpaired} of peerId, under its identity key.
func (self *islandPairTestIsland) signUnpaired(peerId Id) []byte {
	return islandPairTestSignRevoke(self.world.t, self.key, self.world.networkId, self.sidecarId, peerId, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED)
}

// A copy of this island's saved unpairing record for the peer.
func (self *islandPairTestIsland) unpairRecord(prefix string, peer *islandPairTestIsland) []byte {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return bytes.Clone(self.records[prefix+peer.sidecarId.String()])
}

// A Signed SidecarRevoke of sidecarId in networkId under key.
func islandPairTestSignRevoke(t *testing.T, key *bridge.SigningSeamKey, networkId, signerId, targetId Id, reason bridge.SidecarRevokeReason) []byte {
	t.Helper()
	return islandPairTestSignRevokeWithHeader(t, key, signerId, targetId, reason,
		&bridge.StatementHeader{NetworkId: networkId.Bytes(), Nonce: bytes.Repeat([]byte{3}, 16)})
}

// Signs a revoke with the test's chosen header.
func islandPairTestSignRevokeWithHeader(t *testing.T, key *bridge.SigningSeamKey, signerId, targetId Id, reason bridge.SidecarRevokeReason, header *bridge.StatementHeader) []byte {
	t.Helper()
	body, err := proto.Marshal(&bridge.SidecarRevoke{
		Header:    header,
		SidecarId: targetId.Bytes(),
		Reason:    reason,
	})
	if err != nil {
		t.Fatal(err)
	}
	purpose, _ := sidecarIdentitySignedPurpose(bridge.SignedType_SIGNED_SIDECAR_REVOKE)
	signed, err := proto.Marshal(&bridge.Signed{
		Body:      body,
		SignerId:  signerId.Bytes(),
		PublicKey: key.PublicKey(),
		Signature: key.Sign(purpose, bridge.SignedType_SIGNED_SIDECAR_REVOKE, body),
		Type:      uint32(bridge.SignedType_SIGNED_SIDECAR_REVOKE),
	})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// Waits, on the island's change signal, until done answers true.
func (self *islandPairTestIsland) await(what string, done func() bool) {
	self.world.t.Helper()
	guard := time.After(testClockCheckGuardTimeout)
	for !done() {
		select {
		case <-self.changes:
		case <-guard:
			self.world.t.Fatalf("%s never happened", what)
		}
	}
}

// Takes the device off the network, or brings it back.
func (self *islandPairTestIsland) setOffline(offline bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.offline = offline
}

// What the island's config holds of peer.
func (self *islandPairTestIsland) admission(peer *islandPairTestIsland) islandPairingAdmission {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.admissions[peer.sidecarId]
}

func (self *islandPairTestIsland) open() {
	self.world.t.Helper()
	if _, err := self.engine.open(SidecarActConfirmed); err != nil {
		self.world.t.Fatal(err)
	}
}

// The island's listing of peer, failing the test for none.
func (self *islandPairTestIsland) pairingOf(peer *islandPairTestIsland) *IslandPairing {
	self.world.t.Helper()
	pairings, err := self.engine.list(context.Background())
	if err != nil {
		self.world.t.Fatal(err)
	}
	for _, pairing := range pairings.Pairings {
		if pairing.PeerId == peer.sidecarId {
			return pairing
		}
	}
	self.world.t.Fatalf("no pairing listed")
	return nil
}

func (self *islandPairTestIsland) counts() (holdCount int, fileCount int, standing int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, admission := range self.admissions {
		if admission.standing {
			standing += 1
		}
	}
	return self.holdCount, self.fileCount, standing
}

// Pairs a and b through the whole flow.
func islandPairTestPair(t *testing.T, a *islandPairTestIsland, b *islandPairTestIsland) {
	t.Helper()
	ctx := context.Background()
	a.open()
	b.open()
	if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := b.engine.start(ctx, a.sidecarId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if pairing, err := b.engine.confirm(ctx, a.sidecarId, true, SidecarActConfirmed, nil); err != nil || pairing.State != IslandPairingPaired {
		t.Fatalf("the second confirm: %+v %v", pairing, err)
	}
}

// An offer admits nothing: not when it is made, not when it is accepted, not when one person confirmed. Each side
// shows the same number, and each files its admission only once both confirmed.
func TestStoragePairAdmitsOnlyOnceBothConfirmed(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := context.Background()
	// pairing closed here: nothing is offered
	if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); !errors.Is(err, ErrIslandPairingClosed) {
		t.Fatalf("an offer with pairing closed: %v", err)
	}
	a.open()
	// the peer is not listed while its pairing is closed
	if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); !errors.Is(err, ErrIslandPairingOffline) {
		t.Fatalf("an offer to a device not listed: %v", err)
	}
	b.open()
	offered, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed)
	if err != nil || offered.State != IslandPairingOffered || len(offered.Number) != sidecarSafetyNumberDigitCount {
		t.Fatalf("the offer: %+v %v", offered, err)
	}
	incoming := b.pairingOf(a)
	if incoming.State != IslandPairingIncoming || incoming.Number != "" {
		t.Fatalf("the offer as the peer lists it: %+v", incoming)
	}
	// an incoming offer is accepted before it is confirmed: its number was not shown here
	if _, err := b.engine.confirm(ctx, a.sidecarId, true, SidecarActConfirmed, nil); !errors.Is(err, ErrIslandPairingUnknown) {
		t.Fatalf("a confirm of an offer not accepted: %v", err)
	}
	accepted, err := b.engine.start(ctx, a.sidecarId, SidecarActConfirmed)
	if err != nil || accepted.State != IslandPairingConfirming || accepted.Number != offered.Number {
		t.Fatalf("the acceptance: %+v %v (offered %s)", accepted, err, offered.Number)
	}
	if listed := a.pairingOf(b); listed.State != IslandPairingConfirming || listed.Number != offered.Number {
		t.Fatalf("the offerer after the acceptance: %+v", listed)
	}
	for _, island := range []*islandPairTestIsland{a, b} {
		if holdCount, fileCount, standing := island.counts(); holdCount != 0 || fileCount != 0 || standing != 0 {
			t.Fatalf("an offer signed or admitted something: %d held, %d filed, %d admitted", holdCount, fileCount, standing)
		}
	}
	// one person confirms: signed and held, nothing filed on either side
	first, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil)
	if err != nil || first.State != IslandPairingConfirming || !first.Confirmed || first.PeerConfirmed {
		t.Fatalf("the first confirm: %+v %v", first, err)
	}
	if holdCount, fileCount, standing := a.counts(); holdCount != 1 || fileCount != 0 || standing != 0 {
		t.Fatalf("the first confirm filed: %d held, %d filed, %d admitted", holdCount, fileCount, standing)
	}
	if _, _, standing := b.counts(); standing != 0 {
		t.Fatal("the peer admitted on one confirmation")
	}
	if listed := b.pairingOf(a); !listed.PeerConfirmed || listed.Confirmed {
		t.Fatalf("the peer's listing after the first confirm: %+v", listed)
	}
	// the other confirms: both file
	second, err := b.engine.confirm(ctx, a.sidecarId, true, SidecarActConfirmed, nil)
	if err != nil || second.State != IslandPairingPaired {
		t.Fatalf("the second confirm: %+v %v", second, err)
	}
	for _, island := range []*islandPairTestIsland{a, b} {
		if holdCount, fileCount, standing := island.counts(); holdCount != 1 || fileCount != 1 || standing != 1 {
			t.Fatalf("after both confirmed: %d held, %d filed, %d admitted", holdCount, fileCount, standing)
		}
	}
	if listed := a.pairingOf(b); listed.State != IslandPairingPaired || listed.Number != "" {
		t.Fatalf("the offerer once paired: %+v", listed)
	}
	if a.admission(b).identityKeySha256 != bridge.SigningKeyHash(b.key.PublicKey()) {
		t.Fatal("the admission names another key than the peer's")
	}
	// a paired island stays listed after its window closes, and its pairing stands
	world.clock.advance(6 * time.Minute)
	if !a.listening || !b.listening {
		t.Fatal("a paired island left evs/store")
	}
	if listed := a.pairingOf(b); listed.State != IslandPairingPaired {
		t.Fatalf("the pairing after the window closed: %+v", listed)
	}
	state := &SidecarStorageState{Mode: string(StorageModeIsland)}
	a.engine.status(state)
	if state.Paired != 1 || state.PairingPending {
		t.Fatalf("the status: %d paired, pending %v", state.Paired, state.PairingPending)
	}
}

// The window's close ends every pairing not yet filed and drops what was signed for it: an offer nobody confirmed
// twice admits nothing, and the island leaves evs/store.
func TestStoragePairWindowCloseDropsWhatWasHeld(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := context.Background()
	a.open()
	b.open()
	if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := b.engine.start(ctx, a.sidecarId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	state := &SidecarStorageState{Mode: string(StorageModeIsland)}
	a.engine.status(state)
	if state.Paired != 0 || !state.PairingPending {
		t.Fatalf("the status while confirming: %d paired, pending %v", state.Paired, state.PairingPending)
	}
	world.clock.advance(5*time.Minute + time.Second)
	for _, island := range []*islandPairTestIsland{a, b} {
		if island.listening {
			t.Fatal("an island with nothing paired stayed on evs/store after its window")
		}
	}
	if listed := a.pairingOf(b); listed.State != IslandPairingEnded || listed.Confirmed || listed.Number != "" {
		t.Fatalf("the pairing after the window: %+v", listed)
	}
	// the peer confirms late: its window is closed too, and nothing files anywhere
	if _, err := b.engine.confirm(ctx, a.sidecarId, true, SidecarActConfirmed, nil); !errors.Is(err, ErrIslandPairingClosed) {
		t.Fatalf("a confirm after the window: %v", err)
	}
	// even with the peer's window open again, the held admission is gone: the route answers cancelled
	b.open()
	a.open()
	if answer := a.engine.serve(ctx, &islandPairingPeer{clientId: b.clientId, sidecarId: b.sidecarId, identityPublicKey: b.key.PublicKey()},
		&IslandPairingRequest{Form: IslandPairingFormConfirm, Match: true}); answer.State != IslandPairingAnswerCancelled {
		t.Fatalf("a confirm for an ended pairing answered %+v", answer)
	}
	for _, island := range []*islandPairTestIsland{a, b} {
		if _, fileCount, standing := island.counts(); fileCount != 0 || standing != 0 {
			t.Fatalf("something was filed: %d filed, %d admitted", fileCount, standing)
		}
	}
	// the ended pairing leaves the list after its retention
	world.clock.advance(2 * time.Hour)
	pairings, err := a.engine.list(ctx)
	if err != nil || len(pairings.Pairings) != 0 {
		t.Fatalf("the list after the retention: %+v %v", pairings, err)
	}
}

// A mismatch on either side cancels both and drops what each holds.
func TestStoragePairMismatchCancelsBoth(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := context.Background()
	a.open()
	b.open()
	if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := b.engine.start(ctx, a.sidecarId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := b.engine.confirm(ctx, a.sidecarId, false, SidecarActConfirmed, nil); !errors.Is(err, ErrIslandPairingMismatch) {
		t.Fatalf("a mismatch: %v", err)
	}
	for _, pair := range [][2]*islandPairTestIsland{{a, b}, {b, a}} {
		if listed := pair[0].pairingOf(pair[1]); listed.State != IslandPairingEnded || listed.Confirmed {
			t.Fatalf("after a mismatch: %+v", listed)
		}
		if _, fileCount, standing := pair[0].counts(); fileCount != 0 || standing != 0 {
			t.Fatalf("a mismatch filed: %d filed, %d admitted", fileCount, standing)
		}
	}
	// what was held is dropped: a later confirm finds no pairing
	if _, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil); !errors.Is(err, ErrIslandPairingUnknown) {
		t.Fatalf("a confirm after the cancel: %v", err)
	}
	// the side that confirmed second hears the first's mismatch in its answer
	world = newIslandPairTestWorld(t)
	a, b = world.island("a"), world.island("b")
	a.open()
	b.open()
	a.engine.start(ctx, b.sidecarId, SidecarActConfirmed)
	b.engine.start(ctx, a.sidecarId, SidecarActConfirmed)
	if _, err := a.engine.confirm(ctx, b.sidecarId, false, SidecarActConfirmed, nil); !errors.Is(err, ErrIslandPairingMismatch) {
		t.Fatalf("a mismatch: %v", err)
	}
	if _, err := b.engine.confirm(ctx, a.sidecarId, true, SidecarActConfirmed, nil); !errors.Is(err, ErrIslandPairingUnknown) {
		t.Fatalf("a match after the peer's mismatch: %v", err)
	}
	if holdCount, fileCount, standing := b.counts(); holdCount != 0 || fileCount != 0 || standing != 0 {
		t.Fatalf("a cancelled pairing signed: %d held, %d filed, %d admitted", holdCount, fileCount, standing)
	}
}

// A key substituted on the way gives the two devices different numbers, so the comparison fails; and where one
// person confirms anyway, nothing is filed, since the other never does.
func TestStoragePairSubstitutedKeyGivesDifferentNumbers(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := context.Background()
	// a's dials verify another key for b than b's own
	a.substituted[b.sidecarId] = bridge.TestSigningKey("pair-test-substitute").PublicKey()
	a.open()
	b.open()
	offered, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := b.engine.start(ctx, a.sidecarId, SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	honest, err := PairingNumber(world.networkId, bridge.SigningKeyHash(a.key.PublicKey()), bridge.SigningKeyHash(b.key.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if offered.Number == accepted.Number || accepted.Number != honest || offered.Number == honest {
		t.Fatalf("a substituted key showed %s and %s (honest %s)", offered.Number, accepted.Number, honest)
	}
	if _, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := b.engine.confirm(ctx, a.sidecarId, false, SidecarActConfirmed, nil); !errors.Is(err, ErrIslandPairingMismatch) {
		t.Fatalf("the honest side's mismatch: %v", err)
	}
	for _, island := range []*islandPairTestIsland{a, b} {
		if _, fileCount, standing := island.counts(); fileCount != 0 || standing != 0 {
			t.Fatalf("a substituted key was admitted: %d filed, %d admitted", fileCount, standing)
		}
	}
	// a peer whose confirm's answer comes under another key than the one compared files nothing either
	world = newIslandPairTestWorld(t)
	a, b = world.island("a"), world.island("b")
	a.open()
	b.open()
	a.engine.start(ctx, b.sidecarId, SidecarActConfirmed)
	b.engine.start(ctx, a.sidecarId, SidecarActConfirmed)
	b.engine.confirm(ctx, a.sidecarId, true, SidecarActConfirmed, nil)
	a.substituted[b.sidecarId] = bridge.TestSigningKey("pair-test-substitute").PublicKey()
	if _, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil); !errors.Is(err, ErrIslandPairingMismatch) {
		t.Fatalf("a confirm answered under another key: %v", err)
	}
	if _, fileCount, standing := a.counts(); fileCount != 0 || standing != 0 {
		t.Fatalf("a changed key was admitted: %d filed, %d admitted", fileCount, standing)
	}
}

// The second person took time to confirm. A loss of authority in that interval must not
// let either island file, even though both people pressed Match.
func TestStoragePairLosesIslandDuringConfirmation(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := context.Background()
	a.open()
	b.open()
	if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := b.engine.start(ctx, a.sidecarId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	hold := b.engine.deps.hold
	b.engine.deps.hold = func(ctx context.Context, id Id, key []byte, origin SidecarActOrigin, check SidecarPresenceCheck) (islandPairingHeld, error) {
		held, err := hold(ctx, id, key, origin, check)
		b.stateLock.Lock()
		b.allowedErr = ErrIslandPairingRefused
		b.stateLock.Unlock()
		return held, err
	}
	if _, err := b.engine.confirm(ctx, a.sidecarId, true, SidecarActConfirmed, nil); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("the second confirmation: %v", err)
	}
	for _, island := range []*islandPairTestIsland{a, b} {
		if holds, files, standing := island.counts(); holds != 1 || files != 0 || standing != 0 {
			t.Fatalf("authority lost after holding the admission: %d held, %d filed, %d admitted", holds, files, standing)
		}
	}
}

// Hosted Pro and Team are refused every pairing call and every form of the route, and nothing is posted.
func TestStoragePairRefusesOnProAndTeam(t *testing.T) {
	ctx := context.Background()
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	b.open()
	a.allowedErr = islandPairingErr(ErrIslandPairingRefused, "pairing is between two Community islands", nil)
	if _, err := a.engine.open(SidecarActConfirmed); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("open on Pro: %v", err)
	}
	if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("an offer on Pro: %v", err)
	}
	if _, err := a.engine.list(ctx); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("the list on Pro: %v", err)
	}
	if err := a.engine.unpair(ctx, b.sidecarId, SidecarActConfirmed, nil); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("unpair on Pro: %v", err)
	}
	for _, form := range []string{IslandPairingFormOffer, IslandPairingFormConfirm, IslandPairingFormCancel, IslandPairingFormUnpair, IslandPairingFormReach} {
		answer := a.engine.serve(ctx, &islandPairingPeer{clientId: b.clientId, sidecarId: b.sidecarId, identityPublicKey: b.key.PublicKey()}, &IslandPairingRequest{Form: form})
		if answer.Refusal != IslandPairingRefusalRefused {
			t.Fatalf("the route's %s on Pro answered %+v", form, answer)
		}
	}
	if len(b.posted) != 0 || len(a.posted) != 0 {
		t.Fatalf("a refused call posted: %v %v", a.posted, b.posted)
	}
}

// Once a store indexer is designated the pairings list retired, every call and the reach form are refused, and the
// island leaves evs/store.
func TestStoragePairRetiresUnderANetworkStore(t *testing.T) {
	ctx := context.Background()
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	islandPairTestPair(t, a, b)
	// a store indexer is designated: the pairings retire
	a.retired = true
	a.allowedErr = islandPairingErr(ErrIslandPairingRefused, "a network store retires the pairings", nil)
	pairings, err := a.engine.list(ctx)
	if err != nil || len(pairings.Pairings) != 1 || pairings.Pairings[0].State != IslandPairingRetired || pairings.Open || len(pairings.Candidates) != 0 {
		t.Fatalf("the list under a network store: %+v %v", pairings, err)
	}
	if _, err := a.engine.open(SidecarActConfirmed); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("open under a network store: %v", err)
	}
	if answer := a.engine.serve(ctx, &islandPairingPeer{clientId: b.clientId, sidecarId: b.sidecarId, identityPublicKey: b.key.PublicKey()},
		&IslandPairingRequest{Form: IslandPairingFormReach}); answer.Refusal != IslandPairingRefusalRefused {
		t.Fatalf("reach under a network store answered %+v", answer)
	}
	if a.engine.syncListen(); a.listening {
		t.Fatal("a retired island stayed on evs/store")
	}
}

// A client api lists as tagged is refused on the side that offers and on the side offered to, and so is every
// client while api cannot be asked: api's word can only refuse, and nothing is signed.
func TestStoragePairRefusesATaggedClient(t *testing.T) {
	ctx := context.Background()
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	a.open()
	b.open()
	// the side that offers asks api first and sends nothing to a tagged client
	a.tagged[b.clientId] = true
	if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("an offer to a tagged client: %v", err)
	}
	if len(a.posted) != 0 {
		t.Fatalf("an offer to a tagged client was posted: %v", a.posted)
	}
	// the side offered to asks api too
	a.tagged[b.clientId] = false
	b.tagged[a.clientId] = true
	if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("an offer from a tagged client: %v", err)
	}
	pairings, err := b.engine.list(ctx)
	if err != nil || len(pairings.Pairings) != 0 {
		t.Fatalf("a tagged client's offer was kept: %+v %v", pairings, err)
	}
	// api's word can only refuse: unreachable is a refusal on both sides
	b.tagged[a.clientId] = false
	b.taggedErr = errors.New("api is away")
	if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("an offer while the peer cannot ask api: %v", err)
	}
	b.taggedErr = nil
	a.taggedErr = errors.New("api is away")
	posted := len(a.posted)
	if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("an offer while api cannot be asked: %v", err)
	}
	if len(a.posted) != posted {
		t.Fatal("an offer was posted while api could not be asked")
	}
	for _, island := range []*islandPairTestIsland{a, b} {
		if holdCount, _, standing := island.counts(); holdCount != 0 || standing != 0 {
			t.Fatalf("a tagged pairing signed: %d held, %d admitted", holdCount, standing)
		}
	}
}

// A call that is not the person's confirmed one, an unconfirmed call or MCP's, opens nothing, offers nothing and
// signs nothing.
func TestStoragePairRefusesACallThatIsNotThePersons(t *testing.T) {
	ctx := context.Background()
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	b.open()
	for _, origin := range []SidecarActOrigin{SidecarActUnconfirmed, SidecarActMcp} {
		if _, err := a.engine.open(origin); !errors.Is(err, ErrSidecarActMode) {
			t.Fatalf("open from origin %d: %v", origin, err)
		}
		if _, err := a.engine.start(ctx, b.sidecarId, origin); !errors.Is(err, ErrSidecarActMode) {
			t.Fatalf("an offer from origin %d: %v", origin, err)
		}
		if _, err := a.engine.confirm(ctx, b.sidecarId, true, origin, nil); !errors.Is(err, ErrSidecarActMode) {
			t.Fatalf("a confirm from origin %d: %v", origin, err)
		}
		if err := a.engine.unpair(ctx, b.sidecarId, origin, nil); !errors.Is(err, ErrSidecarActMode) {
			t.Fatalf("unpair from origin %d: %v", origin, err)
		}
	}
	if a.listening || len(a.posted) != 0 {
		t.Fatal("an unconfirmed call opened pairing or posted")
	}
}

// One of this island's own sidecars, a device this island revoked and this device itself are not paired with.
func TestStoragePairRefusesItsOwnAndARevokedDevice(t *testing.T) {
	ctx := context.Background()
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	a.open()
	b.open()
	// one of this island's own sidecars is not paired with
	a.admissions[b.sidecarId] = islandPairingAdmission{other: true, identityKeySha256: bridge.SigningKeyHash(b.key.PublicKey())}
	if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("an offer to this island's own device: %v", err)
	}
	// a revocation without an explicit unpairing remains closed
	a.admissions[b.sidecarId] = islandPairingAdmission{revoked: true, identityKeySha256: bridge.SigningKeyHash(b.key.PublicKey())}
	if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("an offer to a revoked device: %v", err)
	}
	if _, err := b.engine.start(ctx, a.sidecarId, SidecarActConfirmed); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("an offer from a revoked device: %v", err)
	}
	if _, err := a.engine.start(ctx, a.sidecarId, SidecarActConfirmed); !errors.Is(err, ErrIslandPairingUnknown) {
		t.Fatalf("an offer to this device itself: %v", err)
	}
}

// Where one island filed and the other did not, the pairing runs again: the side that admits the peer already signs
// nothing more, and the other files once its person has compared.
func TestStoragePairRepairsAHalfPairing(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := context.Background()
	// b admits a, as after a run whose last answer a lost and whose window then closed
	b.admissions[a.sidecarId] = islandPairingAdmission{standing: true, identityKeySha256: bridge.SigningKeyHash(a.key.PublicKey())}
	a.open()
	b.open()
	offered, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed)
	if err != nil || offered.State != IslandPairingConfirming || !offered.PeerConfirmed || offered.Number == "" {
		t.Fatalf("the offer to a peer that admits this device: %+v %v", offered, err)
	}
	paired, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil)
	if err != nil || paired.State != IslandPairingPaired {
		t.Fatalf("the confirm: %+v %v", paired, err)
	}
	if holdCount, fileCount, standing := a.counts(); holdCount != 1 || fileCount != 1 || standing != 1 {
		t.Fatalf("the side that had not filed: %d held, %d filed, %d admitted", holdCount, fileCount, standing)
	}
	if holdCount, fileCount, standing := b.counts(); holdCount != 0 || fileCount != 0 || standing != 1 {
		t.Fatalf("the side that had filed signed again: %d held, %d filed, %d admitted", holdCount, fileCount, standing)
	}
	// a peer admitted under another key is not this pairing's
	world = newIslandPairTestWorld(t)
	a, b = world.island("a"), world.island("b")
	b.admissions[a.sidecarId] = islandPairingAdmission{
		standing: true, identityKeySha256: bridge.SigningKeyHash(bridge.TestSigningKey("pair-test-old").PublicKey()),
	}
	a.open()
	b.open()
	if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("an offer from a device admitted under another key: %v", err)
	}
}

// A lost answer leaves the admission held, and a second confirm tells the peer again; an admission the log refuses
// ends the pairing and tells the peer so.
func TestStoragePairConfirmIsRepeatable(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := context.Background()
	a.open()
	b.open()
	a.engine.start(ctx, b.sidecarId, SidecarActConfirmed)
	b.engine.start(ctx, a.sidecarId, SidecarActConfirmed)
	b.offline = true
	held, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil)
	if !errors.Is(err, ErrIslandPairingOffline) || held == nil || !held.Confirmed || held.State != IslandPairingConfirming {
		t.Fatalf("a confirm the peer did not hear: %+v %v", held, err)
	}
	b.offline = false
	if _, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if holdCount, fileCount, _ := a.counts(); holdCount != 1 || fileCount != 0 {
		t.Fatalf("a second confirm signed again or filed: %d held, %d filed", holdCount, fileCount)
	}
	// the peer's own log refuses its admission: it ends there, and here by its answer
	a.fileErr = errors.New("the log refused the admission")
	if _, err := b.engine.confirm(ctx, a.sidecarId, true, SidecarActConfirmed, nil); err == nil {
		t.Fatal("a confirm whose peer could not file answered paired")
	}
	for _, pair := range [][2]*islandPairTestIsland{{a, b}, {b, a}} {
		if listed := pair[0].pairingOf(pair[1]); listed.State != IslandPairingEnded {
			t.Fatalf("after a refused filing: %+v", listed)
		}
		if _, _, standing := pair[0].counts(); standing != 0 {
			t.Fatal("a refused filing admitted")
		}
	}
}

// Pairs a and b until both persons confirmed, a's log out of reach: its admission of b is signed and waits.
func islandPairTestWaiting(t *testing.T, a *islandPairTestIsland, b *islandPairTestIsland) {
	t.Helper()
	ctx := context.Background()
	a.open()
	b.open()
	a.engine.start(ctx, b.sidecarId, SidecarActConfirmed)
	b.engine.start(ctx, a.sidecarId, SidecarActConfirmed)
	a.stateLock.Lock()
	a.fileErr = fmt.Errorf("%w: the log did not answer", ErrSidecarActPending)
	a.stateLock.Unlock()
	if _, err := b.engine.confirm(ctx, a.sidecarId, true, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	waiting, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil)
	if err != nil || waiting.State != IslandPairingConfirming || !waiting.Confirmed || !waiting.PeerConfirmed || !waiting.FilingPending || waiting.Number != "" {
		t.Fatalf("a pairing whose admission has not landed: %+v %v", waiting, err)
	}
}

// a's admission of b is refused or lapses: its Sidecar keeps that it never landed, drops the statement and says so.
func islandPairTestDrop(t *testing.T, a *islandPairTestIsland, b *islandPairTestIsland) {
	t.Helper()
	if err := a.engine.admissionDropping(b.sidecarId, bridge.SigningKeyHash(b.key.PublicKey())); err != nil {
		t.Fatal(err)
	}
	a.engine.admissionPosted(b.sidecarId, false)
}

// Both persons confirmed and this island's admission has not reached its log: the pairing reads as waiting, past the
// window's close, and paired only once the admission landed.
func TestStoragePairWaitsForItsAdmissionToLand(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := context.Background()
	islandPairTestWaiting(t, a, b)
	state := &SidecarStorageState{Mode: string(StorageModeIsland)}
	a.engine.status(state)
	if state.Paired != 0 || !state.PairingPending {
		t.Fatalf("the status while it waits: %d paired, pending %v", state.Paired, state.PairingPending)
	}
	if b.pairingOf(a).State != IslandPairingPaired {
		t.Fatal("the peer's own island recorded its side")
	}

	// neither the window's close, the peer's cancel nor this person's second call takes back what is signed
	world.clock.advance(6 * time.Minute)
	if listed := a.pairingOf(b); !listed.FilingPending || listed.State != IslandPairingConfirming {
		t.Fatalf("after the window closed: %+v", listed)
	}
	if err := a.engine.unpair(ctx, b.sidecarId, SidecarActConfirmed, nil); !errors.Is(err, ErrIslandPairingFiling) {
		t.Fatalf("an unpairing of a pairing that waits: %v", err)
	}
	if !a.engine.listenWanted() {
		t.Fatal("an island whose pairing waits left the list of online islands")
	}

	a.stateLock.Lock()
	a.admissions[b.sidecarId] = islandPairingAdmission{standing: true, identityKeySha256: bridge.SigningKeyHash(b.key.PublicKey())}
	a.stateLock.Unlock()
	a.engine.admissionPosted(b.sidecarId, true)
	if listed := a.pairingOf(b); listed.State != IslandPairingPaired || listed.FilingPending {
		t.Fatalf("once it landed: %+v", listed)
	}
}

// The admission was refused or lapsed before it landed: the pairing is taken back and says so until the person pairs
// again or removes it.
func TestStoragePairTakesBackAnAdmissionThatNeverLanded(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := context.Background()
	islandPairTestWaiting(t, a, b)
	islandPairTestDrop(t, a, b)
	world.clock.advance(2 * time.Hour)
	if listed := a.pairingOf(b); listed.State != IslandPairingEnded || !listed.NotFiled || listed.FilingPending || listed.Confirmed {
		t.Fatalf("a pairing whose admission was dropped: %+v", listed)
	}
	state := &SidecarStorageState{Mode: string(StorageModeIsland)}
	a.engine.status(state)
	if state.Paired != 0 || state.PairingPending {
		t.Fatalf("the status after the drop: %d paired, pending %v", state.Paired, state.PairingPending)
	}
	if err := a.engine.unpair(ctx, b.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if pairings, err := a.engine.list(ctx); err != nil || len(pairings.Pairings) != 0 {
		t.Fatalf("a removed pairing still lists: %+v %v", pairings, err)
	}

	// dropped in a later run of the device, which holds no entry of it
	islandPairTestDrop(t, a, b)
	if listed := a.pairingOf(b); !listed.NotFiled {
		t.Fatalf("a drop after a restart: %+v", listed)
	}
	a.stateLock.Lock()
	a.fileErr = nil
	a.stateLock.Unlock()
	a.open()
	b.open()
	if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if again, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil); err != nil || again.State != IslandPairingPaired || again.NotFiled {
		t.Fatalf("paired again: %+v %v", again, err)
	}
}

// The peer recorded its side and reads as paired, so it hears that this island never did: when it is online again, and
// after either device restarted. It refuses this device from then on, across a restart too, until its person pairs again
// or unpairs.
func TestStoragePairTellsThePeerWhatNeverLanded(t *testing.T) {
	for _, again := range []bool{true, false} {
		world := newIslandPairTestWorld(t)
		a, b := world.island("a"), world.island("b")
		ctx := context.Background()
		islandPairTestWaiting(t, a, b)
		b.setOffline(true)
		islandPairTestDrop(t, a, b)
		if b.pairingOf(a).State != IslandPairingPaired || b.engine.peerRefused(a.sidecarId) {
			t.Fatal("the peer heard while it was offline")
		}
		world.clock.awaitTimers(t, 1, 30*time.Second)
		a.start()
		if listed := a.pairingOf(b); listed.State != IslandPairingEnded || !listed.NotFiled || listed.NotFiledByPeer {
			t.Fatalf("after a restart: %+v", listed)
		}
		world.clock.awaitTimers(t, 2, 30*time.Second)
		b.setOffline(false)
		world.clock.advance(30 * time.Second)
		b.await("the peer to hear", func() bool { return b.engine.peerRefused(a.sidecarId) })
		b.start()
		if listed := b.pairingOf(a); listed.State != IslandPairingEnded || !listed.NotFiled || !listed.NotFiledByPeer || !b.engine.peerRefused(a.sidecarId) {
			t.Fatalf("the peer, restarted: %+v", listed)
		}
		state := &SidecarStorageState{Mode: string(StorageModeIsland)}
		b.engine.status(state)
		if state.Paired != 0 {
			t.Fatalf("the peer counts %d paired", state.Paired)
		}
		if err := a.engine.unpair(ctx, b.sidecarId, SidecarActConfirmed, nil); err != nil {
			t.Fatal(err)
		}
		a.await("the told and read record to go", func() bool { return a.unpairRecord(sidecarPendingUnfiledPrefix, b) == nil })
		if !again {
			if err := b.engine.unpair(ctx, a.sidecarId, SidecarActConfirmed, nil); err != nil {
				t.Fatal(err)
			}
			if listed := b.pairingOf(a); listed.State != IslandPairingEnded || listed.NotFiled || listed.HandOffPending || !b.admission(a).revoked || !b.engine.peerRefused(a.sidecarId) {
				t.Fatalf("the peer unpaired its side: %+v", listed)
			}
			continue
		}
		a.stateLock.Lock()
		a.fileErr = nil
		a.stateLock.Unlock()
		a.open()
		b.open()
		if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); err != nil {
			t.Fatal(err)
		}
		if paired, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil); err != nil || paired.State != IslandPairingPaired {
			t.Fatalf("paired again: %+v %v", paired, err)
		}
		if listed := b.pairingOf(a); listed.State != IslandPairingPaired || listed.NotFiled || b.engine.peerRefused(a.sidecarId) || b.unpairRecord(sidecarPendingUnfiledPrefix, a) != nil {
			t.Fatalf("the peer paired again: %+v", listed)
		}
	}
}

// The word that a pairing was never recorded is taken from the device this island admits, under its key, alone. A peer
// that waits for its own admission asks for it again.
func TestStoragePairTakesTheUnfiledFormFromItsPeerAlone(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b, stranger := world.island("a"), world.island("b"), world.island("c")
	islandPairTestWaiting(t, a, b)
	request := &IslandPairingRequest{Form: IslandPairingFormUnfiled}
	for _, test := range []struct {
		island *islandPairTestIsland
		peer   *islandPairingPeer
		want   IslandPairingAnswer
	}{
		{island: b, peer: &islandPairingPeer{sidecarId: a.sidecarId, clientId: a.clientId, identityPublicKey: stranger.key.PublicKey()}, want: IslandPairingAnswer{Refusal: IslandPairingRefusalRefused}},
		{island: b, peer: &islandPairingPeer{sidecarId: stranger.sidecarId, clientId: stranger.clientId, identityPublicKey: stranger.key.PublicKey()}, want: IslandPairingAnswer{State: IslandPairingAnswerUnpaired}},
		{island: a, peer: &islandPairingPeer{sidecarId: b.sidecarId, clientId: b.clientId, identityPublicKey: b.key.PublicKey()}, want: IslandPairingAnswer{Refusal: IslandPairingRefusalFailed}},
	} {
		answer := test.island.engine.serve(context.Background(), test.peer, request)
		if answer.State != test.want.State || answer.Refusal != test.want.Refusal {
			t.Errorf("%+v answered %+v", test.want, answer)
		}
	}
	if b.pairingOf(a).State != IslandPairingPaired || !a.pairingOf(b).FilingPending || b.engine.peerRefused(a.sidecarId) || a.engine.peerRefused(b.sidecarId) {
		t.Fatal("a word that is not the peer's took a pairing back")
	}
}

// A Sidecar's own statement drives both: kept while the log is out of reach it lists as waiting, in a later run too, and
// the log's refusal takes the pairing back.
func TestStoragePairFollowsItsPendingStatement(t *testing.T) {
	sidecar, authority, deltaApi := newActTestSidecar(t)
	identity := sidecar.currentIdentity()
	authority.sidecars[identity.SidecarId] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: identity.SidecarId.Bytes()}, MemberId: NewId()}
	islandPairTestIslandMode(t, sidecar)
	peerId, ctx := NewId(), context.Background()
	held, err := sidecar.holdIslandPairingAdmit(ctx, peerId, bridge.TestSigningKey("pair-test-peer").PublicKey(), SidecarActConfirmed, nil)
	if err != nil {
		t.Fatal(err)
	}
	deltaApi.answers = []string{"lost", "refused"}
	if err := held.File(ctx); !errors.Is(err, ErrSidecarActPending) {
		t.Fatalf("a post whose answer was lost: %v", err)
	}
	listed := func() *IslandPairing {
		pairings, err := sidecar.islandPairings().list(ctx)
		if err != nil || len(pairings.Pairings) != 1 || pairings.Pairings[0].PeerId != peerId {
			t.Fatalf("the pairings: %+v %v", pairings, err)
		}
		return pairings.Pairings[0]
	}
	if pairing := listed(); pairing.State != IslandPairingConfirming || !pairing.FilingPending {
		t.Fatalf("while its statement is pending: %+v", pairing)
	}
	sidecar.PostPendingStatements(ctx)
	if pairing := listed(); pairing.State != IslandPairingEnded || !pairing.NotFiled {
		t.Fatalf("once the log refused it: %+v", pairing)
	}
}

// Unpair files this island's revocation and hands it to the peer, retrying until it lands; the receiver refuses the
// peer at once and files its own revocation only at its person's answer, handing nothing back.
func TestStoragePairUnpairHandsOffAndRetries(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := context.Background()
	islandPairTestPair(t, a, b)
	asker := &islandPairingPeer{clientId: a.clientId, sidecarId: a.sidecarId, identityPublicKey: a.key.PublicKey()}
	if answer := b.engine.serve(ctx, asker, &IslandPairingRequest{Form: IslandPairingFormReach}); answer.State != IslandPairingAnswerReach || answer.Reach == nil {
		t.Fatalf("a paired device's reach answered %+v", answer)
	}
	// the peer is away: the revocation files here, and its hand-off waits
	b.offline = true
	posted := len(a.posted)
	if err := a.engine.unpair(ctx, b.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if !a.admissions[b.sidecarId].revoked || a.revokes[b.sidecarId] == nil {
		t.Fatal("unpair filed no revocation")
	}
	if !a.engine.peerRefused(b.sidecarId) {
		t.Fatal("the unpaired peer is not refused here")
	}
	if a.records[sidecarPendingUnpairPrefix+b.sidecarId.String()] == nil {
		t.Fatal("the hand-off was not kept")
	}
	world.clock.awaitTimerWithin(t, 30*time.Second)
	if listed := a.pairingOf(b); listed.State != IslandPairingEnded || !listed.HandOffPending {
		t.Fatalf("the unpaired pairing while its hand-off waits: %+v", listed)
	}
	if !a.listening {
		t.Fatal("an island with a hand-off waiting left evs/store")
	}
	// still away at the first retry
	world.clock.advance(30 * time.Second)
	world.clock.awaitTimerWithin(t, 30*time.Second)
	// back: the next retry lands
	b.offline = false
	world.clock.advance(30 * time.Second)
	a.await("the hand-off", func() bool {
		return a.unpairRecord(sidecarPendingUnpairPrefix, b) == nil && !a.engine.listed(t.Context(), b.sidecarId).HandOffPending
	})
	if listed := a.pairingOf(b); listed.HandOffPending {
		t.Fatalf("the hand-off landed and still lists pending: %+v", listed)
	}
	a.stateLock.Lock()
	unpairs := 0
	for _, form := range a.posted[posted:] {
		if form == IslandPairingFormUnpair {
			unpairs += 1
		}
	}
	a.stateLock.Unlock()
	if unpairs < 2 {
		t.Fatalf("the hand-off was tried %d times", unpairs)
	}
	// the receiver: refused at once, its own revocation waiting for its person
	if !b.engine.peerRefused(a.sidecarId) {
		t.Fatal("the receiver does not refuse the peer that unpaired it")
	}
	if !b.admissions[a.sidecarId].standing || len(b.revokes) != 0 {
		t.Fatal("the receiver filed its revocation with no person's answer")
	}
	if listed := b.pairingOf(a); listed.State != IslandPairingEnded || !listed.UnpairedByPeer {
		t.Fatalf("the receiver's listing: %+v", listed)
	}
	if answer := b.engine.serve(ctx, asker, &IslandPairingRequest{Form: IslandPairingFormReach}); answer.Refusal != IslandPairingRefusalRefused {
		t.Fatalf("an unpaired device's reach answered %+v", answer)
	}
	state := &SidecarStorageState{Mode: string(StorageModeIsland)}
	b.engine.status(state)
	if state.Paired != 0 {
		t.Fatalf("the receiver's status counts %d paired", state.Paired)
	}
	// its person answers: its own revocation files, and nothing is handed back
	handed := len(b.posted)
	if err := b.engine.unpair(ctx, a.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if !b.admissions[a.sidecarId].revoked || b.revokes[a.sidecarId] == nil {
		t.Fatal("the receiver's answer filed no revocation")
	}
	if len(b.posted) != handed || len(b.records) != 0 {
		t.Fatalf("the receiver handed its revocation back: %v, records %d", b.posted[handed:], len(b.records))
	}
	if listed := b.pairingOf(a); listed.UnpairedByPeer || listed.HandOffPending {
		t.Fatalf("the receiver's listing after its answer: %+v", listed)
	}
}

// Even an Unpaired response leaves the hand-off pending when its stream proves a different key.
func TestStoragePairUnpairRefusesConfirmationFromAnotherKey(t *testing.T) {
	peerId := testConfigId("unpair hand-off peer")
	keySha256 := bridge.SigningKeyHash(bridge.TestSigningKey("admitted hand-off peer").PublicKey())
	otherKey := bridge.TestSigningKey("other hand-off peer").PublicKey()
	engine := newIslandPairingEngine(islandPairingDeps{
		clock: newIslandPairTestClock(),
		admission: func(Id) islandPairingAdmission {
			return islandPairingAdmission{revoked: true, identityKeySha256: keySha256}
		},
		candidates: func(context.Context) ([]*IslandPairingCandidate, error) {
			return []*IslandPairingCandidate{{SidecarId: peerId}}, nil
		},
		post: func(ctx context.Context, candidate *IslandPairingCandidate, request *IslandPairingRequest) (*islandPairingPosted, error) {
			if candidate.expectedKeySha256 != keySha256 || request.Form != IslandPairingFormUnpair {
				t.Fatal("the hand-off did not carry the verified admission pin")
			}
			return &islandPairingPosted{
				answer: &IslandPairingAnswer{State: IslandPairingAnswerUnpaired}, identityPublicKey: otherKey,
			}, nil
		},
	})
	t.Cleanup(engine.close)
	if engine.tryHandOff(peerId, []byte("synthetic revocation")) {
		t.Fatal("the unpair response took effect under a different key")
	}
}

// When each island's store denies the other's OPEN after a simultaneous unpair, both revocations stand locally
// and both hand-offs remain pending.
func TestStoragePairConcurrentUnpairsStayPendingAtTheStoresDenials(t *testing.T) {
	islandPairTestConcurrentUnpairs(t, islandPairTestDenied)
}

// As above, the stores refusing the revoked device with their own 403 in place of a denied stream.
func TestStoragePairConcurrentUnpairsStayPendingAtTheStoresRefusals(t *testing.T) {
	islandPairTestConcurrentUnpairs(t, islandPairTestRefused)
}

// a and b, paired, unpair each other at once, their stores meeting a revoked device as refusal says.
func islandPairTestConcurrentUnpairs(t *testing.T, refusal string) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := context.Background()
	islandPairTestPair(t, a, b)
	// both pairing windows close: only the pairing and its hand-offs keep the islands listed
	world.clock.advance(6 * time.Minute)
	a.stateLock.Lock()
	a.storeRefusesRevoked = refusal
	a.stateLock.Unlock()
	b.stateLock.Lock()
	b.storeRefusesRevoked = refusal
	b.stateLock.Unlock()
	// each unpairs the other while the other is away: both revocations file, and both hand-offs wait
	b.setOffline(true)
	if err := a.engine.unpair(ctx, b.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	world.clock.awaitTimerWithin(t, 30*time.Second)
	b.setOffline(false)
	a.setOffline(true)
	if err := b.engine.unpair(ctx, a.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	world.clock.awaitTimers(t, 2, 30*time.Second)
	a.setOffline(false)
	if a.admission(b).standing || b.admission(a).standing || !a.admission(b).revoked || !b.admission(a).revoked {
		t.Fatal("an unpairing filed no revocation")
	}
	// Each try reaches the peer, whose store refuses this device. The hand-offs and records stay pending.
	for range 11 {
		world.clock.advance(30 * time.Second)
		world.clock.awaitTimers(t, 2, 30*time.Second)
	}
	for _, pair := range [][2]*islandPairTestIsland{{a, b}, {b, a}} {
		island, peer := pair[0], pair[1]
		if listed := island.pairingOf(peer); listed.State != IslandPairingEnded || !listed.HandOffPending || listed.UnpairedByPeer {
			t.Fatalf("the listing after the refused hand-off: %+v", listed)
		}
		if !island.engine.peerRefused(peer.sidecarId) || island.admission(peer).standing {
			t.Fatal("an island readmits the peer it unpaired")
		}
		island.stateLock.Lock()
		signed := island.revokes[peer.sidecarId]
		stored, err := decodeIslandPairingUnpair(island.records[sidecarPendingUnpairPrefix+peer.sidecarId.String()])
		listening := island.listening
		island.stateLock.Unlock()
		if err != nil || len(signed) == 0 || !bytes.Equal(stored.signed, signed) || !listening {
			t.Fatal("the refused hand-off lost its durable record or listener")
		}
	}
}

// A refusal by the admitted peer followed by an outage or a changed Hello leaves the signed hand-off pending.
func TestStoragePairHandOffSurvivesMixedFailures(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := context.Background()
	islandPairTestPair(t, a, b)
	world.clock.advance(6 * time.Minute)
	b.setOffline(true)
	if err := a.engine.unpair(ctx, b.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	// Several outages before the first answer.
	for try := 0; try < 6; try++ {
		world.clock.awaitTimerWithin(t, 30*time.Second)
		world.clock.advance(30 * time.Second)
	}
	world.clock.awaitTimerWithin(t, 30*time.Second)
	if listed := a.pairingOf(b); !listed.HandOffPending {
		t.Fatalf("the hand-off ended while the peer was away: %+v", listed)
	}
	// The admitted peer refuses the form while its limits are loading.
	b.stateLock.Lock()
	b.offline = false
	b.allowedErr = islandPairingErr(ErrIslandPairingRefused, "no limits read yet", nil)
	b.stateLock.Unlock()
	world.clock.advance(30 * time.Second)
	world.clock.awaitTimerWithin(t, 30*time.Second)
	// The device then goes away, before returning under a substituted key.
	b.setOffline(true)
	world.clock.advance(30 * time.Second)
	world.clock.awaitTimerWithin(t, 30*time.Second)
	a.stateLock.Lock()
	a.substituted[b.sidecarId] = bridge.TestSigningKey("substituted unpair peer").PublicKey()
	a.stateLock.Unlock()
	b.stateLock.Lock()
	b.offline = false
	b.allowedErr = nil
	b.stateLock.Unlock()
	for range 10 {
		world.clock.advance(30 * time.Second)
		world.clock.awaitTimerWithin(t, 30*time.Second)
	}
	if listed := a.pairingOf(b); !listed.HandOffPending {
		t.Fatalf("the hand-off ended after the refusal and failed retries: %+v", listed)
	}
	a.stateLock.Lock()
	signed := a.revokes[b.sidecarId]
	stored, err := decodeIslandPairingUnpair(a.records[sidecarPendingUnpairPrefix+b.sidecarId.String()])
	delete(a.substituted, b.sidecarId)
	a.stateLock.Unlock()
	if err != nil || len(signed) == 0 || !bytes.Equal(stored.signed, signed) {
		t.Fatal("the retry lost its signed journal record")
	}
	if b.engine.peerRefused(a.sidecarId) || b.unpairRecord(sidecarUnpairedByPrefix, a) != nil {
		t.Fatal("the retry reached the peer under the substituted key")
	}

	// The original key is back. The receiver refuses the peer immediately even while receipt writes fail.
	b.stateLock.Lock()
	b.keepErr = errors.New("the core namespace is full")
	b.stateLock.Unlock()
	for range 4 {
		world.clock.advance(30 * time.Second)
		world.clock.awaitTimerWithin(t, 30*time.Second)
	}
	if listed := a.pairingOf(b); !listed.HandOffPending {
		t.Fatalf("the hand-off ended before the peer saved its receipt: %+v", listed)
	}
	if !b.engine.peerRefused(a.sidecarId) || b.unpairRecord(sidecarUnpairedByPrefix, a) != nil {
		t.Fatal("a failed receipt write lost immediate refusal or left a durable receipt")
	}
	b.stateLock.Lock()
	b.keepErr = nil
	b.stateLock.Unlock()
	world.clock.advance(30 * time.Second)
	a.await("the hand-off", func() bool {
		a.stateLock.Lock()
		defer a.stateLock.Unlock()
		return a.records[sidecarPendingUnpairPrefix+b.sidecarId.String()] == nil
	})
	b.stateLock.Lock()
	taken := b.records[sidecarUnpairedByPrefix+a.sidecarId.String()]
	b.stateLock.Unlock()
	if !bytes.Equal(taken, signed) || !b.engine.peerRefused(a.sidecarId) {
		t.Fatal("the receiver did not take the unpairing")
	}
}

// The route's unpair form takes only a Signed SidecarRevoke{unpaired} of this device under the key the peer's Hello
// verified, from a device this island is paired with.
func TestStoragePairUnpairFormIsVerified(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b, u := world.island("a"), world.island("b"), world.island("u")
	ctx := context.Background()
	islandPairTestPair(t, a, b)
	paired := &islandPairingPeer{clientId: a.clientId, sidecarId: a.sidecarId, identityPublicKey: a.key.PublicKey()}
	for name, revoke := range map[string][]byte{
		"none":            nil,
		"not a Signed":    []byte("not a Signed"),
		"another reason":  islandPairTestSignRevoke(t, a.key, world.networkId, a.sidecarId, b.sidecarId, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED),
		"another device":  islandPairTestSignRevoke(t, a.key, world.networkId, a.sidecarId, u.sidecarId, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED),
		"another network": islandPairTestSignRevoke(t, a.key, NewId(), a.sidecarId, b.sidecarId, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED),
		"another key":     islandPairTestSignRevoke(t, u.key, world.networkId, a.sidecarId, b.sidecarId, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED),
	} {
		if answer := b.engine.serve(ctx, paired, &IslandPairingRequest{Form: IslandPairingFormUnpair, Revoke: revoke}); answer.Refusal != IslandPairingRefusalRefused {
			t.Errorf("%s: the unpair form answered %+v", name, answer)
		}
	}
	// a device this island is not paired with unpairs nothing
	stranger := &islandPairingPeer{clientId: u.clientId, sidecarId: u.sidecarId, identityPublicKey: u.key.PublicKey()}
	if answer := b.engine.serve(ctx, stranger, &IslandPairingRequest{Form: IslandPairingFormUnpair, Revoke: u.signUnpaired(b.sidecarId)}); answer.Refusal != IslandPairingRefusalRefused {
		t.Fatalf("an unpaired device's unpair form answered %+v", answer)
	}
	if answer := b.engine.serve(ctx, stranger, &IslandPairingRequest{Form: IslandPairingFormReach}); answer.Refusal != IslandPairingRefusalRefused {
		t.Fatalf("an unpaired device's reach answered %+v", answer)
	}
	if b.engine.peerRefused(a.sidecarId) || b.engine.peerRefused(u.sidecarId) {
		t.Fatal("a refused unpair form refused a peer")
	}
	// the true one lands, with pairing closed on the receiver
	world.clock.advance(6 * time.Minute)
	if answer := b.engine.serve(ctx, paired, &IslandPairingRequest{Form: IslandPairingFormUnpair, Revoke: a.signUnpaired(b.sidecarId)}); answer.State != IslandPairingAnswerUnpaired {
		t.Fatalf("a paired device's unpair form answered %+v", answer)
	}
	if !b.engine.peerRefused(a.sidecarId) {
		t.Fatal("the unpair form refused nothing")
	}
	// and the forms that need pairing open are closed to it
	if answer := b.engine.serve(ctx, stranger, &IslandPairingRequest{Form: IslandPairingFormOffer}); answer.Refusal != IslandPairingRefusalClosed {
		t.Fatalf("an offer with pairing closed answered %+v", answer)
	}
}

// A restart keeps what an unpairing owes: the hand-off goes again, and the receiver still refuses the peer whose
// unpairing it took.
func TestStoragePairUnpairSurvivesARestart(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := context.Background()
	islandPairTestPair(t, a, b)
	b.offline = true
	if err := a.engine.unpair(ctx, b.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	world.clock.awaitTimerWithin(t, 30*time.Second)
	// At restart, storage reconciliation resumes the kept hand-off.
	a.start()
	b.setOffline(false)
	if err := a.engine.syncListen(); err != nil {
		t.Fatal(err)
	}
	a.await("the hand-off after the restart", func() bool {
		a.stateLock.Lock()
		defer a.stateLock.Unlock()
		return a.records[sidecarPendingUnpairPrefix+b.sidecarId.String()] == nil
	})
	if !a.engine.peerRefused(b.sidecarId) {
		t.Fatal("the restarted island forgot whom it unpaired")
	}
	if b.records[sidecarUnpairedByPrefix+a.sidecarId.String()] == nil {
		t.Fatal("the receiver kept no record of the unpairing")
	}
	// the receiver restarts before its person answered
	b.start()
	if !b.engine.peerRefused(a.sidecarId) {
		t.Fatal("the restarted receiver admits the peer that unpaired it")
	}
	if listed := b.pairingOf(a); !listed.UnpairedByPeer {
		t.Fatalf("the restarted receiver's listing: %+v", listed)
	}
	if err := b.engine.unpair(ctx, a.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if len(b.records) != 0 || !b.admissions[a.sidecarId].revoked {
		t.Fatalf("the receiver's answer after a restart: records %d, revoked %v", len(b.records), b.admissions[a.sidecarId].revoked)
	}
}

// A failed save files nothing. A prepared act and a lost append reply both restart with the same Signed bytes.
func TestStoragePairUnpairReplaysExactLocalRevokeBeforeDelivery(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := t.Context()
	islandPairTestPair(t, a, b)
	saveErr := errors.New("journal write failed")
	a.keepErr = saveErr
	if err := a.engine.unpair(ctx, b.sidecarId, SidecarActConfirmed, nil); !errors.Is(err, saveErr) {
		t.Fatalf("an unsaved unpairing returned %v", err)
	}
	if a.unpairRecord(sidecarPendingUnpairPrefix, b) != nil || !a.admission(b).standing || b.engine.peerRefused(a.sidecarId) {
		t.Fatal("an unsaved unpairing changed either island")
	}
	a.keepErr = nil
	a.applyErr = errors.New("local log unavailable")
	if err := a.engine.unpair(ctx, b.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	world.clock.awaitTimerWithin(t, 30*time.Second)
	prepared, err := decodeIslandPairingUnpair(a.unpairRecord(sidecarPendingUnpairPrefix, b))
	if err != nil || prepared.flags != 0 || !a.admission(b).standing || b.engine.peerRefused(a.sidecarId) {
		t.Fatalf("the prepared unpair was filed or handed off: %+v, %v", prepared, err)
	}
	a.start()
	world.clock.advance(30 * time.Second)
	a.stateLock.Lock()
	a.applyErr = nil
	a.applyReplyErr = errors.New("local append reply lost")
	a.stateLock.Unlock()
	if err := a.engine.syncListen(); err != nil {
		t.Fatal(err)
	}
	world.clock.awaitTimerWithin(t, 30*time.Second)
	if !a.admission(b).revoked || b.engine.peerRefused(a.sidecarId) {
		t.Fatal("a lost local append reply allowed delivery before exact proof")
	}
	a.start()
	world.clock.advance(30 * time.Second)
	a.stateLock.Lock()
	a.applyReplyErr = nil
	a.stateLock.Unlock()
	if err := a.engine.syncListen(); err != nil {
		t.Fatal(err)
	}
	a.await("the exact journal replay and hand-off", func() bool {
		return a.unpairRecord(sidecarPendingUnpairPrefix, b) == nil
	})
	a.stateLock.Lock()
	applies, signs := a.revokeApplies, a.revokeSigns
	a.stateLock.Unlock()
	if applies != 1 || signs != 2 || !bytes.Equal(b.unpairRecord(sidecarUnpairedByPrefix, a), prepared.signed) {
		t.Fatalf("replay signed %d times and applied %d entries, or handed off different bytes", signs, applies)
	}
}

// A saved incoming refusal survives an unreadable journal and a restart with its reciprocal local revoke pending.
func TestStoragePairUnpairKeepsIncomingRefusalThroughLocalFailure(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := t.Context()
	islandPairTestPair(t, a, b)
	if err := a.engine.unpair(ctx, b.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	a.await("the outgoing hand-off", func() bool { return a.unpairRecord(sidecarPendingUnpairPrefix, b) == nil })
	received := b.unpairRecord(sidecarUnpairedByPrefix, a)
	b.start()
	b.loadErr = errors.New("unpair journal temporarily unreadable")
	if !b.engine.peerRefused(a.sidecarId) || !b.admission(a).standing {
		t.Fatal("an unreadable journal reopened access under a standing admission")
	}
	caller := &islandPairingPeer{clientId: a.clientId, sidecarId: a.sidecarId, identityPublicKey: a.key.PublicKey()}
	if answer := b.engine.serve(ctx, caller, &IslandPairingRequest{Form: IslandPairingFormReach}); answer.Reach != nil {
		t.Fatal("a previously refused peer reached an island with an unreadable journal")
	}
	b.loadErr = nil
	b.applyErr = errors.New("local log unavailable")
	if err := b.engine.unpair(ctx, a.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	world.clock.awaitTimerWithin(t, 30*time.Second)
	pending, err := decodeIslandPairingUnpair(b.unpairRecord(sidecarPendingUnpairPrefix, a))
	if err != nil || pending.flags != islandUnpairInTurn || len(received) == 0 ||
		!bytes.Equal(b.unpairRecord(sidecarUnpairedByPrefix, a), received) {
		t.Fatalf("the reciprocal decision discarded the incoming refusal: %v", err)
	}
	b.start()
	world.clock.advance(30 * time.Second)
	b.stateLock.Lock()
	b.applyErr = nil
	b.stateLock.Unlock()
	if err := b.engine.syncListen(); err != nil {
		t.Fatal(err)
	}
	b.await("the reciprocal revoke", func() bool { return b.unpairRecord(sidecarPendingUnpairPrefix, a) == nil })
	if !b.admission(a).revoked || !b.engine.peerRefused(a.sidecarId) ||
		b.unpairRecord(sidecarUnpairedByPrefix, a) != nil || a.unpairRecord(sidecarUnpairedByPrefix, b) != nil {
		t.Fatal("the reciprocal revoke lost the refusal or started a hand-off back")
	}
}

// Once the peer acknowledges, journal cleanup survives follower lag and a failed delete without resending.
func TestStoragePairUnpairRetriesOnlyCleanupAfterAcknowledgement(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := t.Context()
	islandPairTestPair(t, a, b)
	a.applyViewLag = true
	a.dropErr = errors.New("unpair journal delete failed")
	if err := a.engine.unpair(ctx, b.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	world.clock.awaitTimerWithin(t, 30*time.Second)
	pending, err := decodeIslandPairingUnpair(a.unpairRecord(sidecarPendingUnpairPrefix, b))
	if err != nil || pending.flags != islandUnpairApplied|islandUnpairAcknowledged || !a.admission(b).standing {
		t.Fatalf("the acknowledged work was lost while the authority lagged: %v", err)
	}
	if err := b.engine.unpair(ctx, a.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	a.start()
	world.clock.advance(30 * time.Second)
	if err := a.engine.syncListen(); err != nil {
		t.Fatal(err)
	}
	world.clock.awaitTimerWithin(t, 30*time.Second)
	if !a.engine.peerRefused(b.sidecarId) {
		t.Fatal("the restart reopened pairing access while the local authority lagged")
	}
	a.stateLock.Lock()
	admission := a.admissions[b.sidecarId]
	admission.standing, admission.revoked = false, true
	a.admissions[b.sidecarId] = admission
	posts := len(a.posted)
	a.stateLock.Unlock()
	world.clock.advance(30 * time.Second)
	world.clock.awaitTimerWithin(t, 30*time.Second)
	if a.unpairRecord(sidecarPendingUnpairPrefix, b) == nil {
		t.Fatal("a failed delete lost the acknowledged journal record")
	}
	a.stateLock.Lock()
	a.dropErr = nil
	a.stateLock.Unlock()
	world.clock.advance(30 * time.Second)
	a.await("the acknowledged unpair cleanup", func() bool {
		return a.unpairRecord(sidecarPendingUnpairPrefix, b) == nil
	})
	a.stateLock.Lock()
	after := len(a.posted)
	a.stateLock.Unlock()
	if after != posts {
		t.Fatalf("cleanup dispatched %d more pairing requests", after-posts)
	}
}

// A receipt write held while the person revokes the peer cannot resurrect the notice after cleanup.
func TestStoragePairUnpairSerializesReceiptAndLocalCleanup(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	islandPairTestPair(t, a, b)
	ctx, cancel := context.WithTimeout(t.Context(), testClockCheckGuardTimeout)
	defer cancel()
	select {
	case <-b.changes:
	default:
	}
	receiptPut, releaseReceipt := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releaseReceipt) }) }
	defer release()
	keep := b.engine.deps.keepUnpair
	b.engine.deps.keepUnpair = func(prefix string, peerId Id, record []byte) error {
		if prefix == sidecarUnpairedByPrefix {
			close(receiptPut)
			<-releaseReceipt
		}
		return keep(prefix, peerId, record)
	}
	signedLocally := make(chan struct{})
	sign := b.engine.deps.signRevoke
	b.engine.deps.signRevoke = func(ctx context.Context, peerId Id, origin SidecarActOrigin, check SidecarPresenceCheck) ([]byte, error) {
		signed, err := sign(ctx, peerId, origin, check)
		close(signedLocally)
		return signed, err
	}
	caller := &islandPairingPeer{clientId: a.clientId, sidecarId: a.sidecarId, identityPublicKey: a.key.PublicKey()}
	request := &IslandPairingRequest{Form: IslandPairingFormUnpair, Revoke: a.signUnpaired(b.sidecarId)}
	received := make(chan *IslandPairingAnswer, 1)
	go func() { received <- b.engine.serve(ctx, caller, request) }()
	select {
	case <-receiptPut:
	case <-ctx.Done():
		t.Fatal("the incoming unpairing never reached the receipt write")
	}
	select {
	case <-b.changes:
		t.Fatal("the receiver announced a receipt before saving it")
	default:
	}
	finished := make(chan error, 1)
	go func() { finished <- b.engine.unpair(ctx, a.sidecarId, SidecarActConfirmed, nil) }()
	select {
	case <-signedLocally:
	case <-ctx.Done():
		t.Fatal("the local revocation was not signed")
	}
	if b.admission(a).revoked {
		t.Fatal("the local revoke passed an in-flight receipt save")
	}
	release()
	select {
	case answer := <-received:
		if answer.State != IslandPairingAnswerUnpaired {
			t.Fatalf("the incoming unpair answered %+v", answer)
		}
	case <-ctx.Done():
		t.Fatal("the incoming request did not finish")
	}
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("reciprocal cleanup did not finish")
	}
	b.start()
	if answer := b.engine.serve(ctx, caller, request); answer.State != IslandPairingAnswerUnpaired {
		t.Fatalf("a duplicate revoke answered %+v", answer)
	}
	if b.unpairRecord(sidecarUnpairedByPrefix, a) != nil || b.unpairRecord(sidecarPendingUnpairPrefix, a) != nil {
		t.Fatal("the receipt or the duplicate resurrected completed unpair work")
	}
}

// An expired local intent waits for fresh confirmation while its refusal survives restart.
func TestStoragePairUnpairReconfirmsOnlyExpiredUnfiledWork(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := t.Context()
	islandPairTestPair(t, a, b)
	a.applyErr = errors.New("local log unavailable")
	if err := a.engine.unpair(ctx, b.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	world.clock.awaitTimerWithin(t, 30*time.Second)
	first, err := decodeIslandPairingUnpair(a.unpairRecord(sidecarPendingUnpairPrefix, b))
	if err != nil || first.flags != 0 {
		t.Fatalf("the first unpair was not kept as prepared: %v", err)
	}
	a.stateLock.Lock()
	a.applyErr = errIslandPairingUnpairExpired
	a.stateLock.Unlock()
	world.clock.advance(8 * 24 * time.Hour)
	a.await("the expired unpair awaits confirmation", func() bool {
		a.engine.stateLock.Lock()
		running := a.engine.handingOff[b.sidecarId]
		a.engine.stateLock.Unlock()
		return !running && a.pairingOf(b).UnpairNeedsConfirmation
	})
	a.start()
	if err := a.engine.syncListen(); err != nil {
		t.Fatal(err)
	}
	if !a.engine.peerRefused(b.sidecarId) || !a.pairingOf(b).UnpairNeedsConfirmation || !a.admission(b).standing {
		t.Fatal("restart lost the refusal or applied the expired intent")
	}
	if err := a.engine.unpair(ctx, b.sidecarId, SidecarActUnconfirmed, nil); !errors.Is(err, ErrSidecarActMode) {
		t.Fatalf("an unconfirmed retry answered %v", err)
	}
	a.stateLock.Lock()
	a.applyErr = nil
	a.stateLock.Unlock()
	if err := a.engine.unpair(ctx, b.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	a.await("the newly confirmed revoke reaches the peer", func() bool {
		return a.unpairRecord(sidecarPendingUnpairPrefix, b) == nil
	})
	received := b.unpairRecord(sidecarUnpairedByPrefix, a)
	a.stateLock.Lock()
	applied, signs := a.revokes[b.sidecarId], a.revokeSigns
	a.stateLock.Unlock()
	if signs != 2 || len(received) == 0 || bytes.Equal(first.signed, received) || !bytes.Equal(received, applied) {
		t.Fatal("confirmation failed to replace the expired bytes with the exact new revoke")
	}
}

// An applied revoke survives its signing deadline and a duplicate confirmation.
func TestStoragePairUnpairDeliversAppliedBytesAfterExpiration(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := t.Context()
	islandPairTestPair(t, a, b)
	b.setOffline(true)
	if err := a.engine.unpair(ctx, b.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	world.clock.awaitTimerWithin(t, 30*time.Second)
	first, err := decodeIslandPairingUnpair(a.unpairRecord(sidecarPendingUnpairPrefix, b))
	if err != nil || first.flags != islandUnpairApplied {
		t.Fatalf("the local revoke did not apply: %v", err)
	}
	world.clock.advance(8 * 24 * time.Hour)
	world.clock.awaitTimerWithin(t, 30*time.Second)
	if err := a.engine.unpair(ctx, b.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	b.setOffline(false)
	world.clock.advance(30 * time.Second)
	a.await("the original applied revoke reaches the peer", func() bool {
		return a.unpairRecord(sidecarPendingUnpairPrefix, b) == nil
	})
	if received := b.unpairRecord(sidecarUnpairedByPrefix, a); !bytes.Equal(received, first.signed) {
		t.Fatal("the applied revoke was replaced after expiration")
	}
}

// One running Sidecar can change enrollment. Each session restores only its network's refusals.
func TestStoragePairJournalBelongsToTheOpenNetwork(t *testing.T) {
	device, _, _ := newActTestSidecar(t)
	oldSecrets := device.currentCoreSecrets()
	oldPeer, newPeer := NewId(), NewId()
	if err := keepUnpairRecord(oldSecrets, sidecarUnpairedByPrefix, oldPeer, []byte("old refusal")); err != nil {
		t.Fatal(err)
	}
	old := device.islandPairings()
	if !old.peerRefused(oldPeer) || old.peerRefused(newPeer) {
		t.Fatal("the first engine did not restore its own journal")
	}
	newIdentity := device.currentIdentity()
	newIdentity.NetworkId = NewId()
	_, newSecrets := newIdentityTestSecrets(t, newIdentity.NetworkId)
	if err := keepUnpairRecord(newSecrets, sidecarUnpairedByPrefix, newPeer, []byte("new refusal")); err != nil {
		t.Fatal(err)
	}
	device.setIdentity(newSecrets, newIdentity)
	current := device.islandPairings()
	if current == old || old.ctx.Err() == nil || !current.peerRefused(newPeer) || current.peerRefused(oldPeer) {
		t.Fatal("switching enrollment skipped the new journal or kept the old engine live")
	}
	if err := old.keepLocalUnpair(newPeer, islandPairingUnpair{signed: []byte("old work")}); !errors.Is(err, context.Canceled) {
		t.Fatalf("a stale engine changed journal state: %v", err)
	}
	if records, err := unpairRecords(newSecrets, sidecarPendingUnpairPrefix); err != nil || len(records) != 0 {
		t.Fatalf("another session wrote a pending record into the new network: %v, %v", records, err)
	}
	device.closeIslandPairings()
	reopened := device.islandPairings()
	if reopened == current || current.ctx.Err() == nil || !reopened.peerRefused(newPeer) {
		t.Fatal("reopening the same network reused stale pairing state")
	}
	t.Cleanup(device.closeIslandPairings)
}

// A real Sidecar's half: the admission a confirm signs is SidecarAdmit{bit 5} of the peer's key under this device's
// member, held in memory alone. Dropped, as at a kill, it leaves no pending record and no post; filed, it is kept and
// posted once.
func TestStoragePairHeldAdmitLeavesNothingUntilFiled(t *testing.T) {
	sidecar, authority, deltaApi := newActTestSidecar(t)
	identity := sidecar.currentIdentity()
	memberId := NewId()
	authority.sidecars[identity.SidecarId] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: identity.SidecarId.Bytes()}, MemberId: memberId}
	peerId, peerKey := NewId(), bridge.TestSigningKey("pair-test-peer").PublicKey()
	ctx := context.Background()
	if _, err := sidecar.holdIslandPairingAdmit(ctx, peerId, peerKey, SidecarActMcp, nil); !errors.Is(err, ErrSidecarActMode) {
		t.Fatalf("an admission held from mcp: %v", err)
	}
	// held and then dropped, as a kill, a mismatch or the window's close drops it: no record and no post
	if _, err := sidecar.holdIslandPairingAdmit(ctx, peerId, peerKey, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	pending, err := sidecar.pendingStatements()
	if err != nil || len(pending) != 0 || len(deltaApi.postsSoFar()) != 0 {
		t.Fatalf("a held admission left %d pending and %d posts: %v", len(pending), len(deltaApi.postsSoFar()), err)
	}
	held, err := sidecar.holdIslandPairingAdmit(ctx, peerId, peerKey, SidecarActConfirmed, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := held.File(ctx); err != nil {
		t.Fatal(err)
	}
	posts := deltaApi.postsSoFar()
	if len(posts) != 1 {
		t.Fatalf("%d posts", len(posts))
	}
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(posts[0], signed); err != nil {
		t.Fatal(err)
	}
	if bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT {
		t.Fatalf("the post is type %d", signed.GetType())
	}
	admit := &protocol.SidecarAdmit{}
	if err := proto.Unmarshal(signed.GetBody(), admit); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(admit.GetSidecarId(), peerId.Bytes()) || !bytes.Equal(admit.GetIdentityPublicKey(), peerKey) ||
		admit.GetCapabilities() != uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED) || !bytes.Equal(admit.GetMemberId(), memberId.Bytes()) ||
		len(admit.GetTagIds()) != 0 || admit.GetEphemeral() || admit.GetNotAfter() != 0 {
		t.Fatalf("the admission filed: %+v", admit)
	}
	// filed once
	if err := held.File(ctx); !errors.Is(err, ErrSidecarActState) {
		t.Fatalf("a second filing: %v", err)
	}
	// a device whose own admission names no member holds none
	delete(authority.sidecars, identity.SidecarId)
	if _, err := sidecar.holdIslandPairingAdmit(ctx, peerId, peerKey, SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarActNoAuthority) {
		t.Fatalf("an admission by a device with no member: %v", err)
	}
}

// A pairing reads paired once its admission is filed, and the device's next dial asks its own state who is paired. The
// follower reads the entry from the log on its own time, so filing waits for it.
func TestStoragePairFiledAdmitIsInTheDevicesStateAtOnce(t *testing.T) {
	sidecar, authority, deltaApi := newActTestSidecar(t)
	identity := sidecar.currentIdentity()
	authority.sidecars[identity.SidecarId] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: identity.SidecarId.Bytes()}, MemberId: NewId()}
	world := newTestConfigClientWorld(t)
	world.publish()
	client := world.client(nil)
	world.caughtUp(client)
	sidecar.configFollower.Store(&SidecarConfigFollower{
		state: NewMonitorValue(SidecarConfigFollowerStanding), args: &SidecarConfigFollowerArgs{Heads: world.heads}, client: client,
	})
	t.Cleanup(func() { sidecar.configFollower.Store((*SidecarConfigFollower)(nil)) })

	held, err := sidecar.holdIslandPairingAdmit(t.Context(), NewId(), bridge.TestSigningKey("pair-test-peer").PublicKey(), SidecarActConfirmed, nil)
	if err != nil {
		t.Fatal(err)
	}
	// the island's log takes the admission, and nothing tells the follower
	peer := world.net.admitPaired("pair-test-peer")
	world.publish()
	if client.Authority().Admission(peer.sidecarId) != nil {
		t.Fatal("the follower read the entry before the filing answered")
	}
	// the post's answer names the entry's position
	deltaApi.n = world.net.n - 101
	if err := held.File(t.Context()); err != nil {
		t.Fatal(err)
	}
	if client.Authority().Admission(peer.sidecarId) == nil {
		t.Fatalf("filed at %d, the device's own state stands at %d without the peer", world.net.n, client.Pin().GetVersion())
	}
}

// The Sidecar's unpairing signs SidecarRevoke{unpaired} for the peer to verify, and keeps no API removal.
// The keychain stores both unpairing record types.
func TestStoragePairRevokeIsSignedBeforeFiling(t *testing.T) {
	sidecar, _, deltaApi := newActTestSidecar(t)
	identity := sidecar.currentIdentity()
	islandPairTestIslandMode(t, sidecar)
	peerId := NewId()
	ctx := context.Background()
	if _, err := sidecar.signIslandPairingRevoke(ctx, peerId, SidecarActUnconfirmed, nil); !errors.Is(err, ErrSidecarActMode) {
		t.Fatalf("an unconfirmed unpairing: %v", err)
	}
	signed, err := sidecar.signIslandPairingRevoke(ctx, peerId, SidecarActConfirmed, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyIslandPairingRevoke(signed, identity.IdentityPublicKey, identity.NetworkId, identity.SidecarId, peerId); err != nil {
		t.Fatalf("the peer does not verify the unpairing: %v", err)
	}
	if err := verifyIslandPairingRevoke(signed, identity.IdentityPublicKey, identity.NetworkId, identity.SidecarId, NewId()); err == nil {
		t.Fatal("the unpairing verified for another device")
	}
	if posts := deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("signing an unpairing posted %d statements before its journal write", len(posts))
	}
	removes, err := sidecar.pendingRemoves()
	if err != nil || len(removes) != 0 {
		t.Fatalf("an unpairing kept %d removals at api: %v", len(removes), err)
	}
	// the records
	for _, prefix := range []string{sidecarPendingUnpairPrefix, sidecarUnpairedByPrefix} {
		if err := keepUnpairRecord(sidecar.currentCoreSecrets(), prefix, peerId, signed); err != nil {
			t.Fatal(err)
		}
		records, err := unpairRecords(sidecar.currentCoreSecrets(), prefix)
		if err != nil || len(records) != 1 || !bytes.Equal(records[peerId], signed) {
			t.Fatalf("%s: %d records: %v", prefix, len(records), err)
		}
		if err := dropUnpairRecord(sidecar.currentCoreSecrets(), prefix, peerId); err != nil {
			t.Fatal(err)
		}
		if records, err := unpairRecords(sidecar.currentCoreSecrets(), prefix); err != nil || len(records) != 0 {
			t.Fatalf("%s after the drop: %d records: %v", prefix, len(records), err)
		}
	}
}

// The Sidecar's own word on where pairing is allowed and what its config holds of a peer.
func TestStoragePairSidecarReadsItsModeAndConfig(t *testing.T) {
	sidecar, authority, _ := newActTestSidecar(t)
	identity := sidecar.currentIdentity()
	networkId := identity.NetworkId
	sidecar.stateLock.Lock()
	sidecar.networkId = &networkId
	sidecar.stateLock.Unlock()
	setTier := func(limits *QuotaLimits) {
		sidecar.storage.stateLock.Lock()
		sidecar.storage.limits.limits = limits
		sidecar.storage.limits.networkId = &networkId
		sidecar.storage.stateLock.Unlock()
	}
	// no limits read yet, then Pro: refused
	if err := sidecar.islandPairingAllowed(); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("pairing before the limits are read: %v", err)
	}
	setTier(&QuotaLimits{Tier: "pro"})
	if err := sidecar.islandPairingAllowed(); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("pairing on Pro: %v", err)
	}
	if _, err := sidecar.OpenIslandPairing(SidecarActConfirmed); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("open on Pro: %v", err)
	}
	if _, err := sidecar.IslandPairings(context.Background()); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("the list on Pro: %v", err)
	}
	setTier(&QuotaLimits{Tier: storageTierCommunity})
	if sidecarSettingsLeg == sidecarLegWorker {
		// a browser's island pairs with none (D-SDK-40): the native legs read the rest
		if err := sidecar.islandPairingAllowed(); !errors.Is(err, ErrIslandPairingRefused) {
			t.Fatalf("pairing on a browser's Community island: %v", err)
		}
		return
	}
	if err := sidecar.islandPairingAllowed(); err != nil {
		t.Fatalf("pairing on a Community island: %v", err)
	}
	// the config: a paired peer, one of this island's own, a revoked one and a stranger
	memberId := NewId()
	paired, own, revoked, stranger := NewId(), NewId(), NewId(), NewId()
	key := bridge.TestSigningKey("pair-test-config").PublicKey()
	keySha256 := bridge.SigningKeyHash(key)
	authority.sidecars[identity.SidecarId] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: identity.SidecarId.Bytes()}, MemberId: memberId}
	authority.sidecars[paired] = &AclSidecar{MemberId: memberId, Row: &bridge.SidecarRow{
		SidecarId: paired.Bytes(), IdentityKeySha256: keySha256[:], Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED),
	}}
	authority.sidecars[own] = &AclSidecar{MemberId: memberId, Row: &bridge.SidecarRow{SidecarId: own.Bytes(), IdentityKeySha256: keySha256[:]}}
	authority.sidecars[revoked] = &AclSidecar{MemberId: memberId, Row: &bridge.SidecarRow{
		SidecarId: revoked.Bytes(), IdentityKeySha256: keySha256[:], Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED), RevokedAt: 9,
	}}
	if admission := sidecar.islandPairingAdmission(paired); !admission.standing || admission.revoked || admission.other || admission.identityKeySha256 != keySha256 {
		t.Fatalf("a paired peer reads %+v", admission)
	}
	if admission := sidecar.islandPairingAdmission(own); admission.standing || !admission.other {
		t.Fatalf("this island's own device reads %+v", admission)
	}
	if admission := sidecar.islandPairingAdmission(revoked); admission.standing || !admission.revoked {
		t.Fatalf("a revoked peer reads %+v", admission)
	}
	if admission := sidecar.islandPairingAdmission(stranger); admission.standing || admission.revoked || admission.other {
		t.Fatalf("a stranger reads %+v", admission)
	}
	peers := sidecar.PairedPeers()
	if len(peers) != 1 || peers[0].SidecarId != paired || peers[0].IdentityKeySha256 != keySha256 {
		t.Fatalf("the paired peers: %+v", peers)
	}
	// the engine, made by the calls above, registered the status's "pairing" source
	state := sidecar.StorageStatus()
	if state.Paired != 1 {
		t.Fatalf("the status counts %d paired", state.Paired)
	}
	// the peer hands its unpairing: refused here at once, it leaves the paired peers, which reach reads, though this
	// island's own revocation waits for its person and the config still admits it
	revoke := islandPairTestSignRevoke(t, bridge.TestSigningKey("pair-test-config"), identity.NetworkId, paired, identity.SidecarId, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED)
	answer := sidecar.islandPairings().serve(context.Background(), &islandPairingPeer{clientId: NewId(), sidecarId: paired, identityPublicKey: key},
		&IslandPairingRequest{Form: IslandPairingFormUnpair, Revoke: revoke})
	if answer.State != IslandPairingAnswerUnpaired {
		t.Fatalf("the peer's unpairing answered %+v", answer)
	}
	if admission := sidecar.islandPairingAdmission(paired); !admission.standing {
		t.Fatalf("the config moved before the person answered: %+v", admission)
	}
	if peers := sidecar.PairedPeers(); len(peers) != 0 {
		t.Fatalf("the paired peers after the peer unpaired: %+v", peers)
	}
	if state := sidecar.StorageStatus(); state.Paired != 0 {
		t.Fatalf("the status counts %d paired after the peer unpaired", state.Paired)
	}
	if !sidecar.IslandPairingPeerRefused(paired) {
		t.Fatal("the peer that unpaired this device is not refused")
	}
}

// Old confirmations cannot reactivate a revoked pair. Clean up the hand-off, then compare again on both islands.
func TestStoragePairAfterExplicitUnpair(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a, b := world.island("a"), world.island("b")
	ctx := context.Background()
	islandPairTestPair(t, a, b)
	if err := a.engine.unpair(ctx, b.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	a.await("the hand-off", func() bool {
		a.engine.stateLock.Lock()
		defer a.engine.stateLock.Unlock()
		return !a.engine.handingOff[b.sidecarId] && a.engine.entries[b.sidecarId].unpair == nil
	})
	if _, err := b.engine.start(ctx, a.sidecarId, SidecarActConfirmed); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("paired before answering the unpairing: %v", err)
	}
	if err := b.engine.unpair(ctx, a.sidecarId, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if err := islandPairingAdmissionCheck(a.admission(b), a.key.PublicKey()); !errors.Is(err, ErrIslandPairingRefused) {
		t.Fatalf("another key could replace an unpaired one: %v", err)
	}
	if _, err := a.engine.start(ctx, b.sidecarId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := b.engine.start(ctx, a.sidecarId, SidecarActConfirmed); err != nil {
		t.Fatal(err)
	}
	if _, err := a.engine.confirm(ctx, b.sidecarId, true, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if a.admission(b).standing || b.admission(a).standing || !a.engine.peerRefused(b.sidecarId) || !b.engine.peerRefused(a.sidecarId) {
		t.Fatal("one confirmation restored the old pair")
	}
	if _, err := b.engine.confirm(ctx, a.sidecarId, true, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if !a.admission(b).standing || !b.admission(a).standing || a.engine.peerRefused(b.sidecarId) || b.engine.peerRefused(a.sidecarId) {
		t.Fatal("a fresh pairing did not restore reach")
	}
}

// The window a person opened closes at the time they were shown, also on a device that slept through it: its timers
// and its own clock stand still while it sleeps, so the island went on taking a pairing for as long as it had slept.
func TestStoragePairWindowClosesOverADevicesSleep(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a := world.island("a")
	at := time.Now()
	world.clock.set(at)
	until, err := a.engine.open(SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	timeout := until.Sub(at)

	world.clock.set(testClockSlept(t, at, time.Second, timeout-2*time.Second))
	if !a.engine.isOpen() {
		t.Fatal("the window closed a second before its end")
	}
	world.clock.set(testClockSlept(t, at, time.Second, timeout))
	if a.engine.isOpen() {
		t.Fatal("the window stood past the end shown to the person, by the time the device had slept")
	}
}

// The check a device makes as it wakes follows the end of a window it slept past, once: the island is listed no longer
// and the storage status hears of it, though the timer that would have said so slept too, and also where somebody asked
// for the window first. A check inside the window ends nothing.
func TestStoragePairWindowEndsAtTheCheckAfterASleep(t *testing.T) {
	world := newIslandPairTestWorld(t)
	a := world.island("a")
	at := time.Now()
	world.clock.set(at)
	until, err := a.engine.open(SidecarActConfirmed)
	if err != nil {
		t.Fatal(err)
	}
	timeout := until.Sub(at)
	timers := world.clock.timersWithin(timeout)
	listed := func() bool {
		a.stateLock.Lock()
		defer a.stateLock.Unlock()
		return a.listening
	}

	world.clock.set(testClockSlept(t, at, time.Second, timeout-2*time.Second))
	a.engine.checkClock()
	if !a.engine.isOpen() || !listed() || world.clock.timersWithin(timeout) != timers {
		t.Fatal("a check inside the window ended it")
	}
	world.clock.set(testClockSlept(t, at, time.Second, timeout))
	if a.engine.isOpen() || !listed() {
		t.Fatal("a question for the window is not what ends its listing")
	}
	a.engine.checkClock()
	a.await("the end of the island's listing", func() bool { return !listed() })
	if left := world.clock.timersWithin(timeout); left != timers-1 {
		t.Errorf("%d of %d timers left: the end would be followed twice", left, timers)
	}
	a.engine.checkClock()
}

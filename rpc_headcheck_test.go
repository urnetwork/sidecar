//go:build !sidecar_http && !js

// HeadCheck's transport between dispatchers (PROTO-M2-03): exchanges reconcile both ways and witness,
// lists rotate so a ref fork past one message's 16 shows within ceil(refs/16) exchanges, a message at
// its caps is two envelopes, proofs serve at exactly their settings cap (1 MiB by default) and answer NOT_FOUND one entry over, a
// phone's 1 MiB retain serves, an api silent past HeadCheckFetchTimeout moves to a proof request, the first
// exchange per hour starts one HeadCheck, a read_only peer answers, and a suspended peer passes Hello
// and answers but witnesses nothing. Sources are in memory, on synthetic chains, on the sides' clocks.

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

// The size every synthetic entry is marshalled to, so a proof's byte count is entries × this.
const testHeadEntryByteCount = 1024

// One network's authorization log as api holds it: a chain's entries through a tip, which api withholds
// from a device past a position.
type testHeadCheckApi struct {
	networkId Id

	stateLock     sync.Mutex
	chain         testHeadChain
	tip           uint64
	withheldAfter map[Id]uint64
}

func newTestHeadCheckApi(networkId Id, chain testHeadChain, tip uint64) *testHeadCheckApi {
	return &testHeadCheckApi{networkId: networkId, chain: chain, tip: tip, withheldAfter: map[Id]uint64{}}
}

// The last position api serves the device.
func (self *testHeadCheckApi) servedTip(sidecarId Id) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if withheldAfter, withheld := self.withheldAfter[sidecarId]; withheld {
		return min(self.tip, withheldAfter)
	}
	return self.tip
}

func (self *testHeadCheckApi) withhold(sidecarId Id, after uint64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.withheldAfter[sidecarId] = after
}

func (self *testHeadCheckApi) serve(sidecarId Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.withheldAfter, sidecarId)
}

// Entry n of chain, marshalled to exactly testHeadEntryByteCount: its body names the chain that wrote it,
// padded.
func testHeadEntry(networkId Id, chain testHeadChain, n uint64) []byte {
	name := chain.name
	if n <= chain.forkAfter {
		name = "main"
	}
	entry := &bridge.AuthEntry{
		NetworkId: networkId.Bytes(),
		N:         n,
		PrevChain: chain.digest(n - 1),
		Kind:      bridge.AuthEntryKindTick,
		TimeMs:    int64(n),
		Body:      []byte(name + "/"),
	}
	// The length prefix grows from one byte to two as the body is padded.
	padding := testHeadEntryByteCount - proto.Size(entry) - 1
	entry.Body = append(entry.Body, bytes.Repeat([]byte{'p'}, padding)...)
	encoded, err := proto.Marshal(entry)
	if err != nil {
		panic(err)
	}
	if len(encoded) != testHeadEntryByteCount {
		panic("a synthetic entry has the wrong size")
	}
	return encoded
}

// A device's sources with working acts: its authorization view over a testHeadCheckApi, its pins, and
// who stands. The pure engine's device holds the pins; this adds the I/O.
type testHeadCheckSourceDevice struct {
	*testHeadCheckDevice
	api *testHeadCheckApi

	actLock sync.Mutex
	// the chain the device holds and the position it keeps from
	chain    testHeadChain
	keptFrom uint64
	// what its proofs serve from, in entry bytes
	retainByteCount int
	heldVetoes      [][]byte
	// what it signed itself, beside the vetoes it holds for others
	ownVetoes [][]byte
	// what gen/ and the refs' statements hold past the pins
	storeGens  map[Id]*protocol.GenHead
	storeRefs  map[[2]Id]*protocol.RefHead
	fetchCount int
}

func newTestHeadCheckSourceDevice(sidecarId Id, networkId Id, api *testHeadCheckApi, chain testHeadChain, version uint64) *testHeadCheckSourceDevice {
	device := newTestHeadCheckDevice(sidecarId)
	device.networkId = networkId
	device.follow(chain, 1, version)
	return &testHeadCheckSourceDevice{
		testHeadCheckDevice: device,
		api:                 api,
		chain:               chain,
		keptFrom:            1,
		retainByteCount:     DefaultSidecarProtocolSettings().HeadCheckMaxProofByteCount,
		storeGens:           map[Id]*protocol.GenHead{},
		storeRefs:           map[[2]Id]*protocol.RefHead{},
	}
}

func (self *testHeadCheckSourceDevice) sources() *HeadCheckSources {
	return &HeadCheckSources{
		Auth: self, Gens: self, Refs: self, Peers: self,
		SharesGen: testHeadShared, SharesRepo: testHeadShared,
	}
}

// The vetoes set, its own apart.
func (self *testHeadCheckSourceDevice) VetoOrigins() (own [][]byte, peers [][]byte) {
	return self.ownVetoes, self.vetoes
}

// Applies what api serves past the pin, if api's chain is the device's at its pin.
func (self *testHeadCheckSourceDevice) FetchAuth(ctx context.Context, through *bridge.AuthPin) error {
	self.actLock.Lock()
	defer self.actLock.Unlock()
	self.fetchCount += 1
	served := self.api.servedTip(self.sidecarId)
	pin := self.Pin()
	if served <= pin.GetVersion() {
		return nil
	}
	if !bytes.Equal(self.api.chain.digest(pin.GetVersion()), pin.GetChain()) {
		return errors.New("synthetic fork at the pin")
	}
	self.chain = self.api.chain
	self.follow(self.chain, self.keptFrom, served)
	return nil
}

// Checks entries chain from the pin to through, each digest its chain's.
func (self *testHeadCheckSourceDevice) VerifyAuthProof(ctx context.Context, entries [][]byte, through *bridge.AuthPin) error {
	at := self.Pin()
	for _, entryBytes := range entries {
		entry := &bridge.AuthEntry{}
		if err := proto.Unmarshal(entryBytes, entry); err != nil {
			return ErrHeadCheckProofInvalid
		}
		name, _, _ := bytes.Cut(entry.GetBody(), []byte("/"))
		if entry.GetN() != at.GetVersion()+1 || !bytes.Equal(entry.GetPrevChain(), at.GetChain()) {
			return ErrHeadCheckProofInvalid
		}
		at = &bridge.AuthPin{Version: entry.GetN(), Chain: testHeadDigest(string(name), entry.GetN())}
	}
	if !headCheckPinEqual(at, through) {
		return ErrHeadCheckProofInvalid
	}
	return nil
}

// The kept entries after after through the pin, within the retain bytes.
func (self *testHeadCheckSourceDevice) AuthProof(after uint64) ([][]byte, error) {
	self.actLock.Lock()
	defer self.actLock.Unlock()
	pin := self.Pin()
	if pin.GetVersion() <= after {
		return [][]byte{}, nil
	}
	if after+1 < self.keptFrom {
		return nil, ErrHeadCheckProofNotFound
	}
	entries := [][]byte{}
	for n := after + 1; n <= pin.GetVersion(); n += 1 {
		entries = append(entries, testHeadEntry(self.networkId, self.chain, n))
	}
	if self.retainByteCount < headCheckProofByteCount(entries) {
		return nil, ErrHeadCheckProofNotFound
	}
	return entries, nil
}

func (self *testHeadCheckSourceDevice) HoldVeto(ctx context.Context, signedVeto []byte) error {
	self.actLock.Lock()
	defer self.actLock.Unlock()
	self.heldVetoes = append(self.heldVetoes, bytes.Clone(signedVeto))
	return nil
}

func (self *testHeadCheckSourceDevice) CatchUpGen(ctx context.Context, through *protocol.GenHead) (HeadCheckCatchUp, error) {
	self.actLock.Lock()
	defer self.actLock.Unlock()
	stored, ok := self.storeGens[Id(through.GetGroupId())]
	switch {
	case !ok || stored.GetGeneration() != through.GetGeneration():
		return HeadCheckCatchUpUnserved, nil
	case !bytes.Equal(stored.GetCommitment(), through.GetCommitment()):
		return HeadCheckCatchUpForked, nil
	}
	self.gens[Id(through.GetGroupId())] = proto.CloneOf(stored)
	return HeadCheckCaughtUp, nil
}

func (self *testHeadCheckSourceDevice) CatchUpRef(ctx context.Context, through *protocol.RefHead) (HeadCheckCatchUp, error) {
	self.actLock.Lock()
	defer self.actLock.Unlock()
	key := [2]Id{Id(through.GetRepoId()), Id(through.GetRefId())}
	stored, ok := self.storeRefs[key]
	switch {
	case !ok || stored.GetVersion() != through.GetVersion():
		return HeadCheckCatchUpUnserved, nil
	case !bytes.Equal(stored.GetChain(), through.GetChain()):
		return HeadCheckCatchUpForked, nil
	}
	ref := self.refs[key]
	self.refs[key] = HeadCheckRef{Head: proto.CloneOf(stored), GroupId: ref.GroupId}
	return HeadCheckCaughtUp, nil
}

// Every ref pin in a stable order, which the rotation walks.
func (self *testHeadCheckSourceDevice) RefHeads(peerSidecarId Id) []*protocol.RefHead {
	refs := self.testHeadCheckDevice.RefHeads(peerSidecarId)
	slices.SortFunc(refs, func(a *protocol.RefHead, b *protocol.RefHead) int {
		return bytes.Compare(append(slices.Clone(a.GetRepoId()), a.GetRefId()...), append(slices.Clone(b.GetRepoId()), b.GetRefId()...))
	})
	return refs
}

// Peers as set, under the source lock, since the run loops read them.
func (self *testHeadCheckSourceDevice) HeadCheckPeer(sidecarId Id) HeadCheckPeer {
	self.actLock.Lock()
	defer self.actLock.Unlock()
	return self.peers[sidecarId]
}

func (self *testHeadCheckSourceDevice) setPeer(sidecarId Id, peer HeadCheckPeer) {
	self.actLock.Lock()
	defer self.actLock.Unlock()
	self.peers[sidecarId] = peer
}

// One side of a HeadCheck world: its dispatcher, sources, stop state and transport, with the alarms it
// raised and the candidates its rounds read.
type testHeadCheckSide struct {
	*testRpcSide
	source *testHeadCheckSourceDevice
	stop   *HeadStopState
	detach func()

	stateLock  sync.Mutex
	alarms     []SidecarEvent
	candidates []HeadCheckCandidate
	// how often what the candidates are read from was told to have changed, and how many starts waited for that
	candidateChanges *MonitorValue[int]
	awaitCount       *MonitorValue[int]
	// each alarm as raised, for a test that waits on one
	alarmEvents chan SidecarEvent
}

// Waits until the side's transport has finished count exchanges, either way, in all.
func (self *testHeadCheckSide) awaitExchanges(count uint64) {
	transport := self.subprotocol.headCheck.Load()
	for {
		exchangeCount, notify := transport.exchangeCount.Get()
		if count <= exchangeCount {
			return
		}
		select {
		case <-notify:
		case <-time.After(testSubprotocolAwaitTimeout):
			panic(fmt.Sprintf("%d exchanges of %d", exchangeCount, count))
		}
	}
}

// Waits until the side's transport has finished count rounds.
func (self *testHeadCheckSide) awaitRounds(count uint64) {
	transport := self.subprotocol.headCheck.Load()
	for {
		roundCount, notify := transport.roundCount.Get()
		if count <= roundCount {
			return
		}
		select {
		case <-notify:
		case <-time.After(testSubprotocolAwaitTimeout):
			panic(fmt.Sprintf("%d rounds of %d", roundCount, count))
		}
	}
}

// The side's state names candidates from here on, and says that it changed.
func (self *testHeadCheckSide) knows(candidates ...HeadCheckCandidate) {
	self.stateLock.Lock()
	self.candidates = candidates
	self.stateLock.Unlock()
	self.candidateChanges.Update(func(count int) int { return count + 1 })
}

// See HeadCheckEnv.AwaitCandidates.
func (self *testHeadCheckSide) awaitCandidates(ctx context.Context, ready func() bool) bool {
	for waits := false; ; {
		_, changed := self.candidateChanges.Get()
		if ready() {
			return true
		}
		if !waits {
			waits = true
			self.awaitCount.Update(func(count int) int { return count + 1 })
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return false
		}
	}
}

// The HeadCheck requests the side sent, decoded once whole.
func (self *testHeadCheckSide) sentHeadChecks(t *testing.T) []*protocol.HeadCheck {
	t.Helper()
	messages := []*protocol.HeadCheck{}
	bodies := map[uint64][]byte{}
	for _, envelope := range self.sent() {
		if envelope.Type != uint32(protocol.MessageType_HEAD_CHECK) || envelope.Flags&EnvelopeFlagResponse != 0 {
			continue
		}
		bodies[envelope.RequestId] = append(bodies[envelope.RequestId], envelope.Body...)
		if envelope.Flags&EnvelopeFlagMore != 0 {
			continue
		}
		message := &protocol.HeadCheck{}
		if err := proto.Unmarshal(bodies[envelope.RequestId], message); err != nil {
			t.Fatal(err)
		}
		delete(bodies, envelope.RequestId)
		messages = append(messages, message)
	}
	return messages
}

func (self *testHeadCheckSide) alarmsOf(kind SidecarHeadAlarm) []SidecarEvent {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	alarms := []SidecarEvent{}
	for _, alarm := range self.alarms {
		if alarm.HeadAlarm == kind {
			alarms = append(alarms, alarm)
		}
	}
	return alarms
}

// A network of sides on admissions, each with HeadCheck attached on a shared api.
type testHeadCheckWorld struct {
	t    *testing.T
	pair *testRpcPair
	api  *testHeadCheckApi
	// who the network admits, so each side's peer state and api's identity lookup read them
	sides []*testHeadCheckSide
	// Whether a side added from here on hears its state change, as a shipped device does, and whom that state names
	// as the side starts.
	hearsState bool
	known      []HeadCheckCandidate
}

func newTestHeadCheckWorldOf(t *testing.T, tip uint64) *testHeadCheckWorld {
	pair := newTestRpcPair(t)
	pair.authority = newTestAdmissionAuthority()
	return &testHeadCheckWorld{t: t, pair: pair, api: newTestHeadCheckApi(pair.networkId, testMainChain, tip)}
}

// Adds a side at version on chain, admitted, with HeadCheck attached; every side admits every other.
func (self *testHeadCheckWorld) add(chain testHeadChain, version uint64, adjust func(settings *SidecarProtocolSettings)) *testHeadCheckSide {
	t := self.t
	identity := newTestRpcIdentity()
	self.pair.authority.admit(identity.sidecarId, identity.identitySeed, nil)
	rpcSide := self.pair.add(identity, adjust)
	source := newTestHeadCheckSourceDevice(identity.sidecarId, self.pair.networkId, self.api, chain, version)
	side := &testHeadCheckSide{testRpcSide: rpcSide, source: source, alarmEvents: make(chan SidecarEvent, 64),
		candidates: slices.Clone(self.known), candidateChanges: NewMonitorValue(0), awaitCount: NewMonitorValue(0)}
	for _, other := range self.sides {
		other.source.setPeer(side.sidecarId, HeadCheckPeer{Admitted: true})
		source.setPeer(other.sidecarId, HeadCheckPeer{Admitted: true})
	}
	var transportRequestRound func()
	stop, err := NewHeadStopState(t.Context(), &HeadStopStateEnv{
		SidecarId: identity.sidecarId,
		NetworkId: self.pair.networkId,
		Sources:   source.sources(),
		Store:     newTestHeadStopStore(),
		Settings:  rpcSide.settings,
		Clock:     rpcSide.clock,
		Log:       NewNoopLogger(),
		WitnessBoundHours: func() (uint32, bool) {
			return WitnessBoundDefaultHours, true
		},
		SharedGroup: func(groupId Id) bool { return true },
		Alarm: func(event SidecarEvent) {
			func() {
				side.stateLock.Lock()
				defer side.stateLock.Unlock()
				side.alarms = append(side.alarms, event)
			}()
			select {
			case side.alarmEvents <- event:
			default:
			}
		},
		RequestRound: func() {
			if transportRequestRound != nil {
				transportRequestRound()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop.Close)
	side.stop = stop
	env := &HeadCheckEnv{
		Stop: stop,
		Candidates: func() []HeadCheckCandidate {
			side.stateLock.Lock()
			defer side.stateLock.Unlock()
			return slices.Clone(side.candidates)
		},
		Identity: func(ctx context.Context, sidecarId Id) (*SidecarIdentityRecord, error) {
			for _, other := range self.sides {
				if other.sidecarId == sidecarId {
					return &SidecarIdentityRecord{SidecarId: sidecarId, Binding: other.binding}, nil
				}
			}
			return nil, errors.New("no such sidecar")
		},
	}
	if self.hearsState {
		env.AwaitCandidates = side.awaitCandidates
	}
	detach, err := rpcSide.subprotocol.AttachHeadCheck(env)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(detach)
	side.detach = detach
	transportRequestRound = rpcSide.subprotocol.headCheck.Load().requestRound
	self.sides = append(self.sides, side)
	return side
}

// Both sides at the same pin with nothing else to compare: an exchange counts as a witness on each
// side, once the responder's acts have run.
func TestHeadCheckExchangeWitnessesBothWays(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	b := world.add(testMainChain, 10, nil)
	witnessed, err := a.subprotocol.HeadCheckNow(t.Context(), Id(b.clientId))
	if err != nil || !witnessed {
		t.Fatalf("witnessed %t: %v", witnessed, err)
	}
	if a.stop.WitnessedAt() != a.clock.Now() {
		t.Errorf("the initiator's witnessed_at %s", a.stop.WitnessedAt())
	}
	b.awaitExchanges(1)
	if b.stop.WitnessedAt() != b.clock.Now() {
		t.Errorf("the responder's witnessed_at %s", b.stop.WitnessedAt())
	}
}

// A side behind the other catches up and repeats the check once, whichever of the two began, so each has a witness of the
// pin they now share. One that api serves nothing repeats nothing, and neither counts.
func TestHeadCheckWhoWasBehindRepeatsTheCheck(t *testing.T) {
	for _, check := range []struct {
		name                           string
		aVersion, bVersion             uint64
		withheld                       bool
		wantA, wantB                   bool
		wantAsentCount, wantBsentCount int
	}{
		{name: "the initiator was behind", aVersion: 10, bVersion: 12, wantA: true, wantB: true, wantAsentCount: 2},
		{name: "the responder was behind", aVersion: 12, bVersion: 10, wantA: true, wantB: true, wantAsentCount: 1, wantBsentCount: 1},
		{name: "both were behind api", aVersion: 10, bVersion: 11, wantA: true, wantB: true, wantAsentCount: 2, wantBsentCount: 1},
		{name: "the initiator is behind and stays so", aVersion: 10, bVersion: 12, withheld: true, wantAsentCount: 1},
	} {
		t.Log(check.name)
		world := newTestHeadCheckWorldOf(t, 12)
		a := world.add(testMainChain, check.aVersion, nil)
		b := world.add(testMainChain, check.bVersion, nil)
		if check.withheld {
			world.api.withhold(a.sidecarId, check.aVersion)
		}
		if _, err := a.subprotocol.HeadCheckNow(t.Context(), Id(b.clientId)); err != nil {
			t.Fatal(err)
		}
		// b's half ends with the check it repeats, which a has answered by then
		for _, side := range []*testHeadCheckSide{b, a} {
			if err := side.subprotocol.AwaitHeadCheckResponders(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		for _, side := range []struct {
			name          string
			side          *testHeadCheckSide
			want          bool
			wantSentCount int
		}{
			{name: "a", side: a, want: check.wantA, wantSentCount: check.wantAsentCount},
			{name: "b", side: b, want: check.wantB, wantSentCount: check.wantBsentCount},
		} {
			if at := side.side.stop.WitnessedAt(); !at.IsZero() != side.want {
				t.Errorf("%s was witnessed at %s", side.name, at)
			}
			if count := len(side.side.sentHeadChecks(t)); count != side.wantSentCount {
				t.Errorf("%s sent %d HeadChecks, want %d", side.name, count, side.wantSentCount)
			}
		}
	}
}

// AwaitHeadCheckResponders joins the responder's half with HeadCheck still attached: once it returns, the
// responder's witness is in at the exchange's time, so a clock move after it moves no witnessed_at, and the
// next exchange runs and is joined the same way. With no HeadCheck attached it returns at once.
func TestHeadCheckAwaitRespondersJoinsTheResponderAttached(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	b := world.add(testMainChain, 10, nil)
	for exchange := 1; exchange <= 2; exchange += 1 {
		exchangedAt := b.clock.Now()
		witnessed, err := a.subprotocol.HeadCheckNow(t.Context(), Id(b.clientId))
		if err != nil || !witnessed {
			t.Fatalf("exchange %d witnessed %t: %v", exchange, witnessed, err)
		}
		if err := b.subprotocol.AwaitHeadCheckResponders(t.Context()); err != nil {
			t.Fatalf("exchange %d: %v", exchange, err)
		}
		if count := b.subprotocol.headCheck.Load().responderCount.Value(); count != 0 {
			t.Fatalf("exchange %d: %d responders still running once joined", exchange, count)
		}
		b.clock.Advance(time.Minute)
		if !b.stop.WitnessedAt().Equal(exchangedAt) {
			t.Errorf("exchange %d: the responder's witnessed_at %s, not the exchange's %s", exchange, b.stop.WitnessedAt(), exchangedAt)
		}
	}
	b.detach()
	if err := b.subprotocol.AwaitHeadCheckResponders(t.Context()); err != nil {
		t.Errorf("with no HeadCheck attached: %v", err)
	}
}

// A ref fork past one message's 16 shows within ceil(refs/16) exchanges: 40 shared refs, the 37th forked
// at the same version, show at the third, and no message carries more than 16.
func TestHeadCheckRotationShowsARefForkWithinCeilExchanges(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	b := world.add(testMainChain, 10, nil)
	repoId := NewId()
	groupId := NewId()
	refIds := []Id{}
	for i := 0; i < 40; i += 1 {
		refId := Id{0x10, byte(i)}
		refIds = append(refIds, refId)
		head := &protocol.RefHead{RepoId: repoId.Bytes(), RefId: refId.Bytes(), Version: 7, Chain: testHeadDigest("ref", uint64(i))}
		a.source.refs[[2]Id{repoId, refId}] = HeadCheckRef{Head: head, GroupId: groupId}
		forked := proto.CloneOf(head)
		if i == 36 {
			forked.Chain = testHeadDigest("forked ref", uint64(i))
		}
		b.source.refs[[2]Id{repoId, refId}] = HeadCheckRef{Head: forked, GroupId: groupId}
	}
	for exchange := 1; exchange <= 3; exchange += 1 {
		if _, err := a.subprotocol.HeadCheckNow(t.Context(), Id(b.clientId)); err != nil {
			t.Fatal(err)
		}
		b.awaitExchanges(uint64(exchange))
		forks := b.alarmsOf(SidecarHeadAlarmFork)
		if exchange < 3 && len(forks) != 0 {
			t.Fatalf("a fork at exchange %d, before its ref was sent", exchange)
		}
		if exchange == 3 && len(forks) != 1 {
			t.Fatalf("%d forks at exchange 3", len(forks))
		}
	}
	for _, message := range a.sentHeadChecks(t) {
		if HeadCheckMaxListCount < len(message.Refs) {
			t.Errorf("%d refs in one message", len(message.Refs))
		}
	}
	if err := b.stop.SealAllowed(groupId); !errors.Is(err, ErrHeadStop) {
		t.Errorf("the forked ref's group still seals: %v", err)
	}
}

// Both ways, an item keeps its turn until the peer has compared it. A request that comes again, whose first answer its
// sender's gate refused, is answered by the same refs, and the next request by the next ones. An exchange that came to
// nothing is made up for by the next, so a fork among its refs still shows within ceil(refs/16) exchanges that ended.
func TestHeadCheckRefsKeepTheirTurnUntilCompared(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	b := world.add(testMainChain, 10, nil)
	repoId, groupId := NewId(), NewId()
	const refCount, forkedIndex = 40, 20
	for i := range refCount {
		refId := Id{0x10, byte(i)}
		head := &protocol.RefHead{RepoId: repoId.Bytes(), RefId: refId.Bytes(), Version: 7, Chain: testHeadDigest("ref", uint64(i))}
		a.source.refs[[2]Id{repoId, refId}] = HeadCheckRef{Head: head, GroupId: groupId}
		forked := proto.CloneOf(head)
		if i == forkedIndex {
			forked.Chain = testHeadDigest("forked ref", uint64(i))
		}
		b.source.refs[[2]Id{repoId, refId}] = HeadCheckRef{Head: forked, GroupId: groupId}
	}
	refsOf := func(refs []*protocol.RefHead) (indexes []int) {
		for _, ref := range refs {
			indexes = append(indexes, int(ref.RefId[1]))
		}
		return indexes
	}
	window := func(start int) (indexes []int) {
		for i := range HeadCheckMaxListCount {
			indexes = append(indexes, (start+i)%refCount)
		}
		return indexes
	}
	exchange := func() error {
		_, err := a.subprotocol.HeadCheckNow(t.Context(), Id(b.clientId))
		return errors.Join(err, b.subprotocol.AwaitHeadCheckResponders(t.Context()))
	}
	if err := exchange(); err != nil {
		t.Fatal(err)
	}

	// b serves nothing for one exchange, which so holds a's second window alone
	env := b.subprotocol.headCheck.Load().env
	b.detach()
	if _, err := a.subprotocol.HeadCheckNow(t.Context(), Id(b.clientId)); err == nil {
		t.Fatal("an exchange with a peer that serves none ended well")
	}
	detach, err := b.subprotocol.AttachHeadCheck(env)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(detach)
	if forks := b.alarmsOf(SidecarHeadAlarmFork); len(forks) != 0 {
		t.Fatalf("%d forks before the ref was compared", len(forks))
	}
	if err := exchange(); err != nil {
		t.Fatal(err)
	}
	if forks := b.alarmsOf(SidecarHeadAlarmFork); len(forks) != 1 {
		t.Errorf("%d forks at the second exchange that ended", len(forks))
	}
	sent := a.sentHeadChecks(t)
	if len(sent) != 3 {
		t.Fatalf("a sent %d head checks", len(sent))
	}
	for i, start := range []int{0, HeadCheckMaxListCount, HeadCheckMaxListCount} {
		if refs := refsOf(sent[i].Refs); !slices.Equal(refs, window(start)) {
			t.Errorf("message %d carries the refs %v, not %v", i, refs, window(start))
		}
	}

	// b's half: the attach above started its lists anew, and the exchange since took the first window
	peer, ok := b.subprotocol.PeerIdentity(Id(a.clientId))
	if !ok {
		t.Fatal("b holds no Hello of a's")
	}
	body, err := proto.Marshal(sent[0])
	if err != nil {
		t.Fatal(err)
	}
	for i, row := range []struct {
		requestId uint64
		start     int
	}{{requestId: 7, start: 16}, {requestId: 7, start: 16}, {requestId: 8, start: 32}, {requestId: 8, start: 32}, {requestId: 9, start: 8}} {
		answer, err := b.subprotocol.headCheck.Load().handleHeadCheck(t.Context(), &SubprotocolRequest{
			SourceId: Id(a.clientId), Peer: peer, MessageType: protocol.MessageType_HEAD_CHECK, RequestId: row.requestId, Body: body,
		})
		if err != nil {
			t.Fatal(err)
		}
		result := &protocol.HeadCheckResult{}
		if err := proto.Unmarshal(answer, result); err != nil {
			t.Fatal(err)
		}
		if refs := refsOf(result.Refs); !slices.Equal(refs, window(row.start)) {
			t.Errorf("answer %d carries the refs %v, not %v", i, refs, window(row.start))
		}
	}
	if err := b.subprotocol.AwaitHeadCheckResponders(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// More vetoes than a message carries take turns, so a peer hears of each: one left out would let it go along with a
// recovery this device vetoed.
func TestHeadCheckRotatesItsVetoes(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	b := world.add(testMainChain, 10, nil)
	for i := range 2*HeadCheckMaxVetoCount + 1 {
		a.source.vetoes = append(a.source.vetoes, fmt.Appendf(nil, "veto %d", i))
	}
	for exchange := 1; exchange <= 3; exchange += 1 {
		if _, err := a.subprotocol.HeadCheckNow(t.Context(), Id(b.clientId)); err != nil {
			t.Fatal(err)
		}
		b.awaitExchanges(uint64(exchange))
	}
	for _, message := range a.sentHeadChecks(t) {
		if len(message.Vetoes) != HeadCheckMaxVetoCount {
			t.Errorf("%d vetoes in one message", len(message.Vetoes))
		}
	}
	if err := b.subprotocol.AwaitHeadCheckResponders(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.source.actLock.Lock()
	defer b.source.actLock.Unlock()
	for _, veto := range a.source.vetoes {
		if !slices.ContainsFunc(b.source.heldVetoes, func(held []byte) bool { return bytes.Equal(held, veto) }) {
			t.Errorf("the peer never heard of %s", veto)
		}
	}
}

// A device's own veto goes in each message, however many it holds for others, which take turns beside it: a stolen device
// that vetoes one recovery after another keeps no peer waiting for this device's.
func TestHeadCheckSendsItsOwnVetoEachTime(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	b := world.add(testMainChain, 10, nil)
	own := []byte("its own veto")
	a.source.ownVetoes = [][]byte{own}
	for i := range 2 * (HeadCheckMaxVetoCount - 1) {
		a.source.vetoes = append(a.source.vetoes, fmt.Appendf(nil, "veto %d", i))
	}
	for exchange := 1; exchange <= 2; exchange += 1 {
		if _, err := a.subprotocol.HeadCheckNow(t.Context(), Id(b.clientId)); err != nil {
			t.Fatal(err)
		}
		b.awaitExchanges(uint64(exchange))
	}
	for _, message := range a.sentHeadChecks(t) {
		if len(message.Vetoes) != HeadCheckMaxVetoCount || !bytes.Equal(message.Vetoes[0], own) {
			t.Errorf("a message carries %q", message.Vetoes)
		}
	}
	if err := b.subprotocol.AwaitHeadCheckResponders(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.source.actLock.Lock()
	defer b.source.actLock.Unlock()
	for _, veto := range slices.Concat(a.source.ownVetoes, a.source.vetoes) {
		if !slices.ContainsFunc(b.source.heldVetoes, func(held []byte) bool { return bytes.Equal(held, veto) }) {
			t.Errorf("the peer never heard of %s", veto)
		}
	}
}

// How a message's places go to a device's own vetoes and to those it holds for others, and that each gets its turn.
func TestHeadCheckVetoPlaces(t *testing.T) {
	for _, row := range []struct{ own, peers, ownPlaces, peerPlaces int }{
		{own: 0, peers: 9, ownPlaces: 0, peerPlaces: 4},
		{own: 1, peers: 9, ownPlaces: 1, peerPlaces: 3},
		{own: 2, peers: 1, ownPlaces: 2, peerPlaces: 1},
		{own: 5, peers: 2, ownPlaces: 3, peerPlaces: 1},
		{own: 6, peers: 0, ownPlaces: 4, peerPlaces: 0},
	} {
		named := func(name string, count int) (vetoes [][]byte) {
			for i := range count {
				vetoes = append(vetoes, fmt.Appendf(nil, "%s %d", name, i))
			}
			return vetoes
		}
		own, peers := named("own", row.own), named("peer", row.peers)
		rotation := &headCheckRotation{}
		heard := map[string]bool{}
		for range row.own + row.peers {
			places := map[bool]int{}
			for _, veto := range rotation.vetoes(own, peers) {
				heard[string(veto)] = true
				places[bytes.HasPrefix(veto, []byte("own"))] += 1
			}
			if places[true] != row.ownPlaces || places[false] != row.peerPlaces {
				t.Errorf("%+v: a message with %d of its own and %d of others'", row, places[true], places[false])
			}
		}
		if len(heard) != row.own+row.peers {
			t.Errorf("%+v: %d vetoes got their turn", row, len(heard))
		}
	}
}

// A HeadCheck at its list caps, with four vetoes and four 8-hop pins, is two envelopes, each within the
// envelope's limit.
func TestHeadCheckAtItsCapsIsTwoEnvelopes(t *testing.T) {
	message := &protocol.HeadCheck{
		NetworkId: NewId().Bytes(),
		Auth:      testMainChain.pin(1000),
		Proven:    testMainChain.pin(1001),
	}
	for i := 0; i < HeadCheckMaxListCount; i += 1 {
		message.Gens = append(message.Gens, &protocol.GenHead{GroupId: NewId().Bytes(), Generation: 1 << 40, Commitment: testHeadDigest("gen", uint64(i))})
		message.Refs = append(message.Refs, &protocol.RefHead{RepoId: NewId().Bytes(), RefId: NewId().Bytes(), Version: 1 << 40, Chain: testHeadDigest("ref", uint64(i))})
	}
	for i := 0; i < HeadCheckMaxVetoCount; i += 1 {
		message.Vetoes = append(message.Vetoes, bytes.Repeat([]byte{byte(i)}, 250))
	}
	for i := 0; i < HeadCheckMaxUnverifiedSendCount; i += 1 {
		path := [][]byte{}
		for range HeadCheckMaxPathCount {
			path = append(path, NewId().Bytes())
		}
		message.Unverified = append(message.Unverified, &protocol.UnverifiedPin{Pin: testMainChain.pin(uint64(2000 + i)), Path: path})
	}
	body, err := proto.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	envelopes, err := chunkBody(&protocol.Envelope{Version: WireVersionMajor, Type: uint32(protocol.MessageType_HEAD_CHECK), RequestId: 1, TimeoutMs: 10000}, body)
	if err != nil {
		t.Fatal(err)
	}
	if len(envelopes) != 2 {
		t.Errorf("%d B in %d envelopes", len(body), len(envelopes))
	}
	for _, envelope := range envelopes {
		if size := proto.Size(envelope); MaxEnvelopeByteCount < size {
			t.Errorf("an envelope of %d B", size)
		}
	}
}

// A proof serves exactly its settings' cap of entries, and one entry over answers NOT_FOUND, from a retain of that
// cap as from the transport's own cap over a source that keeps more. This test overrides the cap to 64 KiB (QD-702).
func TestHeadCheckProofAtItsCap(t *testing.T) {
	const capByteCount = 64 * 1024
	adjust := func(settings *SidecarProtocolSettings) {
		settings.HeadCheckMaxProofByteCount = capByteCount
	}
	world := newTestHeadCheckWorldOf(t, 200)
	a := world.add(testMainChain, 10, adjust)
	b := world.add(testMainChain, 200, adjust)
	b.source.actLock.Lock()
	b.source.retainByteCount = capByteCount
	b.source.actLock.Unlock()
	ask := func(after uint64) ([]byte, error) {
		body, err := proto.Marshal(&protocol.HeadCheckProofRequest{After: after})
		if err != nil {
			t.Fatal(err)
		}
		return a.subprotocol.Call(t.Context(), Id(b.clientId), protocol.MessageType_HEAD_CHECK_PROOF_REQUEST, body, nil)
	}
	entryCount := uint64(capByteCount / testHeadEntryByteCount)
	answer, err := ask(200 - entryCount)
	if err != nil {
		t.Fatalf("exactly the cap: %v", err)
	}
	proof := &protocol.HeadCheckProof{}
	if err := proto.Unmarshal(answer, proof); err != nil {
		t.Fatal(err)
	}
	if uint64(len(proof.Entries)) != entryCount || headCheckProofByteCount(proof.Entries) != capByteCount {
		t.Errorf("%d entries, %d B", len(proof.Entries), headCheckProofByteCount(proof.Entries))
	}
	if _, err := ask(200 - entryCount - 1); func() protocol.ErrorCode { code, _ := SubprotocolErrorCode(err); return code }() != protocol.ErrorCode_ERR_NOT_FOUND {
		t.Errorf("one entry over, from a retain of the cap: %v", err)
	}
	// a source that keeps more is still cut at the cap
	b.source.actLock.Lock()
	b.source.retainByteCount = 4 * capByteCount
	b.source.actLock.Unlock()
	if _, err := ask(200 - entryCount - 1); func() protocol.ErrorCode { code, _ := SubprotocolErrorCode(err); return code }() != protocol.ErrorCode_ERR_NOT_FOUND {
		t.Errorf("one entry over the transport's cap: %v", err)
	}
}

// The default 1 MiB of entries (§7.9) crosses the dispatchers and verifies on desktop and phone budgets.
// One entry beyond the cap returns NOT_FOUND even when the source kept it.
func TestHeadCheckProofOfOneMiB(t *testing.T) {
	settings := DefaultSidecarProtocolSettings()
	if settings.HeadCheckMaxProofByteCount != 1024*1024 || DefaultConfigClientSettings().RetainedEntryByteCount != settings.HeadCheckMaxProofByteCount {
		t.Fatalf("cap %d, retained %d", settings.HeadCheckMaxProofByteCount, DefaultConfigClientSettings().RetainedEntryByteCount)
	}
	entryCount := uint64(settings.HeadCheckMaxProofByteCount / testHeadEntryByteCount)
	tip := entryCount + 40
	for _, leg := range []struct {
		name   string
		adjust func(*SidecarProtocolSettings)
	}{
		{name: "desktop"},
		{name: "mobile", adjust: ApplyMobileSidecarProtocolSettings},
	} {
		func(t *testing.T) {
			world := newTestHeadCheckWorldOf(t, tip)
			a := world.add(testMainChain, tip-entryCount, leg.adjust)
			b := world.add(testMainChain, tip, leg.adjust)
			ask := func(after uint64) ([]byte, error) {
				body, err := proto.Marshal(&protocol.HeadCheckProofRequest{After: after})
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				type result struct {
					answer []byte
					err    error
				}
				results := make(chan result, 1)
				go func() {
					answer, err := a.subprotocol.Call(ctx, Id(b.clientId), protocol.MessageType_HEAD_CHECK_PROOF_REQUEST, body, nil)
					results <- result{answer: answer, err: err}
				}()
				reply := testAwait(t, results, "HeadCheckProof response")
				return reply.answer, reply.err
			}

			answer, err := ask(tip - entryCount)
			if err != nil {
				t.Fatalf("a 1 MiB gap: %v", err)
			}
			entries, ok := readHeadCheckProof(answer, settings.HeadCheckMaxProofByteCount)
			if !ok {
				t.Fatal("the delivered proof did not decode within its entry limit")
			}
			if uint64(len(entries)) != entryCount || headCheckProofByteCount(entries) != settings.HeadCheckMaxProofByteCount {
				t.Fatalf("%d entries, %d B", len(entries), headCheckProofByteCount(entries))
			}
			if err := a.source.VerifyAuthProof(t.Context(), entries, b.source.Pin()); err != nil {
				t.Fatalf("verifying the delivered proof: %v", err)
			}
			_, err = ask(tip - entryCount - 1)
			if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_NOT_FOUND {
				t.Fatalf("past the retained 1 MiB: %v", err)
			}
			b.source.actLock.Lock()
			b.source.retainByteCount = 4 * settings.HeadCheckMaxProofByteCount
			b.source.actLock.Unlock()
			_, err = ask(tip - entryCount - 1)
			if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_NOT_FOUND {
				t.Fatalf("past the transport's 1 MiB: %v", err)
			}
		}(t)
	}
}

func TestHeadCheckProofDecodeBounds(t *testing.T) {
	entry := testHeadEntry(NewId(), testMainChain, 1)
	encode := func(entries ...[]byte) []byte {
		t.Helper()
		body, err := proto.Marshal(&protocol.HeadCheckProof{Entries: entries})
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	body := encode(entry)
	for _, input := range []struct {
		name string
		body []byte
	}{
		{name: "empty entry", body: encode(nil)},
		{name: "over the byte limit", body: encode(entry, entry)},
		{name: "truncated entry", body: body[:len(body)-1]},
	} {
		func(t *testing.T) {
			if _, ok := readHeadCheckProof(input.body, len(entry)); ok {
				t.Fatal("decoded an invalid proof")
			}
		}(t)
	}
}

// api silent past HeadCheckFetchTimeout moves to a proof request: a peer ahead whose entries api
// withholds from this device is fetched at once and halfway, then asked at the deadline, and its proof,
// verified, is proof of withholding, which stops sealing in shared groups until api serves.
func TestHeadCheckSilentApiMovesToAProofRequest(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 20)
	a := world.add(testMainChain, 10, nil)
	b := world.add(testMainChain, 20, nil)
	world.api.withhold(a.sidecarId, 10)
	if _, err := a.subprotocol.HeadCheckNow(t.Context(), Id(b.clientId)); err != nil {
		t.Fatal(err)
	}
	if len(testSentOfTypeRpc(a.testRpcSide, protocol.MessageType_HEAD_CHECK_PROOF_REQUEST)) != 0 {
		t.Fatalf("a proof asked before the deadline")
	}
	// the round at start, before the clock moves: run after it, it would make the round asked below wait out
	// HeadCheckTimeout on a clock that no longer moves
	a.awaitRounds(1)
	a.clock.Advance(a.settings.HeadCheckFetchTimeout)
	event := testAwait(t, a.alarmEvents, "withheld alarm")
	for event.HeadAlarm != SidecarHeadAlarmWithheld {
		event = testAwait(t, a.alarmEvents, "withheld alarm")
	}
	if event.SidecarId == nil || *event.SidecarId != b.sidecarId {
		t.Errorf("withheld names %v", event.SidecarId)
	}
	if fetchCount := func() int { a.source.actLock.Lock(); defer a.source.actLock.Unlock(); return a.source.fetchCount }(); fetchCount < 2 {
		t.Errorf("%d fetches before the proof", fetchCount)
	}
	if len(testSentOfTypeRpc(a.testRpcSide, protocol.MessageType_HEAD_CHECK_PROOF_REQUEST)) != 1 {
		t.Errorf("proof requests %d", len(testSentOfTypeRpc(a.testRpcSide, protocol.MessageType_HEAD_CHECK_PROOF_REQUEST)))
	}
	if err := a.stop.SealAllowed(NewId()); !errors.Is(err, ErrHeadStop) {
		t.Errorf("a shared group seals under withholding: %v", err)
	}
	// api serves: the next round ends the stop
	world.api.serve(a.sidecarId)
	a.subprotocol.headCheck.Load().requestRound()
	a.awaitRounds(2)
	if err := a.stop.SealAllowed(NewId()); err != nil {
		t.Errorf("served, and still stopped: %v", err)
	}
}

// A read_only device answers HeadCheck as any admitted sidecar does.
func TestHeadCheckReadOnlyPeerAnswers(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	b := world.add(testMainChain, 10, nil)
	world.pair.authority.edit(b.sidecarId, func(row *bridge.SidecarRow) {
		row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	})
	witnessed, err := a.subprotocol.HeadCheckNow(t.Context(), Id(b.clientId))
	if err != nil || !witnessed {
		t.Errorf("a read_only peer: witnessed %t: %v", witnessed, err)
	}
}

// A suspended peer passes Hello, since suspension gates grants and witnessing, not identity, and
// answers HeadCheck, but its exchange is no witness.
func TestHeadCheckSuspendedPeerPassesHelloAndWitnessesNothing(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	b := world.add(testMainChain, 10, nil)
	a.source.setPeer(b.sidecarId, HeadCheckPeer{Admitted: true, Suspended: true})
	if err := a.subprotocol.EnsureHello(t.Context(), Id(b.clientId)); err != nil {
		t.Fatalf("a suspended peer's Hello: %v", err)
	}
	witnessed, err := a.subprotocol.HeadCheckNow(t.Context(), Id(b.clientId))
	if err != nil {
		t.Fatalf("a suspended peer did not answer: %v", err)
	}
	if witnessed || !a.stop.WitnessedAt().IsZero() {
		t.Errorf("a suspended peer witnessed")
	}
}

// A peer not standing in the responder's state is refused PERMISSION_DENIED and changes nothing.
func TestHeadCheckRefusesAPeerWithoutStanding(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	b := world.add(testMainChain, 10, nil)
	b.source.setPeer(a.sidecarId, HeadCheckPeer{Admitted: true, Parked: true})
	_, err := a.subprotocol.HeadCheckNow(t.Context(), Id(b.clientId))
	if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_PERMISSION_DENIED {
		t.Errorf("a parked peer: %v", err)
	}
}

// What a side sent of messageType, requests only.
func testSentOfTypeRpc(side *testRpcSide, messageType protocol.MessageType) []*protocol.Envelope {
	envelopes := []*protocol.Envelope{}
	for _, envelope := range side.sent() {
		if envelope.Type == uint32(messageType) && envelope.Flags&EnvelopeFlagResponse == 0 {
			envelopes = append(envelopes, envelope)
		}
	}
	return envelopes
}

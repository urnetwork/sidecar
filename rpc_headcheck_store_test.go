//go:build !sidecar_http && !js && !ios_extension

// D-PROTO-26 on HeadCheck (§6.4's HeadCheck on Community; owner decision 816): a peer of another current
// store, as this device's state holds it or as its session shows it (a restricted session, or an
// admission carrying capability bit 5), compares only generations and ref heads with this device. Its auth
// pin, proven and unverified pins, vetoes and epochs are compared with nothing; it alone may send no auth
// pin; it is never a witness and no round picks it; a relayed copy that crossed it is ignored; and it may
// not ask for a HeadCheckProof. The page witness's state holds a bit-5 device so. Each case beside its twin
// of one store, on the pure machine, between dispatchers and in a log's state.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A peer of another store, as this device's state holds it.
var testHeadOtherStore = HeadCheckPeer{Admitted: true, OtherStore: true}

// What an island's device sends: its own log's pin at 10, which leaves this device's after 3, a proven pin
// ahead, an unverified copy, a veto, the shared group at this device's epoch with another authenticator,
// the shared gen at this device's generation with another commitment, and the shared ref past this
// device's version.
func testHeadOtherLogMessage(device *testHeadCheckDevice) *protocol.HeadCheck {
	message := device.message(testForkChain(3).pin(10))
	message.Proven = testForkChain(3).pin(12)
	message.Unverified = []*protocol.UnverifiedPin{{Pin: testForkChain(3).pin(11), Path: [][]byte{testHeadPeerC.Bytes()}}}
	message.Vetoes = [][]byte{[]byte("an island's veto")}
	message.Groups = []*protocol.GroupHead{{GroupId: testHeadGroup.Bytes(), Epoch: 3, EpochAuthenticator: testHeadDigest("island epoch", 3)}}
	message.Gens = []*protocol.GenHead{{GroupId: testHeadGroup.Bytes(), Generation: 4, Commitment: testHeadDigest("island gen", 4)}}
	message.Refs = []*protocol.RefHead{{RepoId: testHeadRepo.Bytes(), RefId: testHeadRef.Bytes(), Version: 7, Chain: testHeadDigest("ref", 7)}}
	return message
}

// A device on main at 10 holding the shared group's epoch 3, its gen at 4 and its ref at 5.
func newTestHeadStoreDevice() *testHeadCheckDevice {
	device := newTestHeadCheckWorld()
	device.groups[testHeadGroup] = &protocol.GroupHead{GroupId: testHeadGroup.Bytes(), Epoch: 3, EpochAuthenticator: testHeadDigest("epoch", 3)}
	device.gens[testHeadGroup] = &protocol.GenHead{GroupId: testHeadGroup.Bytes(), Generation: 4, Commitment: testHeadDigest("gen", 4)}
	device.refs[[2]Id{testHeadRepo, testHeadRef}] = HeadCheckRef{
		Head:    &protocol.RefHead{RepoId: testHeadRepo.Bytes(), RefId: testHeadRef.Bytes(), Version: 5, Chain: testHeadDigest("ref", 5)},
		GroupId: testHeadGroup,
	}
	return device
}

// The kinds of a step's forks, in order.
func testHeadForkKinds(step headCheckStep) []HeadForkKind {
	kinds := []HeadForkKind{}
	for _, fork := range step.forks {
		kinds = append(kinds, fork.Kind)
	}
	return kinds
}

// From an island's device the gens and refs rows alone run: the gen fork and the ref's forward read, and
// nothing of its log, epoch, proven, unverified or veto. Its twin, the same message from a peer of this
// store, runs every row.
func TestHeadCheckOtherStoreComparesGensAndRefsAlone(t *testing.T) {
	device := newTestHeadStoreDevice()
	device.peers[testHeadPeer] = testHeadOtherStore
	message := testHeadOtherLogMessage(device)
	state, step := testReconcile(t, device, headCheckState{}, testHeadPeer, message, testHeadStart)
	if kinds := testHeadForkKinds(step); !slices.Equal(kinds, []HeadForkKind{HeadForkGen}) {
		t.Fatalf("forks of kinds %v, want the gen's alone", kinds)
	}
	if len(step.acts) != 1 || step.acts[0].kind != headCheckActCatchUpRef || step.acts[0].ref.GetVersion() != 7 {
		t.Fatalf("acts %+v, want the ref's forward read alone", step.acts)
	}
	if len(state.unverified) != 0 || len(state.fetches) != 0 || state.forked != nil || state.withheld != nil || len(step.unverified) != 0 {
		t.Fatalf("the island's log moved this device's state: %+v", state)
	}

	// the twin: the same message from a peer of this store forks the log and the epoch, fetches the proven
	// pin, holds the copy and takes the veto
	twinState, twinStep := testReconcile(t, device, headCheckState{}, testHeadPeerB, message, testHeadStart)
	if kinds := testHeadForkKinds(twinStep); !slices.Equal(kinds, []HeadForkKind{HeadForkAuth, HeadForkGen, HeadForkGroup}) {
		t.Errorf("one store's forks of kinds %v", kinds)
	}
	if len(testActs(twinStep, headCheckActHoldVeto)) != 1 || len(testActs(twinStep, headCheckActFetch)) == 0 {
		t.Errorf("one store's acts %+v", twinStep.acts)
	}
	if twinState.forked == nil || !testHolds(twinState, testForkChain(3).pin(11)) {
		t.Errorf("one store's state %+v", twinState)
	}
}

func TestHeadCheckStoreRequiresSharedReadScope(t *testing.T) {
	device := newTestHeadStoreDevice()
	privateGroupId, privateRepoId, privateRefId := NewId(), NewId(), NewId()
	device.gens[privateGroupId] = &protocol.GenHead{GroupId: privateGroupId.Bytes(), Generation: 4, Commitment: testHeadDigest("private gen", 4)}
	device.refs[[2]Id{privateRepoId, privateRefId}] = HeadCheckRef{
		Head:    &protocol.RefHead{RepoId: privateRepoId.Bytes(), RefId: privateRefId.Bytes(), Version: 5, Chain: testHeadDigest("private ref", 5)},
		GroupId: privateGroupId,
	}
	message := device.message(device.Pin())
	message.Gens = []*protocol.GenHead{
		proto.CloneOf(device.gens[testHeadGroup]),
		{GroupId: privateGroupId.Bytes(), Generation: 4, Commitment: testHeadDigest("different private gen", 4)},
	}
	message.Refs = []*protocol.RefHead{
		proto.CloneOf(device.refs[[2]Id{testHeadRepo, testHeadRef}].Head),
		{RepoId: privateRepoId.Bytes(), RefId: privateRefId.Bytes(), Version: 6, Chain: testHeadDigest("private ref", 6)},
	}
	mine := device.mine(testHeadStart)
	mine.sources.SharesGen = func(peerId Id, groupId Id) bool { return peerId == testHeadPeer && groupId == testHeadGroup }
	mine.sources.SharesRepo = func(peerId Id, repoId Id) bool { return peerId == testHeadPeer && repoId == testHeadRepo }
	for _, peer := range []HeadCheckPeer{{Admitted: true}, testHeadOtherStore} {
		device.peers[testHeadPeer] = peer
		state, step, err := headCheckReconcile(headCheckState{}, mine, testHeadPeer, message)
		if err != nil {
			t.Fatal(err)
		}
		if step.forked || len(step.forks) != 0 || len(step.acts) != 0 {
			t.Fatalf("peer %+v changed a private gen or ref: %+v", peer, step)
		}
		witness := headCheckWitnessFor(state, mine, testHeadPeer, message, step.forked)
		if witnessed := witness != nil; witnessed != !peer.OtherStore {
			t.Errorf("peer %+v witnessed: %t", peer, witnessed)
		}

		shared := proto.CloneOf(message)
		shared.Gens[0].Commitment = testHeadDigest("different shared gen", 4)
		shared.Refs[0].Version = 6
		shared.Refs[0].Chain = testHeadDigest("ref", 6)
		_, step, err = headCheckReconcile(headCheckState{}, mine, testHeadPeer, shared)
		if err != nil {
			t.Fatal(err)
		}
		if len(step.forks) != 1 || step.forks[0].Kind != HeadForkGen || step.forks[0].GroupId != testHeadGroup {
			t.Fatalf("peer %+v reported wrong shared forks: %+v", peer, step.forks)
		}
		if len(step.acts) != 1 || step.acts[0].kind != headCheckActCatchUpRef || Id(step.acts[0].ref.GetRepoId()) != testHeadRepo {
			t.Fatalf("peer %+v queued wrong shared reads: %+v", peer, step.acts)
		}
		act := step.acts[0]
		if step := headCheckCaughtUp(mine, act, HeadCheckCatchUpForked); len(step.forks) != 1 || step.forks[0].Kind != HeadForkRef {
			t.Fatalf("peer %+v lost a shared ref fork: %+v", peer, step.forks)
		}
		before := mine.sources.SharesRepo
		mine.sources.SharesRepo = func(Id, Id) bool { return false }
		if mine.sources.allowsAct(act) {
			t.Errorf("peer %+v can still read the ref after revocation", peer)
		}
		if step := headCheckCaughtUp(mine, act, HeadCheckCatchUpForked); step.forked || len(step.forks) != 0 {
			t.Errorf("peer %+v reported a ref fork after revocation: %+v", peer, step.forks)
		}
		mine.sources.SharesRepo = before
	}
}

// The validator takes a message with no auth pin from a peer of another store alone; one it sends must
// still be well formed.
func TestHeadCheckOnlyAnotherStoreMaySendNoAuthPin(t *testing.T) {
	device := newTestHeadStoreDevice()
	device.peers[testHeadPeer] = testHeadOtherStore
	message := testHeadOtherLogMessage(device)
	message.Auth = nil
	if _, _, err := headCheckReconcile(headCheckState{}, device.mine(testHeadStart), testHeadPeer, message); err != nil {
		t.Errorf("an island's device with no auth pin: %v", err)
	}
	if _, _, err := headCheckReconcile(headCheckState{}, device.mine(testHeadStart), testHeadPeerB, message); !errors.Is(err, errHeadCheckMalformed) {
		t.Errorf("a peer of this store with no auth pin: %v", err)
	}
	message.Auth = &bridge.AuthPin{Version: 10, Chain: []byte("short")}
	if _, _, err := headCheckReconcile(headCheckState{}, device.mine(testHeadStart), testHeadPeer, message); !errors.Is(err, errHeadCheckMalformed) {
		t.Errorf("an island's malformed auth pin: %v", err)
	}
	// standing still binds: a peer of another store that is not admitted is refused
	device.peers[testHeadPeerC] = HeadCheckPeer{OtherStore: true}
	message.Auth = nil
	if _, _, err := headCheckReconcile(headCheckState{}, device.mine(testHeadStart), testHeadPeerC, message); !errors.Is(err, errHeadCheckPeer) {
		t.Errorf("an unadmitted peer of another store: %v", err)
	}
}

// A peer of another store at this device's own pin, with nothing else to compare, is no witness, whether
// the state or its session says so; its twin of this store is.
func TestHeadCheckAnotherStoreIsNeverAWitness(t *testing.T) {
	device := newTestHeadCheckWorld()
	same := device.message(testMainChain.pin(10))
	if testWitness(device, headCheckState{}, testHeadPeerB, same, false) == nil {
		t.Fatal("the twin of one store did not witness")
	}
	device.peers[testHeadPeer] = testHeadOtherStore
	state, step := testReconcile(t, device, headCheckState{}, testHeadPeer, same, testHeadStart)
	if testWitness(device, state, testHeadPeer, same, step.forked) != nil {
		t.Error("a peer of another store, as the state holds it, witnessed")
	}
	session := headCheckSessionMessage{headCheckMessage: same, otherStore: true}
	if headCheckWitnessFor(headCheckState{}, device.mine(testHeadStart), testHeadPeerB, session, false) != nil {
		t.Error("a peer of another store, as its session shows it, witnessed")
	}
	if witnessDecision(headCheckWitnessQuestion{peer: testHeadOtherStore, myPin: testMainChain.pin(10), peerPin: testMainChain.pin(10)}) {
		t.Error("the witness row counted a peer of another store")
	}
}

// A session that shows a peer of another store, its admission a bit-5 one or restricted, holds even where
// the state holds the peer of this one: its log's pin on another chain forks nothing.
func TestHeadCheckSessionOfAnotherStoreOverridesTheState(t *testing.T) {
	device := newTestHeadStoreDevice()
	message := testHeadOtherLogMessage(device)
	session := headCheckSessionMessage{headCheckMessage: message, otherStore: true}
	state, step, err := headCheckReconcile(headCheckState{}, device.mine(testHeadStart), testHeadPeerB, session)
	if err != nil {
		t.Fatal(err)
	}
	if kinds := testHeadForkKinds(step); !slices.Equal(kinds, []HeadForkKind{HeadForkGen}) || state.forked != nil {
		t.Errorf("forks of kinds %v, forked %v", kinds, state.forked)
	}
	if peer := headCheckPeerFor(device.mine(testHeadStart), testHeadPeerB, session); !peer.OtherStore || !peer.Admitted {
		t.Errorf("the session's peer %+v", peer)
	}
	if peer := headCheckPeerFor(device.mine(testHeadStart), testHeadPeerB, message); peer.OtherStore {
		t.Error("a message no session wrapped read as another store's")
	}
}

// A relayed copy whose path holds a peer of another store crossed stores, and is ignored; its twin, on a
// path of this store, is held.
func TestHeadCheckRelayedCopyThroughAnotherStoreIsIgnored(t *testing.T) {
	device := newTestHeadCheckWorld()
	device.peers[testHeadPeerC] = testHeadOtherStore
	message := device.message(testMainChain.pin(10))
	message.Unverified = []*protocol.UnverifiedPin{{Pin: testForkChain(3).pin(8), Path: [][]byte{testHeadPeerC.Bytes()}}}
	state, step := testReconcile(t, device, headCheckState{}, testHeadPeer, message, testHeadStart)
	if len(state.unverified) != 0 || len(step.acts) != 0 {
		t.Errorf("a copy that crossed stores was held: %+v, acts %+v", state.unverified, step.acts)
	}
	message.Unverified[0].Path = [][]byte{testHeadPeerB.Bytes()}
	state, _ = testReconcile(t, device, headCheckState{}, testHeadPeer, message, testHeadStart)
	if !testHolds(state, testForkChain(3).pin(8)) {
		t.Error("a copy of this store was not held")
	}
}

// Reclassification drops claims from a peer's former store before a pending fetch or proof can revive them.
func TestHeadCheckPendingClaimsLeaveAnotherStore(t *testing.T) {
	device := newTestHeadCheckWorld()
	pin := testMainChain.pin(14)
	state, _ := testReconcile(t, device, headCheckState{}, testHeadPeer, device.message(pin), testHeadStart)
	message := device.message(testMainChain.pin(10))
	message.Unverified = []*protocol.UnverifiedPin{{Pin: pin, Path: [][]byte{testHeadPeer.Bytes()}}}
	state, _ = testReconcile(t, device, state, testHeadPeerB, message, testHeadStart)
	if state.fetchOf(pin) == nil || !testHolds(state, pin) {
		t.Fatal("the same-store claim did not start a fetch and hold a relay")
	}
	mine := device.mine(testHeadStart)
	device.peers[testHeadPeer] = testHeadOtherStore
	if _, relayed := state.relayedTo(testHeadPeerC, mine.sources.Peers); len(relayed) != 0 {
		t.Fatal("relayed a cached claim from another store")
	}
	mine.now = mine.now.Add(mine.settings.HeadCheckFetchTimeout)
	for _, next := range []func(headCheckState, *headCheckMine) (headCheckState, headCheckStep){
		headCheckFetched,
		headCheckRound,
		func(state headCheckState, mine *headCheckMine) (headCheckState, headCheckStep) {
			return headCheckProved(state, mine, pin, testHeadPeer, nil, true)
		},
	} {
		nextState, step := next(state, mine)
		if nextState.withheld != nil || nextState.fetchOf(pin) != nil || testHolds(nextState, pin) || len(step.acts) != 0 || len(step.forks) != 0 {
			t.Fatalf("the old claim changed state: %+v, step %+v", nextState, step)
		}
	}
}

// A retried RPC must validate the current Hello and data classification before using its prepared body.
func TestHeadCheckRetryChecksCurrentPeerStore(t *testing.T) {
	device := newTestHeadCheckWorld()
	transport := &headCheckTransport{sources: device.mine(testHeadStart).sources}
	peer := &SubprotocolPeerIdentity{SidecarId: testHeadPeer}
	if !transport.headCheckPeerMayRead(peer, testHeadPeer, false) {
		t.Fatal("a same-store peer could not read its store's HeadCheck")
	}
	device.peers[testHeadPeer] = testHeadOtherStore
	if transport.headCheckPeerMayRead(peer, testHeadPeer, false) || !transport.headCheckPeerMayRead(peer, testHeadPeer, true) {
		t.Fatal("a reclassified peer did not get only the filtered exchange")
	}
	peer.Restricted = true
	if transport.headCheckPeerMayRead(peer, testHeadPeer, true) {
		t.Fatal("a restricted session could read a HeadCheck body")
	}
}

// A round picks no peer of another store, own or another member's, sharing a repo or not.
func TestHeadCheckRoundsLeaveAnotherStoreOut(t *testing.T) {
	peers := map[Id]HeadCheckPeer{}
	candidates := []HeadCheckCandidate{}
	add := func(own bool, sharesRepo bool, peer HeadCheckPeer) Id {
		sidecarId := NewId()
		peers[sidecarId] = peer
		candidates = append(candidates, HeadCheckCandidate{SidecarId: sidecarId, Own: own, SharesRepo: sharesRepo})
		return sidecarId
	}
	ownOfThisStore := add(true, false, HeadCheckPeer{Admitted: true})
	otherOfThisStore := add(false, false, HeadCheckPeer{Admitted: true})
	islands := []Id{add(true, true, testHeadOtherStore), add(true, false, testHeadOtherStore), add(false, true, testHeadOtherStore)}
	for seed := uint64(1); seed <= 8; seed += 1 {
		picks := headCheckRoundPicks(candidates, testHeadCheckPeerMap(peers), testHeadSelf, 8, 2, testSeededRandom(seed))
		if len(picks) != 2 || !slices.Contains(picks, ownOfThisStore) || !slices.Contains(picks, otherOfThisStore) {
			t.Fatalf("seed %d picked %v", seed, picks)
		}
		for _, island := range islands {
			if slices.Contains(picks, island) {
				t.Fatalf("seed %d picked a peer of another store", seed)
			}
		}
	}
}

// A session is of another store when it is restricted or its admission carries bit 5; a session of this
// store, or none, is not.
func TestHeadCheckStoreOfASession(t *testing.T) {
	row := func(capabilities uint32) *AclSidecar {
		return &AclSidecar{Row: &bridge.SidecarRow{SidecarId: testHeadPeer.Bytes(), Capabilities: capabilities}}
	}
	paired := uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED)
	readOnly := uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	for _, c := range []struct {
		name  string
		peer  *SubprotocolPeerIdentity
		other bool
	}{
		{name: "no session", peer: nil},
		{name: "an admission of this store", peer: &SubprotocolPeerIdentity{SidecarId: testHeadPeer, Admission: row(readOnly)}},
		{name: "M1's first-use pin", peer: &SubprotocolPeerIdentity{SidecarId: testHeadPeer}},
		{name: "a paired device's admission", peer: &SubprotocolPeerIdentity{SidecarId: testHeadPeer, Admission: row(paired | readOnly)}, other: true},
		{name: "a restricted session", peer: &SubprotocolPeerIdentity{SidecarId: testHeadPeer, Restricted: true}, other: true},
	} {
		if got := peerSessionOtherStore(c.peer); got != c.other {
			t.Errorf("%s: another store %t, want %t", c.name, got, c.other)
		}
	}
}

// Marks a's and b's admissions paired, bit 5, as each island admits the other device for reach alone.
func testHeadPair(world *testHeadCheckWorld, sides ...*testHeadCheckSide) {
	for _, side := range sides {
		world.pair.authority.edit(side.sidecarId, func(row *bridge.SidecarRow) {
			row.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED)
		})
	}
}

// Two devices, each on its own island's log, a veto and the shared group's epoch held, and a ref both
// read forked at one version: what a paired exchange and its twin of one store compare.
func testHeadTwoLogs(t *testing.T) (*testHeadCheckWorld, *testHeadCheckSide, *testHeadCheckSide, Id, Id) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	b := world.add(testForkChain(3), 10, nil)
	refGroupId, otherGroupId := NewId(), NewId()
	repoId, refId := NewId(), NewId()
	for i, side := range []*testHeadCheckSide{a, b} {
		side.source.vetoes = [][]byte{[]byte("a held veto")}
		side.source.groups[otherGroupId] = &protocol.GroupHead{GroupId: otherGroupId.Bytes(), Epoch: 2, EpochAuthenticator: testHeadDigest("epoch", 2)}
		chain := testHeadDigest("ref", 6)
		if i == 1 {
			chain = testHeadDigest("forked ref", 6)
		}
		side.source.refs[[2]Id{repoId, refId}] = HeadCheckRef{
			Head:    &protocol.RefHead{RepoId: repoId.Bytes(), RefId: refId.Bytes(), Version: 6, Chain: chain},
			GroupId: refGroupId,
		}
	}
	return world, a, b, refGroupId, otherGroupId
}

// Two paired devices of two islands, whose logs share a network_id and part after 3, hold an ordinary
// session: their HeadCheck carries no auth pin, veto, epoch, proven or unverified pin, so neither log
// forks the other, nothing is witnessed, no veto is taken, and the ref both read, forked, still alarms
// and stops its group alone. The pins come from the sessions' bit-5 admissions; the states hold the
// peers of this store, as a store not yet told of the pairing would.
func TestHeadCheckPairedDevicesOfTwoStoresCompareRefsAlone(t *testing.T) {
	world, a, b, refGroupId, otherGroupId := testHeadTwoLogs(t)
	testHeadPair(world, a, b)
	witnessed, err := a.subprotocol.HeadCheckNow(t.Context(), Id(b.clientId))
	if err != nil || witnessed {
		t.Fatalf("a paired exchange: witnessed %t: %v", witnessed, err)
	}
	b.awaitExchanges(1)
	sent := a.sentHeadChecks(t)
	if len(sent) != 1 {
		t.Fatalf("%d HeadChecks sent", len(sent))
	}
	message := sent[0]
	if message.Auth != nil || len(message.Vetoes) != 0 || message.Proven != nil || len(message.Unverified) != 0 || len(message.Groups) != 0 {
		t.Errorf("a paired device was sent its peer's log: %v", message)
	}
	if len(message.Refs) != 1 || !bytes.Equal(message.NetworkId, world.pair.networkId.Bytes()) {
		t.Errorf("a paired device was not sent the ref both read: %v", message)
	}
	for _, side := range []*testHeadCheckSide{a, b} {
		forks := side.alarmsOf(SidecarHeadAlarmFork)
		if len(forks) != 1 {
			t.Fatalf("%d fork alarms, want the ref's alone", len(forks))
		}
		remote := &protocol.RefHead{}
		if err := proto.Unmarshal(forks[0].Evidence[1], remote); err != nil || remote.GetVersion() != 6 {
			t.Errorf("the fork alarm's evidence is no ref at 6: %v", err)
		}
		if err := side.stop.SealAllowed(refGroupId); !errors.Is(err, ErrHeadStop) {
			t.Errorf("the forked ref's group still seals: %v", err)
		}
		if err := side.stop.SealAllowed(otherGroupId); err != nil {
			t.Errorf("another store's log stopped this one's groups: %v", err)
		}
		if !side.stop.WitnessedAt().IsZero() || side.stop.Withheld() != nil || len(side.stop.Unverified()) != 0 {
			t.Error("another store's log moved witnessed_at, withheld or unverified")
		}
		side.source.actLock.Lock()
		vetoCount := len(side.source.heldVetoes)
		side.source.actLock.Unlock()
		if vetoCount != 0 {
			t.Errorf("%d vetoes taken from another store", vetoCount)
		}
	}
}

// The twin of one store: the same two logs, unpaired, fork each other's log, which stops every shared
// group on both sides, and the veto is taken.
func TestHeadCheckOneStoreTwinForksTheLog(t *testing.T) {
	_, a, b, _, otherGroupId := testHeadTwoLogs(t)
	if _, err := a.subprotocol.HeadCheckNow(t.Context(), Id(b.clientId)); err != nil {
		t.Fatal(err)
	}
	b.awaitExchanges(1)
	if message := a.sentHeadChecks(t)[0]; message.Auth == nil || len(message.Vetoes) != 1 || len(message.Groups) != 1 {
		t.Errorf("one store's HeadCheck left out its log: %v", message)
	}
	for _, side := range []*testHeadCheckSide{a, b} {
		stopped := &HeadStopError{}
		if err := side.stop.SealAllowed(otherGroupId); !errors.As(err, &stopped) || stopped.Cause != HeadStopFork {
			t.Errorf("an auth fork in one store left a shared group sealing: %v", err)
		}
	}
}

// A HeadCheckProof is of this store's log: a paired device's request is refused PERMISSION_DENIED, while
// its twin of one store is answered.
func TestHeadCheckProofRequestFromAnotherStoreIsRefused(t *testing.T) {
	world := newTestHeadCheckWorldOf(t, 10)
	a := world.add(testMainChain, 10, nil)
	b := world.add(testMainChain, 10, nil)
	body, err := proto.Marshal(&protocol.HeadCheckProofRequest{After: 6})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := b.subprotocol.Call(t.Context(), Id(a.clientId), protocol.MessageType_HEAD_CHECK_PROOF_REQUEST, body, nil)
	proof := &protocol.HeadCheckProof{}
	if err != nil || proto.Unmarshal(answer, proof) != nil || len(proof.GetEntries()) != 4 {
		t.Fatalf("one store's proof request: %d entries: %v", len(proof.GetEntries()), err)
	}
	// paired: the state now holds b of another store, as an island that admitted it with bit 5 does
	a.source.setPeer(b.sidecarId, testHeadOtherStore)
	_, err = b.subprotocol.Call(t.Context(), Id(a.clientId), protocol.MessageType_HEAD_CHECK_PROOF_REQUEST, body, nil)
	if code, _ := SubprotocolErrorCode(err); code != protocol.ErrorCode_ERR_PERMISSION_DENIED {
		t.Errorf("another store's proof request: %v", err)
	}
}

// The page witness's state holds a paired device of another island, its row carrying capability bit 5, as of another
// current store, and a member's device of this store as of this one (D-PROTO-26).
func TestHeadCheckPageWitnessHoldsAPairedDeviceAsAnotherStore(t *testing.T) {
	net := newTestConfigNet(t)
	member := net.device("head check member device", net.ownerMemberId)
	net.admitDevice(net.owner, member, 0)
	paired := net.device("head check paired device", net.ownerMemberId)
	net.admitDevice(net.owner, paired, 0)
	state := net.log.State()
	rows := state.Rows()
	for _, row := range rows.Sidecars {
		if Id(row.GetSidecarId()) == paired.sidecarId {
			row.Capabilities |= uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED)
		}
	}
	if verdict := net.pushBase(net.owner, rows, net.n, state.Base().GetConfigVersion()+1, state.threshold); !verdict.Accepted() {
		t.Fatal(verdict.Refusal)
	}
	state = net.log.State()
	if peer := pageWitnessPeer(state, paired.sidecarId); !peer.Admitted || !peer.OtherStore {
		t.Fatalf("the paired device: %+v", peer)
	}
	if peer := pageWitnessPeer(state, member.sidecarId); !peer.Admitted || peer.OtherStore {
		t.Fatalf("the member's device: %+v", peer)
	}
	repoId, now := net.configRepoId(), time.UnixMilli(net.timeMs)
	for _, generation := range []bool{false, true} {
		if pageWitnessBothRead(state, net.owner.sidecarId, paired.sidecarId, repoId, now, generation) ||
			pageWitnessBothRead(state, paired.sidecarId, net.owner.sidecarId, repoId, now, generation) {
			t.Errorf("a paired admission has shared access, generation scope %t", generation)
		}
		if !pageWitnessBothRead(state, net.owner.sidecarId, member.sidecarId, repoId, now, generation) {
			t.Errorf("admitted member devices lack shared access, generation scope %t", generation)
		}
	}
}

// A verified admission still counts in HeadCheck when its signing key is absent from memory and disk.
func TestHeadCheckStoreWitnessUsesAdmissionWithColdSigningKey(t *testing.T) {
	net := newTestConfigNet(t)
	peer := net.device("head check cold key", net.ownerMemberId)
	net.admitDevice(net.owner, peer, 0)
	state := net.log.State()
	cold := &ConfigState{
		genesis:  state.genesis,
		n:        state.n,
		chain:    state.chain,
		timeMs:   state.timeMs,
		base:     state.base,
		members:  state.members,
		sidecars: map[Id]*bridge.SidecarRow{},
		aclRows:  state.aclRows,
	}
	for _, row := range state.Rows().Sidecars {
		cold.sidecars[Id(row.GetSidecarId())] = row
	}
	if row := cold.SidecarRow(peer.sidecarId); len(row.GetIdentityKeySha256()) != bridge.SigningKeyHashSize || len(cold.IdentityKey(peer.sidecarId)) != 0 {
		t.Fatal("the fixture needs a verified admission hash with a cold signing key")
	}
	if peerState := pageWitnessPeer(cold, peer.sidecarId); !headCheckStanding(peerState) || peerState.OtherStore {
		t.Fatalf("a same-store admission did not stand with a cold signing key: %+v", peerState)
	}
	candidates := pageWitnessCandidates(cold, net.owner.sidecarId)
	if !slices.ContainsFunc(candidates, func(candidate HeadCheckCandidate) bool {
		return candidate.SidecarId == peer.sidecarId && candidate.Own
	}) {
		t.Fatalf("a verified member device was absent from the round: %+v", candidates)
	}
}

// The selected store can change before its follower reopens. A transport can only see the client for its own log.
func TestHeadCheckStoreFollowerMustBeCurrent(t *testing.T) {
	running := &Sidecar{}
	tracker := running.storeTracker()
	holderId := NewId()
	island := StorageStoreRef{Mode: StorageModeIsland, HolderId: &holderId, GenesisSha256: bytes.Repeat([]byte{1}, 32)}
	nextHolderId := NewId()
	continuation := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &nextHolderId, GenesisSha256: bytes.Clone(island.GenesisSha256)}
	network := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &nextHolderId, GenesisSha256: bytes.Repeat([]byte{2}, 32)}
	tracker.inUse = island
	oldClient := &ConfigClient{}
	projection := &sidecarConfigFollowerProjection{source: island}
	follower := &SidecarConfigFollower{
		args:       &SidecarConfigFollowerArgs{},
		state:      NewMonitorValue(SidecarConfigFollowerStanding),
		client:     oldClient,
		projection: projection,
	}
	running.configFollower.Store(follower)
	oldSources := newPageWitnessSourcesAtStore(running, &island)
	continuationSources := newPageWitnessSourcesAtStore(running, &continuation)
	newSources := newPageWitnessSourcesAtStore(running, &network)
	if oldSources.auth() != oldClient || newSources.auth() != nil {
		t.Fatal("only the current island should read its follower")
	}
	tracker.inUse = continuation
	if oldSources.auth() != nil || continuationSources.auth() != nil {
		t.Fatal("the witness used the previous holder before checking the continuation")
	}
	// T43 publishes the continuation source after the selected holder serves the same anchored Genesis.
	projection.source = continuation
	if oldSources.auth() != nil || continuationSources.auth() != oldClient {
		t.Fatal("the witness did not follow the rebound client on the same Genesis")
	}
	tracker.inUse = network
	if oldSources.auth() != nil || continuationSources.auth() != nil || newSources.auth() != nil {
		t.Fatal("a witness read from the former store's follower")
	}
	newClient := &ConfigClient{}
	follower.client = newClient
	follower.projection = &sidecarConfigFollowerProjection{source: network}
	if oldSources.auth() != nil || newSources.auth() != newClient {
		t.Fatal("only the new store's transport should read the reopened follower")
	}
}

// Native hosts use the attached verified follower and its own file and group clients, without a member replica.
func TestHeadCheckNativeStoreClientsFollowVerifiedConfig(t *testing.T) {
	current := newTestConfigNet(t)
	previous := newTestConfigNet(t)
	running := &Sidecar{}
	tracker := running.storeTracker()
	holderId := NewId()
	storeRef := StorageStoreRef{Mode: StorageModeIsland, HolderId: &holderId, GenesisSha256: current.log.State().genesisChain[:]}
	tracker.inUse = storeRef
	client := &ConfigClient{}
	client.configLog.Store(current.log)
	group := &GkmGroupClient{state: previous.log.State()}
	evs := &EvsClient{}
	follower := &SidecarConfigFollower{
		args: &SidecarConfigFollowerArgs{
			HeadCheckClients: func() (*GkmGroupClient, *EvsClient) { return group, evs },
		},
		state:      NewMonitorValue(SidecarConfigFollowerStanding),
		client:     client,
		projection: &sidecarConfigFollowerProjection{source: storeRef},
	}
	running.configFollower.Store(follower)
	sources := newPageWitnessSourcesAtStore(running, &storeRef)
	if sources.auth() != client || sources.refs() != evs || sources.gens() != nil || sources.groups() != nil {
		t.Fatal("the native witness disclosed a key head judged by a former log")
	}
	group.state = current.log.State()
	if sources.gens() != group || sources.groups() != group {
		t.Fatal("the native witness did not use the current log's key client")
	}
}

// A device alone writes on in its own store, however long nobody confirms its log, also after a restart: its groups are its
// own as soon as its key client says which repo each one is of. A group nothing is known of, and one that another member's
// device reads, stop at the limit as before.
func TestADeviceAloneSealsOnAfterARestart(t *testing.T) {
	for _, c := range []struct {
		name   string
		shared bool
		// whether the keychain shows the device's groups at its start
		reads bool
		stops bool
	}{
		{name: "its own", reads: true},
		{name: "one the keychain doesn't show", stops: true},
		{name: "one another member's device reads", shared: true, reads: true, stops: true},
	} {
		net := newTestConfigNet(t)
		if c.shared {
			net.admitMemberDevice("another")
		}
		state := net.log.State()
		configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
		if err != nil {
			t.Fatal(err)
		}
		instance := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
		enrollTestInstanceIn(t, instance, net.networkId)
		identity := &SidecarIdentity{NetworkId: net.networkId, SidecarId: net.owner.sidecarId}
		clock := newTestHeadStopClock()
		groupId := NewId()
		secrets := instance.secrets(net.networkId, gkmUpkeepSecretsNamespace)
		if c.reads {
			pins := &gkmRepoPins{groupId: groupId, generation: 1, commitment: bytes.Repeat([]byte{7}, 32)}
			if err := secrets.Put(gkmRepoRecordName(configRepoId, "pins"), pins.encode()); err != nil {
				t.Fatal(err)
			}
		}
		for _, start := range []string{"the first start", "a restart"} {
			settings := testDefaultSettings()
			settings.Log = NewNoopLogger()
			settings.Clock = clock
			running := newSidecarBase(&testSidecarHost{}, settings)
			running.instance = instance
			storeRef := StorageStoreRef{Mode: StorageModeIsland, HolderId: &identity.SidecarId, GenesisSha256: state.genesisChain[:]}
			running.storeTracker().inUse = storeRef
			ctx, cancel := context.WithCancel(t.Context())
			group, err := NewGkmGroupClient(&GkmGroupClientArgs{
				SidecarId: identity.SidecarId, NetworkId: net.networkId, Api: &GkmApi{}, Secrets: secrets, Store: instance.Store(&net.networkId),
				Sign:  func(string, bridge.SignedType, []byte, *Id) (*bridge.Signed, error) { return nil, ErrSidecarClosed },
				Clock: clock, Log: settings.Log,
			})
			if err != nil {
				t.Fatal(err)
			}
			hints, err := NewGkmHints(ctx, &GkmHintsArgs{Clock: clock})
			if err != nil {
				t.Fatal(err)
			}
			group.AttachHints(ctx, hints)
			group.AuthAdvanced(state)
			client := &ConfigClient{}
			client.configLog.Store(net.log)
			running.configFollower.Store(&SidecarConfigFollower{
				args: &SidecarConfigFollowerArgs{
					HeadCheckClients: func() (*GkmGroupClient, *EvsClient) { return group, nil },
				},
				state:      NewMonitorValue(SidecarConfigFollowerStanding),
				client:     client,
				projection: &sidecarConfigFollowerProjection{source: storeRef},
			})
			witness := newPageWitness(ctx, running, newPageWitnessSources(running), DefaultPageWitnessSettings())
			// what the witness asks once the generation's transport stands, which none does here
			stops, err := witness.stopState(&SidecarEnv{Identity: identity}, storeRef)
			if err != nil {
				t.Fatal(err)
			}
			if err := stops.SealAllowed(groupId); err != nil && start == "the first start" {
				t.Fatalf("%s, %s: %v", c.name, start, err)
			}
			clock.Advance(73 * time.Hour)
			err = stops.SealAllowed(groupId)
			if stop := (&HeadStopError{}); c.stops != errors.As(err, &stop) || c.stops && stop.Cause != HeadStopUnwitnessed || !c.stops && err != nil {
				t.Fatalf("%s, 73 hours after %s: %v", c.name, start, err)
			}
			witness.close()
			hints.Close()
			cancel()
		}
	}
}

// Secrets that don't read while unread is set, as a locked keychain's.
type testUnreadSecrets struct {
	SidecarSecrets
	unread atomic.Bool
}

func (self *testUnreadSecrets) Get(name string) ([]byte, error) {
	if self.unread.Load() {
		return nil, ErrSidecarClosed
	}
	return self.SidecarSecrets.Get(name)
}

func (self *testUnreadSecrets) List(prefix string) ([]string, error) {
	if self.unread.Load() {
		return nil, ErrSidecarClosed
	}
	return self.SidecarSecrets.List(prefix)
}

// A keychain that doesn't read as a device starts is read again soon, not first at the next hourly resync, and one that
// doesn't read later takes no group from what the device knows.
func TestHeadsThatDoNotReadAtTheStartAreReadAgain(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	secrets := &testUnreadSecrets{SidecarSecrets: instance.secrets(enrollment.networkId, gkmUpkeepSecretsNamespace)}
	groupId, clock := NewId(), newTestHeadStopClock()
	pins := &gkmRepoPins{groupId: groupId, generation: 1, commitment: bytes.Repeat([]byte{7}, 32)}
	if err := secrets.Put(gkmRepoRecordName(NewId(), "pins"), pins.encode()); err != nil {
		t.Fatal(err)
	}
	group, err := NewGkmGroupClient(&GkmGroupClientArgs{
		SidecarId: enrollment.sidecarId, NetworkId: enrollment.networkId, Api: &GkmApi{}, Secrets: secrets,
		Sign:  func(string, bridge.SignedType, []byte, *Id) (*bridge.Signed, error) { return nil, ErrSidecarClosed },
		Clock: clock, Log: NewNoopLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	hints, err := NewGkmHints(t.Context(), &GkmHintsArgs{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	defer hints.Close()
	secrets.unread.Store(true)
	group.AttachHints(t.Context(), hints)
	if _, held := group.GenHead(groupId); held {
		t.Fatal("a group nothing was read of is held")
	}
	secrets.unread.Store(false)
	// the next try is a pause away, and not an hour
	testAwaitParked(t, "select", "(*GkmGroupClient).loadHeadsAgain")
	clock.Advance(gkmHeadsRetryTimeout)
	testAwaitDone(t, "what the device holds to be read again", func() bool {
		_, held := group.GenHead(groupId)
		return held
	})
	secrets.unread.Store(true)
	if err := group.LoadHeads(); !errors.Is(err, ErrSidecarClosed) {
		t.Fatalf("a load that reads nothing: %v", err)
	}
	if _, held := group.GenHead(groupId); !held {
		t.Fatal("a load that read nothing took a group from memory")
	}
}

// A new store has its own persisted stops. Returning to the first store picks up its earlier stop again.
func TestHeadCheckStoreStopsFollowTheSelectedGenesis(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	settings := testDefaultSettings()
	settings.Log = NewNoopLogger()
	running := newSidecarBase(&testSidecarHost{}, settings)
	running.instance = instance
	witness := newPageWitness(t.Context(), running, newPageWitnessSources(running), DefaultPageWitnessSettings())
	t.Cleanup(witness.close)
	identity := &SidecarIdentity{NetworkId: enrollment.networkId, SidecarId: enrollment.sidecarId}
	env := &SidecarEnv{Identity: identity}
	tracker := running.storeTracker()
	setStore := func(digest byte) {
		tracker.stateLock.Lock()
		defer tracker.stateLock.Unlock()
		tracker.inUse = StorageStoreRef{Mode: StorageModeIsland, HolderId: &identity.SidecarId, GenesisSha256: bytes.Repeat([]byte{digest}, 32)}
	}
	setStore(1)
	first, err := witness.stopState(env, witness.sources.storeRef())
	if err != nil {
		t.Fatal(err)
	}
	groupId := NewId()
	first.ReportFork(HeadFork{Kind: HeadForkGen, GroupId: groupId})
	if err := first.SealAllowed(groupId); !errors.Is(err, ErrHeadStop) {
		t.Fatalf("first store's fork: %v", err)
	}
	setStore(2)
	if err := witness.SealAllowed(groupId); !errors.Is(err, errPageWitnessNoReplica) {
		t.Fatalf("old store still judged sealing: %v", err)
	}
	second, err := witness.stopState(env, witness.sources.storeRef())
	if err != nil || second == first {
		t.Fatalf("second store did not start its own state: %v", err)
	}
	if err := second.SealAllowed(groupId); err != nil {
		t.Fatalf("the first store's fork stopped the second store: %v", err)
	}
	setStore(1)
	first, err = witness.stopState(env, witness.sources.storeRef())
	if err != nil {
		t.Fatal(err)
	}
	if err := first.SealAllowed(groupId); !errors.Is(err, ErrHeadStop) {
		t.Fatalf("the first store's persisted fork was lost: %v", err)
	}
	// Hosted is a store of its own too, with its own persisted stops.
	tracker.stateLock.Lock()
	tracker.inUse = StorageStoreRef{Mode: StorageModeHosted}
	tracker.stateLock.Unlock()
	hosted, err := witness.stopState(env, witness.sources.storeRef())
	if err != nil || hosted == first {
		t.Fatalf("hosted storage did not start its own state: %v", err)
	}
	if err := hosted.SealAllowed(groupId); err != nil {
		t.Fatalf("the local store's fork stopped hosted storage: %v", err)
	}
	hosted.ReportFork(HeadFork{Kind: HeadForkGen, GroupId: groupId})
	setStore(2)
	if second, err = witness.stopState(env, witness.sources.storeRef()); err != nil {
		t.Fatal(err)
	}
	if err := second.SealAllowed(groupId); err != nil {
		t.Fatalf("hosted storage's fork stopped a local store: %v", err)
	}
}

// A native device whose store is hosted keeps §6.4's stops with no dispatcher up, as while it is offline: it seals until
// its witness bound, a fork stops at once and over a restart, and a state that does not open stops too. A page, which
// writes only online, seals nothing meanwhile.
func TestHeadCheckStopsAHostedStoresSealsOffline(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	clock := newTestArmedClock()
	settings := DefaultSidecarSettings()
	settings.Log, settings.Clock = NewNoopLogger(), clock
	identity := &SidecarIdentity{NetworkId: enrollment.networkId, SidecarId: enrollment.sidecarId}
	start := func(native bool) (*Sidecar, *pageWitness) {
		running := newSidecarBase(&testSidecarHost{}, settings)
		running.instance = instance
		running.setIdentity(nil, identity)
		witness := newPageWitness(t.Context(), running, newPageWitnessSources(running), DefaultPageWitnessSettings())
		t.Cleanup(witness.close)
		witness.native = native
		witness.installSealingGuard()
		return running, witness
	}
	forked, unaffected := NewId(), NewId()
	page, pageHeadCheck := start(false)
	if err := page.headSealAllowed(unaffected); !errors.Is(err, errPageWitnessNoReplica) {
		t.Fatalf("a page with no dispatcher: %v", err)
	}
	pageHeadCheck.close()

	device, witness := start(true)
	if err := device.headSealAllowed(forked); err != nil {
		t.Fatalf("a new device offline: %v", err)
	}
	device.reportHeadFork(HeadFork{Kind: HeadForkGen, GroupId: forked})
	if err := device.headSealAllowed(forked); !errors.Is(err, ErrHeadStop) {
		t.Fatalf("a fork found offline did not stop its group: %v", err)
	}
	witness.close()

	// the bound counts from this state's first start, over the restart
	clock.advance((WitnessBoundMinHours - 1) * time.Hour)
	device, witness = start(true)
	if err := device.headSealAllowed(forked); !errors.Is(err, ErrHeadStop) {
		t.Fatalf("the fork did not survive the restart: %v", err)
	}
	if err := device.headSealAllowed(unaffected); err != nil {
		t.Fatalf("an unaffected group before the bound: %v", err)
	}
	clock.advance(time.Hour)
	stopped := &HeadStopError{}
	if err := device.headSealAllowed(unaffected); !errors.As(err, &stopped) || stopped.Cause != HeadStopUnwitnessed {
		t.Fatalf("a shared group at the bound: %v", err)
	}
	witness.close()

	store, err := instance.Store(&identity.NetworkId).Directory(headCheckStopDirectory(StorageStoreRef{}), sidecarAuthlogClass)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := store.Create(headStopFileName)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Write([]byte("{")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	device, _ = start(true)
	if err := device.headSealAllowed(unaffected); !errors.Is(err, errHeadStopDocument) {
		t.Fatalf("a state that does not open: %v", err)
	}
}

// A native device joins HeadCheck on the hosted store in each client generation, and keeps its stops between them.
func TestHeadCheckJoinsANativeDeviceOnTheHostedStore(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	settings := DefaultSidecarSettings()
	settings.Log = NewNoopLogger()
	running := newSidecarBase(&testSidecarHost{}, settings)
	running.instance = instance
	identity := &SidecarIdentity{NetworkId: enrollment.networkId, SidecarId: enrollment.sidecarId}
	running.setIdentity(nil, identity)
	running.leg = &sidecarConnectLeg{sidecar: running}
	follower := &SidecarConfigFollower{
		ctx:    t.Context(),
		cancel: func() {},
		args: &SidecarConfigFollowerArgs{
			HeadCheckClients: func() (*GkmGroupClient, *EvsClient) { return nil, nil },
		},
		state: NewMonitorValue(SidecarConfigFollowerWaiting),
	}
	remove, err := running.attachConfigFollower(follower)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	witness, ok := running.headCheckStops().(*pageWitness)
	if !ok || !witness.native {
		t.Fatal("a native host has no witness of its own")
	}
	world := newTestHeadCheckWorldOf(t, 10)
	peerIdentity := newTestRpcIdentity()
	world.pair.authority.admit(peerIdentity.sidecarId, peerIdentity.identitySeed, nil)
	forked := NewId()
	for generation := range 2 {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		dispatcher := world.pair.add(peerIdentity, nil)
		if err := witness.attach(&SidecarEnv{Ctx: ctx, Identity: identity, Subprotocol: dispatcher.subprotocol, SidecarApi: &SidecarApi{}}); err != nil {
			t.Fatal(err)
		}
		awaitTestPage(t, "the hosted store's witness joined", witness.joinedCount, func(count int) bool { return count == 1 })
		if dispatcher.subprotocol.headCheck.Load() == nil {
			t.Fatal("the dispatcher answers no HeadCheck")
		}
		if generation == 0 {
			witness.ReportFork(HeadFork{Kind: HeadForkGen, GroupId: forked})
		}
		if err := running.headSealAllowed(forked); !errors.Is(err, ErrHeadStop) {
			t.Fatalf("generation %d: the fork did not stop its group: %v", generation, err)
		}
		if err := running.headSealAllowed(NewId()); err != nil {
			t.Fatalf("generation %d: an unaffected group: %v", generation, err)
		}
		cancel()
		awaitTestPage(t, "the witness left with its generation", witness.joinedCount, func(count int) bool { return count == 0 })
		if err := running.headSealAllowed(NewId()); err != nil {
			t.Fatalf("after generation %d, offline: %v", generation, err)
		}
	}
}

// A native device's dispatcher starts before its own log has loaded, as an app that opens again does. Its start's round
// asks for the other device of the network as soon as the follower stands, with no clock moved, and once.
func TestHeadCheckNativeStartRoundsOnceItsLogStands(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	settings := validSidecarSettings()
	settings.Log = NewNoopLogger()
	running := newSidecarBase(&testSidecarHost{}, settings)
	running.instance = instance
	identity := &SidecarIdentity{NetworkId: enrollment.networkId, SidecarId: enrollment.sidecarId}
	running.setIdentity(nil, identity)
	running.leg = &sidecarConnectLeg{sidecar: running}
	net := newTestConfigNet(t)
	net.admitDevice(net.owner, testConfigDevice{sidecarId: identity.SidecarId, memberId: net.ownerMemberId, key: testConfigDeviceKey("laptop")}, 0)
	client := &ConfigClient{cancel: func() {}, position: NewMonitorValue[uint64](0)}
	follower := &SidecarConfigFollower{
		ctx:    t.Context(),
		cancel: func() {},
		args: &SidecarConfigFollowerArgs{
			HeadCheckClients: func() (*GkmGroupClient, *EvsClient) { return nil, nil },
		},
		state:      NewMonitorValue(SidecarConfigFollowerWaiting),
		client:     client,
		projection: &sidecarConfigFollowerProjection{source: running.headCheckStoreRef()},
	}
	running.configFollower.Store(follower)
	remove, err := running.attachConfigFollower(follower)
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	witness := running.headCheckStops().(*pageWitness)
	world := newTestHeadCheckWorldOf(t, 10)
	world.pair.authority.admit(net.owner.sidecarId, newTestRpcIdentity().identitySeed, nil)
	dispatcher := world.pair.add(nil, nil)
	// whom the device's rounds asked api for, which it does for each peer with no standing Hello
	asked := make(chan string, 16)
	api, err := newSidecarApi(settings, &evsTestTransport{handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		asked <- request.URL.Path
		writer.WriteHeader(http.StatusNotFound)
	})}, nil)
	if err != nil {
		t.Fatal(err)
	}
	api.byJwt = "a.b.c"
	if err := witness.attach(&SidecarEnv{Ctx: t.Context(), Identity: identity, Subprotocol: dispatcher.subprotocol, SidecarApi: api}); err != nil {
		t.Fatal(err)
	}
	awaitTestPage(t, "the witness joined", witness.joinedCount, func(count int) bool { return count == 1 })
	roundCount := dispatcher.subprotocol.headCheck.Load().roundCount
	rounds := func(want uint64) {
		t.Helper()
		awaitTestPage(t, "a round", roundCount, func(count uint64) bool { return want <= count })
	}
	rounds(1)
	client.configLog.Store(net.log)
	client.position.Set(net.log.Pin().GetVersion())
	follower.state.Set(SidecarConfigFollowerCatchingUp)
	if len(asked) != 0 {
		t.Fatalf("a device whose log has not loaded asked for %s", <-asked)
	}
	follower.state.Set(SidecarConfigFollowerStanding)
	rounds(2)
	if len(asked) != 1 {
		t.Fatalf("the start asked for %d devices, not the network's other one", len(asked))
	}
	if path := <-asked; path != "/sidecar/identity/"+net.owner.sidecarId.String() {
		t.Fatalf("the start asked for %s", path)
	}
	// the log moves on: the next round is the interval's
	client.position.Set(net.log.Pin().GetVersion() + 1)
	dispatcher.clock.Advance(dispatcher.settings.HeadCheckInterval)
	rounds(3)
	if count, _ := roundCount.Get(); count != 3 || len(asked) != 1 {
		t.Fatalf("%d rounds and %d more asked for after an interval", count, len(asked))
	}
}

// A native device's HeadCheck summons by api's wake route, and takes its member's other standing devices for the possible
// app hosts: not itself, an agent, another member's device, a paired one or a revoked one. The page Worker summons no one.
func TestHeadCheckNativeDeviceSummonsItsMembersDevices(t *testing.T) {
	for _, native := range []bool{true, false} {
		func() {
			instance, enrollment := newTestEnrolledInstance(t)
			net := newTestConfigNet(t)
			tagId := testConfigId("ci tag")
			net.withTagOwner(tagId, net.ownerMemberId)
			phone := net.device("phone", net.ownerMemberId)
			net.admitDevice(net.owner, phone, 0)
			other := net.admitMemberDevice("another")
			paired := net.admitPaired("a television")
			revoked := net.device("revoked device", net.ownerMemberId)
			net.admitDevice(net.owner, revoked, 0)
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(revoked, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
			agent := net.device("agent", Id{})
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.admission(agent, []Id{tagId}, false, net.timeMs+24*60*60*1000, 0))
			net.admitDevice(net.owner, testConfigDevice{sidecarId: enrollment.sidecarId, memberId: net.ownerMemberId, key: testConfigDeviceKey("laptop")}, 0)

			settings := validSidecarSettings()
			settings.Log = NewNoopLogger()
			running := newSidecarBase(&testSidecarHost{}, settings)
			running.instance = instance
			identity := &SidecarIdentity{NetworkId: enrollment.networkId, SidecarId: enrollment.sidecarId}
			running.setIdentity(nil, identity)
			client := &ConfigClient{cancel: func() {}, position: NewMonitorValue(net.log.Pin().GetVersion())}
			client.configLog.Store(net.log)
			running.configFollower.Store(&SidecarConfigFollower{
				ctx:    t.Context(),
				cancel: func() {},
				args: &SidecarConfigFollowerArgs{
					HeadCheckClients: func() (*GkmGroupClient, *EvsClient) { return nil, nil },
				},
				state:      NewMonitorValue(SidecarConfigFollowerStanding),
				client:     client,
				projection: &sidecarConfigFollowerProjection{source: running.headCheckStoreRef()},
			})
			type wakeRequest struct {
				route string
				body  string
			}
			requests := make(chan wakeRequest, 1)
			api, err := newSidecarApi(settings, &evsTestTransport{handler: http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.URL.Path != "/sidecar/wake" {
					writer.WriteHeader(http.StatusNotFound)
					return
				}
				body, err := io.ReadAll(request.Body)
				if err != nil {
					t.Error(err)
				}
				requests <- wakeRequest{route: request.Method + " " + request.URL.Path, body: string(body)}
				writer.Write([]byte("{}"))
			})}, nil)
			if err != nil {
				t.Fatal(err)
			}
			api.byJwt = "a.b.c"
			dispatcher := newTestHeadCheckWorldOf(t, 10).pair.add(nil, nil)
			witness := newPageWitness(t.Context(), running, newPageWitnessSources(running), DefaultPageWitnessSettings())
			defer witness.close()
			witness.native = native
			if err := witness.attach(&SidecarEnv{Ctx: t.Context(), Identity: identity, Subprotocol: dispatcher.subprotocol, SidecarApi: api}); err != nil {
				t.Fatal(err)
			}
			awaitTestPage(t, "the witness joined", witness.joinedCount, func(count int) bool { return count == 1 })
			env := dispatcher.subprotocol.headCheck.Load().env
			if !native {
				if env.Wake != nil || env.AppHost != nil {
					t.Fatal("the page Worker summons devices")
				}
				return
			}
			if env.Wake == nil || env.AppHost == nil {
				t.Fatal("a native device summons no one")
			}
			for _, c := range []struct {
				name      string
				sidecarId Id
				appHost   bool
			}{
				{name: "the member's phone", sidecarId: phone.sidecarId, appHost: true},
				{name: "the member's desktop", sidecarId: net.owner.sidecarId, appHost: true},
				{name: "this device", sidecarId: enrollment.sidecarId},
				{name: "an agent", sidecarId: agent.sidecarId},
				{name: "another member's device", sidecarId: other.sidecarId},
				{name: "a paired device", sidecarId: paired.sidecarId},
				{name: "a revoked device", sidecarId: revoked.sidecarId},
				{name: "a device the state does not name", sidecarId: NewId()},
			} {
				if got := env.AppHost(c.sidecarId); got != c.appHost {
					t.Errorf("%s may be summoned: %t", c.name, got)
				}
			}
			if err := env.Wake(t.Context(), phone.sidecarId); err != nil {
				t.Fatal(err)
			}
			want := wakeRequest{route: sidecarWakeRoute, body: `{"sidecar_id":"` + phone.sidecarId.String() + `"}`}
			if got := testAwait(t, requests, "the summons"); got != want {
				t.Errorf("the summons was %+v, not %+v", got, want)
			}
		}()
	}
}

// Signals when the generation has attempted to open its persisted stops.
type testHeadCheckOpenLog struct {
	Logger
	errors chan error
}

func (self *testHeadCheckOpenLog) Warningf(format string, args ...any) {
	if format == "[headcheck]could not attach to the current store: %s" {
		select {
		case self.errors <- args[0].(error):
		default:
		}
	}
}

// The normal attach denies sealing until the promoted log's prior stop has been restored on that generation.
func TestHeadCheckStoreRestartWaitsForPersistedStops(t *testing.T) {
	for _, corrupt := range []bool{false, true} {
		func(t *testing.T) {
			instance, enrollment := newTestEnrolledInstance(t)
			log := &testHeadCheckOpenLog{Logger: NewNoopLogger(), errors: make(chan error, 1)}
			settings := testDefaultSettings()
			settings.Log = log
			running := newSidecarBase(&testSidecarHost{}, settings)
			running.instance = instance
			identity := &SidecarIdentity{NetworkId: enrollment.networkId, SidecarId: enrollment.sidecarId}
			island := StorageStoreRef{Mode: StorageModeIsland, HolderId: &identity.SidecarId, GenesisSha256: bytes.Repeat([]byte{1}, 32)}
			sources := newPageWitnessSources(running)
			initial := newPageWitness(t.Context(), running, sources, DefaultPageWitnessSettings())
			defer initial.close()
			stop, err := initial.stopState(&SidecarEnv{Identity: identity}, island)
			if err != nil {
				t.Fatal(err)
			}
			groupId := NewId()
			stop.ReportFork(HeadFork{Kind: HeadForkGen, GroupId: groupId})
			initial.close()

			promoted := island.clone()
			promoted.Mode = StorageModeNetwork
			sources.storeRef = promoted.clone
			if corrupt {
				func() {
					store, err := instance.Store(&identity.NetworkId).Directory(headCheckStopDirectory(promoted), sidecarAuthlogClass)
					if err != nil {
						t.Fatal(err)
					}
					writer, err := store.Create(headStopFileName)
					if err != nil {
						t.Fatal(err)
					}
					defer writer.Close()
					if _, err := writer.Write([]byte("{")); err != nil {
						t.Fatal(err)
					}
					if err := writer.Commit(); err != nil {
						t.Fatal(err)
					}
				}()
			}
			world := newTestHeadCheckWorldOf(t, 10)
			peerIdentity := newTestRpcIdentity()
			world.pair.authority.admit(peerIdentity.sidecarId, peerIdentity.identitySeed, nil)
			generation := world.pair.add(peerIdentity, nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			env := &SidecarEnv{Ctx: ctx, Identity: identity, Subprotocol: generation.subprotocol, SidecarApi: &SidecarApi{}}
			witness := newPageWitness(t.Context(), running, sources, DefaultPageWitnessSettings())
			defer witness.close()
			witness.native = true
			func() {
				witness.startLock.Lock()
				defer witness.startLock.Unlock()
				if err := witness.attach(env); err != nil {
					t.Fatal(err)
				}
				if err := running.headSealAllowed(groupId); !errors.Is(err, errPageWitnessNoReplica) {
					t.Fatalf("sealing while the stop was still opening: %v", err)
				}
			}()
			if corrupt {
				waitCtx, stopWait := context.WithTimeout(t.Context(), testPageTimeout)
				defer stopWait()
				select {
				case err := <-log.errors:
					if !errors.Is(err, errHeadStopDocument) {
						t.Fatal(err)
					}
				case <-waitCtx.Done():
					t.Fatal("the witness did not report its reopen failure")
				}
				if err := running.headSealAllowed(groupId); !errors.Is(err, errPageWitnessNoReplica) {
					t.Fatalf("sealing after reopen failed: %v", err)
				}
				return
			}
			awaitTestPage(t, "the promoted witness restored its state", witness.joinedCount, func(count int) bool { return count == 1 })
			witness.stateLock.Lock()
			opened := witness.stopStore.clone()
			witness.stateLock.Unlock()
			if !opened.Equal(promoted) {
				t.Fatalf("opened reference %+v, want %+v", opened, promoted)
			}
			if err := running.headSealAllowed(groupId); !errors.Is(err, ErrHeadStop) {
				t.Fatalf("the island's fork did not survive promotion and restart: %v", err)
			}
			if err := running.headSealAllowed(NewId()); err != nil {
				t.Fatalf("the restored generation still blocked an unaffected group: %v", err)
			}
			cancel()
			if err := running.headSealAllowed(NewId()); !errors.Is(err, errPageWitnessNoReplica) {
				t.Fatalf("sealing continued when the generation ended: %v", err)
			}
		}(t)
	}
}

func TestHeadCheckStoreReopensAfterCoalescedSelections(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	settings := testDefaultSettings()
	settings.Log = NewNoopLogger()
	running := newSidecarBase(&testSidecarHost{}, settings)
	running.instance = instance
	identity := &SidecarIdentity{NetworkId: enrollment.networkId, SidecarId: enrollment.sidecarId}
	original := StorageStoreRef{Mode: StorageModeIsland, HolderId: &identity.SidecarId, GenesisSha256: bytes.Repeat([]byte{1}, 32)}
	intermediate := original.clone()
	intermediate.GenesisSha256 = bytes.Repeat([]byte{2}, 32)

	sources := newPageWitnessSources(running)
	initial := newPageWitness(t.Context(), running, sources, DefaultPageWitnessSettings())
	defer initial.close()
	stop, err := initial.stopState(&SidecarEnv{Identity: identity}, original)
	if err != nil {
		t.Fatal(err)
	}
	groupId := NewId()
	stop.ReportFork(HeadFork{Kind: HeadForkGen, GroupId: groupId})
	initial.close()

	// The store changes during the first open and returns during the retry, without a further wakeup.
	var reads atomic.Int32
	settled := make(chan struct{})
	sources.storeRef = func() StorageStoreRef {
		switch reads.Add(1) {
		case 2:
			return intermediate
		case 4:
			close(settled)
		}
		return original
	}
	world := newTestHeadCheckWorldOf(t, 10)
	peerIdentity := newTestRpcIdentity()
	world.pair.authority.admit(peerIdentity.sidecarId, peerIdentity.identitySeed, nil)
	generation := world.pair.add(peerIdentity, nil)
	ctx, cancel := context.WithTimeout(t.Context(), testPageTimeout)
	defer cancel()
	witness := newPageWitness(t.Context(), running, sources, DefaultPageWitnessSettings())
	defer witness.close()
	if err := witness.attach(&SidecarEnv{Ctx: ctx, Identity: identity, Subprotocol: generation.subprotocol, SidecarApi: &SidecarApi{}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-settled:
	case <-ctx.Done():
		t.Fatal("the witness waited with the wrong store selected")
	}
	if err := running.headSealAllowed(groupId); !errors.Is(err, ErrHeadStop) {
		t.Fatalf("the original store's fork was lost: %v", err)
	}
	if err := running.headSealAllowed(NewId()); err != nil {
		t.Fatalf("the original store was unavailable after returning: %v", err)
	}
	cancel()
	awaitTestPage(t, "the returned store detached with the generation", witness.joinedCount, func(count int) bool { return count == 0 })
}

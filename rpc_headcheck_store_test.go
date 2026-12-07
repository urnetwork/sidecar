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
	"errors"
	"slices"
	"testing"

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
}

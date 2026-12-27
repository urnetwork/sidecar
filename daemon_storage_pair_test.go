//go:build !js && !ios && !android && !sdk_mobile_bind

// The daemon's island pairing methods (§5.8's storage.pairings, storage.pair and storage.unpair; D-CORE-27;
// D-CORE-13): the list is plain and the acts are Confirm methods, so hook and mcp mode and an unconfirmed control call
// never reach them; storage.pair opens pairing, offers and answers the pairing with its number, then signs this
// island's admission at the person's match and files it once the peer confirmed, or cancels at a mismatch; a refusal
// is an answer with section 3's code; .begin and .finish carry the same act in two calls. The Sidecar is real, its
// log post scripted; the peer is a scripted route.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A peer's pairing route, scripted: each form posted is kept, and answered by the state the test sets for it.
type daemonStoragePairTestPeer struct {
	stateLock sync.Mutex
	sidecarId Id
	clientId  Id
	key       []byte
	forms     []string
	states    map[string]string
	offline   bool
}

// A Community island's Sidecar whose pairing engine reaches peer in place of sockets, with its own admission in the
// config so it can sign.
func newDaemonStoragePairTestSidecar(t *testing.T) (*Sidecar, *testActAuthority, *testDeltaApi, *daemonStoragePairTestPeer) {
	t.Helper()
	sidecar, authority, deltaApi := newActTestSidecar(t)
	islandPairTestIslandMode(t, sidecar)
	identity := sidecar.currentIdentity()
	authority.sidecars[identity.SidecarId] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: identity.SidecarId.Bytes()}, MemberId: NewId()}
	peer := &daemonStoragePairTestPeer{
		sidecarId: NewId(), clientId: NewId(), key: bridge.TestSigningKey("daemon-pair-test-peer").PublicKey(),
		states: map[string]string{IslandPairingFormOffer: IslandPairingAnswerConfirming, IslandPairingFormConfirm: IslandPairingAnswerConfirmed, IslandPairingFormCancel: IslandPairingAnswerCancelled},
	}
	engine := sidecar.islandPairings()
	t.Cleanup(engine.close)
	engine.deps.listen = func(ctx context.Context, wanted bool) error { return nil }
	engine.deps.applyRevoke = func(ctx context.Context, peerId Id, signed []byte) error {
		if err := verifyIslandPairingRevoke(signed, identity.IdentityPublicKey, identity.NetworkId, identity.SidecarId, peerId); err != nil {
			return err
		}
		log, err := sidecar.storeLogClient()
		if err != nil {
			return err
		}
		pin, err := log.PostConfigDelta(ctx, signed)
		if err != nil {
			return err
		}
		authority.stateLock.Lock()
		defer authority.stateLock.Unlock()
		if row := configCloneAclSidecar(authority.sidecars[peerId]); row != nil {
			row.Row.RevokedAt = pin.GetVersion()
			authority.sidecars[peerId] = row
		}
		return nil
	}
	engine.deps.tagged = func(ctx context.Context, clientId Id) (bool, error) { return false, nil }
	engine.deps.candidates = func(ctx context.Context) ([]*IslandPairingCandidate, error) {
		return []*IslandPairingCandidate{{SidecarId: peer.sidecarId, ClientId: peer.clientId, StoreGenesis: bytes.Repeat([]byte{5}, 32)}}, nil
	}
	engine.deps.post = func(ctx context.Context, candidate *IslandPairingCandidate, request *IslandPairingRequest) (*islandPairingPosted, error) {
		peer.stateLock.Lock()
		defer peer.stateLock.Unlock()
		peer.forms = append(peer.forms, request.Form)
		if peer.offline {
			return nil, errors.New("the stream did not open")
		}
		return &islandPairingPosted{answer: &IslandPairingAnswer{State: peer.states[request.Form]}, clientId: peer.clientId, identityPublicKey: peer.key}, nil
	}
	return sidecar, authority, deltaApi, peer
}

func daemonStoragePairMethodsByName(daemon *Daemon) map[string]*DaemonMethod {
	methods := map[string]*DaemonMethod{}
	for _, method := range DaemonStoragePairMethods(daemon) {
		handler := method.Handler
		method.Handler = func(ctx context.Context, call *DaemonCall) (any, error) {
			// the dispatch says whose call it is, and a match asks at that daemon's desk
			call.daemon = daemon
			return handler(ctx, call)
		}
		methods[method.Name] = method
	}
	return methods
}

// Runs method's handler on sidecar with params, confirmed or not, as the dispatch would after its checks, decoding
// its answer into reply.
func callDaemonStoragePair(t *testing.T, method *DaemonMethod, sidecar *Sidecar, params any, confirmed bool, reply any) error {
	t.Helper()
	raw, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	networkId := sidecar.currentIdentity().NetworkId
	result, err := method.Handler(context.Background(), &DaemonCall{
		Hello: &DaemonHello{Mode: DaemonModeControl}, Params: raw, Sidecar: sidecar, Confirmed: confirmed, NetworkId: networkId,
	})
	if err != nil {
		return err
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, reply); err != nil {
		t.Fatal(err)
	}
	return nil
}

// The list is plain and every act a Confirm method on a network, the two-call forms included; hook and mcp mode and an
// unconfirmed control call never reach an act.
func TestDaemonStoragePairActsNeedThePersonsConfirmation(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	methods := daemonStoragePairMethodsByName(daemon)
	for name, confirm := range map[string]bool{
		DaemonMethodStoragePairings:     false,
		DaemonMethodStoragePair:         true,
		DaemonMethodStoragePairBegin:    true,
		DaemonMethodStoragePairFinish:   true,
		DaemonMethodStorageUnpair:       true,
		DaemonMethodStorageUnpairBegin:  true,
		DaemonMethodStorageUnpairFinish: true,
	} {
		method := methods[name]
		if method == nil || method.Confirm != confirm || !method.Network {
			t.Fatalf("%s: %+v", name, method)
		}
	}
	if len(methods) != 7 {
		t.Fatalf("%d methods", len(methods))
	}
	// the dispatch's own rule, on a method of the same shape: the handler never runs unconfirmed or outside control
	ran := 0
	if err := daemon.RegisterMethod(&DaemonMethod{Name: DaemonMethodStoragePair, Confirm: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		ran += 1
		return &DaemonStoragePairReply{}, nil
	}}); err != nil {
		t.Fatal(err)
	}
	line := `{"jsonrpc":"2.0","id":1,"method":"storage.pair","params":{}}`
	for _, mode := range []string{DaemonModeHook, DaemonModeMcp, DaemonModeControl} {
		if response := dispatchTest(daemon, mode, line); response.Error == nil {
			t.Errorf("storage.pair ran unconfirmed from %s", mode)
		}
	}
	if ran != 0 {
		t.Fatalf("the handler ran %d times", ran)
	}
	// and the act itself refuses an origin that is not the person's, whoever let the call through
	sidecar, _, _, peer := newDaemonStoragePairTestSidecar(t)
	reply := &DaemonStoragePairReply{}
	if err := callDaemonStoragePair(t, methods[DaemonMethodStoragePair], sidecar, &DaemonStoragePairParams{Peer: &peer.sidecarId}, false, reply); !errors.Is(err, ErrSidecarActMode) {
		t.Fatalf("an unconfirmed storage.pair: %v", err)
	}
	if err := callDaemonStoragePair(t, methods[DaemonMethodStorageUnpair], sidecar, &DaemonStorageUnpairParams{Peer: peer.sidecarId}, false, reply); !errors.Is(err, ErrSidecarActMode) {
		t.Fatalf("an unconfirmed storage.unpair: %v", err)
	}
	if len(peer.forms) != 0 {
		t.Fatalf("an unconfirmed call posted %v", peer.forms)
	}
}

// storage.pair opens pairing and offers, answering the pairing with its number; at the person's match it signs this
// island's admission of the peer and, the peer confirmed, files it; storage.pairings lists it; storage.unpair revokes
// it as unpaired.
func TestDaemonStoragePairWalksAPairing(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	methods := daemonStoragePairMethodsByName(daemon)
	sidecar, authority, deltaApi, peer := newDaemonStoragePairTestSidecar(t)
	identity := sidecar.currentIdentity()
	// the list before anything: open false, the candidate listed
	listed := &DaemonStoragePairReply{}
	if err := callDaemonStoragePair(t, methods[DaemonMethodStoragePairings], sidecar, &DaemonStoragePairingsParams{}, false, listed); err != nil {
		t.Fatal(err)
	}
	if listed.Refusal != nil || listed.Pairings == nil || listed.Pairings.Open || len(listed.Pairings.Pairings) != 0 ||
		len(listed.Pairings.Candidates) != 1 || listed.Pairings.Candidates[0].SidecarId != peer.sidecarId {
		t.Fatalf("the list: %+v", listed.Pairings)
	}
	// open alone
	opened := &DaemonStoragePairReply{}
	if err := callDaemonStoragePair(t, methods[DaemonMethodStoragePair], sidecar, &DaemonStoragePairParams{}, true, opened); err != nil {
		t.Fatal(err)
	}
	if opened.Refusal != nil || !opened.Pairings.Open || opened.Pairings.OpenUntilMs == 0 || len(peer.forms) != 0 {
		t.Fatalf("open: %+v, posted %v", opened.Pairings, peer.forms)
	}
	// the offer answers the pairing with its number
	offered := &DaemonStoragePairReply{}
	if err := callDaemonStoragePair(t, methods[DaemonMethodStoragePair], sidecar, &DaemonStoragePairParams{Peer: &peer.sidecarId}, true, offered); err != nil {
		t.Fatal(err)
	}
	number, err := PairingNumber(identity.NetworkId, bridge.SigningKeyHash(identity.IdentityPublicKey), bridge.SigningKeyHash(peer.key))
	if err != nil {
		t.Fatal(err)
	}
	if offered.Refusal != nil || offered.Pairing == nil || offered.Pairing.State != IslandPairingConfirming || offered.Pairing.Number != number ||
		offered.Pairing.PeerId != peer.sidecarId {
		t.Fatalf("the offer: %+v %+v", offered.Pairing, offered.Refusal)
	}
	if len(deltaApi.postsSoFar()) != 0 {
		t.Fatal("an offer filed something")
	}
	// the person's match: signed, the peer answers confirmed, filed
	paired := &DaemonStoragePairReply{}
	if err := callDaemonStoragePair(t, methods[DaemonMethodStoragePair], sidecar, &DaemonStoragePairParams{Peer: &peer.sidecarId, Confirm: DaemonStoragePairMatch}, true, paired); err != nil {
		t.Fatal(err)
	}
	if paired.Refusal != nil || paired.Pairing == nil || paired.Pairing.State != IslandPairingPaired || paired.Pairing.Number != "" {
		t.Fatalf("the match: %+v %+v", paired.Pairing, paired.Refusal)
	}
	posts := deltaApi.postsSoFar()
	if len(posts) != 1 {
		t.Fatalf("%d posts", len(posts))
	}
	signed, admit := &bridge.Signed{}, &protocol.SidecarAdmit{}
	if err := proto.Unmarshal(posts[0], signed); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(signed.GetBody(), admit); err != nil {
		t.Fatal(err)
	}
	if bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT || !bytes.Equal(admit.GetSidecarId(), peer.sidecarId.Bytes()) ||
		!bytes.Equal(admit.GetIdentityPublicKey(), peer.key) || admit.GetCapabilities() != uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED) {
		t.Fatalf("the admission filed: type %d %+v", signed.GetType(), admit)
	}
	if !slicesEqualStrings(peer.forms, []string{IslandPairingFormOffer, IslandPairingFormConfirm}) {
		t.Fatalf("the peer was posted %v", peer.forms)
	}
	// the island's log applies it; unpair then revokes it as unpaired, with no removal at api
	memberId := authority.sidecars[identity.SidecarId].MemberId
	peerKeySha256 := bridge.SigningKeyHash(peer.key)
	authority.stateLock.Lock()
	authority.sidecars[peer.sidecarId] = &AclSidecar{MemberId: memberId, Row: &bridge.SidecarRow{
		SidecarId: peer.sidecarId.Bytes(), IdentityKeySha256: peerKeySha256[:], Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED),
	}}
	authority.stateLock.Unlock()
	peer.stateLock.Lock()
	peer.states[IslandPairingFormUnpair] = IslandPairingAnswerUnpaired
	peer.stateLock.Unlock()
	unpaired := &DaemonStoragePairReply{}
	if err := callDaemonStoragePair(t, methods[DaemonMethodStorageUnpair], sidecar, &DaemonStorageUnpairParams{Peer: peer.sidecarId}, true, unpaired); err != nil {
		t.Fatal(err)
	}
	if unpaired.Refusal != nil || unpaired.Pairing == nil || unpaired.Pairing.State != IslandPairingEnded {
		t.Fatalf("unpair: %+v %+v", unpaired.Pairing, unpaired.Refusal)
	}
	posts = deltaApi.postsSoFar()
	revoke := &bridge.SidecarRevoke{}
	if len(posts) != 2 || proto.Unmarshal(posts[1], signed) != nil || proto.Unmarshal(signed.GetBody(), revoke) != nil ||
		revoke.GetReason() != bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_UNPAIRED || !bytes.Equal(revoke.GetSidecarId(), peer.sidecarId.Bytes()) {
		t.Fatalf("the revocation filed: %d posts, %+v", len(posts), revoke)
	}
	if removes, err := sidecar.pendingRemoves(); err != nil || len(removes) != 0 {
		t.Fatalf("an unpairing kept %d removals at api: %v", len(removes), err)
	}
	if !sidecar.IslandPairingPeerRefused(peer.sidecarId) {
		t.Fatal("the unpaired peer is not refused")
	}
}

// Section 3's codes: a mismatch, a peer not online, a device unknown, Pro; and params that are not the method's.
func TestDaemonStoragePairAnswersRefusals(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	methods := daemonStoragePairMethodsByName(daemon)
	sidecar, _, deltaApi, peer := newDaemonStoragePairTestSidecar(t)
	pair := func(params *DaemonStoragePairParams) *DaemonStoragePairReply {
		t.Helper()
		reply := &DaemonStoragePairReply{}
		if err := callDaemonStoragePair(t, methods[DaemonMethodStoragePair], sidecar, params, true, reply); err != nil {
			t.Fatal(err)
		}
		return reply
	}
	// a confirm with no pairing
	if reply := pair(&DaemonStoragePairParams{Peer: &peer.sidecarId, Confirm: DaemonStoragePairMatch}); reply.Refusal == nil || reply.Refusal.Code != StorageRefusalPairOffline {
		t.Fatalf("a confirm with pairing closed: %+v", reply.Refusal)
	}
	// a device nothing lists
	stranger := NewId()
	if reply := pair(&DaemonStoragePairParams{Peer: &stranger}); reply.Refusal == nil || reply.Refusal.Code != StorageRefusalPairOffline {
		t.Fatalf("an offer to a device not listed: %+v", reply.Refusal)
	}
	// the peer does not answer: the message is this code's own, never the stream's error
	peer.offline = true
	if reply := pair(&DaemonStoragePairParams{Peer: &peer.sidecarId}); reply.Refusal == nil || reply.Refusal.Code != StorageRefusalPairOffline ||
		reply.Refusal.Message != ErrIslandPairingOffline.Error() {
		t.Fatalf("an offer to a device that is away: %+v", reply.Refusal)
	}
	peer.offline = false
	// a mismatch cancels, and tells the peer
	if reply := pair(&DaemonStoragePairParams{Peer: &peer.sidecarId}); reply.Refusal != nil || reply.Pairing == nil {
		t.Fatalf("the offer: %+v", reply)
	}
	if reply := pair(&DaemonStoragePairParams{Peer: &peer.sidecarId, Confirm: DaemonStoragePairMismatch}); reply.Refusal == nil || reply.Refusal.Code != StorageRefusalPairMismatch {
		t.Fatalf("a mismatch: %+v", reply.Refusal)
	}
	if peer.forms[len(peer.forms)-1] != IslandPairingFormCancel || len(deltaApi.postsSoFar()) != 0 {
		t.Fatalf("a mismatch posted %v and filed %d", peer.forms, len(deltaApi.postsSoFar()))
	}
	// the peer says mismatch at this side's match: nothing is filed
	peer.states[IslandPairingFormConfirm] = IslandPairingAnswerCancelled
	pair(&DaemonStoragePairParams{Peer: &peer.sidecarId})
	if reply := pair(&DaemonStoragePairParams{Peer: &peer.sidecarId, Confirm: DaemonStoragePairMatch}); reply.Refusal == nil || reply.Refusal.Code != StorageRefusalPairMismatch {
		t.Fatalf("the peer's mismatch: %+v", reply.Refusal)
	}
	if len(deltaApi.postsSoFar()) != 0 {
		t.Fatal("a cancelled pairing filed its admission")
	}
	// unpair of a device this island does not admit
	unpaired := &DaemonStoragePairReply{}
	if err := callDaemonStoragePair(t, methods[DaemonMethodStorageUnpair], sidecar, &DaemonStorageUnpairParams{Peer: stranger}, true, unpaired); err != nil ||
		unpaired.Refusal == nil || unpaired.Refusal.Code != StorageRefusalRefused {
		t.Fatalf("unpair of a stranger: %+v %v", unpaired.Refusal, err)
	}
	// params
	for _, params := range []any{
		&DaemonStoragePairParams{Confirm: DaemonStoragePairMatch},
		&DaemonStoragePairParams{Peer: &peer.sidecarId, Confirm: "perhaps"},
		map[string]any{"device": "laptop"},
	} {
		if err := callDaemonStoragePair(t, methods[DaemonMethodStoragePair], sidecar, params, true, &DaemonStoragePairReply{}); !errors.Is(err, errDaemonStorageParams) {
			t.Errorf("params %+v: %v", params, err)
		}
	}
	if err := callDaemonStoragePair(t, methods[DaemonMethodStorageUnpair], sidecar, &DaemonStorageUnpairParams{}, true, &DaemonStoragePairReply{}); !errors.Is(err, errDaemonStorageParams) {
		t.Errorf("unpair with no peer: %v", err)
	}
	// Pro and Team: every method answers STORAGE_REFUSED
	sidecar.storage.stateLock.Lock()
	sidecar.storage.limits.limits = &QuotaLimits{Tier: "pro"}
	sidecar.storage.stateLock.Unlock()
	for name, params := range map[string]any{
		DaemonMethodStoragePairings: &DaemonStoragePairingsParams{},
		DaemonMethodStoragePair:     &DaemonStoragePairParams{Peer: &peer.sidecarId},
		DaemonMethodStorageUnpair:   &DaemonStorageUnpairParams{Peer: peer.sidecarId},
	} {
		reply := &DaemonStoragePairReply{}
		if err := callDaemonStoragePair(t, methods[name], sidecar, params, true, reply); err != nil || reply.Refusal == nil || reply.Refusal.Code != StorageRefusalRefused || reply.Pairings != nil {
			t.Errorf("%s on Pro: %+v %v", name, reply, err)
		}
	}
}

// The two-call form: .begin runs the act and .finish answers what it did, the same pairing the one-call form walks.
func TestDaemonStoragePairBeginAndFinish(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	methods := daemonStoragePairMethodsByName(daemon)
	sidecar, authority, deltaApi, peer := newDaemonStoragePairTestSidecar(t)
	identity := sidecar.currentIdentity()
	twoCalls := func(begin string, finish string, params any) *DaemonStoragePairReply {
		t.Helper()
		began := &DaemonPresenceBeginReply{}
		if err := callDaemonStoragePair(t, methods[begin], sidecar, params, true, began); err != nil || began.Refusal != nil || began.ActId == nil {
			t.Fatalf("%s: %+v %v", begin, began, err)
		}
		reply := &DaemonStoragePairReply{}
		if err := callDaemonStoragePair(t, methods[finish], sidecar, &DaemonPresenceFinishParams{ActId: *began.ActId}, true, reply); err != nil {
			t.Fatalf("%s: %v", finish, err)
		}
		return reply
	}
	if reply := twoCalls(DaemonMethodStoragePairBegin, DaemonMethodStoragePairFinish, &DaemonStoragePairParams{Peer: &peer.sidecarId}); reply.Refusal != nil ||
		reply.Pairing == nil || reply.Pairing.Number == "" {
		t.Fatalf("the offer in two calls: %+v", reply)
	}
	if reply := twoCalls(DaemonMethodStoragePairBegin, DaemonMethodStoragePairFinish, &DaemonStoragePairParams{Peer: &peer.sidecarId, Confirm: DaemonStoragePairMatch}); reply.Refusal != nil ||
		reply.Pairing == nil || reply.Pairing.State != IslandPairingPaired {
		t.Fatalf("the match in two calls: %+v", reply)
	}
	if len(deltaApi.postsSoFar()) != 1 {
		t.Fatalf("%d posts", len(deltaApi.postsSoFar()))
	}
	peerKeySha256 := bridge.SigningKeyHash(peer.key)
	authority.stateLock.Lock()
	authority.sidecars[peer.sidecarId] = &AclSidecar{MemberId: authority.sidecars[identity.SidecarId].MemberId, Row: &bridge.SidecarRow{
		SidecarId: peer.sidecarId.Bytes(), IdentityKeySha256: peerKeySha256[:], Capabilities: uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_PAIRED),
	}}
	authority.stateLock.Unlock()
	if reply := twoCalls(DaemonMethodStorageUnpairBegin, DaemonMethodStorageUnpairFinish, &DaemonStorageUnpairParams{Peer: peer.sidecarId}); reply.Refusal != nil ||
		reply.Pairing == nil || reply.Pairing.State != IslandPairingEnded {
		t.Fatalf("unpair in two calls: %+v", reply)
	}
	if len(deltaApi.postsSoFar()) != 2 {
		t.Fatalf("%d posts after unpair", len(deltaApi.postsSoFar()))
	}
	// a refusal rides the two calls as an answer too
	stranger := NewId()
	if reply := twoCalls(DaemonMethodStoragePairBegin, DaemonMethodStoragePairFinish, &DaemonStoragePairParams{Peer: &stranger}); reply.Refusal == nil ||
		reply.Refusal.Code != StorageRefusalPairOffline {
		t.Fatalf("a refusal in two calls: %+v", reply)
	}
	// params that are not the method's begin nothing
	if err := callDaemonStoragePair(t, methods[DaemonMethodStoragePairBegin], sidecar, &DaemonStoragePairParams{Confirm: "perhaps"}, true, &DaemonPresenceBeginReply{}); !errors.Is(err, errDaemonStorageParams) {
		t.Fatalf("begin with a confirm that is neither: %v", err)
	}
}

// Whether two string lists are the same.
func slicesEqualStrings(a []string, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

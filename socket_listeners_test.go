//go:build !sidecar_http && !ios_extension

// Sidecar.ListSocketListeners' checks (D-SOCK-21, D-SOCK-22; FS-149's client half): every page followed by its
// cursor; a blinded name sent as its newest token path, never in the clear; each sidecar's identity fetched once and
// kept; an entry kept only when a binding of the network, its sidecar and its client verifies and its claim verifies
// under the binding's key over the name, listen_id, protocol, app_mode and store_genesis; every other entry dropped and
// counted. A listing is a hint.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A sockets service and api standing in for the listing's two reads: pages by cursor, and identity records by sidecar.
type testSocketListenersSource struct {
	networkId Id
	pages     map[string]*SocketListenersResult
	records   map[Id]*SidecarIdentityRecord
	// what each call asked
	args          []*SocketListenersArgs
	identityCalls map[Id]int
	nowTime       time.Time
}

func newTestSocketListenersSource(t *testing.T, networkId Id) *testSocketListenersSource {
	t.Helper()
	return &testSocketListenersSource{
		networkId:     networkId,
		pages:         map[string]*SocketListenersResult{},
		records:       map[Id]*SidecarIdentityRecord{},
		identityCalls: map[Id]int{},
		nowTime:       time.UnixMilli(1_800_000_000_000).UTC(),
	}
}

func (self *testSocketListenersSource) now() time.Time {
	return self.nowTime
}

func (self *testSocketListenersSource) listenersPage(ctx context.Context, args *SocketListenersArgs) (*SocketListenersResult, error) {
	copied := *args
	self.args = append(self.args, &copied)
	page := self.pages[args.Cursor]
	if page == nil {
		return nil, &SocketCodeError{Err: ErrSocketUnavailable}
	}
	return page, nil
}

func (self *testSocketListenersSource) identity(ctx context.Context, sidecarId Id) (*SidecarIdentityRecord, error) {
	self.identityCalls[sidecarId] += 1
	record := self.records[sidecarId]
	if record == nil {
		return nil, errors.New("no such sidecar")
	}
	return record, nil
}

// The query for evs/store in the source's network.
func (self *testSocketListenersSource) storeQuery() *socketListenersQuery {
	return &socketListenersQuery{networkId: self.networkId, name: SocketStoreName}
}

// A listener of the network: its sidecar, client, identity key (a seam key, decision 821) and a binding api lists for
// it.
type testSocketListenersListener struct {
	networkId   Id
	sidecarId   Id
	clientId    Id
	identityKey *bridge.SigningSeamKey
}

// A listener whose current binding api lists.
func (self *testSocketListenersSource) newListener(t *testing.T) *testSocketListenersListener {
	t.Helper()
	listener := &testSocketListenersListener{networkId: self.networkId, sidecarId: NewId(), clientId: NewId()}
	identitySeed := bytes.Repeat([]byte{byte(len(self.records) + 1)}, bridge.SigningSeedByteCount)
	clientSeed := bytes.Repeat([]byte{byte(len(self.records) + 101)}, ed25519.SeedSize)
	identityKey, err := bridge.SigningKeyFromSeed(identitySeed)
	if err != nil {
		t.Fatal(err)
	}
	listener.identityKey = identityKey
	binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId:  self.networkId,
		SidecarId:  listener.sidecarId,
		ClientId:   listener.clientId,
		Generation: 1,
		IssuedAt:   self.nowTime,
	}, identitySeed, clientSeed)
	if err != nil {
		t.Fatal(err)
	}
	self.records[listener.sidecarId] = &SidecarIdentityRecord{
		SidecarId:         listener.sidecarId,
		IdentityPublicKey: listener.identityKey.PublicKey(),
		IdentityAlg:       "mldsa65-ed25519",
		Status:            "active",
		Binding:           binding,
	}
	return listener
}

// An entry of the listener's on query's name, marked mark with storeGenesis, under a claim its identity key signs.
func (self *testSocketListenersListener) entry(t *testing.T, query *socketListenersQuery, mark string, storeGenesis []byte) *SocketListenersEntry {
	t.Helper()
	listenId := NewId()
	protocolName := "tcp"
	if query.name == SocketStoreName {
		protocolName = SocketStoreProtocol
	}
	claim := &protocol.SocketRegistrationClaim{
		NetworkId:    self.networkId.Bytes(),
		Name:         query.name,
		NameToken:    query.nameToken,
		ListenId:     listenId.Bytes(),
		Protocol:     protocolName,
		AppMode:      mark,
		StoreGenesis: storeGenesis,
	}
	return &SocketListenersEntry{
		ListenerClientId: testSocketListenersId(self.clientId),
		SidecarId:        testSocketListenersId(self.sidecarId),
		ListenId:         testSocketListenersId(listenId),
		Protocol:         protocolName,
		AppMode:          mark,
		StoreGenesis:     bytes.Clone(storeGenesis),
		Serving:          true,
		Claim:            testSocketListenersSign(t, self.identityKey, claim),
	}
}

func testSocketListenersId(id Id) *connect.Id {
	value := connect.Id(id)
	return &value
}

func testSocketListenersSign(t *testing.T, key *bridge.SigningSeamKey, claim *protocol.SocketRegistrationClaim) []byte {
	t.Helper()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(claim)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.Signed{
		Body:      body,
		Signature: key.Sign(SocketRegistrationPurpose, bridge.SignedType_SIGNED_SOCKET_REGISTRATION, body),
		Type:      uint32(bridge.SignedType_SIGNED_SOCKET_REGISTRATION),
	})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// One listing of query over source with the defaults.
func testListSocketListeners(t *testing.T, source *testSocketListenersSource, query *socketListenersQuery, identities *socketListenerIdentities) *SocketListeners {
	t.Helper()
	listeners, err := listSocketListeners(context.Background(), source, query, identities, nil, source.now)
	if err != nil {
		t.Fatal(err)
	}
	return listeners
}

// Every page followed by its cursor, each sidecar's identity fetched once for both its entries, and the holder's mark
// and store_genesis shown as its claim covers them.
func TestListSocketListenersFollowsEveryPageAndChecksEachClaim(t *testing.T) {
	source := newTestSocketListenersSource(t, NewId())
	holder := source.newListener(t)
	island := source.newListener(t)
	genesis := bytes.Repeat([]byte{0x77}, 32)
	holderEntry := holder.entry(t, source.storeQuery(), SocketStoreAppModeNetwork, genesis)
	islandEntry := island.entry(t, source.storeQuery(), SocketStoreAppModeIsland, bytes.Repeat([]byte{0x01}, 32))
	// a second lease of the holder's sidecar, under a client of its other generation, is listed once by client
	source.pages[""] = &SocketListenersResult{Listeners: []*SocketListenersEntry{holderEntry}, Cursor: "page-2"}
	source.pages["page-2"] = &SocketListenersResult{Listeners: []*SocketListenersEntry{islandEntry, holderEntry}}

	identities := &socketListenerIdentities{}
	listeners := testListSocketListeners(t, source, source.storeQuery(), identities)
	if !listeners.Complete || listeners.DroppedCount != 0 || len(listeners.Listeners) != 2 {
		t.Fatalf("listing %+v", listeners)
	}
	first := listeners.Listeners[0]
	if first.SidecarId != holder.sidecarId || first.ListenerClientId != holder.clientId || first.AppMode != SocketStoreAppModeNetwork ||
		!bytes.Equal(first.StoreGenesis, genesis) || !bytes.Equal(first.IdentityPublicKey, holder.identityKey.PublicKey()) {
		t.Fatalf("the holder's entry %+v", first)
	}
	if len(source.args) != 2 || source.args[0].Name != SocketStoreName || len(source.args[0].NameToken) != 0 || source.args[1].Cursor != "page-2" {
		t.Fatalf("asked %+v", source.args)
	}
	if source.identityCalls[holder.sidecarId] != 1 || source.identityCalls[island.sidecarId] != 1 {
		t.Fatalf("identity calls %v", source.identityCalls)
	}

	// a later listing within the keep time asks api nothing; past it, once again
	testListSocketListeners(t, source, source.storeQuery(), identities)
	if source.identityCalls[holder.sidecarId] != 1 {
		t.Fatalf("a kept identity fetched again: %v", source.identityCalls)
	}
	source.nowTime = source.nowTime.Add(DefaultSidecarSocketListenersSettings().IdentityKeepTimeout)
	testListSocketListeners(t, source, source.storeQuery(), identities)
	if source.identityCalls[holder.sidecarId] != 2 {
		t.Fatalf("a lapsed identity not fetched again: %v", source.identityCalls)
	}
}

// What a lying service or api may forge, each refused and counted: a claim that does not cover its store_genesis or
// its mark, a claim under another key, another listen id or protocol, a binding of another client, sidecar or
// network, a revoked identity, no identity at all, an entry missing its ids, and a claim over another name.
func TestListSocketListenersDropsWhatDoesNotVerify(t *testing.T) {
	source := newTestSocketListenersSource(t, NewId())
	honest := source.newListener(t)
	query := source.storeQuery()
	genesis := bytes.Repeat([]byte{0x77}, 32)
	forgeries := map[string]func(entry *SocketListenersEntry){
		"store_genesis not under the claim": func(entry *SocketListenersEntry) { entry.StoreGenesis = bytes.Repeat([]byte{0x78}, 32) },
		"store_genesis dropped":             func(entry *SocketListenersEntry) { entry.StoreGenesis = nil },
		"mark not under the claim":          func(entry *SocketListenersEntry) { entry.AppMode = SocketStoreAppModeIsland },
		"another listen id":                 func(entry *SocketListenersEntry) { entry.ListenId = testSocketListenersId(NewId()) },
		"another protocol":                  func(entry *SocketListenersEntry) { entry.Protocol = "tcp" },
		"another client":                    func(entry *SocketListenersEntry) { entry.ListenerClientId = testSocketListenersId(NewId()) },
		"no listen id":                      func(entry *SocketListenersEntry) { entry.ListenId = nil },
		"no claim":                          func(entry *SocketListenersEntry) { entry.Claim = nil },
		"a claim of bytes":                  func(entry *SocketListenersEntry) { entry.Claim = []byte{1, 2, 3} },
	}
	for name, forge := range forgeries {
		entry := honest.entry(t, query, SocketStoreAppModeNetwork, genesis)
		forge(entry)
		source.pages[""] = &SocketListenersResult{Listeners: []*SocketListenersEntry{entry}}
		if listeners := testListSocketListeners(t, source, query, &socketListenerIdentities{}); len(listeners.Listeners) != 0 || listeners.DroppedCount != 1 {
			t.Errorf("%s: %+v", name, listeners)
		}
	}

	// a claim under a key other than the binding's
	other := source.newListener(t)
	signedByOther := other.entry(t, query, SocketStoreAppModeNetwork, genesis)
	signedByOther.ListenerClientId = testSocketListenersId(honest.clientId)
	signedByOther.SidecarId = testSocketListenersId(honest.sidecarId)
	// a claim over another name
	otherName := honest.entry(t, &socketListenersQuery{networkId: source.networkId, name: "smtp/25/mx"}, "", nil)
	// a binding of another network: api lists it for the sidecar
	stranger := newTestSocketListenersSource(t, NewId())
	foreign := stranger.newListener(t)
	source.records[foreign.sidecarId] = stranger.records[foreign.sidecarId]
	foreignEntry := foreign.entry(t, query, SocketStoreAppModeNetwork, genesis)
	// a revoked sidecar, and one api has no record of
	revoked := source.newListener(t)
	source.records[revoked.sidecarId].Status = "revoked"
	unknown := &testSocketListenersListener{networkId: source.networkId, sidecarId: NewId(), clientId: NewId(), identityKey: honest.identityKey}
	// api's record names another key than its binding's
	swapped := source.newListener(t)
	source.records[swapped.sidecarId].IdentityPublicKey = other.identityKey.PublicKey()
	source.pages[""] = &SocketListenersResult{Listeners: []*SocketListenersEntry{
		signedByOther,
		otherName,
		foreignEntry,
		revoked.entry(t, query, SocketStoreAppModeNetwork, genesis),
		unknown.entry(t, query, SocketStoreAppModeNetwork, genesis),
		swapped.entry(t, query, SocketStoreAppModeNetwork, genesis),
		honest.entry(t, query, SocketStoreAppModeNetwork, genesis),
		nil,
	}}
	listeners := testListSocketListeners(t, source, query, &socketListenerIdentities{})
	if len(listeners.Listeners) != 1 || listeners.Listeners[0].SidecarId != honest.sidecarId || listeners.DroppedCount != 7 {
		t.Fatalf("listing %d, dropped %d", len(listeners.Listeners), listeners.DroppedCount)
	}
}

// A record supplied directly to the exported verifier, or by the listing's identity read, needs what
// sidecarIdentityRecordOf requires of api's reply: without its identity key (or with a short one), its algorithm or its
// status, the entry is refused, even though the binding and the claim verify on their own.
func TestListSocketListenersRequiresCompleteIdentityRecord(t *testing.T) {
	source := newTestSocketListenersSource(t, NewId())
	listener := source.newListener(t)
	query := source.storeQuery()
	genesis := bytes.Repeat([]byte{0x77}, 32)
	entry := listener.entry(t, query, SocketStoreAppModeNetwork, genesis)
	record := source.records[listener.sidecarId]
	verify := func(candidate *SidecarIdentityRecord) (*SocketListenerInfo, bool) {
		return VerifySocketListenersEntry(entry, source.networkId, query.name, nil, candidate)
	}
	if info, ok := verify(record); !ok || info == nil || !bytes.Equal(info.IdentityPublicKey, record.IdentityPublicKey) {
		t.Fatal("a complete identity record did not verify")
	}
	source.pages[""] = &SocketListenersResult{Listeners: []*SocketListenersEntry{entry}}
	if listeners := testListSocketListeners(t, source, query, &socketListenerIdentities{}); len(listeners.Listeners) != 1 || listeners.DroppedCount != 0 {
		t.Fatalf("a complete identity record: listing %d, dropped %d", len(listeners.Listeners), listeners.DroppedCount)
	}
	for field, omit := range map[string]func(*SidecarIdentityRecord){
		"key":       func(r *SidecarIdentityRecord) { r.IdentityPublicKey = nil },
		"short key": func(r *SidecarIdentityRecord) { r.IdentityPublicKey = r.IdentityPublicKey[:len(r.IdentityPublicKey)-1] },
		"algorithm": func(r *SidecarIdentityRecord) { r.IdentityAlg = "" },
		"status":    func(r *SidecarIdentityRecord) { r.Status = "" },
	} {
		incomplete := *record
		omit(&incomplete)
		if info, ok := verify(&incomplete); ok || info != nil {
			t.Errorf("expected a record without its %s to be refused", field)
		}
		source.records[listener.sidecarId] = &incomplete
		listeners := testListSocketListeners(t, source, query, &socketListenerIdentities{})
		if len(listeners.Listeners) != 0 || listeners.DroppedCount != 1 {
			t.Errorf("a record without its %s: listing %d, dropped %d", field, len(listeners.Listeners), listeners.DroppedCount)
		}
	}
}

// A blinded name goes as its token path under the newest K_sock key, never in the clear, and a claim over that path
// verifies; ur/, a reserved name and another network's <net> are refused before any call; no ring is unavailable.
func TestListSocketListenersSendsABlindedNameAsItsTokenPath(t *testing.T) {
	ring := newTestSocketRing(t, "current", "previous", 1)
	labels := &SocketNetworkLabels{Label: "abcdefghij"}
	query, err := socketListenersQueryOf(&SocketAddress{NetworkLabel: "abcdefghij", Name: "db/primary"}, testRegistrarNetworkId, labels, ring)
	if err != nil {
		t.Fatal(err)
	}
	want, err := ring.Current().TokenPath("db/primary")
	if err != nil {
		t.Fatal(err)
	}
	if query.name != "" || !bytes.Equal(query.nameToken, want) {
		t.Fatalf("query %+v", query)
	}
	source := newTestSocketListenersSource(t, testRegistrarNetworkId)
	listener := source.newListener(t)
	source.pages[""] = &SocketListenersResult{Listeners: []*SocketListenersEntry{listener.entry(t, query, "", nil)}}
	listeners := testListSocketListeners(t, source, query, &socketListenerIdentities{})
	if len(listeners.Listeners) != 1 || source.args[0].Name != "" || !bytes.Equal(source.args[0].NameToken, want) {
		t.Fatalf("listing %+v, asked %+v", listeners, source.args[0])
	}

	for _, address := range []*SocketAddress{
		{Name: "ur/dns"},
		{Name: "c/reserved"},
		{NetworkLabel: "otherlabel", Name: "evs/store"},
	} {
		if _, err := socketListenersQueryOf(address, testRegistrarNetworkId, labels, ring); !errors.Is(err, ErrSocketDenied) {
			t.Errorf("%s: %v", address, err)
		}
	}
	if _, err := socketListenersQueryOf(&SocketAddress{Name: "db/primary"}, testRegistrarNetworkId, labels, nil); !errors.Is(err, ErrSocketUnavailable) {
		t.Errorf("no ring: %v", err)
	}
	if query, err := socketListenersQueryOf(&SocketAddress{Name: "smtp/25/mx"}, testRegistrarNetworkId, nil, nil); err != nil || query.name != "smtp/25/mx" {
		t.Errorf("smtp/25/mx: %+v, %v", query, err)
	}
}

// The first page's refusal is the call's error; a later one ends the listing short, saying how; and PageMaxCount
// pages end it short with no error.
func TestListSocketListenersStopsShort(t *testing.T) {
	source := newTestSocketListenersSource(t, NewId())
	source.pages[""] = &SocketListenersResult{Listeners: []*SocketListenersEntry{}, Error: &SocketError{Code: SocketErrorCodeUnavailable, RetryAfterMs: 20}}
	_, err := listSocketListeners(context.Background(), source, source.storeQuery(), &socketListenerIdentities{}, nil, source.now)
	var codeErr *SocketCodeError
	if !errors.As(err, &codeErr) || codeErr.Err != ErrSocketUnavailable || codeErr.RetryAfter != 20*time.Millisecond {
		t.Fatalf("a refused first page: %v", err)
	}
	source.pages[""] = &SocketListenersResult{Listeners: []*SocketListenersEntry{}, Cursor: "page-2"}
	source.pages["page-2"] = &SocketListenersResult{Listeners: []*SocketListenersEntry{}, Error: &SocketError{Code: SocketErrorCodeUnavailable}}
	listeners := testListSocketListeners(t, source, source.storeQuery(), &socketListenerIdentities{})
	if listeners.Complete || listeners.Error == nil || listeners.Error.Code != SocketErrorCodeUnavailable {
		t.Fatalf("a refused later page: %+v", listeners)
	}
	for index := range 3 {
		source.pages[fmt.Sprint(index)] = &SocketListenersResult{Listeners: []*SocketListenersEntry{}, Cursor: fmt.Sprint(index + 1)}
	}
	source.pages[""] = source.pages["0"]
	settings := DefaultSidecarSocketListenersSettings()
	settings.PageMaxCount = 2
	listeners, err = listSocketListeners(context.Background(), source, source.storeQuery(), &socketListenerIdentities{}, settings, source.now)
	if err != nil || listeners.Complete || listeners.Error != nil {
		t.Fatalf("past the page bound: %+v, %v", listeners, err)
	}
}

// A Sidecar that runs no sockets component lists nothing: unavailable.
func TestListSocketListenersUnavailableWithoutSockets(t *testing.T) {
	_, err := (&Sidecar{}).ListSocketListeners(context.Background(), &SocketAddress{Name: SocketStoreName})
	if !errors.Is(err, ErrSocketUnavailable) {
		t.Fatalf("%v", err)
	}
}

// POST /socket/listeners at T2 (D-SOCK-21, D-SOCK-22; FS-149's engine half): every live lease of a name in the
// caller's own network, a page at a time by cursor, with each registration's fields but what only routes; a blinded
// name by its token path alone; nothing of another network on the same name; a removed client, a ur/ name, a <net>:
// prefix and an edge refused; one token of the bucket a page, shed before any work; a store without the read failing
// closed.

package socketsservice_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/socketsservice"
)

// The fixture's hook store passes the listeners read through to the fake beneath it.
func (self *testSocketHookStore) ListListenerPage(ctx context.Context, networkId connect.Id, nameKey []byte, cursor string, count int) ([]*socketsservice.SocketStoreListener, string, error) {
	store, ok := self.SocketStore.(socketsservice.SocketListenersStore)
	if !ok {
		return nil, "", socketsservice.ErrSocketStoreRequest
	}
	return store.ListListenerPage(ctx, networkId, nameKey, cursor, count)
}

// POST /socket/listeners as token's holder: the status, the body when it is 200, and the body's raw keys per entry.
func (self *testSocketProcess) listeners(token string, args *sidecar.SocketListenersArgs) (int, *sidecar.SocketListenersResult, []map[string]json.RawMessage) {
	self.world.t.Helper()
	recorder := self.call(http.MethodPost, "/socket/listeners", token, args)
	if recorder.Code != http.StatusOK {
		return recorder.Code, nil, nil
	}
	result := &sidecar.SocketListenersResult{}
	if err := json.Unmarshal(recorder.Body.Bytes(), result); err != nil {
		self.world.t.Fatal(err)
	}
	raw := struct {
		Listeners []map[string]json.RawMessage `json:"listeners"`
	}{}
	if err := json.Unmarshal(recorder.Body.Bytes(), &raw); err != nil {
		self.world.t.Fatal(err)
	}
	return recorder.Code, result, raw.Listeners
}

// Every page of a listing, each required whole.
func (self *testSocketProcess) listenersAll(token string, args sidecar.SocketListenersArgs, pageCount int) []*sidecar.SocketListenersEntry {
	self.world.t.Helper()
	entries := []*sidecar.SocketListenersEntry{}
	for page := 0; ; page += 1 {
		code, result, _ := self.listeners(token, &args)
		if code != http.StatusOK || result.Error != nil || pageCount < len(result.Listeners) {
			self.world.t.Fatalf("page %d answered %d, %+v", page, code, result)
		}
		entries = append(entries, result.Listeners...)
		if result.Cursor == "" {
			return entries
		}
		args.Cursor = result.Cursor
	}
}

// A sidecar of listener's network, enrolled at the process's gate as listener is.
func testSocketPeerOf(world *testSocketWorld, process *testSocketProcess, listener *testSocketSidecar) *testSocketSidecar {
	peer := world.newSidecar(listener.networkId)
	process.gate.SetIdentityKey(peer.networkId, peer.sidecarId, peer.publicKey())
	process.gate.AllowListenPrefix(peer.networkId, peer.sidecarId, nil, testSocketGrant("listen"))
	process.gate.Load(peer.networkId)
	return peer
}

// An evs/store lease of holder's, marked mark with storeGenesis under its claim, written to the store as
// storage-socket-service's registration will write it.
func testSocketStoreLease(t *testing.T, world *testSocketWorld, holder *testSocketSidecar, mark string, storeGenesis []byte) {
	t.Helper()
	listenId := testSocketId()
	registration := &sidecar.SocketRegistration{
		Name:         sidecar.SocketStoreName,
		ListenId:     &listenId,
		Protocol:     sidecar.SocketStoreProtocol,
		Version:      sidecar.SocketStoreProtocolVersion,
		AppMode:      mark,
		Weight:       100,
		MaxStreams:   1024,
		Serving:      true,
		StoreGenesis: storeGenesis,
		Inflight:     7,
	}
	registration.Claim = testSocketSignClaim(t, holder.identityKey, &protocol.SocketRegistrationClaim{
		NetworkId:    holder.networkId.Bytes(),
		Name:         sidecar.SocketStoreName,
		ListenId:     listenId.Bytes(),
		Protocol:     sidecar.SocketStoreProtocol,
		AppMode:      mark,
		StoreGenesis: storeGenesis,
	})
	_, err := world.fakeStore.ApplyPage(world.ctx, &socketsservice.SocketStorePage{
		NetworkId:        holder.networkId,
		ListenerClientId: holder.clientId,
		SetVersion:       1,
		SidecarId:        &holder.sidecarId,
		Registrations:    []*sidecar.SocketRegistration{registration},
	})
	if err != nil {
		t.Fatal(err)
	}
}

// Every client of the network listening on a blinded name, by its token path, page by page, with each lease's ids,
// listen id, protocol and claim; never another network's lease on the same token path; and evs/store in plaintext
// with each holder's mark and store_genesis. No entry carries load, weight, ejection or certified and ACME names.
func TestSocketListenersPagesTheNetworksOwnListeners(t *testing.T) {
	world := newTestSocketWorld(t)
	process := world.newProcess(func(settings *socketsservice.SocketsSettings) {
		settings.ListenersPageCount = 1
	})
	listener := testSocketEnrolledListener(world, process)
	peer := testSocketPeerOf(world, process, listener)
	stranger := testSocketEnrolledListener(world, process)
	nameToken := testSocketTokenPath(t, 2)
	listenerRegistration := listener.blindedRegistration(t, nameToken)
	process.registerOk(listener, 1, listenerRegistration)
	process.registerOk(peer, 1, peer.blindedRegistration(t, nameToken))
	process.registerOk(stranger, 1, stranger.blindedRegistration(t, nameToken))

	entries := process.listenersAll(peer.token, sidecar.SocketListenersArgs{NameToken: nameToken}, 1)
	if len(entries) != 2 {
		t.Fatalf("%d entries", len(entries))
	}
	clientIds := []connect.Id{}
	for _, entry := range entries {
		clientIds = append(clientIds, *entry.ListenerClientId)
		if *entry.ListenerClientId == listener.clientId {
			if *entry.SidecarId != listener.sidecarId || *entry.ListenId != *listenerRegistration.ListenId || entry.Protocol != "tcp" ||
				!entry.Serving || entry.Draining || !bytes.Equal(entry.Claim, listenerRegistration.Claim) {
				t.Errorf("the listener's entry %+v", entry)
			}
		}
	}
	if !slices.Contains(clientIds, listener.clientId) || !slices.Contains(clientIds, peer.clientId) {
		t.Fatalf("listed %v", clientIds)
	}

	// the store socket's holders, in plaintext, with their marks and Genesis hashes; the raw answer carries nothing
	// that only routes
	genesis := bytes.Repeat([]byte{0x5a}, 32)
	testSocketStoreLease(t, world, listener, sidecar.SocketStoreAppModeNetwork, genesis)
	testSocketStoreLease(t, world, peer, sidecar.SocketStoreAppModeIsland, bytes.Repeat([]byte{0x11}, 32))
	marks := map[string][]byte{}
	args := &sidecar.SocketListenersArgs{Name: sidecar.SocketStoreName}
	for {
		code, result, raw := process.listeners(listener.token, args)
		if code != http.StatusOK || result.Error != nil {
			t.Fatalf("evs/store answered %d, %+v", code, result)
		}
		for index, entry := range result.Listeners {
			marks[entry.AppMode] = entry.StoreGenesis
			if entry.Protocol != sidecar.SocketStoreProtocol || entry.Version != sidecar.SocketStoreProtocolVersion {
				t.Errorf("an evs/store entry %+v", entry)
			}
			for _, key := range []string{"weight", "inflight", "max_streams", "certified_names", "acme_names", "ejection", "exclusive", "affinity"} {
				if _, found := raw[index][key]; found {
					t.Errorf("an entry carries %s", key)
				}
			}
		}
		if result.Cursor == "" {
			break
		}
		args.Cursor = result.Cursor
	}
	if len(marks) != 2 || !bytes.Equal(marks[sidecar.SocketStoreAppModeNetwork], genesis) || len(marks[sidecar.SocketStoreAppModeIsland]) != 32 {
		t.Fatalf("evs/store marks %v", marks)
	}

	// another network's client sees none of them on the same token path, nor the store socket
	if entries := process.listenersAll(stranger.token, sidecar.SocketListenersArgs{NameToken: nameToken}, 1); len(entries) != 1 ||
		*entries[0].ListenerClientId != stranger.clientId {
		t.Fatalf("another network listed %d", len(entries))
	}
	if entries := process.listenersAll(stranger.token, sidecar.SocketListenersArgs{Name: sidecar.SocketStoreName}, 1); len(entries) != 0 {
		t.Fatalf("another network listed %d store holders", len(entries))
	}
	if code, result, _ := process.listeners(listener.token, &sidecar.SocketListenersArgs{NameToken: nameToken, Cursor: "not-a-cursor"}); code != http.StatusOK ||
		result.Error == nil || result.Error.Code != sidecar.SocketErrorCodeInvalid {
		t.Fatalf("a cursor no page gave answered %d, %+v", code, result)
	}
}

// A ur/ name, a <net>: prefix, a plaintext application name, both or neither of name and name_token, a bad token path
// and an oversized body answer 400; no token 401; an edge caller denied; and none of them reaches the store.
func TestSocketListenersRefuseWhatNamesAnotherNetwork(t *testing.T) {
	world := newTestSocketWorld(t)
	process := world.newProcess(nil)
	listener := testSocketEnrolledListener(world, process)
	before := world.fakeStore.OpCount("ListListenerPage")
	for _, args := range []*sidecar.SocketListenersArgs{
		{Name: "ur/dns"},
		{Name: "acme:evs/store"},
		{Name: "db/primary"},
		{Name: "evs/other"},
		{Name: "TLS/443/Blog"},
		{},
		{Name: sidecar.SocketStoreName, NameToken: testSocketTokenPath(t, 1)},
		{NameToken: []byte{1, 2, 3}},
		{Name: sidecar.SocketStoreName, Cursor: string(bytes.Repeat([]byte{'a'}, 8*1024))},
	} {
		if code, _, _ := process.listeners(listener.token, args); code != http.StatusBadRequest {
			t.Errorf("%+v answered %d", args, code)
		}
	}
	if code, _, _ := process.listeners("", &sidecar.SocketListenersArgs{Name: sidecar.SocketStoreName}); code != http.StatusUnauthorized {
		t.Errorf("no token answered %d", code)
	}
	edge := world.newEdge(1)
	if code, result, _ := process.listeners(edge.token, &sidecar.SocketListenersArgs{Name: "tls/443/blog"}); code != http.StatusOK ||
		result.Error == nil || result.Error.Code != sidecar.SocketErrorCodeDenied {
		t.Errorf("an edge answered %d, %+v", code, result)
	}
	if world.fakeStore.OpCount("ListListenerPage") != before {
		t.Fatal("a refused call reached the store")
	}
	if code, result, _ := process.listeners(listener.token, &sidecar.SocketListenersArgs{Name: "tls/443/blog"}); code != http.StatusOK ||
		result.Error != nil || len(result.Listeners) != 0 {
		t.Fatalf("an edge name with no listener answered %d, %+v", code, result)
	}
}

// A removed client's own listing answers 401, and its lease is left out of everyone else's before the store's work
// has removed it.
func TestSocketListenersLeaveOutARemovedClient(t *testing.T) {
	world := newTestSocketWorld(t)
	process := world.newProcess(nil)
	listener := testSocketEnrolledListener(world, process)
	peer := testSocketPeerOf(world, process, listener)
	nameToken := testSocketTokenPath(t, 1)
	process.registerOk(listener, 1, listener.blindedRegistration(t, nameToken))
	process.registerOk(peer, 1, peer.blindedRegistration(t, nameToken))
	process.service.NoteClientRemovedForTest(listener.clientId)
	if code, _, _ := process.listeners(listener.token, &sidecar.SocketListenersArgs{NameToken: nameToken}); code != http.StatusUnauthorized {
		t.Fatalf("a removed client answered %d", code)
	}
	entries := process.listenersAll(peer.token, sidecar.SocketListenersArgs{NameToken: nameToken}, 1024)
	if len(entries) != 1 || *entries[0].ListenerClientId != peer.clientId {
		t.Fatalf("%d entries after a removal", len(entries))
	}
}

// Each page takes one token of the caller's bucket: a caller looping lists is shed with unavailable before any work,
// as a looping Find is (D-SOCK-15), and the next token's page is served.
func TestSocketListenersShedALoopingCaller(t *testing.T) {
	world := newTestSocketWorld(t)
	process := world.newProcess(nil)
	listener := testSocketEnrolledListener(world, process)
	args := &sidecar.SocketListenersArgs{Name: sidecar.SocketStoreName}
	shed := false
	for index := 0; index < 100000 && !shed; index += 1 {
		before := world.fakeStore.OpCount("ListListenerPage")
		code, result, _ := process.listeners(listener.token, args)
		if code != http.StatusOK {
			t.Fatalf("call %d answered %d", index, code)
		}
		if result.Error != nil {
			if result.Error.Code != sidecar.SocketErrorCodeUnavailable || result.Error.RetryAfterMs == 0 {
				t.Fatalf("a shed call answered %+v", result.Error)
			}
			if world.fakeStore.OpCount("ListListenerPage") != before {
				t.Fatal("a shed call reached the store")
			}
			shed = true
		}
	}
	if !shed {
		t.Fatal("the bucket never shed a looping caller")
	}
	world.clock.Advance(socketsservice.DefaultSocketsSettings().MaxRetryAfter)
	if code, result, _ := process.listeners(listener.token, args); code != http.StatusOK || result.Error != nil {
		t.Fatalf("the next token's page answered %d, %+v", code, result)
	}
}

// A store that offers no SocketListenersStore answers unavailable, failing closed.
func TestSocketListenersFailClosedOnAStoreWithoutTheRead(t *testing.T) {
	world := newTestSocketWorld(t)
	process := world.newProcess(nil)
	listener := testSocketEnrolledListener(world, process)
	bare := struct{ socketsservice.SocketStore }{world.fakeStore}
	if _, ok := any(bare).(socketsservice.SocketListenersStore); ok {
		t.Fatal("the bare store offers the read")
	}
	service, _ := testSocketsServiceOn(t, world, bare)
	recorder := (&testSocketProcess{world: world, service: service}).call(http.MethodPost, "/socket/listeners", listener.token,
		&sidecar.SocketListenersArgs{Name: sidecar.SocketStoreName})
	result := &sidecar.SocketListenersResult{}
	if err := json.Unmarshal(recorder.Body.Bytes(), result); err != nil || recorder.Code != http.StatusOK {
		t.Fatalf("answered %d, %v", recorder.Code, err)
	}
	if result.Error == nil || result.Error.Code != sidecar.SocketErrorCodeUnavailable || result.Listeners == nil || len(result.Listeners) != 0 {
		t.Fatalf("answered %+v", result)
	}
}

// A service on store with the world's authenticator, its clock, and §19.11's sockets gate open.
func testSocketsServiceOn(t *testing.T, world *testSocketWorld, store socketsservice.SocketStore) (*socketsservice.SocketsService, *sidecartest.FakeHost) {
	t.Helper()
	host := sidecartest.NewFakeHost(world.ctx, world.clock, nil, nil, nil)
	if err := host.Gates.Set("sidecar:\n  sockets: {enabled: true, percent: 100}\n  urnetwork_edge: " + world.edgeNetworkId.String() + "\n"); err != nil {
		t.Fatal(err)
	}
	serviceHost := host.ServiceHost()
	serviceHost.Authenticator = world.authenticator
	edgeNetworkId := world.edgeNetworkId
	service, err := socketsservice.NewSocketsService(world.ctx, serviceHost, store, sidecartest.NewFakeSocketGate(world.clock, &edgeNetworkId), socketsservice.DefaultSocketsSettings())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Close)
	service.SetTicketKeys(world.ticketKeys)
	return service, host
}

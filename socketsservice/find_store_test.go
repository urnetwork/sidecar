// POST /socket/find on evs/store (D-SOCK-17, namespace_store.go): holder required exactly there; of several holders
// only the named one gets a ticket, with no backup; another network's caller and an edge are denied; no dial grant is
// asked; the spent check stays, marking a spent network's ticket direct-only (QD-1573); the ticket has policy_version
// 0 and no grant; and a store that ignores the holder in its pick fails closed.

package socketsservice_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/socketsservice"
)

// A Community network with three holders registered on evs/store and a dialer with no grant of any kind.
type testSocketStoreScene struct {
	world     *testSocketWorld
	process   *testSocketProcess
	networkId connect.Id
	holders   []*testSocketSidecar
	dialer    *testSocketSidecar
}

func newTestSocketStoreScene(t *testing.T, community bool) *testSocketStoreScene {
	t.Helper()
	world := newTestSocketWorld(t)
	process := world.newProcess(nil)
	scene := &testSocketStoreScene{world: world, process: process, networkId: testSocketId()}
	scene.dialer = world.newSidecar(scene.networkId)
	for range 3 {
		scene.holders = append(scene.holders, world.newSidecar(scene.networkId))
	}
	if community {
		process.gate.SetCommunity(scene.networkId, true)
	} else {
		for _, holder := range scene.holders {
			process.gate.SetIdentityKey(scene.networkId, holder.sidecarId, holder.publicKey())
		}
		process.gate.Load(scene.networkId)
	}
	for index, holder := range scene.holders {
		mark := sidecar.SocketStoreAppModeIsland
		if index == 0 {
			mark = sidecar.SocketStoreAppModeNetwork
		}
		process.registerOk(holder, 1, testSocketStoreHolderRegistration(t, holder, mark))
	}
	return scene
}

func (self *testSocketStoreScene) findArgs(holder *connect.Id) *sidecar.SocketFindArgs {
	networkId := self.networkId
	return &sidecar.SocketFindArgs{Name: sidecar.SocketStoreName, NetworkId: &networkId, Holder: holder}
}

// A Find without holder, or with one on another name, is invalid.
func TestSocketStoreFindHolderRequired(t *testing.T) {
	scene := newTestSocketStoreScene(t, true)
	code, result := scene.process.find(scene.dialer.token, scene.findArgs(nil))
	if code != http.StatusOK || result.Error == nil || result.Error.Code != sidecar.SocketErrorCodeInvalid {
		t.Fatalf("a Find with no holder answered %d, %+v", code, result)
	}
	zero := connect.Id{}
	if code, result = scene.process.find(scene.dialer.token, scene.findArgs(&zero)); code != http.StatusOK || result.Error == nil || result.Error.Code != sidecar.SocketErrorCodeInvalid {
		t.Fatalf("a Find with the zero holder answered %d, %+v", code, result)
	}
	holder := scene.holders[0].sidecarId
	networkId := scene.networkId
	args := &sidecar.SocketFindArgs{NameToken: testSocketTokenPath(t, 2), NetworkId: &networkId, Holder: &holder}
	if code, result = scene.process.find(scene.dialer.token, args); code != http.StatusOK || result.Error == nil || result.Error.Code != sidecar.SocketErrorCodeInvalid {
		t.Fatalf("a blinded Find with a holder answered %d, %+v", code, result)
	}
}

// Of several holders only the named one gets a ticket, with no backup, on a Community view and a Pro one alike, with
// no dial grant; the ticket names evs/store with policy_version 0 and no grant, and no {svc_} pair is written, since
// neither end is an edge. A holder not registered finds none.
func TestSocketStoreFindNamedHolderOnly(t *testing.T) {
	for _, community := range []bool{true, false} {
		scene := newTestSocketStoreScene(t, community)
		for _, holder := range scene.holders {
			for range 8 {
				holderId := holder.sidecarId
				code, result := scene.process.find(scene.dialer.token, scene.findArgs(&holderId))
				if code != http.StatusOK || result.Error != nil || result.Primary == nil || result.Backup != nil {
					t.Fatalf("community %v: a named holder's Find answered %d, %+v %+v", community, code, result, result.Error)
				}
				ticket := scene.world.verifyTicket(result.Primary)
				if string(ticket.GetListenerClientId()) != string(holder.clientId.Bytes()) {
					t.Fatalf("community %v: the ticket names another holder", community)
				}
				if ticket.GetName() != sidecar.SocketStoreName || ticket.GetPolicyVersion() != 0 || len(ticket.GetGrantId()) != 0 ||
					ticket.GetGrantExpireTimeMillis() != 0 || string(ticket.GetDialerClientId()) != string(scene.dialer.clientId.Bytes()) {
					t.Fatalf("community %v: the ticket is %+v", community, ticket)
				}
			}
		}
		if count := scene.world.fakeStore.OpCount("SetServicePair"); count != 0 {
			t.Fatalf("community %v: %d {svc_} pairs written", community, count)
		}
		stranger := testSocketId()
		code, result := scene.process.find(scene.dialer.token, scene.findArgs(&stranger))
		if code != http.StatusOK || result.Error == nil || result.Error.Code != sidecar.SocketErrorCodeNoListener {
			t.Fatalf("community %v: an unregistered holder's Find answered %d, %+v %+v", community, code, result, result.Error)
		}
	}
}

// Another network's caller and an edge are denied, and the edge still is once the store's network is spent.
func TestSocketStoreFindDeniesOthers(t *testing.T) {
	scene := newTestSocketStoreScene(t, true)
	holder := scene.holders[0].sidecarId
	stranger := scene.world.newSidecar(testSocketId())
	code, result := scene.process.find(stranger.token, scene.findArgs(&holder))
	if code != http.StatusOK || result.Error == nil || result.Error.Code != sidecar.SocketErrorCodeDenied {
		t.Fatalf("another network's Find answered %d, %+v", code, result)
	}
	edge := scene.world.newEdge(1)
	args := scene.findArgs(&holder)
	args.ClientIds = edge.clientIdArgs()
	if code, result = scene.process.find(edge.token, args); code != http.StatusOK || result.Error == nil || result.Error.Code != sidecar.SocketErrorCodeDenied {
		t.Fatalf("an edge's Find answered %d, %+v", code, result)
	}
	scene.process.gate.SetSpent(scene.networkId, true)
	if code, result = scene.process.find(edge.token, args); code != http.StatusOK || result.Error == nil || result.Error.Code != sidecar.SocketErrorCodeDenied {
		t.Fatalf("an edge's Find of a spent network answered %d, %+v", code, result)
	}
}

// A spent network still reaches its store's holder, on a direct path alone (§20.6; storage-plan-spent-direct-path,
// QD-1573): the spent check stays, and its Find answers the named holder's ticket marked direct-only, which its dialer
// takes on no relay, where any other name answers quota with no ticket (TestSocketFindAnswersQuotaForASpentNetwork).
// A network with room, before and after, gets its ticket unmarked, on a Community view and a Pro one alike.
func TestSocketStoreFindMarksASpentNetworkDirectOnly(t *testing.T) {
	for _, community := range []bool{true, false} {
		scene := newTestSocketStoreScene(t, community)
		holder := scene.holders[1]
		holderId := holder.sidecarId
		expect := func(label string, directOnly bool) {
			t.Helper()
			code, result := scene.process.find(scene.dialer.token, scene.findArgs(&holderId))
			if code != http.StatusOK || result.Error != nil || result.Primary == nil || result.Backup != nil {
				t.Fatalf("community %v, %s: answered %d, %+v %+v", community, label, code, result, result.Error)
			}
			ticket := scene.world.verifyTicket(result.Primary)
			if string(ticket.GetListenerClientId()) != string(holder.clientId.Bytes()) || ticket.GetName() != sidecar.SocketStoreName ||
				ticket.GetPolicyVersion() != 0 || len(ticket.GetGrantId()) != 0 || ticket.GetDirectOnly() != directOnly {
				t.Fatalf("community %v, %s: the ticket is %+v", community, label, ticket)
			}
		}
		expect("a network with room", false)
		scene.process.gate.SetSpent(scene.networkId, true)
		expect("a spent network", true)
		scene.process.gate.SetSpent(scene.networkId, false)
		expect("a network with room again", false)
	}
}

// A store whose pick ignores the holder: the engine checks the picked lease's sidecar and answers no_listener.
type testSocketHolderBlindStore struct {
	socketsservice.SocketStore
}

func (self *testSocketHolderBlindStore) Pick(ctx context.Context, request *socketsservice.SocketStorePickRequest) (*socketsservice.SocketStorePickResult, error) {
	blind := *request
	blind.HolderSidecarId = nil
	return self.SocketStore.Pick(ctx, &blind)
}

func TestSocketStoreFindFailsClosedOnAStoreIgnoringHolder(t *testing.T) {
	world := newTestSocketWorld(t)
	world.store.SocketStore = &testSocketHolderBlindStore{SocketStore: world.fakeStore}
	process := world.newProcess(nil)
	networkId := testSocketId()
	process.gate.SetCommunity(networkId, true)
	named := world.newSidecar(networkId)
	other := world.newSidecar(networkId)
	dialer := world.newSidecar(networkId)
	process.registerOk(other, 1, testSocketStoreHolderRegistration(t, other, sidecar.SocketStoreAppModeIsland))
	holderId := named.sidecarId
	code, result := process.find(dialer.token, &sidecar.SocketFindArgs{Name: sidecar.SocketStoreName, NetworkId: &networkId, Holder: &holderId})
	if code != http.StatusOK || result.Error == nil || result.Error.Code != sidecar.SocketErrorCodeNoListener {
		t.Fatalf("a holder-blind store's Find answered %d, %+v", code, result)
	}
	// the holder it does pick still gets its ticket
	holderId = other.sidecarId
	code, result = process.find(dialer.token, &sidecar.SocketFindArgs{Name: sidecar.SocketStoreName, NetworkId: &networkId, Holder: &holderId})
	if code != http.StatusOK || result.Error != nil || result.Primary == nil || result.Backup != nil {
		t.Fatalf("a holder-blind store's Find of its one holder answered %d, %+v %+v", code, result, result.Error)
	}
}

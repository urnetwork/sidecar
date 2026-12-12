// evs/store's registration on the engine (D-SOCK-17, namespace_store.go): the built-in hooks, registered by
// NewSocketsService; a holder registers with no listen grant on a Community view and on a Pro or Team one; the mark,
// the Genesis hash, the protocol and the claim's store_genesis are each required; an edge's entry is refused.

package socketsservice_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/socketsservice"
)

// An evs/store registration of holder's, marked mark, with storeGenesis, protocol and a claim over claimGenesis.
func testSocketStoreRegistration(t *testing.T, holder *testSocketSidecar, mark string, storeGenesis []byte, protocolName string, claimGenesis []byte) *sidecar.SocketRegistration {
	t.Helper()
	listenId := testSocketId()
	registration := &sidecar.SocketRegistration{
		Name:         sidecar.SocketStoreName,
		ListenId:     &listenId,
		Protocol:     protocolName,
		Version:      sidecar.SocketStoreProtocolVersion,
		AppMode:      mark,
		MaxStreams:   1024,
		Serving:      true,
		StoreGenesis: storeGenesis,
	}
	registration.Claim = testSocketSignClaim(t, holder.identityKey, &protocol.SocketRegistrationClaim{
		NetworkId:    holder.networkId.Bytes(),
		Name:         sidecar.SocketStoreName,
		ListenId:     listenId.Bytes(),
		Protocol:     protocolName,
		AppMode:      mark,
		StoreGenesis: claimGenesis,
	})
	return registration
}

// A well-formed evs/store registration of holder's.
func testSocketStoreHolderRegistration(t *testing.T, holder *testSocketSidecar, mark string) *sidecar.SocketRegistration {
	t.Helper()
	genesis := testSocketStoreGenesis(holder)
	return testSocketStoreRegistration(t, holder, mark, genesis, sidecar.SocketStoreProtocol, genesis)
}

// A 32-byte store Genesis hash of holder's own.
func testSocketStoreGenesis(holder *testSocketSidecar) []byte {
	return bytes.Repeat(holder.sidecarId.Bytes()[:1], 32)
}

// The one status of a one-entry page of holder's.
func (self *testSocketProcess) storeStatus(t *testing.T, holder *testSocketSidecar, setVersion uint64, registration *sidecar.SocketRegistration) sidecar.SocketRegistrationStatus {
	t.Helper()
	code, result := self.register(holder.token, &sidecar.SocketRegistrationsArgs{SetVersion: setVersion, Registrations: []*sidecar.SocketRegistration{registration}})
	if code != 200 || result.Error != nil || len(result.Statuses) != 1 {
		t.Fatalf("an evs/store page answered %d, %+v", code, result)
	}
	return result.Statuses[0]
}

// The engine registers evs/store's hooks itself, so a host's second registration is refused.
func TestSocketStoreHooksAreBuiltIn(t *testing.T) {
	world := newTestSocketWorld(t)
	process := world.newProcess(nil)
	if err := process.service.RegisterNamespace(sidecar.SocketNamespaceStore, testSocketNoHooks{}); err == nil {
		t.Fatal("a second evs/store registration was taken")
	}
}

type testSocketNoHooks struct{}

func (testSocketNoHooks) ValidateListen(ctx context.Context, check *socketsservice.SocketListenCheck) error {
	return nil
}
func (testSocketNoHooks) FirstListen(networkId connect.Id, name string)  {}
func (testSocketNoHooks) LastUnlisten(networkId connect.Id, name string) {}

// A holder registers on a Community view and on a Pro or Team view alike, with no listen grant on either (an upgraded
// network's leftover local store still serves), and its lease keeps its mark, Genesis hash and sidecar.
func TestSocketStoreRegistersWithNoGrantOnAnyTier(t *testing.T) {
	for _, community := range []bool{true, false} {
		world := newTestSocketWorld(t)
		process := world.newProcess(nil)
		holder := world.newSidecar(testSocketId())
		if community {
			process.gate.SetCommunity(holder.networkId, true)
		} else {
			process.gate.SetIdentityKey(holder.networkId, holder.sidecarId, holder.publicKey())
			process.gate.Load(holder.networkId)
		}
		registration := testSocketStoreHolderRegistration(t, holder, sidecar.SocketStoreAppModeIsland)
		process.registerOk(holder, 1, registration)
		leases := world.storeLeases(t, holder.networkId)
		if len(leases) != 1 || leases[0].SidecarId == nil || *leases[0].SidecarId != holder.sidecarId ||
			leases[0].Registration.AppMode != sidecar.SocketStoreAppModeIsland ||
			!bytes.Equal(leases[0].Registration.StoreGenesis, testSocketStoreGenesis(holder)) {
			t.Fatalf("community %v: the lease is %+v", community, leases)
		}
	}
}

// Each of ValidateListen's requirements refuses on its own, and a Pro view still checks the claim's signature.
func TestSocketStoreRegistrationRefusals(t *testing.T) {
	world := newTestSocketWorld(t)
	process := world.newProcess(nil)
	holder := world.newSidecar(testSocketId())
	process.gate.SetCommunity(holder.networkId, true)
	genesis := testSocketStoreGenesis(holder)
	other := bytes.Repeat([]byte{0xee}, 32)
	cases := map[string]*sidecar.SocketRegistration{
		"a mark neither network nor island": testSocketStoreRegistration(t, holder, "http", genesis, sidecar.SocketStoreProtocol, genesis),
		"no mark":                           testSocketStoreRegistration(t, holder, "", genesis, sidecar.SocketStoreProtocol, genesis),
		"a short Genesis hash":              testSocketStoreRegistration(t, holder, sidecar.SocketStoreAppModeNetwork, genesis[:31], sidecar.SocketStoreProtocol, genesis[:31]),
		"no Genesis hash":                   testSocketStoreRegistration(t, holder, sidecar.SocketStoreAppModeNetwork, nil, sidecar.SocketStoreProtocol, nil),
		"another protocol":                  testSocketStoreRegistration(t, holder, sidecar.SocketStoreAppModeNetwork, genesis, "tcp", genesis),
		"a claim over another Genesis":      testSocketStoreRegistration(t, holder, sidecar.SocketStoreAppModeNetwork, genesis, sidecar.SocketStoreProtocol, other),
	}
	setVersion := uint64(0)
	for label, registration := range cases {
		setVersion += 1
		status := process.storeStatus(t, holder, setVersion, registration)
		if status == sidecar.SocketRegistrationStatusOk {
			t.Fatalf("%s: registered", label)
		}
	}

	// a Pro view holds the key, so a claim another key signed is refused
	pro := world.newSidecar(testSocketId())
	process.gate.SetIdentityKey(pro.networkId, pro.sidecarId, holder.publicKey())
	process.gate.Load(pro.networkId)
	if status := process.storeStatus(t, pro, 1, testSocketStoreHolderRegistration(t, pro, sidecar.SocketStoreAppModeNetwork)); status == sidecar.SocketRegistrationStatusOk {
		t.Fatal("a claim under another key registered on a Pro view")
	}

	// store_genesis on any other name is malformed
	listener := world.newSidecar(holder.networkId)
	blinded := listener.blindedRegistration(t, testSocketTokenPath(t, 2))
	blinded.StoreGenesis = genesis
	if status := process.storeStatus(t, listener, 1, blinded); status != sidecar.SocketRegistrationStatusInvalid {
		t.Fatalf("a blinded name with a Genesis hash answered %s", status)
	}
}

// An edge's evs/store entry is refused: only a sidecar of the network holds a store.
func TestSocketStoreRegistrationRefusesAnEdge(t *testing.T) {
	world := newTestSocketWorld(t)
	process := world.newProcess(nil)
	process.gate.Load(world.edgeNetworkId)
	edge := world.newEdge(1)
	holder := world.newSidecar(world.edgeNetworkId)
	result := process.registerAsEdge(edge, 1, testSocketStoreHolderRegistration(t, holder, sidecar.SocketStoreAppModeNetwork))
	if len(result.Statuses) != 1 || result.Statuses[0] == sidecar.SocketRegistrationStatusOk {
		t.Fatalf("an edge's evs/store entry answered %+v", result)
	}
}

// Every live evs/store lease of networkId, as the fake store keeps it.
func (self *testSocketWorld) storeLeases(t *testing.T, networkId connect.Id) []*socketsservice.SocketStoreListener {
	t.Helper()
	leases, _, err := self.fakeStore.ListListenerPage(self.ctx, networkId, []byte(sidecar.SocketStoreName), "", 100)
	if err != nil {
		t.Fatal(err)
	}
	return leases
}

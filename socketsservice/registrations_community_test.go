// POST /socket/registrations and /socket/find on a Community network (gate_community.go), on FakeSocketGate's
// Community view: what is no policy still stands. A spent network's page says streams are stopped and its Find
// answers quota; a client removed at api is refused at authenticate; a sidecar revoked in the network's local log but
// still listed at api passes, since its devices and holder enforce that; a killed name refuses.

package socketsservice_test

import (
	"net/http"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/socketsservice"
)

// A spent Community network: its page stops streams and its Find answers quota; once it recovers, Find signs.
func TestSocketRegistrationsCommunitySpentNetworkGetsQuota(t *testing.T) {
	world := newTestSocketWorld(t)
	process := world.newProcess(nil)
	listener := world.newSidecar(testSocketId())
	dialer := world.newSidecar(listener.networkId)
	process.gate.SetCommunity(listener.networkId, true)
	nameToken := testSocketTokenPath(t, 2)
	registration := listener.blindedRegistration(t, nameToken)
	process.registerOk(listener, 1, registration)

	process.gate.SetSpent(listener.networkId, true)
	code, result := process.register(listener.token, &sidecar.SocketRegistrationsArgs{SetVersion: 2, Registrations: []*sidecar.SocketRegistration{registration}})
	if code != http.StatusOK || result.Error != nil || !result.StreamsStopped {
		t.Fatalf("a spent Community page answered %d, %+v", code, result)
	}
	networkId := listener.networkId
	code, findResult := process.find(dialer.token, &sidecar.SocketFindArgs{NameToken: nameToken, NetworkId: &networkId})
	if code != http.StatusOK || findResult.Error == nil || findResult.Error.Code != sidecar.SocketErrorCodeQuota {
		t.Fatalf("a spent Community Find answered %d, %+v", code, findResult)
	}
	process.gate.SetSpent(listener.networkId, false)
	code, findResult = process.find(dialer.token, &sidecar.SocketFindArgs{NameToken: nameToken, NetworkId: &networkId})
	if code != http.StatusOK || findResult.Error != nil {
		t.Fatalf("a recovered Community Find answered %d, %+v", code, findResult)
	}
}

// A client removed at api is refused on every route; a sidecar the network's local log revoked, which api still lists,
// registers and Finds; another network's client is denied the Find.
func TestSocketRegistrationsCommunityRemovedRefusedRevokedPasses(t *testing.T) {
	world := newTestSocketWorld(t)
	process := world.newProcess(nil)
	listener := world.newSidecar(testSocketId())
	removed := world.newSidecar(listener.networkId)
	revoked := world.newSidecar(listener.networkId)
	stranger := world.newSidecar(testSocketId())
	process.gate.SetCommunity(listener.networkId, true)
	nameToken := testSocketTokenPath(t, 2)
	process.registerOk(listener, 1, listener.blindedRegistration(t, nameToken))
	networkId := listener.networkId

	process.service.ClientRemoved(removed.clientId)
	if code, _ := process.register(removed.token, &sidecar.SocketRegistrationsArgs{SetVersion: 1, Registrations: []*sidecar.SocketRegistration{removed.blindedRegistration(t, testSocketTokenPath(t, 1))}}); code != http.StatusUnauthorized {
		t.Fatalf("a removed client's page answered %d", code)
	}
	if code, _ := process.find(removed.token, &sidecar.SocketFindArgs{NameToken: nameToken, NetworkId: &networkId}); code != http.StatusUnauthorized {
		t.Fatalf("a removed client's Find answered %d", code)
	}

	process.registerOk(revoked, 1, revoked.blindedRegistration(t, testSocketTokenPath(t, 1)))
	if code, findResult := process.find(revoked.token, &sidecar.SocketFindArgs{NameToken: nameToken, NetworkId: &networkId}); code != http.StatusOK || findResult.Error != nil {
		t.Fatalf("a revoked client api still lists answered %d, %+v", code, findResult)
	}

	if code, findResult := process.find(stranger.token, &sidecar.SocketFindArgs{NameToken: nameToken, NetworkId: &networkId}); code != http.StatusOK || findResult.Error == nil || findResult.Error.Code != sidecar.SocketErrorCodeDenied {
		t.Fatalf("another network's Find answered %d, %+v", code, findResult)
	}
}

// A Community network's view answers no publish grant, so tls/'s ValidateListen refuses its names until Community's
// tls/ is built (storage-community-tls).
func TestSocketRegistrationsCommunityAnswersNoPublishGrant(t *testing.T) {
	world := newTestSocketWorld(t)
	process := world.newProcess(nil)
	listener := world.newSidecar(testSocketId())
	process.gate.SetCommunity(listener.networkId, true)
	view, err := process.gate.View(listener.networkId)
	if err != nil {
		t.Fatal(err)
	}
	request := &socketsservice.SocketGateRequest{NetworkId: listener.networkId, CallerNetworkId: listener.networkId, SidecarId: &listener.sidecarId, Name: "tls/443/www.example.com"}
	if view.PublishGrant(request, "http", world.clock.Now()) != nil {
		t.Fatal("the Community view answered a publish grant")
	}
}

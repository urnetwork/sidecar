// The Community view on the production gate (gate_community.go; §9.10, D-SOCK-14's Community clause, D-ACL-26): a
// network the cache holds as a local store answers membership alone, at position 0, with no grant, no publish grant
// and no identity key, and its claims are checked by body alone, so a page and a Find pass on membership.

package socketsservice_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/socketsservice"
)

// A gate log whose direct source calls localNetworkId local, as api's marker with the tier fact does.
func newTestCommunityGateLog(t *testing.T, localNetworkId connect.Id) *testGateLog {
	t.Helper()
	log := newTestGateLog(t)
	direct, ok := log.source.inner.(*sidecar.AclGateDirectSource)
	if !ok {
		t.Fatal("the gate log's source is not the direct source")
	}
	direct.LocalStore = func(ctx context.Context, networkId sidecar.Id) (bool, error) {
		return connect.Id(networkId) == localNetworkId, nil
	}
	return log
}

// A local network's view allows the network's own callers, an edge's tls/ Find, and nobody else; it holds no grant,
// publish grant or identity key, and stands at position 0.
func TestGateCommunityViewAnswersMembershipAlone(t *testing.T) {
	networkId := testSocketId()
	log := newTestCommunityGateLog(t, networkId)
	world := newTestSocketWorldOn(t, log.net.Clock())
	process := log.newProcess(world, nil)
	view := process.awaitLoaded(networkId)
	if view.Position() != 0 {
		t.Fatalf("the Community view stands at %d", view.Position())
	}
	now := world.clock.Now()
	sidecarId := testSocketId()
	nameToken := testSocketTokenPath(t, 2)
	member := &socketsservice.SocketGateRequest{NetworkId: networkId, CallerNetworkId: networkId, CallerClientId: testSocketId(), SidecarId: &sidecarId, NameToken: nameToken}
	for what, verdict := range map[string]*socketsservice.SocketGateVerdict{
		"listen": view.MayListen(member, now), "dial": view.MayDial(member, now), "publish": view.MayPublish(member, now),
	} {
		if !verdict.Allowed || verdict.PolicyVersion != 0 || verdict.GrantId != nil || verdict.GrantExpireMillis != 0 {
			t.Errorf("a member's %s answered %+v", what, verdict)
		}
	}
	otherSidecarId := testSocketId()
	other := &socketsservice.SocketGateRequest{NetworkId: networkId, CallerNetworkId: testSocketId(), CallerClientId: testSocketId(), SidecarId: &otherSidecarId, NameToken: nameToken}
	if view.MayListen(other, now).Allowed || view.MayDial(other, now).Allowed || view.MayPublish(other, now).Allowed {
		t.Error("another network's caller was allowed")
	}
	edge := &socketsservice.SocketGateRequest{NetworkId: networkId, CallerNetworkId: world.edgeNetworkId, CallerClientId: testSocketId(), Name: "tls/443/www.example.com"}
	if !view.MayDial(edge, now).Allowed || !view.MayPublish(edge, now).Allowed || view.MayListen(edge, now).Allowed {
		t.Error("an edge's tls/ Find was not passed alone")
	}
	edgeBlinded := &socketsservice.SocketGateRequest{NetworkId: networkId, CallerNetworkId: world.edgeNetworkId, CallerClientId: testSocketId(), NameToken: nameToken}
	if view.MayDial(edgeBlinded, now).Allowed {
		t.Error("an edge dialed a blinded name")
	}
	if view.PublishGrant(member, "http", now) != nil {
		t.Error("the Community view answered a publish grant")
	}
	if _, found := view.IdentityKey(sidecarId); found {
		t.Error("the Community view answered an identity key")
	}
	if _, found, err := process.projection.IdentityKey(world.ctx, networkId, sidecarId); err != nil || found {
		t.Errorf("the gate's identity key answered %v, %v", found, err)
	}
}

// A Community client registers, its claim checked by body alone, and another of the network Finds it with a ticket
// of policy_version 0 and no grant; another network's client is denied; a claim whose body names another listen is
// denied.
func TestGateCommunityRegistersFindsAndAdmits(t *testing.T) {
	networkId := testSocketId()
	log := newTestCommunityGateLog(t, networkId)
	world := newTestSocketWorldOn(t, log.net.Clock())
	process := log.newProcess(world, nil)
	process.awaitLoaded(networkId)
	listener := world.newSidecar(networkId)
	dialer := world.newSidecar(networkId)
	stranger := world.newSidecar(testSocketId())
	nameToken := testSocketTokenPath(t, 2)

	mismatched := listener.blindedRegistration(t, nameToken)
	mismatched.Claim = listener.blindedRegistration(t, nameToken).Claim
	code, result := process.register(listener.token, &sidecar.SocketRegistrationsArgs{SetVersion: 1, Registrations: []*sidecar.SocketRegistration{mismatched}})
	if code != http.StatusOK || result.Error != nil || result.Statuses[0] != sidecar.SocketRegistrationStatusDenied {
		t.Fatalf("a claim over another listen answered %d, %+v", code, result)
	}

	process.registerOk(listener, 2, listener.blindedRegistration(t, nameToken))
	code, findResult := process.find(dialer.token, &sidecar.SocketFindArgs{NameToken: nameToken, NetworkId: &networkId})
	if code != http.StatusOK || findResult.Error != nil {
		t.Fatalf("a member's Find answered %d, %+v", code, findResult)
	}
	ticket := world.verifyTicket(findResult.Primary)
	if ticket.GetPolicyVersion() != 0 || len(ticket.GetGrantId()) != 0 {
		t.Fatalf("the ticket carries policy_version %d and grant %x", ticket.GetPolicyVersion(), ticket.GetGrantId())
	}
	code, findResult = process.find(stranger.token, &sidecar.SocketFindArgs{NameToken: nameToken, NetworkId: &networkId})
	if code != http.StatusOK || findResult.Error == nil || findResult.Error.Code != sidecar.SocketErrorCodeDenied {
		t.Fatalf("another network's Find answered %d, %+v", code, findResult)
	}
}

// The body check alone: a claim whose signature is no key's still passes on a Community view, and the same claim on a
// Pro network's view, where the identity key is the log's, is denied.
func TestGateCommunityClaimSignatureIsTheDialers(t *testing.T) {
	world := newTestSocketWorld(t)
	process := world.newProcess(nil)
	community := world.newSidecar(testSocketId())
	process.gate.SetCommunity(community.networkId, true)
	// a claim is signed by an identity key, through the signing seam: this one no sidecar of the world holds
	unrelated := sidecartest.TestSigningKey("an unrelated identity key")
	nameToken := testSocketTokenPath(t, 1)
	registration := community.blindedRegistration(t, nameToken)
	registration.Claim = testSocketSignClaim(t, unrelated, &protocol.SocketRegistrationClaim{
		NetworkId: community.networkId.Bytes(),
		NameToken: nameToken,
		ListenId:  registration.ListenId.Bytes(),
		Protocol:  "tcp",
	})
	process.registerOk(community, 1, registration)
	if count := process.service.ClaimVerifyCount(); count != 0 {
		t.Fatalf("a Community claim's signature was verified %d times", count)
	}

	pro := testSocketEnrolledListener(world, process)
	proRegistration := pro.blindedRegistration(t, nameToken)
	proRegistration.Claim = testSocketSignClaim(t, unrelated, &protocol.SocketRegistrationClaim{
		NetworkId: pro.networkId.Bytes(),
		NameToken: nameToken,
		ListenId:  proRegistration.ListenId.Bytes(),
		Protocol:  "tcp",
	})
	code, result := process.register(pro.token, &sidecar.SocketRegistrationsArgs{SetVersion: 1, Registrations: []*sidecar.SocketRegistration{proRegistration}})
	if code != http.StatusOK || result.Error != nil || result.Statuses[0] != sidecar.SocketRegistrationStatusDenied {
		t.Fatalf("a Pro claim under no admitted key answered %d, %+v", code, result)
	}
}

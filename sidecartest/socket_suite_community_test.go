// §22.5's §9 row for a Community network (FS-139's sockets case; §9.10, D-SOCK-14's Community clause, D-ACL-26,
// owner decision 816), across components on T2's fakes: the sockets engine as a process of the Net, on the production
// gate (SocketProjectionGate) over the direct source, whose LocalStore says the network keeps its log in a local store,
// as api's marker with the tier fact does. The network has no log at api: its clients register, Find and are admitted
// on membership alone, with tickets at policy_version 0 and no grant; another network's client is denied; a spent
// network gets quota; a client removed at api is refused while one revoked in the local log but still listed at api
// passes the gate. A Pro network beside it, with no log loaded, is not served on membership.
//
// Nothing sleeps: the engine's first probe, the gate's first over-limit read and its loads are awaited by count, and
// time moves on the Net's FakeClock.

package sidecartest_test

import (
	"context"
	"crypto/ed25519"
	"net/http"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/socketsservice"
)

// A Community client: its sidecar, its client, the identity key it signs claims with (a seam key, decision 821), and
// its sockets token.
type socketCommunityClient struct {
	networkId connect.Id
	clientId  connect.Id
	sidecarId connect.Id
	key       *bridge.SigningSeamKey
	token     string
}

// One Community world: the Net, the engine on the production gate, and the local network.
type socketCommunityWorld struct {
	*socketSuiteWorld
}

// A world whose network networkId is local at the direct source, with the engine running and the network's status
// read.
func newSocketCommunityWorld(t *testing.T) *socketCommunityWorld {
	t.Helper()
	ends := newSocketSuiteEnds(t)
	ctx := ends.ctx
	net := sidecartest.NewNet(ctx, nil)
	ends.add(net.Close)
	networkId := connect.NewId()
	edgeNetworkId := connect.NewId()
	if err := net.Fakes().Gates.Set("sidecar:\n  sockets: {enabled: true, percent: 100}\n  urnetwork_edge: " + edgeNetworkId.String() + "\n"); err != nil {
		t.Fatal(err)
	}
	_, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	world := &socketSuiteWorld{
		t:             t,
		ends:          ends,
		ctx:           ctx,
		net:           net,
		store:         sidecartest.NewFakeSocketStore(net.Clock(), nil, nil),
		ticketKeys:    &socketSuiteTicketKeys{privateKey: privateKey},
		networkId:     networkId,
		edgeNetworkId: edgeNetworkId,
	}
	settings := socketsservice.DefaultSocketsSettings()
	settings.Gate.Cache.PollJitter = 0
	settings.Gate.Cache.FailureBackoff = 0
	settings.Gate.BehindReloadInterval = time.Hour
	engine, err := net.AddEngine(socketSuiteEngine, func(engineCtx context.Context, host *sidecar.ServiceHost) (sidecar.Engine, error) {
		source := sidecar.NewAclGateDirectSource(nil, host.Blobs, nil)
		source.LocalStore = func(ctx context.Context, id sidecar.Id) (bool, error) {
			return connect.Id(id) == networkId, nil
		}
		production, err := socketsservice.NewSocketProjectionGate(engineCtx, host, source, settings.Gate)
		if err != nil {
			return nil, err
		}
		world.gate = production
		service, err := socketsservice.NewSocketsService(engineCtx, host, world.store, production, settings)
		if err != nil {
			production.Close()
			return nil, err
		}
		service.SetTicketKeys(world.ticketKeys)
		return service, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	world.engine = engine.(*socketsservice.SocketsService)
	ends.add(world.gate.Close)
	world.client = net.EngineClient(socketSuiteEngine)
	world.awaitStarted()
	world.awaitLoaded()
	return &socketCommunityWorld{socketSuiteWorld: world}
}

// A client of networkId with a sockets token naming its sidecar.
func (self *socketCommunityWorld) newClient(networkId connect.Id) *socketCommunityClient {
	self.t.Helper()
	sidecarId := connect.NewId()
	client := &socketCommunityClient{
		networkId: networkId,
		clientId:  connect.NewId(),
		sidecarId: sidecarId,
		key:       sidecartest.TestSigningKey("socket suite community " + sidecarId.String()),
	}
	now := self.net.Clock().Now()
	client.token = self.net.Fakes().Authenticator.Issue(&sidecar.Principal{
		NetworkId: networkId,
		ClientId:  client.clientId,
		SidecarId: &client.sidecarId,
		Audience:  socketsservice.SocketsAudience,
		IssuedAt:  now,
		ExpiresAt: now.Add(48 * time.Hour),
	})
	return client
}

// A blinded registration of nameToken by client, a claim its own key signs, which api never sees.
func (self *socketCommunityWorld) registration(client *socketCommunityClient, nameToken []byte) *sidecar.SocketRegistration {
	self.t.Helper()
	listenId := connect.NewId()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.SocketRegistrationClaim{
		NetworkId: client.networkId.Bytes(),
		NameToken: nameToken,
		ListenId:  listenId.Bytes(),
		Protocol:  "tcp",
	})
	if err != nil {
		self.t.Fatal(err)
	}
	claim, err := proto.MarshalOptions{Deterministic: true}.Marshal(&bridge.Signed{
		Body:      body,
		Signature: client.key.Sign(sidecar.SocketRegistrationPurpose, bridge.SignedType_SIGNED_SOCKET_REGISTRATION, body),
		Type:      uint32(bridge.SignedType_SIGNED_SOCKET_REGISTRATION),
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return &sidecar.SocketRegistration{
		NameToken:  nameToken,
		SealedName: make([]byte, 152),
		ListenId:   &listenId,
		Protocol:   "tcp",
		Weight:     100,
		MaxStreams: 256,
		Serving:    true,
		Claim:      claim,
	}
}

// A page of client's whole set: its status code, and its result.
func (self *socketCommunityWorld) register(client *socketCommunityClient, setVersion uint64, registrations ...*sidecar.SocketRegistration) (int, *sidecar.SocketRegistrationsResult) {
	self.t.Helper()
	result := &sidecar.SocketRegistrationsResult{}
	code := self.call(http.MethodPost, "/socket/registrations", client.token, &sidecar.SocketRegistrationsArgs{SetVersion: setVersion, Registrations: registrations}, result)
	return code, result
}

// A Find of nameToken in the network by client: its status code, and its result.
func (self *socketCommunityWorld) find(client *socketCommunityClient, nameToken []byte) (int, *sidecar.SocketFindResult) {
	self.t.Helper()
	networkId := self.networkId
	result := &sidecar.SocketFindResult{}
	code := self.call(http.MethodPost, "/socket/find", client.token, &sidecar.SocketFindArgs{NameToken: nameToken, NetworkId: &networkId}, result)
	return code, result
}

// Moves the clock past the over-limit interval and waits for the gate's next read.
func (self *socketCommunityWorld) advanceOverLimit() {
	self.t.Helper()
	count, _ := self.gate.OverLimitReads()
	self.net.Clock().Advance(socketsservice.DefaultSocketGateSettings().OverLimitInterval)
	socketSuiteAwait(self.t, self.ctx, "the over-limit list's next read", self.gate.OverLimitReads, count)
}

func TestSocketSuiteCommunityRegistersFindsAndAdmits(t *testing.T) {
	world := newSocketCommunityWorld(t)
	listener := world.newClient(world.networkId)
	dialer := world.newClient(world.networkId)
	stranger := world.newClient(connect.NewId())
	nameToken := make([]byte, 32)
	copy(nameToken, "community app/db token path....")

	code, result := world.register(listener, 1, world.registration(listener, nameToken))
	if code != http.StatusOK || result.Error != nil || result.Statuses[0] != sidecar.SocketRegistrationStatusOk {
		t.Fatalf("a Community page answered %d, %+v", code, result)
	}
	code, found := world.find(dialer, nameToken)
	if code != http.StatusOK || found.Error != nil {
		t.Fatalf("a Community Find answered %d, %+v", code, found)
	}
	ticket, err := sidecar.VerifySocketTicket(found.Primary.Ticket, world.ticketKeys.VerifyKeys(), uint64(world.net.Clock().Now().UnixMilli()))
	if err != nil {
		t.Fatal(err)
	}
	if ticket.GetPolicyVersion() != 0 || len(ticket.GetGrantId()) != 0 || !bytesEqualId(ticket.GetListenerClientId(), listener.clientId) {
		t.Fatalf("the ticket: policy_version %d, grant %x", ticket.GetPolicyVersion(), ticket.GetGrantId())
	}
	if code, found := world.find(stranger, nameToken); code != http.StatusOK || found.Error == nil || found.Error.Code != sidecar.SocketErrorCodeDenied {
		t.Fatalf("another network's Find answered %d, %+v", code, found)
	}
	// a Pro network beside it, whose log the gate cannot read, is never served on membership
	pro := world.newClient(connect.NewId())
	if code, result := world.register(pro, 1, world.registration(pro, nameToken)); code != http.StatusOK || result.Error == nil || result.Error.Code != sidecar.SocketErrorCodeUnavailable {
		t.Fatalf("a Pro network with no log answered %d, %+v", code, result)
	}
}

func TestSocketSuiteCommunitySpentNetworkGetsQuota(t *testing.T) {
	world := newSocketCommunityWorld(t)
	listener := world.newClient(world.networkId)
	dialer := world.newClient(world.networkId)
	nameToken := make([]byte, 16)
	copy(nameToken, "community quota.")
	registration := world.registration(listener, nameToken)
	if code, result := world.register(listener, 1, registration); code != http.StatusOK || result.Error != nil {
		t.Fatalf("a page answered %d, %+v", code, result)
	}
	quota := world.net.Fakes().Quota
	quota.SetSpentRefusal(world.networkId, &sidecar.QuotaRefusal{LimitKey: "transfer_balance"})
	world.advanceOverLimit()
	signed := world.signedFinds()
	if code, found := world.find(dialer, nameToken); code != http.StatusOK || found.Error == nil || found.Error.Code != sidecar.SocketErrorCodeQuota {
		t.Fatalf("a spent Community Find answered %d, %+v", code, found)
	}
	if world.signedFinds() != signed {
		t.Fatal("a spent Community Find was signed")
	}
	if code, result := world.register(listener, 2, registration); code != http.StatusOK || !result.StreamsStopped {
		t.Fatalf("a spent Community page answered %d, %+v", code, result)
	}
	quota.SetSpentRefusal(world.networkId, nil)
	world.advanceOverLimit()
	if code, found := world.find(dialer, nameToken); code != http.StatusOK || found.Error != nil {
		t.Fatalf("a recovered Community Find answered %d, %+v", code, found)
	}
}

func TestSocketSuiteCommunityRemovedRefusedRevokedPasses(t *testing.T) {
	world := newSocketCommunityWorld(t)
	listener := world.newClient(world.networkId)
	removed := world.newClient(world.networkId)
	revoked := world.newClient(world.networkId)
	nameToken := make([]byte, 16)
	copy(nameToken, "community remove")
	if code, result := world.register(listener, 1, world.registration(listener, nameToken)); code != http.StatusOK || result.Error != nil {
		t.Fatalf("a page answered %d, %+v", code, result)
	}
	world.engine.ClientRemoved(removed.clientId)
	if code, _ := world.find(removed, nameToken); code != http.StatusUnauthorized {
		t.Fatalf("a client removed at api answered %d", code)
	}
	// revoked in the network's local log, which only its devices and holder read: api still lists it, so the gate
	// passes it, and the listener's own policy refuses its streams
	if code, found := world.find(revoked, nameToken); code != http.StatusOK || found.Error != nil {
		t.Fatalf("a client revoked in the local log answered %d, %+v", code, found)
	}
}

// Whether raw is id's bytes.
func bytesEqualId(raw []byte, id connect.Id) bool {
	return string(raw) == string(id.Bytes())
}

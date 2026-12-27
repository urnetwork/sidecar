// §22.5's §13 row for a Community network (D-TLS-16's sockets part, D-SOCK-19; owner decision 816; storage-community-tls)
// across components on T2's fakes: the sockets engine as a process of the Net on the production gate, whose direct
// source says the network keeps its log in a local store (socket_suite_community_test.go's world), with tls/'s
// ValidateListen registered over facts the test sets and reading live names from the engine's own store. No grant is
// read: any sidecar client of the network publishes, the registration's stated expiry is the time box, and its live
// tls/ names are counted against the facts' tls_endpoints.
//
//   - One endpoint passes and a second (host, port) is refused at a limit of 1, on another page or on the first's own,
//     while a second listener on the first name, a renewal of its endpoint, passes, and so does the first listener's
//     next heartbeat.
//   - A registration stating 8 days is refused and one stating 7 passes; one stating none is refused; a lease is
//     revoked at the heartbeat that reaches the expiry it stated.
//   - An edge's Find of a live name gets a ticket at policy_version 0 with no grant id, its grant ending at the expiry
//     the registration stated (QD-1576), and none once the heartbeat at the stated expiry has revoked the lease. A
//     call stating a later expiry moves the next ticket's end, a member's own Find carries it too, and a Find between
//     the stated expiry and the heartbeat refuses the lease and removes it.
//   - An unverified network publishes nothing.
//
// Nothing sleeps: the facts are read through LoadFacts, and time is the Net's FakeClock.

package sidecartest_test

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/socketsservice"
)

// The Community world with tls/ open over facts the test sets.
type tlsCommunityWorld struct {
	*socketCommunityWorld
	hooks *socketsservice.TlsNamespaceHooks

	stateLock sync.Mutex
	facts     *socketsservice.TlsListenFacts
}

// A verified Community network at a tls_endpoints of 1, whose clients each hold the network's pair, given as made.
func newTlsCommunityWorld(t *testing.T) *tlsCommunityWorld {
	t.Helper()
	world := &tlsCommunityWorld{socketCommunityWorld: newSocketCommunityWorld(t)}
	world.facts = &socketsservice.TlsListenFacts{
		Verified:     true,
		Standing:     sidecar.AbuseStandingStandard,
		Tier:         "free",
		TlsEndpoints: 1,
	}
	source := socketsservice.TlsListenFactsFunc(func(ctx context.Context, networkId connect.Id) (*socketsservice.TlsListenFacts, error) {
		if networkId != world.networkId {
			return nil, fmt.Errorf("no such network")
		}
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		return world.facts, nil
	})
	hooks, err := socketsservice.NewTlsNamespaceHooks(world.ctx, source, world.net.Clock(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hooks.Close)
	hooks.SetLiveNames(world.store)
	world.hooks = hooks
	if err := world.engine.RegisterNamespace(sidecar.SocketNamespaceTls, hooks); err != nil {
		t.Fatal(err)
	}
	world.loadFacts()
	return world
}

// Has the source answer change's copy of the facts, and the hooks read them.
func (self *tlsCommunityWorld) setFacts(change func(facts *socketsservice.TlsListenFacts)) {
	self.t.Helper()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		facts := *self.facts
		change(&facts)
		self.facts = &facts
	}()
	self.loadFacts()
}

func (self *tlsCommunityWorld) loadFacts() {
	self.t.Helper()
	if err := self.hooks.LoadFacts(self.ctx, self.networkId); err != nil {
		self.t.Fatal(err)
	}
}

// A client of the network holding the network's pair until a day from now.
func (self *tlsCommunityWorld) newCertifiedClient() *socketCommunityClient {
	self.t.Helper()
	client := self.newClient(self.networkId)
	notAfter := self.net.Clock().Now().Add(24 * time.Hour)
	self.setFacts(func(facts *socketsservice.TlsListenFacts) {
		facts.Certs = append(append([]*socketsservice.TlsListenCert(nil), facts.Certs...),
			&socketsservice.TlsListenCert{SidecarId: client.sidecarId, NotAfter: notAfter, NetworkPair: true})
	})
	return client
}

// client's http registration of name stating expires from now, 0 stating none, with a claim its own key signs.
func (self *tlsCommunityWorld) tlsRegistration(client *socketCommunityClient, name string, expires time.Duration) *sidecar.SocketRegistration {
	self.t.Helper()
	listenId := connect.NewId()
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.SocketRegistrationClaim{
		NetworkId: client.networkId.Bytes(),
		Name:      name,
		ListenId:  listenId.Bytes(),
		Protocol:  "tls",
		AppMode:   "http",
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
	registration := &sidecar.SocketRegistration{
		Name:       name,
		ListenId:   &listenId,
		Protocol:   "tls",
		AppMode:    "http",
		Alpn:       []string{"h2", "http/1.1"},
		Weight:     100,
		MaxStreams: 256,
		Serving:    true,
		Claim:      claim,
	}
	if expires != 0 {
		registration.GrantExpireMillis = self.net.Clock().Now().Add(expires).UnixMilli()
	}
	return registration
}

// Each entry's status on client's whole-set page, its registrations in name order.
func (self *tlsCommunityWorld) statuses(client *socketCommunityClient, setVersion uint64, registrations ...*sidecar.SocketRegistration) []sidecar.SocketRegistrationStatus {
	self.t.Helper()
	code, result := self.register(client, setVersion, registrations...)
	if code != http.StatusOK || result.Error != nil || len(result.Statuses) != len(registrations) {
		self.t.Fatalf("the page answered %d, %+v", code, result)
	}
	return result.Statuses
}

// The one entry's status on client's whole-set page.
func (self *tlsCommunityWorld) status(client *socketCommunityClient, setVersion uint64, registration *sidecar.SocketRegistration) sidecar.SocketRegistrationStatus {
	self.t.Helper()
	return self.statuses(client, setVersion, registration)[0]
}

// Moves the clock past the hold a new name's pass left, less than a lease.
func (self *tlsCommunityWorld) advancePastHolds() {
	self.net.Clock().Advance(socketsservice.DefaultTlsNamespaceSettings().LiveNamesAdmitHold)
}

func TestTlsSuiteCommunityCountsEndpoints(t *testing.T) {
	world := newTlsCommunityWorld(t)
	first := world.newCertifiedClient()
	second := world.newCertifiedClient()
	blog := world.tlsRegistration(first, "tls/443/blog", time.Hour)
	if status := world.status(first, 1, blog); status != sidecar.SocketRegistrationStatusOk {
		t.Fatalf("the first endpoint answered %s", status)
	}
	if status := world.status(second, 1, world.tlsRegistration(second, "tls/443/shop", time.Hour)); status != sidecar.SocketRegistrationStatusDenied {
		t.Fatalf("a second endpoint at a limit of 1 answered %s", status)
	}
	// the same once the first's hold has ended and the listing alone holds it
	world.advancePastHolds()
	if status := world.status(second, 2, world.tlsRegistration(second, "tls/443/shop", time.Hour)); status != sidecar.SocketRegistrationStatusDenied {
		t.Fatalf("a second endpoint beside a live one answered %s", status)
	}
	// a second listener of the live endpoint takes no new unit, and the first's heartbeat is a renewal
	if status := world.status(second, 3, world.tlsRegistration(second, "tls/443/blog", time.Hour)); status != sidecar.SocketRegistrationStatusOk {
		t.Fatalf("a second listener of the live endpoint answered %s", status)
	}
	if status := world.status(first, 2, blog); status != sidecar.SocketRegistrationStatusOk {
		t.Fatalf("the first endpoint's renewal answered %s", status)
	}
	// a limit raised takes the second endpoint
	world.setFacts(func(facts *socketsservice.TlsListenFacts) { facts.TlsEndpoints = 2 })
	if status := world.status(second, 4, world.tlsRegistration(second, "tls/443/shop", time.Hour)); status != sidecar.SocketRegistrationStatusOk {
		t.Fatalf("a second endpoint at a limit of 2 answered %s", status)
	}
	// and lowered again, both live endpoints renew while a third is refused
	world.setFacts(func(facts *socketsservice.TlsListenFacts) { facts.TlsEndpoints = 1 })
	world.advancePastHolds()
	if status := world.status(first, 3, blog); status != sidecar.SocketRegistrationStatusOk {
		t.Fatalf("a renewal past a lowered limit answered %s", status)
	}
	third := world.newCertifiedClient()
	if status := world.status(third, 1, world.tlsRegistration(third, "tls/8443/blog", time.Hour)); status != sidecar.SocketRegistrationStatusDenied {
		t.Fatalf("a third endpoint past a lowered limit answered %s", status)
	}
}

// One page's entries are judged before any is written: of two new names on a page at a limit of 1, the first takes
// the endpoint and the second is refused, and the network's listing then holds the one.
func TestTlsSuiteCommunityCountsAPagesOwnEntries(t *testing.T) {
	world := newTlsCommunityWorld(t)
	client := world.newCertifiedClient()
	statuses := world.statuses(client, 1,
		world.tlsRegistration(client, "tls/443/blog", time.Hour),
		world.tlsRegistration(client, "tls/443/shop", time.Hour),
	)
	if statuses[0] != sidecar.SocketRegistrationStatusOk || statuses[1] != sidecar.SocketRegistrationStatusDenied {
		t.Fatalf("two new names on one page at a limit of 1 answered %s", statuses)
	}
	live, err := world.store.CountLiveNames(world.ctx, world.networkId, "tls/", nil)
	if err != nil || live != 1 {
		t.Fatalf("the listing holds %d live tls/ names, %v", live, err)
	}
}

// The answer names the plan's limit beside the entry that it denied, and nothing beside one denied for another reason or
// taken.
func TestTlsSuiteCommunityNamesTheLimitThatDenied(t *testing.T) {
	world := newTlsCommunityWorld(t)
	world.setFacts(func(facts *socketsservice.TlsListenFacts) {
		facts.TlsEndpointsRefusal = &sidecar.QuotaRefusal{LimitKey: "tls_endpoints", Limit: 1, Upgrade: true}
	})
	client := world.newCertifiedClient()
	_, result := world.register(client, 1,
		world.tlsRegistration(client, "tls/443/blog", time.Hour),
		world.tlsRegistration(client, "tls/443/shop", time.Hour),
		world.tlsRegistration(client, "tls/443/wiki", 0),
	)
	if len(result.QuotaRefusals) != 3 || result.QuotaRefusals[0] != nil || result.QuotaRefusals[2] != nil ||
		result.QuotaRefusals[1] == nil || *result.QuotaRefusals[1] != (sidecar.QuotaRefusal{LimitKey: "tls_endpoints", Limit: 1, Used: 1, Upgrade: true}) {
		t.Fatalf("statuses %s, limits %+v", result.Statuses, result.QuotaRefusals)
	}
	if _, result := world.register(client, 2, world.tlsRegistration(client, "tls/443/blog", time.Hour)); result.QuotaRefusals != nil {
		t.Fatalf("a page that no limit refused names %+v", result.QuotaRefusals)
	}
}

func TestTlsSuiteCommunityHoldsTheStatedExpiry(t *testing.T) {
	world := newTlsCommunityWorld(t)
	client := world.newCertifiedClient()
	if status := world.status(client, 1, world.tlsRegistration(client, "tls/443/blog", 8*24*time.Hour)); status != sidecar.SocketRegistrationStatusDenied {
		t.Fatalf("8 days answered %s", status)
	}
	if status := world.status(client, 2, world.tlsRegistration(client, "tls/443/blog", 0)); status != sidecar.SocketRegistrationStatusDenied {
		t.Fatalf("no stated expiry answered %s", status)
	}
	if status := world.status(client, 3, world.tlsRegistration(client, "tls/443/blog", 7*24*time.Hour)); status != sidecar.SocketRegistrationStatusOk {
		t.Fatalf("7 days answered %s", status)
	}
	// on probation the box is 24 h
	world.setFacts(func(facts *socketsservice.TlsListenFacts) { facts.Standing = sidecar.AbuseStandingProbation })
	if status := world.status(client, 4, world.tlsRegistration(client, "tls/443/blog", 25*time.Hour)); status == sidecar.SocketRegistrationStatusOk {
		t.Fatalf("25 h on probation answered %s", status)
	}
	if status := world.status(client, 5, world.tlsRegistration(client, "tls/443/blog", 24*time.Hour)); status != sidecar.SocketRegistrationStatusOk {
		t.Fatalf("24 h on probation answered %s", status)
	}
}

// The time box holds at every heartbeat: a lease whose registration stated 30 s is revoked by the heartbeat that
// reaches them, within its 45 s lease.
func TestTlsSuiteCommunityRevokesAtTheStatedExpiry(t *testing.T) {
	world := newTlsCommunityWorld(t)
	client := world.newCertifiedClient()
	blog := world.tlsRegistration(client, "tls/443/blog", 30*time.Second)
	if status := world.status(client, 1, blog); status != sidecar.SocketRegistrationStatusOk {
		t.Fatalf("30 s answered %s", status)
	}
	world.net.Clock().Advance(15 * time.Second)
	if status := world.status(client, 2, blog); status != sidecar.SocketRegistrationStatusOk {
		t.Fatalf("a heartbeat before the stated expiry answered %s", status)
	}
	world.net.Clock().Advance(15 * time.Second)
	if status := world.status(client, 3, blog); status != sidecar.SocketRegistrationStatusRevoked {
		t.Fatalf("the heartbeat at the stated expiry answered %s", status)
	}
	live, err := world.store.CountLiveNames(world.ctx, world.networkId, "tls/", nil)
	if err != nil || live != 0 {
		t.Fatalf("the listing holds %d live tls/ names, %v", live, err)
	}
}

// An urnetwork-edge caller's Find of name in the network, as tlsedge sends it with its K client ids.
func (self *tlsCommunityWorld) edgeFind(name string) *sidecar.SocketFindResult {
	self.t.Helper()
	now := self.net.Clock().Now()
	token := self.net.Fakes().Authenticator.Issue(&sidecar.Principal{
		NetworkId: self.edgeNetworkId,
		ClientId:  connect.NewId(),
		Audience:  socketsservice.SocketsAudience,
		IssuedAt:  now,
		ExpiresAt: now.Add(time.Hour),
	})
	networkId := self.networkId
	edgeClientId := connect.NewId()
	result := &sidecar.SocketFindResult{}
	code := self.call(http.MethodPost, "/socket/find", token, &sidecar.SocketFindArgs{
		Name:      name,
		NetworkId: &networkId,
		ClientIds: []*connect.Id{&edgeClientId},
		Alpn:      []string{"h2"},
	}, result)
	if code != http.StatusOK {
		self.t.Fatalf("the edge's Find answered %d", code)
	}
	return result
}

// found's primary ticket, verified under the engine's keys at now; a Find that signed none fails the test.
func (self *tlsCommunityWorld) primaryTicket(found *sidecar.SocketFindResult) *protocol.SocketTicket {
	self.t.Helper()
	if found.Error != nil || found.Primary == nil {
		self.t.Fatalf("the Find answered %+v", found.Error)
	}
	ticket, err := sidecar.VerifySocketTicket(found.Primary.Ticket, self.ticketKeys.VerifyKeys(), uint64(self.net.Clock().Now().UnixMilli()))
	if err != nil {
		self.t.Fatal(err)
	}
	return ticket
}

// D-TLS-16's Find: a live registration of the host is found on membership alone, its ticket naming no grant of §8 and
// ending where the registration said its publish ends (QD-1576), and the revocation at the heartbeat that reaches its
// stated expiry ends it, so the next Find signs nothing.
func TestTlsSuiteCommunityEdgeFindsALiveName(t *testing.T) {
	world := newTlsCommunityWorld(t)
	client := world.newCertifiedClient()
	blog := world.tlsRegistration(client, "tls/443/blog", 30*time.Second)
	if status := world.status(client, 1, blog); status != sidecar.SocketRegistrationStatusOk {
		t.Fatalf("30 s answered %s", status)
	}
	ticket := world.primaryTicket(world.edgeFind("tls/443/blog"))
	if ticket.GetPolicyVersion() != 0 || len(ticket.GetGrantId()) != 0 {
		t.Fatalf("the ticket carries policy_version %d and grant %x", ticket.GetPolicyVersion(), ticket.GetGrantId())
	}
	if ticket.GetGrantExpireTimeMillis() != uint64(blog.GrantExpireMillis) {
		t.Fatalf("the ticket's grant ends at %d, not at the stated %d", ticket.GetGrantExpireTimeMillis(), blog.GrantExpireMillis)
	}
	if !bytesEqualId(ticket.GetListenerClientId(), client.clientId) {
		t.Fatal("the ticket names another listener")
	}
	// the heartbeat at the stated expiry revokes the lease, and the Find after it signs nothing
	world.net.Clock().Advance(30 * time.Second)
	if status := world.status(client, 2, blog); status != sidecar.SocketRegistrationStatusRevoked {
		t.Fatalf("the heartbeat at the stated expiry answered %s", status)
	}
	found := world.edgeFind("tls/443/blog")
	if found.Error == nil || found.Error.Code != sidecar.SocketErrorCodeNoListener || found.Primary != nil {
		t.Fatalf("after the revocation the edge's Find answered %+v", found)
	}
}

// QD-1576's ticket: the grant end a Community tls/ ticket carries is what the registration's newest call stated, so a
// call stating a later expiry, as a listener whose publish was renewed sends at once under the same listen and claim,
// moves the next ticket's end, and a sooner one moves it back.
func TestTlsSuiteCommunityTicketsCarryTheNewestStatedExpiry(t *testing.T) {
	world := newTlsCommunityWorld(t)
	client := world.newCertifiedClient()
	blog := world.tlsRegistration(client, "tls/443/blog", time.Hour)
	now := world.net.Clock().Now()
	for index, stated := range []int64{blog.GrantExpireMillis, now.Add(3 * time.Hour).UnixMilli(), now.Add(2 * time.Hour).UnixMilli()} {
		blog.GrantExpireMillis = stated
		if status := world.status(client, uint64(index+1), blog); status != sidecar.SocketRegistrationStatusOk {
			t.Fatalf("call %d answered %s", index+1, status)
		}
		ticket := world.primaryTicket(world.edgeFind("tls/443/blog"))
		if ticket.GetGrantExpireTimeMillis() != uint64(stated) || len(ticket.GetGrantId()) != 0 {
			t.Fatalf("call %d: the ticket's grant %x ends at %d, not at the stated %d", index+1, ticket.GetGrantId(), ticket.GetGrantExpireTimeMillis(), stated)
		}
	}
}

// Find's time box between heartbeats: once the expiry a lease's registration stated has come, a Find refuses the lease
// before its listener's next call and removes it, as it removes one whose grant ran out on Pro, so no ticket is signed
// for a publish its listener said has ended, and the listener's next call stating a later expiry lists it again.
func TestTlsSuiteCommunityFindRefusesALeasePastItsStatedExpiry(t *testing.T) {
	world := newTlsCommunityWorld(t)
	client := world.newCertifiedClient()
	blog := world.tlsRegistration(client, "tls/443/blog", 10*time.Second)
	if status := world.status(client, 1, blog); status != sidecar.SocketRegistrationStatusOk {
		t.Fatalf("10 s answered %s", status)
	}
	// within the lease, past what was stated
	world.net.Clock().Advance(10 * time.Second)
	found := world.edgeFind("tls/443/blog")
	if found.Error == nil || found.Error.Code != sidecar.SocketErrorCodeNoListener || found.Primary != nil {
		t.Fatalf("past the stated expiry the edge's Find answered %+v", found)
	}
	if live, err := world.store.CountLiveNames(world.ctx, world.networkId, "tls/", nil); err != nil || live != 0 {
		t.Fatalf("the listing holds %d live tls/ names, %v", live, err)
	}
	blog.GrantExpireMillis = world.net.Clock().Now().Add(time.Hour).UnixMilli()
	if status := world.status(client, 2, blog); status != sidecar.SocketRegistrationStatusOk {
		t.Fatalf("a later stated expiry after the removal answered %s", status)
	}
	if ticket := world.primaryTicket(world.edgeFind("tls/443/blog")); ticket.GetGrantExpireTimeMillis() != uint64(blog.GrantExpireMillis) {
		t.Fatalf("the ticket's grant ends at %d, not at the stated %d", ticket.GetGrantExpireTimeMillis(), blog.GrantExpireMillis)
	}
}

func TestTlsSuiteCommunityUnverifiedPublishesNothing(t *testing.T) {
	world := newTlsCommunityWorld(t)
	client := world.newCertifiedClient()
	world.setFacts(func(facts *socketsservice.TlsListenFacts) { facts.Verified = false })
	if status := world.status(client, 1, world.tlsRegistration(client, "tls/443/blog", time.Hour)); status != sidecar.SocketRegistrationStatusDenied {
		t.Fatalf("an unverified network answered %s", status)
	}
}

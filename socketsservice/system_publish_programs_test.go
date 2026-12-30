// Only an eligible member device or admitted enclave can register its fixed share listener.
package socketsservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A fixed instant. The facts are warm and no worker or timer runs.
type testProgramShareClock struct {
	sidecar.Clock
	now time.Time
}

// Time of this synthetic publication.
func (self *testProgramShareClock) Now() time.Time { return self.now }

// The unimplemented ordinary gate methods make a mistaken fallback to
// a TLS grant fail the test. Consent is supplied only for one device.
type testProgramShareView struct {
	SocketGateView
	evidence *sidecar.ProgramShareEvidence
	network  connect.Id
	device   connect.Id
}

// One synthetic log position.
func (self *testProgramShareView) Position() uint64 { return 19 }

// The evidence must be for the listener's own network and device.
func (self *testProgramShareView) programShareEvidence(network, device connect.Id, now time.Time) *sidecar.ProgramShareEvidence {
	if network != self.network || device != self.device {
		return nil
	}
	return self.evidence
}

// Just the in-memory state needed for the registration and reuse paths.
type testShareHost struct {
	gate    *testProgramShareView
	check   *SocketListenCheck
	hooks   *TlsNamespaceHooks
	facts   *TlsListenFacts
	service *SocketsService
	now     time.Time
}

// No listener, service host, provider, account or actual connection.
func newTestShareHost(t *testing.T) *testShareHost {
	t.Helper()
	now := time.Unix(1800000000, 0)
	network, device, client := connect.NewId(), connect.NewId(), connect.NewId()
	member := sidecar.NewId()
	label, err := sidecar.ProgramCommunityShareHost(member, sidecar.StorageStoreRef{Mode: sidecar.StorageModeHosted}, nil)
	if err != nil {
		t.Fatal(err)
	}
	view := &testProgramShareView{network: network, device: device, evidence: &sidecar.ProgramShareEvidence{Member: member,
		Mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE}}
	facts := &TlsListenFacts{Verified: true, Standing: sidecar.AbuseStandingStandard, Tier: tlsNamespaceTierCommunity,
		Certs: []*TlsListenCert{{SidecarId: device, NotAfter: now.Add(time.Hour), NetworkPair: true}}}
	hooks := &TlsNamespaceHooks{clock: &testProgramShareClock{now: now}, settings: DefaultTlsNamespaceSettings(),
		networkEntries: map[connect.Id]*tlsListenFactsEntry{network: {facts: facts, loadTime: now}},
		// the one read again that a missing certificate or device asks for
		source:    TlsListenFactsFunc(func(ctx context.Context, networkId connect.Id) (*TlsListenFacts, error) { return facts, nil }),
		loadCount: sidecar.NewMonitorValue[uint64](0), sidecarRereadTimes: map[tlsListenRereadKey]time.Time{}, shareClaims: newSocketClaimMemo(8)}
	check := &SocketListenCheck{NetworkId: network, SidecarId: &device, ListenerClientId: client, Namespace: sidecar.SocketNamespaceTls,
		Name: "tls/443/" + label, View: view, Registration: &sidecar.SocketRegistration{Name: "tls/443/" + label, AppMode: socketDefaultTlsAppMode}}
	// no answer here rests on this gate, whose view each check is given
	service := &SocketsService{gate: ClosedSocketGate{}, namespaces: newSocketNamespaceRegistry(), removedClients: newSocketRemovedClients(time.Hour), killSet: newSocketKillSet()}
	service.namespaces.namespaceHooks[sidecar.SocketNamespaceTls] = hooks
	return &testShareHost{gate: view, check: check, hooks: hooks, facts: facts, service: service, now: now}
}

// Repeat both grant and namespace admission, as a renewal does.
func (self *testShareHost) validate(t *testing.T, want bool) {
	t.Helper()
	check := self.check
	request := &SocketGateRequest{NetworkId: check.NetworkId, CallerNetworkId: check.NetworkId, CallerClientId: check.ListenerClientId,
		SubjectClientId: check.ListenerClientId, SidecarId: check.SidecarId, Name: check.Name}
	name := &socketParsedName{name: check.Name, namespace: check.Namespace}
	check.Listen = socketEntryListen(check.View, request, name, check.Registration, self.now)
	err := self.hooks.ValidateListen(t.Context(), check)
	if want {
		if err != nil || !check.Listen.Allowed || len(check.Listen.GrantId) != 0 || check.Listen.GrantExpireMillis != 0 ||
			check.Listen.PolicyVersion != check.View.Position() {
			t.Fatalf("share listener = %+v, %v", check.Listen, err)
		}
	} else if !errors.Is(err, ErrSocketListenRefused) {
		t.Fatalf("expected refusal, got %v", err)
	}
}

// The same lookup used for a candidate at Find and a lease at sweep. The
// lease stands at the position of the view that let it in, as a registration's.
func (self *testShareHost) judge() (socketListenerCheck, *SocketGateVerdict) {
	check := self.check
	name := &socketParsedName{name: check.Name, namespace: check.Namespace}
	listener := &SocketStoreListener{SidecarId: check.SidecarId, Registration: check.Registration,
		PolicyVersion: check.View.Position(), Candidate: &SocketCandidate{ListenerClientId: check.ListenerClientId}}
	return self.service.checkListener(check.View, check.NetworkId, name, listener, self.now)
}

// Whether the lease takes a ticket.
func (self *testShareHost) reusable() bool {
	result, verdict := self.judge()
	return result == socketListenerPassed && verdict != nil && verdict.Allowed
}

// Whether the lease is refused, and so removed: one that is only not judged
// yet stands on.
func (self *testShareHost) ended() bool {
	result, _ := self.judge()
	return result == socketListenerRefused
}

// Registration, step 3 and step 7 rely on the current member, never an
// ordinary TLS grant or a visible custom name.
func TestShareHostAdmittedForMembersDevice(t *testing.T) {
	h := newTestShareHost(t)
	h.check.Registration.CertifiedNames = []string{"other.example"}
	h.validate(t, true)
	name := &socketParsedName{name: h.check.Name, namespace: h.check.Namespace}
	grant, allowed := h.service.dialCheck(nil, h.gate, h.gate.network, name, h.now)
	if !allowed || grant != nil || !h.reusable() || len(h.check.Registration.CertifiedNames) != 0 {
		t.Fatal("wrong system-publish routing")
	}
}

// No paid endpoint capacity, live-name store or time box is required.
func TestShareHostTakesNoUnit(t *testing.T) {
	h := newTestShareHost(t)
	h.facts.TlsEndpoints = 0
	h.validate(t, true)
	if h.hooks.networkEntries[h.gate.network].nameHoldTimes != nil {
		t.Fatal("held an endpoint")
	}
}

// The current authenticated member has to own this exact label.
func TestShareHostRefusedForAnotherMembersDevice(t *testing.T) {
	h := newTestShareHost(t)
	h.gate.evidence.Member = sidecar.NewId()
	h.validate(t, false)
	if !h.ended() {
		t.Fatal("another member could reuse the page")
	}
}

// A network that keeps its own storage, one person of it, and the device
// that serves their page. Nothing here is in a log that the service reads.
type testLocalShare struct {
	*testShareHost
	member  sidecar.Id
	genesis []byte
	key     *bridge.SigningSeamKey
	device  *TlsListenShareDevice
}

// The device's own statement stands, and the facts count the device.
func newTestLocalShare(t *testing.T) *testLocalShare {
	t.Helper()
	h := newTestShareHost(t)
	genesis := sha256.Sum256([]byte("synthetic island"))
	self := &testLocalShare{testShareHost: h, member: h.gate.evidence.Member, genesis: genesis[:], key: bridge.TestSigningKey("share device")}
	self.device = &TlsListenShareDevice{SidecarId: h.gate.device, MemberId: connect.Id(self.member), IdentityPublicKey: self.key.PublicKey()}
	h.facts.ProgramShareDevices = []*TlsListenShareDevice{self.device}
	h.check.View = NewSocketCommunityView(h.gate.network, nil)
	self.host(t, self.member, self.genesis)
	self.sign(t, self.key, self.claim())
	return self
}

// Registers the host of member and genesis.
func (self *testLocalShare) host(t *testing.T, member sidecar.Id, genesis []byte) {
	t.Helper()
	ref := sidecar.StorageStoreRef{Mode: sidecar.StorageModeNetwork}
	if len(genesis) != 0 {
		ref = sidecar.StorageStoreRef{Mode: sidecar.StorageModeIsland, GenesisSha256: genesis}
	}
	label, err := sidecar.ProgramCommunityShareHost(member, ref, nil)
	if err != nil {
		t.Fatal(err)
	}
	self.check.Name, self.check.Registration.Name = "tls/443/"+label, "tls/443/"+label
}

// The person's statement of their island's host, issued now for an hour.
func (self *testLocalShare) claim() *protocol.SocketProgramShareClaim {
	return &protocol.SocketProgramShareClaim{MemberId: self.member.Bytes(), StoreGenesis: self.genesis,
		IssueTimeMillis: uint64(self.now.UnixMilli()), ExpireTimeMillis: uint64(self.now.Add(sidecar.ProgramShareClaimLifetime).UnixMilli())}
}

// Puts share under key on the registration.
func (self *testLocalShare) sign(t *testing.T, key *bridge.SigningSeamKey, share *protocol.SocketProgramShareClaim) {
	t.Helper()
	body, err := proto.Marshal(&protocol.SocketRegistrationClaim{NetworkId: self.gate.network.Bytes(), Name: self.check.Name,
		AppMode: socketDefaultTlsAppMode, ProgramShare: share})
	if err != nil {
		t.Fatal(err)
	}
	claim, err := proto.Marshal(&bridge.Signed{Body: body, Type: uint32(bridge.SignedType_SIGNED_SOCKET_REGISTRATION),
		Signature: key.Sign(sidecar.SocketRegistrationPurpose, bridge.SignedType_SIGNED_SOCKET_REGISTRATION, body)})
	if err != nil {
		t.Fatal(err)
	}
	self.check.Registration.Claim = claim
}

// Neither the registration nor the lease of an earlier one stands.
func (self *testLocalShare) refused(t *testing.T, why string) {
	t.Helper()
	self.validate(t, false)
	if !self.ended() {
		t.Fatalf("%s: a lease goes on", why)
	}
}

// The person, the host, the device and the hour together let a link to a
// program from the network's own storage answer (QD-1984), with no log here.
func TestShareHostOfOwnStorage(t *testing.T) {
	h := newTestLocalShare(t)
	h.validate(t, true)
	if !h.reusable() {
		t.Fatal("the lease does not stand")
	}
	// a network store's host is the person's alone, and says so
	h.genesis = nil
	h.host(t, h.member, nil)
	h.sign(t, h.key, h.claim())
	h.validate(t, true)
	if !h.reusable() {
		t.Fatal("the lease of a network store's host does not stand")
	}
	// the network's own facts are asked all the same
	h.facts.Verified = false
	h.refused(t, "an unverified network")
}

// No statement, or none that the device's own key signed.
func TestShareHostOfOwnStorageMissingEvidence(t *testing.T) {
	h := newTestLocalShare(t)
	h.sign(t, h.key, nil)
	h.refused(t, "no statement")
	h.sign(t, bridge.TestSigningKey("another device"), h.claim())
	h.refused(t, "another device's signature")
	h.sign(t, h.key, h.claim())
	h.check.Registration.Claim = bytes.Clone(h.check.Registration.Claim[:len(h.check.Registration.Claim)-1])
	h.refused(t, "a cut claim")
	h.sign(t, h.key, h.claim())
	h.validate(t, true)
	// api no longer counts the device: it was removed, or the person never said yes to it
	h.facts.ProgramShareDevices = nil
	h.refused(t, "a device that does not count")
	h.facts.ProgramShareDevices = []*TlsListenShareDevice{{SidecarId: connect.NewId(), MemberId: h.device.MemberId, IdentityPublicKey: h.device.IdentityPublicKey}}
	h.refused(t, "another device's row")
	h.facts.ProgramShareDevices = []*TlsListenShareDevice{h.device}
	h.validate(t, true)
}

// A statement past its hour, for longer than an hour or from too far ahead,
// and an enclave past its end.
func TestShareHostOfOwnStorageStaleEvidence(t *testing.T) {
	h := newTestLocalShare(t)
	at := func(issue time.Duration, expire time.Duration) *protocol.SocketProgramShareClaim {
		claim := h.claim()
		claim.IssueTimeMillis, claim.ExpireTimeMillis = uint64(h.now.Add(issue).UnixMilli()), uint64(h.now.Add(expire).UnixMilli())
		return claim
	}
	for _, claim := range []*protocol.SocketProgramShareClaim{at(-time.Hour, 0), at(-2*time.Hour, -time.Hour), at(-time.Minute, time.Hour),
		at(6*time.Minute, time.Hour), at(0, 0), {MemberId: h.member.Bytes(), StoreGenesis: h.genesis}} {
		h.sign(t, h.key, claim)
		h.refused(t, claim.String())
	}
	h.sign(t, h.key, at(-59*time.Minute, time.Minute))
	h.validate(t, true)
	h.device.NotAfter = h.now.Add(time.Second)
	h.validate(t, true)
	h.device.NotAfter = h.now
	h.refused(t, "an enclave past its end")
}

// One person's device can neither serve another's host nor say it is theirs.
func TestShareHostOfOwnStorageAnotherMembersEvidence(t *testing.T) {
	h := newTestLocalShare(t)
	other := sidecar.NewId()
	// their own host, stated truly by a device that isn't theirs
	h.host(t, other, h.genesis)
	claim := h.claim()
	claim.MemberId = other.Bytes()
	h.sign(t, h.key, claim)
	h.refused(t, "another person's host under their name")
	// the same host under the device's own person
	h.sign(t, h.key, h.claim())
	h.refused(t, "another person's host under the device's own")
	// a person who lost the device to another account
	h.host(t, h.member, h.genesis)
	h.device.MemberId = connect.Id(other)
	h.refused(t, "a device that is another person's now")
}

// A statement counts for its own host alone, and for the bare one.
func TestShareHostOfOwnStorageAnotherHostsEvidence(t *testing.T) {
	h := newTestLocalShare(t)
	genesis := sha256.Sum256([]byte("another island"))
	h.host(t, h.member, genesis[:])
	h.sign(t, h.key, h.claim())
	h.refused(t, "another island's host")
	h.host(t, h.member, nil)
	h.sign(t, h.key, h.claim())
	h.refused(t, "a network store's host under an island's statement")
	h.host(t, h.member, h.genesis)
	h.check.Name += ".design"
	h.check.Registration.Name = h.check.Name
	h.facts.Certs[0].ScopePairs = []string{"design"}
	h.sign(t, h.key, h.claim())
	h.refused(t, "a Team scope that no log here knows")
}

// The network moved its storage to us: the person's consent is the log's to
// say, and an island's link goes on under the same statement.
func TestShareHostSurvivesAStorageMove(t *testing.T) {
	h := newTestLocalShare(t)
	h.validate(t, true)
	h.check.View = h.gate
	h.facts.ProgramShareDevices = nil
	h.validate(t, true)
	if !h.reusable() {
		t.Fatal("the link's lease does not stand after the move")
	}
	h.gate.evidence.Mode = protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF
	h.refused(t, "sharing is off")
	h.gate.evidence.Mode = protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE
	h.validate(t, true)
	h.sign(t, h.key, nil)
	h.refused(t, "an island's host without a statement")
	h.sign(t, h.key, h.claim())
	h.gate.evidence.Member = sidecar.NewId()
	h.refused(t, "another person's device")
	h.gate.evidence = nil
	h.refused(t, "no consent in the log")
}

// A device let in since the facts were read is counted at its first try.
func TestShareHostOfOwnStorageReadsAgain(t *testing.T) {
	h := newTestLocalShare(t)
	stale := *h.facts
	stale.ProgramShareDevices = nil
	h.hooks.networkEntries[h.gate.network].facts = &stale
	h.validate(t, true)
	h.hooks.networkEntries[h.gate.network].facts = &stale
	h.validate(t, false)
}

// No admission based on network membership alone, even with a wildcard
// certificate and an otherwise valid member hash (QD-1984).
func TestShareHostRefusedWithoutProjection(t *testing.T) {
	h := newTestShareHost(t)
	h.check.View = NewSocketCommunityView(h.gate.network, nil)
	h.validate(t, false)
}

// A policy change removes the prior serving right.
func TestShareHostRefusedUnderOff(t *testing.T) {
	h := newTestShareHost(t)
	h.validate(t, true)
	h.gate.evidence.Mode = protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF
	h.validate(t, false)
	if !h.ended() {
		t.Fatal("reused a share under off")
	}
}

// Network verification, standing and the serving certificate are live.
func TestShareHostRefusedUnverified(t *testing.T) {
	h := newTestShareHost(t)
	h.facts.Verified = false
	h.validate(t, false)
	if !h.ended() {
		t.Fatal("reused an unverified network")
	}
	h.facts.Verified = true
	h.facts.Standing = sidecar.AbuseStandingSuspended
	h.validate(t, false)
	h.facts.Standing = sidecar.AbuseStandingStandard
	h.facts.Certs[0].NotAfter = h.now
	h.validate(t, false)
	if !h.ended() {
		t.Fatal("reused an expired pair")
	}
}

// A different port, malformed hash or raw application has no ordinary
// publish route available to it.
func TestShareHostRefusedOnOtherPorts(t *testing.T) {
	h := newTestShareHost(t)
	name := h.check.Name
	for _, other := range []string{"tls/8443/" + name[len("tls/443/"):], "tls/443/programs-short"} {
		h.check.Name, h.check.Registration.Name = other, other
		h.validate(t, false)
	}
	h.check.Name, h.check.Registration.Name = name, name
	h.check.Registration.AppMode = socketRawTlsAppMode
	h.validate(t, false)
}

// An allow carrying an ordinary TLS grant cannot register this label.
func TestOrdinaryPublishOfProgramsHostRefused(t *testing.T) {
	h := newTestShareHost(t)
	h.check.Listen = &SocketGateVerdict{Allowed: true, PolicyVersion: h.gate.Position(), GrantId: []byte{1}}
	if !errors.Is(h.hooks.ValidateListen(t.Context(), h.check), ErrSocketListenRefused) {
		t.Fatal("accepted an ordinary publish")
	}
}

// A scoped member needs that scope's pair and cannot take a bare host.
func TestScopedShareHost(t *testing.T) {
	h := newTestShareHost(t)
	h.gate.evidence.Scoped = true
	h.gate.evidence.Mode = protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM
	h.gate.evidence.Scope = sidecar.AclScope{MemberId: h.gate.evidence.Member, Label: "design"}
	h.validate(t, false)
	h.check.Name += ".design"
	h.check.Registration.Name = h.check.Name
	h.validate(t, false)
	h.facts.Certs[0].ScopePairs = []string{"design"}
	h.validate(t, true)
	if !h.reusable() {
		t.Fatal("refused the scope's pair")
	}
	h.gate.evidence.Scope.MemberId = sidecar.NewId()
	h.validate(t, false)
}

// A lease loses its right to serve as soon as membership evidence is gone.
func TestShareHostSweptOnConsentLoss(t *testing.T) {
	h := newTestShareHost(t)
	h.validate(t, true)
	if !h.reusable() {
		t.Fatal("not active before the change")
	}
	h.gate.evidence = nil
	if !h.ended() {
		t.Fatal("a revoked listener survived its sweep")
	}
	h.validate(t, false)
}

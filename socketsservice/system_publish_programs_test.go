// Only an eligible member device or admitted enclave can register its fixed share listener.
package socketsservice

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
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
		networkEntries: map[connect.Id]*tlsListenFactsEntry{network: {facts: facts, loadTime: now}}}
	check := &SocketListenCheck{NetworkId: network, SidecarId: &device, ListenerClientId: client, Namespace: sidecar.SocketNamespaceTls,
		Name: "tls/443/" + label, View: view, Registration: &sidecar.SocketRegistration{Name: "tls/443/" + label, AppMode: socketDefaultTlsAppMode}}
	service := &SocketsService{namespaces: newSocketNamespaceRegistry(), removedClients: newSocketRemovedClients(time.Hour), killSet: newSocketKillSet()}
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
			check.Listen.PolicyVersion != self.gate.Position() {
			t.Fatalf("share listener = %+v, %v", check.Listen, err)
		}
	} else if !errors.Is(err, ErrSocketListenRefused) {
		t.Fatalf("expected refusal, got %v", err)
	}
}

// The same lookup used for a candidate at Find and a lease at sweep.
func (self *testShareHost) reusable() bool {
	check := self.check
	name := &socketParsedName{name: check.Name, namespace: check.Namespace}
	listener := &SocketStoreListener{SidecarId: check.SidecarId, Registration: check.Registration,
		PolicyVersion: self.gate.Position(), Candidate: &SocketCandidate{ListenerClientId: check.ListenerClientId}}
	result, verdict := self.service.checkListener(check.View, check.NetworkId, name, listener, self.now)
	return result == socketListenerPassed && verdict != nil && verdict.Allowed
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
	if h.reusable() {
		t.Fatal("another member could reuse the page")
	}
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
	if h.reusable() {
		t.Fatal("reused a share under off")
	}
}

// Network verification, standing and the serving certificate are live.
func TestShareHostRefusedUnverified(t *testing.T) {
	h := newTestShareHost(t)
	h.facts.Verified = false
	h.validate(t, false)
	if h.reusable() {
		t.Fatal("reused an unverified network")
	}
	h.facts.Verified = true
	h.facts.Standing = sidecar.AbuseStandingSuspended
	h.validate(t, false)
	h.facts.Standing = sidecar.AbuseStandingStandard
	h.facts.Certs[0].NotAfter = h.now
	h.validate(t, false)
	if h.reusable() {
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
	if h.reusable() {
		t.Fatal("a revoked listener survived its sweep")
	}
	h.validate(t, false)
}

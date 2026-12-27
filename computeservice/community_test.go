package computeservice

// The broker on Community (D-CACL-9; owner decision 816; storage-compute-broker): a network the gate cache holds as a
// local store has no projection, so the real state answers a token naming a sidecar as the network's client, counting
// to the owner ComputeNetworkOwners reads, with no role, tag or consent and no feature; the direct and search
// admissions apply §16.5's defaults there whatever a projection would say, holding against the owner, untagged and
// under no policy budget; a budget raise is refused approval_refused, community (QD-1544); and ComputeOwnerCache keeps
// the owners in memory, read off the request's path. Pro keeps its projection throughout.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// How long a step that waits on another goroutine may take before the test fails.
const testCommunityStepTimeout = 30 * time.Second

// The gate cache as a test sets it: loaded states by network, and the networks it holds as local stores.
type testCommunityGate struct {
	stateLock sync.Mutex
	snapshots map[sidecar.Id]*sidecar.AclGateSnapshot
	local     map[sidecar.Id]bool
	changed   []sidecar.Id
}

func newTestCommunityGate() *testCommunityGate {
	return &testCommunityGate{snapshots: map[sidecar.Id]*sidecar.AclGateSnapshot{}, local: map[sidecar.Id]bool{}}
}

// Builds networkId's state from view and installs it, as a Pro network's loaded projection.
func (self *testCommunityGate) install(t testing.TB, networkId sidecar.Id, view *sidecartest.FakeAclView) {
	t.Helper()
	acl, err := sidecar.NewAclState(&protocol.AclRows{}, view)
	if err != nil {
		t.Fatal(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.snapshots[networkId] = &sidecar.AclGateSnapshot{Pin: view.Pin(), Config: &sidecar.ConfigState{}, Acl: acl}
}

// Holds networkId as a local store, as the cache does once its source answers ErrAclGateLocalStore.
func (self *testCommunityGate) markLocal(networkId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.local[networkId] = true
}

func (self *testCommunityGate) State(networkId sidecar.Id) (*sidecar.AclGateSnapshot, sidecar.AclGateStatus) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.local[networkId] {
		return nil, sidecar.AclGateLocalStore
	}
	if snapshot := self.snapshots[networkId]; snapshot != nil {
		return snapshot, sidecar.AclGateLoaded
	}
	return nil, sidecar.AclGateUnknown
}

func (self *testCommunityGate) Changed(networkId sidecar.Id) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.changed = append(self.changed, networkId)
}

// How many times a load of networkId was asked for.
func (self *testCommunityGate) changedCount(networkId sidecar.Id) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	count := 0
	for _, changed := range self.changed {
		if changed == networkId {
			count += 1
		}
	}
	return count
}

// Owners as a test sets them, by network, with the answer each gives.
type testCommunityOwners struct {
	stateLock sync.Mutex
	owners    map[sidecar.Id]sidecar.Id
	answers   map[sidecar.Id]ComputeAuthAnswer
}

func newTestCommunityOwners() *testCommunityOwners {
	return &testCommunityOwners{owners: map[sidecar.Id]sidecar.Id{}, answers: map[sidecar.Id]ComputeAuthAnswer{}}
}

func (self *testCommunityOwners) set(networkId sidecar.Id, ownerId sidecar.Id, answer ComputeAuthAnswer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.owners[networkId] = ownerId
	self.answers[networkId] = answer
}

func (self *testCommunityOwners) Owner(networkId sidecar.Id) (sidecar.Id, ComputeAuthAnswer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	answer, ok := self.answers[networkId]
	if !ok {
		return sidecar.Id{}, ComputeAuthUnknown
	}
	return self.owners[networkId], answer
}

// A Community token: the sidecar's client of networkId, naming no member, as the exchange issues one with proj_v 0.
func testCommunityPrincipal(networkId sidecar.Id, clientId sidecar.Id, sidecarId sidecar.Id) *sidecar.Principal {
	connectSidecarId := connect.Id(sidecarId)
	return &sidecar.Principal{
		NetworkId: connect.Id(networkId),
		ClientId:  connect.Id(clientId),
		SidecarId: &connectSidecarId,
		Audience:  ComputeAudience,
	}
}

// A refusal's code and reason as the device's client reads them, or a failed test.
func requireCommunityRefusal(t testing.TB, recorder *httptest.ResponseRecorder, status int, code ComputeRefusalCode, reason string) {
	t.Helper()
	body := &computeRefusalBody{}
	if recorder.Code != status || json.Unmarshal(recorder.Body.Bytes(), body) != nil || body.Code != code || body.Reason != reason {
		t.Fatalf("answered %d %q, want %d %s %s", recorder.Code, recorder.Body.String(), status, code, reason)
	}
}

// A local network's token naming a sidecar is a Community caller counting to the owner, with nothing of a projection
// and no load asked for; no owner read, an owner unread, none, or a zero owner refuse as the owners answer; the
// features are none; and a Pro network beside it keeps its projection's caller.
func TestComputeAuthStateCommunityCallerCountsToTheOwner(t *testing.T) {
	community := testComputeId("network-c")
	pro := testComputeId("network-p")
	cold := testComputeId("network-cold")
	ownerId := testComputeId("owner-c")
	clientId := testComputeId("client-c")
	sidecarId := testComputeId("sidecar-c")
	gate := newTestCommunityGate()
	gate.markLocal(community)
	view := sidecartest.NewFakeAclView()
	memberId := view.AddMember(bridge.MemberRole_MEMBER_ROLE_OWNER)
	device := view.AddDevice(memberId)
	gate.install(t, pro, view)
	owners := newTestCommunityOwners()
	owners.set(community, ownerId, ComputeAuthAllowed)
	revocations := &testComputeRevocations{}
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	check := func(ctx context.Context, networkId sidecar.Id, communityOwner *sidecar.Id) ComputeAuthAnswer {
		return ComputeAuthAllowed
	}
	state := NewComputeAuthStateWithOwners(gate, revocations, owners, check, clock)

	principal := testCommunityPrincipal(community, clientId, sidecarId)
	caller, answer := state.Caller(principal)
	if answer != ComputeAuthAllowed || caller == nil || !caller.Community || caller.NetworkId != community || caller.ClientId != clientId ||
		caller.SidecarId != sidecarId || caller.MemberId != ownerId || caller.Principal != principal || caller.Snapshot != nil ||
		caller.Tagged() || caller.Role != bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED || caller.Consented || caller.ReadOnly ||
		caller.Ephemeral || caller.DelegationAdmitted || caller.EnclaveIncarnation {
		t.Fatalf("the Community caller is %+v (%v)", caller, answer)
	}
	if features, answer := state.Features(community); features != 0 || answer != ComputeAuthAllowed {
		t.Fatalf("a Community network's features: %v (%v)", features, answer)
	}
	if gate.changedCount(community) != 0 {
		t.Fatal("a local network asked the cache for a load")
	}
	// rev/ still judges the token
	if err := state.CheckRevocation(context.Background(), principal); err != nil || revocations.count != 1 {
		t.Fatalf("rev/ for a Community token: %v, %d reads", err, revocations.count)
	}

	noSidecar := testCommunityPrincipal(community, clientId, sidecarId)
	noSidecar.SidecarId = nil
	if caller, answer := state.Caller(noSidecar); caller != nil || answer != ComputeAuthDenied {
		t.Fatalf("a Community token naming no sidecar: %+v (%v)", caller, answer)
	}
	for _, c := range []struct {
		name    string
		ownerId sidecar.Id
		answer  ComputeAuthAnswer
		want    ComputeAuthAnswer
	}{
		{name: "an owner not read yet", ownerId: ownerId, answer: ComputeAuthUnknown, want: ComputeAuthUnknown},
		{name: "a network naming no owner", answer: ComputeAuthDenied, want: ComputeAuthDenied},
		{name: "an allow naming no one", answer: ComputeAuthAllowed, want: ComputeAuthUnknown},
	} {
		owners.set(community, c.ownerId, c.answer)
		if caller, answer := state.Caller(principal); caller != nil || answer != c.want {
			t.Errorf("%s: %+v (%v)", c.name, caller, answer)
		}
	}
	if caller, answer := NewComputeAuthState(gate, revocations, clock).Caller(principal); caller != nil || answer != ComputeAuthUnknown {
		t.Errorf("a state that reads no owner: %+v (%v)", caller, answer)
	}

	// Pro beside it: the projection's caller, its member and role, and no Community mark
	caller, answer = state.Caller(testComputePrincipal(pro, device))
	if answer != ComputeAuthAllowed || caller.Community || caller.MemberId != memberId || caller.Role != bridge.MemberRole_MEMBER_ROLE_OWNER ||
		caller.Snapshot == nil {
		t.Fatalf("the Pro caller is %+v (%v)", caller, answer)
	}
	// a network the cache does not hold yet is loaded, and nothing is allowed meanwhile
	if caller, answer := state.Caller(testCommunityPrincipal(cold, clientId, sidecarId)); caller != nil || answer != ComputeAuthUnknown || gate.changedCount(cold) != 1 {
		t.Fatalf("a network not loaded: %+v (%v), %d loads", caller, answer, gate.changedCount(cold))
	}
	if _, answer := state.Features(cold); answer != ComputeAuthUnknown {
		t.Fatalf("a network not loaded's features: %v", answer)
	}
}

// The guard on the real state serves a Community caller: a token with no member reaches the handler as the network's
// client counting to the owner, an owner not read yet answers 503 and a network naming none 403, and the handler
// never runs for either.
func TestComputeGuardServesCommunityCallersOnTheRealState(t *testing.T) {
	counting := &countingComputeHandler{}
	fixture := newComputeFixture(t, &computeFixtureOptions{handlers: countingComputeHandlers(counting)})
	gate := newTestCommunityGate()
	gate.markLocal(fixture.networkId)
	owners := newTestCommunityOwners()
	ownerId := testComputeId("owner-a")
	communityAnswer := ComputeAuthAllowed
	check := func(ctx context.Context, networkId sidecar.Id, communityOwner *sidecar.Id) ComputeAuthAnswer {
		if networkId != fixture.networkId || communityOwner == nil || *communityOwner != ownerId {
			t.Errorf("checked network %v and owner %v", networkId, communityOwner)
		}
		return communityAnswer
	}
	engine, err := NewComputeEngine(fixture.ctx, fixture.host, nil, &ComputeEngineDeps{
		AuthState:    NewComputeAuthStateWithOwners(gate, &testComputeRevocations{}, owners, check, fixture.clock),
		testHandlers: countingComputeHandlers(counting),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Close)
	fixture.engine = engine
	principal := testCommunityPrincipal(fixture.networkId, fixture.clientId, fixture.sidecarId)
	principal.IssuedAt = fixture.clock.Now()
	principal.ExpiresAt = fixture.clock.Now().Add(15 * time.Minute)
	token := fixture.authenticator.Issue(principal)

	requireComputeRefusal(t, fixture.serve(http.MethodGet, "/v1/catalog", token, "", nil), http.StatusServiceUnavailable, ComputeRefusalUnavailable)
	owners.set(fixture.networkId, sidecar.Id{}, ComputeAuthDenied)
	requireComputeRefusal(t, fixture.serve(http.MethodGet, "/v1/catalog", token, "", nil), http.StatusForbidden, ComputeRefusalScope)
	if counting.count() != 0 {
		t.Fatalf("the handler ran %d times without an owner", counting.count())
	}
	owners.set(fixture.networkId, ownerId, ComputeAuthAllowed)
	if recorder := fixture.serve(http.MethodGet, "/v1/catalog", token, "", nil); recorder.Code != http.StatusOK {
		t.Fatalf("the Community caller: %d %s", recorder.Code, recorder.Body.String())
	}
	communityAnswer = ComputeAuthUnknown
	requireComputeRefusal(t, fixture.serve(http.MethodGet, "/v1/catalog", token, "", nil), http.StatusServiceUnavailable, ComputeRefusalUnavailable)
	if gate.changedCount(fixture.networkId) != 1 {
		t.Fatal("an unconfirmed local result did not ask for a reload")
	}
	communityAnswer = ComputeAuthDenied
	requireComputeRefusal(t, fixture.serve(http.MethodGet, "/v1/catalog", token, "", nil), http.StatusForbidden, ComputeRefusalScope)
	counting.stateLock.Lock()
	requests := append([]*ComputeRequest{}, counting.requests...)
	counting.stateLock.Unlock()
	if len(requests) != 1 {
		t.Fatalf("the handler ran %d times", len(requests))
	}
	if caller := requests[0].Caller; caller == nil || !caller.Community || caller.MemberId != ownerId || caller.SidecarId != fixture.sidecarId ||
		caller.Snapshot != nil {
		t.Fatalf("the handler's caller is %+v", caller)
	}
}

// A direct call of a Community caller passes the floor and providers a projection would refuse, §16.5's defaults
// standing instead, and its hold counts to the owner, untagged, under no policy budget; the Pro caller on the same rows
// is refused at the floor, holding nothing.
func TestAuthorizeCommunityCallerTakesTheDefaults(t *testing.T) {
	world := newTestDirectWorld(t, func(world *testDirectWorld) {
		world.rows = &protocol.AclComputeRows{
			AssuranceFloor: protocol.ComputeAssurance_COMPUTE_ASSURANCE_A2,
			Providers:      []string{"chutes"},
			Budgets:        []*protocol.AclComputeBudgetRow{{}},
		}
	})
	requireDirectRefusal(t, world.authorize(world.request(testComputeId("request-pro"), "{}")), ComputeRefusalModelRefused, string(sidecar.ComputeModelRuleFloor))
	if holds, _, _ := world.ledger.state(); len(holds) != 0 {
		t.Fatal("the refused Pro call held")
	}

	ownerId := testComputeId("owner-a")
	world.fixture.authState.admit(&ComputeCaller{
		NetworkId: world.fixture.networkId,
		ClientId:  world.fixture.clientId,
		SidecarId: world.fixture.sidecarId,
		MemberId:  ownerId,
		Community: true,
	})
	world.fixture.clock.Advance(time.Millisecond)
	request := world.request(testComputeId("request-community"), `{"model":"glm-5.2"}`)
	answer := world.answer(world.authorize(request))
	world.requireSigned(request, answer)
	holds, _, openCount := world.ledger.state()
	if len(holds) != 1 || openCount != 1 {
		t.Fatalf("%d holds, %d open", len(holds), openCount)
	}
	hold := holds[0]
	if hold.MemberId == nil || *hold.MemberId != ownerId || hold.Tagged || len(hold.PolicyBudgets) != 0 ||
		hold.NetworkId != world.fixture.networkId || hold.SidecarId != world.fixture.sidecarId {
		t.Fatalf("the Community hold %+v", hold)
	}
}

// A search ledger that keeps each hold's request.
type testCommunitySearchLedger struct {
	*fakeComputeSearchLedger
	holdsLock sync.Mutex
	holds     []*ComputeSearchHoldRequest
}

func (self *testCommunitySearchLedger) Hold(ctx context.Context, request *ComputeSearchHoldRequest) (*ComputeSearchHoldAnswer, error) {
	func() {
		self.holdsLock.Lock()
		defer self.holdsLock.Unlock()
		copied := *request
		self.holds = append(self.holds, &copied)
	}()
	return self.fakeComputeSearchLedger.Hold(ctx, request)
}

// The holds asked for, in order.
func (self *testCommunitySearchLedger) holdList() []*ComputeSearchHoldRequest {
	self.holdsLock.Lock()
	defer self.holdsLock.Unlock()
	return append([]*ComputeSearchHoldRequest{}, self.holds...)
}

// A Community caller's search is admitted where its projection's compute block and query rule would refuse it, with
// no day cap of a policy's (DefaultDayMaxCount stands) and no policy budget, holding against the owner, untagged; the
// clause, BAL's record and no policy, still refuses it; and the Pro caller on the same state is refused search_off.
func TestSearchAdmitCommunityCallerTakesTheDefaults(t *testing.T) {
	fixture := newComputeSearchFixture(t, nil)
	ledger := &testCommunitySearchLedger{fakeComputeSearchLedger: fixture.ledger}
	settings := DefaultComputeEngineSettings()
	settings.Search.ReportPollInterval = 0
	refusing := &fakeComputeSearchAcl{rows: &protocol.AclComputeRows{SearchEnabled: false, SearchDayMax: 3, Budgets: []*protocol.AclComputeBudgetRow{{}}}}
	broker := newComputeFixture(t, &computeFixtureOptions{
		handlers:     map[string]ComputeHandler{ComputeRouteSearchAdmission: computeSearchAdmissionHandler, ComputeRouteSearchAuthorize: computeSearchAuthorizeHandler},
		settings:     settings,
		catalogStore: fixture.catalog,
		sharedWith:   fixture.computeFixture,
		editDeps: func(deps *ComputeEngineDeps) {
			deps.Policy = func() *sidecar.ComputePolicy {
				fixture.stateLock.Lock()
				defer fixture.stateLock.Unlock()
				return fixture.policy
			}
			deps.SearchSigner = fixture.signer
			deps.SearchLedger = ledger
			deps.AdmissionsPersistence = func(ctx context.Context) (*ComputeRedisPersistence, error) { return &ComputeRedisPersistence{}, nil }
			deps.testSearch.acl = func(caller *ComputeCaller) computeSearchAcl {
				copied := *refusing
				return &copied
			}
		},
	})
	serve := func(label string) *httptest.ResponseRecorder {
		body := fixture.request(testSearchRequestId(label), 1)
		return broker.serve(http.MethodPost, "/v1/search/authorize", broker.token(), string(mustMarshal(t, body)), nil)
	}
	check := func() *httptest.ResponseRecorder {
		return broker.serve(http.MethodGet, "/v1/search/admission", broker.token(), "", nil)
	}
	requireComputeSearchRefusal(t, serve("pro"), ComputeRefusalSearchOff, ComputeSearchOffReasonPolicy)
	requireComputeSearchRefusal(t, check(), ComputeRefusalSearchOff, ComputeSearchOffReasonPolicy)

	ownerId := testComputeId("owner-a")
	community := &ComputeCaller{
		NetworkId: fixture.networkId,
		ClientId:  fixture.clientId,
		SidecarId: fixture.sidecarId,
		MemberId:  ownerId,
		Community: true,
	}
	fixture.authState.admit(community)
	dayMax, refusal := broker.engine.SearchAdmission().checkCaller(fixture.ctx, community, []string{sidecar.WebSearchEngineParallel}, fixture.clock.Now())
	if dayMax != 0 || refusal != nil {
		t.Fatalf("the Community caller's state: day max %d, %+v", dayMax, refusal)
	}
	if recorder := check(); recorder.Code != http.StatusOK {
		t.Fatalf("the Community caller's question before a search: %d %s", recorder.Code, recorder.Body.String())
	}
	if recorder := serve("community"); recorder.Code != http.StatusOK {
		t.Fatalf("the Community search: %d %s", recorder.Code, recorder.Body.String())
	}
	holds := ledger.holdList()
	if len(holds) != 1 {
		t.Fatalf("%d holds", len(holds))
	}
	if hold := holds[0]; hold.MemberId == nil || *hold.MemberId != ownerId || hold.Tagged || len(hold.PolicyBudgets) != 0 ||
		hold.SidecarId != fixture.sidecarId || hold.NetworkId != fixture.networkId {
		t.Fatalf("the Community hold %+v", hold)
	}

	fixture.ledger.setClause(fixture.networkId, false)
	requireComputeSearchRefusal(t, serve("community without the clause"), ComputeRefusalSearchOff, ComputeSearchOffReasonClause)
	requireComputeSearchRefusal(t, check(), ComputeRefusalSearchOff, ComputeSearchOffReasonClause)
	if len(ledger.holdList()) != 1 {
		t.Fatal("a refused Community search held")
	}
}

// An approval gate that admits every kind, as a test's may.
type testCommunityAdmittingGate struct{}

func (testCommunityAdmittingGate) Admit(request *ComputeRequest, kind ComputeApprovalKind) *ComputeRefusal {
	return nil
}

// A Community caller's budget raise is refused 403 approval_refused, community, at the gate before its handler runs
// (QD-1544), and by the handler itself behind a gate that admits it, before it reads a body; the Pro caller with no
// verified state still answers 503.
func TestComputeCommunityRaiseRefused(t *testing.T) {
	reached := 0
	fixture := newComputeFixture(t, &computeFixtureOptions{handlers: map[string]ComputeHandler{
		ComputeRouteBudgetRaise: func(request *ComputeRequest) {
			reached += 1
			request.Reply(nil)
		},
	}})
	// Keep the Pro caller admitted while its verified snapshot is unavailable.
	testComputePlacement(t, fixture, nil, false)
	headers := map[string]string{ComputeIdempotencyKeyHeader: "effect-key-1"}
	requireComputeRefusal(t, fixture.serve(http.MethodPost, "/v1/budget/raise", fixture.token(), "", headers), http.StatusServiceUnavailable, ComputeRefusalUnavailable)
	community := &ComputeCaller{
		NetworkId: fixture.networkId,
		ClientId:  fixture.clientId,
		SidecarId: fixture.sidecarId,
		MemberId:  testComputeId("owner-a"),
		Community: true,
	}
	fixture.authState.admit(community)
	requireCommunityRefusal(t, fixture.serve(http.MethodPost, "/v1/budget/raise", fixture.token(), "", headers),
		http.StatusForbidden, ComputeRefusalApprovalRefused, computeBudgetRaiseReasonCommunity)
	if reached != 0 {
		t.Fatalf("the handler ran %d times for a Community raise", reached)
	}

	admitting := newComputeFixture(t, &computeFixtureOptions{
		handlers:     map[string]ComputeHandler{ComputeRouteBudgetRaise: computeBudgetRaiseHandler},
		approvalGate: testCommunityAdmittingGate{},
	})
	community.NetworkId, community.ClientId, community.SidecarId = admitting.networkId, admitting.clientId, admitting.sidecarId
	admitting.authState.admit(community)
	requireCommunityRefusal(t, admitting.serve(http.MethodPost, "/v1/budget/raise", admitting.token(), "not a body", headers),
		http.StatusForbidden, ComputeRefusalApprovalRefused, computeBudgetRaiseReasonCommunity)
}

func TestComputeGuardRefusesWarmHostedAfterCommunityDowngrade(t *testing.T) {
	gate := newTestCommunityGate()
	owners := newTestCommunityOwners()
	lapsed := false
	check := func(ctx context.Context, networkId sidecar.Id, communityOwner *sidecar.Id) ComputeAuthAnswer {
		if lapsed != (communityOwner != nil) {
			return ComputeAuthUnknown
		}
		if lapsed {
			// A lapsed Team has no personal owner even if an earlier payer is still cached.
			return ComputeAuthDenied
		}
		return ComputeAuthAllowed
	}
	var payers []sidecar.Id
	handler := func(request *ComputeRequest) {
		payers = append(payers, request.Caller.MemberId)
		request.Reply(nil)
	}
	fixture := newComputeFixture(t, &computeFixtureOptions{
		handlers: map[string]ComputeHandler{
			ComputeRouteBudgetRaise: handler, ComputeRouteInferAuthorize: handler,
		},
		approvalGate: testCommunityAdmittingGate{},
		editDeps: func(deps *ComputeEngineDeps) {
			deps.AuthState = NewComputeAuthStateWithOwners(gate, &testComputeRevocations{}, owners, check, nil)
		},
	})
	view := sidecartest.NewFakeAclView()
	teamMember := view.AddMember(bridge.MemberRole_MEMBER_ROLE_MEMBER)
	device := view.AddDevice(teamMember)
	gate.install(t, fixture.networkId, view)
	owners.set(fixture.networkId, teamMember, ComputeAuthAllowed)
	principal := testCommunityPrincipal(fixture.networkId, fixture.clientId, device)
	principal.IssuedAt = fixture.clock.Now()
	principal.ExpiresAt = fixture.clock.Now().Add(15 * time.Minute)
	token := fixture.authenticator.Issue(principal)
	headers := map[string]string{ComputeIdempotencyKeyHeader: "effect-key-1"}
	paths := []string{"/v1/budget/raise", "/v1/infer/authorize"}
	for _, path := range paths {
		if result := fixture.serve(http.MethodPost, path, token, "", headers); result.Code != http.StatusOK {
			t.Fatalf("hosted %s returned %d %s", path, result.Code, result.Body.String())
		}
	}
	lapsed = true
	for _, path := range paths {
		requireComputeRefusal(t, fixture.serve(http.MethodPost, path, token, "", headers), http.StatusServiceUnavailable, ComputeRefusalUnavailable)
	}
	if gate.changedCount(fixture.networkId) != len(paths) {
		t.Fatal("the stale hosted result did not ask for a reload")
	}
	gate.markLocal(fixture.networkId)
	requireComputeRefusal(t, fixture.serve(http.MethodPost, paths[1], token, "", headers), http.StatusForbidden, ComputeRefusalScope)
	if len(payers) != len(paths) || payers[0] != teamMember || payers[1] != teamMember {
		t.Fatalf("the callers reaching handlers counted to %v", payers)
	}
}

// Owners' reads as a test releases them: each read says it began, then waits for its network's answer or for its
// context's end.
type testOwnerLoads struct {
	stateLock sync.Mutex
	answers   map[sidecar.Id]chan testOwnerAnswer
	started   chan sidecar.Id
	loaded    chan testOwnerLoaded
}

// One read's answer.
type testOwnerAnswer struct {
	ownerId sidecar.Id
	err     error
}

// What OnLoad said of one read.
type testOwnerLoaded struct {
	networkId sidecar.Id
	err       error
}

func newTestOwnerLoads() *testOwnerLoads {
	return &testOwnerLoads{
		answers: map[sidecar.Id]chan testOwnerAnswer{},
		started: make(chan sidecar.Id, 16),
		loaded:  make(chan testOwnerLoaded, 16),
	}
}

// networkId's answers, made on first use.
func (self *testOwnerLoads) answerChannel(networkId sidecar.Id) chan testOwnerAnswer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	answers := self.answers[networkId]
	if answers == nil {
		answers = make(chan testOwnerAnswer, 4)
		self.answers[networkId] = answers
	}
	return answers
}

func (self *testOwnerLoads) load(ctx context.Context, networkId sidecar.Id) (sidecar.Id, error) {
	self.started <- networkId
	select {
	case answer := <-self.answerChannel(networkId):
		return answer.ownerId, answer.err
	case <-ctx.Done():
		return sidecar.Id{}, ctx.Err()
	}
}

func (self *testOwnerLoads) onLoad(networkId sidecar.Id, err error) {
	self.loaded <- testOwnerLoaded{networkId: networkId, err: err}
}

// Waits for a read of networkId to begin, failing the test on another network's or none.
func (self *testOwnerLoads) awaitStart(t testing.TB, networkId sidecar.Id) {
	t.Helper()
	select {
	case started := <-self.started:
		if started != networkId {
			t.Fatalf("a read of another network began: %v", started)
		}
	case <-time.After(testCommunityStepTimeout):
		t.Fatal("the owner's read never began")
	}
}

// Answers networkId's running read and waits for its OnLoad, failing the test on another network's or none.
func (self *testOwnerLoads) release(t testing.TB, networkId sidecar.Id, answer testOwnerAnswer) testOwnerLoaded {
	t.Helper()
	self.answerChannel(networkId) <- answer
	select {
	case loaded := <-self.loaded:
		if loaded.networkId != networkId {
			t.Fatalf("a read of another network landed: %v", loaded.networkId)
		}
		return loaded
	case <-time.After(testCommunityStepTimeout):
		t.Fatal("the owner's read never landed")
	}
	return testOwnerLoaded{}
}

// Fails unless the cache holds networkId with no read of it running: what Owner decides before it returns.
func requireOwnerIdle(t testing.TB, cache *ComputeOwnerCache, networkId sidecar.Id) {
	t.Helper()
	cache.stateLock.Lock()
	defer cache.stateLock.Unlock()
	element := cache.networkElements[networkId]
	if element == nil {
		t.Fatalf("the cache does not hold %v", networkId)
	}
	if element.Value.(*computeOwnerEntry).loading {
		t.Fatalf("a read of %v is running", networkId)
	}
}

// The cache answers an owner from memory once its read lands, Unknown until then, one read at a time; past
// RefreshInterval it reads again while the held owner answers, keeps that owner through a failed read and answers
// Denied for none, a zero owner included, each until FailureBackoff passes; a first read that fails answers Unknown.
func TestComputeOwnerCacheCommunityOwnersFromMemory(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	loads := newTestOwnerLoads()
	settings := DefaultComputeOwnerSettings()
	settings.OnLoad = loads.onLoad
	cache := NewComputeOwnerCache(context.Background(), loads.load, clock, settings)
	t.Cleanup(cache.Close)
	networkId := testComputeId("network-a")
	ownerId := testComputeId("owner-a")

	for range 3 {
		if owner, answer := cache.Owner(networkId); owner != (sidecar.Id{}) || answer != ComputeAuthUnknown {
			t.Fatalf("an owner before its read: %v (%v)", owner, answer)
		}
	}
	loads.awaitStart(t, networkId)
	if loaded := loads.release(t, networkId, testOwnerAnswer{ownerId: ownerId}); loaded.err != nil {
		t.Fatal(loaded.err)
	}
	if len(loads.started) != 0 {
		t.Fatal("three asks began more than one read")
	}
	if owner, answer := cache.Owner(networkId); owner != ownerId || answer != ComputeAuthAllowed {
		t.Fatalf("the owner read: %v (%v)", owner, answer)
	}
	clock.Advance(settings.RefreshInterval - time.Second)
	if owner, answer := cache.Owner(networkId); owner != ownerId || answer != ComputeAuthAllowed {
		t.Fatalf("within the refresh: %v (%v)", owner, answer)
	}
	requireOwnerIdle(t, cache, networkId)

	// past it, a read again, the held owner answering through it and through its failure
	clock.Advance(time.Second)
	if owner, answer := cache.Owner(networkId); owner != ownerId || answer != ComputeAuthAllowed {
		t.Fatalf("at the refresh: %v (%v)", owner, answer)
	}
	loads.awaitStart(t, networkId)
	failed := errors.New("the rows did not answer")
	if loaded := loads.release(t, networkId, testOwnerAnswer{err: failed}); !errors.Is(loaded.err, failed) {
		t.Fatalf("OnLoad said %v", loaded.err)
	}
	if owner, answer := cache.Owner(networkId); owner != ownerId || answer != ComputeAuthAllowed {
		t.Fatalf("after a failed read: %v (%v)", owner, answer)
	}
	requireOwnerIdle(t, cache, networkId)
	clock.Advance(settings.FailureBackoff)
	cache.Owner(networkId)
	loads.awaitStart(t, networkId)
	if loaded := loads.release(t, networkId, testOwnerAnswer{err: ErrComputeNetworkOwnerNone}); !errors.Is(loaded.err, ErrComputeNetworkOwnerNone) {
		t.Fatalf("OnLoad said %v", loaded.err)
	}
	if owner, answer := cache.Owner(networkId); owner != (sidecar.Id{}) || answer != ComputeAuthDenied {
		t.Fatalf("a network naming no owner: %v (%v)", owner, answer)
	}
	requireOwnerIdle(t, cache, networkId)
	clock.Advance(settings.FailureBackoff)
	cache.Owner(networkId)
	loads.awaitStart(t, networkId)
	if loaded := loads.release(t, networkId, testOwnerAnswer{}); !errors.Is(loaded.err, ErrComputeNetworkOwnerNone) {
		t.Fatalf("a zero owner's OnLoad said %v", loaded.err)
	}
	if _, answer := cache.Owner(networkId); answer != ComputeAuthDenied {
		t.Fatalf("a zero owner answers %v", answer)
	}

	// a first read that fails answers Unknown, and reads again past the backoff
	otherId := testComputeId("network-b")
	cache.Owner(otherId)
	loads.awaitStart(t, otherId)
	loads.release(t, otherId, testOwnerAnswer{err: failed})
	if owner, answer := cache.Owner(otherId); owner != (sidecar.Id{}) || answer != ComputeAuthUnknown {
		t.Fatalf("after a first read failed: %v (%v)", owner, answer)
	}
	requireOwnerIdle(t, cache, otherId)
	clock.Advance(settings.FailureBackoff)
	cache.Owner(otherId)
	loads.awaitStart(t, otherId)
	loads.release(t, otherId, testOwnerAnswer{ownerId: ownerId})
	if owner, answer := cache.Owner(otherId); owner != ownerId || answer != ComputeAuthAllowed {
		t.Fatalf("the second read: %v (%v)", owner, answer)
	}
}

// Reads are bounded: past LoadConcurrency an ask starts none and answers what is held; past MaxNetworkCount the least
// recently asked network is dropped and read again when next asked; Close ends a read held in its source, waits for it,
// and starts none after; and a cache with no read answers Unknown.
func TestComputeOwnerCacheCommunityBounds(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	loads := newTestOwnerLoads()
	settings := DefaultComputeOwnerSettings()
	settings.LoadConcurrency = 1
	settings.MaxNetworkCount = 2
	settings.OnLoad = loads.onLoad
	cache := NewComputeOwnerCache(context.Background(), loads.load, clock, settings)
	first := testComputeId("network-1")
	second := testComputeId("network-2")
	third := testComputeId("network-3")
	fourth := testComputeId("network-4")
	ownerId := testComputeId("owner-a")

	cache.Owner(first)
	loads.awaitStart(t, first)
	if _, answer := cache.Owner(second); answer != ComputeAuthUnknown {
		t.Fatalf("a second network past the concurrency: %v", answer)
	}
	requireOwnerIdle(t, cache, second)
	loads.release(t, first, testOwnerAnswer{ownerId: ownerId})
	cache.Owner(second)
	loads.awaitStart(t, second)
	loads.release(t, second, testOwnerAnswer{ownerId: ownerId})
	if count := cache.NetworkCount(); count != 2 {
		t.Fatalf("%d networks held", count)
	}
	// the first is asked least recently, so the third drops it
	cache.Owner(second)
	cache.Owner(third)
	if count := cache.NetworkCount(); count != 2 {
		t.Fatalf("%d networks held past the bound", count)
	}
	loads.awaitStart(t, third)
	loads.release(t, third, testOwnerAnswer{ownerId: ownerId})
	if _, answer := cache.Owner(third); answer != ComputeAuthAllowed {
		t.Fatalf("the network asked most recently: %v", answer)
	}
	if _, answer := cache.Owner(first); answer != ComputeAuthUnknown {
		t.Fatalf("the dropped network: %v", answer)
	}
	loads.awaitStart(t, first)

	// Close ends the read held in its source and waits for it
	cache.Close()
	select {
	case loaded := <-loads.loaded:
		if loaded.networkId != first || !errors.Is(loaded.err, context.Canceled) {
			t.Fatalf("the read Close ended: %+v", loaded)
		}
	default:
		t.Fatal("Close returned before the read it ended")
	}
	cache.Owner(fourth)
	requireOwnerIdle(t, cache, fourth)
	cache.Close()

	unread := NewComputeOwnerCache(context.Background(), nil, clock, nil)
	t.Cleanup(unread.Close)
	if owner, answer := unread.Owner(first); owner != (sidecar.Id{}) || answer != ComputeAuthUnknown {
		t.Fatalf("a cache with no read: %v (%v)", owner, answer)
	}
	requireOwnerIdle(t, unread, first)
}

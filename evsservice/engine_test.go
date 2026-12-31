package evsservice

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A synthetic id from a label, so tests read the same every run.
func testId(label string) sidecar.Id {
	var id sidecar.Id
	copy(id[:], fmt.Sprintf("%-16s", label))
	return id
}

// One sidecar's rights on one repo in the fake state.
type fakeAuthKey struct {
	sidecarId sidecar.Id
	repoId    sidecar.Id
}

// T2's EvsAuthState: what a test says the newest verified state holds. Safe for concurrent use.
type fakeAuthState struct {
	stateLock sync.Mutex
	// every answer unknown, as a network whose state is not loaded
	unloaded bool
	// sidecars whose binding the state denies
	unboundSidecarIds map[sidecar.Id]bool
	// sidecars a rev/ object voids
	revokedSidecarIds map[sidecar.Id]bool
	// what CheckRevocation answers when it cannot tell
	revocationErr   error
	revocationCount int
	rights          map[fakeAuthKey]sidecar.AclEvsRights
	repoFacts       map[sidecar.Id]*EvsRepoFacts
	honorCount      int
	// HonorScope's answer to a right set that a test fixes, ahead of the rights held: as a state that stops
	// answering between two asks
	rightsHonorAnswers map[sidecar.AclEvsRights]EvsAuthAnswer
	// called by CheckRevocation with no lock held, before it answers: a test holds a write there, past the guard's
	// drain check and before its route, so the write is in flight
	revocationHold func()
}

func newFakeAuthState() *fakeAuthState {
	return &fakeAuthState{
		unboundSidecarIds:  map[sidecar.Id]bool{},
		revokedSidecarIds:  map[sidecar.Id]bool{},
		rights:             map[fakeAuthKey]sidecar.AclEvsRights{},
		repoFacts:          map[sidecar.Id]*EvsRepoFacts{},
		rightsHonorAnswers: map[sidecar.AclEvsRights]EvsAuthAnswer{},
	}
}

// Gives the sidecar rights on the repo, with what they imply, replacing what it held.
func (self *fakeAuthState) grant(sidecarId sidecar.Id, repoId sidecar.Id, rights sidecar.AclEvsRights) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.rights[fakeAuthKey{sidecarId: sidecarId, repoId: repoId}] = impliedRights(strongestRight(rights)) | rights
}

// Gives the sidecar exactly rights on the repo, nothing they imply, replacing what it held: as the state gives a
// deleted repo's standing admin admin alone (QD-880).
func (self *fakeAuthState) grantOnly(sidecarId sidecar.Id, repoId sidecar.Id, rights sidecar.AclEvsRights) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.rights[fakeAuthKey{sidecarId: sidecarId, repoId: repoId}] = rights
}

func (self *fakeAuthState) setRepo(repoId sidecar.Id, facts *EvsRepoFacts) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.repoFacts[repoId] = facts
}

// Has each later CheckRevocation call hold first, with no lock held; nil holds none.
func (self *fakeAuthState) holdRevocation(hold func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.revocationHold = hold
}

func (self *fakeAuthState) CheckRevocation(ctx context.Context, principal *sidecar.Principal) error {
	var hold func()
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		hold = self.revocationHold
	}()
	if hold != nil {
		hold()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.revocationCount += 1
	if self.revocationErr != nil {
		return self.revocationErr
	}
	if principal.SidecarId != nil && self.revokedSidecarIds[sidecar.Id(*principal.SidecarId)] {
		return ErrEvsTokenRevoked
	}
	return nil
}

func (self *fakeAuthState) MatchBinding(principal *sidecar.Principal) EvsAuthAnswer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.unloaded {
		return EvsAuthUnknown
	}
	if self.unboundSidecarIds[sidecar.Id(*principal.SidecarId)] {
		return EvsAuthDenied
	}
	return EvsAuthAllowed
}

func (self *fakeAuthState) HonorScope(principal *sidecar.Principal, repoId sidecar.Id, rights sidecar.AclEvsRights, now time.Time) EvsAuthAnswer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.honorCount += 1
	if self.unloaded {
		return EvsAuthUnknown
	}
	if answer, ok := self.rightsHonorAnswers[rights]; ok {
		return answer
	}
	held := self.rights[fakeAuthKey{sidecarId: sidecar.Id(*principal.SidecarId), repoId: repoId}]
	if held.Has(rights) {
		return EvsAuthAllowed
	}
	return EvsAuthDenied
}

func (self *fakeAuthState) Repo(principal *sidecar.Principal, repoId sidecar.Id) (*EvsRepoFacts, EvsAuthAnswer) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.unloaded {
		return nil, EvsAuthUnknown
	}
	facts, ok := self.repoFacts[repoId]
	if !ok {
		return nil, EvsAuthDenied
	}
	return facts, EvsAuthAllowed
}

// evs-7's lines as a test reads them.
type recordingServiceLog struct {
	stateLock sync.Mutex
	entries   []*EvsServiceLogEntry
}

func (self *recordingServiceLog) Write(entry *EvsServiceLogEntry) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.entries = append(self.entries, entry)
}

func (self *recordingServiceLog) last() *EvsServiceLogEntry {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.entries[len(self.entries)-1]
}

// One engine on one fake host, its network admitted by the evs gate, with two metadata clusters.
type evsFixture struct {
	t          *testing.T
	ctx        context.Context
	clock      *sidecartest.FakeClock
	host       *sidecartest.FakeHost
	auth       *fakeAuthState
	serviceLog *recordingServiceLog
	engine     *EvsEngine
	networkId  connect.Id
}

func newEvsFixture(t *testing.T, routes ...*EvsRoute) *evsFixture {
	return newEvsFixtureWith(t, nil, routes...)
}

func newEvsFixtureWith(t *testing.T, adjust func(hostSettings *sidecartest.FakeHostSettings, settings *EvsSettings), routes ...*EvsRoute) *evsFixture {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	hostSettings := sidecartest.DefaultFakeHostSettings()
	hostSettings.Blobs.MetadataClusterIds = []string{"meta-1", "meta-2"}
	hostSettings.Blobs.Report = func(violation string) { t.Errorf("blobs: %s", violation) }
	settings := DefaultEvsSettings()
	if adjust != nil {
		adjust(hostSettings, settings)
	}
	host := sidecartest.NewFakeHost(ctx, clock, nil, nil, hostSettings)
	sidecartest.RegisterEvsTwins(host.Redis)
	networkId := connect.Id(testId("network-a"))
	host.Gates.OpenService(sidecar.ServiceGateEvs, networkId)
	auth := newFakeAuthState()
	serviceLog := &recordingServiceLog{}
	engine, err := NewEvsEngine(ctx, host.ServiceHost(), settings, &EvsEngineDeps{
		AuthState:  auth,
		ServiceLog: serviceLog,
		testRoutes: routes,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Close)
	// owner decision 411: no request this engine answered left evs-7 a refusal without its code
	t.Cleanup(func() {
		serviceLog.stateLock.Lock()
		defer serviceLog.stateLock.Unlock()
		for _, entry := range serviceLog.entries {
			if !testStatusSucceeded(entry.Status) && entry.Code == protocol.EvsRefusalCode_EVS_REFUSAL_CODE_UNSPECIFIED {
				t.Errorf("%s answered %d with no code", entry.Route, entry.Status)
			}
		}
	})
	return &evsFixture{
		t: t, ctx: ctx, clock: clock, host: host, auth: auth, serviceLog: serviceLog, engine: engine, networkId: networkId,
	}
}

// A 2xx, the only answers that carry no refusal.
func testStatusSucceeded(status int) bool {
	return 200 <= status && status < 300
}

// A sidecar's evs token for scopes, each repo:<id>:<role>.
func (self *evsFixture) token(sidecarId sidecar.Id, scopes ...string) string {
	connectSidecarId := connect.Id(sidecarId)
	return self.host.Authenticator.Issue(&sidecar.Principal{
		NetworkId: self.networkId,
		ClientId:  connect.Id(testId("client-" + string(sidecarId[:4]))),
		SidecarId: &connectSidecarId,
		Audience:  EvsAudience,
		Scopes:    scopes,
		IssuedAt:  self.clock.Now(),
		ExpiresAt: self.clock.Now().Add(15 * time.Minute),
	})
}

// sidecar.yml with evs open to the fixture's network, and its reseed gate as given: on in a recovery (§19.10).
func (self *evsFixture) setReseed(reseed bool) {
	self.t.Helper()
	text := "sidecar:\n  evs:\n    enabled: true\n    networks: [\"" + self.networkId.String() + "\"]\n"
	if reseed {
		text += "  reseed: true\n"
	}
	if err := self.host.Gates.Set(text); err != nil {
		self.t.Fatal(err)
	}
}

// The scope string for a repo and role.
func repoScope(repoId sidecar.Id, role string) string {
	return "repo:" + repoId.String() + ":" + role
}

// One request through the engine's handler. Every answer but a 2xx must be a refusal carrying its code, whose
// status is the code's own (owner decision 411), which each request is held to here.
func (self *evsFixture) serve(method string, path string, token string, body []byte) *httptest.ResponseRecorder {
	request := httptest.NewRequestWithContext(self.ctx, method, path, strings.NewReader(string(body)))
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	recorder := httptest.NewRecorder()
	self.engine.Handler().ServeHTTP(recorder, request)
	if !testStatusSucceeded(recorder.Code) {
		reply := &protocol.EvsRefusalReply{}
		if err := proto.Unmarshal(recorder.Body.Bytes(), reply); err != nil {
			self.t.Errorf("%s %s answered %d with no refusal: %v", method, path, recorder.Code, err)
		} else if status, ok := sidecar.EvsRefusalStatus(reply.GetCode()); !ok || status != recorder.Code {
			self.t.Errorf("%s %s answered %d with code %s", method, path, recorder.Code, reply.GetCode())
		}
	}
	return recorder
}

// The refusal a non-200 answer carries.
func refusalOf(t *testing.T, recorder *httptest.ResponseRecorder) *protocol.EvsRefusalReply {
	t.Helper()
	reply := &protocol.EvsRefusalReply{}
	if err := proto.Unmarshal(recorder.Body.Bytes(), reply); err != nil {
		t.Fatalf("a refusal that does not parse: %v", err)
	}
	return reply
}

// Asserts status and refusal code.
func requireRefusal(t *testing.T, recorder *httptest.ResponseRecorder, status int, code protocol.EvsRefusalCode) {
	t.Helper()
	if recorder.Code != status {
		t.Fatalf("status %d, want %d (%s)", recorder.Code, status, refusalOf(t, recorder).GetCode())
	}
	if got := refusalOf(t, recorder).GetCode(); got != code {
		t.Fatalf("code %s, want %s", got, code)
	}
}

// A repo route under test: takes rights, counts its calls.
type probeRoute struct {
	route *EvsRoute
	calls int
	last  *EvsRequest
}

func newProbeRoute(method string, pattern string, rights sidecar.AclEvsRights, write bool, needsSureClock bool, placed bool) *probeRoute {
	probe := &probeRoute{}
	probe.route = &EvsRoute{
		Method: method, Pattern: pattern, Name: "probe", Rights: rights, Write: write,
		NeedsSureClock: needsSureClock, Placed: placed,
		Serve: func(request *EvsRequest) {
			probe.calls += 1
			probe.last = request
			request.Reply(nil)
		},
	}
	return probe
}

func TestEvsEngineRefusesToStartWithoutABudget(t *testing.T) {
	ctx := t.Context()
	host := sidecartest.NewFakeHost(ctx, nil, nil, nil, nil).ServiceHost()
	host.Budget = nil
	if _, err := NewEvsEngine(ctx, host, nil, &EvsEngineDeps{AuthState: newFakeAuthState()}); err == nil {
		t.Fatal("an engine started with no write budget")
	}
}

func TestEvsEngineRefusesSettingsPastTheDesignsBounds(t *testing.T) {
	settings := DefaultEvsSettings()
	settings.RepoCacheTtl = 6 * time.Second
	if err := settings.Validate(); !errors.Is(err, ErrEvsSettings) {
		t.Errorf("repo/ cached 6 s: %v", err)
	}
	settings = DefaultEvsSettings()
	settings.HeadCacheServeAge = 11 * time.Minute
	if err := settings.Validate(); !errors.Is(err, ErrEvsSettings) {
		t.Errorf("a head served 11 min: %v", err)
	}
	if err := DefaultEvsSettings().Validate(); err != nil {
		t.Errorf("the defaults: %v", err)
	}
}

func TestEvsEngineAnswersAMissingOrUnknownToken401(t *testing.T) {
	probe := newProbeRoute(http.MethodGet, "/evs/v1/repos/{repo_id}/probe", sidecar.AclEvsRead, false, false, false)
	fixture := newEvsFixture(t, probe.route)
	repoId := testId("repo")
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "/probe"
	requireRefusal(t, fixture.serve(http.MethodGet, path, "", nil), http.StatusUnauthorized, protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED)
	requireRefusal(t, fixture.serve(http.MethodGet, path, "not-a-token", nil), http.StatusUnauthorized, protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED)
	// a token for another audience verifies under the shared keys but is not evs's
	sidecarId := testId("sidecar-a")
	connectSidecarId := connect.Id(sidecarId)
	gkmToken := fixture.host.Authenticator.Issue(&sidecar.Principal{
		NetworkId: fixture.networkId, ClientId: connect.Id(testId("client")), SidecarId: &connectSidecarId,
		Audience: "gkm", Scopes: []string{repoScope(repoId, "r")}, IssuedAt: fixture.clock.Now(),
		ExpiresAt: fixture.clock.Now().Add(time.Minute),
	})
	requireRefusal(t, fixture.serve(http.MethodGet, path, gkmToken, nil), http.StatusUnauthorized, protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED)
	if probe.calls != 0 {
		t.Errorf("the route ran %d times", probe.calls)
	}
	// each answer's evs-7 line names its code
	if entry := fixture.serviceLog.last(); entry.Status != http.StatusUnauthorized || entry.Code != protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED {
		t.Errorf("evs-7 logged %d %s", entry.Status, entry.Code)
	}
}

// QD-927's 401 on the real routes: a token that does not authenticate (none, one guessed, one expired, another
// audience's) answers 401 UNAUTHENTICATED on a read, a push and the placement before anything is read; a token whose
// sidecar a rev/ object voids answers it on the push and the placement, which read rev/, while a read goes on for the
// token's life and reads no rev/ (owner decision 377), here to the 404 of a repo never placed. A token the state no
// longer grants is 403 SCOPE, told apart by its code.
func TestEvsEngineAnswersUnauthenticatedOnTheRoutes(t *testing.T) {
	fixture := newEvsFixture(t)
	repoId := testId("repo")
	sidecarId := testId("sidecar-a")
	fixture.projectRepo(repoId, sidecarId)
	repoPath := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId)
	routes := []struct {
		name   string
		method string
		path   string
		role   string
	}{
		{name: "read", method: http.MethodPost, path: repoPath + "/read", role: "r"},
		{name: "push", method: http.MethodPost, path: repoPath + "/push", role: "rw"},
		{name: "placement", method: http.MethodPut, path: repoPath, role: "admin"},
	}
	connectSidecarId := connect.Id(sidecarId)
	expired := fixture.host.Authenticator.Issue(&sidecar.Principal{
		NetworkId: fixture.networkId, ClientId: connect.Id(testId("client-side")), SidecarId: &connectSidecarId,
		Audience: EvsAudience, Scopes: []string{repoScope(repoId, "admin")}, IssuedAt: fixture.clock.Now().Add(-time.Hour),
		ExpiresAt: fixture.clock.Now().Add(-time.Minute),
	})
	gkmToken := fixture.host.Authenticator.Issue(&sidecar.Principal{
		NetworkId: fixture.networkId, ClientId: connect.Id(testId("client-side")), SidecarId: &connectSidecarId,
		Audience: "gkm", Scopes: []string{repoScope(repoId, "admin")}, IssuedAt: fixture.clock.Now(),
		ExpiresAt: fixture.clock.Now().Add(time.Minute),
	})
	for _, route := range routes {
		for name, token := range map[string]string{"no": "", "a guessed": "not-a-token", "an expired": expired, "a gkm": gkmToken} {
			recorder := fixture.serve(route.method, route.path, token, nil)
			if recorder.Code != http.StatusUnauthorized || refusalOf(t, recorder).GetCode() != protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED {
				t.Errorf("%s with %s token: %d %s", route.name, name, recorder.Code, refusalOf(t, recorder).GetCode())
			}
		}
	}
	if fixture.auth.revocationCount != 0 || fixture.placement(repoId) != nil {
		t.Fatalf("a token that does not authenticate reached rev/ (%d reads) or placed the repo", fixture.auth.revocationCount)
	}

	// a removed sidecar's unexpired token: void at evs through rev/ on every write
	fixture.auth.revokedSidecarIds[sidecarId] = true
	for _, route := range routes {
		recorder := fixture.serve(route.method, route.path, fixture.token(sidecarId, repoScope(repoId, route.role)), nil)
		switch route.name {
		case "read":
			requireRefusal(t, recorder, http.StatusNotFound, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		default:
			requireRefusal(t, recorder, http.StatusUnauthorized, protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED)
		}
	}
	if fixture.auth.revocationCount != 2 || fixture.placement(repoId) != nil {
		t.Errorf("%d rev/ reads, want the push's and the placement's; placed %t", fixture.auth.revocationCount, fixture.placement(repoId) != nil)
	}
	delete(fixture.auth.revokedSidecarIds, sidecarId)

	// the state no longer granting the right is 403 SCOPE, which a new token does not change
	fixture.auth.grant(sidecarId, repoId, 0)
	requireRefusal(t, fixture.serve(http.MethodPut, repoPath, fixture.token(sidecarId, repoScope(repoId, "admin")), nil),
		http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
}

// Owner decision 411's rule at the engine: no answer but a 2xx goes out without its code. A handler refusing with a
// code §11.8's table does not have, code 0 among them, alarms and answers 503 UNAVAILABLE, and a path or method no
// route takes answers 404 NOT_FOUND, each with its evs-7 line.
func TestEvsEngineAnswersNoRefusalWithoutItsCode(t *testing.T) {
	refusing := func(pattern string, reply func() *protocol.EvsRefusalReply) *EvsRoute {
		return &EvsRoute{
			Method: http.MethodGet, Pattern: pattern, Name: "GET " + pattern, Rights: sidecar.AclEvsRead,
			Serve: func(request *EvsRequest) { request.Refuse(reply()) },
		}
	}
	fixture := newEvsFixture(t,
		refusing("/evs/v1/repos/{repo_id}/uncoded", func() *protocol.EvsRefusalReply { return &protocol.EvsRefusalReply{RetryAfterMs: 2000} }),
		refusing("/evs/v1/repos/{repo_id}/unknown", func() *protocol.EvsRefusalReply { return &protocol.EvsRefusalReply{Code: 999} }),
	)
	repoId := testId("repo")
	sidecarId := testId("sidecar-a")
	fixture.auth.grant(sidecarId, repoId, sidecar.AclEvsRead)
	token := fixture.token(sidecarId, repoScope(repoId, "r"))
	repoPath := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId)
	uncoded := fixture.serve(http.MethodGet, repoPath+"/uncoded", token, nil)
	requireRefusal(t, uncoded, http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	if refusalOf(t, uncoded).GetRetryAfterMs() != 2000 || uncoded.Header().Get("Retry-After") != "2" {
		t.Errorf("the reply's other fields were not kept: %v, Retry-After %q", refusalOf(t, uncoded), uncoded.Header().Get("Retry-After"))
	}
	requireRefusal(t, fixture.serve(http.MethodGet, repoPath+"/unknown", token, nil), http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	if count := fixture.host.Metrics.Value("urnetwork_evs_alarms_total", "refusal_code"); count != 2 {
		t.Errorf("%v refusal_code alarms, want 2", count)
	}
	// no route: neither a path evs does not serve, nor a route's path under another method
	for _, unrouted := range []struct{ method, path string }{
		{method: http.MethodGet, path: "/evs/v1/nothing"},
		{method: http.MethodGet, path: "/"},
		{method: http.MethodPatch, path: repoPath},
		{method: http.MethodGet, path: repoPath + "/push"},
	} {
		requireRefusal(t, fixture.serve(unrouted.method, unrouted.path, token, nil), http.StatusNotFound, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
		if entry := fixture.serviceLog.last(); entry.Route != evsUnroutedRouteName || entry.Code != protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND {
			t.Errorf("%s %s: evs-7 logged %s %s", unrouted.method, unrouted.path, entry.Route, entry.Code)
		}
	}
	// and a route's own pattern still wins over the catch-all
	requireRefusal(t, fixture.serve(http.MethodPost, repoPath+"/push", "", nil), http.StatusUnauthorized, protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED)
}

func TestEvsEngineAnswersAnAuthenticatorThatCannotTell503(t *testing.T) {
	probe := newProbeRoute(http.MethodGet, "/evs/v1/repos/{repo_id}/probe", sidecar.AclEvsRead, false, false, false)
	fixture := newEvsFixture(t, probe.route)
	repoId := testId("repo")
	token := fixture.token(testId("sidecar-a"), repoScope(repoId, "r"))
	if _, err := fixture.host.Blobs.Faults().Add(&sidecartest.FaultPlan{
		Op: sidecartest.FaultOpHost, KeyPrefix: "authenticator.Authenticate", Result: sidecartest.FailBeforeApply,
	}); err != nil {
		t.Fatal(err)
	}
	recorder := fixture.serve(http.MethodGet, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"/probe", token, nil)
	requireRefusal(t, recorder, http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	if recorder.Header().Get("Retry-After") == "" {
		t.Error("a 503 with no Retry-After")
	}
}

func TestEvsEngineRefusesATokenOfNoSidecar(t *testing.T) {
	probe := newProbeRoute(http.MethodGet, "/evs/v1/repos/{repo_id}/probe", sidecar.AclEvsRead, false, false, false)
	fixture := newEvsFixture(t, probe.route)
	repoId := testId("repo")
	token := fixture.host.Authenticator.Issue(&sidecar.Principal{
		NetworkId: fixture.networkId, ClientId: connect.Id(testId("client")), Audience: EvsAudience,
		Scopes: []string{repoScope(repoId, "r")}, IssuedAt: fixture.clock.Now(), ExpiresAt: fixture.clock.Now().Add(time.Minute),
	})
	recorder := fixture.serve(http.MethodGet, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"/probe", token, nil)
	requireRefusal(t, recorder, http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
}

func TestEvsEngineGateClosedAnswers503WithTheGatesRetryAfter(t *testing.T) {
	read := newProbeRoute(http.MethodGet, "/evs/v1/repos/{repo_id}/read-probe", sidecar.AclEvsRead, false, false, false)
	write := newProbeRoute(http.MethodPost, "/evs/v1/repos/{repo_id}/write-probe", sidecar.AclEvsWrite, true, false, false)
	fixture := newEvsFixture(t, read.route, write.route)
	repoId := testId("repo")
	sidecarId := testId("sidecar-a")
	fixture.auth.grant(sidecarId, repoId, sidecar.AclEvsWrite)
	token := fixture.token(sidecarId, repoScope(repoId, "rw"))
	readPath := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "/read-probe"
	writePath := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "/write-probe"

	// writes: false, the incident switch, closes writes and leaves reads
	if err := fixture.host.Gates.Set(fmt.Sprintf("sidecar:\n  evs: {enabled: true, writes: false, networks: [%s]}\n", fixture.networkId)); err != nil {
		t.Fatal(err)
	}
	if recorder := fixture.serve(http.MethodGet, readPath, token, nil); recorder.Code != http.StatusOK {
		t.Errorf("a read while writes are off: %d", recorder.Code)
	}
	recorder := fixture.serve(http.MethodPost, writePath, token, nil)
	requireRefusal(t, recorder, http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	if recorder.Header().Get("Retry-After") != "60" {
		t.Errorf("Retry-After %q, want the gates' 60", recorder.Header().Get("Retry-After"))
	}
	if write.calls != 0 {
		t.Error("a write ran while writes are off")
	}

	// a network the gate does not admit: every route
	if err := fixture.host.Gates.Set("sidecar:\n  evs: {enabled: true, networks: []}\n"); err != nil {
		t.Fatal(err)
	}
	recorder = fixture.serve(http.MethodGet, readPath, token, nil)
	requireRefusal(t, recorder, http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
}

func TestEvsEngineRefusesASidecarTheBindingDoesNotMatch(t *testing.T) {
	probe := newProbeRoute(http.MethodGet, "/evs/v1/repos/{repo_id}/probe", sidecar.AclEvsRead, false, false, false)
	fixture := newEvsFixture(t, probe.route)
	repoId := testId("repo")
	sidecarId := testId("sidecar-a")
	fixture.auth.grant(sidecarId, repoId, sidecar.AclEvsRead)
	token := fixture.token(sidecarId, repoScope(repoId, "r"))
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "/probe"
	fixture.auth.unboundSidecarIds[sidecarId] = true
	requireRefusal(t, fixture.serve(http.MethodGet, path, token, nil), http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	delete(fixture.auth.unboundSidecarIds, sidecarId)
	fixture.auth.unloaded = true
	requireRefusal(t, fixture.serve(http.MethodGet, path, token, nil), http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	fixture.auth.unloaded = false
	if recorder := fixture.serve(http.MethodGet, path, token, nil); recorder.Code != http.StatusOK {
		t.Errorf("a bound sidecar: %d", recorder.Code)
	}
	if probe.calls != 1 {
		t.Errorf("the route ran %d times", probe.calls)
	}
}

func TestEvsEngineRefusesAScopeTheTokenLacks(t *testing.T) {
	admin := newProbeRoute(http.MethodPost, "/evs/v1/repos/{repo_id}/admin-probe", sidecar.AclEvsAdmin, true, false, false)
	fixture := newEvsFixture(t, admin.route)
	repoId := testId("repo")
	otherRepoId := testId("other-repo")
	sidecarId := testId("sidecar-a")
	fixture.auth.grant(sidecarId, repoId, sidecar.AclEvsAdmin)
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "/admin-probe"
	for _, scopes := range [][]string{
		{repoScope(repoId, "rw")},
		{repoScope(repoId, "deposit")},
		{repoScope(otherRepoId, "admin")},
		{"repo:not-an-id:admin"},
		{repoScope(repoId, "owner")},
	} {
		recorder := fixture.serve(http.MethodPost, path, fixture.token(sidecarId, scopes...), nil)
		requireRefusal(t, recorder, http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	}
	if admin.calls != 0 {
		t.Errorf("the route ran %d times", admin.calls)
	}
	if recorder := fixture.serve(http.MethodPost, path, fixture.token(sidecarId, repoScope(repoId, "admin")), nil); recorder.Code != http.StatusOK {
		t.Errorf("admin: %d", recorder.Code)
	}
}

func TestEvsEngineHonorsAScopeOnlyWhileTheStateAgrees(t *testing.T) {
	// D-ACL-21: a token minted with rw keeps it for 15 min, and evs honors it only while the newest state agrees
	write := newProbeRoute(http.MethodPost, "/evs/v1/repos/{repo_id}/write-probe", sidecar.AclEvsWrite|sidecar.AclEvsDeposit, true, false, false)
	fixture := newEvsFixture(t, write.route)
	repoId := testId("repo")
	sidecarId := testId("sidecar-a")
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "/write-probe"
	token := fixture.token(sidecarId, repoScope(repoId, "rw"))
	fixture.auth.grant(sidecarId, repoId, sidecar.AclEvsWrite)
	if recorder := fixture.serve(http.MethodPost, path, token, nil); recorder.Code != http.StatusOK {
		t.Fatalf("while held: %d", recorder.Code)
	}
	if write.last.Rights != sidecar.AclEvsWrite|sidecar.AclEvsRead {
		t.Errorf("rights %b", write.last.Rights)
	}
	// a group edit drops the sidecar's write: the same token is refused at once
	fixture.auth.grant(sidecarId, repoId, sidecar.AclEvsRead)
	requireRefusal(t, fixture.serve(http.MethodPost, path, token, nil), http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	// a state not loaded allows nothing
	fixture.auth.unloaded = true
	requireRefusal(t, fixture.serve(http.MethodPost, path, token, nil), http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	if write.calls != 1 {
		t.Errorf("the route ran %d times", write.calls)
	}
}

func TestEvsEngineChecksADepositScopeAgainstTheState(t *testing.T) {
	// g0-recheck-0-deposit-scope#1: a deposit grant revoked, the sidecar still admitted, is refused at evs
	write := newProbeRoute(http.MethodPost, "/evs/v1/repos/{repo_id}/deposit-probe", sidecar.AclEvsWrite|sidecar.AclEvsDeposit, true, false, false)
	fixture := newEvsFixture(t, write.route)
	repoId := testId("repo")
	sidecarId := testId("sidecar-a")
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "/deposit-probe"
	token := fixture.token(sidecarId, repoScope(repoId, "deposit"))
	fixture.auth.grant(sidecarId, repoId, sidecar.AclEvsDeposit)
	if recorder := fixture.serve(http.MethodPost, path, token, nil); recorder.Code != http.StatusOK {
		t.Fatalf("while held: %d", recorder.Code)
	}
	if write.last.Rights != sidecar.AclEvsDeposit {
		t.Errorf("a deposit token honored as %b", write.last.Rights)
	}
	fixture.auth.grant(sidecarId, repoId, 0)
	requireRefusal(t, fixture.serve(http.MethodPost, path, token, nil), http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	// deposit implies no read
	read := newProbeRoute(http.MethodGet, "/evs/v1/repos/{repo_id}/read-probe", sidecar.AclEvsRead, false, false, false)
	readFixture := newEvsFixture(t, read.route)
	readFixture.auth.grant(sidecarId, repoId, sidecar.AclEvsDeposit)
	recorder := readFixture.serve(http.MethodGet, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"/read-probe", readFixture.token(sidecarId, repoScope(repoId, "deposit")), nil)
	requireRefusal(t, recorder, http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
}

// §11.12's re-seed row at the guard (QD-977): on a route that carries the exception, a token's admin that the state
// honors alone, as it does a deleted repo's standing admin, passes holding admin and nothing weaker, marked, and only
// while the host's reseed gate is on. The same token is refused 403 SCOPE before the route runs with the gate off, on
// a route of the same rights without the exception, and through a handler's own AuthorizeRepo on a route that names
// the exception; so are tokens without admin and a sidecar the state honors no admin for. A state that cannot answer
// the bare admin answers 503, and a sidecar the state honors whole passes unmarked as before.
func TestEvsEngineReseedExceptionPassesTheBareAdminRightMarked(t *testing.T) {
	rights := sidecar.AclEvsWrite | sidecar.AclEvsDeposit | sidecar.AclEvsAdmin
	excepted := newProbeRoute(http.MethodPut, "/evs/v1/repos/{repo_id}/excepted", rights, true, false, false)
	excepted.route.ReseedException = true
	plain := newProbeRoute(http.MethodPut, "/evs/v1/repos/{repo_id}/plain", rights, true, false, false)
	askedCalls := 0
	asked := &EvsRoute{
		Method: http.MethodPut, Pattern: "/evs/v1/repos/{repo_id}/asked", Name: "probe", Write: true, ReseedException: true,
		Serve: func(request *EvsRequest) {
			repoId, err := sidecar.ParseId(request.Http.PathValue(evsRepoIdPathValue))
			if err != nil {
				request.RefuseCode(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
				return
			}
			if request.AuthorizeRepo(repoId, rights) {
				askedCalls += 1
				request.Reply(nil)
			}
		},
	}
	fixture := newEvsFixture(t, excepted.route, plain.route, asked)
	repoId := testId("repo")
	admin, live, writer, stranger := testId("deleted admin"), testId("live admin"), testId("writer"), testId("stranger")
	fixture.auth.grantOnly(admin, repoId, sidecar.AclEvsAdmin)
	fixture.auth.grant(live, repoId, sidecar.AclEvsAdmin)
	fixture.auth.grant(writer, repoId, sidecar.AclEvsWrite)
	repoPath := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId)
	role := func(name string) string { return repoScope(repoId, name) }
	refused := func(name string, path string, token string) {
		t.Helper()
		recorder := fixture.serve(http.MethodPut, repoPath+path, token, nil)
		if recorder.Code != http.StatusForbidden || refusalOf(t, recorder).GetCode() != protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE {
			t.Errorf("%s: %d", name, recorder.Code)
		}
	}
	passed := func(name string, token string, wantRights sidecar.AclEvsRights, wantMarked bool) {
		t.Helper()
		calls := excepted.calls
		if code := fixture.serve(http.MethodPut, repoPath+"/excepted", token, nil).Code; code != http.StatusOK || excepted.calls != calls+1 {
			t.Errorf("%s: %d", name, code)
			return
		}
		if excepted.last.Rights != wantRights || excepted.last.reseedAdmitted != wantMarked {
			t.Errorf("%s: rights %b, marked %t", name, excepted.last.Rights, excepted.last.reseedAdmitted)
		}
	}

	fixture.setReseed(false)
	refused("the gate off", "/excepted", fixture.token(admin, role("admin")))
	if excepted.calls != 0 {
		t.Fatalf("the route ran %d times with the gate off", excepted.calls)
	}

	fixture.setReseed(true)
	passed("the admin's token", fixture.token(admin, role("admin")), sidecar.AclEvsAdmin, true)
	passed("the admin's token from before", fixture.token(admin, role("r"), role("rw"), role("admin")), sidecar.AclEvsAdmin, true)
	refused("a route without the exception", "/plain", fixture.token(admin, role("admin")))
	refused("a handler's own ask", "/asked", fixture.token(admin, role("admin")))
	for _, scopes := range [][]string{{role("rw")}, {role("r"), role("rw")}, {role("deposit")}, {role("r")}} {
		refused(fmt.Sprintf("the admin's %v", scopes), "/excepted", fixture.token(admin, scopes...))
	}
	refused("a sidecar the state honors nothing for", "/excepted", fixture.token(stranger, role("admin")))
	refused("a writer's token naming admin", "/excepted", fixture.token(writer, role("admin")))
	if plain.calls != 0 || askedCalls != 0 {
		t.Errorf("refused requests ran: %d plain, %d asked", plain.calls, askedCalls)
	}
	passed("a live admin's token", fixture.token(live, role("admin")), sidecar.AclEvsAdmin|sidecar.AclEvsWrite|sidecar.AclEvsRead, false)
	passed("a writer's token", fixture.token(writer, role("rw")), sidecar.AclEvsWrite|sidecar.AclEvsRead, false)
	if code := fixture.serve(http.MethodPut, repoPath+"/plain", fixture.token(live, role("admin")), nil).Code; code != http.StatusOK || plain.last.reseedAdmitted {
		t.Errorf("a live admin on a route without the exception: %d", code)
	}

	// the whole set refused and the bare admin not answered: nothing is allowed
	fixture.auth.stateLock.Lock()
	fixture.auth.rightsHonorAnswers[sidecar.AclEvsAdmin] = EvsAuthUnknown
	fixture.auth.stateLock.Unlock()
	calls := excepted.calls
	requireRefusal(t, fixture.serve(http.MethodPut, repoPath+"/excepted", fixture.token(admin, role("admin")), nil),
		http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	if excepted.calls != calls {
		t.Errorf("the route ran with the bare admin unanswered")
	}
}

// The one route of §11.12's re-seed exception that takes more than admin carries it, and no other route does
// (QD-977): every other route keeps the whole-set rule.
func TestEvsEngineOnlyTheSegmentRouteCarriesTheReseedException(t *testing.T) {
	fixture := newEvsFixture(t)
	carriers := []string{}
	for _, route := range fixture.engine.Routes() {
		if !route.ReseedException {
			continue
		}
		carriers = append(carriers, route.Method+" "+route.Pattern)
		if !route.Rights.Has(sidecar.AclEvsAdmin) || route.Rights == sidecar.AclEvsAdmin || !route.Write || !route.Placed {
			t.Errorf("%s %s carries the exception with rights %b, write %t, placed %t", route.Method, route.Pattern, route.Rights, route.Write, route.Placed)
		}
	}
	if want := []string{"PUT /evs/v1/repos/{repo_id}/segments/{segment_id}"}; !slices.Equal(carriers, want) {
		t.Fatalf("the exception's routes %v, want %v", carriers, want)
	}
}

func TestEvsEngineReadsRevocationOnWritesOnly(t *testing.T) {
	read := newProbeRoute(http.MethodGet, "/evs/v1/repos/{repo_id}/read-probe", sidecar.AclEvsRead, false, false, false)
	write := newProbeRoute(http.MethodPost, "/evs/v1/repos/{repo_id}/write-probe", sidecar.AclEvsWrite, true, false, false)
	fixture := newEvsFixture(t, read.route, write.route)
	repoId := testId("repo")
	sidecarId := testId("sidecar-a")
	fixture.auth.grant(sidecarId, repoId, sidecar.AclEvsWrite)
	token := fixture.token(sidecarId, repoScope(repoId, "rw"))
	readPath := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "/read-probe"
	writePath := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "/write-probe"
	if recorder := fixture.serve(http.MethodGet, readPath, token, nil); recorder.Code != http.StatusOK || fixture.auth.revocationCount != 0 {
		t.Errorf("a read: %d, %d rev/ reads", recorder.Code, fixture.auth.revocationCount)
	}
	if recorder := fixture.serve(http.MethodPost, writePath, token, nil); recorder.Code != http.StatusOK || fixture.auth.revocationCount != 1 {
		t.Errorf("a write: %d, %d rev/ reads", recorder.Code, fixture.auth.revocationCount)
	}
	// a removed sidecar's unexpired token: void at evs through rev/
	fixture.auth.revokedSidecarIds[sidecarId] = true
	requireRefusal(t, fixture.serve(http.MethodPost, writePath, token, nil), http.StatusUnauthorized, protocol.EvsRefusalCode_EVS_REFUSAL_UNAUTHENTICATED)
	delete(fixture.auth.revokedSidecarIds, sidecarId)
	fixture.auth.revocationErr = errors.New("rev/ unreadable")
	requireRefusal(t, fixture.serve(http.MethodPost, writePath, token, nil), http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	if write.calls != 1 {
		t.Errorf("the write ran %d times", write.calls)
	}
}

func TestEvsEngineRecheckRevocationOnLongStreams(t *testing.T) {
	var streamRequest *EvsRequest
	stream := &EvsRoute{
		Method: http.MethodPost, Pattern: "/evs/v1/repos/{repo_id}/stream", Name: "stream",
		Rights: sidecar.AclEvsRead, Write: true,
		Serve: func(request *EvsRequest) {
			streamRequest = request
			request.Reply(nil)
		},
	}
	fixture := newEvsFixture(t, stream)
	repoId := testId("repo")
	sidecarId := testId("sidecar-a")
	fixture.auth.grant(sidecarId, repoId, sidecar.AclEvsRead)
	fixture.serve(http.MethodPost, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"/stream", fixture.token(sidecarId, repoScope(repoId, "r")), nil)
	if fixture.auth.revocationCount != 1 {
		t.Fatalf("%d rev/ reads", fixture.auth.revocationCount)
	}
	fixture.clock.Advance(59 * time.Second)
	if !streamRequest.RecheckRevocation() || fixture.auth.revocationCount != 1 {
		t.Errorf("a stream at 59 s read rev/ again: %d", fixture.auth.revocationCount)
	}
	fixture.clock.Advance(time.Second)
	if !streamRequest.RecheckRevocation() || fixture.auth.revocationCount != 2 {
		t.Errorf("a stream at 60 s: %d rev/ reads", fixture.auth.revocationCount)
	}
}

func TestEvsEngineAnswersPushes503BeforeStep4WhileTheClockIsUnsure(t *testing.T) {
	push := newProbeRoute(http.MethodPost, "/evs/v1/repos/{repo_id}/push-probe", sidecar.AclEvsWrite, true, true, true)
	fixture := newEvsFixture(t, push.route)
	repoId := testId("repo")
	sidecarId := testId("sidecar-a")
	fixture.auth.grant(sidecarId, repoId, sidecar.AclEvsWrite)
	token := fixture.token(sidecarId, repoScope(repoId, "rw"))
	path := "/evs/v1/repos/" + sidecar.EvsKeyId(repoId) + "/push-probe"
	fixture.host.ClockCheck.SetUnknown()
	getsBefore := fixture.host.Blobs.RequestCount("meta-1", sidecartest.FaultOpGet)
	recorder := fixture.serve(http.MethodPost, path, token, nil)
	requireRefusal(t, recorder, http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	if push.calls != 0 {
		t.Error("a push ran on an unsure clock")
	}
	if got := fixture.host.Blobs.RequestCount("meta-1", sidecartest.FaultOpGet); got != getsBefore {
		t.Errorf("an unsure clock read %d objects before refusing", got-getsBefore)
	}
	fixture.host.ClockCheck.SetOffset(60 * time.Millisecond)
	requireRefusal(t, fixture.serve(http.MethodPost, path, token, nil), http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
	fixture.host.ClockCheck.SetOffset(10 * time.Millisecond)
	// sure again: the guard goes on, and a repo never placed is 404
	requireRefusal(t, fixture.serve(http.MethodPost, path, token, nil), http.StatusNotFound, protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND)
}

// Each spelling of a repo's id meets the same guard: the rights are the repo's, and a text that is no id is refused.
func TestEvsEngineReadsARepoIdInEachForm(t *testing.T) {
	probe := newProbeRoute(http.MethodGet, "/evs/v1/repos/{repo_id}/probe", sidecar.AclEvsRead, false, false, false)
	fixture := newEvsFixture(t, probe.route)
	repoId := testId("repo")
	sidecarId := testId("sidecar-a")
	fixture.auth.grant(sidecarId, repoId, sidecar.AclEvsRead)
	token := fixture.token(sidecarId, repoScope(repoId, "r"))
	forms := func(id sidecar.Id) []string {
		return []string{sidecar.EvsKeyId(id), strings.ToUpper(sidecar.EvsKeyId(id)), id.String(), strings.ToUpper(id.String())}
	}
	for _, text := range forms(repoId) {
		if recorder := fixture.serve(http.MethodGet, "/evs/v1/repos/"+text+"/probe", token, nil); recorder.Code != http.StatusOK {
			t.Errorf("%s: %d", text, recorder.Code)
		}
	}
	for _, text := range forms(testId("another repo")) {
		requireRefusal(t, fixture.serve(http.MethodGet, "/evs/v1/repos/"+text+"/probe", token, nil), http.StatusForbidden, protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	}
	for _, text := range []string{"abc", sidecar.EvsKeyId(repoId)[1:], strings.Replace(repoId.String(), "-", "_", 1), "%7B" + repoId.String() + "%7D"} {
		requireRefusal(t, fixture.serve(http.MethodGet, "/evs/v1/repos/"+text+"/probe", token, nil), http.StatusBadRequest, protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
}

func TestEvsEngineWritesItsServiceLogWithOpaqueIdsOnly(t *testing.T) {
	probe := newProbeRoute(http.MethodGet, "/evs/v1/repos/{repo_id}/probe", sidecar.AclEvsRead, false, false, false)
	fixture := newEvsFixture(t, probe.route)
	repoId := testId("repo")
	sidecarId := testId("sidecar-a")
	fixture.auth.grant(sidecarId, repoId, sidecar.AclEvsRead)
	fixture.serve(http.MethodGet, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"/probe", fixture.token(sidecarId, repoScope(repoId, "r")), nil)
	entry := fixture.serviceLog.last()
	if entry.Route != "probe" || entry.Status != http.StatusOK || entry.RepoId != repoId || entry.SidecarId != sidecarId ||
		entry.NetworkId != sidecar.Id(fixture.networkId) {
		t.Errorf("entry %+v", entry)
	}
	// the Logger form holds hex ids and numbers, never a path
	var lines []string
	logger := &capturingLogger{lines: &lines}
	NewLoggerServiceLog(logger).Write(entry)
	if len(lines) != 1 || !strings.Contains(lines[0], sidecar.EvsKeyId(repoId)) || strings.Contains(lines[0], "/evs/v1") {
		t.Errorf("line %q", lines)
	}
	if fixture.host.Metrics.Value("urnetwork_evs_requests_total", "probe", "200") != 1 {
		t.Error("the request was not counted")
	}
}

// A Logger keeping each formatted line.
type capturingLogger struct {
	lines *[]string
}

func (self *capturingLogger) Info(args ...any) {
	*self.lines = append(*self.lines, fmt.Sprint(args...))
}

func (self *capturingLogger) Infof(format string, args ...any) {
	*self.lines = append(*self.lines, fmt.Sprintf(format, args...))
}

func (self *capturingLogger) Warningf(format string, args ...any) {
	*self.lines = append(*self.lines, fmt.Sprintf(format, args...))
}

func (self *capturingLogger) Errorf(format string, args ...any) {
	*self.lines = append(*self.lines, fmt.Sprintf(format, args...))
}

func (self *capturingLogger) V(level int32) sidecar.Verbose {
	return sidecar.NewNoopLogger().V(level)
}

func TestEvsEngineDrainAnswersNewRequests503(t *testing.T) {
	probe := newProbeRoute(http.MethodGet, "/evs/v1/repos/{repo_id}/probe", sidecar.AclEvsRead, false, false, false)
	fixture := newEvsFixture(t, probe.route)
	repoId := testId("repo")
	sidecarId := testId("sidecar-a")
	fixture.auth.grant(sidecarId, repoId, sidecar.AclEvsRead)
	fixture.engine.Drain()
	requireRefusal(t, fixture.serve(http.MethodGet, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"/probe", fixture.token(sidecarId, repoScope(repoId, "r")), nil),
		http.StatusServiceUnavailable, protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE)
}

// The notifier step 8 calls first, holding each Notify where it begins until the test closes release and then
// handing it to the engine's own: a step 8 held at its start, as BarrierPushStep8Before holds one, on both legs. Each
// held commit goes on arrived first. Safe for concurrent use.
type heldCommitNotifier struct {
	inner   EvsCommitNotifier
	arrived chan *EvsCommitted
	release chan struct{}
}

// Holds engine's notifier, set before any commit, so no step 8 reads the field as it changes.
func holdCommitNotifier(engine *EvsEngine) *heldCommitNotifier {
	held := &heldCommitNotifier{
		inner:   engine.notifier,
		arrived: make(chan *EvsCommitted, 16),
		release: make(chan struct{}),
	}
	engine.notifier = held
	return held
}

func (self *heldCommitNotifier) Notify(ctx context.Context, committed *EvsCommitted) (uint64, error) {
	self.arrived <- committed
	select {
	case <-self.release:
	case <-ctx.Done():
		// Close ended the engine's ctx under the held step 8, as it ends one still running
		return 0, ctx.Err()
	}
	return self.inner.Notify(ctx, committed)
}

func (self *heldCommitNotifier) Unsent() (int, chan struct{}) {
	return self.inner.Unsent()
}

// The push fixture with a whole-ref lease, whose hints go to the writer's client, check.clientId, and
// stepEightDrainTimeout, which the drain tests set to a time no other timer of the engine's takes, so a test finds
// Drain's step-8 wait on the clock.
func newDrainFixture(t *testing.T, stepEightDrainTimeout time.Duration) *pushFixture {
	fixture := newPushFixture(t, func(settings *EvsSettings) {
		settings.StepEightDrainTimeout = stepEightDrainTimeout
	})
	fixture.allowSubscribers(1000)
	if recorder := fixture.subscribe(http.MethodPost, fixture.check.signerId, fixture.leaseRequest()); recorder.Code != http.StatusOK {
		t.Fatalf("lease answered %d (%s)", recorder.Code, refusalOf(t, recorder).GetCode())
	}
	return fixture
}

// Runs the engine's Drain on a goroutine of its own. The channel closes once Drain has returned.
func (self *pushFixture) startDrain() chan struct{} {
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		self.engine.Drain()
	}()
	return drained
}

// Returns once the Drain startDrain began waits for step 8: its deadline is on the clock at now plus
// StepEightDrainTimeout, which Drain sets only once no request is in flight and a step 8 or a hint is left, the clock
// standing still meanwhile. Fails the test when Drain returns first.
func (self *pushFixture) awaitStepEightWait(drained chan struct{}) {
	self.t.Helper()
	at := self.clock.Now().Add(self.settings.StepEightDrainTimeout)
	for {
		pending, added := self.clock.WatchTimers()
		if slices.ContainsFunc(pending, func(pendingAt time.Time) bool { return pendingAt.Equal(at) }) {
			return
		}
		select {
		case <-added:
		case <-drained:
			self.t.Fatal("Drain returned with a step 8 or a hint still to come")
		case <-self.ctx.Done():
			self.t.Fatal(self.ctx.Err())
		}
	}
}

// Returns once the Drain startDrain began has returned.
func (self *pushFixture) awaitDrained(drained chan struct{}) {
	self.t.Helper()
	select {
	case <-drained:
	case <-self.ctx.Done():
		self.t.Fatal(self.ctx.Err())
	}
}

// Whether push holds a hint for clientId of the fixture's ref at version, read now, with no wait for step 8.
func (self *pushFixture) pushHolds(clientId sidecar.Id, version uint64) bool {
	self.t.Helper()
	topic := sidecar.PushTopicEvs(self.check.repoId)
	for _, hint := range self.host.Push.Hints(connect.Id(clientId)) {
		if hint.Topic != topic {
			continue
		}
		delta := &protocol.EvsHeadChanged{}
		if err := proto.Unmarshal(hint.Body, delta); err != nil {
			self.t.Fatal(err)
		}
		if sidecar.Id(delta.GetRefId()) == self.check.refId && delta.GetVersion() == version {
			return true
		}
	}
	return false
}

// A commit answered during a drain keeps its step 8, its hint and its stored-byte delta (the e2e evs case's restart,
// whose ledger ran 1287 B short in run 7): its push, in flight when the drain begins, held at the guard's rev/ read,
// commits and is answered once released, and Drain, which no request holds any more, waits for the commit's step 8,
// held where it begins, before it returns. Then push holds the hint, and the usage producer the delta, which its own
// drain sends before Close, as server's evshost drains. Before, Drain returned with the request, and the host's Close
// ended the step 8 under it.
func TestEvsEngineDrainKeepsTheStepEightOfACommitAnsweredDuringIt(t *testing.T) {
	fixture := newDrainFixture(t, 97*time.Second+13*time.Millisecond)
	usage := fixture.engine.deps.Uploads.Usage
	networkId := connect.Id(fixture.check.networkId)
	if err := usage.Drain(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	storedBefore := fixture.host.Quota.StoredDelta(networkId)
	notifier := holdCommitNotifier(fixture.engine)
	requestHeld := make(chan struct{})
	releaseRequest := make(chan struct{})
	var holdOnce sync.Once
	fixture.auth.holdRevocation(func() {
		holdOnce.Do(func() {
			close(requestHeld)
			<-releaseRequest
		})
	})
	plan := fixture.plan()
	fixture.create(plan, "a")
	bodyBytes, err := proto.Marshal(fixture.body(plan))
	if err != nil {
		t.Fatal(err)
	}
	token := fixture.token(fixture.check.signerId)
	answered := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		request := httptest.NewRequestWithContext(fixture.ctx, http.MethodPost, "/evs/v1/repos/"+sidecar.EvsKeyId(fixture.check.repoId)+"/push", bytes.NewReader(bodyBytes))
		request.Header.Set("Authorization", "Bearer "+token)
		recorder := httptest.NewRecorder()
		fixture.engine.Handler().ServeHTTP(recorder, request)
		answered <- recorder
	}()
	<-requestHeld
	drained := fixture.startDrain()
	// the drain has begun with the push in flight, which the guard let past its drain check
	<-fixture.engine.draining
	close(releaseRequest)
	fixture.requireCommitted(<-answered, 1)
	committed := <-notifier.arrived
	fixture.awaitStepEightWait(drained)
	if fixture.pushHolds(fixture.check.clientId, 1) {
		t.Fatal("hinted before the commit's step 8 ran")
	}
	close(notifier.release)
	fixture.awaitDrained(drained)
	if !fixture.pushHolds(fixture.check.clientId, 1) {
		t.Fatal("Drain returned before the commit's hint went to push")
	}
	window, err := EvsHeadWindow(fixture.head().Head)
	if err != nil || len(window) != 1 {
		t.Fatalf("window %v %v", window, err)
	}
	// the host's drain goes on: the usage producer sends its window, then Close
	if err := usage.Drain(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	fixture.engine.Close()
	if recordByteCount := int64(window[0].Place.GetLength()); committed.RecordByteCount != recordByteCount {
		t.Fatalf("step 8 counts %d record bytes, and the record holds %d", committed.RecordByteCount, recordByteCount)
	}
	if stored := fixture.host.Quota.StoredDelta(networkId) - storedBefore; stored != committed.RecordByteCount {
		t.Fatalf("the usage producer sent %d stored bytes for the commit, not its record's %d", stored, committed.RecordByteCount)
	}
}

// A hint waiting out its repo's interval when the drain begins goes to push before Drain returns (§11.10's hint row):
// the second of two commits inside one interval has finished its step 8 with its hint waiting, so the notifier's
// unsent hint alone holds Drain, until the clock passes the interval's end and the hint goes. Before, Drain returned
// at once, and the host's Close ended the engine's ctx under the waiting hint.
func TestEvsEngineDrainHandsAWaitingHintToPush(t *testing.T) {
	fixture := newDrainFixture(t, 97*time.Second+13*time.Millisecond)
	first := fixture.plan()
	fixture.create(first, "a")
	fixture.requireCommitted(fixture.push(first), 1)
	fixture.awaitStepEights()
	second := fixture.plan()
	fixture.create(second, "b")
	fixture.requireCommitted(fixture.push(second), 2)
	fixture.awaitStepEights()
	notifier := fixture.engine.notifier.(*EvsHintNotifier)
	unsent, _ := notifier.Unsent()
	firstHinted, secondHinted := fixture.pushHolds(fixture.check.clientId, 1), fixture.pushHolds(fixture.check.clientId, 2)
	if unsent != 1 || !firstHinted || secondHinted {
		t.Fatalf("before the drain: %d hints unsent, the first commit hinted %t and the second %t", unsent, firstHinted, secondHinted)
	}
	drained := fixture.startDrain()
	fixture.awaitStepEightWait(drained)
	fixture.clock.Advance(notifier.settings.HintPerRepoInterval)
	fixture.awaitDrained(drained)
	if !fixture.pushHolds(fixture.check.clientId, 2) {
		t.Fatal("Drain returned before the waiting hint went to push")
	}
	if unsent, _ := notifier.Unsent(); unsent != 0 {
		t.Fatalf("%d hints unsent once Drain returned", unsent)
	}
}

// Drain's wait for step 8 is bounded: a step 8 that does not finish holds it StepEightDrainTimeout on the engine's
// clock and no longer, and Close then ends that step 8 with the engine's ctx.
func TestEvsEngineDrainWaitsForAStepEightAtMostItsTimeout(t *testing.T) {
	fixture := newDrainFixture(t, 97*time.Second+13*time.Millisecond)
	notifier := holdCommitNotifier(fixture.engine)
	plan := fixture.plan()
	fixture.create(plan, "a")
	fixture.requireCommitted(fixture.push(plan), 1)
	<-notifier.arrived
	drained := fixture.startDrain()
	fixture.awaitStepEightWait(drained)
	fixture.clock.Advance(fixture.settings.StepEightDrainTimeout)
	fixture.awaitDrained(drained)
	if started, finished, _ := fixture.engine.StepEights(); started != finished+1 {
		t.Fatalf("%d step 8s started and %d finished once Drain returned, not the held one alone unfinished", started, finished)
	}
	fixture.engine.Close()
	fixture.awaitStepEights()
	if fixture.pushHolds(fixture.check.clientId, 1) {
		t.Fatal("a step 8 that Close ended hinted all the same")
	}
}

// A step-8 drain timeout that is not positive does not wait: Drain returns with a step 8 still running.
func TestEvsEngineDrainDoesNotWaitForStepEightUnderANonPositiveTimeout(t *testing.T) {
	fixture := newDrainFixture(t, 0)
	notifier := holdCommitNotifier(fixture.engine)
	t.Cleanup(func() { close(notifier.release) })
	plan := fixture.plan()
	fixture.create(plan, "a")
	fixture.requireCommitted(fixture.push(plan), 1)
	<-notifier.arrived
	fixture.engine.Drain()
	if started, finished, _ := fixture.engine.StepEights(); started != finished+1 {
		t.Fatalf("%d step 8s started and %d finished once Drain returned, not the held one alone unfinished", started, finished)
	}
}

func TestEvsEngineIsReadyOnceItsFirstClusterAnswers(t *testing.T) {
	fixture := newEvsFixture(t)
	for {
		count, changed := fixture.engine.Probes()
		if 0 < count {
			break
		}
		<-changed
	}
	if !fixture.engine.Ready() {
		t.Error("not ready with its first cluster answering")
	}
	fixture.engine.Close()
	if fixture.engine.Ready() {
		t.Error("ready once closed")
	}
}

// §22.5's "no key prefixes another": every family's keys for a few ids and paths, entries beside their children,
// and no key a prefix of any other.
func TestEvsObjectKeysNoKeyPrefixesAnother(t *testing.T) {
	repoId := testId("repo")
	otherRepoId := testId("repo-2")
	refId := testId("ref")
	tokenA := sidecar.EvsToken(testId("token-a"))
	tokenB := sidecar.EvsToken(testId("token-b"))
	segmentId := [32]byte{1, 2, 3}
	mapSha256 := make([]byte, 32)
	keys := []string{
		RepoKey(repoId), RepoKey(otherRepoId),
		HeadKey(repoId, refId), HeadKey(otherRepoId, refId),
		LogPageKey(repoId, refId, 0), LogPageKey(repoId, refId, 1), LogPageKey(repoId, refId, 10),
		BatchKey(BatchMinute(sidecartest.DefaultClockStart()), 7, 0), BatchKey(BatchMinute(sidecartest.DefaultClockStart()), 7, 1),
		IndexEntryKey(repoId, refId, 1, sidecar.EvsTokenPath{tokenA}),
		IndexEntryKey(repoId, refId, 1, sidecar.EvsTokenPath{tokenA, tokenB}),
		IndexEntryKey(repoId, refId, 1, sidecar.EvsTokenPath{tokenB}),
		IndexEntryKey(repoId, refId, 2, sidecar.EvsTokenPath{tokenA}),
		SlotKey(repoId, testId("slot")), ParcelKey(repoId, testId("parcel")),
		PathMapKey(repoId, refId, 2, mapSha256, 1), PathMapKey(repoId, refId, 2, mapSha256, 2),
		PidxKey(repoId, refId, 1, testId("container")), PidxKey(repoId, refId, 65, testId("container")),
		SpidxKey(repoId, 0), SpidxKey(repoId, 1), DropsKey(repoId),
		SegmentKey(repoId, segmentId), PackKey(repoId, testId("pack")),
		DropscanKey(repoId, testId("job"), "snap"), DropscanKey(repoId, testId("job"), "cand"),
		DropscanKey(repoId, testId("job"), "mark"), DropscanKey(repoId, testId("job"), "del"), DropscanKey(repoId, testId("job"), "held"),
		sidecar.EvsPlaceKey(repoId), sidecar.EvsPlaceKey(otherRepoId),
	}
	for i, key := range keys {
		for j, other := range keys {
			if i != j && strings.HasPrefix(other, key) {
				t.Errorf("%s prefixes %s", key, other)
			}
		}
		if 1024 < len(key) {
			t.Errorf("%s past MinIO's 1,024 B", key)
		}
	}
	// a LIST of a directory's children lists its subtree and not the directory's own entry
	children := IndexChildrenPrefix(repoId, refId, 1, sidecar.EvsTokenPath{tokenA})
	if !strings.HasPrefix(IndexEntryKey(repoId, refId, 1, sidecar.EvsTokenPath{tokenA, tokenB}), children) ||
		strings.HasPrefix(IndexEntryKey(repoId, refId, 1, sidecar.EvsTokenPath{tokenA}), children) {
		t.Errorf("children prefix %s", children)
	}
	// the deepest entry, 32 components, within 1,024 B (plan-EVS1-format-bytes#9: 956 B)
	deep := make(sidecar.EvsTokenPath, sidecar.EvsTokenPathMaxLength)
	for i := range deep {
		deep[i] = tokenA
	}
	if key := IndexEntryKey(repoId, refId, 1, deep); 956 < len(key) {
		t.Errorf("the deepest entry key is %d bytes", len(key))
	}
	// pidx/ keys under a ref have one length
	if len(PidxKey(repoId, refId, 1, testId("c"))) != len(PidxKey(repoId, refId, 1<<40, testId("d"))) {
		t.Error("pidx/ keys of two lengths")
	}
	tokenPath, err := IndexEntryTokenPath(IndexEpochPrefix(repoId, refId, 1), IndexEntryKey(repoId, refId, 1, sidecar.EvsTokenPath{tokenA, tokenB}))
	if err != nil || !tokenPath.Equal(sidecar.EvsTokenPath{tokenA, tokenB}) {
		t.Errorf("token path back from a key: %v %v", tokenPath, err)
	}
	if slices.Contains(keys, "") {
		t.Error("an empty key")
	}
}

func TestEvsBatchKeysNameTheirUtcHourAndMinute(t *testing.T) {
	at := time.Date(2026, time.November, 6, 16, 30, 59, 0, time.UTC)
	if key := BatchKey(BatchMinute(at), 0xa, 0xb); key != "pb/2026110616/30/0000000a-0000000b" {
		t.Errorf("key %s", key)
	}
}

// The route table a host reads is the router's, in its order, with every handler withheld: a copy changed by its
// reader changes nothing the engine serves.
func TestEvsEngineRoutesAreTheRoutersTableWithNoHandler(t *testing.T) {
	probe := newProbeRoute(http.MethodGet, "/evs/v1/repos/{repo_id}/probe", sidecar.AclEvsRead, false, false, false)
	fixture := newEvsFixture(t, probe.route)
	routes := fixture.engine.Routes()
	names := []string{}
	for _, route := range routes {
		if route.Serve != nil {
			t.Errorf("%s %s: a handler past the guard", route.Method, route.Pattern)
		}
		names = append(names, route.Method+" "+route.Pattern)
	}
	want := []string{
		"PUT /evs/v1/repos/{repo_id}",
		"PUT /evs/v1/repos/{repo_id}/segments/{segment_id}",
		"POST /evs/v1/repos/{repo_id}/push",
		"POST /evs/v1/repos/{repo_id}/push/{push_id}/{part}",
		"POST /evs/v1/repos/{repo_id}/push/{push_id}/lease",
		"POST /evs/v1/repos/{repo_id}/read",
		"GET /evs/v1/repos/{repo_id}/refs",
		"GET /evs/v1/repos/{repo_id}/log",
		"POST /evs/v1/subscriptions",
		"GET /evs/v1/subscriptions",
		"DELETE /evs/v1/subscriptions",
		"POST /evs/v1/repos/{repo_id}/path-epoch",
		"POST /evs/v1/repos/{repo_id}/path-epoch/block",
		"POST /evs/v1/repos/{repo_id}/slots/delete",
		"GET /evs/v1/repos/{repo_id}",
		"DELETE /evs/v1/repos/{repo_id}",
		"POST /evs/v1/repos/{repo_id}/restore",
		"POST /evs/v1/repos/{repo_id}/activate",
		"PUT /evs/v1/repos/{repo_id}/activate/migration",
		"POST /evs/v1/repos/{repo_id}/activate/migration",
		"GET /evs/v1/repos/{repo_id}/activate/migration",
		"POST /evs/v1/repos/{repo_id}/reseed",
		"GET /evs/v1/repos/{repo_id}/drops",
		"POST /evs/v1/repos/{repo_id}/drops/preview",
		"GET /evs/v1/repos/{repo_id}/drops/preview/{preview_id}",
		"POST /evs/v1/repos/{repo_id}/migrate",
		"GET /evs/v1/repos/{repo_id}/objects",
		"POST /evs/v1/repos/{repo_id}/move",
		"POST /evs/v1/repos/{repo_id}/move/migration",
		"POST /evs/v1/repos/{repo_id}/move/proof",
		"GET /evs/v1/store/objects",
		"GET /evs/v1/store/object/{key...}",
		"POST /evs/v1/active-repos",
		"GET /evs/v1/repos/{repo_id}/probe",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("routes %v, want %v", names, want)
	}
	for _, route := range routes {
		if route.Name == "" || route.Name == "probe" {
			continue
		}
		if route.Name != route.Method+" "+route.Pattern {
			t.Errorf("route %s named %s: not its method and pattern", route.Method+" "+route.Pattern, route.Name)
		}
	}
	routes[0].Pattern = "/evs/v1/elsewhere"
	if again := fixture.engine.Routes(); again[0].Pattern != "/evs/v1/repos/{repo_id}" {
		t.Errorf("a reader's change reached the engine's table: %s", again[0].Pattern)
	}
	// the probe still answers through the guard, and only there
	repoId := testId("repo-1")
	if recorder := fixture.serve(http.MethodGet, "/evs/v1/repos/"+sidecar.EvsKeyId(repoId)+"/probe", "", nil); recorder.Code != http.StatusUnauthorized || probe.calls != 0 {
		t.Errorf("an unauthenticated probe answered %d after %d calls", recorder.Code, probe.calls)
	}
}

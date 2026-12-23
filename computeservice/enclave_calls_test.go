// An agents' enclave's own calls at the broker (DESIGN-COMPUTE §9.4, §11.4), from the caller the real authorization
// state reads of a signed admission: the routes that take them, whom they count to, whose rules hold them, and what of
// its sponsor's network an enclave never reaches.

package computeservice

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// An agents' enclave of a member's that was lost and restarted, and its sponsor's own device, as the real state reads
// both.
type testEnclaveCallers struct {
	clock     *sidecartest.FakeClock
	sponsorId sidecar.Id
	lostId    sidecar.Id
	enclave   *ComputeCaller
	laptop    *ComputeCaller
}

// The callers of a network under policy, "" the one it is made with. Its first head turned on the features under which
// rules answer for a member's models (config_bootstrap.go).
func newTestEnclaveCallers(t *testing.T, policy string) *testEnclaveCallers {
	t.Helper()
	net := sidecartest.NewNet(t.Context(), nil)
	t.Cleanup(net.Close)
	tier, err := net.AdmissionTier()
	if err != nil {
		t.Fatal(err)
	}
	tier.AclCompile = sidecartest.AclAdmissionCompile
	network := sidecartest.NewAdmissionNet(t, tier)
	t.Cleanup(network.Close)
	sponsorId, device := network.ConsentedMember("enclave sponsor")
	if state := network.State(); !state.AuthFeatureOn(sidecar.AuthFeatureEnclaves) || !state.AuthFeatureOn(sidecar.AuthFeatureComputePolicy) {
		t.Fatal("the network was made without the enclaves' features")
	}
	if policy != "" {
		network.SaveAclPolicy([]byte(policy), nil)
	}
	incarnation := func(label string) *sidecartest.AdmissionDevice {
		runner := network.Device(label, sidecar.Id{})
		tags := []sidecar.Id{sidecar.EnclaveTagAtom(), sidecar.EnclaveIdTagAtom(network.Id("restarted enclave"))}
		admit := network.Admission(runner, tags, false, network.Clock().Now().Add(time.Hour).UnixMilli(), uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_ENCLAVE))
		admit.MemberId = sponsorId.Bytes()
		network.MustLand(network.Sign(device, bridge.SignedType_SIGNED_SIDECAR_ADMIT, admit))
		return runner
	}
	lost := incarnation("incarnation 1")
	network.MustLand(network.Sign(lost, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		network.Revocation(lost, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED, 0)))
	standing := incarnation("incarnation 2")
	config := network.State()
	acl, err := config.Acl()
	if err != nil {
		t.Fatal(err)
	}
	gate := newTestComputeGate()
	gate.snapshots[network.NetworkId()] = &sidecar.AclGateSnapshot{Pin: config.Pin(), Config: config, Acl: acl}
	state := NewComputeAuthState(gate, &testComputeRevocations{}, network.Clock())
	self := &testEnclaveCallers{clock: network.Clock(), sponsorId: sponsorId, lostId: lost.SidecarId}
	read := func(sidecarId sidecar.Id) *ComputeCaller {
		caller, answer := state.Caller(testComputePrincipal(network.NetworkId(), sidecarId))
		if answer != ComputeAuthAllowed {
			t.Fatalf("the state answers %v", answer)
		}
		return caller
	}
	self.enclave, self.laptop = read(standing.SidecarId), read(device.SidecarId)
	return self
}

// Loads the callers' network into fixture and has its token and requests be caller's from now on.
func (self *testEnclaveCallers) serveAs(t *testing.T, fixture *computeFixture, caller *ComputeCaller) {
	t.Helper()
	networkId := connect.Id(caller.NetworkId)
	fixture.authState.load(caller.NetworkId, ComputeFeaturesImplemented)
	fixture.authState.admit(caller)
	fixture.gates.AddServiceNetworks(sidecar.ServiceGateCompute, networkId)
	fixture.abuse.Set(networkId, sidecar.AbuseStandingStandard, true)
	fixture.networkId, fixture.clientId, fixture.sidecarId, fixture.memberId = caller.NetworkId, caller.ClientId, caller.SidecarId, caller.MemberId
	if behind := self.clock.Now().Sub(fixture.clock.Now()); 0 < behind {
		fixture.clock.Advance(behind)
	}
}

// Every design route by whether an enclave calls it. A route added without a decision here fails, since what an
// enclave may call is its sponsor's money and their network's state.
func TestComputeEnclaveCallsItsRoutesAlone(t *testing.T) {
	calls := map[string]bool{
		ComputeRouteCatalog: true, ComputeRouteTunnel: true, ComputeRouteInferPrepare: true, ComputeRouteInfer: true,
		ComputeRouteInferDispute: true, ComputeRouteInferAuthorize: true, ComputeRouteInferSettle: true,
		ComputeRouteSearchAuthorize: true, ComputeRouteSearchOutcomes: true, ComputeRouteBudgetRaise: true,
		ComputeRouteEnclaveGet: true,
	}
	callers := newTestEnclaveCallers(t, "")
	counting := &countingComputeHandler{}
	fixture := newComputeFixture(t, &computeFixtureOptions{handlers: countingComputeHandlers(counting), approvalGate: &fakeComputeApprovalGate{}})
	callers.serveAs(t, fixture, callers.enclave)
	unsponsored := *callers.enclave
	unsponsored.SponsorId = sidecar.Id{}
	untagged := *callers.enclave
	untagged.EnclaveTagId = sidecar.Id{}
	served := 0
	for _, route := range computeRouteDesign() {
		if route.Auth != ComputeRouteAuthSidecar {
			continue
		}
		if route.EnclaveCalls != calls[route.Name] {
			t.Errorf("%s takes an enclave's call: %t, want %t", route.Name, route.EnclaveCalls, calls[route.Name])
		}
		// its own row is the enclave engine's, which this fixture has none of
		want := route.EnclaveCalls && route.Name != ComputeRouteEnclaveGet
		path := strings.ReplaceAll(route.Pattern, "{id}", sidecar.EvsKeyId(testComputeId("enclave-1")))
		serve := func(caller *ComputeCaller) (int, ComputeRefusalCode) {
			fixture.authState.admit(caller)
			recorder := fixture.serve(route.Method, path, fixture.token(), "", map[string]string{ComputeIdempotencyKeyHeader: "effect-key-1"})
			if recorder.Code == http.StatusOK {
				return recorder.Code, ""
			}
			return recorder.Code, computeRefusalCodeOf(recorder)
		}
		status, code := serve(callers.enclave)
		if want {
			served += 1
		}
		if want && status != http.StatusOK || !want && (status != http.StatusForbidden || code != ComputeRefusalScope) {
			t.Errorf("%s answers an enclave %d %s", route.Name, status, code)
		}
		if counting.count() != served {
			t.Fatalf("%s ran its handler: %d runs, want %d", route.Name, counting.count(), served)
		}
		// one the verified state names no payer or no enclave for takes nothing
		for _, caller := range []*ComputeCaller{&unsponsored, &untagged} {
			if status, code := serve(caller); status != http.StatusForbidden || code != ComputeRefusalScope {
				t.Errorf("%s answers an enclave with no sponsor or tag %d %s", route.Name, status, code)
			}
		}
		if counting.count() != served {
			t.Fatalf("%s ran for a caller no one pays for", route.Name)
		}
	}
	if served != len(calls)-1 {
		t.Errorf("%d routes served", served)
	}
}

// Whom a caller's charges count to, and that an enclave stays no member for everything else.
func TestComputeCallerChargedMember(t *testing.T) {
	callers := newTestEnclaveCallers(t, "")
	if charged := callers.enclave.ChargedMemberId(); charged == nil || *charged != callers.sponsorId {
		t.Errorf("the enclave's charges count to %v", charged)
	}
	if callers.enclave.MemberId != (sidecar.Id{}) || callers.enclave.Role != bridge.MemberRole_MEMBER_ROLE_UNSPECIFIED || callers.enclave.Consented {
		t.Errorf("the enclave acts for its sponsor: %+v", callers.enclave)
	}
	if charged := callers.laptop.ChargedMemberId(); charged == nil || *charged != callers.sponsorId {
		t.Errorf("the laptop's charges count to %v", charged)
	}
	tagged := &ComputeCaller{SidecarId: testComputeId("agent"), TagIds: []sidecar.Id{testComputeId("tag:ci")}}
	if charged := tagged.ChargedMemberId(); charged != nil {
		t.Errorf("an ordinary tagged sidecar's charges count to %v", charged)
	}
	if ids, ok := computeEnclaveIncarnationIds(callers.enclave, callers.clock.Now()); !ok || !slices.Equal(ids, []sidecar.Id{callers.lostId}) {
		t.Errorf("the enclave's other incarnations are %v %t", ids, ok)
	}
	if ids, ok := computeEnclaveIncarnationIds(callers.enclave, callers.clock.Now().AddDate(0, 2, 0)); !ok || len(ids) != 0 {
		t.Errorf("incarnations of a month gone by count: %v %t", ids, ok)
	}
	if ids, ok := computeEnclaveIncarnationIds(callers.laptop, callers.clock.Now()); !ok || ids != nil {
		t.Errorf("a laptop has incarnations: %v %t", ids, ok)
	}
	unread := *callers.enclave
	unread.Snapshot = nil
	if _, ok := computeEnclaveIncarnationIds(&unread, callers.clock.Now()); ok {
		t.Error("an enclave with no verified state has its incarnations read")
	}
}

// A direct call of an enclave is held as its sponsor's spend on its own budgets, its lost incarnation named beside it.
func TestAuthorizeCountsAnEnclavesCallToItsSponsor(t *testing.T) {
	callers := newTestEnclaveCallers(t, "")
	world := newTestDirectWorld(t, nil)
	callers.serveAs(t, world.fixture, callers.enclave)
	request := world.request(testComputeId("request-1"), "body")
	world.requireSigned(request, world.answer(world.authorize(request)))
	holds, _, _ := world.ledger.state()
	if len(holds) != 1 {
		t.Fatalf("%d holds", len(holds))
	}
	hold := holds[0]
	if hold.SidecarId != callers.enclave.SidecarId || hold.MemberId == nil || *hold.MemberId != callers.sponsorId || !hold.Tagged ||
		!slices.Equal(hold.IncarnationIds, []sidecar.Id{callers.lostId}) {
		t.Fatalf("the hold %+v", hold)
	}
}

// Where no rule lets the sponsor run the model, the enclave's call is refused before anything is held or signed.
func TestAuthorizeRefusesAnEnclaveWhatNoRuleLetsItsSponsor(t *testing.T) {
	callers := newTestEnclaveCallers(t, `{"grants": [
		{"src": ["autogroup:admin"], "dst": ["model:*"], "allow": ["infer"]},
		{"src": ["autogroup:member"], "dst": ["autogroup:member"], "allow": ["dial"]}]}`)
	world := newTestDirectWorld(t, nil)
	callers.serveAs(t, world.fixture, callers.enclave)
	requireDirectRefusal(t, world.authorize(world.request(testComputeId("request-1"), "body")), ComputeRefusalModelRefused, ComputeDirectRefusedRule)
	if holds, _, _ := world.ledger.state(); len(holds) != 0 || len(world.signer.signed()) != 0 {
		t.Fatalf("%d holds, %d signatures", len(holds), len(world.signer.signed()))
	}
}

// An enclave settles the calls it authorized and no one else's of the network, whose usage and charge a settlement
// answers.
func TestSettleRefusesAnEnclaveAnothersCall(t *testing.T) {
	callers := newTestEnclaveCallers(t, "")
	world := newTestSettleWorld(t, nil)
	callers.serveAs(t, world.fixture, callers.laptop)
	request, answer := world.admit(testComputeId("request-laptop"), "the laptop's body", 1)
	usage := &ComputeUsage{State: ComputeUsageFinished, ModelId: testDirectModel, InputTokens: 100, OutputTokens: 10}
	world.adapter.answer(request.GetNonce(), usage)
	callers.serveAs(t, world.fixture, callers.enclave)
	requireDirectRefusal(t, world.settle(testSettleRequestOf(request, answer, nil)), ComputeRefusalInvalid, ComputeDirectInvalidTag)
	if settled, _ := world.settled(answer.GetOpKey()); settled != nil {
		t.Fatalf("the enclave settled the laptop's call: %+v", settled)
	}
	own, ownAnswer := world.admit(testComputeId("request-enclave"), "the enclave's body", 1)
	world.adapter.answer(own.GetNonce(), usage)
	world.settleAnswer(world.settle(testSettleRequestOf(own, ownAnswer, nil)))
	if settled, _ := world.settled(ownAnswer.GetOpKey()); settled == nil {
		t.Fatal("the enclave's own call did not settle")
	}
	callers.serveAs(t, world.fixture, callers.laptop)
	world.settleAnswer(world.settle(testSettleRequestOf(request, answer, nil)))
}

// A search of an enclave counts as its direct calls do.
func TestSearchAdmitCountsAnEnclavesSearchToItsSponsor(t *testing.T) {
	callers := newTestEnclaveCallers(t, "")
	fixture := newComputeSearchFixture(t, nil)
	callers.serveAs(t, fixture.computeFixture, callers.enclave)
	fixture.ledger.fund(fixture.networkId, 10*model.ComputeCreditNanoUsd)
	fixture.ledger.setClause(fixture.networkId, true)
	recorder, _ := fixture.authorize(fixture.request(testSearchRequestId("enclave"), 1))
	if recorder.Code != http.StatusOK {
		t.Fatalf("answered %d %s", recorder.Code, recorder.Body.String())
	}
	holds := fixture.ledger.holdList()
	if len(holds) != 1 {
		t.Fatalf("%d holds", len(holds))
	}
	hold := holds[0]
	if hold.SidecarId != callers.enclave.SidecarId || hold.MemberId == nil || *hold.MemberId != callers.sponsorId || !hold.Tagged ||
		!slices.Equal(hold.IncarnationIds, []sidecar.Id{callers.lostId}) {
		t.Fatalf("the hold %+v", hold)
	}
}

// An enclave reaches a provider's evidence host, and never a setup address, its sponsor's other enclaves' among them:
// the allowlist is not even asked.
func TestTunnelRefusesAnEnclaveEverySetupAddress(t *testing.T) {
	callers := newTestEnclaveCallers(t, "")
	world := newTestTunnelWorld(t, nil)
	callers.serveAs(t, world.fixture, callers.enclave)
	world.allowlist.set(testTunnelSetup, &testTunnelAllowlistEntry{networkId: callers.enclave.NetworkId, enclaveId: testComputeId("enclave-1"), state: "attesting"})
	tunnel, _ := world.device(world.fixture.token())
	_, err := tunnel.DialRaw(context.Background(), testTunnelSetup)
	requireTunnelRefusal(t, err, http.StatusForbidden, ComputeRefusalTunnelRefused)
	world.allowlist.stateLock.Lock()
	asked := len(world.allowlist.askedNetworks)
	world.allowlist.stateLock.Unlock()
	if asked != 0 || world.dialer.dialCount() != 0 {
		t.Fatalf("asked %d times, dialed %d", asked, world.dialer.dialCount())
	}
	conn, err := tunnel.DialTls(context.Background(), testTunnelEvidence)
	if err != nil {
		t.Fatalf("the evidence host: %v", err)
	}
	conn.Close()
}

// Named apart, since a field named Redis would hide the Env's method.
type testBudgetReadRedis = operator.Redis

// An Env whose Redis answers a budget read alone, and whose database does not answer.
type testBudgetReadEnv struct {
	operator.Env
	testBudgetReadRedis
	clock operator.Clock
	// the reply's values
	counted []string
	keys    []string
}

var errTestBudgetReadDb = errors.New("the test's database does not answer")

func (self *testBudgetReadEnv) Clock() (operator.Clock, error) { return self.clock, nil }

func (self *testBudgetReadEnv) Redis() (operator.Redis, error) { return self, nil }

func (self *testBudgetReadEnv) Db() (operator.Db, error) { return nil, errTestBudgetReadDb }

func (self *testBudgetReadEnv) RunScript(ctx context.Context, script *operator.RedisScript, keys []string, args []string) (*operator.RedisReply, error) {
	self.keys = keys
	reply := &operator.RedisReply{Kind: operator.RedisReplyArray}
	for _, value := range self.counted {
		reply.Replies = append(reply.Replies, &operator.RedisReply{Kind: operator.RedisReplyBulk, Bulk: []byte(value)})
	}
	return reply, nil
}

// A restarted enclave's own budget is what its other incarnations left of the day and the month, never a fresh one:
// spent past, it is zero, and where their spend cannot be read there are no lines to hold a call by.
func TestComputeCallBudgetsCountAnEnclavesIncarnations(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	env := &testBudgetReadEnv{clock: sidecartest.NewFakeClock(sidecartest.DefaultClockStart())}
	enclaveId, lostId := testComputeId("incarnation-2"), testComputeId("incarnation-1")
	budgets := func(incarnationIds []sidecar.Id) *computeCallBudgets {
		return &computeCallBudgets{
			networkId: testComputeId("network-a"), caller: &model.ComputeBudgetCaller{SidecarId: enclaveId, Tagged: true},
			incarnationIds: incarnationIds, counted: computeCountedBudgets(settings),
		}
	}
	const usd = int64(1_000_000_000)
	cases := []struct {
		name       string
		counted    []string
		day, month int64
	}{
		{name: "nothing spent", counted: []string{"3", "", "", "", "", ""}, day: settings.DefaultAgentDayNanoUsd, month: settings.DefaultAgentMonthNanoUsd},
		{name: "a charge and an open call", counted: []string{"3", "", "1000000000", "2000000000", "1000000000", "12000000000"},
			day: settings.DefaultAgentDayNanoUsd - 3*usd, month: settings.DefaultAgentMonthNanoUsd - 13*usd},
		{name: "past the day", counted: []string{"3", "", "0", "900000000000", "0", "900000000000"}, day: 0, month: 0},
	}
	for _, c := range cases {
		env.counted = c.counted
		lines, err := budgets([]sidecar.Id{lostId}).lines(env, t.Context(), settings)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		lines = testCappedBudgetLines(lines)
		if len(lines) != 2 || lines[0].Period != model.ComputeBudgetPeriodDay || lines[1].Period != model.ComputeBudgetPeriodMonth ||
			lines[0].CapNanoUsd != c.day || lines[1].CapNanoUsd != c.month {
			t.Errorf("%s: lines %+v %+v", c.name, lines[0], lines[1])
		}
		for _, line := range lines {
			if line.SubjectId != enclaveId || line.Budget != model.ComputeBudgetTagged {
				t.Errorf("%s: the line %+v is not the caller's own", c.name, line)
			}
		}
	}
	for _, counted := range [][]string{{"", "", "", "", "", ""}, {"3", "1", "1", "1", "1", "1"}} {
		env.counted = counted
		if lines, err := budgets([]sidecar.Id{lostId}).lines(env, t.Context(), settings); err == nil {
			t.Errorf("a projection that does not stand gives the lines %+v", lines)
		}
	}
	env.keys = nil
	if lines, err := budgets(nil).lines(env, t.Context(), settings); err != nil || len(testCappedBudgetLines(lines)) != 2 || lines[0].CapNanoUsd != settings.DefaultAgentDayNanoUsd || env.keys != nil {
		t.Errorf("a first incarnation's lines %+v %v, read %v", lines, err, env.keys)
	}
}

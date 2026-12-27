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

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/model"
	"github.com/urnetwork/sidecar/protocol"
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
	// The two's identities, whose keys sign for them.
	enclaveDevice *sidecartest.AdmissionDevice
	laptopDevice  *sidecartest.AdmissionDevice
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
	self := &testEnclaveCallers{clock: network.Clock(), sponsorId: sponsorId, lostId: lost.SidecarId, enclaveDevice: standing, laptopDevice: device}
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
		ComputeRouteSearchAdmission: true, ComputeRouteSearchAuthorize: true, ComputeRouteSearchOutcomes: true, ComputeRouteBudgetRaise: true,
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

// Where the cache lost the broker's record of a call, its settlement tag vouches for it alone, so an enclave's
// settlement is held to the call's committed row: its own settles, and another's of the network is refused with
// nothing charged, as is one whose row does not read.
func TestSettleHoldsAnEnclaveToTheRowOfALostRecord(t *testing.T) {
	callers := newTestEnclaveCallers(t, "")
	world := newTestSettleWorld(t, nil)
	usage := &ComputeUsage{State: ComputeUsageFinished, ModelId: testDirectModel, InputTokens: 100, OutputTokens: 10}
	callers.serveAs(t, world.fixture, callers.laptop)
	request, answer := world.admit(testComputeId("request-laptop"), "the laptop's body", 1)
	world.adapter.answer(request.GetNonce(), usage)
	callers.serveAs(t, world.fixture, callers.enclave)
	own, ownAnswer := world.admit(testComputeId("request-enclave"), "the enclave's body", 1)
	world.adapter.answer(own.GetNonce(), usage)
	world.fixture.redis.LoseKeys("{cmpd_")
	requireDirectRefusal(t, world.settle(testSettleRequestOf(request, answer, nil)), ComputeRefusalInvalid, ComputeDirectInvalidTag)
	if settled, _ := world.settled(answer.GetOpKey()); settled != nil {
		t.Fatalf("the enclave settled the laptop's call: %+v", settled)
	}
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

// An enclave disputes its own charges alone: one that names another sidecar's of the network's is refused and counts
// nothing toward the network's day of disputes, and one whose row does not read is refused too.
func TestDisputeTakesAnEnclavesOwnChargesAlone(t *testing.T) {
	callers := newTestEnclaveCallers(t, "")
	world := newTestDisputeWorld(t)
	ledger := newTestDirectLedger()
	world.fixture.engine.deps.DirectLedger = ledger
	own, laptops := testDisputeOf(testComputeId("the enclave's call")), testDisputeOf(testComputeId("the laptop's call"))
	own.ChargeId, laptops.ChargeId = testComputeId("the enclave's charge").Bytes(), testComputeId("the laptop's charge").Bytes()
	hold := func(dispute *protocol.InferDispute, caller *ComputeCaller) {
		ledger.open[sidecar.Id(dispute.GetChargeId())] = &ComputeDirectHoldRequest{NetworkId: caller.NetworkId, SidecarId: caller.SidecarId}
	}
	hold(own, callers.enclave)
	hold(laptops, callers.laptop)
	callers.serveAs(t, world.fixture, callers.enclave)
	requireComputeRefusal(t, world.dispute(world.fixture.token(), laptops), http.StatusBadRequest, ComputeRefusalInvalid)
	ledger.err = errors.New("the test's ledger does not answer")
	requireComputeRefusal(t, world.dispute(world.fixture.token(), own), http.StatusServiceUnavailable, ComputeRefusalUnavailable)
	ledger.err = nil
	if !world.recorded(world.dispute(world.fixture.token(), own)) {
		t.Fatal("the enclave's dispute of its own charge was not recorded")
	}
	callers.serveAs(t, world.fixture, callers.laptop)
	if !world.recorded(world.dispute(world.fixture.token(), laptops)) {
		t.Fatal("the laptop's dispute was not recorded")
	}
}

// Booking deletes a call's row within seconds and keeps its charge, so an enclave's dispute that comes after it is
// recorded as one before it is, and another sidecar's booked charge is refused still.
func TestDisputeTakesAnEnclavesBookedCharge(t *testing.T) {
	callers := newTestEnclaveCallers(t, "")
	world := newTestDisputeWorld(t)
	ledger := newTestDirectLedger()
	world.fixture.engine.deps.DirectLedger = ledger
	own, laptops := testDisputeOf(testComputeId("the enclave's call")), testDisputeOf(testComputeId("the laptop's call"))
	own.ChargeId, laptops.ChargeId = testComputeId("the enclave's charge").Bytes(), testComputeId("the laptop's charge").Bytes()
	book := func(dispute *protocol.InferDispute, caller *ComputeCaller) {
		chargeId := sidecar.Id(dispute.GetChargeId())
		ledger.open[chargeId] = &ComputeDirectHoldRequest{NetworkId: caller.NetworkId, SidecarId: caller.SidecarId}
		ledger.book(chargeId)
	}
	book(own, callers.enclave)
	book(laptops, callers.laptop)
	callers.serveAs(t, world.fixture, callers.enclave)
	requireComputeRefusal(t, world.dispute(world.fixture.token(), laptops), http.StatusBadRequest, ComputeRefusalInvalid)
	if !world.recorded(world.dispute(world.fixture.token(), own)) {
		t.Fatal("the enclave's dispute of its own booked charge was not recorded")
	}
}

// An enclave's budget rises only by a person's decision (§9.7, §16.6): on the network's own verified state, its
// sponsor's laptop's decision for its request spends, and one the enclave signed itself never does, as a device or
// for its harness, since it is no approving device of the sponsor it would name.
func TestEnclaveRaisesItsBudgetByItsSponsorsDecisionAlone(t *testing.T) {
	callers := newTestEnclaveCallers(t, "")
	signer := func(device *sidecartest.AdmissionDevice) testBudgetRaiseDevice {
		return testBudgetRaiseDevice{sidecarId: device.SidecarId, memberId: callers.sponsorId, key: sidecartest.SigningKeyOf(device.Key)}
	}
	enclave, laptop := signer(callers.enclaveDevice), signer(callers.laptopDevice)
	world := &testBudgetRaiseWorld{laptop: enclave, state: &testBudgetRaiseState{pin: callers.enclave.Snapshot.Config.Pin()}}
	action := testBudgetRaiseAction(t, callers.enclave.SidecarId.Bytes(), 1, 10_000_000_000)
	now := callers.clock.Now()
	spend := func(by testBudgetRaiseDevice, channel protocol.ApprovalChannel) error {
		approvalId := testComputeId("the enclave's raise")
		signed := world.decisionOn(t, action, approvalId, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE, now.Add(time.Hour), by, channel)
		decision, err := sidecar.ParseStoredApprovalDecision(signed)
		if err != nil {
			t.Fatal(err)
		}
		_, err = computeBudgetRaiseSpend(callers.enclave, &computeBudgetRaiseParsed{
			decisions: []*sidecar.StoredApprovalDecision{decision}, action: action, approvalId: approvalId,
		}, computeBudgetRaiseConfigState)(now)
		return err
	}
	if err := spend(laptop, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE); err != nil {
		t.Fatalf("the sponsor's laptop's decision: %v", err)
	}
	for _, channel := range []protocol.ApprovalChannel{
		protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalChannel_APPROVAL_CHANNEL_HARNESS,
	} {
		var refusal *computeBudgetRaiseRefusal
		if err := spend(enclave, channel); !errors.As(err, &refusal) || refusal.code != sidecar.SpendRefusalSigner {
			t.Errorf("the enclave's own on %s: %v", channel, err)
		}
	}
}

// A restarted enclave's own budget counts its other incarnations beside it, at the cap whole, the defaults' or the
// policy's: what they spent is read where the cap is checked. No other line of its call names them, and a first
// incarnation's names nobody.
func TestComputeCallBudgetsCountAnEnclavesIncarnations(t *testing.T) {
	settings := model.DefaultComputeLedgerSettings()
	enclaveId, lostId, agentId, sponsorId := testComputeId("incarnation-2"), testComputeId("incarnation-1"), testComputeId("agent"), testComputeId("sponsor")
	policy := []*protocol.AclComputeBudgetRow{testBudgetRow(sidecar.AclComputeBudgetPerSubject, 3, 0), testBudgetRow(sidecar.AclComputeBudgetPerMember, 4, 0)}
	for _, c := range []struct {
		name           string
		policy         []*protocol.AclComputeBudgetRow
		incarnationIds []sidecar.Id
		day            int64
	}{
		{name: "the defaults", incarnationIds: []sidecar.Id{lostId}, day: settings.DefaultAgentDayNanoUsd},
		{name: "a policy's", policy: policy, incarnationIds: []sidecar.Id{lostId}, day: 3_000_000_000},
		{name: "a first incarnation", incarnationIds: []sidecar.Id{}, day: settings.DefaultAgentDayNanoUsd},
	} {
		lines, err := (&computeCallBudgets{
			networkId: testComputeId("network-a"), caller: &model.ComputeBudgetCaller{SidecarId: enclaveId, AgentId: &agentId, Tagged: true},
			memberId: &sponsorId, policy: c.policy, incarnationIds: c.incarnationIds,
		}).lines(settings)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		own := map[model.ComputeBudgetPeriod]int64{}
		for _, line := range lines {
			if line.Budget != model.ComputeBudgetTagged {
				if line.Beside != nil {
					t.Errorf("%s: the line %+v counts the enclave's other incarnations", c.name, line)
				}
				continue
			}
			own[line.Period] = line.CapNanoUsd
			counted := []sidecar.Id{}
			if line.Beside != nil {
				counted = line.Beside.SubjectIds
			}
			if line.SubjectId != enclaveId || !slices.Equal(counted, c.incarnationIds) {
				t.Errorf("%s: the line %+v", c.name, line)
			}
		}
		if len(own) != 2 || own[model.ComputeBudgetPeriodDay] != c.day || own[model.ComputeBudgetPeriodMonth] != settings.DefaultAgentMonthNanoUsd {
			t.Errorf("%s: the enclave's own caps %v", c.name, own)
		}
	}
}

//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The changes that end a person's yes to a crossing, and those that don't (harness_crossing_rights.go).

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One sponsor's enclave in a network, as the sponsor's device sees it in the log's state now.
type testYesEnclave struct {
	*testEnclaveNet
	owner *Sidecar
	guest testConfigDevice
	read  *EnclaveSettingsRead
	after time.Duration
}

// That enclave admitted, its settings file read as the device has it.
func newTestYesEnclave(t *testing.T) *testYesEnclave {
	t.Helper()
	net := newTestEnclaveNet(t)
	enclaveId, guest := testConfigId("build enclave"), net.incarnation("build incarnation")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(guest, net.member, enclaveId))
	return &testYesEnclave{testEnclaveNet: net, guest: guest,
		owner: &Sidecar{identity: &SidecarIdentity{SidecarId: net.sponsorDevice.sidecarId}},
		read: &EnclaveSettingsRead{EnclaveId: enclaveId, Version: 2, base: 2, WriterSidecarId: net.sponsorDevice.sidecarId, File: &EnclaveSettingsFile{
			Version: 1, EnclaveId: enclaveId, Name: "build1", Shape: "cpu-4", Role: "agents", Provider: "reference", Label: "AP", Egress: "auto",
			Incarnations: []*EnclaveProvisionState{{Incarnation: 1, Step: EnclaveStepRunning, SidecarId: &guest.sidecarId}},
		}}}
}

// What the sponsor's device sees of the crossing now, which must read.
func (self *testYesEnclave) view() *harnessCrossingView {
	self.t.Helper()
	read, file := *self.read, *self.read.File
	read.File = &file
	view, err := sponsorCrossingView(self.owner, &read, self.member, self.log.State(), time.UnixMilli(self.timeMs))
	if err != nil {
		self.t.Fatal(err)
	}
	return view
}

// The rights a yes rests on, after the test's delay.
func (self *testYesEnclave) rights() []harnessYesFact {
	return harnessYesRights(self.log.State(), self.guest.sidecarId, self.member, self.sponsorDevice.sidecarId, time.UnixMilli(self.timeMs).Add(self.after))
}

// device maps a port of its own for the network.
func (self *testYesEnclave) mapPort(device testConfigDevice) {
	self.mustPost(device, bridge.SignedType_SIGNED_BRIDGE_MAP, self.bridgeMap(device, testBridgeRuleId("a port"), 0,
		testBridgeMapBody(testBridgeIpv4(100, 80, 3, 7), 8080, 80)))
}

// Has the network's owner suspend subject.
func (self *testYesEnclave) suspend(subject Id) {
	self.mustPost(self.networkOwner(), bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{Header: self.header(), Subject: subject.Bytes(), SuspendId: testConfigId("suspension").Bytes()})
}

// The network's Owner, whose device the embedded net calls owner as well.
func (self *testYesEnclave) networkOwner() testConfigDevice { return self.testEnclaveNet.owner }

// A person's yes goes on past every statement that says nothing of it, and past none that changes what it rests on: each
// is named to them in words. The rights are read again at the newest state, whatever its pin.
func TestHarnessYesRightsNameEachChange(t *testing.T) {
	for _, test := range []struct {
		name string
		act  func(net *testYesEnclave)
		want []string
	}{
		{name: "nothing", act: func(net *testYesEnclave) {}},
		{name: "a repo", act: func(net *testYesEnclave) { net.createRepo("a new repo") }},
		{name: "another member and their device", act: func(net *testYesEnclave) { net.admitMemberDevice("somebody") }},
		{name: "a base over the same rules", act: func(net *testYesEnclave) {
			if verdict := net.fold(net.networkOwner(), net.n, 3); !verdict.Accepted() {
				net.t.Fatal(verdict.Refusal)
			}
		}},
		{name: "a rule", act: func(net *testYesEnclave) { net.foldEnclavesSelfAdmit(false) }, want: []string{harnessYesRules}},
		{name: "a port of the enclave's mapped", act: func(net *testYesEnclave) { net.mapPort(net.guest) }, want: []string{harnessYesReach}},
		{name: "a port mapped at another device", act: func(net *testYesEnclave) { net.mapPort(net.sponsorDevice) }},
		{name: "the sponsor made a tag's owner", act: func(net *testYesEnclave) { net.withTagOwner(testConfigId("a tag"), net.member) },
			want: []string{harnessYesGroups}},
		{name: "the sponsor's new device", act: func(net *testYesEnclave) {
			net.admitDevice(net.networkOwner(), net.device("tablet", net.member), 0)
		}, want: []string{harnessYesDevices}},
		{name: "the asking device suspended", act: func(net *testYesEnclave) { net.suspend(net.sponsorDevice.sidecarId) },
			want: []string{harnessYesAsker, harnessYesDevices}},
		{name: "the sponsor suspended", act: func(net *testYesEnclave) { net.suspend(net.member) }, want: []string{harnessYesMember}},
		{name: "the enclave suspended", act: func(net *testYesEnclave) { net.suspend(net.guest.sidecarId) }, want: []string{harnessYesAdmitted}},
		{name: "the enclave revoked", act: func(net *testYesEnclave) {
			net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.guest, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
		}, want: []string{harnessYesAdmitted}},
		{name: "the admission's end", act: func(net *testYesEnclave) { net.after = 2 * time.Hour }, want: []string{harnessYesAdmitted}},
	} {
		net := newTestYesEnclave(t)
		card := net.rights()
		test.act(net)
		changed := harnessYesChanged(card, net.rights())
		for _, want := range test.want {
			if !slices.Contains(changed, want) {
				t.Errorf("%s: %q was not named: %q", test.name, want, changed)
			}
		}
		if len(test.want) == 0 && len(changed) != 0 {
			t.Errorf("%s ended the yes: %q", test.name, changed)
		}
	}
}

// What the card itself shows of the enclave is held too, and a view with no configuration to read is held to its pin.
func TestHarnessYesViewNamesEachChange(t *testing.T) {
	net := newTestYesEnclave(t)
	card := net.view()
	if changed := card.changedTo(net.view()); len(changed) != 0 {
		t.Fatalf("the same view differs: %q", changed)
	}
	net.mustPost(net.networkOwner(), bridge.SignedType_SIGNED_BRIDGE_EGRESS, net.bridgeEgress(EnclaveTagAtom(), bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE, nil))
	if changed := card.changedTo(net.view()); !slices.Contains(changed, harnessYesInternet) {
		t.Errorf("another way out was not named: %q", changed)
	}
	for want, mutate := range map[string]func(view *harnessCrossingView){
		harnessYesEnclave:  func(view *harnessCrossingView) { view.enclave.Incarnation += 1 },
		harnessYesSponsor:  func(view *harnessCrossingView) { view.sponsor = NewId() },
		harnessYesInternet: func(view *harnessCrossingView) { view.mode = EnclaveEgressDirect },
		harnessYesServices: func(view *harnessCrossingView) { view.dials = !view.dials },
		harnessYesSettings: func(view *harnessCrossingView) { view.read.Version += 1 },
		harnessYesConfig:   func(view *harnessCrossingView) { view.state = nil },
	} {
		view := net.view()
		card := net.view()
		mutate(view)
		if changed := card.changedTo(view); !slices.Contains(changed, want) {
			t.Errorf("%q was not named: %q", want, changed)
		}
	}
	pinned := func(version uint64) *harnessCrossingView {
		return &harnessCrossingView{pin: &bridge.AuthPin{Version: version}, enclave: &protocol.EnclaveFields{}}
	}
	if changed := pinned(7).changedTo(pinned(8)); !slices.Equal(changed, []string{harnessYesConfig}) || len(pinned(7).changedTo(pinned(7))) != 0 {
		t.Errorf("a view that reads no configuration: %q", changed)
	}
}

// newTestHarnessCrossing with a run that read what nobody vouches for, which is what a card is for.
func newTestTaintedCrossing(t *testing.T) (*HarnessRun, *testHarnessCrossingRole, *HarnessCall) {
	t.Helper()
	run, role, call := newTestHarnessCrossing(t)
	if err := run.Taint(t.Context(), harnessContainerTaint); err != nil {
		t.Fatal(err)
	}
	return run, role, call
}

// A crossing's yes goes on, once, past another member's repo, and is refused by name where the sponsor's devices changed.
func TestHarnessPrivateCrossingPastAnotherStatement(t *testing.T) {
	for _, test := range []struct {
		name string
		act  func(net *testYesEnclave)
		want string
	}{
		{name: "a repo", act: func(net *testYesEnclave) { net.createRepo("a new repo") }},
		{name: "a new device of the sponsor's", act: func(net *testYesEnclave) {
			net.admitDevice(net.networkOwner(), net.device("tablet", net.member), 0)
		}, want: harnessYesDevices},
	} {
		run, _, call := newTestTaintedCrossing(t)
		net := newTestYesEnclave(t)
		card := net.view()
		fields, digest, err := harnessCrossingContext(testHarnessCrossingWork(t, run, card.guest))
		if err != nil {
			t.Fatal(err)
		}
		action, err := run.crossingCard(call, card, false, fields, digest)
		if err != nil {
			t.Fatal(err)
		}
		effect := &harnessCrossingEffect{action: action, view: card, fresh: func(context.Context) (*harnessCrossingView, *StoredCanonicalAction, error) {
			now := net.view()
			next, err := run.crossingCard(call, now, false, fields, digest)
			return now, next, err
		}}
		test.act(net)
		spend := testHarnessPrivateSpend(t, card, action, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE)
		_, err = effect.Run(spend, make([]byte, sha256.Size))
		var changed *harnessYesChangedError
		if test.want == "" {
			if err != nil {
				t.Errorf("%s: %v", test.name, err)
			}
			if _, err := effect.Run(spend, make([]byte, sha256.Size)); !errors.Is(err, ErrSidecarEffectNotDone) {
				t.Errorf("%s: a second use: %v", test.name, err)
			}
		} else if !errors.As(err, &changed) || !errors.Is(err, ErrSidecarEffectNotDone) || !slices.Contains(changed.what, test.want) || effect.spent.Load() {
			t.Errorf("%s: %v, spent %t", test.name, err, effect.spent.Load())
		}
	}
}

// A continuation's review is the same past another member's repo and another past what it rests on.
func TestHarnessContinuationReviewPastAnotherStatement(t *testing.T) {
	run, _, call := newTestHarnessCrossing(t)
	net := newTestYesEnclave(t)
	work := testHarnessCrossingWork(t, run, NewId())
	work.plan.Enclave = &SessionEnclaveReview{}
	review := func() *harnessContinuationIntent {
		intent := &harnessContinuationIntent{call: call, plan: *work.plan, view: net.view(), tier: HarnessToolTierOutward}
		if err := intent.fingerprint(); err != nil {
			t.Fatal(err)
		}
		return intent
	}
	card := review()
	net.createRepo("a new repo")
	if now := review(); now.review != card.review {
		t.Errorf("a repo changed the review: %q", harnessYesChanged(card.facts, now.facts))
	}
	net.admitDevice(net.networkOwner(), net.device("tablet", net.member), 0)
	if now := review(); now.review == card.review || !slices.Contains(harnessYesChanged(card.facts, now.facts), harnessYesDevices) {
		t.Errorf("a new device of the sponsor's: %q", harnessYesChanged(card.facts, now.facts))
	}
	card = review()
	work.plan.NodeCount += 1
	if now := review(); !slices.Equal(harnessYesChanged(card.facts, now.facts), []string{harnessYesRun}) {
		t.Errorf("a longer run: %q", harnessYesChanged(card.facts, now.facts))
	}
}

// Spends each request at once, as a person who always says yes, and records what each card said.
type harnessYesTestGate struct {
	summaries []string
}

// Records the card, runs the effect and notes its outcome.
func (self *harnessYesTestGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	self.summaries = append(self.summaries, action.Summary)
	ref, err := action.Effect.Run(ctx, nil)
	action.Outcome = approvalOutcomeOfRun(ref, err, false)
	return nil
}

// An effect whose yes no longer holds until left is 0.
type harnessYesTestEffect struct {
	left  *int
	facts []harnessYesFact
}

// Says that the yes changed until left is spent, then sends.
func (self *harnessYesTestEffect) Run(ctx context.Context, effectKey []byte) ([]byte, error) {
	if 0 < *self.left {
		*self.left -= 1
		return nil, &harnessYesChangedError{what: []string{harnessYesDevices, harnessYesRules}}
	}
	return []byte("sent"), nil
}

// Always: a changed yes is asked for again.
func (self *harnessYesTestEffect) AsksAgain() bool { return true }

// The facts the yes was given for.
func (self *harnessYesTestEffect) yesFacts() []harnessYesFact { return self.facts }

// Keeps the facts the person was shown.
func (self *harnessYesTestEffect) askedWith(facts []harnessYesFact) { self.facts = facts }

// A yes that no longer holds is asked for again, on a new card that says what changed, and no more often than the
// setting allows. Nothing is sent before the card that holds.
func TestHarnessYesIsAskedAgainWithWhatChanged(t *testing.T) {
	asks := DefaultHarnessSettings().ChangedAskCount
	for changes := 0; changes <= asks; changes += 1 {
		run, role, call := newTestTaintedCrossing(t)
		gate := &harnessYesTestGate{}
		run.gate = gate
		fields, digest, err := harnessCrossingContext(testHarnessCrossingWork(t, run, role.view.guest))
		if err != nil {
			t.Fatal(err)
		}
		action, err := run.crossingCard(call, role.view, false, fields, digest)
		if err != nil {
			t.Fatal(err)
		}
		left, built := changes, 0
		outcome, err := run.authorizeStanding(t.Context(), nil, nil, func(told []string) (*HarnessAuthorizeRequest, error) {
			built += 1
			return &HarnessAuthorizeRequest{Kind: SidecarActionTaintedSend, Action: action, PolicyRisk: SidecarRiskNormal,
				AgentAskedRisk: SidecarRiskNormal, Uses: 1, Effect: &harnessYesTestEffect{left: &left}}, nil
		})
		if err != nil || outcome == nil {
			t.Fatalf("%d changes: %+v, %v", changes, outcome, err)
		}
		if want := min(changes+1, asks); built != want || len(gate.summaries) != want {
			t.Errorf("%d changes took %d cards", changes, built)
		}
		if done := outcome.State == ApprovalOutcomeDone; done != (changes < asks) {
			t.Errorf("%d changes ended %v, %v", changes, outcome.State, outcome.Err)
		}
		for i, summary := range gate.summaries {
			if told := strings.Contains(summary, harnessYesDevices) && strings.Contains(summary, harnessYesRules); told != (0 < i) {
				t.Errorf("%d changes: card %d says %q", changes, i+1, summary)
			}
		}
	}
}

// A parked call made again is held to the card its person saw: the same action to that card's facts, and another action
// to a card of its own, which says what changed.
func TestHarnessParkedCallIsHeldToItsCard(t *testing.T) {
	run, role, call := newTestTaintedCrossing(t)
	fields, digest, err := harnessCrossingContext(testHarnessCrossingWork(t, run, role.view.guest))
	if err != nil {
		t.Fatal(err)
	}
	card, err := run.crossingCard(call, role.view, false, fields, digest)
	if err != nil {
		t.Fatal(err)
	}
	other, err := run.crossingCard(call, role.view, true, fields, digest)
	if err != nil {
		t.Fatal(err)
	}
	then := []harnessYesFact{newHarnessYesFact(harnessYesDevices, []byte("one"))}
	now := []harnessYesFact{newHarnessYesFact(harnessYesDevices, []byte("two"))}
	for _, action := range []*StoredCanonicalAction{card, other} {
		call.parkedAction, call.parkedFacts = card, then
		effect := &harnessYesTestEffect{facts: now}
		request := &HarnessAuthorizeRequest{Action: action, Effect: effect}
		call.heldToCard(request)
		if held := slices.Equal(effect.facts, then); held != (action == card) || call.parkedFacts != nil {
			t.Errorf("held to its card %t, for the same action %t", held, action == card)
		}
		if told := strings.Contains(request.Summary, harnessYesDevices); told != (action == other) {
			t.Errorf("the card says %q", request.Summary)
		}
	}
}

// A use that did nothing speaks for no later call of an effect that asks again, and for each of any other.
func TestApprovalUseEndedByAChangedYes(t *testing.T) {
	left := 0
	for _, test := range []struct {
		effect SidecarEffect
		state  ApprovalOutcomeState
		ended  bool
	}{
		{effect: &harnessYesTestEffect{left: &left}, state: ApprovalOutcomeNotDone, ended: true},
		{effect: &harnessYesTestEffect{left: &left}, state: ApprovalOutcomeDone},
		{effect: &harnessYesTestEffect{left: &left}, state: ApprovalOutcomeUncertain},
		{effect: &harnessTestEffect{}, state: ApprovalOutcomeNotDone},
	} {
		if ended := approvalUseEnded(t.Context(), test.effect, &ApprovalOutcome{State: test.state}); ended != test.ended {
			t.Errorf("%T after %v: ended %t", test.effect, test.state, ended)
		}
	}
	if approvalUseEnded(t.Context(), &harnessYesTestEffect{left: &left}, nil) {
		t.Error("a use with no outcome yet ended")
	}
}

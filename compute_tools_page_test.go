//go:build js && !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// An agent in a browser has the three compute tools, by the sources every Sidecar's Harness is built with. A browser
// keeps no budget ledger, so the balance tool says that what is left isn't known, and names no figure of the network's;
// and nothing on this leg tells what is left behind the tools' back.
func TestComputeToolsInABrowser(t *testing.T) {
	if computeRegisteredBudgetLeftSource() != nil {
		t.Error("a browser has a budget ledger")
	}
	registered := slices.IndexFunc(harnessSourcesRegistrations, func(registration *harnessSourcesRegistration) bool {
		return registration.name == computeHarnessSourcesName
	})
	if registered < 0 {
		t.Fatal("the compute tools have no sources on this leg")
	}
	sources := installHarnessSources(&Sidecar{}, harnessSourcesRegistrations[registered:registered+1])
	harness := &Harness{purchases: sources.Purchases, budgetRaiser: sources.BudgetRaiser}
	for _, name := range []string{HarnessToolComputeBalance, HarnessToolComputeSpend, HarnessToolComputeBudgetRaise} {
		spec := harnessToolSpecs[name]
		if spec == nil || !slices.Contains(spec.Profiles, HarnessProfileLocal) {
			t.Fatalf("%s isn't among this leg's tools", name)
		}
		if tool, err := spec.New(harness); err != nil || tool.Name() != name {
			t.Errorf("%s: %v", name, err)
		}
	}
	answer, err := NewComputeTools(newTestComputeToolHost(t, ComputeAccountStateActive)).BalanceAnswer(t.Context(), NewId(), &HarnessBudget{RunNanoUsd: 2_000_000_000})
	if err != nil {
		t.Fatal(err)
	}
	text := answer.ModelText()
	if answer.LeftKnown || !strings.Contains(text, "Your budget for the run: $2.00, what is left is not known on this device.") ||
		!strings.Contains(text, "Your budget for the day: not known on this device.") || strings.Contains(text, "987") {
		t.Errorf("left known %t: %s", answer.LeftKnown, text)
	}
}

// The compute service of a raise that nobody approved, which is never asked.
type testUnaskedBudgetRaiseBroker struct {
	askCount int
}

func (self *testUnaskedBudgetRaiseBroker) ComputeServiceClient() (*ComputeServiceClient, error) {
	self.askCount += 1
	return nil, errors.New("the raise of nobody's decision asked the compute service")
}

// Opens a raise's sealed detail as a device of the network does that holds the tests' config key.
type testRaiseDetailOpener struct{}

func (testRaiseDetailOpener) OpenActionDetail5(action *StoredCanonicalAction) (*protocol.CanonicalActionDetail5, error) {
	return OpenCanonicalActionDetail5(action, testActionDetailNetworkId(), testConfigSealKeyAt(testConfigSealKey(testActionDetailGeneration)))
}

// A raise that an agent in this browser asks for is the browser's own request, so a yes takes the browser's key: without
// one the card offers the person's no alone, neither way to decide signs a yes, and the raise itself asks the compute
// service nothing. The same card, once the person made the key and answered with it, is approved.
func TestBudgetRaiseInABrowserWithoutItsKeyChangesNothing(t *testing.T) {
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	world.approver = world.approver.WithDetailOpener5(testRaiseDetailOpener{})
	raise, err := NewSealedCanonicalAction5(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionComputeBudgetRaise), Version: canonicalActionVersionCompute,
		Budget: &protocol.BudgetFields{AgentId: NewId().Bytes(), Period: approvalComputeBudgetPeriodDay, Amount: 12_500_000_000, Current: 5_000_000_000},
	}, &protocol.CanonicalActionDetail5{}, testConfigSealKey(testActionDetailGeneration), testActionDetailNetworkId(), nil)
	if err != nil {
		t.Fatal(err)
	}
	request := world.put(world.sidecar.currentIdentity().SidecarId, raise, "the build needs two more runs")
	open := func(channel *PageApprovalChannel) *PageApprovalChannel {
		channel.approver = func() (*ApprovalApprover, error) { return world.approver, nil }
		return channel
	}
	bare, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bare.Close)
	channel := open(newTestPresencePageChannel(t, world))
	broker := &testUnaskedBudgetRaiseBroker{}
	for _, test := range []struct {
		name     string
		channel  *PageApprovalChannel
		presence string
	}{
		{name: "a browser that can hold no key", channel: open(bare), presence: PagePresenceUnavailable},
		{name: "a browser whose key was never made", channel: channel, presence: PagePresenceEnroll},
	} {
		card := testPageCard(t, test.channel, request.ApprovalId())
		if card.Channel != "presence" || card.Presence != test.presence || !slices.Equal(card.Decisions, []string{SidecarDecisionDeny}) {
			t.Errorf("%s: the card %+v", test.name, card)
		}
		decision := PageApprovalDecision{ApprovalId: request.ApprovalId(), Decision: SidecarDecisionApprove, Confirmation: card.Confirmation}
		if err := test.channel.Decide(t.Context(), decision); !errors.Is(err, ErrSidecarApprovalDecision) {
			t.Errorf("%s, decided at once: %v", test.name, err)
		}
		if step, err := test.channel.DecideWithPresence(t.Context(), decision); step != nil || !errors.Is(err, ErrSidecarApprovalDecision) {
			t.Errorf("%s, decided with a key it hasn't: %+v %v", test.name, step, err)
		}
		if _, err := NewComputeBudgetRaiseEffect(broker, raise.Bytes).Run(t.Context(), []byte("a use that nobody approved")); !errors.Is(err, ErrSidecarEffectNotDone) {
			t.Errorf("%s: the raise ran: %v", test.name, err)
		}
		if world.decisionCount() != 0 || broker.askCount != 0 {
			t.Fatalf("%s: %d decisions, %d asks of the compute service", test.name, world.decisionCount(), broker.askCount)
		}
	}

	browser := newTestPageBrowser(t)
	enrollTestPageKey(t, world, channel, browser)
	card := testPageCard(t, channel, request.ApprovalId())
	step, err := channel.DecideWithPresence(t.Context(), PageApprovalDecision{
		ApprovalId: request.ApprovalId(), Decision: SidecarDecisionApprove, Confirmation: card.Confirmation,
	})
	if err != nil {
		t.Fatal(err)
	}
	if world.decisionCount() != 0 {
		t.Fatal("the raise was decided before the key answered")
	}
	if step, err = browser.complete(channel, step); err != nil || !step.Done || world.decisionCount() != 1 || !world.lastDecision().Binds(request) {
		t.Fatalf("with the browser's key: %+v %v, %d decisions", step, err, world.decisionCount())
	}
}

// An agent's compute_spend in a browser that its person hasn't consented to, or that was removed since, is refused by
// the tool itself and asks the network for nothing. In the same browser with the consent it is answered.
func TestComputeSpendInABrowserWithoutConsent(t *testing.T) {
	ctx := harnessCallContext(t.Context(), &HarnessCall{agentId: NewId(), profile: HarnessProfileLocal})
	spend := func(world *testComputeToolConsentWorld) (*HarnessToolResult, error) {
		tool := &computeHarnessTool{tools: NewComputeTools(world.host), name: HarnessToolComputeSpend}
		return tool.Execute(ctx, "call", []byte(`{"by":"model"}`), nil)
	}

	unasked := answerWith(http.StatusOK, testComputeToolSpendBody(t))
	unconsented := newTestComputeToolDeviceWorld(t, unasked, nil, func(net *testConfigNet) testConfigDevice {
		// an admin admitted it, and the member's own device hasn't confirmed it
		member, _ := net.consentedMember("compute spender")
		device := net.device("a browser of somebody's", member)
		net.admitDevice(net.owner, device, 0)
		acl, err := net.log.State().Acl()
		if err != nil || acl.ConsentedFor(device.sidecarId, member) || net.log.State().SidecarRow(device.sidecarId) == nil {
			t.Fatalf("the browser isn't an admitted one without consent: %v", err)
		}
		return device
	})
	if result, err := spend(unconsented); result != nil || !errors.Is(err, ErrComputeSpendNotConsentedDevice) || unasked.requestCount() != 0 {
		t.Fatalf("without consent: %+v %v, %d requests", result, err, unasked.requestCount())
	}

	transport := answerWith(http.StatusOK, testComputeToolSpendBody(t))
	world := newTestComputeToolConsentWorld(t, transport, nil)
	if result, err := spend(world); err != nil || result == nil || transport.requestCount() != 1 {
		t.Fatalf("with consent: %+v %v, %d requests", result, err, transport.requestCount())
	}
	world.revoke()
	if result, err := spend(world); result != nil || !errors.Is(err, ErrComputeSpendNotConsentedDevice) || transport.requestCount() != 1 {
		t.Fatalf("once removed: %+v %v, %d requests", result, err, transport.requestCount())
	}
}

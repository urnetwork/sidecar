//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestHarnessReopensRegisteredBillingAgent(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cards := newTestAgentCardsWorld(t)
	laptop, phone := cards.client(cards.laptop), cards.client(cards.phone)
	world := newTestAgentsHarness(t, laptop)
	store := newTestAgentsStore()
	openRuns := func() *harnessStoreOpenRuns {
		return &harnessStoreOpenRuns{store: func() (SidecarStore, error) { return store, nil }}
	}
	world.harness.openRuns = openRuns()
	agent, err := world.harness.NewAgent(ctx, &HarnessAgentSpec{Name: "reviewer", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	card, err := phone.Card(ctx, "reviewer")
	if err != nil {
		t.Fatal(err)
	}
	journal := world.harness.journal.(*harnessTestJournal)
	restarted, err := NewHarness(&HarnessArgs{
		Router: world.router, Journal: journal, Runs: world.runs, Skill: world.harness.skill,
		Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{}, WorkspaceParent: t.TempDir(),
		OpenRuns: openRuns(), RunReader: &harnessTestRunReader{journal: journal},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	agents, err := restarted.Reopen(ctx)
	if err != nil || len(agents) != 1 {
		t.Fatalf("reopen the serialized run: %v", err)
	}
	again := agents[0]
	if again.Id() != agent.Id() || again.Run().Id() != agent.Run().Id() {
		t.Fatal("reopening changed the live agent or run")
	}
	world.router.script(harnessTextCall("Reopened."))
	if err := again.Prompt(ctx, "Continue reviewing.", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case request := <-world.router.called:
		if wire := harnessAttributionWire(t, request); !bytes.Equal(wire, card.Card.AgentId.Bytes()) {
			t.Fatalf("the reopened run billed %x, want its original signed card %s", wire, card.Card.AgentId)
		}
	case <-ctx.Done():
		t.Fatalf("wait for reopened dispatch: %v", ctx.Err())
	}
	if err := again.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestComputeAgentLabelsRespectVerifiedCardOwner(t *testing.T) {
	ctx := t.Context()
	cards := newTestAgentCardsWorld(t)
	laptop, phone := cards.client(cards.laptop), cards.client(cards.phone)
	registered, err := laptop.Register(ctx, &AgentRegisterArgs{Name: "reviewer"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := laptop.Retire(ctx, "reviewer"); err != nil {
		t.Fatal(err)
	}
	sources := &ComputeLabelSources{
		Agents: phone.computeAgentCards,
		Members: func(context.Context) (map[Id]string, error) {
			return map[Id]string{cards.member: "you", cards.otherMember: "other"}, nil
		},
	}
	labeler := NewComputeLabeler(ctx, sources, nil, nil, nil)
	label := labeler.Agent(&registered.AgentId, &cards.member)
	if label.Text != "reviewer" || label.Trust != ComputeNamePlain {
		t.Fatalf("the retired agent's verified name: %+v", label)
	}
	label = labeler.Agent(&registered.AgentId, &cards.otherMember)
	if label.Text != "agent of other" || label.Trust != ComputeNamePlain {
		t.Fatalf("the card named a charge belonging to another member: %+v", label)
	}
}

type testHarnessAttributionBudgetHost struct {
	*testComputeToolHost
	readAgentId Id
}

func (self *testHarnessAttributionBudgetHost) ComputeBudgetLeft(_ context.Context, agentId Id) (*ComputeBudgetLeft, error) {
	self.readAgentId = agentId
	return nil, nil
}

// Makes the host the Harness's purchases too, which is where the turn's meter reads the budget.
func (self *testHarnessAttributionBudgetHost) MayBuy(context.Context) (bool, string, error) {
	return false, "", nil
}

func TestHarnessComputeBudgetUsesPeriodSubject(t *testing.T) {
	prior := computeBudgetRaiseEffectSource
	t.Cleanup(func() { computeBudgetRaiseEffectSource = prior })
	computeBudgetRaiseEffectSource = func(*ComputeClient, *StoredCanonicalAction) SidecarEffect {
		return &testComputeEffect{}
	}
	host := &testHarnessAttributionBudgetHost{testComputeToolHost: newTestComputeToolHost(t, ComputeAccountStateActive)}
	liveId, billingId := NewId(), NewId()
	run := &HarnessRun{agentId: liveId, billingAgentId: &billingId}
	call := NewHarnessCall(&HarnessCallArgs{Run: run, Profile: HarnessProfileLocal})
	tool := &computeHarnessTool{tools: NewComputeTools(host), name: HarnessToolComputeBalance}
	if _, err := tool.Execute(harnessCallContext(t.Context(), call), "balance", nil, nil); err != nil || host.readAgentId != billingId {
		t.Fatalf("the budget view read %s instead of the durable subject %s: %v", host.readAgentId, billingId, err)
	}
	// the turn's meter shows the same day, not that of the Harness's own id, which nothing is charged to
	host.readAgentId = Id{}
	agent := &harnessAgent{harness: &Harness{purchases: host}, id: liveId, run: run}
	if agent.observedMeterBudget(t.Context()); host.readAgentId != billingId {
		t.Fatalf("the turn's meter read %s instead of the durable subject %s", host.readAgentId, billingId)
	}
	tool.name = HarnessToolComputeBudgetRaise
	for _, candidate := range []struct {
		args string
		want Id
	}{
		{args: `{"period":"day","amount_usd":5}`, want: billingId},
		{args: `{"period":"month","amount_usd":5}`, want: billingId},
		{args: `{"period":"run","amount_usd":5}`, want: liveId},
	} {
		request, err := tool.Outward(t.Context(), call, []byte(candidate.args))
		if err != nil {
			t.Fatal(err)
		}
		if got := request.Action.Action.GetBudget().GetAgentId(); !bytes.Equal(got, candidate.want.Bytes()) || call.AgentId() != liveId {
			t.Fatalf("raise %s targets %x, want %s and the original actor %s", candidate.args, got, candidate.want, liveId)
		}
	}
}

//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const testSellerPicked = "ptest-test-model-27b-high"
const testSellerOther = "qtest-test-model-27b-high"

// The picked seller, and one of the same weights that asks 30% less.
func testSellerPair() []testModelsSeller {
	return []testModelsSeller{
		{provider: "ptest", weights: "q-fp8", tasks: "tasks-1", score: 90, input: 1_000_000_000, output: 3_000_000_000},
		{provider: "qtest", weights: "q-fp8", tasks: "tasks-1", score: 88, input: 700_000_000, output: 2_100_000_000},
	}
}

// A device's run budget, which records what each call held.
type testSellerLedger struct {
	stateLock sync.Mutex
	cap       uint64
	spent     uint64
	open      map[Id]uint64
	held      []uint64
	// run after each hold, outside the lock
	onHold func()
}

// See HarnessRunBudgetLedger.
func (self *testSellerLedger) Hold(callId Id, budgets []*ComputeBudget, worstCase uint64) error {
	onHold, held := func() (func(), bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		total := self.spent + worstCase
		for _, held := range self.open {
			total += held
		}
		if self.cap < total {
			return nil, false
		}
		self.open[callId] = worstCase
		self.held = append(self.held, worstCase)
		return self.onHold, true
	}()
	if !held {
		return ErrBudgetExceeded
	}
	if onHold != nil {
		onHold()
	}
	return nil
}

// See HarnessRunBudgetLedger.
func (self *testSellerLedger) Settle(callId Id, chargeNanoUsd uint64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.open, callId)
	self.spent += chargeNanoUsd
	return nil
}

// See HarnessRunBudgetLedger.
func (self *testSellerLedger) Release(callId Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.open, callId)
	return nil
}

// See HarnessRunBudgetLedger.
func (self *testSellerLedger) Room(budget *ComputeBudget) uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.cap - min(self.cap, self.spent)
}

// See HarnessRunBudgets.
func (self *testSellerLedger) Ledger() (HarnessRunBudgetLedger, error) {
	return self, nil
}

// See HarnessRunBudgets.
func (self *testSellerLedger) WorstCase(entry *InferCatalogEntry) (uint64, bool) {
	return computeBudgetWorstCase(entry)
}

// One device whose signed policy and catalog hold the test's sellers, and whose sellers answer for their own prices.
type testSellerWorld struct {
	*testInferCheckWorld
	t       *testing.T
	policy  *ComputePolicy
	catalog *testInferRemoteCatalog
	ledger  *testSellerLedger

	stateLock sync.Mutex
	// What a seller's own list says where it isn't the catalog's price, and the sellers that can't be reached.
	own         map[string]InferOfferTier
	unreachable map[string]bool
	asked       []string
	mismatched  []string
}

// The device, with Any verified seller on for the picked model.
func newTestSellerWorld(t *testing.T, sellers []testModelsSeller) *testSellerWorld {
	t.Helper()
	catalog, policy := testModelsSellerWorld(t, sellers)
	world := &testSellerWorld{t: t, policy: policy, own: map[string]InferOfferTier{}, unreachable: map[string]bool{},
		ledger: &testSellerLedger{cap: 1 << 60, open: map[Id]uint64{}}}
	world.testInferCheckWorld = newTestInferCheckWorld(t, func(check *testInferCheckWorld) {
		check.policy.policy, check.policy.now = policy, testAttestNow
		check.block.network.outsideEuAndUk = true
		check.key.read.Key.AnySeller = []string{testSellerPicked}
	})
	world.catalog = world.router.remoteCatalog.(*testInferRemoteCatalog)
	world.catalog.entries = catalog.Entries()
	world.router.sellers = newInferTeeSellers(DefaultInferTeeSettings(), fixedClock{at: testAttestNow}, world.price, func(provider string) {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.mismatched = append(world.mismatched, provider)
	})
	world.tee.script = testInferAnswer("answered")
	return world
}

// See inferTeeSellerPrice.
func (self *testSellerWorld) price(ctx context.Context, offer inferTeeOffer) (InferOfferTier, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked = append(self.asked, offer.provider)
	if self.unreachable[offer.provider] {
		return InferOfferTier{}, errors.New("the seller's list can't be fetched")
	}
	if own, ok := self.own[offer.provider]; ok {
		return own, nil
	}
	return offer.tier, nil
}

// The catalog's entry of provider's model, for a test to change.
func (self *testSellerWorld) entry(provider string) *InferCatalogEntry {
	self.t.Helper()
	index := slices.IndexFunc(self.catalog.entries, func(entry *InferCatalogEntry) bool { return entry.Provider == provider })
	if index < 0 {
		self.t.Fatalf("the catalog has no %s", provider)
	}
	self.catalog.entries[index] = self.catalog.entries[index].clone()
	return self.catalog.entries[index]
}

// Gives provider another price in the catalog.
func (self *testSellerWorld) reprice(provider string, input int64, output int64) {
	remote := self.entry(provider).Remote
	remote.InputNanoUsdPerMillion, remote.OutputNanoUsdPerMillion = input, output
	remote.Tiers = []InferOfferTier{{Name: inferTierInteractive, InputNanoUsdPerMillion: input, OutputNanoUsdPerMillion: output}}
}

// An agent in a run of its own, that nobody waits for.
func (self *testSellerWorld) agent() *harnessAgent {
	runId := NewId()
	return &harnessAgent{id: NewId(), harness: &Harness{router: self.router, settings: DefaultHarnessSettings(), clock: fixedClock{at: testAttestNow},
		ui: NewHarnessUiBroker(&HarnessUiBrokerArgs{}), runBudgets: self.ledger, log: NewNoopLogger()},
		run:  &HarnessRun{runId: runId, affinityRunId: runId},
		spec: &HarnessAgentSpec{Hedge: HarnessHedgeOff, Task: string(PickerBuild), Budget: &HarnessBudget{RunNanoUsd: self.ledger.cap}}}
}

// One turn of agent, as harness_turn.go's call makes it: the seller that answered, and what the turn said of it.
func (self *testSellerWorld) turn(agent *harnessAgent) (string, string, error) {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	primary, err := agent.harness.turnModelEntry(ctx, testSellerPicked)
	if err != nil {
		return "", "", err
	}
	hold, refused := agent.admitRunBudget(primary)
	if refused != nil {
		return "", "", refused
	}
	route := agent.turnRoute(ctx, testInferRequest(testSellerPicked, ""), primary)
	winner, _, err := route.choose(ctx, hold)
	if err != nil {
		return "", "", err
	}
	defer winner.cancel()
	testInferDrain(self.t, winner.events)
	winner.hold.end(&InferUsage{}, nil, true)
	agent.countUsage(&InferUsage{}, true)
	return winner.selection.Entry.Provider, route.notice(winner), nil
}

// Fails unless agent's next turn is answered by provider, and says notice of it.
func (self *testSellerWorld) requireTurn(agent *harnessAgent, provider string, notice string) {
	self.t.Helper()
	answered, said, err := self.turn(agent)
	if err != nil || answered != provider || said != notice {
		self.t.Fatalf("the turn was answered by %q, saying %q, with %v. Want %q, saying %q", answered, said, err, provider, notice)
	}
}

// TEE-7: off, a run goes to the seller its model names. Turned on, a run starts at the cheaper equivalent seller and
// stays there for 30 calls, though the picked seller's price falls below it. The sellers are asked for their own
// prices once, at the start.
func TestAnySellerStartsAtTheCheaperSellerAndStays(t *testing.T) {
	world := newTestSellerWorld(t, testSellerPair())
	world.key.read.Key.AnySeller = nil
	world.requireTurn(world.agent(), "ptest", "")
	if len(world.asked) != 0 {
		t.Fatalf("with the switch off, %v were asked for a price", world.asked)
	}

	// the switch is the model's, so it holds at each of its efforts
	world.key.read.Key.AnySeller = []string{"ptest-test-model-27b-off"}
	agent := world.agent()
	for n := range 30 {
		if n == 3 {
			world.reprice("ptest", 1, 1)
		}
		world.requireTurn(agent, "qtest", "")
	}
	if !slices.Equal(world.asked, []string{"ptest", "qtest"}) {
		t.Fatalf("the run asked %v for their prices", world.asked)
	}
	for _, call := range world.tee.called()[1:] {
		if call.Name != testSellerOther || call.Request.Model != testSellerPicked || call.Entry.Provider != "qtest" {
			t.Fatalf("a call went to %s, rendered for %s", call.Name, call.Request.Model)
		}
	}
	// the next run compares again, and the picked seller is the cheaper one now
	world.requireTurn(world.agent(), "ptest", "")
}

// Two agents of one run, its first calls at once, share one choice. So does a child, which names its root's run.
func TestAnySellerIsOneChoiceForARun(t *testing.T) {
	world := newTestSellerWorld(t, testSellerPair())
	root := world.agent()
	primary := testSellerResolution(t, world, testSellerPicked)
	group := sync.WaitGroup{}
	for range 8 {
		child := world.agent()
		child.run.affinityRunId = root.run.runId
		group.Add(1)
		go func() {
			defer group.Done()
			if move := child.runSeller(t.Context(), world.router, primary, 100); move == nil || move.selection.Name != testSellerOther {
				t.Errorf("a child of the run went elsewhere: %+v", move)
			}
		}()
	}
	group.Wait()
	if !slices.Equal(world.asked, []string{"ptest", "qtest"}) {
		t.Fatalf("the run asked %v for their prices", world.asked)
	}

	// a run that was under way when it met the choice, as after a restart, stays where it was
	root.meter.turns = 4
	world.requireTurn(root, "ptest", "")
	child := world.agent()
	child.run.affinityRunId = root.run.runId
	world.requireTurn(child, "qtest", "")
}

// The resolution of name in world's catalog.
func testSellerResolution(t *testing.T, world *testSellerWorld, name string) *InferCatalogResolution {
	t.Helper()
	resolution, err := world.router.brokerCatalog(t.Context()).Resolve(name, "")
	if err != nil {
		t.Fatal(err)
	}
	return resolution
}

// No seller is taken that isn't equivalent, allowed and at least 10% cheaper at every mix of tokens the run may come to.
func TestAnySellerKeepsThePickedSeller(t *testing.T) {
	for _, test := range []struct {
		name    string
		sellers func(sellers []testModelsSeller)
		world   func(world *testSellerWorld)
		agent   func(agent *harnessAgent)
	}{
		{name: "no weights in the policy", sellers: func(sellers []testModelsSeller) {
			sellers[0].weights, sellers[1].weights, sellers[0].tasks, sellers[1].tasks = "", "", "", ""
		}},
		{name: "other weights", sellers: func(sellers []testModelsSeller) { sellers[1].weights = "q-fp4" }},
		{name: "five points under on the bench", sellers: func(sellers []testModelsSeller) { sellers[1].score = 85 }},
		{name: "another bench", sellers: func(sellers []testModelsSeller) { sellers[1].tasks = "tasks-2" }},
		{name: "no price of its own", sellers: func(sellers []testModelsSeller) { sellers[1].unlisted = true }},
		{name: "the picked seller has none", sellers: func(sellers []testModelsSeller) { sellers[0].unlisted = true }},
		{name: "a region that is ruled out", sellers: func(sellers []testModelsSeller) { sellers[1].region = "ru" }},
		{name: "under 10% on input", sellers: func(sellers []testModelsSeller) { sellers[1].input = 900_000_001 }},
		{name: "under 10% on output", sellers: func(sellers []testModelsSeller) { sellers[1].output = 2_700_000_001 }},
		{name: "a higher price for cached input", world: func(world *testSellerWorld) {
			world.entry("qtest").Remote.Tiers[0].CachedInputNanoUsdPerMillion = 1
		}},
		{name: "a weaker model", world: func(world *testSellerWorld) { world.entry("qtest").MaxOutput -= 1 }},
		{name: "a model without the effort", world: func(world *testSellerWorld) { world.entry("qtest").Efforts = []InferEffort{InferEffortOff} }},
		{name: "a seller that can't be reached", world: func(world *testSellerWorld) { world.unreachable["qtest"] = true }},
		{name: "outside the person's allow", world: func(world *testSellerWorld) { world.key.read.Key.Allow = []string{"ptest-*"} }},
		{name: "outside the network's providers", world: func(world *testSellerWorld) { world.block.network.Providers = []string{"ptest"} }},
		{name: "no price source in this build", world: func(world *testSellerWorld) { world.router.sellers = nil }},
		{name: "the switch on for another model", world: func(world *testSellerWorld) {
			world.key.read.Key.AnySeller = []string{testSellerOther, "ptest-other-model-high"}
		}},
		{name: "a run that already called a model", agent: func(agent *harnessAgent) { agent.meter.turns = 4 }},
		{name: "no ledger of run budgets", agent: func(agent *harnessAgent) {
			agent.harness.runBudgets, agent.spec.Budget = nil, nil
		}},
	} {
		sellers := testSellerPair()
		if test.sellers != nil {
			test.sellers(sellers)
		}
		world := newTestSellerWorld(t, sellers)
		if test.world != nil {
			test.world(world)
		}
		agent := world.agent()
		if test.agent != nil {
			test.agent(agent)
		}
		for range 2 {
			if answered, said, err := world.turn(agent); err != nil || answered != "ptest" || said != "" {
				t.Errorf("%s: answered by %q, saying %q, with %v", test.name, answered, said, err)
			}
		}
		if len(world.mismatched) != 0 {
			t.Errorf("%s: reported %v", test.name, world.mismatched)
		}
	}
}

// Exactly 10% off every price is enough.
func TestAnySellerTakesTheExactSaving(t *testing.T) {
	sellers := testSellerPair()
	sellers[1].input, sellers[1].output = 900_000_000, 2_700_000_000
	world := newTestSellerWorld(t, sellers)
	world.requireTurn(world.agent(), "qtest", "")
}

// With the bench's cached share for the run's kind of task, the input is compared as a run of it reads it.
func TestAnySellerBlendsTheBenchCacheShare(t *testing.T) {
	for _, test := range []struct {
		task   string
		cached uint64
		seller string
	}{
		{task: string(PickerBuild), cached: 50, seller: "qtest"},
		{task: string(PickerBuild), cached: 95, seller: "ptest"},
		// measured for another kind of task, so the cached price would have to save by itself
		{task: "code", cached: 50, seller: "ptest"},
	} {
		world := newTestSellerWorld(t, testSellerPair())
		picked := world.entry("ptest")
		picked.BenchCache = []InferBenchCache{{TaskType: test.task, Strength: "strong", InputTokens: 100, CachedTokens: test.cached}}
		picked.policyModel.benchCache = picked.BenchCache
		world.entry("ptest").Remote.Tiers[0].CachedInputNanoUsdPerMillion = 100_000_000
		world.entry("qtest").Remote.Tiers[0].CachedInputNanoUsdPerMillion = 110_000_000
		world.requireTurn(world.agent(), test.seller, "")
	}
}

// An anonymous holder never serves a run that needs a proved place, and the declaration of a custodian alone is no
// proof: the picked seller's own refusal is what the person sees, as without the switch.
func TestAnySellerNeedsTheResidency(t *testing.T) {
	world := newTestSellerWorld(t, testSellerPair())
	world.key.read.Key.Residency = "custodian"
	agent := world.agent()
	if move := agent.runSeller(t.Context(), world.router, testSellerResolution(t, world, testSellerPicked), 100); move != nil {
		t.Fatalf("a run that needs a custodian went to %s", move.selection.Name)
	}
}

// TEE-8: the catalog lists the other seller under the price it asks itself. The run starts at the picked seller, the
// other is reported once, and nothing was sent to it.
func TestAnySellerRefusesAPriceThatIsNotTheSellers(t *testing.T) {
	for _, liar := range []string{"ptest", "qtest"} {
		world := newTestSellerWorld(t, testSellerPair())
		world.own[liar] = InferOfferTier{Name: inferTierInteractive, InputNanoUsdPerMillion: 1_400_000_000, OutputNanoUsdPerMillion: 4_200_000_000}
		agent := world.agent()
		world.requireTurn(agent, "ptest", "")
		world.requireTurn(agent, "ptest", "")
		if !slices.Equal(world.mismatched, []string{liar}) {
			t.Fatalf("reported %v, want %s", world.mismatched, liar)
		}
		for _, call := range world.tee.called() {
			if call.Entry.Provider != "ptest" {
				t.Fatalf("a call reached %s", call.Entry.Provider)
			}
		}
	}
}

// The checked price is the one the run buys at. When it changes after the check, even to a lower one, the run goes
// back to the picked seller before anything is sent, and stays there though the price returns.
func TestAnySellerGoesBackWhenThePriceChanges(t *testing.T) {
	world := newTestSellerWorld(t, testSellerPair())
	agent := world.agent()
	world.requireTurn(agent, "qtest", "")
	world.reprice("qtest", 600_000_000, 2_100_000_000)
	world.requireTurn(agent, "ptest", "")
	world.reprice("qtest", 700_000_000, 2_100_000_000)
	world.requireTurn(agent, "ptest", "")
}

// Turning the switch off ends the choice at the next call.
func TestAnySellerEndsWithTheSwitch(t *testing.T) {
	world := newTestSellerWorld(t, testSellerPair())
	agent := world.agent()
	world.requireTurn(agent, "qtest", "")
	world.key.read.Key.AnySeller = nil
	world.requireTurn(agent, "ptest", "")

	// also between the turn's own read and the router's last access check
	other := world.agent()
	world.key.read.Key.AnySeller = []string{testSellerPicked}
	move := other.runSeller(t.Context(), world.router, testSellerResolution(t, world, testSellerPicked), 100)
	if move == nil {
		t.Fatal("the run did not choose")
	}
	world.key.read.Key.AnySeller = nil
	request := testInferRequest(testSellerPicked, "")
	request.alternate = move.alternate()
	before := world.dispatched()
	if _, err := world.router.inferObserved(t.Context(), request, move.selection, nil); inferErrorOf(err).Code != InferErrorModelRefused {
		t.Fatalf("a call without the switch answered %v", err)
	}
	if world.dispatched() != before {
		t.Fatal("a call without the switch was sent")
	}
}

// The run's budget admits each call as the picked seller's. The other seller never holds more, and never lets through
// a call that the budget refuses today.
func TestAnySellerNeverRaisesTheBudget(t *testing.T) {
	world := newTestSellerWorld(t, testSellerPair())
	most, _ := world.ledger.WorstCase(world.entry("ptest"))
	less, _ := world.ledger.WorstCase(world.entry("qtest"))
	if most <= less {
		t.Fatalf("the picked seller's worst case is %d, the other's %d", most, less)
	}
	agent := world.agent()
	world.requireTurn(agent, "qtest", "")
	if !slices.Equal(world.ledger.held, []uint64{most}) || len(world.ledger.open) != 0 {
		t.Fatalf("the call held %v, with %d left open", world.ledger.held, len(world.ledger.open))
	}

	// room for the other seller's worst case alone is no room
	poor := world.agent()
	world.ledger.cap = most - 1
	poor.spec.Budget.RunNanoUsd = world.ledger.cap
	before := world.dispatched()
	_, _, err := world.turn(poor)
	if refused := inferErrorOf(err); refused.Code != InferErrorInsufficientQuota || refused.Model != testSellerPicked || world.dispatched() != before {
		t.Fatalf("a run without room answered %v", err)
	}

	// a longer context at a lower price can still cost more in the worst case
	dear := newTestSellerWorld(t, testSellerPair())
	dear.entry("qtest").ContextWindow *= 4
	dear.requireTurn(dear.agent(), "ptest", "")
}

// A run never moves for a price, so it stays when the picked seller becomes the cheaper one. Its calls then hold what
// its own seller may cost, and without room for that it goes back to the picked seller for good.
func TestAnySellerHoldsItsOwnPriceWhereItStays(t *testing.T) {
	world := newTestSellerWorld(t, testSellerPair())
	most, _ := world.ledger.WorstCase(world.entry("ptest"))
	own, _ := world.ledger.WorstCase(world.entry("qtest"))
	agent := world.agent()
	world.requireTurn(agent, "qtest", "")
	world.reprice("ptest", 1, 1)
	low, _ := world.ledger.WorstCase(world.entry("ptest"))
	if own <= low {
		t.Fatalf("the picked seller's worst case is %d, the other's %d", low, own)
	}
	world.requireTurn(agent, "qtest", "")
	if !slices.Equal(world.ledger.held, []uint64{most, low, own}) || len(world.ledger.open) != 0 {
		t.Fatalf("the calls held %v, with %d left open", world.ledger.held, len(world.ledger.open))
	}

	world.ledger.cap = own - 1
	agent.spec.Budget.RunNanoUsd = world.ledger.cap
	world.requireTurn(agent, "ptest", "ptest answers this run now because qtest could not")
	world.ledger.cap = 1 << 60
	agent.spec.Budget.RunNanoUsd = world.ledger.cap
	world.requireTurn(agent, "ptest", "")
	if len(world.ledger.open) != 0 {
		t.Fatalf("%d holds are left open", len(world.ledger.open))
	}
}

// A call the other seller could not take is answered by the picked seller, which the run then keeps. The refused call
// charges nothing, and each hold is the picked seller's own.
func TestAnySellerComesBackFromARefusal(t *testing.T) {
	for _, code := range []InferErrorCode{InferErrorTeeUnverified, InferErrorCapacity, InferErrorInsufficientQuota} {
		world := newTestSellerWorld(t, testSellerPair())
		world.tee.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
			if call.Entry.Provider == "qtest" {
				return newInferError(code, "refused")
			}
			return testInferAnswer("answered")(ctx, call, emit)
		}
		agent := world.agent()
		world.requireTurn(agent, "ptest", "ptest answers this run now because qtest could not")
		world.requireTurn(agent, "ptest", "")
		called := []string{}
		for _, call := range world.tee.called() {
			called = append(called, call.Entry.Provider)
		}
		if !slices.Equal(called, []string{"qtest", "ptest", "ptest"}) {
			t.Fatalf("%s: the calls went to %v", code, called)
		}
		most, _ := world.ledger.WorstCase(world.entry("ptest"))
		if !slices.Equal(world.ledger.held, []uint64{most, most, most}) || len(world.ledger.open) != 0 {
			t.Fatalf("%s: the calls held %v, with %d left open", code, world.ledger.held, len(world.ledger.open))
		}
	}

	// an answer that began may have been charged, so the turn ends as it does today
	world := newTestSellerWorld(t, testSellerPair())
	world.tee.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
		return newInferError(InferErrorEngineFailed, "the stream broke")
	}
	agent := world.agent()
	route := agent.turnRoute(t.Context(), testInferRequest(testSellerPicked, ""), testSellerResolution(t, world, testSellerPicked))
	winner, event, err := route.choose(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	winner.cancel()
	if event.Kind != InferEventError || event.Error.Code != InferErrorEngineFailed || winner.selection.Name != testSellerOther || world.dispatched() != 1 {
		t.Fatalf("a broken stream ended as %+v, after %d calls", event, world.dispatched())
	}
}

// A call that the broker took and did not refuse may have been charged, whatever its error's code. The turn then ends
// with that error, and the budget counts the call at its worst case: the picked seller is never asked for it too. The
// run's next turn goes there.
func TestAnySellerRepeatsNoCallThatMayBeCharged(t *testing.T) {
	for _, code := range []InferErrorCode{InferErrorTeeUnverified, InferErrorCapacity, InferErrorModelRefused} {
		world := newTestSellerWorld(t, testSellerPair())
		world.tee.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
			return &InferError{Code: code, Reason: "provider_stopped", Message: "no answer", taken: true}
		}
		agent, primary := world.agent(), testSellerResolution(t, world, testSellerPicked)
		most, _ := world.ledger.WorstCase(world.entry("ptest"))
		hold, refused := agent.admitRunBudget(primary)
		if refused != nil {
			t.Fatal(refused)
		}
		winner, event, err := agent.turnRoute(t.Context(), testInferRequest(testSellerPicked, ""), primary).choose(t.Context(), hold)
		if err != nil {
			t.Fatal(err)
		}
		winner.cancel()
		if event.Kind != InferEventError || event.Error.Code != code || winner.selection.Name != testSellerOther || world.dispatched() != 1 {
			t.Fatalf("%s: the turn ended as %+v, after %d calls", code, event, world.dispatched())
		}
		winner.hold.end(nil, event.Error, false)
		if world.ledger.spent != most || len(world.ledger.open) != 0 {
			t.Fatalf("%s: the budget counts %d of %d, with %d left open", code, world.ledger.spent, most, len(world.ledger.open))
		}
		world.tee.script = testInferAnswer("answered")
		world.requireTurn(agent, "ptest", "")
	}
}

// A summary goes to the seller that its run is at. The picked seller is asked for it only where the first one charged
// nothing: the router refused the call before it opened a stream, so nothing was sent, or the seller refused it.
func TestAnySellerSummaryIsRepeatedOnlyWhereNothingWasCharged(t *testing.T) {
	for _, test := range []struct {
		why string
		// what the run's seller answers to the summary
		failure *InferError
		// the person turns the switch off once the call holds its budget
		off    bool
		called []string
		// the summary is answered
		answered bool
	}{
		{why: "answered", called: []string{"qtest"}, answered: true},
		{why: "refused by the router", off: true, called: []string{"ptest"}, answered: true},
		{why: "refused by the seller", failure: &InferError{Code: InferErrorCapacity}, called: []string{"qtest", "ptest"}, answered: true},
		{why: "unverified before the send", failure: &InferError{Code: InferErrorTeeUnverified}, called: []string{"qtest", "ptest"}, answered: true},
		{why: "no answer from the broker", failure: &InferError{Code: InferErrorCapacity, taken: true}, called: []string{"qtest"}},
		{why: "an answer that did not open", failure: &InferError{Code: InferErrorTeeUnverified, taken: true}, called: []string{"qtest"}},
	} {
		world := newTestSellerWorld(t, testSellerPair())
		harness := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Router: world.router, RunBudgets: world.ledger})
		agent := harness.agent(t, &HarnessAgentSpec{Model: testSellerPicked, Hedge: HarnessHedgeOff, Task: string(PickerBuild),
			Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: 1 << 50}}).(*harnessAgent)
		harnessPromptIdle(t, agent, "request")
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		before := len(world.tee.called())
		if before != 1 || world.tee.called()[0].Entry.Provider != "qtest" {
			t.Fatalf("%s: the run did not start at the other seller, after %d calls", test.why, before)
		}
		world.tee.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
			if call.Entry.Provider == "qtest" && test.failure != nil {
				return test.failure
			}
			return testInferAnswer("the summary")(ctx, call, emit)
		}
		// the picked seller is the cheaper one now, so a call at the other takes a second hold, of its own
		world.reprice("ptest", 1, 1)
		own, _ := world.ledger.WorstCase(world.entry("qtest"))
		spent, holds := world.ledger.spent, len(world.ledger.held)
		if test.off {
			world.ledger.onHold = func() {
				if holds+2 == len(world.ledger.held) {
					world.key.read = &HarnessModelsKeyRead{Key: &HarnessModelsKey{}}
				}
			}
		}
		summary, err := agent.summarize(t.Context(), "Summarize.", testSellerResolution(t, world, testSellerPicked))
		if test.answered != (err == nil) || test.answered != strings.Contains(summary, "the summary") {
			t.Fatalf("%s: the summary is %q, with %v", test.why, summary, err)
		}
		called := []string{}
		for _, call := range world.tee.called()[before:] {
			called = append(called, call.Entry.Provider)
		}
		if !slices.Equal(called, test.called) {
			t.Fatalf("%s: the summary was asked of %v, want %v", test.why, called, test.called)
		}
		if len(world.ledger.held) != holds+2 || len(world.ledger.open) != 0 {
			t.Fatalf("%s: the summary took %d holds, with %d left open", test.why, len(world.ledger.held)-holds, len(world.ledger.open))
		}
		if !test.answered && world.ledger.spent-spent != own {
			t.Fatalf("%s: the budget counts %d for a call that may have cost %d", test.why, world.ledger.spent-spent, own)
		}
		// the run keeps the seller only where it answered
		at := agent.runSeller(t.Context(), world.router, testSellerResolution(t, world, testSellerPicked), 100)
		left := !test.answered || !slices.Equal(test.called, []string{"qtest"})
		if left != (at == nil) {
			t.Fatalf("%s: the run is still at the other seller: %v", test.why, at != nil)
		}
	}
}

// While a person waits, a seller must answer within 100 ms of the fastest that was measured, and a seller nobody
// measured isn't taken.
func TestAnySellerWaitsForNoPerson(t *testing.T) {
	for _, test := range []struct {
		delay  time.Duration
		seller string
	}{{delay: 0, seller: "ptest"}, {delay: 1250 * time.Millisecond, seller: "ptest"}, {delay: 1100 * time.Millisecond, seller: "qtest"}} {
		world := newTestSellerWorld(t, testSellerPair())
		agent := world.agent()
		detach := agent.harness.ui.AttachPerson(agent.run.Id())
		settings := agent.harness.settings
		for provider, delay := range map[string]time.Duration{"ptest": time.Second, "qtest": test.delay} {
			key := harnessTiming(world.entry(provider), 0)
			key.effort = InferEffortHigh
			for range settings.HedgeSampleCount {
				world.router.tokenTimes.record(key, delay, settings.HedgeHistoryCount)
			}
		}
		world.requireTurn(agent, test.seller, "")
		detach()
	}
}

// The runs that are kept are bounded, and a run that was forgotten goes on at the picked seller.
func TestAnySellerForgetsTheOldestRun(t *testing.T) {
	world := newTestSellerWorld(t, testSellerPair())
	world.router.sellers.settings.PinMaxCount = 2
	first, second, third := world.agent(), world.agent(), world.agent()
	world.requireTurn(first, "qtest", "")
	world.requireTurn(second, "qtest", "")
	world.requireTurn(first, "qtest", "")
	world.requireTurn(third, "qtest", "")
	if len(world.router.sellers.runs) != 2 {
		t.Fatalf("%d runs are kept", len(world.router.sellers.runs))
	}
	world.requireTurn(first, "qtest", "")
	world.requireTurn(second, "ptest", "")
}

// A turn that ended while the run chose decides nothing, so the next one chooses.
func TestAnySellerChoosesAgainAfterACanceledTurn(t *testing.T) {
	world := newTestSellerWorld(t, testSellerPair())
	agent := world.agent()
	ctx, cancel := context.WithCancel(t.Context())
	price := world.router.sellers.price
	world.router.sellers.price = func(ctx context.Context, offer inferTeeOffer) (InferOfferTier, error) {
		cancel()
		return price(ctx, offer)
	}
	if move := agent.runSeller(ctx, world.router, testSellerResolution(t, world, testSellerPicked), 100); move != nil {
		t.Fatal("a canceled turn moved the run")
	}
	world.router.sellers.price = price
	world.requireTurn(agent, "qtest", "")

	// a call that waited for that choice makes its own, which the run then keeps
	root := world.agent()
	child := world.agent()
	child.run.affinityRunId = root.run.runId
	choosing, ended := make(chan struct{}), make(chan struct{})
	world.router.sellers.price = func(ctx context.Context, offer inferTeeOffer) (InferOfferTier, error) {
		if ctx.Value(testSellerEnds{}) != nil {
			close(choosing)
			<-ctx.Done()
			return InferOfferTier{}, ctx.Err()
		}
		return price(ctx, offer)
	}
	primary := testSellerResolution(t, world, testSellerPicked)
	ending, end := context.WithCancel(context.WithValue(t.Context(), testSellerEnds{}, true))
	go func() {
		defer close(ended)
		if move := root.runSeller(ending, world.router, primary, 100); move != nil {
			t.Error("a canceled turn moved the run")
		}
	}()
	<-choosing
	waited := make(chan *inferTeeSellerMove)
	go func() { waited <- child.runSeller(t.Context(), world.router, primary, 100) }()
	end()
	<-ended
	if move := <-waited; move == nil || move.selection.Name != testSellerOther {
		t.Fatalf("the call that waited went elsewhere: %+v", move)
	}
	world.requireTurn(root, "qtest", "")
}

// Marks the turn that ends while its run chooses.
type testSellerEnds struct{}

// The record says that the run chose the seller of a call under the switch, and that the person picked any other,
// whichever way the switch was turned before.
func TestAnySellerInTheRecord(t *testing.T) {
	world := newTestSellerWorld(t, testSellerPair())
	for _, test := range []struct {
		anySeller []string
		provider  string
		choice    string
	}{
		{anySeller: []string{testSellerPicked}, provider: "qtest", choice: "any_verified"},
		{provider: "ptest", choice: "picked"},
		{anySeller: []string{testSellerPicked}, provider: "qtest", choice: "any_verified"},
	} {
		world.key.read.Key.AnySeller = test.anySeller
		agent := world.agent()
		primary := testSellerResolution(t, world, testSellerPicked)
		route := agent.turnRoute(t.Context(), testInferRequest(testSellerPicked, ""), primary)
		winner, _, err := route.choose(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		testInferDrain(t, winner.events)
		winner.cancel()
		body, err := InferModelCall(&InferModelCallArgs{Attestation: testInferAttestation(),
			Call: &InferCall{Entry: winner.observed.entry, Name: winner.observed.name, anySeller: winner.observed.anySeller}})
		if err != nil || body.GetProvider() != test.provider || body.GetSellerChoice() != test.choice {
			t.Fatalf("the record says %v, %v. Want %s, %s", body, err, test.provider, test.choice)
		}
	}
}

// At the seal, the offer that was checked must still be the one the verified call buys.
func TestAnySellerIsBoundAtTheSeal(t *testing.T) {
	world := newTestTeePathWorld(t, nil)
	provider := world.providers[0].id
	entry := world.catalogEntries()[0]
	offer := inferTeeOffer{name: world.request(provider).Model, provider: provider, model: entry.Model, weights: "q-fp8", label: entry.Label,
		verified: true, allowed: true}
	seller := &inferTeeRunSeller{picked: world.request(provider).Model, offer: offer,
		run: &inferTeeSellerRun{provider: provider, model: offer.name, weights: offer.weights, label: offer.label, holder: inferTeeAnonymous, chosen: offer}}
	call := &InferCall{Request: world.request(provider), Entry: entry, Name: offer.name, Effort: entry.DefaultEffort, Policy: world.policy, Floor: ComputeLabelAp}
	call.placement.outsideEuAndUk = true
	call.Request.alternate = &inferAlternate{name: offer.name, seller: seller}
	events := []*InferEvent{}
	path, _ := world.router.remotePaths.path(InferCatalogKindTee)
	err := path.Infer(t.Context(), call, func(event *InferEvent) { events = append(events, event) })
	if refused := inferErrorOf(err); refused.Code != InferErrorTeeUnverified || !strings.Contains(refused.Message, "no longer sells") {
		t.Fatalf("a call without the checked offer answered %v", err)
	}
	world.requireNothingSent(t, events)
}

// A seller's price is read from the address the signed policy pins, over the device's own TLS, and only by a reader
// this build has for that seller. Without a reader there is no price source at all.
func TestTeeSellerPriceIsReadWhereThePolicySays(t *testing.T) {
	catalog, policy := testModelsSellerWorld(t, testSellerPair())
	index := slices.IndexFunc(catalog.Entries(), func(entry *InferCatalogEntry) bool { return entry.Provider == "qtest" })
	offer, ok := inferTeeOfferOf(catalog.Entries()[index], InferEffortHigh, policy, testAttestNow)
	if !ok {
		t.Fatal("the fixture's seller makes no offer")
	}
	requested, status := []string{}, http.StatusOK
	dialer := newTestAttestDialer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requested = append(requested, request.Method+" "+request.Host+request.URL.RequestURI())
		writer.WriteHeader(status)
		fmt.Fprintf(writer, `{"qtest-0001":%d}`, offer.tier.InputNanoUsdPerMillion)
	}))
	reader := func(list []byte, providerModelId string, offer inferTeeOffer) (InferOfferTier, error) {
		prices := map[string]int64{}
		if err := json.Unmarshal(list, &prices); err != nil {
			return InferOfferTier{}, err
		}
		tier := offer.tier
		tier.InputNanoUsdPerMillion = prices[providerModelId]
		return tier, nil
	}
	source := &testInferPolicySource{policy: policy}
	settings := DefaultInferTeeSettings()
	price := newInferTeeSellerPrice(settings, source, dialer, map[string]inferTeeSellerPriceReader{"qtest": reader})
	if tier, err := price(t.Context(), offer); err != nil || tier != offer.tier {
		t.Fatalf("read %+v, %v", tier, err)
	}
	if !slices.Equal(requested, []string{"GET prices.qtest.example/models"}) || !slices.Equal(dialer.asked(), []string{"prices.qtest.example:443"}) {
		t.Fatalf("asked %v at %v", requested, dialer.asked())
	}
	settings.SellerPriceMaxByteCount = 4
	if _, err := price(t.Context(), offer); err == nil {
		t.Error("read a list past the limit")
	}
	settings.SellerPriceMaxByteCount, status = 1024, http.StatusNotFound
	if _, err := price(t.Context(), offer); err == nil {
		t.Error("read a list that isn't there")
	}
	asked := len(dialer.asked())
	other := offer
	other.provider = "ptest"
	if _, err := price(t.Context(), other); err == nil {
		t.Error("read a seller this build has no reader for")
	}
	other = offer
	other.weights = "q-fp4"
	if _, err := price(t.Context(), other); err == nil {
		t.Error("read an offer the policy doesn't pin")
	}
	source.setPolicy(nil, errors.New("no policy"))
	if _, err := price(t.Context(), offer); err == nil {
		t.Error("read a price without a policy")
	}
	if len(dialer.asked()) != asked {
		t.Error("a price nobody could check was fetched")
	}
	if newInferTeeSellerPrice(settings, source, dialer, inferTeeSellerPriceReaders) != nil {
		t.Error("this build reads a seller's price, though none is approved")
	}
	if newInferTeeSellers(settings, clockOrReal(nil), nil, nil) != nil {
		t.Error("runs may choose without a price source")
	}
}

//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The instant the tests' engy disclosure version 2 took effect.
var testInferDisclosureSince = time.Date(2027, time.March, 1, 12, 0, 0, 0, time.UTC)

// A policy covering Chutes' TEE model at AP, Tinfoil's at A1, and two of engy's direct models, one of them on the
// limited_use line; engy's disclosure at version 2 with 14 days' grace from testInferDisclosureSince.
func testInferCheckPolicy() *ComputePolicy {
	return &ComputePolicy{
		Version:    3,
		NotAfterMs: testInferDisclosureSince.Add(90 * 24 * time.Hour).UnixMilli(),
		Providers: []*ComputePolicyProvider{
			{Id: "chutes", Label: ComputeLabelAp, Models: []*ComputePolicyModel{{Model: "qwen3.8-27b-tee", ProviderModelId: "chute-qwen"}}},
			{Id: "tinfoil", Label: ComputeLabelA1, Models: []*ComputePolicyModel{{Model: "gpt-oss-120b", ProviderModelId: "gpt-oss"}}},
		},
		Direct: ComputePolicyDirectLine{
			Providers: []*ComputePolicyDirect{{
				Slug: "engy",
				Models: []*ComputePolicyDirectModel{
					{Model: "glm-5.2", ProviderModelId: "glm-5.2"},
					{Model: "deepseek-v4.1-flash", ProviderModelId: "deepseek-v4.1-flash-1017"},
				},
			}},
			LimitedUse: []string{"engy-deepseek-v4.1-flash"},
		},
		Disclosures: []*ComputePolicyDisclosure{
			{Id: "inference:local", Version: 1},
			{Id: "inference:chutes", Version: 1},
			{Id: "inference:engy", Version: 2, GraceDays: 14, SinceMs: testInferDisclosureSince.UnixMilli()},
		},
	}
}

// The newest policy, the remote-work gate and its clock, each settable.
type testInferPolicySource struct {
	stateLock     sync.Mutex
	policy        *ComputePolicy
	policyErr     error
	remoteErr     error
	refreshOnWork *ComputePolicy
	now           time.Time
	operations    []ComputeRemoteOperation
}

// See InferPolicySource.
func (self *testInferPolicySource) PolicyCurrent() (*ComputePolicy, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.policy, self.policyErr
}

// See InferPolicySource.
func (self *testInferPolicySource) RemoteWork(ctx context.Context, operation ComputeRemoteOperation) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.operations = append(self.operations, operation)
	if self.remoteErr == nil && self.refreshOnWork != nil {
		self.policy, self.policyErr = self.refreshOnWork, nil
		self.refreshOnWork = nil
	}
	return self.remoteErr
}

// Publishes a new current policy or a policy-read error.
func (self *testInferPolicySource) setPolicy(policy *ComputePolicy, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.policy, self.policyErr = policy, err
}

// See InferPolicySource.
func (self *testInferPolicySource) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

// Sets the gate's time.
func (self *testInferPolicySource) setNow(now time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.now = now
}

// The person's models key as read.
type testInferModelsKey struct {
	read *HarnessModelsKeyRead
	err  error
}

// See InferModelsKeySource.
func (self *testInferModelsKey) ModelsKey(ctx context.Context) (*HarnessModelsKeyRead, error) {
	return self.read, self.err
}

// The network's floor and providers.
type testInferComputeBlock struct {
	network *ComputeNetworkModels
	err     error
}

// See InferComputeBlockSource.
func (self *testInferComputeBlock) ComputeNetworkModels(ctx context.Context) (*ComputeNetworkModels, error) {
	return self.network, self.err
}

// Device budgets that answer err, counting their asks.
type testInferBudgets struct {
	stateLock sync.Mutex
	err       error
	asked     int
}

// See InferBudgetGate.
func (self *testInferBudgets) Admit(ctx context.Context, call *InferCall) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asked += 1
	return self.err
}

// The acknowledgments covering this sidecar, changeable.
type testInferAcknowledgments struct {
	stateLock sync.Mutex
	scope     InferAcknowledgmentScope
	versions  map[string]uint32
	err       error
}

// See InferAcknowledgments.
func (self *testInferAcknowledgments) Covering(ctx context.Context) (*InferAcknowledgmentSet, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.err != nil {
		return nil, self.err
	}
	versions := map[string]uint32{}
	for id, version := range self.versions {
		versions[id] = version
	}
	return &InferAcknowledgmentSet{Scope: self.scope, Versions: versions}, nil
}

// Records an acknowledgment of id at version.
func (self *testInferAcknowledgments) acknowledge(id string, version uint32) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.versions[id] = version
}

// Runs' and bindings' marks.
type testInferMarks struct {
	stateLock sync.Mutex
	runs      map[Id][]string
	bindings  map[string][]string
	err       error
	// the session of a run below another, and those of a binding's marked runs
	sessions        map[Id]Id
	bindingSessions map[string][]Id
}

// See InferMarkSource.
func (self *testInferMarks) RunSession(ctx context.Context, runId Id) (Id, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if session, ok := self.sessions[runId]; ok {
		return session, self.err
	}
	return runId, self.err
}

// See InferMarkSource.
func (self *testInferMarks) BindingLimitedSessions(ctx context.Context, binding *InferBinding) ([]Id, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.bindingSessions[binding.Handle]), self.err
}

// See InferMarkSource.
func (self *testInferMarks) RunMarks(ctx context.Context, runId Id) ([]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.runs[runId]), self.err
}

// See InferMarkSource.
func (self *testInferMarks) BindingMarks(ctx context.Context, binding *InferBinding) ([]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.bindings[binding.Handle]), self.err
}

// Marks run with mark.
func (self *testInferMarks) mark(runId Id, mark string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.runs[runId] = append(self.runs[runId], mark)
}

// The person attached to some runs, answering each ask with answer.
type testInferAsker struct {
	stateLock sync.Mutex
	attached  map[Id]bool
	answer    func(ask *InferDisclosureAsk) (bool, error)
	asks      []*InferDisclosureAsk
}

// See InferDisclosureAsker.
func (self *testInferAsker) Attached(runId Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.attached[runId]
}

// See InferDisclosureAsker.
func (self *testInferAsker) Ask(ctx context.Context, ask *InferDisclosureAsk) (bool, error) {
	answer := func() func(ask *InferDisclosureAsk) (bool, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.asks = append(self.asks, ask)
		return self.answer
	}()
	return answer(ask)
}

// The asks made so far.
func (self *testInferAsker) asked() []*InferDisclosureAsk {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.asks)
}

// A router world whose checks are the real ones over fakes of every source: CO-18's defaults for the network, the
// person's defaults for the key, budgets with room, no acknowledgment, no mark and no one attached.
type testInferCheckWorld struct {
	*testInferRouterWorld
	policy  *testInferPolicySource
	key     *testInferModelsKey
	block   *testInferComputeBlock
	budgets *testInferBudgets
	acks    *testInferAcknowledgments
	marks   *testInferMarks
	asker   *testInferAsker
	sources *InferCheckSources
	// see testInferRouterWorld.ownKey
	keyPath InferRemotePath
}

// The check world, with change made to its fakes and sources before the router is built.
func newTestInferCheckWorld(t *testing.T, change func(world *testInferCheckWorld)) *testInferCheckWorld {
	t.Helper()
	world := &testInferCheckWorld{
		policy: &testInferPolicySource{
			policy: testInferCheckPolicy(),
			now:    testInferDisclosureSince.Add(time.Hour),
		},
		key:     &testInferModelsKey{read: &HarnessModelsKeyRead{Key: &HarnessModelsKey{}}},
		block:   &testInferComputeBlock{network: DefaultComputeNetworkModels()},
		budgets: &testInferBudgets{},
		acks:    &testInferAcknowledgments{scope: InferAcknowledgmentPerson, versions: map[string]uint32{}},
		marks:   &testInferMarks{runs: map[Id][]string{}, bindings: map[string][]string{}},
		asker:   &testInferAsker{attached: map[Id]bool{}},
	}
	world.sources = &InferCheckSources{
		Policy:          world.policy,
		ModelsKey:       world.key,
		ComputeBlock:    world.block,
		Budgets:         world.budgets,
		Acknowledgments: world.acks,
		Marks:           world.marks,
		Asker:           world.asker,
	}
	if change != nil {
		change(world)
	}
	world.testInferRouterWorld = newTestInferRouterWorld(t, func(routerWorld *testInferRouterWorld) {
		routerWorld.remote = []*InferCatalogEntry{
			testInferRemoteEntry("chutes", "qwen3.8-27b-tee", ComputeLabelAp, InferEffortLow, InferEffortHigh),
			testInferRemoteEntry("tinfoil", "gpt-oss-120b", ComputeLabelA1, InferEffortLow, InferEffortHigh),
			testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortOff, InferEffortHigh),
			testInferRemoteEntry("engy", "deepseek-v4.1-flash", ComputeLabelNone, InferEffortOff),
			testInferRemoteEntry("chutes", "kimi-k3-tee", ComputeLabelAp, InferEffortHigh),
		}
		routerWorld.checker = newInferSourceChecker(routerWorld.settings, world.sources, nil)
		routerWorld.ownKey = world.keyPath
	})
	return world
}

// How many calls reached a path or the engine.
func (self *testInferCheckWorld) dispatched() int {
	return len(self.engine.called()) + len(self.tee.called()) + len(self.direct.called())
}

// Infers model for run, draining the stream, and answers the refusal or the stream's terminal error, nil for end.
func (self *testInferCheckWorld) infer(t *testing.T, request *InferRequest) error {
	t.Helper()
	events, err := self.router.Infer(context.Background(), request)
	if err != nil {
		return err
	}
	all := testInferDrain(t, events)
	if last := all[len(all)-1]; last.Kind == InferEventError {
		return last.Error
	}
	return nil
}

// A request for model in run.
func testInferRunRequest(model string, runId Id) *InferRequest {
	request := testInferRequest(model, "")
	request.RunId = &runId
	return request
}

// A local model runs under every floor, tee_only and providers list, past every budget in every state of the balance,
// on a run carrying limited_use, with no acknowledgment, no current policy and the remote-work gate lapsed: the
// person's allow alone decides (CO-9, IC-5).
func TestCheckLocalPassesEveryFloorAndBudget(t *testing.T) {
	quotas := []*InferError{
		{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonBalance, Message: "the network cannot pay"},
		{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonBudget, Budget: "agent", Period: "day", Message: "the agent's day is spent"},
		{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonHeld, RetryAtMs: 1, Message: "held"},
	}
	for _, quota := range quotas {
		runId := NewId()
		world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
			world.block.network = &ComputeNetworkModels{Floor: ComputeLabelA2, Providers: []string{}}
			world.key.read.Key.TeeOnly = true
			world.budgets.err = quota
			world.policy.policyErr = errors.New("no policy held")
			world.policy.remoteErr = &ComputeRemoteLapsedError{Reason: ComputeRemoteLapseTicketExpired}
			world.marks.runs[runId] = []string{inferMarkLimitedUse}
		})
		if err := world.infer(t, testInferRunRequest("local-gemma-4-e4b-off", runId)); err != nil {
			t.Errorf("with %s: %v", quota.Reason, err)
		}
		if world.budgets.asked != 0 || len(world.policy.operations) != 0 {
			t.Errorf("a local call asked the budgets %d times and the gate %v", world.budgets.asked, world.policy.operations)
		}
	}

	unwired := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.sources.Policy, world.sources.ComputeBlock, world.sources.Budgets = nil, nil, nil
		world.sources.Acknowledgments, world.sources.Marks, world.sources.ModelsKey = nil, nil, nil
	})
	if err := unwired.infer(t, testInferRequest("local-gemma-4-e4b-off", "")); err != nil {
		t.Errorf("with no source wired: %v", err)
	}

	narrowed := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.key.read.Key.Allow = []string{"chutes-*"}
	})
	refused := testInferErrorOf(t, narrowed.infer(t, testInferRequest("local-gemma-4-e4b-off", "")), InferErrorModelRefused)
	if refused.Reason != string(ComputeModelRuleAllow) {
		t.Errorf("a local model off allow: %+v", refused)
	}
	unreadable := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.key.read = &HarnessModelsKeyRead{Key: &HarnessModelsKey{}, Unreadable: true}
	})
	testInferErrorOf(t, unreadable.infer(t, testInferRequest("local-gemma-4-e4b-off", "")), InferErrorModelRefused)
	if narrowed.dispatched()+unreadable.dispatched() != 0 {
		t.Error("a refused local call ran")
	}
}

// Fails unless model is refused model_refused by rule in world, before any path or engine ran.
func testInferCheckRefusedBy(t *testing.T, world *testInferCheckWorld, model string, rule string) *InferError {
	t.Helper()
	err := world.infer(t, testInferRequest(model, ""))
	refused := testInferErrorOf(t, err, InferErrorModelRefused)
	if refused.Reason != rule || refused.Model != model {
		t.Errorf("%s refused as %+v, want rule %s", model, refused, rule)
	}
	testInferErrorOf(t, world.router.Check(context.Background(), testInferRequest(model, "")), InferErrorModelRefused)
	if world.dispatched() != 0 {
		t.Errorf("%s was refused and still dispatched", model)
	}
	return refused
}

// A remote model below the network's assurance_floor is refused, rule floor, and so is one below the person's
// tee_only, rule tee_only; one at or above both runs.
func TestCheckRemoteBelowFloorRefused(t *testing.T) {
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.block.network = &ComputeNetworkModels{Floor: ComputeLabelA1, Providers: []string{"*"}}
	})
	testInferCheckRefusedBy(t, world, "chutes-qwen3.8-27b-tee-high", string(ComputeModelRuleFloor))
	testInferCheckRefusedBy(t, world, "engy-glm-5.2-off", string(ComputeModelRuleFloor))
	if err := world.infer(t, testInferRequest("tinfoil-gpt-oss-120b-high", "")); err != nil {
		t.Errorf("an A1 model under an A1 floor: %v", err)
	}
	teeOnly := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.key.read.Key.TeeOnly = true
	})
	testInferCheckRefusedBy(t, teeOnly, "engy-glm-5.2-off", string(ComputeModelRuleTeeOnly))
	if err := teeOnly.infer(t, testInferRequest("chutes-qwen3.8-27b-tee-high", "")); err != nil {
		t.Errorf("an AP model under tee_only: %v", err)
	}
}

// A remote model whose provider the network's providers list leaves out is refused, rule provider.
func TestCheckRemoteOffProviderListRefused(t *testing.T) {
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.block.network = &ComputeNetworkModels{Floor: ComputeLabelNone, Providers: []string{"tinfoil"}}
	})
	testInferCheckRefusedBy(t, world, "chutes-qwen3.8-27b-tee-high", string(ComputeModelRuleProvider))
	if err := world.infer(t, testInferRequest("tinfoil-gpt-oss-120b-low", "")); err != nil {
		t.Errorf("a listed provider: %v", err)
	}
}

// A remote model no glob of the person's allow matches is refused, rule allow, the name matched being the canonical
// name the call runs, the alias resolved first.
func TestCheckRemoteOffAllowRefused(t *testing.T) {
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.key.read.Key.Allow = []string{"local-*", "chutes-*-high"}
	})
	testInferCheckRefusedBy(t, world, "chutes-qwen3.8-27b-tee-low", string(ComputeModelRuleAllow))
	testInferCheckRefusedBy(t, world, "tinfoil-gpt-oss-120b-high", string(ComputeModelRuleAllow))
	request := testInferRequest("chutes-qwen3.8-27b-tee", "max")
	if err := world.infer(t, request); err != nil {
		t.Errorf("an alias resolving to an allowed name: %v", err)
	}
}

// A remote model the newest verified policy does not cover is unusable, rule policy, whatever the catalog lists, and so
// is every remote model while no policy is current; the policy's label is the one checked, never the catalog's.
func TestCheckRemoteUncoveredByPolicyRefused(t *testing.T) {
	world := newTestInferCheckWorld(t, nil)
	testInferCheckRefusedBy(t, world, "chutes-kimi-k3-tee-high", InferRefusedRulePolicy)
	none := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.policy.policyErr = ErrComputePolicyNotCurrent
	})
	testInferCheckRefusedBy(t, none, "tinfoil-gpt-oss-120b-high", InferRefusedRulePolicy)

	// the catalog says A1 of Chutes' model, the policy AP: an A1 floor refuses it
	lying := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.block.network = &ComputeNetworkModels{Floor: ComputeLabelA1, Providers: []string{"*"}}
	})
	lying.router.remoteCatalog = &testInferRemoteCatalog{entries: []*InferCatalogEntry{
		testInferRemoteEntry("chutes", "qwen3.8-27b-tee", ComputeLabelA1, InferEffortHigh),
	}}
	testInferCheckRefusedBy(t, lying, "chutes-qwen3.8-27b-tee-high", string(ComputeModelRuleFloor))

	// a TEE provider listed as a direct one is not covered either way
	switched := newTestInferCheckWorld(t, nil)
	switched.router.remoteCatalog = &testInferRemoteCatalog{entries: []*InferCatalogEntry{
		testInferRemoteEntry("chutes", "qwen3.8-27b", ComputeLabelNone, InferEffortHigh),
	}}
	testInferCheckRefusedBy(t, switched, "chutes-qwen3.8-27b-high", InferRefusedRulePolicy)
}

// An A1 provider whose chips the policy's custody registry vouches for reaches an A2 floor, the call carrying the floor
// for the TEE path to hold each instance to; without the registry it does not.
func TestCheckCustodyReachesA2Floor(t *testing.T) {
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.block.network = &ComputeNetworkModels{Floor: ComputeLabelA2, Providers: []string{"*"}}
	})
	testInferCheckRefusedBy(t, world, "tinfoil-gpt-oss-120b-high", string(ComputeModelRuleFloor))
	vouched := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.block.network = &ComputeNetworkModels{Floor: ComputeLabelA2, Providers: []string{"*"}}
		world.policy.policy.Custody = []*ComputePolicyCustody{{Provider: "tinfoil", Registry: "registry.example"}}
	})
	if err := vouched.infer(t, testInferRequest("tinfoil-gpt-oss-120b-high", "")); err != nil {
		t.Fatal(err)
	}
	if call := vouched.tee.called()[0]; call.Floor != ComputeLabelA2 || call.Policy == nil {
		t.Errorf("the call's floor %s, policy %v", call.Floor, call.Policy)
	}
}

// A remote model past a device-side budget is refused insufficient_quota, reason budget, naming the budget and period,
// before any path runs (§16.4).
func TestCheckRemotePastDeviceBudgetRefused(t *testing.T) {
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.budgets.err = &InferError{Code: InferErrorInsufficientQuota, Reason: InferQuotaReasonBudget, Budget: "agent", Period: "day", Message: "the agent's day budget is spent"}
	})
	err := world.infer(t, testInferRequest("chutes-qwen3.8-27b-tee-high", ""))
	refused := testInferErrorOf(t, err, InferErrorInsufficientQuota)
	if refused.Reason != InferQuotaReasonBudget || refused.Budget != "agent" || refused.Period != "day" || refused.Model != "chutes-qwen3.8-27b-tee-high" {
		t.Errorf("refused as %+v", refused)
	}
	unreadable := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.budgets.err = errors.New("the counters do not read")
	})
	refused = testInferErrorOf(t, unreadable.infer(t, testInferRequest("chutes-qwen3.8-27b-tee-high", "")), InferErrorInsufficientQuota)
	if refused.Reason != InferQuotaReasonBudget {
		t.Errorf("budgets that do not read: %+v", refused)
	}
	if world.dispatched()+unreadable.dispatched() != 0 {
		t.Error("a call past a budget ran")
	}
}

// The policy's remote-work gate lapsed refuses every remote call, rule policy, the gate asked for the call's own
// operation.
func TestCheckPolicyGateLapseRefuses(t *testing.T) {
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.policy.remoteErr = &ComputeRemoteLapsedError{Operation: ComputeRemoteModelCallTee, Reason: ComputeRemoteLapseTicketExpired}
	})
	refused := testInferCheckRefusedBy(t, world, "chutes-qwen3.8-27b-tee-high", InferRefusedRulePolicy)
	if !strings.Contains(refused.Message, "lapsed") {
		t.Errorf("refused as %+v", refused)
	}
	testInferCheckRefusedBy(t, world, "engy-glm-5.2-off", InferRefusedRulePolicy)
	if want := []ComputeRemoteOperation{ComputeRemoteModelCallTee, ComputeRemoteModelCallTee, ComputeRemoteModelCallDirect, ComputeRemoteModelCallDirect}; !slices.Equal(world.policy.operations, want) {
		t.Errorf("the gate was asked for %v", world.policy.operations)
	}
}

// Every source not wired refuses every remote call, naming what is missing, and no local one; installers that fail or
// set one source twice leave the checks refusing every remote call.
func TestCheckSourcesUnwiredRefuseRemoteNeverLocal(t *testing.T) {
	clear := []func(sources *InferCheckSources){
		func(sources *InferCheckSources) { sources.Policy = nil },
		func(sources *InferCheckSources) { sources.ModelsKey = nil },
		func(sources *InferCheckSources) { sources.ComputeBlock = nil },
		func(sources *InferCheckSources) { sources.Budgets = nil },
		func(sources *InferCheckSources) { sources.Acknowledgments = nil },
		func(sources *InferCheckSources) { sources.Marks = nil },
	}
	for _, unwire := range clear {
		world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
			unwire(world.sources)
		})
		refused := testInferCheckRefusedBy(t, world, "chutes-qwen3.8-27b-tee-high", InferRefusedRuleSource)
		if !strings.Contains(refused.Message, "does not wire") {
			t.Errorf("refused as %+v", refused)
		}
		if err := world.infer(t, testInferRequest("local-gemma-4-e4b-off", "")); err != nil {
			t.Errorf("a local call with a source unwired: %v", err)
		}
	}

	budgets := &testInferBudgets{}
	twice := []*inferCheckSourcesRegistration{
		{name: "first", install: func(sidecar *Sidecar, sources *InferCheckSources) error {
			sources.Budgets = budgets
			return nil
		}},
		{name: "second", install: func(sidecar *Sidecar, sources *InferCheckSources) error {
			sources.Budgets = &testInferBudgets{}
			return nil
		}},
	}
	if err := installInferCheckSources(nil, &InferCheckSources{}, twice); err == nil || !strings.Contains(err.Error(), "Budgets") {
		t.Errorf("two installers of one source: %v", err)
	}
	failing := []*inferCheckSourcesRegistration{
		{name: "failing", install: func(sidecar *Sidecar, sources *InferCheckSources) error {
			return errors.New("planted")
		}},
	}
	err := installInferCheckSources(nil, &InferCheckSources{}, failing)
	if err == nil {
		t.Fatal("a failing installer passed")
	}
	world := newTestInferCheckWorld(t, nil)
	world.router.checker = newInferSourceChecker(world.settings, world.sources, err)
	testInferCheckRefusedBy(t, world, "chutes-qwen3.8-27b-tee-high", InferRefusedRuleSource)
	if err := world.infer(t, testInferRequest("local-gemma-4-e4b-off", "")); err != nil {
		t.Errorf("a local call with the sources refused: %v", err)
	}
}

// An installer registers once, by name, with an installer.
func TestRegisterInferCheckSourcesRefusesABadRegistration(t *testing.T) {
	registrations := inferCheckSourcesRegistrations
	t.Cleanup(func() {
		inferCheckSourcesRegistrations = registrations
	})
	inferCheckSourcesRegistrations = []*inferCheckSourcesRegistration{}
	install := func(sidecar *Sidecar, sources *InferCheckSources) error {
		return nil
	}
	testInferPanics(t, "an empty name", func() { registerInferCheckSources("", install) })
	testInferPanics(t, "a nil installer", func() { registerInferCheckSources("budgets", nil) })
	registerInferCheckSources("budgets", install)
	testInferPanics(t, "a second registration", func() { registerInferCheckSources("budgets", install) })
}

// The catalog lists each model the static checks refuse unavailable with why, and says why no remote model is offered
// where none stays usable; a model only a call can refuse stays listed.
func TestCheckCatalogListsRefusedModelsUnavailable(t *testing.T) {
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.block.network = &ComputeNetworkModels{Floor: ComputeLabelA1, Providers: []string{"*"}}
		world.budgets.err = newInferError(InferErrorInsufficientQuota, "spent")
	})
	catalog, err := world.router.Catalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	unavailable, rules := map[string]string{}, map[string]ComputeModelRule{}
	for _, entry := range catalog.Entries() {
		unavailable[entry.Provider+"-"+entry.Model] = entry.Unavailable
		rules[entry.Provider+"-"+entry.Model] = entry.refusedBy
	}
	for model, wantUsable := range map[string]bool{
		"tinfoil-gpt-oss-120b":     true,
		"chutes-qwen3.8-27b-tee":   false,
		"engy-glm-5.2":             false,
		"chutes-kimi-k3-tee":       false,
		"local-gemma-4-e4b":        true,
		"engy-deepseek-v4.1-flash": false,
	} {
		if (unavailable[model] == "") != wantUsable {
			t.Errorf("%s listed %q", model, unavailable[model])
		}
	}
	// the rule goes with the sentence, which the pages tell apart by it: the network's floor, and no rule where one takes the
	// model or the money is out
	for model, want := range map[string]ComputeModelRule{
		"tinfoil-gpt-oss-120b":   "",
		"chutes-qwen3.8-27b-tee": ComputeModelRuleFloor,
		"local-gemma-4-e4b":      "",
	} {
		if rules[model] != want {
			t.Errorf("%s is refused by the rule %q, want %q", model, rules[model], want)
		}
	}
	// a seller that places its machines where sidecar never pays for work is listed with the rule, not first at a call
	excluded := newTestInferCheckWorld(t, nil)
	for claim, want := range map[string]string{"": "", "Portugal": "", "Iran": "the sanctions rule", "China": "the country-of-concern rule"} {
		listed := testInferRemoteEntry("chutes", "qwen3.8-27b-tee", ComputeLabelAp, InferEffortLow, InferEffortHigh)
		listed.Remote.RegionClaim = claim
		catalog, err := newInferCatalog([]*InferCatalogEntry{listed}, nil, "", excluded.settings)
		if err != nil {
			t.Fatal(err)
		}
		entry := excluded.router.checker.limit(t.Context(), catalog).Entries()[0]
		if (entry.Unavailable == "") != (want == "") || !strings.Contains(entry.Unavailable, want) {
			t.Errorf("a model claimed in %q is listed %q", claim, entry.Unavailable)
		}
	}
	unwired := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.sources.Marks = nil
	})
	catalog, err = unwired.router.Catalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(catalog.RemoteUnavailable(), "run marks") {
		t.Errorf("why no remote model: %q", catalog.RemoteUnavailable())
	}
}

// A router with one measured direct model and a policy switch at the next broker-catalog join.
func testInferHarnessStrengthCheck(t *testing.T) (*testInferCheckWorld, *ComputePolicy, func(policy *ComputePolicy, err error)) {
	t.Helper()
	const pin = `"provider_model_id": "test/model-35b"`
	document := testAttestPolicyEdit(t, pin, pin+`, "harness": "weak", "measured": true`)
	policy, err := testAttestVerifyDocument(t, document)
	if err != nil {
		t.Fatal(err)
	}
	world := newTestInferCheckWorld(t, func(world *testInferCheckWorld) {
		world.policy.policy = policy
		world.acks.acknowledge("inference:directtest", 2)
	})
	answer := &protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{
		testInferCatalogAnswerModel("directtest", "test-model-35b", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT, "none"),
		testInferCatalogAnswerModel("teetest", "test-model-27b", protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_TEE, "A1"),
	}}
	var afterJoin func()
	remote, err := newInferRemoteCatalog(&inferRemoteCatalogArgs{
		Ctx:     t.Context(),
		Fetcher: &testInferCatalogFetcher{answers: []*protocol.InferCatalogAnswer{answer}},
		Policy: func() (*ComputePolicy, error) {
			policy, err := world.policy.PolicyCurrent()
			if afterJoin != nil {
				afterJoin()
				afterJoin = nil
			}
			return policy, err
		},
		Settings: world.settings,
		Clock:    newTestEnvelopeClock(),
	})
	if err != nil {
		t.Fatal(err)
	}
	world.router.remoteCatalog = remote
	return world, policy, func(policy *ComputePolicy, err error) {
		afterJoin = func() {
			world.policy.setPolicy(policy, err)
		}
	}
}

// A newer policy with a new direct pin and a different TEE label, for the same canonical names.
func testInferHarnessStrengthReplacement(t *testing.T) *ComputePolicy {
	t.Helper()
	document := bytes.Replace(testAttestPolicyVersion(t, 4), []byte(`"provider_model_id": "test/model-35b"`),
		[]byte(`"provider_model_id": "test/repinned-model"`), 1)
	document = bytes.Replace(document, []byte(`"label": "AP"`), []byte(`"label": "A1"`), 1)
	policy, err := testAttestVerifyDocument(t, document)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

// Resolves through the listed catalog a Harness uses to build context.
func testInferHarnessStrengthResolution(t *testing.T, world *testInferCheckWorld, name string) *InferCatalogResolution {
	t.Helper()
	catalog, err := world.router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	resolution, err := catalog.Resolve(name, "")
	if err != nil {
		t.Fatal(err)
	}
	return resolution
}

// A device fetches the newest policy with its first remote work, which a check is as well: the check resolves the model again under
// it and answers for that one, and sends nothing.
func TestCheckResolvesAgainUnderAPolicyThatCameDuringIt(t *testing.T) {
	world, _, changeAfterJoin := testInferHarnessStrengthCheck(t)
	changeAfterJoin(testInferHarnessStrengthReplacement(t), nil)
	if err := world.router.Check(t.Context(), testInferRequest("directtest-test-model-35b-high", "")); err != nil || world.dispatched() != 0 {
		t.Fatalf("%v, %d calls", err, world.dispatched())
	}
}

// Admission accepts a separately verified copy of the same policy. A policy that repins the model during admission
// requires another resolution before the path can receive the new pin and its own strength.
func TestCheckHarnessStrengthRefusesPolicyTurnover(t *testing.T) {
	world, measured, changeAfterJoin := testInferHarnessStrengthCheck(t)
	request := testInferRequest("directtest-test-model-35b-high", "")
	equivalent, err := testAttestVerifyDocument(t, measured.Document())
	if err != nil || equivalent == measured {
		t.Fatalf("could not reverify the same policy into a separate value: %v", err)
	}
	changeAfterJoin(equivalent, nil)
	call, err := world.router.prepare(t.Context(), request, nil)
	if err != nil || call.Policy != equivalent || call.Entry.HarnessStrength != HarnessStrengthWeak ||
		call.Entry.Remote.ProviderModelId != "test/model-35b" {
		t.Fatalf("an equivalent verified policy did not preserve the weak model: %+v, %v", call, err)
	}

	repinned := testInferHarnessStrengthReplacement(t)
	changeAfterJoin(repinned, nil)
	events, err := world.router.Infer(t.Context(), request)
	refused := testInferErrorOf(t, err, InferErrorModelRefused)
	if events != nil || refused.Reason != InferRefusedRulePolicy || refused.Message != inferPolicyChangedMessage || world.dispatched() != 0 {
		t.Fatalf("admission dispatched across a policy change: %+v", refused)
	}
	if err := world.infer(t, request); err != nil {
		t.Fatal(err)
	}
	calls := world.direct.called()
	if len(calls) != 1 || calls[0].Policy != repinned || calls[0].Entry.HarnessStrength != HarnessStrengthStrong ||
		calls[0].Entry.Remote.ProviderModelId != "test/repinned-model" {
		t.Fatalf("the retried call did not use the new strong selection: %+v", calls)
	}
}

// A Harness request needs a fresh selection when the same name gains a new pin and strength.
func TestRouterBindsHarnessSelectionAtAdmission(t *testing.T) {
	world, measured, _ := testInferHarnessStrengthCheck(t)
	const name = "directtest-test-model-35b-high"
	request := testInferRequest(name, "")
	selected := testInferHarnessStrengthResolution(t, world, name)
	if selected.Entry.HarnessStrength != HarnessStrengthWeak || selected.Entry.Remote.ProviderModelId != "test/model-35b" {
		t.Fatalf("original selection = %+v", selected.Entry)
	}

	equivalent, err := testAttestVerifyDocument(t, measured.Document())
	if err != nil || equivalent == measured {
		t.Fatalf("could not reverify the selected policy into a separate value: %v", err)
	}
	world.policy.setPolicy(equivalent, nil)
	if _, err := world.router.prepare(t.Context(), request, selected); err != nil {
		t.Fatalf("a separately verified copy of the selected policy was refused: %v", err)
	}
	budgetChecks, remoteGates := world.budgets.asked, len(world.policy.operations)

	repinned := testInferHarnessStrengthReplacement(t)
	// The replacement is current even before the router joins its own catalog.
	world.policy.setPolicy(repinned, nil)
	events, err := world.router.infer(t.Context(), request, selected)
	refused := testInferErrorOf(t, err, InferErrorModelRefused)
	if events != nil || refused.Reason != inferRefusedRuleSelectionChanged || refused.Model != name ||
		world.dispatched() != 0 || world.budgets.asked != budgetChecks || len(world.policy.operations) != remoteGates {
		t.Fatalf("stale selection: stream %v, refusal %s, calls %d, budget checks %d, remote gates %d",
			events != nil, refused.Reason, world.dispatched(), world.budgets.asked-budgetChecks, len(world.policy.operations)-remoteGates)
	}

	events, err = world.router.infer(t.Context(), testInferRequest(name, ""), testInferHarnessStrengthResolution(t, world, name))
	if err != nil {
		t.Fatal(err)
	}
	received := testInferDrain(t, events)
	if len(received) == 0 || received[len(received)-1].Kind != InferEventEnd {
		t.Fatalf("the new selection did not complete: %+v", received)
	}
	calls := world.direct.called()
	if len(calls) != 1 || world.dispatched() != 1 || calls[0].Name != name || calls[0].Policy != repinned ||
		calls[0].Entry.HarnessStrength != HarnessStrengthStrong || calls[0].Entry.Remote.ProviderModelId != "test/repinned-model" {
		t.Fatalf("the new selection did not dispatch on the replacement pin and strength: %+v", calls)
	}
}

// A bound remote request needs a fresh selection if its policy changes during admission.
func TestRouterBindsHarnessSelectionThroughPolicyRefresh(t *testing.T) {
	const name = "directtest-test-model-35b-high"
	const disclosureId = "inference:directtest"
	for _, c := range []struct {
		stage        string
		reason       string
		remoteGates  int
		budgetChecks int
		asks         int
	}{
		{stage: "catalog join", reason: inferRefusedRuleSelectionChanged},
		{stage: "remote work", reason: inferRefusedRuleSelectionChanged, remoteGates: 1},
		{stage: "disclosure", reason: inferRefusedRuleSelectionChanged, remoteGates: 1, budgetChecks: 1, asks: 1},
		{stage: "disclosure declined", reason: InferDisclosureReasonDeclined, remoteGates: 1, budgetChecks: 1, asks: 1},
		{stage: "policy unavailable", reason: InferRefusedRulePolicy},
		{stage: "remote work lapsed", reason: InferRefusedRulePolicy, remoteGates: 1},
	} {
		t.Logf("checking bound admission at %s", c.stage)
		world, _, changeAfterJoin := testInferHarnessStrengthCheck(t)
		selected := testInferHarnessStrengthResolution(t, world, name)
		request := testInferRunRequest(name, NewId())
		repinned := testInferHarnessStrengthReplacement(t)
		switch c.stage {
		case "catalog join":
			changeAfterJoin(repinned, nil)
		case "remote work":
			world.policy.refreshOnWork = repinned
		case "disclosure", "disclosure declined":
			world.acks.acknowledge(disclosureId, 0)
			world.asker.attached[*request.RunId] = true
			world.asker.answer = func(ask *InferDisclosureAsk) (bool, error) {
				if ask.DisclosureId != disclosureId || ask.DisclosureVersion != 2 {
					t.Fatalf("unexpected disclosure: %+v", ask)
				}
				world.policy.setPolicy(repinned, nil)
				if c.stage == "disclosure declined" {
					return false, nil
				}
				world.acks.acknowledge(ask.DisclosureId, ask.DisclosureVersion)
				return true, nil
			}
		case "policy unavailable":
			changeAfterJoin(nil, ErrComputePolicyNotCurrent)
		case "remote work lapsed":
			world.policy.remoteErr = &ComputeRemoteLapsedError{
				Operation: ComputeRemoteModelCallDirect,
				Reason:    ComputeRemoteLapseTicketExpired,
			}
		}
		events, err := world.router.infer(t.Context(), request, selected)
		code := InferErrorModelRefused
		if c.stage == "disclosure declined" {
			code = InferErrorDisclosureRequired
		}
		refused := testInferErrorOf(t, err, code)
		if events != nil || refused.Reason != c.reason || refused.Model != name || world.dispatched() != 0 {
			t.Fatalf("admission stream %v, refusal %s for %s, calls %d", events != nil, refused.Reason, refused.Model, world.dispatched())
		}
		if remoteGates, budgets, asks := len(world.policy.operations), world.budgets.asked, len(world.asker.asked()); remoteGates != c.remoteGates ||
			budgets != c.budgetChecks || asks != c.asks {
			t.Fatalf("admission ran %d remote gates, %d budget checks and %d disclosure asks", remoteGates, budgets, asks)
		}
	}
}

// A synthetic run request with a disclosure that the checker asks and then reads back.
func testInferBoundDisclosureRequest(t *testing.T, world *testInferCheckWorld, model string, afterDisclosure func()) *InferRequest {
	t.Helper()
	const disclosureId = "inference:directtest"
	request := testInferRunRequest(model, NewId())
	agentId := NewId()
	request.AgentId = &agentId
	world.acks.acknowledge(disclosureId, 0)
	world.asker.attached[*request.RunId] = true
	world.asker.answer = func(ask *InferDisclosureAsk) (bool, error) {
		if ask.DisclosureId != disclosureId || ask.DisclosureVersion != 2 ||
			ask.RunId != *request.RunId || ask.AgentId == nil || *ask.AgentId != agentId {
			t.Fatalf("unexpected disclosure: %+v", ask)
		}
		world.acks.acknowledge(ask.DisclosureId, ask.DisclosureVersion)
		afterDisclosure()
		return true, nil
	}
	return request
}

// A models-key read with a synchronous change after the bound call's second read.
type testInferLateModelsKey struct {
	InferModelsKeySource
	afterRead func()
	reads     int
}

// Counts reads made by the preparation and makes the late transition at its actual checkpoint.
func (self *testInferLateModelsKey) ModelsKey(ctx context.Context) (*HarnessModelsKeyRead, error) {
	key, err := self.InferModelsKeySource.ModelsKey(ctx)
	self.reads++
	if self.reads == 2 {
		self.afterRead()
	}
	return key, err
}

// A policy reader that observes the checkpoint following the second models-key read.
type testInferLatePolicyRead struct {
	InferPolicySource
	models    *testInferLateModelsKey
	afterRead func()
	lateReads int
}

// Lets the fixture end the call while the final policy read is returning.
func (self *testInferLatePolicyRead) PolicyCurrent() (*ComputePolicy, error) {
	policy, err := self.InferPolicySource.PolicyCurrent()
	if self.models.reads == 2 {
		self.lateReads++
		self.afterRead()
	}
	return policy, err
}

// The signed pin stays fixed while the model key or network gate withdraws access during disclosure.
func TestRouterRefusesBoundModelAccessWithdrawal(t *testing.T) {
	const name = "directtest-test-model-35b-high"
	for _, c := range []struct {
		stage    string
		reason   string
		withdraw func(*testInferCheckWorld)
	}{
		{
			stage:  "person's allow",
			reason: string(ComputeModelRuleAllow),
			withdraw: func(world *testInferCheckWorld) {
				world.key.read = &HarnessModelsKeyRead{Key: &HarnessModelsKey{Allow: []string{}}}
			},
		},
		{
			stage:  "network's providers",
			reason: string(ComputeModelRuleProvider),
			withdraw: func(world *testInferCheckWorld) {
				world.block.network = &ComputeNetworkModels{Floor: ComputeLabelNone, Providers: []string{"teetest"}}
			},
		},
		{
			stage:  "network's assurance floor",
			reason: string(ComputeModelRuleFloor),
			withdraw: func(world *testInferCheckWorld) {
				world.block.network = &ComputeNetworkModels{Floor: ComputeLabelAp, Providers: []string{"*"}}
			},
		},
		{
			stage:  "unreadable model key",
			reason: string(ComputeModelRuleAllow),
			withdraw: func(world *testInferCheckWorld) {
				world.key.err = errors.New("the test models key no longer reads")
			},
		},
		{
			stage:  "unreadable network model policy",
			reason: InferRefusedRuleSource,
			withdraw: func(world *testInferCheckWorld) {
				world.block.err = ErrComputePolicyUnread
			},
		},
	} {
		t.Logf("withdrawing %s at disclosure", c.stage)
		world, measured, _ := testInferHarnessStrengthCheck(t)
		selected := testInferHarnessStrengthResolution(t, world, name)
		if selected.Name != name || !selected.Entry.matchesPolicyModel() || selected.Entry.policyModel.policy != measured ||
			selected.Entry.HarnessStrength != HarnessStrengthWeak || selected.Entry.Remote.ProviderModelId != "test/model-35b" {
			t.Fatalf("the disclosure did not begin with the signed weak selection: %+v", selected)
		}
		request := testInferBoundDisclosureRequest(t, world, name, func() { c.withdraw(world) })
		events, err := world.router.infer(t.Context(), request, selected)
		refused := testInferErrorOf(t, err, InferErrorModelRefused)
		policy, err := world.policy.PolicyCurrent()
		if events != nil || refused.Model != name || refused.Reason != c.reason || policy != measured || err != nil ||
			world.dispatched() != 0 {
			t.Fatalf("withdrawn model access: stream %t, refusal %+v, same policy %t, policy error %v, calls %d",
				events != nil, refused, policy == measured, err, world.dispatched())
		}
		if len(world.policy.operations) != 1 || world.budgets.asked != 1 || len(world.asker.asked()) != 1 {
			t.Fatalf("made %d remote work checks, %d budget checks and %d disclosure asks",
				len(world.policy.operations), world.budgets.asked, len(world.asker.asked()))
		}
	}
}

// The signed policy can turn over or the request can end before the extra bound check is complete.
func TestRouterRefusesBoundPolicyOrCancellationAtModelRecheck(t *testing.T) {
	const name = "directtest-test-model-35b-high"
	for _, c := range []struct {
		stage       string
		code        InferErrorCode
		reason      string
		modelReads  int
		policyReads int
	}{
		{stage: "policy lost in disclosure", code: InferErrorModelRefused, reason: InferRefusedRulePolicy, modelReads: 1},
		{stage: "policy lost in model read", code: InferErrorModelRefused, reason: InferRefusedRulePolicy, modelReads: 2, policyReads: 1},
		{stage: "policy replaced in model read", code: InferErrorModelRefused, reason: inferRefusedRuleSelectionChanged, modelReads: 2, policyReads: 1},
		{stage: "canceled in model read", code: InferErrorCanceled, modelReads: 2},
		{stage: "canceled in equivalent policy read", code: InferErrorCanceled, modelReads: 2, policyReads: 1},
		{stage: "canceled in replacement policy read", code: InferErrorCanceled, modelReads: 2, policyReads: 1},
	} {
		t.Logf("checking %s", c.stage)
		world, measured, _ := testInferHarnessStrengthCheck(t)
		selected := testInferHarnessStrengthResolution(t, world, name)
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		request := testInferBoundDisclosureRequest(t, world, name, func() {
			if c.stage == "policy lost in disclosure" {
				world.policy.setPolicy(nil, ErrComputePolicyNotCurrent)
			}
		})
		models := &testInferLateModelsKey{
			InferModelsKeySource: world.key,
			afterRead: func() {
				switch c.stage {
				case "policy lost in model read":
					world.policy.setPolicy(nil, ErrComputePolicyNotCurrent)
				case "policy replaced in model read", "canceled in replacement policy read":
					world.policy.setPolicy(testInferHarnessStrengthReplacement(t), nil)
				case "canceled in model read":
					cancel()
				case "canceled in equivalent policy read":
					equivalent, err := testAttestVerifyDocument(t, measured.Document())
					if err != nil || equivalent == measured {
						t.Fatalf("could not independently verify the same policy: %v", err)
					}
					world.policy.setPolicy(equivalent, nil)
				}
			},
		}
		policy := &testInferLatePolicyRead{
			InferPolicySource: world.policy,
			models:            models,
			afterRead: func() {
				if c.stage == "canceled in equivalent policy read" || c.stage == "canceled in replacement policy read" {
					cancel()
				}
			},
		}
		world.sources.ModelsKey = models
		world.sources.Policy = policy
		events, err := world.router.infer(ctx, request, selected)
		refused := testInferErrorOf(t, err, c.code)
		if events != nil || refused.Model != name || refused.Reason != c.reason || world.dispatched() != 0 {
			t.Fatalf("stream %t, refusal %+v, calls %d", events != nil, refused, world.dispatched())
		}
		if models.reads != c.modelReads || policy.lateReads != c.policyReads {
			t.Fatalf("checked %d models reads and %d final policy reads, want %d and %d",
				models.reads, policy.lateReads, c.modelReads, c.policyReads)
		}
		if len(world.policy.operations) != 1 || world.budgets.asked != 1 || len(world.asker.asked()) != 1 {
			t.Fatalf("made %d remote work checks, %d budget checks and %d disclosure asks",
				len(world.policy.operations), world.budgets.asked, len(world.asker.asked()))
		}
	}
}

// The fresh gate can withdraw a previously sufficient floor and cannot relax the original floor of a prepared call.
func TestRouterKeepsBoundAssuranceFloor(t *testing.T) {
	const name = "teetest-test-model-27b-high"
	for _, c := range []struct {
		initial ComputeLabel
		current ComputeLabel
	}{
		{initial: ComputeLabelNone, current: ComputeLabelAp},
		{initial: ComputeLabelAp, current: ComputeLabelNone},
	} {
		t.Logf("changing the network floor from %s to %s", c.initial, c.current)
		world, measured, _ := testInferHarnessStrengthCheck(t)
		world.block.network = &ComputeNetworkModels{Floor: c.initial, Providers: []string{"*"}}
		selected := testInferHarnessStrengthResolution(t, world, name)
		if !selected.Entry.matchesPolicyModel() || selected.Entry.Label != ComputeLabelAp ||
			selected.Entry.Remote.ProviderModelId != "chute-test-0001" || !selected.Entry.Label.Meets(c.current) {
			t.Fatalf("the signed TEE model does not independently meet the observed floor: %+v", selected)
		}
		equivalent, err := testAttestVerifyDocument(t, measured.Document())
		if err != nil || equivalent == measured {
			t.Fatalf("could not independently verify the same policy: %v", err)
		}
		models := &testInferLateModelsKey{
			InferModelsKeySource: world.key,
			afterRead: func() {
				world.block.network = &ComputeNetworkModels{Floor: c.current, Providers: []string{"*"}}
				world.policy.setPolicy(equivalent, nil)
			},
		}
		world.sources.ModelsKey = models
		request := testInferRunRequest(name, NewId())
		if c.initial == ComputeLabelNone {
			events, err := world.router.infer(t.Context(), request, selected)
			refused := testInferErrorOf(t, err, InferErrorModelRefused)
			if events != nil || refused.Model != name || refused.Reason != string(ComputeModelRuleFloor) {
				t.Fatalf("tightened floor: stream %t, refusal %+v", events != nil, refused)
			}
		} else {
			call, err := world.router.prepare(t.Context(), request, selected)
			if err != nil || call == nil || call.Floor != c.initial || call.Policy != equivalent || call.Request != request {
				t.Fatalf("relaxed floor did not keep the original assurance and finalized policy: %+v, %v", call, err)
			}
		}
		if models.reads != 2 || len(world.policy.operations) != 1 || world.budgets.asked != 1 ||
			len(world.asker.asked()) != 0 || world.dispatched() != 0 {
			t.Fatalf("TEE made %d models reads, %d remote work checks, %d budget checks, %d disclosure asks and %d calls",
				models.reads, len(world.policy.operations), world.budgets.asked, len(world.asker.asked()), world.dispatched())
		}
	}
}

// Losing the policy during the catalog check or SDK listing hides the remote measurement. Earlier catalogs retain
// the strengths they resolved, and the local model retains its strength from the release.
func TestCheckCatalogHarnessStrengthDoesNotSurvivePolicyLoss(t *testing.T) {
	world, measured, changeAfterJoin := testInferHarnessStrengthCheck(t)
	world.router.manifest.Models[0].Measured = true
	world.router.manifest.Models[0].HarnessStrength = HarnessStrengthWeak
	before, err := world.router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	changeAfterJoin(nil, ErrComputePolicyNotCurrent)
	after, err := world.router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if entry := testInferJoinedEntry(after.Entries(), "directtest", "test-model-35b"); entry == nil ||
		entry.HarnessStrength != HarnessStrengthStrong || entry.Unavailable == "" {
		t.Fatalf("the catalog still uses a remote measurement after policy loss: %+v", entry)
	}
	if _, err := after.Resolve("directtest-test-model-35b-high", ""); !errors.Is(err, ErrInferModelUnavailable) {
		t.Fatalf("the catalog still resolves a remote model after policy loss: %v", err)
	}
	if entry, err := before.Resolve("directtest-test-model-35b-high", ""); err != nil || entry.Entry.HarnessStrength != HarnessStrengthWeak {
		t.Fatalf("an existing catalog snapshot changed: %+v, %v", entry, err)
	}

	checkProjection := func(catalog *InferCatalog, policy *ComputePolicy, strength HarnessStrength, available bool, label ComputeLabel, pin string) {
		t.Helper()
		data, err := json.Marshal(InferModelsListingOf(catalog, nil, policy, nil))
		if err != nil {
			t.Fatal(err)
		}
		var listed InferModelsListing
		if err := json.Unmarshal(data, &listed); err != nil {
			t.Fatal(err)
		}
		remote := slices.IndexFunc(listed.Entries, func(entry *InferModelsEntry) bool { return entry.Provider == "directtest" })
		tee := slices.IndexFunc(listed.Entries, func(entry *InferModelsEntry) bool { return entry.Provider == "teetest" })
		local := slices.IndexFunc(listed.Entries, func(entry *InferModelsEntry) bool { return entry.Name == "local-gemma-4-e2b-off" })
		if remote < 0 || listed.Entries[remote].HarnessStrength != strength || (listed.Entries[remote].Unavailable == "") != available ||
			listed.Entries[remote].Signed != available || listed.Entries[remote].Remote.ProviderModelId != pin {
			t.Errorf("direct listing did not report strength %s and pin %s with availability and signature %t: %s", strength, pin, available, data)
		}
		if tee < 0 || listed.Entries[tee].Label != label || listed.Entries[tee].Signed != available ||
			(listed.Entries[tee].Unavailable == "") != available {
			t.Errorf("TEE listing did not report label %s with availability and signature %t: %s", label, available, data)
		}
		if local < 0 || listed.Entries[local].HarnessStrength != HarnessStrengthWeak || listed.Entries[local].Unavailable != "" {
			t.Errorf("local listing lost its release strength: %s", data)
		}
	}
	repinned := testInferHarnessStrengthReplacement(t)
	checkProjection(before, measured, HarnessStrengthWeak, true, ComputeLabelAp, "test/model-35b")
	checkProjection(before, repinned, HarnessStrengthStrong, false, ComputeLabelAp, "test/model-35b")
	checkProjection(before, nil, HarnessStrengthStrong, false, ComputeLabelAp, "test/model-35b")
	checkProjection(after, nil, HarnessStrengthStrong, false, ComputeLabelAp, "test/model-35b")

	world.policy.stateLock.Lock()
	world.policy.policy, world.policy.policyErr = repinned, nil
	world.policy.stateLock.Unlock()
	current, err := world.router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	checkProjection(current, repinned, HarnessStrengthStrong, true, ComputeLabelA1, "test/repinned-model")
}

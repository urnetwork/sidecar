//go:build sidecar_e2e && sidecar_testhooks && !ios_extension && !sidecar_http && (darwin || linux)

// ur harness on the Harness's two modes (DESIGN-COMPUTE §7.4, Q-HARN-33; plan HARNESS-MODES's runtime contracts): the
// person opens and prompts agents with ur harness at a terminal, the daemon's own Harness runs them on a hosted writer,
// and computetest's scripted model answers as a remote direct model behind INFER's own router. The broker's catalog
// joins a compute policy signed with computetest.FakeComputePolicy's keys and verified by the test verifier, which
// measures one model lean and leaves the other unmeasured, so guided.

package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// With a thread store, the guided agent receives the open work instructions (§36.10).
const testHarnessModeThreads = `Before you finish, account for what you leave. Put every question for the person through ask_person,
never only in your last message. In your last plan, mark each of the person's asks answered, saying
where, or file it. Work you leave unmerged, a branch, a stash, or changes not committed or not pushed,
is finished only if the task asked for that; otherwise file it with thread_file and say why it's left.
Never merge, push or delete work just to clear the list: the person decides with Finish or Drop.`

// The lean prompt, verbatim from DESIGN-COMPUTE §7.4: a lean agent's skill section holds it after the salt line and
// before the sidecar skill.
const testHarnessModeLeanPrompt = `You are an agent in the sidecar Harness: a loop that sends this conversation to you, runs the tools you
call and adds their results. Nothing else is decided for you. How you approach the task and how you use
your context are yours to manage. Tools that aren't listed load with tools_load. context_edit drops or
shortens earlier tool results and summarizes finished work; the full record is kept either way. After
each turn the Harness adds one line: the turn, the context in use, tokens and cost so far, the budget
left, and the time elapsed. Some actions ask the person first. When the task is done, reply without
calling a tool, and say what you produced and where.`

// The plan reminder a guided agent takes after five worked turns with no plan, at most twice a run (DESIGN-UI
// Q-UI-101).
const testHarnessModePlanReminder = "For a task with three or more steps, call work_plan with your goal and steps and keep it current."

const (
	// the direct provider the fake policy lists, and its disclosure
	testHarnessModeProvider   = "engy"
	testHarnessModeDisclosure = "inference:engy"
	// measured lean by the first policy, repinned and unmeasured by the second
	testHarnessModeLeanPart = "leantest"
	testHarnessModeLeanName = "engy-leantest-off"
	testHarnessModeLeanPin  = "computetest/leantest"
	testHarnessModeRepin    = "computetest/leantest-repinned"
	// unmeasured, so guided
	testHarnessModeGuidedPart = "guidedtest"
	testHarnessModeGuidedName = "engy-guidedtest-off"
	testHarnessModeGuidedPin  = "computetest/guidedtest"
	// the writer's per-agent turn cap, the existing setting both modes keep, low enough for a run to reach it
	testHarnessModeMaxTurns = 9
)

// The newest verified policy the catalog and the checks read, and a newer one a ticket refresh installs while a call is
// admitted (RemoteWork), as ATTEST's gate can: a signed repin landing between a call's render and its dispatch.
type testHarnessModePolicy struct {
	clock sidecar.Clock

	stateLock sync.Mutex
	policy    *sidecar.ComputePolicy
	// installed at the next admission's RemoteWork
	refreshAtAdmission *sidecar.ComputePolicy
	admissions         int
}

// See sidecar.InferPolicySource.
func (self *testHarnessModePolicy) PolicyCurrent() (*sidecar.ComputePolicy, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.policy, nil
}

// See sidecar.InferPolicySource: counts the admission and installs the armed refresh.
func (self *testHarnessModePolicy) RemoteWork(ctx context.Context, operation sidecar.ComputeRemoteOperation) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.admissions += 1
	if self.refreshAtAdmission != nil {
		self.policy = self.refreshAtAdmission
		self.refreshAtAdmission = nil
	}
	return nil
}

// See sidecar.InferPolicySource.
func (self *testHarnessModePolicy) Now() time.Time {
	return self.clock.Now()
}

// Arms policy to land at the next admission.
func (self *testHarnessModePolicy) refreshAtNextAdmission(policy *sidecar.ComputePolicy) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refreshAtAdmission = policy
}

// The admissions so far.
func (self *testHarnessModePolicy) admitted() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.admissions
}

// The person's models key at its defaults, the network's compute block at CO-18's, budgets with room, the person's
// acknowledgment of the direct provider's disclosure, and runs with no marks.
type testHarnessModeSources struct{}

// See sidecar.InferModelsKeySource.
func (self testHarnessModeSources) ModelsKey(ctx context.Context) (*sidecar.HarnessModelsKeyRead, error) {
	return &sidecar.HarnessModelsKeyRead{Key: &sidecar.HarnessModelsKey{}}, nil
}

// See sidecar.InferComputeBlockSource.
func (self testHarnessModeSources) ComputeNetworkModels(ctx context.Context) (*sidecar.ComputeNetworkModels, error) {
	return sidecar.DefaultComputeNetworkModels(), nil
}

// See sidecar.InferBudgetGate.
func (self testHarnessModeSources) Admit(ctx context.Context, call *sidecar.InferCall) error {
	return nil
}

// See sidecar.InferAcknowledgments.
func (self testHarnessModeSources) Covering(ctx context.Context) (*sidecar.InferAcknowledgmentSet, error) {
	return &sidecar.InferAcknowledgmentSet{Scope: sidecar.InferAcknowledgmentPerson,
		Versions: map[string]uint32{testHarnessModeDisclosure: 1}}, nil
}

// See sidecar.InferMarkSource.
func (self testHarnessModeSources) RunMarks(ctx context.Context, runId sidecar.Id) ([]string, error) {
	return nil, nil
}

// See sidecar.InferMarkSource.
func (self testHarnessModeSources) BindingMarks(ctx context.Context, binding *sidecar.InferBinding) ([]string, error) {
	return nil, nil
}

// One call the direct path took: its canonical name, and the pin and mode of the selection it was admitted under.
type testHarnessModeDispatch struct {
	name string
	pin  string
	mode sidecar.HarnessMode
}

// The direct path, which the scripted model answers, keeping what each call was admitted under.
type testHarnessModePath struct {
	model *computetest.ScriptedModel

	stateLock  sync.Mutex
	dispatches []testHarnessModeDispatch
}

// See sidecar.InferRemotePath.
func (self *testHarnessModePath) Infer(ctx context.Context, call *sidecar.InferCall, emit sidecar.InferEmit) error {
	dispatch := testHarnessModeDispatch{name: call.Name}
	if call.Entry != nil {
		dispatch.mode = call.Entry.HarnessMode
		if call.Entry.Remote != nil {
			dispatch.pin = call.Entry.Remote.ProviderModelId
		}
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.dispatches = append(self.dispatches, dispatch)
	}()
	return self.model.Generate(ctx, call, emit)
}

// The calls so far.
func (self *testHarnessModePath) dispatched() []testHarnessModeDispatch {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.dispatches)
}

// A policy whose direct provider lists the two test models, the lean one at pin, measured lean where lean says, and
// the guided one unmeasured: signed with the fake's compute-policy key and verified through the test verifier.
func testHarnessModeSignedPolicy(t *testing.T, fake *computetest.FakeComputePolicy, version uint64, pin string, lean bool) *sidecar.ComputePolicy {
	t.Helper()
	policy := fake.NewPolicy(version)
	index := slices.IndexFunc(policy.Direct.Providers, func(provider *sidecar.ComputePolicyDirect) bool {
		return provider.Slug == testHarnessModeProvider
	})
	if index < 0 {
		t.Fatalf("the fake policy lists no direct provider %s", testHarnessModeProvider)
	}
	leanModel := &sidecar.ComputePolicyDirectModel{Model: testHarnessModeLeanPart, ProviderModelId: pin, Aliases: []string{},
		ZeroRetention: true, Upstreams: []string{}}
	if lean {
		leanModel.HarnessMode = sidecar.HarnessModeLean
	}
	policy.Direct.Providers[index].Models = []*sidecar.ComputePolicyDirectModel{leanModel, {Model: testHarnessModeGuidedPart,
		ProviderModelId: testHarnessModeGuidedPin, Aliases: []string{}, ZeroRetention: true, Upstreams: []string{}}}
	signed, err := fake.Sign(policy, computetest.FakePolicySignerPolicy)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := fake.Verifier(false)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verifier.Verify(signed.Document, signed.Signature, fake.Clock().Now())
	if err != nil {
		t.Fatal(err)
	}
	return verified
}

// The broker's catalog of the two test models: direct, labeled none, with a window wide enough that a guided agent
// takes the profile's whole set within its tool budget. The pins it names are the broker's; the policy's govern.
func testHarnessModeCatalog() *protocol.InferCatalogAnswer {
	model := func(part string) *protocol.InferCatalogModel {
		return &protocol.InferCatalogModel{
			Provider:                testHarnessModeProvider,
			Model:                   part,
			Kind:                    protocol.InferCatalogModelKind_INFER_CATALOG_MODEL_KIND_DIRECT,
			Label:                   "none",
			Efforts:                 []string{"off"},
			DefaultEffort:           "off",
			ContextWindow:           1024 * 1024,
			MaxOutput:               8 * 1024,
			Tools:                   true,
			Modalities:              []string{"text"},
			ProviderModelId:         "broker-says-" + part,
			InputNanoUsdPerMillion:  1_200_000_000,
			OutputNanoUsdPerMillion: 2_400_000_000,
		}
	}
	return &protocol.InferCatalogAnswer{Version: 1, Models: []*protocol.InferCatalogModel{
		model(testHarnessModeLeanPart), model(testHarnessModeGuidedPart),
	}}
}

// A network with EVS and GKM on and one hosted writer whose Harness caps a prompt at maxTurns, built as the bench
// world builds its writer (newDaemonHarnessBenchWorld), with no second device.
func newDaemonHarnessModeWorld(t *testing.T, maxTurns int) (*testUrFollowWorld, *enginenet.Engines, *sidecar.Sidecar) {
	t.Helper()
	return newDaemonHarnessModeWorldWith(t, func(harness *sidecar.HarnessSettings) {
		harness.MaxTurnCount = maxTurns
	})
}

// newDaemonHarnessModeWorld's world, its writer's Harness settings the defaults with change made to them.
func newDaemonHarnessModeWorldWith(t *testing.T, change func(harness *sidecar.HarnessSettings)) (*testUrFollowWorld, *enginenet.Engines, *sidecar.Sidecar) {
	t.Helper()
	settings := func() *sidecar.SidecarSettings {
		settings := sidecar.DefaultSidecarSettings()
		settings.Gkm.LateDeliverJitter = time.Nanosecond
		harness := sidecar.DefaultHarnessSettings()
		change(harness)
		settings.Harness = harness
		return testUrHostedDaemonSettings(settings)
	}
	world := newTestUrFollowWorldWithTimeout(t, 1, settings, 10*urTestTimeout)
	network := world.networks[0]
	networkId := network.NetworkId()
	testUrHostedTier(world, networkId)
	engineSettings := testUrHostedEnginesSettings()
	engineSettings.EvsInstanceFormat = sidecar.EvsRepoFormat2
	engines := enginenet.NewEngines(t, world.net, engineSettings)
	engines.OpenNetwork(networkId)
	id := networkId.String()
	if err := world.net.Fakes().Gates.Set(fmt.Sprintf("sidecar:\n  evs: {enabled: true, networks: [%q]}\n  gkm: {enabled: true, networks: [%q]}\n  format2: {enabled: true, networks: [%q]}\n", id, id, id)); err != nil {
		t.Fatal(err)
	}
	writer := world.host(network, nil)
	world.standing(writer, network)
	return world, engines, writer
}

// The person opens a lean agent and a guided one with ur harness and prompts each at the terminal. The lean agent's
// first call carries the §7.4 prompt verbatim then the sidecar skill, with the small set's tools; the guided agent's
// the sidecar skill alone, with the profile's whole set. Only the guided agent is reminded to plan, twice in a run,
// and both stop at the same per-agent turn cap with max_turns. A lean agent's tools_load call loads a guided-set tool
// that its next request declares and runs, and that a call in the same batch does not find. A lean agent's context_edit
// drops a listing, and its next request carries the drop's stub beside the listing's call. A signed same-name repin
// landing while a new lean agent's first call is admitted reaches no provider: the call is sent once, on the new pin,
// in the mode the new policy gives, guided, with the guided prompt.
// Every call is checked against the tools its turn offered and their schemas first (DESIGN-COMPUTE §31.5): the lean
// agent's call to agent_wait before the load is told to load it, and a guided agent's write with no content and call to no
// tool never run, each answered with what was wrong and the valid choices in at most 1 KiB.
func TestDaemonHarnessModesThroughUrHarness(t *testing.T) {
	if sidecar.DefaultHarnessSettings().MaxTurnCount != 100 {
		t.Fatalf("the default turn cap is %d, not the 100 guided keeps", sidecar.DefaultHarnessSettings().MaxTurnCount)
	}
	fake, err := computetest.NewFakeComputePolicy(&computetest.FakeComputePolicyArgs{Seed: "harness-mode"})
	if err != nil {
		t.Fatal(err)
	}
	measured := testHarnessModeSignedPolicy(t, fake, 1, testHarnessModeLeanPin, true)
	repinned := testHarnessModeSignedPolicy(t, fake, 2, testHarnessModeRepin, false)
	policy := &testHarnessModePolicy{clock: fake.Clock(), policy: measured}
	model, err := computetest.NewScriptedModel(nil)
	if err != nil {
		t.Fatal(err)
	}
	path := &testHarnessModePath{model: model}
	sources := testHarnessModeSources{}
	answer := testHarnessModeCatalog()
	restoreRouter, err := sidecar.SetHarnessVaultTestRouter(func() (sidecar.InferRouter, error) {
		return sidecar.NewInferRemoteRouterForTest(&sidecar.InferRemoteRouterForTestArgs{
			Router: &sidecar.InferRouterForTestArgs{
				Manifest: model.Manifest(),
				Sources: &sidecar.InferCheckSources{Policy: policy, ModelsKey: sources, ComputeBlock: sources, Budgets: sources,
					Acknowledgments: sources, Marks: sources},
			},
			Catalog: func(ctx context.Context) (*protocol.InferCatalogAnswer, error) {
				return proto.CloneOf(answer), nil
			},
			Policy: policy.PolicyCurrent,
			Paths:  map[sidecar.InferCatalogKind]sidecar.InferRemotePath{sidecar.InferCatalogKindDirect: path},
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restoreRouter)
	var restorePoster func()
	t.Cleanup(func() {
		if restorePoster != nil {
			restorePoster()
		}
	})

	world, engines, writer := newDaemonHarnessModeWorld(t, testHarnessModeMaxTurns)
	var harness *sidecar.Harness
	// Settle the agents and close the writer before testing cancels the world and the engine services unregister.
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), urTestTimeout)
		defer cancel()
		if harness != nil {
			for _, agent := range harness.Agents() {
				agent.Abort()
				if err := agent.WaitForIdle(ctx); err != nil {
					t.Errorf("agent %s did not settle before the writer closed: %v", agent.Name(), err)
				}
			}
			// the recorder observes work updates: the last one publishes on the fixture clock before Harness.Close
			// joins its delivery
			world.net.Clock().Advance(sidecar.DefaultHarnessSettings().WorkUpdateMinInterval)
		}
		if err := writer.CloseAndWait(ctx); err != nil {
			t.Errorf("the writer did not close: %v", err)
		}
	}()
	memberId := world.networks[0].Owner().MemberId
	keys, err := urDaemonGkmClient(writer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engines.CreateRepo(world.ctx, &enginenet.CreateRepoArgs{
		Sidecar: writer, Gkm: keys, Kind: protocol.RepoKind_REPO_KIND_VAULT, OwnerMemberId: &memberId,
	}); err != nil {
		t.Fatal(err)
	}
	// the fixture's sequencer takes the writer's signed agent repository declarations
	restorePoster, err = sidecar.SetHarnessVaultTestStatementPoster(writer, func(ctx context.Context, kind bridge.SignedType, body proto.Message) error {
		create, ok := body.(*protocol.RepoCreate)
		if kind != bridge.SignedType_SIGNED_REPO_CREATE || !ok ||
			(create.GetKind() != protocol.RepoKind_REPO_KIND_AGENTS && create.GetKind() != protocol.RepoKind_REPO_KIND_AGENT) {
			return errors.New("the fixture only files its member's agent repository creation statements")
		}
		create = proto.CloneOf(create)
		_, err := engines.PostStatement(ctx, writer, kind, func(header *bridge.StatementHeader) proto.Message {
			create.Header = header
			return create
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	writerRecord, err := writer.Record()
	if err != nil {
		t.Fatal(err)
	}
	if err := writerRecord.PrepareDirectWrites(world.ctx); err != nil {
		t.Fatal(err)
	}
	// the reserved config repository holds the native agents' label key
	configId, err := sidecar.IdFromBytes(writer.ConfigFollower().VerifiedState().Genesis().GetConfigRepoId())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.EvsClient().CreateRepo(world.ctx, &sidecar.EvsCreateRepoArgs{
		Kind: protocol.RepoKind_REPO_KIND_CONFIG, ResumeRepoId: &configId,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.EvsClient().AgentRepoLabelKey(world.ctx); err != nil {
		t.Fatal(err)
	}
	harness, err = writer.Harness()
	if err != nil {
		t.Fatal(err)
	}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		if err := daemon.AddSidecar(world.networks[0].NetworkId(), writer); err != nil {
			t.Fatal(err)
		}
		for _, method := range sidecar.HarnessDaemonMethods() {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})

	// One ur harness view at the person's terminal: it creates the agent named on the model, the person types line,
	// and the end of input leaves the view once that prompt settles. Each view opens a new agent, so it reads only
	// that prompt's events. Answers what the view printed.
	view := func(agent string, modelName string, output string, line string) string {
		t.Helper()
		cli, _, _ := newTestUrCli(daemon.socketPath)
		stdout, stderr := newSyncBuffer(), newSyncBuffer()
		cli.stdout, cli.stderr = stdout, stderr
		tty := &testUrHarnessTty{lines: make(chan string, 1)}
		tty.lines <- line
		close(tty.lines)
		cli.openTty = func() (urTty, error) { return tty, nil }
		ctx, cancel := context.WithTimeout(world.ctx, 2*urTestTimeout)
		defer cancel()
		args := []string{"ur", "harness", "--agent=" + agent, "--model=" + modelName, output}
		if code := cli.main(ctx, args); code != urExitOk {
			t.Fatalf("%s exited %d: %s", strings.Join(args, " "), code, stderr.String())
		}
		for _, running := range harness.Agents() {
			if running.Name() == agent {
				if err := running.WaitForIdle(ctx); err != nil {
					t.Fatal(err)
				}
				return stdout.String()
			}
		}
		t.Fatalf("ur harness opened no agent named %s", agent)
		return ""
	}
	// scripts turns, answering the index of the next call
	script := func(turns ...*computetest.ScriptedTurn) int {
		t.Helper()
		if err := model.Script(turns...); err != nil {
			t.Fatal(err)
		}
		return len(model.Calls())
	}
	// the calls since from, each of which played its turn whole, with no turn left over
	played := func(from int, count int) []*computetest.ScriptedCall {
		t.Helper()
		calls := model.Calls()
		if len(calls) != from+count || model.Remaining() != 0 {
			t.Fatalf("%d calls, %d turns left; want %d calls", len(calls)-from, model.Remaining(), count)
		}
		for _, call := range calls[from:] {
			if call.Turn < 0 || call.Err != nil {
				t.Fatalf("a call played turn %d: %v", call.Turn, call.Err)
			}
		}
		return calls[from:]
	}
	usage := func() *sidecar.InferUsage {
		return &sidecar.InferUsage{InputTokens: 3, OutputTokens: 1}
	}
	// a prompt that keeps working: every call lists the workspace, so the run ends only at the turn cap
	working := func(modelName string, prompt string) int {
		turns := []*computetest.ScriptedTurn{}
		for i := range testHarnessModeMaxTurns {
			match := &computetest.ScriptedMatch{Model: modelName}
			if i == 0 {
				match.UserText = prompt
			}
			turns = append(turns, &computetest.ScriptedTurn{Match: match,
				ToolCalls: []*computetest.ScriptedToolCall{{Name: "ls", Arguments: "{}"}}, Usage: usage()})
		}
		return script(turns...)
	}

	// what each mode should start with, from the registry the Harness built its tools from and the skill's own text
	registry := harness.Tools()
	served := func(names []string) []string {
		kept := []string{}
		for _, name := range names {
			if slices.Contains(kept, name) {
				continue
			}
			tool, _, ok := registry.Tool(name, sidecar.HarnessProfileLocal)
			if !ok {
				continue
			}
			if available, offered := tool.(sidecar.HarnessToolAvailable); offered && !available.Available(context.Background()) {
				continue
			}
			kept = append(kept, name)
		}
		return kept
	}
	// lean: the small set, then bash, context_edit and tools_load, each where the local profile serves it (§7.4)
	leanTools := served(append(slices.Clone(sidecar.DefaultHarnessSettings().SmallToolNames), "bash", "context_edit", "tools_load"))
	// guided: the profile's whole set but the tools only a lean agent declares, which the window's tool budget holds
	guidedTools := slices.DeleteFunc(served(registry.Names(sidecar.HarnessProfileLocal)), func(name string) bool {
		_, spec, _ := registry.Tool(name, sidecar.HarnessProfileLocal)
		return spec.LeanOnly
	})
	if !slices.Contains(leanTools, "ls") || !slices.Contains(leanTools, sidecar.AgentToolWorkPlan) || len(guidedTools) <= len(leanTools) {
		t.Fatalf("the sets to expect: lean %v, guided %v", leanTools, guidedTools)
	}
	skillText, err := sidecar.SkillText(sidecar.SkillProfileLocal)
	if err != nil {
		t.Fatal(err)
	}
	// the system text after the salt line: the skill section's text, then the skills the tools come with, by name
	systemOf := func(first string, tools []string) string {
		skills := map[string]string{}
		for _, name := range tools {
			_, spec, ok := registry.Tool(name, sidecar.HarnessProfileLocal)
			if !ok || spec.Skill == nil {
				continue
			}
			if _, held := skills[spec.Skill.Name]; !held {
				skills[spec.Skill.Name] = spec.Skill.Text
			}
		}
		texts := []string{first}
		for _, name := range slices.Sorted(maps.Keys(skills)) {
			if skills[name] != "" {
				texts = append(texts, skills[name])
			}
		}
		return strings.Join(texts, "\n\n")
	}
	// the system text a call received after its salt line, and its tools' names
	received := func(call *computetest.ScriptedCall) (string, []string) {
		t.Helper()
		messages := call.Request.Messages
		if len(messages) == 0 || messages[0].Role != sidecar.InferRoleSystem {
			t.Fatal("the request has no system message")
		}
		salt, system := sidecar.InferCacheSaltCut(messages[0].Text())
		if salt == "" {
			t.Fatal("the system text starts with no salt line")
		}
		tools := []string{}
		for _, tool := range call.Request.Tools {
			tools = append(tools, tool.Name)
		}
		return system, tools
	}
	// the plan reminders a call's messages carry
	reminders := func(call *computetest.ScriptedCall) int {
		count := 0
		for _, message := range call.Request.Messages {
			if message.Role == sidecar.InferRoleUser && strings.Contains(message.Text(), testHarnessModePlanReminder) {
				count += 1
			}
		}
		return count
	}
	// one mode's agent, opened and prompted through ur harness: its first call's prompt and tools, the plan reminders
	// each call carries, the turn cap, and the selection each call was dispatched under
	run := func(agent string, modelName string, pin string, mode sidecar.HarnessMode, system string, tools []string, wantReminders []int) {
		t.Helper()
		const prompt = "Look around the workspace."
		from := working(modelName, prompt)
		dispatchedBefore := len(path.dispatched())
		printed := view(agent, modelName, "--json", prompt)
		if !strings.Contains(printed, `"stopReason":"max_turns"`) {
			t.Fatalf("the %s run did not stop at the turn cap:\n%s", mode, printed)
		}
		calls := played(from, testHarnessModeMaxTurns)
		sentSystem, sentTools := received(calls[0])
		if sentSystem != system {
			t.Fatalf("the %s agent's system text:\n%s\nwant:\n%s", mode, sentSystem, system)
		}
		if !slices.Equal(sentTools, tools) {
			t.Fatalf("the %s agent's tools: %v, want %v", mode, sentTools, tools)
		}
		for i, call := range calls {
			if got := reminders(call); got != wantReminders[i] {
				t.Fatalf("the %s agent's call %d carries %d plan reminders, want %d", mode, i+1, got, wantReminders[i])
			}
		}
		dispatched := path.dispatched()[dispatchedBefore:]
		if len(dispatched) != testHarnessModeMaxTurns {
			t.Fatalf("%d dispatches for the %s agent's %d calls", len(dispatched), mode, testHarnessModeMaxTurns)
		}
		for _, call := range dispatched {
			if call != (testHarnessModeDispatch{name: modelName, pin: pin, mode: mode}) {
				t.Fatalf("a %s call was dispatched as %+v", mode, call)
			}
		}
	}

	run("lean-agent", testHarnessModeLeanName, testHarnessModeLeanPin, sidecar.HarnessModeLean,
		systemOf(testHarnessModeLeanPrompt+"\n\n"+skillText, leanTools), leanTools, make([]int, testHarnessModeMaxTurns))
	// five worked turns, a reminder, one more, the second and last
	run("guided-agent", testHarnessModeGuidedName, testHarnessModeGuidedPin, sidecar.HarnessModeGuided,
		systemOf(testHarnessModeThreads+"\n\n"+skillText, guidedTools), guidedTools, []int{0, 0, 0, 0, 0, 1, 2, 2, 2})

	// The lean agent already has find. It loads agent_wait and checks the previous agent's completed run.
	// The call alongside tools_load must be refused until the next turn declares agent_wait.
	const loadPrompt = "Check whether guided-agent finished."
	resultOf := func(call *computetest.ScriptedCall, callId string) string {
		t.Helper()
		for _, message := range call.Request.Messages {
			if message.Role == sidecar.InferRoleTool && message.ToolCallId == callId {
				return message.Text()
			}
		}
		t.Fatalf("the request carries no result for %s", callId)
		return ""
	}
	if !slices.Contains(leanTools, "find") || !slices.Contains(guidedTools, "find") ||
		!slices.Contains(leanTools, "rg") || !slices.Contains(guidedTools, "rg") {
		t.Fatalf("search missing from the starting tools: lean %v, guided %v", leanTools, guidedTools)
	}
	if slices.Contains(leanTools, "agent_wait") || !slices.Contains(guidedTools, "agent_wait") {
		t.Fatalf("agent_wait availability: lean %v, guided %v", leanTools, guidedTools)
	}
	loadFrom := script(
		&computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{Model: testHarnessModeLeanName, UserText: loadPrompt},
			ToolCalls: []*computetest.ScriptedToolCall{{Id: "load-1", Name: "tools_load", Arguments: `{"names":["agent_wait"]}`},
				{Id: "early-wait", Name: "agent_wait", Arguments: `{"agent":"guided-agent"}`}}, Usage: usage()},
		&computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{Model: testHarnessModeLeanName},
			ToolCalls: []*computetest.ScriptedToolCall{{Id: "wait-1", Name: "agent_wait", Arguments: `{"agent":"guided-agent"}`}}, Usage: usage()},
		&computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{Model: testHarnessModeLeanName}, Text: []string{"The run finished."}, Usage: usage()})
	if printed := view("loading-agent", testHarnessModeLeanName, "--plain", loadPrompt); !strings.Contains(printed, "The run finished.") {
		t.Fatalf("the view did not show the answer:\n%s", printed)
	}
	loads := played(loadFrom, 3)
	if _, sent := received(loads[0]); !slices.Equal(sent, leanTools) {
		t.Fatalf("the loading agent's first tools: %v, want %v", sent, leanTools)
	}
	if loaded := resultOf(loads[1], "load-1"); !strings.Contains(loaded, "Loaded agent_wait") {
		t.Fatalf("tools_load answered %q", loaded)
	}
	// the batch was admitted against the tools its turn offered, which did not hold agent_wait yet (§31.5); the daemon's
	// results end with the run's status line
	if early := resultOf(loads[1], "early-wait"); !strings.HasPrefix(early, `Use tools_load to load "agent_wait" before calling it.`+"\n") {
		t.Fatalf("the same batch's agent_wait answered %q", early)
	}
	for i, call := range loads[1:] {
		if _, sent := received(call); !slices.Equal(sent, append(slices.Clone(leanTools), "agent_wait")) {
			t.Fatalf("the loading agent's call %d tools: %v, want the lean set then agent_wait", i+2, sent)
		}
	}
	// The completed run reports the same turn cap observed at the terminal.
	waited := resultOf(loads[2], "wait-1")
	if !strings.Contains(waited, `"name":"guided-agent"`) || !strings.Contains(waited, `"status":"settled"`) ||
		!strings.Contains(waited, `"stop_reason":"max_turns"`) {
		t.Fatalf("the next turn's agent_wait answered %q", waited)
	}
	for _, call := range path.dispatched()[len(path.dispatched())-3:] {
		if call != (testHarnessModeDispatch{name: testHarnessModeLeanName, pin: testHarnessModeLeanPin, mode: sidecar.HarnessModeLean}) {
			t.Fatalf("a loading call was dispatched as %+v", call)
		}
	}

	// a lean agent trims its context at the terminal (HARNESS-MODES's runtime contracts): its model lists the workspace,
	// then drops the listing with context_edit; the request after the edit carries the drop's stub in the listing's place,
	// beside its call, where the request before it carried the listing itself
	const editPrompt = "List the workspace, then trim the listing."
	editFrom := script(
		&computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{Model: testHarnessModeLeanName, UserText: editPrompt},
			ToolCalls: []*computetest.ScriptedToolCall{{Id: "ls-1", Name: "ls", Arguments: "{}"}}, Usage: usage()},
		&computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{Model: testHarnessModeLeanName},
			ToolCalls: []*computetest.ScriptedToolCall{{Id: "edit-1", Name: "context_edit", Arguments: `{"op":"drop","ids":["ls-1"]}`}},
			Usage:     usage()},
		&computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{Model: testHarnessModeLeanName}, Text: []string{"Trimmed."}, Usage: usage()})
	if printed := view("editing-agent", testHarnessModeLeanName, "--plain", editPrompt); !strings.Contains(printed, "Trimmed.") {
		t.Fatalf("the view did not show the answer:\n%s", printed)
	}
	edits := played(editFrom, 3)
	// ls's own answer on the new agent's empty workspace, then the run's status line
	const emptyListing = "(empty directory)"
	if listing := resultOf(edits[1], "ls-1"); !strings.HasPrefix(listing, emptyListing+"\n") {
		t.Fatalf("the request before the edit carried %q for the listing", listing)
	}
	if accepted := resultOf(edits[2], "edit-1"); !strings.HasPrefix(accepted, "Accepted drop of ls-1.") {
		t.Fatalf("context_edit answered %q", accepted)
	}
	if stub := resultOf(edits[2], "ls-1"); !strings.HasPrefix(stub, fmt.Sprintf("[ls result, %d bytes dropped]", len(emptyListing))) ||
		strings.Contains(stub, emptyListing) {
		t.Fatalf("the request after the edit carried %q for the listing", stub)
	}
	// the listing's call stays beside its stub
	paired := false
	for i, message := range edits[2].Request.Messages {
		if message.Role == sidecar.InferRoleTool && message.ToolCallId == "ls-1" && 0 < i {
			for _, call := range edits[2].Request.Messages[i-1].ToolCalls {
				paired = paired || call.Id == "ls-1"
			}
		}
	}
	if !paired {
		t.Fatal("the request after the edit lost the listing's call")
	}
	for _, call := range path.dispatched()[len(path.dispatched())-3:] {
		if call != (testHarnessModeDispatch{name: testHarnessModeLeanName, pin: testHarnessModeLeanPin, mode: sidecar.HarnessModeLean}) {
			t.Fatalf("an editing call was dispatched as %+v", call)
		}
	}

	// a signed same-name repin lands while a new lean agent's first call is admitted: nothing reaches the provider on
	// the stale selection, and the call goes once, on the new pin, under the guided mode the new policy gives
	from := script(&computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{Model: testHarnessModeLeanName, UserText: "Name a shape."},
		Text: []string{"Circle."}, Usage: usage()})
	admitted, dispatchedBefore := policy.admitted(), len(path.dispatched())
	policy.refreshAtNextAdmission(repinned)
	if printed := view("repinned-agent", testHarnessModeLeanName, "--plain", "Name a shape."); !strings.Contains(printed, "Circle.") {
		t.Fatalf("the view did not show the answer:\n%s", printed)
	}
	call := played(from, 1)[0]
	dispatched := path.dispatched()[dispatchedBefore:]
	if len(dispatched) != 1 || policy.admitted() != admitted+2 {
		t.Fatalf("%d dispatches after %d admissions for one call", len(dispatched), policy.admitted()-admitted)
	}
	if dispatched[0] != (testHarnessModeDispatch{name: testHarnessModeLeanName, pin: testHarnessModeRepin, mode: sidecar.HarnessModeGuided}) {
		t.Fatalf("the repinned call was dispatched as %+v", dispatched[0])
	}
	// the guided prompt replaces the lean one; the lean tools stay declared and the guided set's others follow
	tools := slices.Clone(leanTools)
	for _, name := range guidedTools {
		if !slices.Contains(tools, name) {
			tools = append(tools, name)
		}
	}
	system, sentTools := received(call)
	if want := systemOf(testHarnessModeThreads+"\n\n"+skillText, tools); system != want {
		t.Fatalf("the repinned call's system text:\n%s\nwant:\n%s", system, want)
	}
	if !slices.Equal(sentTools, tools) {
		t.Fatalf("the repinned call's tools: %v, want %v", sentTools, tools)
	}

	// a guided agent's calls that don't fit are answered before they run (DESIGN-COMPUTE §31.5): a write with no
	// content and a call to a tool the agent lacks, then a listing that shows the write never ran
	const admissionPrompt = "Write the notes."
	refusalByteCount := sidecar.DefaultHarnessSettings().ToolRefusalByteCount
	admissionFrom := script(
		&computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{Model: testHarnessModeGuidedName, UserText: admissionPrompt},
			ToolCalls: []*computetest.ScriptedToolCall{{Id: "write-1", Name: "write", Arguments: `{"path":"notes.txt"}`},
				{Id: "unknown-1", Name: "notes_tool", Arguments: `{}`}}, Usage: usage()},
		&computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{Model: testHarnessModeGuidedName},
			ToolCalls: []*computetest.ScriptedToolCall{{Id: "ls-2", Name: "ls", Arguments: "{}"}}, Usage: usage()},
		&computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{Model: testHarnessModeGuidedName}, Text: []string{"Nothing was written."}, Usage: usage()})
	dispatchedBefore = len(path.dispatched())
	if printed := view("admission-agent", testHarnessModeGuidedName, "--plain", admissionPrompt); !strings.Contains(printed, "Nothing was written.") {
		t.Fatalf("the view did not show the answer:\n%s", printed)
	}
	admissions := played(admissionFrom, 3)
	// each refusal, then the run's status line
	refusal := func(call *computetest.ScriptedCall, callId string) string {
		t.Helper()
		text, _, _ := strings.Cut(resultOf(call, callId), "\n")
		if refusalByteCount < len(text) {
			t.Fatalf("the refusal of %s is %d bytes: %q", callId, len(text), text)
		}
		return text
	}
	if text := refusal(admissions[1], "write-1"); text != `Arguments needs the required member "content".` {
		t.Fatalf("the write with no content was answered %q", text)
	}
	unknown := refusal(admissions[1], "unknown-1")
	if !strings.HasPrefix(unknown, "That tool is unavailable. Available tools: ") || !strings.Contains(unknown, `"ls"`) ||
		strings.Contains(unknown, "notes_tool") {
		t.Fatalf("the call to no tool was answered %q", unknown)
	}
	// ls's own answer on the new agent's empty workspace: the refused write left nothing
	if listing := resultOf(admissions[2], "ls-2"); !strings.HasPrefix(listing, "(empty directory)\n") {
		t.Fatalf("the listing after the refused write answered %q", listing)
	}
	for _, call := range path.dispatched()[dispatchedBefore:] {
		if call != (testHarnessModeDispatch{name: testHarnessModeGuidedName, pin: testHarnessModeGuidedPin, mode: sidecar.HarnessModeGuided}) {
			t.Fatalf("an admission call was dispatched as %+v", call)
		}
	}
}

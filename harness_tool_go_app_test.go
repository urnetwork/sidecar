//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A built-in of the network's that an agent has, for what is asked of its Go app alone.
type goAppTestTool struct {
	name string
	tier string
}

func (self *goAppTestTool) Name() string        { return self.name }
func (self *goAppTestTool) Description() string { return "A tool of the test's." }
func (self *goAppTestTool) Schema() []byte      { return []byte(`{"type":"object"}`) }
func (self *goAppTestTool) Mode() string        { return HarnessToolSequential }
func (self *goAppTestTool) Tier() string        { return self.tier }

func (self *goAppTestTool) Execute(context.Context, string, []byte, func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	return nil, errors.New("a Go app calls no tool of the Harness")
}

// The two tools in a Harness, over the Go apps of a test's device.
type harnessGoAppTestWorld struct {
	*harnessTestWorld
	apps   *goAppTestWorld
	device *goAppTestDevice
	// how often the program of apps ran
	runCount atomic.Int64
	sha256   string
}

func newHarnessGoAppTestWorld(t *testing.T, program func(program *goAppTestProgram)) *harnessGoAppTestWorld {
	t.Helper()
	world := &harnessGoAppTestWorld{apps: newGoAppTestWorld(t)}
	world.device = world.apps.addDevice("laptop", world.apps.host())
	specs := map[string]*HarnessToolSpec{}
	for _, name := range []string{HarnessToolGoBuild, HarnessToolGoRun} {
		spec := *harnessToolSpecs[name]
		spec.New = func(*Harness) (HarnessTool, error) {
			return &harnessGoAppTool{name: name, settings: DefaultHarnessSettings(), apps: func() (*GoApps, error) { return world.device.apps, nil }}, nil
		}
		specs[name] = &spec
	}
	for name, tier := range map[string]string{HarnessToolEvsRead: HarnessToolTierRead, HarnessToolEvsList: HarnessToolTierRead, HarnessToolEvsWrite: HarnessToolTierWrite, harnessMailSendName: HarnessToolTierOutward} {
		specs[name] = harnessTestSpec(&goAppTestTool{name: name, tier: tier}, true, HarnessProfileLocal)
	}
	world.harnessTestWorld = newHarnessTestWorld(t, nil, specs, nil)
	world.sha256 = world.device.build(goAppTestSource, func(of *goAppTestProgram) int {
		world.runCount.Add(1)
		program(of)
		return 0
	})
	return world
}

// One call as the loop makes it.
func (self *harnessGoAppTestWorld) call(agent *harnessAgent, name string) (*HarnessToolResult, error) {
	t := self.apps.t
	t.Helper()
	repo, folder, _ := strings.Cut(self.apps.key, ":")
	fields := map[string]any{"repo": repo, "path": folder}
	if name == HarnessToolGoRun {
		fields["sha256"] = self.sha256
	}
	args, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	tool, spec, ok := agent.toolSet.tool(name)
	if !ok {
		t.Fatalf("the agent has no %s", name)
	}
	call := agent.newLoopCall(agent.run, &HarnessPiToolCall{Id: NewId().String(), Name: name, Arguments: args})
	return goAppTestAwait(self.apps, name, func() (*HarnessToolResult, error) {
		ran, err := harnessRunToolCall(t.Context(), call, spec, tool, args, nil)
		if err != nil || ran == nil {
			return nil, err
		}
		return ran.result, nil
	})
}

// WASM-14 in the Harness: an agent builds a folder and runs the file in its own run. What a tainted run gets back is fenced.
func TestHarnessGoAppBuildsAndRuns(t *testing.T) {
	world := newHarnessGoAppTestWorld(t, func(program *goAppTestProgram) { program.run.Output(false, []byte("hello\n"), 0) })
	agent := world.agent(t, nil).(*harnessAgent)
	built, err := world.call(agent, HarnessToolGoBuild)
	if err != nil || built.Trust != HarnessToolTrusted || built.Text != "Built. sha256: "+world.sha256 {
		t.Fatalf("the build: %+v, %v", built, err)
	}
	ran, err := world.call(agent, HarnessToolGoRun)
	if err != nil || ran.Trust != HarnessToolTrusted || !strings.HasPrefix(ran.Text, "It ended well.\n") || !strings.Contains(ran.Text, "hello") {
		t.Fatalf("the run: %+v, %v", ran, err)
	}
	if view := world.device.view(); view.RunId != agent.run.Id() || view.State != GoAppStateFinished {
		t.Errorf("it ran as %+v", view)
	}
	if err := agent.run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if ran, err := world.call(agent, HarnessToolGoRun); err != nil || ran.Trust != HarnessToolUntrusted || strings.HasPrefix(ran.Text, "It ended") || !strings.Contains(ran.Text, "hello") {
		t.Errorf("in a tainted run: %+v, %v", ran, err)
	}
}

// Who gets neither tool, whatever the tools say: an agent that works for a guest, that only plans, whose ceiling leaves out
// what its Go app reads with, or that is closed.
func TestHarnessGoAppRefusals(t *testing.T) {
	for _, c := range []struct {
		what  string
		tools []string
		now   func(agent *harnessAgent)
	}{
		{what: "a guest's work", now: func(agent *harnessAgent) { agent.takeWork(testGuestOrigin(1), true) }},
		{what: "a run that only plans", now: func(agent *harnessAgent) {
			agent.stateLock.Lock()
			defer agent.stateLock.Unlock()
			agent.planning.required = true
		}},
		{what: "a ceiling without listing", tools: []string{HarnessToolGoBuild, HarnessToolGoRun, HarnessToolEvsRead, HarnessToolEvsWrite}, now: func(agent *harnessAgent) {}},
		{what: "a closed agent", now: func(agent *harnessAgent) { agent.Close() }},
	} {
		world := newHarnessGoAppTestWorld(t, func(program *goAppTestProgram) {})
		agent := world.agent(t, &HarnessAgentSpec{Tools: c.tools}).(*harnessAgent)
		c.now(agent)
		for _, name := range []string{HarnessToolGoBuild, HarnessToolGoRun} {
			if result, err := world.call(agent, name); err == nil {
				t.Errorf("%s: %s answers %+v", c.what, name, result)
			}
		}
		if world.runCount.Load() != 0 || world.device.apps.isBuilding(world.apps.key) {
			t.Errorf("%s: something was built or ran", c.what)
		}
	}
}

// What the agent couldn't do now its Go app can't either, asked at each call and not at the start alone.
func TestHarnessGoAppIsHeldToTheAgentOfNow(t *testing.T) {
	world := newHarnessGoAppTestWorld(t, func(program *goAppTestProgram) {})
	agent := world.agent(t, nil).(*harnessAgent)
	own := func() *GoAppAgentRun {
		t.Helper()
		run, err := agent.newLoopCall(agent.run, &HarnessPiToolCall{Id: NewId().String(), Name: HarnessToolGoRun}).goAppAgentRun(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return run
	}
	run := own()
	if err := errors.Join(run.Over(), run.Refusal(t.Context(), HarnessToolEvsRead), run.Refusal(t.Context(), HarnessToolEvsWrite)); err != nil {
		t.Errorf("its own tools: %v", err)
	}
	if err := run.Refusal(t.Context(), HarnessToolEvsDelete); !errors.Is(err, errHarnessToolOutsideCeiling) {
		t.Errorf("a tool that it doesn't have: %v", err)
	}
	// one of that name that isn't the Harness's own sender has no owner to ask for
	if err := run.Refusal(t.Context(), harnessMailSendName); err == nil {
		t.Error("a mail that nobody owns")
	}
	func() {
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		agent.planning.required = true
	}()
	if err := run.Refusal(t.Context(), HarnessToolEvsWrite); !errors.Is(err, errHarnessPlanning) || run.Refusal(t.Context(), HarnessToolEvsRead) != nil {
		t.Errorf("while it plans: %v", err)
	}
	func() {
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		agent.planning.required = false
	}()
	agent.takeWork(testGuestOrigin(1), true)
	if run.Refusal(t.Context(), HarnessToolEvsRead) == nil {
		t.Error("a guest's work goes on through the Go app")
	}
	agent.takeWork(HarnessPersonOrigin(), true)
	agent.Close()
	if run.Over() == nil {
		t.Error("the run goes on after its agent was closed")
	}

	// a call of no agent's own, as one of the terminal, and one of another profile
	other := world.agent(t, nil).(*harnessAgent)
	for what, call := range map[string]*HarnessCall{
		"another agent's run": agent.newLoopCall(other.run, &HarnessPiToolCall{Id: NewId().String(), Name: HarnessToolGoRun}),
		"no agent's":          NewHarnessCall(&HarnessCallArgs{Run: other.run, Profile: HarnessProfileLocal}),
		"an enclave's":        NewHarnessCall(&HarnessCallArgs{Run: other.run, Profile: HarnessProfileEnclave}),
	} {
		if _, err := call.goAppAgentRun(t.Context()); !errors.Is(err, ErrHarnessRunInvalid) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// A model that has ur in place of the typed tools reaches the same two.
func TestHarnessGoAppCommands(t *testing.T) {
	network := newHarnessTestNetwork()
	id, _ := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	world := newHarnessDesignTestWorld(t, network, nil, nil)
	network.remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
		return map[Id]EvsRepoRemote{id: {Url: "ur://acme/work"}}
	}
	sha256 := strings.Repeat("a", 64)
	folder := EvsRepoIdUrl(network.Identity(), id) + "/apps/notes"
	for name, c := range map[string]struct {
		tool  string
		words []string
		want  GoAppRunArgs
	}{
		"go build": {tool: HarnessToolGoBuild, words: []string{folder}, want: GoAppRunArgs{Path: folder}},
		"go run":   {tool: HarnessToolGoRun, words: []string{folder, "--sha256", sha256, "--timeout-s", "5"}, want: GoAppRunArgs{Path: folder, Sha256: sha256, TimeoutS: 5}},
	} {
		commands := harnessUrCommands()
		at := slices.IndexFunc(commands, func(command harnessUrCommand) bool { return command.name == name })
		if at < 0 || commands[at].tool != c.tool {
			t.Fatalf("ur has no %s for %s", name, c.tool)
		}
		shape, ok := readHarnessToolSchemaJSON((&harnessGoAppTool{name: c.tool}).Schema())
		if !ok {
			t.Fatalf("%s has no schema", c.tool)
		}
		args, err := commands[at].arguments(t.Context(), world.harness, c.words, nil, compileHarnessToolSchema(shape), 1024)
		in := GoAppRunArgs{}
		if err != nil || json.Unmarshal(args, &in) != nil || in != c.want {
			t.Errorf("%s: read as %s, %v", name, args, err)
		}
	}
}

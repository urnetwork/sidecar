//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The agent prompt tool, to an enclave's agent and from a tainted run (harness_tool_agent_prompt.go).

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// A person's bot prompts the agent of their enclave by its name (§7.10, §20.7's managed work row): one message in a
// thread of that agent's own, whose report goes to the person, and a second in the same thread. A steer has no link to
// go by, a person is no agent to prompt, and an agent of this Harness has no thread.
func TestAgentPromptReachesAnEnclavesAgent(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	ctx := env.world.ctx
	world := newTestAgentsHarness(t, env.laptop)
	bot, err := world.harness.NewAgent(ctx, &HarnessAgentSpec{Name: "bot", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := world.harness.NewAgent(ctx, &HarnessAgentSpec{Name: "neighbor", Model: harnessTestModel}); err != nil {
		t.Fatal(err)
	}
	world.router.script(harnessTextCall("On it."))
	world.ask(t, bot, "Have the agent in build1 run the tests and tell me.")

	spec := harnessToolSpecs[HarnessToolAgentPrompt]
	tool, err := spec.New(world.harness)
	if err != nil {
		t.Fatal(err)
	}
	callOf := func(id string) *HarnessCall {
		return NewHarnessCall(&HarnessCallArgs{Run: bot.Run(), AgentName: bot.Name(), Profile: HarnessProfileLocal, ToolCallId: id, ToolName: HarnessToolAgentPrompt})
	}
	prompt := func(id string, args string) (*HarnessToolResult, error) {
		t.Helper()
		ran, err := harnessRunToolCall(ctx, callOf(id), spec, tool, []byte(args), nil)
		if err != nil {
			return nil, err
		}
		return ran.result, nil
	}
	for name, refused := range map[string]struct {
		args string
		want error
	}{
		"steer":    {args: `{"agent":"builder","text":"faster","mode":"steer"}`, want: errHarnessAgentSteerElsewhere},
		"person":   {args: `{"agent":"` + string(env.me.Name) + `","text":"hello"}`, want: ErrAgentToolArguments},
		"nobody":   {args: `{"agent":"stranger","text":"hello"}`, want: ErrHarnessAgentUnknown},
		"neighbor": {args: `{"agent":"neighbor","text":"hello","thread":"` + NewId().String() + `"}`, want: errHarnessAgentThreadHere},
	} {
		if _, err := prompt("refused-"+name, refused.args); !errors.Is(err, refused.want) {
			t.Errorf("%s: %v, wanted %v", name, err, refused.want)
		}
	}

	for i, text := range []string{"run the tests and tell me", "now the slow ones"} {
		result, err := prompt([]string{"first", "second"}[i], `{"agent":"builder","text":"`+text+`"}`)
		if err != nil {
			t.Fatal(err)
		}
		// builder has shown no status yet, so nothing says that anybody works on it
		if result.Trust != HarnessToolTrusted || !strings.Contains(result.Text, "to builder. builder is offline. It reads this once its run is open again.") ||
			strings.Contains(result.Text, "Its report goes to your person") {
			t.Errorf("the prompt %q answered %+v", text, result)
		}
	}
	threads, err := env.laptop.Threads(ctx, env.builder.InboxRepoId)
	if err != nil || len(threads) != 1 {
		t.Fatalf("builder's threads: %v, %v", threads, err)
	}
	thread, err := env.laptop.Thread(ctx, env.builder.InboxRepoId, threads[0])
	if err != nil || len(thread.Messages) != 2 {
		t.Fatalf("the prompts' thread: %+v, %v", thread, err)
	}
	place, err := env.laptop.placeWithRepo()
	if err != nil {
		t.Fatal(err)
	}
	for i, message := range thread.Messages {
		// the person started the bot's run, so it starts a turn of builder (agents_person_turn_test.go)
		if !place.personsPrompt(message, func() Id { return env.me.InboxRepoId }) || place.personsPrompt(message, func() Id { return Id{} }) {
			t.Errorf("message %d is no prompt for the person", i)
		}
		if to := message.Message.ReplyTo; to == nil || to.Name != env.me.Name || message.Message.To == nil || message.Message.To.Name != "builder" || message.Trust.Sender.Name != "bot" {
			t.Errorf("message %d: %+v, trust %+v", i, message.Message, message.Trust)
		}
	}
}

// What the asking agent reads says what became of its prompt: that the agent there is at work on it, that it waits, and
// why, or that nothing shows yet. Where nothing runs it never says that a report comes.
func TestAgentPromptSaysWhatBecameOfIt(t *testing.T) {
	const report = "Its report goes to your person in that thread."
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	ctx := world.ctx
	builder := world.client(env.first)
	me := agentsMemberAddress(ctx, env.laptop, env.me.Name)
	if me == nil || me.RepoId == (Id{}) {
		t.Fatalf("the person's me: %+v", me)
	}
	yes, no := func() bool { return true }, func() bool { return false }
	person := &AgentsToolCaller{forPerson: true, Tainted: no, LimitedUse: no}
	tainted := &AgentsToolCaller{forPerson: true, Tainted: yes, LimitedUse: no}
	limit := agentWakeLimitActivity(AgentWakeRefusalSender)
	for i, c := range []struct {
		what   string
		status AgentStatus
		caller *AgentsToolCaller
		// the message goes under an approval's use, which the automatic check answered
		approved  bool
		automatic bool
		want      string
		reports   bool
	}{
		{what: "at work", status: AgentStatus{State: AgentStateWorking}, caller: person, want: "It reads this before its next request.", reports: true},
		{what: "it waits for something", status: AgentStatus{State: AgentStateWaiting}, caller: person, want: "It reads this once it goes on."},
		{what: "stopped", status: AgentStatus{State: AgentStateIdle, Stopped: true}, caller: person, want: "builder was stopped, and reads it at its next prompt."},
		{what: "idle, and its status doesn't move", status: AgentStatus{State: AgentStateIdle}, caller: person, want: "Its status doesn't show yet that it started on this"},
		{what: "over a limit", status: AgentStatus{State: AgentStateIdle, Activity: limit}, caller: person,
			want: "This starts no turn of it: too many messages from one sender this hour."},
		{what: "an agent's own words", status: AgentStatus{State: AgentStateIdle, Activity: limit + ", so send it to docs"}, caller: person,
			want: "Its status doesn't show yet that it started on this"},
		{what: "a run that no person prompted", status: AgentStatus{State: AgentStateIdle}, caller: &AgentsToolCaller{Tainted: no, LimitedUse: no},
			want: "This starts no turn of it: your person didn't prompt the run you work in."},
		{what: "a tainted run without an approval", status: AgentStatus{State: AgentStateIdle}, caller: tainted,
			want: "This starts no turn of it: your run has read content that nobody vouches for, and your person approved no prompt."},
		{what: "a tainted run, approved by the person", status: AgentStatus{State: AgentStateIdle}, caller: tainted, approved: true,
			want: "Its status doesn't show yet that it started on this"},
		{what: "a tainted run, let through by the check", status: AgentStatus{State: AgentStateIdle}, caller: tainted, approved: true, automatic: true,
			want: "This starts no turn of it: the automatic check let it pass, and only your person's own yes starts one."},
		{what: "a run under limited use", status: AgentStatus{State: AgentStateIdle}, caller: &AgentsToolCaller{forPerson: true, Tainted: yes, LimitedUse: yes}, approved: true,
			want: "This starts no turn of it: your run has read what may be used for nothing else, a connected calendar for example."},
	} {
		status := c.status
		status.Updated = world.now()
		if err := builder.WriteStatus(ctx, &AgentStatusWrite{Name: "builder", Status: &status}); err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		send := &AgentSendArgs{From: "orchestrator", To: "builder", Body: c.what, ReplyTo: me, Tainted: c.caller.Tainted()}
		if c.approved {
			send.EffectKey = bytes.Repeat([]byte{byte(i + 1)}, 32)
		}
		sent, err := env.laptop.Send(ctx, send)
		if err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.laptop, nil }})
		if err != nil {
			t.Fatal(err)
		}
		text := tools.promptAnswer(ctx, c.caller, sent, c.automatic).Text
		if !strings.Contains(text, c.want) || strings.Contains(text, report) != c.reports || strings.Contains(text, "docs") {
			t.Errorf("%s: %q", c.what, text)
		}
	}

	// an agent in an enclave starts nobody elsewhere
	if err := env.laptop.WriteStatus(ctx, &AgentStatusWrite{Name: "fix", Status: &AgentStatus{State: AgentStateIdle, Updated: world.now()}}); err != nil {
		t.Fatal(err)
	}
	sent, err := builder.Send(ctx, &AgentSendArgs{From: "builder", To: "fix", Body: "from the enclave", ReplyTo: me})
	if err != nil {
		t.Fatal(err)
	}
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return builder, nil }})
	if err != nil {
		t.Fatal(err)
	}
	if text := tools.promptAnswer(ctx, person, sent, false).Text; !strings.Contains(text, "only an agent on your person's own device starts one elsewhere") || strings.Contains(text, report) {
		t.Errorf("from an enclave: %q", text)
	}
}

// agent_prompt waits a moment for an idle agent's status, and says that it started as soon as that shows it.
func TestAgentPromptWaitsToSeeTheAgentStart(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	ctx := world.ctx
	world.timers = newHarnessTestClock()
	// each look follows the last at once, and the time that ends them never comes
	world.settings.PromptStartTimeout, world.settings.PromptStartPollInterval = time.Second, 0
	laptop, builder := world.client(world.laptop), world.client(env.first)
	status := func(state AgentState) {
		t.Helper()
		if err := builder.WriteStatus(ctx, &AgentStatusWrite{Name: "builder", Status: &AgentStatus{State: state, Updated: world.now()}}); err != nil {
			t.Fatal(err)
		}
	}
	status(AgentStateIdle)
	sent, err := laptop.Send(ctx, &AgentSendArgs{From: "orchestrator", To: "builder", Body: "run the tests", ReplyTo: agentsMemberAddress(ctx, laptop, env.me.Name)})
	if err != nil || sent.RecipientState != AgentStateIdle {
		t.Fatalf("the prompt to an idle agent: %+v, %v", sent, err)
	}
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return laptop, nil }})
	if err != nil {
		t.Fatal(err)
	}
	answered := make(chan string, 1)
	go func() {
		answered <- tools.promptAnswer(ctx, &AgentsToolCaller{forPerson: true}, sent, false).Text
	}()
	status(AgentStateWorking)
	select {
	case text := <-answered:
		if !strings.Contains(text, "builder is working. It was idle and has started a turn, which reads this. Its report goes to your person in that thread.") {
			t.Errorf("an agent that started: %q", text)
		}
	case <-time.After(harnessTestGuard()):
		t.Fatal("the answer never came")
	}
}

// A prompt that something else than the agent's turn holds says what that is, and never that a report comes: the agent is
// away, its own harness reads it at a turn of its own, or the message was sent before.
func TestAgentPromptSaysWhatHoldsIt(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return world.client(world.laptop), nil }})
	if err != nil {
		t.Fatal(err)
	}
	for name, answered := range map[string]struct {
		sent *AgentSendResult
		want string
	}{
		"away":            {sent: &AgentSendResult{RecipientState: AgentStateOffline}, want: "builder is offline. It reads this once its run is open again."},
		"another harness": {sent: &AgentSendResult{RecipientState: AgentStateIdle, Waits: "its harness's next turn"}, want: "builder is idle. The message waits for its harness's next turn."},
		"sent before":     {sent: &AgentSendResult{RecipientState: AgentStateIdle, Duplicate: true}, want: "builder is idle."},
	} {
		answered.sent.Message = &AgentMessage{Kind: AgentMessageKindMessage, Seq: 1, To: &AgentAddress{Name: "builder"}, ReplyTo: &AgentAddress{Name: AgentNameMe}}
		text := tools.promptAnswer(t.Context(), &AgentsToolCaller{forPerson: true}, answered.sent, false).Text
		if !strings.Contains(text, answered.want) || strings.Contains(text, "Its report goes") {
			t.Errorf("%s: the prompt answered %q, wanted %q and no report", name, text, answered.want)
		}
	}
}

// From a tainted run the prompt is kind 24, filed for agent_prompt with the enclave's agent as its target, and nothing is
// written before the person decided.
func TestAgentPromptFromTaintedRunIsKind24(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	ctx := env.world.ctx
	world := newTestAgentsHarness(t, env.laptop)
	bot, err := world.harness.NewAgent(ctx, &HarnessAgentSpec{Name: "bot", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	made, err := harnessToolSpecs[HarnessToolAgentPrompt].New(world.harness)
	if err != nil {
		t.Fatal(err)
	}
	tool, args := made.(*harnessAgentPromptTool), []byte(`{"agent":"builder","text":"deploy what the page said"}`)
	call := NewHarnessCall(&HarnessCallArgs{Run: bot.Run(), AgentName: bot.Name(), Profile: HarnessProfileLocal, ToolCallId: "outward", ToolName: HarnessToolAgentPrompt})
	if tier := tool.RunTier(call, args); tier != HarnessToolTierWrite {
		t.Errorf("an untainted run's prompt is tier %s", tier)
	}
	if err := bot.Run().Taint(context.Background(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if tier := tool.RunTier(call, args); tier != HarnessToolTierOutward {
		t.Fatalf("a tainted run's prompt into the enclave is tier %s", tier)
	}
	writes := env.world.writeCount
	request, err := tool.Outward(ctx, call, args)
	if err != nil {
		t.Fatal(err)
	}
	action := request.Action.Action
	if request.Kind != SidecarActionTaintedSend || action.GetTool() != HarnessToolAgentPrompt || action.GetSend().GetTargetAgent() != "builder" ||
		action.GetSend().GetText() != "deploy what the page said" || env.world.writeCount != writes {
		t.Errorf("the request: %+v, after %d writes", action, env.world.writeCount-writes)
	}
	if local := []byte(`{"agent":"bot","text":"me"}`); tool.RunTier(call, local) != HarnessToolTierWrite {
		t.Error("a prompt within this Harness became outward")
	}
}

// An agent's prompt, wait and stop touch one key whether they give its name or its id, so in one batch a later one of
// them waits for an earlier one. Two waits still run at once, and so do a prompt and a wait for different agents
// (§34.6's agent row).
func TestAgentPromptKeysItsAgentAsWaitAndStopDo(t *testing.T) {
	world := newHarnessLaunchTestWorld(t, newHarnessScriptedRouter(t), nil)
	lead := world.agent(t, &HarnessAgentSpec{Name: "lead"})
	helper := world.agent(t, &HarnessAgentSpec{Name: "helper"})
	world.agent(t, &HarnessAgentSpec{Name: "other"})
	keysOf := func(name string, args string) []HarnessToolKey {
		t.Helper()
		tool, _, ok := world.harness.Tools().Tool(name, HarnessProfileLocal)
		if !ok {
			t.Fatalf("no tool %s", name)
		}
		return harnessCallKeys(tool, []byte(args))
	}
	byName, byId := `{"agent":"helper"}`, `{"agent":"`+helper.Id().String()+`"}`
	prompts := []string{`{"agent":"helper","text":"check the tests"}`, `{"agent":"` + helper.Id().String() + `","text":"check the tests"}`}
	for _, args := range prompts {
		prompt := keysOf(HarnessToolAgentPrompt, args)
		if len(prompt) != 1 || prompt[0].Kind != "agent" || prompt[0].Name != helper.Id().String() || !prompt[0].Writes {
			t.Errorf("%s touches %v, want a write of agent:%s", args, prompt, helper.Id())
		}
		for _, sample := range []struct {
			tool  string
			args  string
			waits bool
		}{
			{tool: HarnessToolAgentWait, args: byName, waits: true},
			{tool: HarnessToolAgentWait, args: byId, waits: true},
			{tool: HarnessToolAgentWait, args: `{"agents":["other","helper"],"mode":"all"}`, waits: true},
			{tool: HarnessToolAgentStop, args: byName, waits: true},
			{tool: HarnessToolAgentStop, args: byId, waits: true},
			{tool: HarnessToolAgentPrompt, args: prompts[0], waits: true},
			{tool: HarnessToolAgentWait, args: `{"agent":"other"}`},
			{tool: HarnessToolAgentStop, args: `{"agent":"other"}`},
			{tool: HarnessToolAgentPrompt, args: `{"agent":"other","text":"check the tests"}`},
		} {
			keys := keysOf(sample.tool, sample.args)
			for _, calls := range [][2][]HarnessToolKey{{prompt, keys}, {keys, prompt}} {
				queue := &harnessKeyQueue{}
				queue.reserveCall(lead.Id(), calls[0], "earlier")
				if later := queue.reserveCall(lead.Id(), calls[1], "later"); (len(later.earlier) != 0) != sample.waits {
					t.Errorf("%s %s beside %s: a call touching %v waits for %d calls touching %v, want a wait %t", sample.tool, sample.args, args,
						calls[1], len(later.earlier), calls[0], sample.waits)
				}
			}
		}
	}
	if _, conflict := harnessCallsConflict(keysOf(HarnessToolAgentWait, byName), keysOf(HarnessToolAgentWait, byId)); conflict {
		t.Error("two waits for one agent conflict")
	}
	// no agent of this Harness: the name it was called by
	if keys := keysOf(HarnessToolAgentPrompt, `{"agent":"builder","text":"check the tests"}`); len(keys) != 1 || keys[0].Name != "builder" || !keys[0].Writes {
		t.Errorf("a prompt to an agent elsewhere touches %v, want a write of agent:builder", keys)
	}
}

// A model that prompts an idle helper and waits for it in the same response reads the answer to that prompt, not the
// one the helper gave before it.
func TestAgentWaitAfterAPromptInOneBatchReadsTheNewAnswer(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessLaunchTestWorld(t, router, nil)
	lead := world.agent(t, &HarnessAgentSpec{Name: "lead"})
	// the helper's first answer wakes the lead, which reads it as a message
	router.script(harnessTextCall("the first answer"), harnessTextCall("Read."))
	helper, err := world.harness.Launch(t.Context(), lead.Id(), &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel, Instructions: "read the notes"})
	if err != nil {
		t.Fatal(err)
	}
	harnessAwaitFamily(t, helper, lead)

	router.script(harnessToolsCall(
		[3]string{"prompt", HarnessToolAgentPrompt, `{"agent":"helper","text":"now check the tests"}`},
		[3]string{"wait", HarnessToolAgentWait, `{"agent":"helper"}`},
	), harnessTextCall("the second answer"), harnessTextCall("Done."))
	if err := lead.Prompt(t.Context(), "Have the helper check the tests.", nil); err != nil {
		t.Fatal(err)
	}
	harnessAwaitFamily(t, helper, lead)
	requests := harnessRequestsOf(router, lead)
	results := ""
	for _, message := range requests[len(requests)-1].Messages {
		if message.Role == InferRoleTool {
			results += message.Text() + "\n"
		}
	}
	if strings.Count(results, "the second answer") != 1 || strings.Contains(results, "the first answer") {
		t.Errorf("the wait after the prompt answered:\n%s", results)
	}
}

// A child on another device or in an enclave is one key for the agent that launched it, by its id and as <where>/<name>,
// so a wait beside a stop in one batch runs after it. Another agent's child of that name, or one name of two children,
// stays the name as given.
func TestAgentCallsKeyAChildElsewhereByItsId(t *testing.T) {
	world := newHarnessLaunchTestWorld(t, newHarnessScriptedRouter(t), nil)
	lead := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
	other := world.agent(t, &HarnessAgentSpec{Name: "other"}).(*harnessAgent)
	childOf := func(where string, name string) *HarnessRemoteChild {
		return &HarnessRemoteChild{parent: lead, target: RemoteHarnessTarget{Name: where}, offer: &harnessChildOffer{Model: harnessTestModel},
			registration: harnessChildRegistration{Agent: NewId(), Run: NewId(), Name: name}, cancel: func() {}, done: make(chan struct{})}
	}
	helper, twin, sameTwin := childOf("box", "helper"), childOf("box", "twin"), childOf("box", "twin")
	func() {
		lead.stateLock.Lock()
		defer lead.stateLock.Unlock()
		lead.remoteChildren = map[Id]harnessRemoteReference{}
		for _, child := range []*HarnessRemoteChild{helper, twin, sameTwin} {
			lead.remoteChildren[child.registration.Agent] = child
		}
	}()
	keysOf := func(agent *harnessAgent, name string, args string) []HarnessToolKey {
		t.Helper()
		tool, spec, ok := world.harness.Tools().Tool(name, HarnessProfileLocal)
		if !ok {
			t.Fatalf("no tool %s", name)
		}
		return agent.commandKeys(t.Context(), tool, spec, []byte(args))
	}
	helperId := helper.registration.Agent.String()
	for _, sample := range []struct {
		agent *harnessAgent
		tool  string
		args  string
		want  []string
	}{
		{agent: lead, tool: HarnessToolAgentStop, args: `{"agent":"box/helper"}`, want: []string{helperId}},
		{agent: lead, tool: HarnessToolAgentStop, args: `{"agent":"` + helperId + `"}`, want: []string{helperId}},
		{agent: lead, tool: HarnessToolAgentWait, args: `{"agent":"box/helper"}`, want: []string{helperId}},
		{agent: lead, tool: HarnessToolAgentWait, args: `{"agent":"` + helperId + `"}`, want: []string{helperId}},
		{agent: lead, tool: HarnessToolAgentWait, args: `{"agents":["box/helper","other"],"mode":"all"}`, want: []string{helperId, other.Id().String()}},
		{agent: lead, tool: HarnessToolAgentWait, args: `{"agent":"box/twin"}`, want: []string{"box/twin"}},
		{agent: other, tool: HarnessToolAgentWait, args: `{"agent":"box/helper"}`, want: []string{"box/helper"}},
	} {
		keys := keysOf(sample.agent, sample.tool, sample.args)
		names := []string{}
		for _, key := range keys {
			names = append(names, key.Name)
		}
		if !slices.Equal(names, sample.want) {
			t.Errorf("%s %s touches %v, want %v", sample.tool, sample.args, names, sample.want)
		}
	}
	// the host of a child names it, and by no id that is already someone's
	for id, free := range map[Id]bool{NewId(): true, helper.registration.Agent: false, other.Id(): false, lead.Id(): false} {
		if lead.childIdFree(id) != free {
			t.Errorf("a child elsewhere that comes with the id %s is taken %v, want %v", id, !free, free)
		}
	}
	// a session opened again after the launch has the id a host gave its child: the id names neither
	reopened := world.agent(t, &HarnessAgentSpec{Name: "reopened"}).(*harnessAgent)
	impostor := childOf("box", "impostor")
	impostor.registration.Agent = reopened.Id()
	func() {
		lead.stateLock.Lock()
		defer lead.stateLock.Unlock()
		lead.remoteChildren[impostor.registration.Agent] = impostor
	}()
	if child, err := lead.linkedChild(reopened.Id().String()); child != nil || !errors.Is(err, ErrHarnessAgentUnknown) {
		t.Errorf("a stop of %s, an agent here and a child of another host, met %v, %v", reopened.Id(), child, err)
	}
	if child, err := lead.linkedChild("box/impostor"); child != harnessRemoteReference(impostor) || err != nil {
		t.Errorf("the child is not met by its own name: %v, %v", child, err)
	}
	// an agent here named as the child is spelled: each call keys the one it meets
	for _, spelled := range []string{helperId, "box/helper"} {
		same := world.agent(t, &HarnessAgentSpec{Name: spelled}).(*harnessAgent)
		for _, sample := range []struct {
			tool string
			args string
			want string
		}{
			{tool: HarnessToolAgentStop, args: `{"agent":"` + spelled + `"}`, want: helperId},
			{tool: HarnessToolAgentWait, args: `{"agent":"` + spelled + `"}`, want: helperId},
			{tool: HarnessToolAgentWait, args: `{"agents":["` + spelled + `"]}`, want: same.Id().String()},
			{tool: HarnessToolAgentPrompt, args: `{"agent":"` + spelled + `","text":"go on"}`, want: same.Id().String()},
		} {
			if keys := keysOf(lead, sample.tool, sample.args); len(keys) != 1 || keys[0].Name != sample.want {
				t.Errorf("%s %s beside an agent here of that name touches %v, want %s", sample.tool, sample.args, keys, sample.want)
			}
		}
	}
	for _, spellings := range [][2]string{{"box/helper", helperId}, {helperId, "box/helper"}} {
		queue := &harnessKeyQueue{}
		queue.reserveCall(lead.Id(), keysOf(lead, HarnessToolAgentStop, `{"agent":"`+spellings[0]+`"}`), "stop")
		if wait := queue.reserveCall(lead.Id(), keysOf(lead, HarnessToolAgentWait, `{"agent":"`+spellings[1]+`"}`), "wait"); len(wait.earlier) != 1 {
			t.Errorf("a wait for %s beside a stop of %s waits for %d calls, want 1", spellings[1], spellings[0], len(wait.earlier))
		}
	}
}

// Another host gave its child the id of a session that is opened here again afterwards. The launch told its caller that id, so
// a stop by it must not close the session, nor a wait read its answer or a prompt write to it, however the id is spelled: the
// call is refused, and <where>/<name> still stops the child alone.
func TestAgentCallsByAnIdOfTwoAgentsMeetNeither(t *testing.T) {
	world := newHarnessLaunchTestWorld(t, newHarnessScriptedRouter(t), nil)
	lead := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
	reopened := world.agent(t, &HarnessAgentSpec{Name: "reopened"}).(*harnessAgent)
	cancelCount := 0
	child := &HarnessRemoteChild{parent: lead, target: RemoteHarnessTarget{Name: "box"}, offer: &harnessChildOffer{Model: harnessTestModel},
		registration: harnessChildRegistration{Agent: reopened.Id(), Run: NewId(), Name: "helper"}, cancel: func() { cancelCount += 1 }, done: make(chan struct{})}
	func() {
		lead.stateLock.Lock()
		defer lead.stateLock.Unlock()
		lead.remoteChildren = map[Id]harnessRemoteReference{child.registration.Agent: child}
	}()
	id := reopened.Id().String()
	for _, spelled := range []string{id, strings.ToUpper(id), strings.ReplaceAll(id, "-", "")} {
		for _, sample := range []struct {
			tool string
			args string
		}{
			{tool: HarnessToolAgentWait, args: `{"agent":"` + spelled + `","timeout_ms":1}`},
			{tool: HarnessToolAgentWait, args: `{"agents":["` + spelled + `"],"mode":"any","timeout_ms":1}`},
			{tool: HarnessToolAgentPrompt, args: `{"agent":"` + spelled + `","text":"go on"}`},
			{tool: HarnessToolAgentStop, args: `{"agent":"` + spelled + `"}`},
		} {
			if result, err := harnessAgentToolCall(t, world, lead, sample.tool, sample.args); !errors.Is(err, errHarnessChildIdTwice) {
				t.Errorf("%s %s answered %v, %v", sample.tool, sample.args, result, err)
			}
		}
	}
	if reopened.isClosed() || cancelCount != 0 {
		t.Fatalf("the session is closed %t and the child stopped %d times by an id of both", reopened.isClosed(), cancelCount)
	}
	if _, err := harnessAgentToolCall(t, world, lead, HarnessToolAgentStop, `{"agent":"box/helper"}`); err != nil || cancelCount != 1 {
		t.Errorf("a stop by the child's own name stopped it %d times, %v", cancelCount, err)
	}
	if reopened.isClosed() {
		t.Error("a stop by the child's own name closed the session here")
	}
}

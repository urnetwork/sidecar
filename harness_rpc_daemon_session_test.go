//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// One open session over Pi's RPC at the daemon (harness_rpc_daemon_session.go).

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The recorded runs as a session's test scripts them: each branch is a new agent of the world's.
type testHarnessRpcRuns struct {
	t     *testing.T
	world *harnessTestWorld
	specs chan *SessionContinueSpec
}

// One recorded message for whichever run is asked.
func (self *testHarnessRpcRuns) Messages(ctx context.Context, agent *harnessAgent, command *HarnessRpcCommand) (*HarnessRpcResponse, error) {
	return NewHarnessRpcSuccess(command.Id, command.Type, &HarnessRemoteMessages{
		Agent: agent.Id(), Run: agent.Run().Id(), Untrusted: true,
		Messages: []*HarnessPiMessage{NewHarnessPiUserMessage("recorded", nil, 1)},
	})
}

// One node, named by its run so a test sees which was read.
func (self *testHarnessRpcRuns) Tree(ctx context.Context, runId Id) ([]*SessionTreeNode, error) {
	return []*SessionTreeNode{{NodeId: &runId, ByteCount: 7}}, nil
}

// A new agent of the world for any run but one asked for at an unknown entry.
func (self *testHarnessRpcRuns) Branch(ctx context.Context, spec *SessionContinueSpec) (*SessionContinued, error) {
	self.specs <- spec
	if spec.At == "unknown" {
		return nil, ErrSessionContinueInvalid
	}
	agent := self.world.agent(self.t, nil)
	return &SessionContinued{AgentId: agent.Id(), Name: agent.Name(), NewRunId: agent.Run().Id()}, nil
}

// A world's Harness behind the daemon's mode, its new sessions the world's agents.
type testHarnessRpcSessions struct {
	world   *harnessTestWorld
	started *testDaemon
	runs    *testHarnessRpcRuns
	// the agents opened for links that named no session
	opened chan *harnessAgent
	target *harnessRpcDaemonTarget
}

// Starts the daemon over a new world.
func newTestHarnessRpcSessions(t *testing.T) *testHarnessRpcSessions {
	t.Helper()
	world := newHarnessTestWorld(t, nil, nil, nil)
	sessions := &testHarnessRpcSessions{world: world, opened: make(chan *harnessAgent, 4)}
	sessions.runs = &testHarnessRpcRuns{t: t, world: world, specs: make(chan *SessionContinueSpec, 4)}
	sessions.target = &harnessRpcDaemonTarget{
		harness: world.harness, sidecarId: Id{9}, current: func() bool { return true }, runs: sessions.runs,
		open: func(ctx context.Context) (*harnessAgent, error) {
			opened, err := world.harness.NewAgent(ctx, &HarnessAgentSpec{Model: harnessTestModel})
			if err != nil {
				return nil, err
			}
			agent := opened.(*harnessAgent)
			sessions.opened <- agent
			return agent, nil
		},
	}
	sessions.started, _ = startTestHarnessRpcDaemon(t, func(ctx context.Context, hello *DaemonHello) (*harnessRpcDaemonTarget, error) {
		target := *sessions.target
		return &target, nil
	})
	return sessions
}

// The caller's end of one session, keeping the events that came before a response.
type testHarnessRpcCaller struct {
	t     *testing.T
	codec *HarnessRpcCodec
	link  *testHarnessRpcDaemonLink
	heard []*HarnessEvent
}

// A person's link to the session of that id, or a new one for the zero id, past its handshake.
func (self *testHarnessRpcSessions) dial(t *testing.T, sessionId Id) *testHarnessRpcCaller {
	t.Helper()
	codec, link := dialTestHarnessRpc(t, self.started, func(hello *DaemonHello) {
		hello.RpcMode = string(HarnessRpcModeSession)
		if sessionId != (Id{}) {
			hello.RpcSession = sessionId.String()
		}
	})
	if _, err := codec.Hello(NewHarnessRpcHelloArgs(HarnessRpcModeSession, HarnessRpcHarnessUr)); err != nil {
		t.Fatal(err)
	}
	return &testHarnessRpcCaller{t: t, codec: codec, link: link}
}

// Sends one command, its members in pairs of a name and a value, and answers its response.
func (self *testHarnessRpcCaller) ask(kind string, members ...any) *HarnessRpcResponse {
	self.t.Helper()
	command := NewHarnessRpcCommand(NewId().String(), kind)
	for i := 0; i+1 < len(members); i += 2 {
		if err := command.SetField(members[i].(string), members[i+1]); err != nil {
			self.t.Fatal(err)
		}
	}
	if err := self.codec.WriteCommand(nil, command); err != nil {
		self.t.Fatal(err)
	}
	for {
		response, event, err := self.codec.ReadRecord()
		if err != nil {
			self.t.Fatalf("%s: %v", kind, err)
		}
		if event != nil {
			self.heard = append(self.heard, event)
			continue
		}
		if response.Id != command.Id || response.Command != kind {
			self.t.Fatalf("%s answered with %+v", kind, response)
		}
		return response
	}
}

// The data of a command that must succeed.
func (self *testHarnessRpcCaller) told(into any, kind string, members ...any) {
	self.t.Helper()
	response := self.ask(kind, members...)
	if !response.Success {
		self.t.Fatalf("%s failed: %s", kind, response.Error)
	}
	if into != nil {
		if err := json.Unmarshal(response.Data, into); err != nil {
			self.t.Fatalf("%s answered %s: %v", kind, response.Data, err)
		}
	}
}

// The reason of a command that must fail, the session going on.
func (self *testHarnessRpcCaller) refused(want string, kind string, members ...any) {
	self.t.Helper()
	response := self.ask(kind, members...)
	if response.Success || response.Data != nil || !strings.Contains(response.Error, want) {
		self.t.Fatalf("%s answered %+v, want a failure saying %q", kind, response, want)
	}
}

// The link's next event.
func (self *testHarnessRpcCaller) event() *HarnessEvent {
	self.t.Helper()
	if 0 < len(self.heard) {
		event := self.heard[0]
		self.heard = self.heard[1:]
		return event
	}
	response, event, err := self.codec.ReadRecord()
	if err != nil || response != nil {
		self.t.Fatalf("reading events: %+v %v", response, err)
	}
	return event
}

// The events until agent settles, none of them another agent's.
func (self *testHarnessRpcCaller) settles(agentId Id) []*HarnessEvent {
	self.t.Helper()
	events := []*HarnessEvent{}
	for {
		event := self.event()
		if event.Agent != agentId.String() {
			self.t.Fatalf("an event of %s on the session of %s", event.Agent, agentId)
		}
		events = append(events, event)
		if event.Type == HarnessEventAgentSettled {
			return events
		}
	}
}

// Ends the caller's input and waits for the daemon to end the link.
func (self *testHarnessRpcCaller) end() {
	self.t.Helper()
	if err := self.link.CloseWrite(); err != nil {
		self.t.Fatal(err)
	}
	for {
		_, event, err := self.codec.ReadRecord()
		if errors.Is(err, ErrHarnessRpcClosed) {
			return
		}
		if err != nil || event == nil {
			self.t.Fatalf("the session did not end with its input: %v", err)
		}
	}
}

// Pi's RPC on one open session (§7.10): its state, its events from the first, a prompt that starts a run, one refused
// while it goes on unless it says how it is queued, steering, a follow-up and a stop, each as Pi answers it. The other
// agent of the Harness hears none of it.
func TestHarnessRpcDaemonSessionTalksToItsAgent(t *testing.T) {
	sessions := newTestHarnessRpcSessions(t)
	agent := sessions.world.agent(t, &HarnessAgentSpec{Name: "builder"})
	other := sessions.world.agent(t, &HarnessAgentSpec{Name: "tester"})
	caller := sessions.dial(t, agent.Run().Id())

	state := HarnessManageAgent{}
	caller.told(&state, HarnessRpcGetState)
	if state.Id != agent.Id() || state.Run != agent.Run().Id() || state.Name != "builder" || state.Model != harnessTestModel {
		t.Fatalf("state %+v", state)
	}
	caller.told(nil, HarnessRpcSubscribe)

	held := harnessTextCall("first answer")
	held.release = make(chan struct{})
	sessions.world.router.script(held, harnessTextCall("second"), harnessTextCall("third"), harnessTextCall("fourth"),
		harnessTextCall("fifth"), harnessTextCall("sixth"))
	taken := harnessRpcSessionTaken{}
	caller.told(&taken, HarnessRpcPrompt, "message", "Fix the test.")
	if taken.Disposition != HarnessPromptStarted {
		t.Fatalf("the prompt was %q", taken.Disposition)
	}
	<-sessions.world.router.called
	caller.refused(ErrHarnessAgentRunning.Error(), HarnessRpcPrompt, "message", "And this.")
	for _, queued := range [][]any{
		{HarnessRpcPrompt, "message", "Look here first.", "streamingBehavior", "steer"},
		{HarnessRpcPrompt, "message", "Then this.", "streamingBehavior", "followUp"},
		{HarnessRpcSteer, "message", "Use the small fix."},
		{HarnessRpcFollowUp, "message", "Then tidy up."},
	} {
		caller.told(&taken, queued[0].(string), queued[1:]...)
		if taken.Disposition != HarnessPromptQueued {
			t.Fatalf("%v was %q", queued, taken.Disposition)
		}
	}
	close(held.release)
	caller.settles(agent.Id())
	texts := []string{}
	for _, request := range sessions.world.router.made() {
		for _, message := range request.Messages {
			for _, part := range message.Parts {
				texts = append(texts, part.Text)
			}
		}
	}
	said := strings.Join(texts, "\n")
	for _, want := range []string{"Fix the test.", "Look here first.", "Then this.", "Use the small fix.", "Then tidy up."} {
		if !strings.Contains(said, want) {
			t.Errorf("the model never read %q", want)
		}
	}
	if strings.Contains(said, "And this.") {
		t.Error("a refused prompt reached the model")
	}

	// how many calls the queued texts took is the Harness's: the next prompt's is the only one left
	stopped := harnessTextCall("never finished")
	stopped.release = make(chan struct{})
	func() {
		sessions.world.router.stateLock.Lock()
		defer sessions.world.router.stateLock.Unlock()
		sessions.world.router.calls = []*harnessScriptedCall{stopped}
	}()
	caller.told(nil, HarnessRpcPrompt, "message", "Something long.")
	caller.told(nil, HarnessRpcAbort)
	caller.settles(agent.Id())
	if agent.Running() || other.Running() || agent.Run().Tainted() {
		t.Fatal("the stop left a run going, or the person's own text tainted theirs")
	}
}

// A session is the person's alone: lines ur did not read from the terminal, and any under a harness process, are
// refused in the handshake with the reason. So is a session nobody has open. None of them opens a session.
func TestHarnessRpcDaemonSessionIsThePersonsAlone(t *testing.T) {
	sessions := newTestHarnessRpcSessions(t)
	agent := sessions.world.agent(t, &HarnessAgentSpec{Name: "private-name"})
	for _, test := range []struct {
		name         string
		unconfirmed  bool
		underHarness bool
		session      Id
		refusal      string
	}{
		{name: "piped", unconfirmed: true, session: agent.Run().Id(), refusal: errHarnessRpcSessionPerson.Error()},
		{name: "piped, a new one", unconfirmed: true, refusal: errHarnessRpcSessionPerson.Error()},
		{name: "under a harness", underHarness: true, session: agent.Run().Id(), refusal: errHarnessRpcSessionPerson.Error()},
		{name: "an agent's id is no session's", session: agent.Id(), refusal: errHarnessRpcSessionNone.Error()},
		{name: "unknown", session: Id{77}, refusal: errHarnessRpcSessionNone.Error()},
	} {
		sessions.target.underHarness = test.underHarness
		caller, _ := dialTestHarnessRpc(t, sessions.started, func(hello *DaemonHello) {
			hello.RpcMode = string(HarnessRpcModeSession)
			hello.Confirmed = !test.unconfirmed
			if test.session != (Id{}) {
				hello.RpcSession = test.session.String()
			}
		})
		_, err := caller.Hello(NewHarnessRpcHelloArgs(HarnessRpcModeSession, HarnessRpcHarnessUr))
		if !errors.Is(err, ErrHarnessRpcHandshake) || !strings.Contains(err.Error(), test.refusal) || strings.Contains(err.Error(), "private-name") {
			t.Fatalf("%s: the handshake returned %v", test.name, err)
		}
	}
	if len(sessions.opened) != 0 {
		t.Fatal("a refused link opened a session")
	}
}

// A link that names no session opens one. It is closed with the link when nothing was asked of it, and stays open for
// --session to reach again once something was.
func TestHarnessRpcDaemonSessionNewStaysOnlyWhenUsed(t *testing.T) {
	sessions := newTestHarnessRpcSessions(t)
	caller := sessions.dial(t, Id{})
	unused := <-sessions.opened
	state := HarnessManageAgent{}
	caller.told(&state, HarnessRpcGetState)
	if state.Run != unused.Run().Id() {
		t.Fatalf("the link reaches %+v, not the session opened for it", state)
	}
	caller.end()
	<-unused.lifeCtx.Done()

	caller = sessions.dial(t, Id{})
	used := <-sessions.opened
	sessions.world.router.script(harnessTextCall("done"))
	caller.told(nil, HarnessRpcSubscribe)
	caller.told(nil, HarnessRpcPrompt, "message", "Say done.")
	settled := caller.settles(used.Id())
	caller.end()
	if used.closeUnused() || used.isClosed() {
		t.Fatal("a session that was talked to closed with its link")
	}

	// the next link resumes past what the last one showed, with nothing lost or shown twice
	caller = sessions.dial(t, used.Run().Id())
	last := settled[len(settled)-2].Seq
	caller.told(nil, HarnessRpcSubscribe, "from_seq", last)
	if event := caller.event(); event.Seq != settled[len(settled)-1].Seq || event.Type != HarnessEventAgentSettled {
		t.Fatalf("resuming after %d read %+v", last, event)
	}
}

// switch_session moves the link's later commands and events to another open session, and fork and clone start one from
// the recorded run and move to it. A move that fails leaves the link where it was.
func TestHarnessRpcDaemonSessionMoves(t *testing.T) {
	sessions := newTestHarnessRpcSessions(t)
	first := sessions.world.agent(t, &HarnessAgentSpec{Name: "first"})
	second := sessions.world.agent(t, &HarnessAgentSpec{Name: "second"})
	caller := sessions.dial(t, first.Run().Id())
	caller.told(nil, HarnessRpcSubscribe)

	list := harnessRpcSessionList{}
	caller.told(&list, HarnessRpcListSessions)
	if len(list.Sessions) != 2 || list.Sessions[0].Run != first.Run().Id() || list.Sessions[1].Run != second.Run().Id() {
		t.Fatalf("sessions %+v", list.Sessions)
	}
	state := HarnessManageAgent{}
	for _, sessionPath := range []string{"", "second", second.Id().String(), "/tmp/session.jsonl"} {
		caller.refused(errHarnessRpcSessionNone.Error(), HarnessRpcSwitchSession, "sessionPath", sessionPath)
	}
	caller.told(&state, HarnessRpcGetState)
	if state.Run != first.Run().Id() {
		t.Fatalf("a refused move left the link at %+v", state)
	}

	moved := harnessRpcSessionMoved{}
	caller.told(&moved, HarnessRpcSwitchSession, "sessionPath", second.Run().Id().String())
	if moved.Cancelled || moved.Session != second.Run().Id() || moved.Agent != second.Id() {
		t.Fatalf("moved %+v", moved)
	}
	// the first agent works on, unheard; the second one's events are asked for anew
	sessions.world.router.script(harnessTextCall("unheard"), harnessTextCall("heard"))
	if err := first.Prompt(t.Context(), "Go on.", nil); err != nil {
		t.Fatal(err)
	}
	if err := first.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	caller.told(nil, HarnessRpcSubscribe)
	caller.told(nil, HarnessRpcPrompt, "message", "Say heard.")
	caller.settles(second.Id())

	// a fork at an entry of the run, and a clone of what it became
	caller.refused("entryId", HarnessRpcFork)
	caller.refused(ErrSessionContinueInvalid.Error(), HarnessRpcFork, "entryId", "unknown")
	if spec := <-sessions.runs.specs; spec.RunId != second.Run().Id() || spec.Act != SessionContinueActFork {
		t.Fatalf("the fork asked for %+v", spec)
	}
	caller.told(&moved, HarnessRpcFork, "entryId", "01020304")
	if spec := <-sessions.runs.specs; spec.RunId != second.Run().Id() || spec.At != "01020304" || spec.Act != SessionContinueActFork {
		t.Fatalf("the fork asked for %+v", spec)
	}
	forked := moved
	caller.told(&moved, HarnessRpcClone)
	if spec := <-sessions.runs.specs; spec.RunId != forked.Session || spec.At != "" || spec.Act != SessionContinueActClone {
		t.Fatalf("the clone asked for %+v", spec)
	}
	caller.told(&state, HarnessRpcGetState)
	if state.Run != moved.Session || state.Id != moved.Agent || moved.Session == forked.Session || forked.Session == second.Run().Id() {
		t.Fatalf("after the clone the link is at %+v, moved %+v from %+v", state, moved, forked)
	}
}

// get_messages and get_tree read the session's own recorded run, set_model takes Pi's two members for a catalog name,
// and compact answers when it is done.
func TestHarnessRpcDaemonSessionReadsAndSettings(t *testing.T) {
	sessions := newTestHarnessRpcSessions(t)
	agent := sessions.world.agent(t, nil)
	caller := sessions.dial(t, agent.Run().Id())
	messages := HarnessRemoteMessages{}
	caller.told(&messages, HarnessRpcGetMessages)
	if messages.Run != agent.Run().Id() || len(messages.Messages) != 1 || messages.Messages[0].Text() != "recorded" {
		t.Fatalf("messages %+v", messages)
	}
	tree := harnessRpcSessionTree{}
	caller.told(&tree, HarnessRpcGetTree)
	if len(tree.Tree) != 1 || *tree.Tree[0].NodeId != agent.Run().Id() || tree.Tree[0].ByteCount != 7 {
		t.Fatalf("tree %+v", tree)
	}
	provider, model, _ := strings.Cut(harnessTestModel, "-")
	caller.told(nil, HarnessRpcSetModel, "provider", provider, "modelId", model)
	caller.told(nil, HarnessRpcSetModel, "provider", provider, "modelId", harnessTestModel)
	if pending := agent.(*harnessAgent).pendingModel; pending != harnessTestModel {
		t.Fatalf("the next call's model is %q", pending)
	}
	if response := caller.ask(HarnessRpcSetModel, "provider", provider, "modelId", "no-such-model"); response.Success {
		t.Fatal("a model the catalog does not name was taken")
	}
	caller.refused("provider and modelId", HarnessRpcSetModel, "modelId", harnessTestModel)
	if response := caller.ask(HarnessRpcCompact, "customInstructions", "Keep the plan."); response.Command != HarnessRpcCompact {
		t.Fatalf("compact answered %+v", response)
	}
	if agent.Running() {
		t.Fatal("compact answered before it was done")
	}
}

// What a session cannot carry out it says, and it goes on: a member it does not take is never left out in silence, an
// approval has no answer here, a closed session is named as ended while another can still be reached, and a daemon that
// reads no recorded runs says so.
func TestHarnessRpcDaemonSessionSaysWhatItCannotDo(t *testing.T) {
	sessions := newTestHarnessRpcSessions(t)
	sessions.target.runs = nil
	agent := sessions.world.agent(t, &HarnessAgentSpec{Name: "a"})
	next := sessions.world.agent(t, &HarnessAgentSpec{Name: "b"})
	caller := sessions.dial(t, agent.Run().Id())
	caller.refused(`"images"`, HarnessRpcPrompt, "message", "Look.", "images", []string{"AAAA"})
	caller.refused(`"agent"`, HarnessRpcPrompt, "message", "Look.", "agent", next.Id().String())
	caller.refused("needs its message", HarnessRpcPrompt, "message", " ")
	caller.refused("streamingBehavior", HarnessRpcPrompt, "message", "Look.", "streamingBehavior", "now")
	caller.refused(`"force"`, HarnessRpcAbort, "force", true)
	for _, kind := range []string{HarnessRpcGetMessages, HarnessRpcGetTree, HarnessRpcClone} {
		caller.refused(errHarnessRpcSessionRuns.Error(), kind)
	}
	caller.told(nil, HarnessRpcSubscribe)
	caller.refused(harnessRpcManageRefusal, HarnessRpcUiResponse, "request_id", "an-approval", "confirmed", true)
	if agent.Running() || len(sessions.world.router.made()) != 0 {
		t.Fatal("a refused command reached the model")
	}
	agent.Close()
	for _, kind := range []string{HarnessRpcPrompt, HarnessRpcGetState, HarnessRpcGetMessages, HarnessRpcSubscribe, HarnessRpcCompact} {
		members := []any{}
		if kind == HarnessRpcPrompt {
			members = append(members, "message", "Still there?")
		}
		caller.refused(errHarnessRpcSessionEnded.Error(), kind, members...)
	}
	caller.told(nil, HarnessRpcSwitchSession, "sessionPath", next.Run().Id().String())
	state := HarnessManageAgent{}
	caller.told(&state, HarnessRpcGetState)
	if state.Id != next.Id() {
		t.Fatalf("the link is at %+v", state)
	}
}

// Every command the session mode's grammar takes is one a session answers itself: none falls through as unknown, and the
// file commands are refused by name.
func TestHarnessRpcDaemonSessionServesTheWholeGrammar(t *testing.T) {
	sessions := newTestHarnessRpcSessions(t)
	agent := sessions.world.agent(t, nil)
	caller := sessions.dial(t, agent.Run().Id())
	for _, kind := range harnessRpcSessionCommands {
		members := []any{}
		if kind == HarnessRpcUiResponse {
			members = append(members, "request_id", "none")
		}
		response := caller.ask(kind, members...)
		if strings.Contains(response.Error, "Unknown command") {
			t.Errorf("%s is not served", kind)
		}
		if strings.HasPrefix(kind, "ur_file_") && (response.Success || response.Error != errHarnessRpcSessionFiles.Error()) {
			t.Errorf("%s answers %s, %q", kind, response.Data, response.Error)
		}
	}
	if slices.Contains(harnessRpcSessionCommands, HarnessRpcListAgents) {
		t.Fatal("the management mode's listing is in the session mode's grammar")
	}
}

// Only the daemon's own link, whose origin it read as the person's, opens a session's events: another device's link, an
// unknown run's, and a relayed link of any other kind do not.
func TestHarnessRpcDaemonPersonLinkIsThisDevicesOwn(t *testing.T) {
	header := func(origin *HarnessOrigin) *harnessRpcDaemonLink {
		return &harnessRpcDaemonLink{header: &HarnessAttachHeader{SidecarId: Id{9}, Mode: HarnessAttachModeCarried, Origin: origin}}
	}
	if !harnessRpcDaemonPersonLink(header(HarnessPersonOrigin())) {
		t.Fatal("the person's own link is refused")
	}
	for name, link := range map[string]HarnessAttachLink{
		"an unknown run's": header(HarnessUnknownOrigin("")),
		"no header":        &harnessRpcDaemonLink{},
		"another device's": &sshDeviceLink{},
		"a relayed one":    &testHarnessRpcDaemonLink{},
	} {
		if harnessRpcDaemonPersonLink(link) {
			t.Errorf("%s was taken for this device's person", name)
		}
	}
}

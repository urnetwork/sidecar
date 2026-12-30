//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// DUE-22. The end of a child that ran on another host returns only once its link is closed, which stops it there, so the
// step's next start never runs beside it.
func TestHarnessRemoteChildEndWaitsForItsLink(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		link, cancel := context.WithCancel(t.Context())
		child := &HarnessRemoteChild{cancel: cancel, done: make(chan struct{})}
		var returned atomic.Bool
		go func() {
			child.end()
			returned.Store(true)
		}()
		synctest.Wait()
		if link.Err() == nil || returned.Load() {
			t.Fatalf("the link is canceled: %v, and the end returned before the link closed: %t", link.Err(), returned.Load())
		}
		close(child.done)
		synctest.Wait()
		if !returned.Load() {
			t.Fatal("the end did not return with the link closed")
		}
	})
}

// One exact launch, no field selecting a program, credentials or workspace.
func TestHarnessRemoteChildOffer(t *testing.T) {
	origin := HarnessRunOrigin(NewId(), NewId(), true)
	h := &Harness{settings: DefaultHarnessSettings(), clock: newHarnessTestClock()}
	offer := &harnessChildOffer{Parent: *origin.AgentId, Card: NewId(), ParentName: "parent", Leaf: NewHarnessPiEntryId(), Depth: 2,
		Name: "child", Model: "fixture", Instructions: "read", Tools: []string{AgentToolList}, Turns: 1, Deadline: h.clock.Now().Add(time.Hour)}
	valid := func(cmd *HarnessRpcCommand) bool {
		data, err := json.Marshal(cmd)
		if err != nil {
			t.Fatal(err)
		}
		command, _, err := ParseHarnessRpcCommand(data)
		if err != nil {
			return false
		}
		command.Origin = origin
		got, err := harnessOfferedChild(command)
		return err == nil && got.valid(origin, h)
	}
	cmd, err := offer.command()
	if err != nil || !valid(cmd) {
		t.Fatalf("invalid offer %v", err)
	}
	for _, field := range []string{"workspace", "program", "files", "approval", "token", "agent", "grant", "parent_run"} {
		command, err := offer.command()
		if err != nil {
			t.Fatal(err)
		}
		if err := command.SetField(field, NewId().String()); err != nil {
			t.Fatal(err)
		}
		if valid(command) {
			t.Fatalf("accepted %s", field)
		}
	}
	for _, change := range []func(*harnessChildOffer){
		func(v *harnessChildOffer) { v.Parent = NewId() },
		func(v *harnessChildOffer) { v.Depth = h.settings.AgentDepthCount + 1 },
		func(v *harnessChildOffer) { v.Deadline = h.clock.Now() },
		func(v *harnessChildOffer) { v.Tools = nil },
		func(v *harnessChildOffer) { v.Tools = []string{AgentToolList, AgentToolList} },
		func(v *harnessChildOffer) { v.Marks = ^harnessMarkAll },
	} {
		other := *offer
		change(&other)
		if other.valid(origin, h) {
			t.Fatal("changed parent bounds accepted")
		}
	}
}

// Walk all active cards. Refuse a cycle, wrong writer, hidden ancestor,
// superseded version and a child outside the current parent's ceiling.
func TestHarnessRemoteChildChain(t *testing.T) {
	peer, writer, card := NewId(), NewId(), NewId()
	offer := &harnessChildOffer{ParentName: "parent", Depth: 3, Card: card}
	cards := map[AgentName]*AgentCardRead{
		"parent": {Card: &AgentCard{Name: "parent", AgentId: card, SidecarId: peer, Parent: "root"}, WriterSidecarId: peer, Newest: 1, Version: 1},
		"root":   {Card: &AgentCard{Name: "root", AgentId: NewId(), SidecarId: writer}, WriterSidecarId: writer, Newest: 1, Version: 1},
	}
	valid := func() bool {
		return verifyChildAncestry(t.Context(), offer, peer, func(ctx context.Context, name AgentName) (*AgentCardView, error) {
			return &AgentCardView{AgentCardRead: cards[name]}, nil
		})
	}
	if !valid() {
		t.Fatal("chain refused")
	}
	cards["root"].Card.Parent = "parent"
	if valid() {
		t.Fatal("cycle")
	}
	cards["root"].Card.Parent = ""
	cards["root"].WriterSidecarId = peer
	if valid() {
		t.Fatal("changed signer")
	}
	cards["root"].WriterSidecarId = writer
	offer.Depth = 2
	if valid() {
		t.Fatal("shortened chain")
	}
	offer.Depth = 3
	cards["parent"].Newest++
	if valid() {
		t.Fatal("superseded card")
	}
	if tools, err := childTools([]string{"read", "list"}, []string{"list", "read"}); err != nil || !slices.Equal(tools, []string{"read", "list"}) {
		t.Fatal("tool order")
	}
	if _, err := childTools([]string{"read"}, []string{"write"}); err == nil {
		t.Fatal("tool not held")
	}
}

// Cancellation and late subscribers preserve a single terminal result.
func TestHarnessRemoteChildSettlement(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		_, cancel := context.WithCancel(t.Context())
		child := &HarnessRemoteChild{cancel: cancel, done: make(chan struct{})}
		// Without a scheduler's step nobody listens.
		child.reportHeld()
		held := 0
		child.onHeld(func() { held++ })
		child.reportHeld()
		if held != 1 {
			t.Fatal("the host's report was lost")
		}
		count := 0
		callback := func() {
			select {
			case <-child.Done():
			default:
				t.Fatal("early signal")
			}
			if child.Checked() == cancelled {
				t.Fatal("wrong terminal state")
			}
			count++
		}
		child.onDone(callback)
		if cancelled {
			child.Cancel()
		}
		child.settle("bounded", true)
		child.settle("replaced", false)
		child.onDone(callback)
		if count != 2 || cancelled && child.answer != "" || !cancelled && child.answer != "bounded" {
			t.Fatal("incorrect settlement")
		}
		cancel()
	}
}

// A child whose time ran out says so in this device's log, as its parent is told only that no usable answer came. One
// that the person stopped, or whose parent ended, gives no reason (DESIGN-COMPUTE 35.16).
func TestHarnessRemoteChildOutOfTime(t *testing.T) {
	for _, c := range []struct {
		name    string
		advance time.Duration
		undated bool
		end     func(child *HarnessRemoteChild, endParent context.CancelFunc)
		told    bool
	}{
		{name: "out of time", advance: time.Hour, told: true},
		{name: "in time", advance: time.Hour - time.Second},
		{name: "without a deadline", advance: time.Hour, undated: true},
		{name: "stopped", advance: time.Hour, end: func(child *HarnessRemoteChild, _ context.CancelFunc) { child.Cancel() }},
		{name: "with its parent ended", advance: time.Hour, end: func(_ *HarnessRemoteChild, endParent context.CancelFunc) { endParent() }},
	} {
		clock := newHarnessTestClock()
		life, endParent := context.WithCancel(t.Context())
		child := &HarnessRemoteChild{
			parent: &harnessAgent{harness: &Harness{clock: clock}, lifeCtx: life},
			offer:  &harnessChildOffer{Deadline: clock.Now().Add(time.Hour)}, cancel: func() {}, done: make(chan struct{}),
		}
		if c.undated {
			child.offer.Deadline = time.Time{}
		}
		clock.Advance(c.advance)
		if c.end != nil {
			c.end(child, endParent)
		}
		if err := child.outOfTime(); (err != nil) != c.told {
			t.Errorf("a child %s: %v", c.name, err)
		}
		endParent()
	}
}

// A tainted run's launch into the member's own enclave, held to the daemon's credentials: an ordinary one names no rule
// that asks, and one that carries a credential, or whose credentials do not read, is the person's.
func TestHarnessRemoteChildSendReadsTheDaemonsCredentials(t *testing.T) {
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run, err := NewHarnessRun(t.Context(), &HarnessRunArgs{harness: &Harness{}, RunId: NewId(), AgentId: NewId(), Runs: runs})
	if err != nil {
		t.Fatal(err)
	}
	if err := run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	view := &harnessCrossingView{owner: &Sidecar{}, guest: NewId(), sponsor: NewId(), mode: EnclaveEgressAuto,
		pin: &bridge.AuthPin{}, enclave: &protocol.EnclaveFields{EnclaveId: NewId().Bytes(), Name: "studio", Provider: "ur", Shape: "cpu-1", Incarnation: 2}}
	held := &testSafetySecrets{credential: "fixture credential"}
	for _, check := range []struct {
		instructions string
		secrets      SafetySecretMatcher
		rules        []uint32
	}{
		{instructions: "Read the plan.", secrets: held, rules: nil},
		{instructions: "Use fixture credential.", secrets: held, rules: []uint32{uint32(SafetyRuleSecret)}},
		{instructions: "Read the plan.", secrets: nil, rules: []uint32{uint32(SafetyRuleSecret)}},
	} {
		offer := &harnessChildOffer{Parent: NewId(), Card: NewId(), ParentName: "parent", Leaf: NewHarnessPiEntryId(), Depth: 2,
			Name: "child", Model: "fixture", Instructions: check.instructions, Tools: []string{AgentToolList}, Turns: 1, Deadline: time.Now().Add(time.Hour)}
		action, err := offer.sendAction(run, view, check.secrets)
		if err != nil {
			t.Fatal(err)
		}
		if rules := action.Action.GetAuto().GetRules(); !slices.Equal(rules, check.rules) {
			t.Fatalf("a launch told %q names the rules %v, want %v", check.instructions, rules, check.rules)
		}
	}
	// the launch itself reads the credentials its daemon holds
	owner := newTestComputeCustodySidecar(t)
	if _, err := owner.RegisterComputeCustody(ComputeCustodyKindConnectionCredential, &testComputeCustodySource{credentials: [][]byte{[]byte("fixture credential")}}); err != nil {
		t.Fatal(err)
	}
	for instructions, rules := range map[string][]uint32{"Read the plan.": nil, "Use fixture credential.": {uint32(SafetyRuleSecret)}} {
		grant := &harnessChildGrant{owner: owner, parent: &harnessAgent{run: run}, offer: &harnessChildOffer{Parent: NewId(), Card: NewId(), ParentName: "parent",
			Leaf: NewHarnessPiEntryId(), Depth: 2, Name: "child", Model: "fixture", Instructions: instructions, Tools: []string{AgentToolList}, Turns: 1, Deadline: time.Now().Add(time.Hour)}}
		action, err := grant.sendAction(view)
		if err != nil {
			t.Fatal(err)
		}
		if got := action.Action.GetAuto().GetRules(); !slices.Equal(got, rules) {
			t.Fatalf("a launch by its daemon told %q names the rules %v, want %v", instructions, got, rules)
		}
	}
}

// The member's laptop, a parent agent on it that has a deadline, and the log and agents repo a start is checked by.
// Nothing here answers for the other device, so a start that reaches it is refused there, and fails a test that doesn't
// set reached.
type testRemoteChildParent struct {
	reached func()
	// the link that a start gets, nil for none
	link func() *HarnessRemoteSession
	// what a start with no link is refused with, nil for the constant refusal
	refused error
	core    *Sidecar
	harness *Harness
	parent  *harnessAgent
	log     *testApprovalLogger
	cards   *testAgentCardsWorld
	client  *AgentsClient
	name    string
	target  RemoteHarnessTarget
	wrap    time.Time
}

// The laptop with its member's desktop in reach, and the parent asked for work in 20 minutes.
func newTestRemoteChildParent(t *testing.T) *testRemoteChildParent {
	t.Helper()
	world := &testRemoteChildParent{reached: func() { t.Error("a refused start reached the other device") }}
	core, net := testRemoteHarnessController(t)
	desktop := net.admitRemoteHarnessDevice("desktop")
	net.registerRemoteHarnessKey(desktop, "desktop ssh", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
			return &RemoteHarnessObservation{Allowed: true, Answered: true}, nil
		},
		launch: func(context.Context, *harnessAgent, RemoteHarnessTarget) (*HarnessRemoteSession, error) {
			world.reached()
			if world.link != nil {
				if session := world.link(); session != nil {
					return session, nil
				}
			}
			if world.refused != nil {
				return nil, world.refused
			}
			return nil, ErrHarnessRpcRefused
		},
		scheduler: func(context.Context, RemoteHarnessTarget) (*HarnessHostSample, error) {
			return nil, errors.New("the host tells nothing of its resources")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(detach)
	name := "device:" + desktop.sidecarId.String()
	_, targets, _, err := core.remoteHarnessList(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	target, ok := targets[name]
	if !ok {
		t.Fatalf("the member's other device is no target: %v", targets)
	}
	world.name, world.target = name, target
	world.plan(t, core, target.CallerId)
	return world
}

// A Harness on core, whose device is caller, and an agent of it that was asked for work in 20 minutes.
func (self *testRemoteChildParent) plan(t *testing.T, core *Sidecar, caller Id, changes ...func(args *HarnessArgs)) {
	t.Helper()
	cards := newTestAgentCardsWorld(t)
	cards.members[caller], cards.consented[caller] = cards.member, true
	client := cards.client(caller)
	agents := newTestAgentsHarness(t, client, changes...)
	entry, err := agents.harness.NewAgent(t.Context(), &HarnessAgentSpec{Name: "planner", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	parent := entry.(*harnessAgent)
	log := &testApprovalLogger{}
	agents.harness.log, agents.harness.network = log, &harnessSidecarNetwork{sidecar: core}
	now := agents.harness.clock.Now()
	parent.startDeadline(&harnessInput{requested: now, text: "in 20 minutes", origin: HarnessPersonOrigin()})
	wrap, ok := parent.remoteChildWrapAt(now)
	if !ok {
		t.Fatal("the parent has no time to give a child")
	}
	self.core, self.harness, self.parent, self.log, self.cards, self.client, self.wrap = core, agents.harness, parent, log, cards, client, wrap
}

// A link to the other device that a start can use, over a grant that stands: what makes the start's session, by the check
// it keeps to, and the host's end.
func (self *testRemoteChildParent) linkedHost(t *testing.T) (dial func(authorize func(ctx context.Context, link HarnessAttachLink, _ Id) error) *HarnessRemoteSession, far HarnessAttachLink) {
	t.Helper()
	devices := newTestSshDevices(t)
	host := devices.server.local
	host.registry.client.position = NewMonitorValue(devices.net.n)
	host.registry.client.stopped = NewMonitorValue[*ConfigForkError](nil)
	grant := &sshDeviceGrant{
		local: host, source: AclSidecarSubject(devices.local.device), sourceKey: devices.local.signer.PublicKey(),
		target: host.device, targetKey: host.signer.PublicKey(),
	}
	if err := grant.verifyFollowed(t.Context()); err != nil {
		t.Fatal(err)
	}
	header := HarnessAttachHeader{SidecarId: self.target.CallerId, Mode: HarnessAttachModeCarried, Origin: HarnessRunOrigin(self.parent.run.Id(), self.parent.id, false)}
	near, far := NewHarnessAttachPipe(&header, nil)
	return func(authorize func(ctx context.Context, link HarnessAttachLink, _ Id) error) *HarnessRemoteSession {
		link := &sshDeviceLink{
			launchOnly: true, grant: grant, conn: &testSshDeviceConn{HarnessAttachLink: near}, channel: &testSshPipeChannel{pipe: near},
			stop: func() bool { return true }, header: header,
		}
		codec := NewHarnessRpcCodec(link, HarnessRpcCaller, nil)
		codec.mode = HarnessRpcModeManage
		return &HarnessRemoteSession{
			codec: codec, peer: self.target.CallerId, runLaunch: true, busy: make(chan struct{}, 1), closed: make(chan struct{}),
			stop: func() bool { return true }, authorize: authorize,
		}
	}, far
}

// Answers on the host's end of the link as a device that started registered: says on asked that its end was asked for, and
// tells it once answer is closed.
func (self *testRemoteChildParent) answerChild(t *testing.T, far HarnessAttachLink, registered *harnessChildRegistration, end any, asked chan<- struct{}, answer <-chan struct{}) {
	host := NewHarnessRpcCodec(far, HarnessRpcReceiver, nil)
	host.mode = HarnessRpcModeManage
	for {
		cmd, err := host.ReadCommand()
		if err != nil {
			return
		}
		var data any = registered
		if cmd.Type != HarnessRpcLaunchAgent {
			close(asked)
			<-answer
			data = end
		}
		reply, err := NewHarnessRpcSuccess(cmd.Id, cmd.Type, data)
		if err == nil {
			err = host.WriteResponse(reply)
		}
		if err != nil {
			t.Error(err)
		}
		if cmd.Type != HarnessRpcLaunchAgent {
			return
		}
	}
}

// A carried pipe as the ssh channel that a link reads and writes.
type testSshPipeChannel struct {
	ssh.Channel
	pipe HarnessAttachLink
}

// The pipe's bytes.
func (self *testSshPipeChannel) Read(data []byte) (int, error) { return self.pipe.Read(data) }

// Onto the pipe.
func (self *testSshPipeChannel) Write(data []byte) (int, error) { return self.pipe.Write(data) }

// Ends the pipe for both sides.
func (self *testSshPipeChannel) Close() error { return self.pipe.Close() }

// DUE-17. An agent that starts two helpers in one answer has the first one's keys and repo written as it asks for the
// second. That waits for the write, and is judged by the configuration after it rather than refused at once.
func TestHarnessAgentLaunchWaitsOutTheKeysWrite(t *testing.T) {
	world := newTestRemoteChildParent(t)
	call := &HarnessCall{run: world.parent.run, agentId: world.parent.id, toolName: HarnessToolAgentLaunch}
	launch := func(ctx context.Context) error {
		_, err := world.harness.launchOnRemote(harnessCallContext(ctx, call), world.parent, &HarnessLaunchSpec{
			Name: "helper", Model: harnessTestModel, Instructions: "Summarize this task", Where: world.name, Deadline: world.wrap,
		})
		return err
	}
	for _, lock := range []sync.Locker{&world.core.enrollLock, world.target.scope.keychain.persistLock} {
		lock.Lock()
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		err := launch(ctx)
		waited := ctx.Err() != nil
		cancel()
		lock.Unlock()
		if err == nil || !waited {
			t.Fatalf("a start during a write answered %v, having waited: %t", err, waited)
		}
		if err := launch(t.Context()); err == nil || err.Error() != ErrHarnessRpcRefused.Error() || !strings.Contains(world.log.all(), "its parent's card and status") {
			t.Fatalf("a start after the write was not judged by its parent: %v\n%s", err, world.log.all())
		}
	}
}

// What an agent's start for another device lacks in its parent's card and status goes to this device's log, and the
// agent reads the plain refusal alone (DUE-17, DUE-19).
func TestHarnessRemoteChildRefusalKeepsItsCause(t *testing.T) {
	world := newTestRemoteChildParent(t)
	for _, want := range []string{"the parent has no status that stands", "the parent's status is another run's"} {
		child, err := world.harness.launchRemote(t.Context(), world.parent, world.target, &HarnessLaunchSpec{
			Name: "helper", Model: harnessTestModel, Instructions: "Summarize this task", Deadline: world.wrap,
		})
		if child != nil || err == nil || err.Error() != ErrHarnessRpcRefused.Error() {
			t.Fatalf("the agent reads %v, want the plain refusal", err)
		}
		if lines := world.log.all(); !strings.Contains(lines, "its parent's card and status") || !strings.Contains(lines, want) {
			t.Fatalf("the log lacks %q:\n%s", want, lines)
		}
		// the next start finds a status, of a run that isn't the parent's
		if err := world.client.WriteStatus(t.Context(), &AgentStatusWrite{Name: AgentName(world.parent.name), Status: &AgentStatus{
			State: AgentStateWorking, RunId: NewId(), Activity: "planning", Updated: world.cards.now(),
		}}); err != nil {
			t.Fatal(err)
		}
	}
}

// An agent that starts a child on another device in its first turn is ahead of its own status, which that device reads
// too. The start waits for the write that is under way: a refusal would tell the agent that the other device did not
// take the child (DUE-19).
func TestHarnessRemoteChildAwaitsItsParentsStatus(t *testing.T) {
	world := newTestRemoteChildParent(t)
	held, release := make(chan struct{}), make(chan struct{})
	func() {
		world.cards.stateLock.Lock()
		defer world.cards.stateLock.Unlock()
		world.cards.beforeWrite = func() {
			close(held)
			<-release
		}
	}()
	writer, err := NewAgentStatusWriter(&AgentStatusWriterArgs{Client: world.client})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writer.Close)
	writer.Note(&AgentStatusNote{Name: AgentName(world.parent.name), Status: &AgentStatus{
		State: AgentStateWorking, RunId: world.parent.run.Id(), Activity: "planning", Updated: world.cards.now(),
	}})
	<-held
	skill := world.harness.skill.(*AgentsHarnessSkill)
	skill.statusWriter = func() (*AgentStatusWriter, error) { return writer, nil }
	// the first look at the parent's status is over before the write may land
	looks, reached := 0, 0
	world.reached = func() { reached += 1 }
	skill.client = func() (*AgentsClient, error) {
		if looks += 1; looks == 1 {
			defer close(release)
			return nil, errors.New("no status is there yet")
		}
		return world.client, nil
	}
	child, err := world.harness.launchRemote(t.Context(), world.parent, world.target, &HarnessLaunchSpec{
		Name: "helper", Model: harnessTestModel, Instructions: "Summarize this task", Deadline: world.wrap,
	})
	if child != nil || err == nil || looks < 2 || reached != 1 {
		t.Fatalf("the start answered %v after %d looks at the parent's status, and reached the other device %d times:\n%s",
			err, looks, reached, world.log.all())
	}
}

// A parent that reads something untrusted while its launch on another device is being made, as another child's tainted answer,
// has the launch made again under its taint, once. It was refused, and its step told as one that could not start (DUE-20).
func TestHarnessRemoteChildStartsAgainUnderItsParentsTaint(t *testing.T) {
	world := newTestRemoteChildParent(t)
	if err := world.client.WriteStatus(t.Context(), &AgentStatusWrite{Name: AgentName(world.parent.name), Status: &AgentStatus{
		State: AgentStateWorking, RunId: world.parent.run.Id(), Activity: "planning", Updated: world.cards.now(),
	}}); err != nil {
		t.Fatal(err)
	}
	tainted := []bool{}
	world.reached = func() {
		tainted = append(tainted, world.parent.run.Tainted())
		if err := world.parent.run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
			t.Error(err)
		}
	}
	for _, want := range [][]bool{{false, true}, {false, true, true}} {
		child, err := world.harness.launchRemote(t.Context(), world.parent, world.target, &HarnessLaunchSpec{
			Name: "helper", Model: harnessTestModel, Instructions: "Summarize this task", Deadline: world.wrap,
		})
		if child != nil || err == nil || err.Error() != ErrHarnessRpcRefused.Error() || !slices.Equal(tainted, want) {
			t.Fatalf("the start answered %v and reached the other device by a parent tainted %v, want %v:\n%s", err, tainted, want, world.log.all())
		}
	}
}

// The same where the parent reads it at the last moment, once its link was looked at and before the launch is written
// to it. The link refuses to carry a launch signed for an untainted run, so the host was sent nothing, and the launch is
// made again. It was taken for one that the host may hold (DUE-20).
func TestHarnessRemoteChildStartsAgainWhenItsLinkSendsNothing(t *testing.T) {
	world := newTestRemoteChildParent(t)
	run := world.parent.run
	if err := world.client.WriteStatus(t.Context(), &AgentStatusWrite{Name: AgentName(world.parent.name), Status: &AgentStatus{
		State: AgentStateWorking, RunId: run.Id(), Activity: "planning", Updated: world.cards.now(),
	}}); err != nil {
		t.Fatal(err)
	}
	dial, far := world.linkedHost(t)
	tainted, looks := []bool{}, 0
	world.reached = func() { tainted = append(tainted, run.Tainted()) }
	world.link = func() *HarnessRemoteSession {
		if run.Tainted() {
			return nil
		}
		return dial(func(ctx context.Context, link HarnessAttachLink, _ Id) error {
			if looks += 1; looks == 2 {
				// another child's tainted answer, read after the first look at the link
				if err := run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
					t.Error(err)
				}
			}
			if !sshDeviceRunFollow(link, HarnessRunOrigin(run.Id(), world.parent.id, run.Tainted())) {
				return ErrHarnessRpcRefused
			}
			return nil
		})
	}
	child, err := world.harness.launchRemote(t.Context(), world.parent, world.target, &HarnessLaunchSpec{
		Name: "helper", Model: harnessTestModel, Instructions: "Summarize this task", Deadline: world.wrap,
	})
	if child != nil || err == nil || err.Error() != ErrHarnessRpcRefused.Error() || looks != 2 || !slices.Equal(tainted, []bool{false, true}) {
		t.Fatalf("the start answered %v after %d looks at its link, and reached the other device by a parent tainted %v:\n%s",
			err, looks, tainted, world.log.all())
	}
	if line := "the link as the launch was to go"; !strings.Contains(world.log.all(), line) {
		t.Errorf("the log lacks %q:\n%s", line, world.log.all())
	}
	// the refused link closed with nothing written to it
	if sent, err := io.ReadAll(far); err != nil || len(sent) != 0 {
		t.Errorf("the host was sent %q, %v", sent, err)
	}
}

// DUE-17. A parent whose program is not the one its card names starts no agent on another device. The agent hears only that
// it was refused, and this device's log says why.
func TestHarnessRemoteChildRefusedForItsProgramSaysWhyInTheLog(t *testing.T) {
	world := newTestRemoteChildParent(t)
	if err := world.client.WriteStatus(t.Context(), &AgentStatusWrite{Name: AgentName(world.parent.name), Status: &AgentStatus{
		State: AgentStateWorking, RunId: world.parent.run.Id(), Activity: "planning", Updated: world.cards.now(),
	}}); err != nil {
		t.Fatal(err)
	}
	// its prompt was the person's own, as only such a parent's program can be read on the other device
	program := NewId()
	world.parent.spec.Program, world.parent.ordinaryPrompt = &program, true
	child, err := world.harness.launchRemote(t.Context(), world.parent, world.target, &HarnessLaunchSpec{
		Name: "helper", Model: harnessTestModel, Instructions: "Summarize this task", Deadline: world.wrap,
	})
	if child != nil || err == nil || err.Error() != ErrHarnessRpcRefused.Error() {
		t.Fatalf("the start answered %v, %v", child, err)
	}
	for _, line := range []string{"its parent's program", "the parent is in another program"} {
		if !strings.Contains(world.log.all(), line) {
			t.Errorf("the log lacks %q:\n%s", line, world.log.all())
		}
	}
}

// A child whose time runs out while its host works on is ended by this device, which closes the link: its log says that,
// where it told of a link that ended. As long as the child runs, its parent's run reads the host it is on (DUE-17, DUE-20).
func TestHarnessRemoteChildFollowedUntilItsTimeRunsOut(t *testing.T) {
	world := newTestRemoteChildParent(t)
	run, clock := world.parent.run, world.harness.clock.(*harnessTestClock)
	if err := world.client.WriteStatus(t.Context(), &AgentStatusWrite{Name: AgentName(world.parent.name), Status: &AgentStatus{
		State: AgentStateWorking, RunId: run.Id(), Activity: "planning", Updated: world.cards.now(),
	}}); err != nil {
		t.Fatal(err)
	}
	local := testHarnessHostSample(clock, world.target.CallerId)
	pool := testHarnessHostPool(t, clock, &local).hosts
	world.harness.hosts = pool
	watched := func() bool { return pool.sourceSnapshot()[world.target.writer].run == run.Id() }

	dial, far := world.linkedHost(t)
	world.reached = func() {}
	world.link = func() *HarnessRemoteSession {
		return dial(func(context.Context, HarnessAttachLink, Id) error { return nil })
	}
	host := NewHarnessRpcCodec(far, HarnessRpcReceiver, nil)
	host.mode = HarnessRpcModeManage
	followed := make(chan struct{})
	go func() {
		for {
			cmd, err := host.ReadCommand()
			if err != nil {
				return
			}
			if cmd.Type != HarnessRpcLaunchAgent {
				// the question for the child's end stays open, so nothing but its time ends the link
				close(followed)
				return
			}
			reply, err := NewHarnessRpcSuccess(cmd.Id, cmd.Type, &harnessChildRegistration{Agent: NewId(), Run: NewId(), Card: NewId(), Name: "helper"})
			if err == nil {
				err = host.WriteResponse(reply)
			}
			if err != nil {
				t.Error(err)
			}
		}
	}()
	child, err := world.harness.launchRemote(t.Context(), world.parent, world.target, &HarnessLaunchSpec{
		Name: "helper", Model: harnessTestModel, Instructions: "Summarize this task", Deadline: world.wrap,
	})
	if err != nil || child == nil {
		t.Fatalf("the start answered %v:\n%s", err, world.log.all())
	}
	wait := func(what string, done <-chan struct{}) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(testScaled(30 * time.Second)):
			t.Fatalf("%s never came:\n%s", what, world.log.all())
		}
	}
	wait("the question for the child's end", followed)
	if !watched() {
		t.Error("the run does not read the host its child works on")
	}
	clock.Advance(world.wrap.Sub(clock.Now()))
	wait("the child's end", child.done)
	if watched() {
		t.Error("the run reads the host on after its child ended")
	}
	if line := "an agent on another device gave no answer: its time ran out"; !strings.Contains(world.log.all(), line) {
		t.Errorf("the log lacks %q:\n%s", line, world.log.all())
	}
}

// SAFE-1. What an agent on another device answers is an input of its parent's run as any text that nothing vouches for is
// (DESIGN-COMPUTE §27.6): the run holds it, so the automatic check can still decide in it.
func TestHarnessSafetyInputsOfARemoteChildsAnswer(t *testing.T) {
	const answer = "The lamps are fine."
	world := newTestRemoteChildParent(t)
	run := world.parent.run
	if err := world.client.WriteStatus(t.Context(), &AgentStatusWrite{Name: AgentName(world.parent.name), Status: &AgentStatus{
		State: AgentStateWorking, RunId: run.Id(), Activity: "planning", Updated: world.cards.now(),
	}}); err != nil {
		t.Fatal(err)
	}
	inputs, err := NewSafetyInputs(&SafetyInputsArgs{
		Runs:    func() (*RunStore, error) { return run.runs.(*RunStore), nil },
		Scoring: func(context.Context) (*SafetyScoring, error) { return nil, ErrSafetyUnavailable },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer inputs.Close()
	world.harness.questions.safety = func() (*SafetyInputs, error) { return inputs, nil }

	dial, far := world.linkedHost(t)
	world.reached = func() {}
	world.link = func() *HarnessRemoteSession {
		return dial(func(context.Context, HarnessAttachLink, Id) error { return nil })
	}
	host := NewHarnessRpcCodec(far, HarnessRpcReceiver, nil)
	host.mode = HarnessRpcModeManage
	tainted := true
	go func() {
		helper := &harnessChildRegistration{Agent: NewId(), Run: NewId(), Card: NewId(), Name: "helper"}
		for {
			cmd, err := host.ReadCommand()
			if err != nil {
				return
			}
			var said any = helper
			if cmd.Type != HarnessRpcLaunchAgent {
				said = &harnessChildCompletion{Agent: helper.Agent, Run: helper.Run, Ended: true, Tainted: &tainted, Text: answer}
			}
			reply, err := NewHarnessRpcSuccess(cmd.Id, cmd.Type, said)
			if err == nil {
				err = host.WriteResponse(reply)
			}
			if err != nil {
				t.Error(err)
				return
			}
		}
	}()
	child, err := world.harness.launchRemote(t.Context(), world.parent, world.target, &HarnessLaunchSpec{
		Name: "helper", Model: harnessTestModel, Instructions: "Look at the lamps", Deadline: world.wrap,
	})
	if err != nil || child == nil {
		t.Fatalf("the start answered %v:\n%s", err, world.log.all())
	}
	select {
	case <-child.done:
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatalf("the child's end never came:\n%s", world.log.all())
	}
	if out, origin := remoteChildEnd(t.Context(), child); origin == nil || out.Message != answer {
		t.Fatalf("the parent reads %+v:\n%s", out, world.log.all())
	}
	if held := inputs.RunInputs(run.Id()); !run.Tainted() || len(held.Unknown) != 0 || len(held.Inputs) != 1 || held.Inputs[0].Sha256 != sha256.Sum256([]byte(answer)) {
		t.Fatalf("with the helper's answer the run holds %d inputs, tainted %t, unknown %q", len(held.Inputs), run.Tainted(), held.Unknown)
	}
}

// Q-HARN-8 (b), decision 1687. What a child on another computer of the person's answers taints its parent's run where the
// run over there was tainted, and leaves it as it was otherwise. It taints as well wherever that isn't certain, and an
// answer that isn't this child's, or that says less than its launch did, isn't read at all.
func TestHarnessRemoteChildAnswerTaintsAsItsRun(t *testing.T) {
	untainted, tainted := map[string]any{"tainted": false}, map[string]any{"tainted": true}
	taintParent := func(child *HarnessRemoteChild) {
		if err := child.parent.run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
			t.Error(err)
		}
	}
	taintedAtLaunch := func(child *HarnessRemoteChild) {
		taintParent(child)
		child.origin = HarnessRunOrigin(*child.origin.RunId, *child.origin.AgentId, true)
	}
	for _, c := range []struct {
		name string
		// what the host says beside the end itself
		said map[string]any
		// a change between the launch and the answer
		change func(child *HarnessRemoteChild)
		// whether the answer is read at all, whether it is tainted, and whether the parent's run is once it came
		refused, tainted, parentTainted bool
	}{
		{name: "an untainted run's", said: untainted},
		{name: "a tainted run's", said: tainted, tainted: true, parentTainted: true},
		{name: "one with no word of its taint", tainted: true, parentTainted: true},
		{name: "one with an empty word of its taint", said: map[string]any{"tainted": nil}, tainted: true, parentTainted: true},
		{name: "one of an enclave that isn't the member's", said: untainted, change: func(child *HarnessRemoteChild) {
			child.target.DeviceId, child.target.EnclaveId, child.target.Incarnation = Id{}, NewId(), 1
		}, tainted: true, parentTainted: true},
		{name: "one of a device that isn't the member's", said: untainted, change: func(child *HarnessRemoteChild) {
			child.target.DeviceId = NewId()
		}, tainted: true, parentTainted: true},
		{name: "an untainted run's for a parent tainted since the launch", said: untainted, change: taintParent, parentTainted: true},
		{name: "a tainted run's for a parent tainted at the launch", said: tainted, change: taintedAtLaunch, tainted: true, parentTainted: true},
		{name: "an untainted run's for a parent tainted at the launch", said: untainted, change: taintedAtLaunch, refused: true, parentTainted: true},
		{name: "another run's", said: map[string]any{"tainted": false, "run": NewId()}, refused: true},
	} {
		world := newTestRemoteChildParent(t)
		parent := world.parent
		if err := world.client.WriteStatus(t.Context(), &AgentStatusWrite{Name: AgentName(parent.name), Status: &AgentStatus{
			State: AgentStateWorking, RunId: parent.run.Id(), Activity: "planning", Updated: world.cards.now(),
		}}); err != nil {
			t.Fatal(err)
		}
		dial, far := world.linkedHost(t)
		world.reached = func() {}
		world.link = func() *HarnessRemoteSession {
			return dial(func(context.Context, HarnessAttachLink, Id) error { return nil })
		}
		registered := &harnessChildRegistration{Agent: NewId(), Run: NewId(), Card: NewId(), Name: "helper"}
		end := map[string]any{"agent": registered.Agent, "run": registered.Run, "ended": true, "checked": true, "marks": 0, "text": "done"}
		maps.Copy(end, c.said)
		asked, answer := make(chan struct{}), make(chan struct{})
		go world.answerChild(t, far, registered, end, asked, answer)
		child, err := world.harness.launchRemote(t.Context(), parent, world.target, &HarnessLaunchSpec{
			Name: "helper", Model: harnessTestModel, Instructions: "Summarize this task", Deadline: world.wrap,
		})
		if err != nil || child == nil {
			t.Fatalf("%s: the start answered %v:\n%s", c.name, err, world.log.all())
		}
		for i, step := range []<-chan struct{}{asked, child.done} {
			select {
			case <-step:
			case <-time.After(testScaled(30 * time.Second)):
				t.Fatalf("%s: step %d never came:\n%s", c.name, i, world.log.all())
			}
			if i == 0 {
				if c.change != nil {
					c.change(child)
				}
				close(answer)
			}
		}
		if parent.run.Tainted() != c.parentTainted {
			t.Fatalf("%s: the parent's run is tainted %t, want %t:\n%s", c.name, parent.run.Tainted(), c.parentTainted, world.log.all())
		}
		for _, checked := range []bool{false, true} {
			origin, text, err := child.readAnswer(t.Context(), checked)
			if c.refused {
				if err == nil || origin != nil || text != "" {
					t.Fatalf("%s was read: %q, %+v", c.name, text, origin)
				}
				continue
			}
			if err != nil || text != "done" || origin.Tainted != c.tainted || *origin.RunId != registered.Run || *origin.AgentId != registered.Agent {
				t.Fatalf("%s: %q, %+v, %v:\n%s", c.name, text, origin, err, world.log.all())
			}
		}
		// the message of the child's end says the same and changes no more than the answer did
		if _, err := parent.startRun(); err != nil {
			t.Fatal(err)
		}
		err = parent.hearRemoteChild(child)
		parent.stateLock.Lock()
		told := parent.steering
		parent.steering = nil
		parent.stateLock.Unlock()
		parent.endRun()
		if err != nil || len(told) != 1 || strings.Contains(told[0].text, "done") == c.refused || parent.run.Tainted() != c.parentTainted {
			t.Fatalf("%s: the parent was told %+v, %v, and its run is tainted %t", c.name, told, err, parent.run.Tainted())
		}
	}
}

//go:build !ios_extension && !sidecar_http && !js

// The outbox past its send (§20.7's ids row, R2-05): what a send could not land is written by the device itself, once,
// after a restart too, and its sender is told so; a run's message is left to its session, and goes with its offer.

package sidecar

import (
	"context"
	"errors"
	"io"
	"slices"
	"sync/atomic"
	"testing"
)

// evs not answering, as a write meets it.
var errTestAgentsAway = errors.New("evs does not answer")

// The thread env, the laptop's client on a clock whose timers the test fires.
func newTestAgentOutboxEnv(t *testing.T) *testAgentThreadEnv {
	t.Helper()
	env := newTestAgentThreadEnv(t)
	timers := newHarnessTestClock()
	timers.now = env.world.clock.Now()
	env.world.timers = timers
	env.laptop = env.world.client(env.world.laptop)
	return env
}

// Has each write of the next sendCount sends and flushes of one message fail.
func (self *testAgentThreadEnv) away(sendCount int) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	self.world.nextWriteErrs = slices.Repeat([]error{errTestAgentsAway}, sendCount*self.world.settings.MessageWriteAttemptCount)
}

// The bodies standing in fix's inbox, by thread and seq.
func (self *testAgentThreadEnv) fixInbox(t *testing.T) []string {
	t.Helper()
	threads, err := self.phone.Threads(self.world.ctx, self.fix.InboxRepoId)
	if err != nil {
		t.Fatal(err)
	}
	bodies := []string{}
	for _, id := range threads {
		thread, err := self.phone.Thread(self.world.ctx, self.fix.InboxRepoId, id)
		if err != nil {
			t.Fatal(err)
		}
		for _, message := range thread.Messages {
			bodies = append(bodies, message.Message.Body)
		}
	}
	return bodies
}

// Runs client's outbox until the answer is called, each write into fix's inbox told on the channel.
func (self *testAgentThreadEnv) runOutbox(t *testing.T, client *AgentsClient) (written chan struct{}, stop func()) {
	t.Helper()
	written = make(chan struct{}, 8)
	func() {
		self.world.stateLock.Lock()
		defer self.world.stateLock.Unlock()
		self.world.watchers[self.fix.InboxRepoId] = append(self.world.watchers[self.fix.InboxRepoId], &testAgentsWatcher{
			prefixes: []string{agentInboxDirectory}, changes: func(change *EvsRepoChange) { written <- struct{}{} }})
	}()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	done := make(chan struct{})
	go func() {
		defer close(done)
		client.runOutbox(ctx)
	}()
	return written, func() {
		cancel()
		<-done
	}
}

// Waits for one write, the outbox's next try let through where it waits for one.
func (self *testAgentThreadEnv) awaitWrite(t *testing.T, written <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	defer cancel()
	armed := make(chan error, 1)
	go func() { armed <- self.world.timers.AwaitTimers(ctx, 1) }()
	select {
	case <-written:
		return
	case err := <-armed:
		if err != nil {
			t.Fatal(err)
		}
	}
	self.world.timers.Advance(self.world.settings.OutboxRetryWait)
	select {
	case <-written:
	case <-ctx.Done():
		t.Fatal("the outbox never wrote its message")
	}
}

// A message whose send evs did not answer waits in the outbox, through a restart too, and is written once evs
// answers.
func TestOutboxLandsWhatASendLeft(t *testing.T) {
	env := newTestAgentOutboxEnv(t)
	world := env.world
	send := func(client *AgentsClient, body string) {
		t.Helper()
		env.away(1)
		_, err := client.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: body})
		if !errors.Is(err, ErrAgentMessageWaits) || !errors.Is(err, errTestAgentsAway) {
			t.Fatalf("a send evs did not answer: %v", err)
		}
	}
	send(env.laptop, "before the restart")
	if standing := env.fixInbox(t); len(standing) != 0 {
		t.Fatalf("the inbox holds %q", standing)
	}
	// the host starts again over the same store, evs still away at first
	restarted := world.client(world.laptop)
	env.away(1)
	written, stop := env.runOutbox(t, restarted)
	env.awaitWrite(t, written)
	// a send that fails later is written by itself too
	send(restarted, "after it")
	env.awaitWrite(t, written)
	stop()
	standing := env.fixInbox(t)
	slices.Sort(standing)
	if !slices.Equal(standing, []string{"after it", "before the restart"}) {
		t.Fatalf("the inbox holds %q", standing)
	}
	if waiting, err := restarted.outboxList(); err != nil || len(waiting) != 0 {
		t.Fatalf("%d messages still wait: %v", len(waiting), err)
	}
}

// A message refused over a directory has not landed. It is written again, and where evs goes on refusing, the device
// keeps it and tells its sender that it waits, never that it was sent.
func TestMessageRefusedOverADirectoryIsWrittenAgain(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	world.refuseOverDirectory(1)
	sent, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "one"})
	if err != nil {
		t.Fatal(err)
	}
	if count := env.fileCount(sent.RepoId, sent.Message.Thread); count != 1 {
		t.Fatalf("the sender was told of a message sent, and %d stand", count)
	}
	world.refuseOverDirectory(world.settings.MessageWriteAttemptCount)
	if _, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "two"}); !errors.Is(err, ErrAgentMessageWaits) {
		t.Fatalf("a message refused at each try: %v", err)
	}
	if landed, err := env.laptop.FlushOutbox(world.ctx); err != nil || len(landed) != 1 {
		t.Fatalf("the flush landed %d messages: %v", len(landed), err)
	}
	standing := env.fixInbox(t)
	slices.Sort(standing)
	if !slices.Equal(standing, []string{"one", "two"}) {
		t.Fatalf("the inbox holds %q", standing)
	}
	if waiting, err := env.laptop.outboxList(); err != nil || len(waiting) != 0 {
		t.Fatalf("%d messages still wait: %v", len(waiting), err)
	}
}

// A run's thread takes each seq once, so its session alone writes its messages; once the offer it came by has expired no
// session does, and what it left takes no place in the outbox any more.
func TestOutboxLeavesARunsMessageToItsSession(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	sent, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "one"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := NewAgentMessageId()
	if err != nil {
		t.Fatal(err)
	}
	message := &AgentMessage{Id: id, Thread: sent.Message.Thread, Seq: 2, From: sent.Message.From, To: sent.Message.To,
		Kind: AgentMessageKindRun, Run: &AgentAttachedRun{Op: "stop"}, Created: world.now()}
	data, err := EncodeAgentMessage(message, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.laptop.outboxPut(sent.RepoId, message, data, &env.boss.AgentId, false); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		name  string
		after bool
		left  int
	}{
		{name: "within its offer's life", left: 1},
		{name: "past it", after: true},
	} {
		if step.after {
			world.clock.Set(world.now().Add(world.settings.Attached.OfferExpiry))
		}
		landed, err := env.laptop.FlushOutbox(world.ctx)
		if err != nil || len(landed) != 0 || env.fileCount(sent.RepoId, sent.Message.Thread) != 1 {
			t.Fatalf("%s: the flush landed %d messages: %v", step.name, len(landed), err)
		}
		if waiting, err := env.laptop.outboxList(); err != nil || len(waiting) != step.left {
			t.Fatalf("%s: %d messages wait: %v", step.name, len(waiting), err)
		}
	}
}

// The text of a command to an agent on another device is sent over the link the person gave it on or not at all: where evs
// does not answer the command is refused, and the outbox neither keeps the text nor lands one a dead host left.
func TestOutboxSendsNoCommandLater(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	subject := harnessManagementSubject(HarnessRpcPrompt, env.fix.AgentId, NewId(), []byte("session"))
	args := &AgentSendArgs{Person: true, To: "fix", Subject: subject, Body: "run it", management: true}
	env.away(1)
	if _, err := env.phone.Send(world.ctx, args); !errors.Is(err, errTestAgentsAway) || errors.Is(err, ErrAgentMessageWaits) {
		t.Fatalf("a command evs did not answer: %v", err)
	}
	if waiting, err := env.phone.outboxList(); err != nil || len(waiting) != 0 {
		t.Fatalf("%d messages wait after a refused command: %v", len(waiting), err)
	}
	sent, err := env.laptop.Send(world.ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	left := *sent.Message
	if left.Id, err = NewAgentMessageId(); err != nil {
		t.Fatal(err)
	}
	data, err := EncodeAgentMessage(&left, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.phone.outboxPut(sent.RepoId, &left, data, nil, false); err != nil {
		t.Fatal(err)
	}
	if landed, err := env.phone.FlushOutbox(world.ctx); err != nil || len(landed) != 0 || env.fileCount(sent.RepoId, left.Thread) != 1 {
		t.Fatalf("the flush landed %d messages: %v", len(landed), err)
	}
	if waiting, err := env.phone.outboxList(); err != nil || len(waiting) != 0 {
		t.Fatalf("%d messages wait after the flush: %v", len(waiting), err)
	}
}

// One update of support names two agents, and evs does not answer for either: both notices wait, under the one id their
// update gives them, and both land. One an earlier release kept under the id alone lands too and is gone.
func TestOutboxKeepsAnUpdatesNoticeToEachAgent(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	update := &SupportUpdate{Product: SupportProductUrnetwork, Entry: "100171", Seq: 2, Type: "note", Status: "in_progress"}
	thread := AgentSupportThreadId(update.Product, update.Entry)
	env.away(2)
	for _, agent := range []AgentName{"fix", "orchestrator"} {
		if _, err := env.laptop.WriteSupportNotice(world.ctx, agent, update); !errors.Is(err, ErrAgentMessageWaits) {
			t.Fatalf("a notice to %s evs did not answer: %v", agent, err)
		}
	}
	if landed, err := env.laptop.FlushOutbox(world.ctx); err != nil || len(landed) != 2 {
		t.Fatalf("the flush landed %d notices: %v", len(landed), err)
	}
	if fix, boss := env.fileCount(env.fix.InboxRepoId, thread), env.fileCount(env.boss.InboxRepoId, thread); fix != 1 || boss != 1 {
		t.Fatalf("fix holds %d notices and orchestrator %d", fix, boss)
	}
	update.Seq = 3
	env.away(1)
	if _, err := env.laptop.WriteSupportNotice(world.ctx, "fix", update); !errors.Is(err, ErrAgentMessageWaits) {
		t.Fatal(err)
	}
	waiting, err := env.laptop.outboxList()
	if err != nil || len(waiting) != 1 {
		t.Fatalf("%d notices wait: %v", len(waiting), err)
	}
	store, err := env.laptop.outbox()
	if err != nil {
		t.Fatal(err)
	}
	reader, err := store.Open(waiting[0].name)
	if err != nil {
		t.Fatal(err)
	}
	kept, err := io.ReadAll(reader)
	reader.Close()
	if err != nil {
		t.Fatal(err)
	}
	writer, err := store.Create(waiting[0].message.Id.String() + agentsOutboxFileSuffix)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Write(kept); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(writer.Commit(), store.Remove(waiting[0].name)); err != nil {
		t.Fatal(err)
	}
	if landed, err := env.laptop.FlushOutbox(world.ctx); err != nil || len(landed) != 1 || env.fileCount(env.fix.InboxRepoId, thread) != 2 {
		t.Fatalf("the flush landed %d notices of an earlier release: %v", len(landed), err)
	}
	if waiting, err := env.laptop.outboxList(); err != nil || len(waiting) != 0 {
		t.Fatalf("%d notices still wait: %v", len(waiting), err)
	}
}

// A device's store that drops nothing while keeps holds.
type testAgentsKeepingStore struct {
	SidecarStore
	keeps *atomic.Bool
}

// Refused while the store keeps what it holds.
func (self *testAgentsKeepingStore) Remove(name string) error {
	if self.keeps.Load() {
		return errors.New("the store takes no change")
	}
	return self.SidecarStore.Remove(name)
}

// The directory below, which keeps what it holds as this one does.
func (self *testAgentsKeepingStore) Directory(name string, class string) (SidecarStore, error) {
	store, err := self.SidecarStore.Directory(name, class)
	if err != nil {
		return nil, err
	}
	return &testAgentsKeepingStore{SidecarStore: store, keeps: self.keeps}, nil
}

// A message that landed is sent, whatever the device's store says of the copy it kept: its sender would send it twice
// otherwise. The copy goes at a later flush, which writes nothing.
func TestSendThatLandedIsNoFailure(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	keeps := &atomic.Bool{}
	keeps.Store(true)
	store := &testAgentsKeepingStore{SidecarStore: newTestAgentsStore(), keeps: keeps}
	env.laptop.args.Store = func() (SidecarStore, error) { return store, nil }
	sent, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "once"})
	if err != nil {
		t.Fatalf("a send whose message landed: %v", err)
	}
	keeps.Store(false)
	if landed, err := env.laptop.FlushOutbox(world.ctx); err != nil || len(landed) != 1 {
		t.Fatalf("the flush settled %d messages: %v", len(landed), err)
	}
	if waiting, err := env.laptop.outboxList(); err != nil || len(waiting) != 0 || env.fileCount(sent.RepoId, sent.Message.Thread) != 1 {
		t.Fatalf("%d messages wait, %d files stand: %v", len(waiting), env.fileCount(sent.RepoId, sent.Message.Thread), err)
	}
}

// A store that goes on refusing to drop a sent message, as a full or damaged disk does, has the outbox wait between its
// tries as for a network that is away: each flush says so, and asks evs nothing about a message it knows is sent. A host
// that starts again over the store asks once.
func TestOutboxWaitsForAStoreThatDropsNothing(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	keeps := &atomic.Bool{}
	keeps.Store(true)
	store := &testAgentsKeepingStore{SidecarStore: newTestAgentsStore(), keeps: keeps}
	restarted := world.client(world.laptop)
	reads := 0
	for _, client := range []*AgentsClient{env.laptop, restarted} {
		client.args.Store = func() (SidecarStore, error) { return store, nil }
		repo := client.args.Repo
		client.args.Repo = func(repoId Id) AgentsRepoAccess {
			reads += 1
			return repo(repoId)
		}
	}
	sent, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "once"})
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		name   string
		client *AgentsClient
		// the messages the flush finds sent, and whether it asks evs
		landed int
		asks   bool
	}{
		{name: "after the send", client: env.laptop},
		{name: "again", client: env.laptop},
		{name: "after a restart", client: restarted, landed: 1, asks: true},
		{name: "again after it", client: restarted},
	} {
		reads = 0
		landed, err := step.client.FlushOutbox(world.ctx)
		if err == nil || len(landed) != step.landed || (0 < reads) != step.asks {
			t.Fatalf("%s: the flush settled %d messages with %d repos opened: %v", step.name, len(landed), reads, err)
		}
	}
	keeps.Store(false)
	reads = 0
	if landed, err := restarted.FlushOutbox(world.ctx); err != nil || len(landed) != 1 || reads != 0 {
		t.Fatalf("a store that drops again: %d messages, %d repos opened: %v", len(landed), reads, err)
	}
	if waiting, err := restarted.outboxList(); err != nil || len(waiting) != 0 || env.fileCount(sent.RepoId, sent.Message.Thread) != 1 {
		t.Fatalf("%d messages wait, %d files stand: %v", len(waiting), env.fileCount(sent.RepoId, sent.Message.Thread), err)
	}
}

// A Sidecar of an enrolled device whose compute components are the agents client and its upkeep (agents_upkeep.go), which
// runs the client's outbox and its cards' retirement until ctx ends.
func newTestUpkeptAgents(t *testing.T, ctx context.Context) (*Sidecar, *AgentsClient) {
	t.Helper()
	core := testComputeSidecar()
	core.ctx = ctx
	core.compute.Store(newSidecarComputeComponents(core, slices.DeleteFunc(slices.Clone(sidecarComputeRegistrations),
		func(registration *sidecarComputeRegistration) bool {
			return registration.name != agentsComponentName && registration.name != agentsUpkeepComponentName
		})))
	client, err := core.AgentsClient()
	if err != nil {
		t.Fatal(err)
	}
	// the run loop reads the identity once the components stand, and a pass of it is what the upkeep waits for
	core.setIdentity(nil, &SidecarIdentity{NetworkId: NewId(), SidecarId: NewId(), ClientId: NewId(), Generation: 1})
	core.passes.Set(sidecarPass{wakeCount: 1})
	return core, client
}

// A Sidecar runs its agents' outbox for its lifetime, and has it flush once its network's authority is installed.
func TestSidecarRunsItsAgentsOutbox(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	defer cancel()
	_, running := newTestUpkeptAgents(t, ctx)
	for range 3 {
		// the second wake has room only once the outbox's loop took the first
		select {
		case running.outboxWake <- struct{}{}:
		case <-ctx.Done():
			t.Fatal("nothing takes the outbox's wakes")
		}
	}
	ended, end := context.WithCancel(context.Background())
	end()
	core, client := newTestUpkeptAgents(t, ended)
	defer core.InstallAuthority(newTestActAuthority())()
	select {
	case <-client.outboxWake:
	default:
		t.Fatal("an authority's installation woke no outbox")
	}
}

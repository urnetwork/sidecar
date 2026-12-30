//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"
)

// The member's phone, which watches whether an agent is at work, and a Harness of its own.
type testAgentsWorking struct {
	t      *testing.T
	ctx    context.Context
	world  *testAgentCardsWorld
	clock  *harnessTestClock
	laptop *AgentsClient
	phone  *AgentsClient
	watch  *agentsWorkingWatch
	// what it says anew of work, and of a wait for the person
	told   chan bool
	needed chan bool

	stateLock sync.Mutex
	// the watch's rounds that ended
	roundCount int
	// each ask for the agents, and how many of the next ones fail
	readCount int
	failCount int
	local     []*ProgramLocalAgent
	// the Harness's event, nil while nothing hears it
	event func()
	// called once, on the watch's goroutine, by the next round: after its answer, and before the watch waits
	answered func()
}

// The laptop's builder is at work, by the state it last wrote.
func newTestAgentsWorking(t *testing.T) *testAgentsWorking {
	t.Helper()
	env := newTestAgentsPersonStateEnv(t)
	return &testAgentsWorking{t: t, ctx: env.ctx, world: env.world, clock: env.world.timers, laptop: env.writer, phone: env.reader,
		told: make(chan bool, 64), needed: make(chan bool, 64)}
}

func (self *testAgentsWorking) start() {
	self.t.Helper()
	last := AgentsWorking{}
	self.watch = newAgentsWorkingWatch(&agentsWorkingArgs{
		ctx: self.ctx,
		client: func() (*AgentsClient, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.readCount += 1
			if 0 < self.failCount {
				self.failCount -= 1
				return nil, ErrAgentsUnavailable
			}
			return self.phone, nil
		},
		local: func() ([]*ProgramLocalAgent, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.local, nil
		},
		followLocal: func(changed func()) (func(), error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.event = changed
			return func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.event = nil
			}, nil
		},
		sidecarId: func() Id { return self.world.phone },
		clock:     self.clock,
		settings:  defaultAgentsWorkingSettings(),
		changed: func(now AgentsWorking) {
			if now == last {
				self.t.Error("told the same again")
			}
			if now.Working != last.Working {
				self.told <- now.Working
			}
			if now.NeedsYou != last.NeedsYou {
				self.needed <- now.NeedsYou
			}
			last = now
		},
		passed: func() {
			answered := func() func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				answered := self.answered
				self.answered = nil
				return answered
			}()
			if answered != nil {
				answered()
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.roundCount += 1
		},
	})
	self.t.Cleanup(self.watch.Close)
}

// The next answer told of work, which must be want. The clock goes on to what the watch owes, and no further.
func (self *testAgentsWorking) await(want bool) {
	self.t.Helper()
	self.awaitOn(self.told, want)
}

// The same of a wait for the person.
func (self *testAgentsWorking) awaitNeeded(want bool) {
	self.t.Helper()
	self.awaitOn(self.needed, want)
}

func (self *testAgentsWorking) awaitOn(told chan bool, want bool) {
	self.t.Helper()
	for {
		select {
		case answer := <-told:
			if answer != want {
				self.t.Fatalf("told %t for %t", answer, want)
			}
			return
		case <-self.ctx.Done():
			self.t.Fatalf("not told %t", want)
		default:
			self.advanceToOwed()
			runtime.Gosched()
		}
	}
}

// Whether the watch has something to read again, with the clock moved on to when it may.
func (self *testAgentsWorking) advanceToOwed() bool {
	now := self.clock.Now()
	owed, at := false, time.Time{}
	func() {
		self.watch.stateLock.Lock()
		defer self.watch.stateLock.Unlock()
		for _, part := range []agentsWorkingPart{self.watch.agentsPart, self.watch.localPart, self.watch.runsPart} {
			if part.due && (!owed || part.at.Before(at)) {
				owed, at = true, part.at
			}
		}
	}()
	if owed && now.Before(at) {
		self.clock.Advance(at.Sub(now))
	}
	return owed
}

// Runs the rounds that are owed until the watch waits for nothing but timerCount deadlines, with every subscription that it
// asked for standing: each owes a read once it stands.
func (self *testAgentsWorking) settle(timerCount int) {
	self.t.Helper()
	self.settleAsking(timerCount, 0)
}

// The same with askedCount subscriptions that the test holds back.
func (self *testAgentsWorking) settleAsking(timerCount int, askedCount int) {
	self.t.Helper()
	for self.ctx.Err() == nil {
		// a subscription that stands before the rounds has its read marked by then: it is read in them, or still due after
		// them. The rounds may have asked for another one, whose read comes at any time.
		asked, repoCount := self.subscriptionCounts()
		// a round that ran already, and then a whole one
		self.round()
		self.round()
		_, laterRepoCount := self.subscriptionCounts()
		if asked == askedCount && laterRepoCount == repoCount && !self.advanceToOwed() && self.clock.TimerCount() == timerCount {
			return
		}
	}
	asked, _ := self.subscriptionCounts()
	self.t.Fatalf("the watch did not come to rest: %d timers, %d subscriptions asked for", self.clock.TimerCount(), asked)
}

// How many subscriptions the watch asked for that don't stand yet, and how many repos it asked for one of or has one of.
func (self *testAgentsWorking) subscriptionCounts() (askedCount int, repoCount int) {
	self.watch.stateLock.Lock()
	defer self.watch.stateLock.Unlock()
	for _, subscription := range self.watch.subscriptions {
		if subscription == nil {
			askedCount += 1
		}
	}
	return askedCount, len(self.watch.subscriptions)
}

// Waits for the end of a round.
func (self *testAgentsWorking) round() {
	self.t.Helper()
	rounds := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.roundCount
	}
	before := rounds()
	self.watch.mark()
	for rounds() == before {
		if self.ctx.Err() != nil {
			self.t.Fatal("the watch ran no round")
		}
		runtime.Gosched()
	}
}

// Moves the clock on to just before at, the one time the watch waits for, and has it run a round there: what it says and
// reads then is what stands until at.
func (self *testAgentsWorking) advanceToJustBefore(at time.Time) {
	self.t.Helper()
	if err := self.clock.AwaitTimerAt(self.ctx, at); err != nil {
		self.t.Fatal(err)
	}
	self.clock.Advance(at.Sub(self.clock.Now()) - time.Nanosecond)
	self.round()
	// it waits for the same time again
	if err := self.clock.AwaitTimerAt(self.ctx, at); err != nil {
		self.t.Fatal(err)
	}
}

func (self *testAgentsWorking) requireQuiet() {
	self.t.Helper()
	select {
	case working := <-self.told:
		self.t.Fatalf("told %t", working)
	case needed := <-self.needed:
		self.t.Fatalf("told %t of a wait for the person", needed)
	default:
	}
}

func (self *testAgentsWorking) reads() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.readCount
}

func (self *testAgentsWorking) write(client *AgentsClient, name AgentName, state AgentState) {
	self.t.Helper()
	status := &AgentStatus{State: state, Updated: self.world.now()}
	if err := client.WriteStatus(self.ctx, &AgentStatusWrite{Name: name, Status: status}); err != nil {
		self.t.Fatal(err)
	}
}

// Another device's agent, a session of another harness among them, is at work while the state it last wrote is working.
func TestAgentsWorkingFollowsTheStateAnAgentWrote(t *testing.T) {
	env := newTestAgentsWorking(t)
	env.start()
	env.await(true)
	for _, state := range []AgentState{AgentStateWaiting, AgentStateIdle, AgentStateBlocked} {
		env.write(env.laptop, "builder", state)
		env.await(false)
		env.write(env.laptop, "builder", AgentStateWorking)
		env.await(true)
	}

	// one of two that ends leaves the other
	if _, err := env.laptop.Register(env.ctx, &AgentRegisterArgs{Name: "tester", Harness: "claude", Model: "opus"}); err != nil {
		t.Fatal(err)
	}
	env.write(env.laptop, "tester", AgentStateWorking)
	env.settle(1)
	env.write(env.laptop, "builder", AgentStateIdle)
	env.settle(1)
	env.requireQuiet()
	env.write(env.laptop, "tester", AgentStateIdle)
	env.await(false)
}

// An agent that waits for the person is told of beside its work, whatever its state, until the wait is over, the agent is
// retired, or nobody wrote its status again for a quarter of an hour. Its device being this one, the Harness says it.
func TestAgentsWorkingTellsThatOneWaitsForThePerson(t *testing.T) {
	env := newTestAgentsWorking(t)
	runId := NewId()
	write := func(state AgentState, count uint16) {
		t.Helper()
		at := env.world.now().UTC()
		status := &AgentStatus{State: state, Updated: at, RunId: runId}
		if 0 < count {
			status.WorkWaits = &AgentStatusWaits{NeedsYou: count, Oldest: &AgentStatusWait{Kind: AgentWorkAttentionApproval, At: at}}
		}
		if err := env.laptop.WriteStatus(env.ctx, &AgentStatusWrite{Name: "builder", Status: status}); err != nil {
			t.Fatal(err)
		}
	}
	env.start()
	env.await(true)
	// it works on beside the wait
	write(AgentStateWorking, 1)
	env.awaitNeeded(true)
	env.settle(1)
	write(AgentStateWorking, 2)
	env.settle(1)
	env.requireQuiet()
	write(AgentStateWorking, 0)
	env.awaitNeeded(false)
	env.settle(1)
	env.requireQuiet()

	// a state that ends no wait, until it grows old
	write(AgentStateIdle, 1)
	env.await(false)
	env.awaitNeeded(true)
	env.settle(1)
	wroteAt := env.world.now()
	write(AgentStateWaiting, 1)
	env.settle(1)
	env.advanceToJustBefore(wroteAt.Add(DefaultProgramSettings().StatusStaleAfter))
	env.requireQuiet()
	env.clock.Advance(time.Nanosecond)
	env.awaitNeeded(false)
	env.settle(0)
	env.requireQuiet()

	// this device's own agent, by its Harness and at once
	agentId := NewId()
	say := func(attention ...AgentWorkAttention) {
		t.Helper()
		env.stateLock.Lock()
		env.local = []*ProgramLocalAgent{{AgentId: agentId, Name: "fix", RunId: runId,
			Measured: &AgentWorkMember{AgentId: agentId, RunId: runId, Reachable: true, Busy: AgentStateWaiting, Attention: attention}}}
		event := env.event
		env.stateLock.Unlock()
		if event == nil {
			t.Fatal("the Harness isn't heard")
		}
		event()
	}
	say(AgentWorkAttention{Kind: AgentWorkAttentionQuestion, Id: "question", At: env.world.now()})
	env.awaitNeeded(true)
	say()
	env.awaitNeeded(false)
}

// Nothing is read while nothing changes, and a state that nobody wrote again ends at a quarter of an hour, unread.
func TestAgentsWorkingReadsOnlyAtAChange(t *testing.T) {
	env := newTestAgentsWorking(t)
	wroteAt := env.world.now()
	env.start()
	env.await(true)
	env.settle(1)
	readCount := env.reads()
	edge := wroteAt.Add(DefaultProgramSettings().StatusStaleAfter)
	env.advanceToJustBefore(edge)
	env.requireQuiet()
	env.clock.Advance(time.Nanosecond)
	env.await(false)
	if got := env.reads(); got != readCount {
		t.Fatalf("read %d times while nothing changed", got-readCount)
	}
	if err := env.clock.AwaitTimers(env.ctx, 0); err != nil {
		t.Fatal(err)
	}
	if got := env.clock.TimerCount(); got != 0 {
		t.Fatalf("%d timers with nothing to wait for", got)
	}
}

// A state that grows old after a round's answer, and before the watch waits again, is told as over with nothing else to
// wake the watch.
func TestAgentsWorkingEndsAStateThatGrewOldBeforeTheWait(t *testing.T) {
	env := newTestAgentsWorking(t)
	edge := env.world.now().Add(DefaultProgramSettings().StatusStaleAfter)
	env.start()
	env.await(true)
	env.settle(1)
	marked := make(chan struct{})
	func() {
		env.stateLock.Lock()
		defer env.stateLock.Unlock()
		env.answered = func() {
			// the mark that asked for this round, or for one after it, is taken back
			<-marked
			select {
			case <-env.watch.wake:
			default:
			}
			env.clock.Advance(edge.Sub(env.clock.Now()))
		}
	}()
	env.watch.mark()
	close(marked)
	env.await(false)
}

// The agents' cards and states are in the agents repo alone. An agent's own repo holds messages: neither its subscription,
// once it stands, nor a gap there has the agents read again, which takes the files of each of them.
func TestAgentsWorkingReadsNoAgentForAnAgentsOwnRepo(t *testing.T) {
	env := newTestAgentsWorking(t)
	agentsRepoId := env.world.agentsRepo().repoId
	give := env.holdSubscriptions(func(repoId Id) bool { return repoId != agentsRepoId })
	env.start()
	env.await(true)
	env.settleAsking(1, 1)
	// each read of the agents asks for them once, and each of the messages does
	requireReads := func(want int, change func()) {
		t.Helper()
		readCount := env.reads()
		change()
		env.settle(1)
		if got := env.reads() - readCount; got != want {
			t.Fatalf("read %d times for %d", got, want)
		}
		env.requireQuiet()
	}
	requireReads(1, give)
	card, err := env.phone.Card(env.ctx, "builder")
	if err != nil || card == nil || card.Card == nil {
		t.Fatal(err)
	}
	requireReads(1, func() { env.gap(card.Card.AgentRepo) })
	requireReads(2, func() { env.gap(agentsRepoId) })
}

// A state that was written after the agents were read, and before the subscription stood, is read once it stands.
func TestAgentsWorkingReadsWhatLandedBeforeTheSubscriptionStood(t *testing.T) {
	env := newTestAgentsWorking(t)
	give := env.holdSubscriptions(func(repoId Id) bool { return true })
	env.start()
	env.await(true)
	env.settleAsking(1, 2)
	env.write(env.laptop, "builder", AgentStateIdle)
	env.settleAsking(1, 2)
	env.requireQuiet()
	give()
	env.await(false)
}

// This device's Harness speaks for its own agents, at once: also for one that it ended, whose last status says otherwise.
func TestAgentsWorkingOfThisDevicesHarness(t *testing.T) {
	env := newTestAgentsWorking(t)
	env.write(env.laptop, "builder", AgentStateIdle)
	fix, err := env.phone.Register(env.ctx, &AgentRegisterArgs{Name: "fix", Harness: "ur 1.0", Model: "local-gemma"})
	if err != nil {
		t.Fatal(err)
	}
	card, err := env.phone.Card(env.ctx, fix.Name)
	if err != nil || card == nil || card.Card == nil {
		t.Fatal(err)
	}
	agentId := card.Card.AgentId
	env.start()
	env.settle(0)
	env.requireQuiet()

	say := func(agents ...*ProgramLocalAgent) {
		t.Helper()
		env.stateLock.Lock()
		env.local = agents
		event := env.event
		env.stateLock.Unlock()
		if event == nil {
			t.Fatal("the Harness isn't heard")
		}
		event()
	}
	at := func(state AgentState) *ProgramLocalAgent {
		return &ProgramLocalAgent{AgentId: agentId, Name: "fix", Running: state == AgentStateWorking,
			Measured: &AgentWorkMember{AgentId: agentId, Reachable: true, Busy: state}}
	}
	readCount := env.reads()
	say(at(AgentStateWorking))
	env.await(true)
	say(at(AgentStateWaiting))
	env.await(false)
	if got := env.reads(); got != readCount {
		t.Fatalf("the agents' files were read %d times for the Harness's own events", got-readCount)
	}

	say(at(AgentStateWorking))
	env.await(true)
	env.write(env.phone, "fix", AgentStateWorking)
	env.settle(1)
	say()
	env.await(false)
	env.settle(1)
	env.requireQuiet()
}

// A run that another device's session took counts from its start there to its end, and while it says something.
func TestAgentsWorkingCountsARunInAnotherHarness(t *testing.T) {
	env := newTestAgentsWorking(t)
	env.write(env.laptop, "builder", AgentStateIdle)
	me, err := env.laptop.RegisterMe(env.ctx, &AgentRegisterMeArgs{Harness: "ur 1.0"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.laptop.Register(env.ctx, &AgentRegisterArgs{Name: "fix", Harness: "claude", Model: "opus"}); err != nil {
		t.Fatal(err)
	}
	send := func() *AgentSendResult {
		t.Helper()
		sent, err := testAttachedVault(t, env.phone).postPerson(env.ctx, "fix", nil, &AgentAttachedRun{Op: "request",
			Offer: agentCardIdText(env.world.laptop) + "/session", Model: "harness/claude/claude-opus-5-5", Effort: "max", Task: "read"})
		if err != nil {
			t.Fatal(err)
		}
		return sent
	}
	answer := func(sent *AgentSendResult, run *AgentAttachedRun) {
		t.Helper()
		prepared, err := env.laptop.prepareSend(env.ctx, &AgentSendArgs{From: "fix", To: me.Name, Thread: sent.Message.Thread,
			ThreadRepoId: sent.RepoId}, false, AgentMessageKindRun)
		if err != nil {
			t.Fatal(err)
		}
		prepared.message.Run = run
		id, err := NewAgentMessageId()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := env.laptop.landPrepared(env.ctx, prepared, id); err != nil {
			t.Fatal(err)
		}
	}
	words := "done"
	env.start()
	env.settle(0)
	first := send()
	env.settle(0)
	env.requireQuiet()
	answer(first, &AgentAttachedRun{Op: "started", Path: "hook"})
	env.await(true)
	answer(first, &AgentAttachedRun{Op: "progress", State: "waiting", Tool: "bash"})
	env.await(false)
	answer(first, &AgentAttachedRun{Op: "progress", State: "working", Tool: "bash"})
	env.await(true)
	answer(first, &AgentAttachedRun{Op: "result", Text: &words, StopReason: "end_turn"})
	env.await(false)

	// a session whose device went away says nothing more
	second := send()
	answer(second, &AgentAttachedRun{Op: "started", Path: "hook"})
	env.await(true)
	env.settle(1)
	env.clock.Advance(DefaultProgramSettings().StatusStaleAfter)
	env.await(false)
}

// A read that fails is tried again, later each time; what was read before stands until it grows old.
func TestAgentsWorkingTriesAgain(t *testing.T) {
	env := newTestAgentsWorking(t)
	env.failCount = 6
	env.start()
	startedAt := env.clock.Now()
	for _, wait := range []time.Duration{1, 2, 4, 8, 16, 30} {
		if err := env.clock.AwaitTimers(env.ctx, 1); err != nil {
			t.Fatal(err)
		}
		readCount := env.reads()
		env.advanceToJustBefore(env.clock.Now().Add(wait * time.Second))
		if got := env.reads(); got != readCount {
			t.Fatalf("asked again before %d s", wait)
		}
		env.clock.Advance(time.Nanosecond)
		for env.reads() == readCount && env.ctx.Err() == nil {
			runtime.Gosched()
		}
	}
	env.await(true)
	if waited := env.clock.Now().Sub(startedAt); waited < 61*time.Second || 70*time.Second < waited {
		t.Fatalf("the agents were read after %s", waited)
	}
	env.settle(1)
	env.stateLock.Lock()
	env.failCount = 1
	env.stateLock.Unlock()
	env.write(env.laptop, "builder", AgentStateIdle)
	env.await(false)
}

// A closed watch leaves no subscription, no timer and no ear at the Harness, and says nothing more.
func TestAgentsWorkingCloseLeavesNothing(t *testing.T) {
	env := newTestAgentsWorking(t)
	env.start()
	env.await(true)
	env.settle(1)
	env.watch.Close()
	if got := env.world.watcherCount(env.world.agentsRepo().repoId); got != 0 {
		t.Fatalf("%d subscriptions left", got)
	}
	if got := env.clock.TimerCount(); got != 0 {
		t.Fatalf("%d timers left", got)
	}
	env.stateLock.Lock()
	heard := env.event != nil
	env.stateLock.Unlock()
	if heard {
		t.Fatal("the Harness is still heard")
	}
	env.write(env.laptop, "builder", AgentStateIdle)
	env.requireQuiet()
}

// A repo that takes no subscription is read again after the longest wait, and asked again.
func TestAgentsWorkingWithoutASubscription(t *testing.T) {
	env := newTestAgentsWorking(t)
	var stateLock sync.Mutex
	refused := true
	repo := env.phone.args.Repo
	env.phone.args.Repo = func(repoId Id) AgentsRepoAccess {
		return &testAgentsUnsubscribed{agentsRepoWithSubscriber: repo(repoId).(agentsRepoWithSubscriber), refused: func() bool {
			stateLock.Lock()
			defer stateLock.Unlock()
			return refused
		}}
	}
	env.start()
	env.await(true)
	env.write(env.laptop, "builder", AgentStateIdle)
	stateLock.Lock()
	refused = false
	stateLock.Unlock()
	env.await(false)
	env.settle(0)
	env.write(env.laptop, "builder", AgentStateWorking)
	env.await(true)
}

// Holds back each of the watch's subscriptions of a repo that isHeld names, until give.
func (self *testAgentsWorking) holdSubscriptions(isHeld func(repoId Id) bool) (give func()) {
	given := make(chan struct{})
	repo := self.phone.args.Repo
	self.phone.args.Repo = func(repoId Id) AgentsRepoAccess {
		if !isHeld(repoId) {
			return repo(repoId)
		}
		return &testAgentsHeldSubscription{agentsRepoWithSubscriber: repo(repoId).(agentsRepoWithSubscriber), given: given}
	}
	return func() { close(given) }
}

// Says that some of repoId's changes were lost, as evs does.
func (self *testAgentsWorking) gap(repoId Id) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	for _, watcher := range self.world.watchers[repoId] {
		if !watcher.closed {
			watcher.changes(&EvsRepoChange{RepoId: repoId, Paths: watcher.prefixes, Gap: true})
		}
	}
}

type agentsRepoWithSubscriber interface {
	AgentsRepoAccess
	agentsRepoSubscriber
}

type testAgentsUnsubscribed struct {
	agentsRepoWithSubscriber
	refused func() bool
}

func (self *testAgentsUnsubscribed) Subscribe(ctx context.Context, args *EvsSubscribeArgs) (*EvsSubscription, error) {
	if self.refused() {
		return nil, errors.New("synthetic: no lease")
	}
	return self.agentsRepoWithSubscriber.Subscribe(ctx, args)
}

type testAgentsHeldSubscription struct {
	agentsRepoWithSubscriber
	given chan struct{}
}

func (self *testAgentsHeldSubscription) Subscribe(ctx context.Context, args *EvsSubscribeArgs) (*EvsSubscription, error) {
	select {
	case <-self.given:
		return self.agentsRepoWithSubscriber.Subscribe(ctx, args)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

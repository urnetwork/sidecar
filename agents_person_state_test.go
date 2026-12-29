//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The member's registered agent and the other device watching its state.
type testAgentsPersonStateEnv struct {
	t       *testing.T
	ctx     context.Context
	world   *testAgentCardsWorld
	writer  *AgentsClient
	reader  *AgentsClient
	changed chan struct{}
	passed  chan error
}

func newTestAgentsPersonStateEnv(t *testing.T) *testAgentsPersonStateEnv {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(15*time.Second))
	t.Cleanup(cancel)
	world := newTestAgentCardsWorld(t)
	world.timers = newHarnessTestClock()
	world.settings.OfflineAfter = time.Hour
	env := &testAgentsPersonStateEnv{
		t: t, ctx: ctx, world: world, writer: world.client(world.laptop), reader: world.client(world.phone),
		changed: make(chan struct{}, 8), passed: make(chan error, 8),
	}
	if _, err := env.writer.Register(ctx, &AgentRegisterArgs{Name: "builder", Harness: "ur-harness 1.0", Model: "local-gemma"}); err != nil {
		t.Fatal(err)
	}
	env.writeStatus()
	return env
}

func (self *testAgentsPersonStateEnv) writeStatus() {
	self.t.Helper()
	status := &AgentStatus{State: AgentStateWorking, Updated: self.world.now().Add(-time.Hour)}
	if err := self.writer.WriteStatus(self.ctx, &AgentStatusWrite{Name: "builder", Status: status}); err != nil {
		self.t.Fatal(err)
	}
}

func (self *testAgentsPersonStateEnv) start() *AgentPersonWatch {
	self.t.Helper()
	watch, err := self.reader.WatchPerson(self.ctx, &AgentPersonWatchArgs{
		Changed: func() { self.changed <- struct{}{} },
		Passed:  func(err error) { self.passed <- err },
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(watch.Close)
	return watch
}

func (self *testAgentsPersonStateEnv) awaitPass(timerCount int) {
	self.t.Helper()
	select {
	case err := <-self.passed:
		if err != nil {
			self.t.Fatal(err)
		}
	case <-self.ctx.Done():
		self.t.Fatal("the watch did not finish its pass")
	}
	if err := self.world.timers.AwaitTimers(self.ctx, timerCount); err != nil {
		self.t.Fatalf("waiting for %d timers: %v", timerCount, err)
	}
}

func (self *testAgentsPersonStateEnv) requireCount(want int64) {
	self.t.Helper()
	state, err := self.reader.State(self.ctx)
	if err != nil || state == nil || state.ActiveCount != want {
		self.t.Fatalf("want %d active agents, got %+v, %v", want, state, err)
	}
}

func (self *testAgentsPersonStateEnv) awaitChange(want int64) {
	self.t.Helper()
	select {
	case <-self.changed:
		self.requireCount(want)
	case <-self.ctx.Done():
		self.t.Fatal("the watch did not report a change")
	}
}

func (self *testAgentsPersonStateEnv) requireQuiet() {
	self.t.Helper()
	select {
	case <-self.changed:
		self.t.Fatal("the watch reported an extra change")
	default:
	}
}

func testAgentsPersonBaselined(watch *AgentPersonWatch) (bool, error) {
	seen := &agentsStoreTaken{client: watch.client}
	directory, err := seen.file(agentsPersonSeenName)
	if err != nil {
		return false, err
	}
	return agentsPersonBaselineExists(directory)
}

// The 15-minute edge wakes the person's listener even during the inbox pause, using the verified push time.
func TestAgentsPersonStateWakesAtExpiry(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	clock := env.world.timers
	edge := env.world.now().Add(15 * time.Minute)
	clock.Advance(edge.Sub(clock.Now()) - 100*time.Millisecond)
	env.start()
	env.awaitPass(2)
	clock.Advance(edge.Sub(clock.Now()) - time.Nanosecond)
	env.requireCount(1)
	env.requireQuiet()
	clock.Advance(time.Nanosecond)
	env.awaitChange(0)
	if got := clock.TimerCount(); got != 1 {
		t.Fatalf("the expiry should leave only the inbox pause, got %d timers", got)
	}
}

// A new verified push moves the deadline and produces only the ordinary repo change at refresh.
func TestAgentsPersonStateMovesExpiryOnStatusReplacement(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	env.world.settings.WatchPassMinInterval = 0
	clock := env.world.timers
	env.start()
	env.awaitPass(1)
	clock.Advance(14 * time.Minute)
	env.writeStatus()
	env.awaitChange(1)
	env.awaitPass(1)
	clock.Advance(time.Minute)
	env.requireCount(1)
	env.requireQuiet()
	clock.Advance(14 * time.Minute)
	env.awaitChange(0)
	env.requireQuiet()
}

// A status change queued during the inbox pause and read at the old expiry needs only one notification.
func TestAgentsPersonStateCoalescesReplacementAtExpiry(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	clock := env.world.timers
	clock.Advance(15*time.Minute - 100*time.Millisecond)
	env.start()
	env.awaitPass(2)
	clock.Advance(50 * time.Millisecond)
	env.writeStatus()
	clock.Advance(50 * time.Millisecond)
	env.awaitChange(1)
	if err := clock.AwaitTimers(env.ctx, 2); err != nil {
		t.Fatal(err)
	}
	clock.Advance(env.world.settings.WatchPassMinInterval - 100*time.Millisecond)
	env.awaitPass(2)
	env.requireQuiet()
}

// Closing retires the status timer and the normal inbox pause and leaves no callback or subscription.
func TestAgentsPersonStateCloseStopsExpiry(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	watch := env.start()
	env.awaitPass(2)
	watch.Close()
	if got := env.world.timers.TimerCount(); got != 0 {
		t.Fatalf("the closed watch left %d timers", got)
	}
	if got := env.world.watcherCount(env.world.agentsRepo().repoId); got != 0 {
		t.Fatalf("the closed watch left %d agents repo subscriptions", got)
	}
	env.world.timers.Advance(15 * time.Minute)
	env.requireQuiet()
}

func TestAgentsPersonStateLifetimeStopsLeaseAndExpiry(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	lifetime, cancel := context.WithCancel(env.ctx)
	defer cancel()
	watch, err := env.reader.WatchPerson(env.ctx, &AgentPersonWatchArgs{
		Lifetime: lifetime,
		Changed:  func() { env.changed <- struct{}{} },
		Passed:   func(err error) { env.passed <- err },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(watch.Close)
	env.awaitPass(2)
	cancel()
	select {
	case <-watch.done:
	case <-env.ctx.Done():
		t.Fatal("the canceled owner left a running watch")
	}
	if got := env.world.timers.TimerCount(); got != 0 {
		t.Fatalf("the canceled owner left %d timers", got)
	}
	if got := env.world.watcherCount(env.world.agentsRepo().repoId); got != 0 {
		t.Fatalf("the canceled owner left %d agents repo subscriptions", got)
	}
	env.world.timers.Advance(15 * time.Minute)
	env.requireQuiet()
}

// A caller can read after registration while the first asynchronous watch pass still waits to take its baseline.
func TestAgentsPersonStateWakesForExpiryDuringStartup(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	env.world.settings.WatchPassMinInterval = 0
	entered, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	var first sync.Once
	store := env.reader.args.Store
	env.reader.args.Store = func() (SidecarStore, error) {
		first.Do(func() {
			close(entered)
			<-release
		})
		return store()
	}
	env.start()
	defer resume()
	select {
	case <-entered:
	case <-env.ctx.Done():
		t.Fatal("the watch did not start its baseline")
	}
	env.requireCount(1)
	env.world.timers.Advance(15 * time.Minute)
	resume()
	env.awaitPass(0)
	env.awaitChange(0)
}

type testAgentsPersonStateLease struct {
	AgentsRepoAccess
	beforeLease func() error
}

func (self testAgentsPersonStateLease) Subscribe(ctx context.Context, args *EvsSubscribeArgs) (*EvsSubscription, error) {
	if err := self.beforeLease(); err != nil {
		return nil, err
	}
	return self.AgentsRepoAccess.(agentsRepoSubscriber).Subscribe(ctx, args)
}

func (self *testAgentsPersonStateEnv) interceptLease(beforeLease func() error) Id {
	repo := self.reader.args.Repo
	agentsRepoId := self.world.agentsRepo().repoId
	self.reader.args.Repo = func(repoId Id) AgentsRepoAccess {
		access := repo(repoId)
		if repoId == agentsRepoId {
			return testAgentsPersonStateLease{AgentsRepoAccess: access, beforeLease: beforeLease}
		}
		return access
	}
	return agentsRepoId
}

// Has evs refuse the reader's lease of an agent's own repo until leased holds: that repo.
func (self *testAgentsPersonStateEnv) refuseLease(name AgentName, leased *atomic.Bool) Id {
	self.t.Helper()
	view, err := self.reader.Card(self.ctx, name)
	if err != nil || view.Card.AgentRepo == (Id{}) {
		self.t.Fatalf("%s has no repo of its own: %v", name, err)
	}
	refusedId, repo := view.Card.AgentRepo, self.reader.args.Repo
	self.reader.args.Repo = func(repoId Id) AgentsRepoAccess {
		access := repo(repoId)
		if repoId == refusedId {
			return &testAgentsUnleasedRepo{testAgentsRepoAs: access.(*testAgentsRepoAs), leased: leased}
		}
		return access
	}
	return refusedId
}

// A replacement can land after WatchPerson returns while no lease can report it and both versions count as active.
func TestAgentsPersonStateReconcilesReplacementBeforeLease(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	env.world.settings.WatchPassMinInterval = 0
	entered, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	beforeLease := sync.OnceFunc(func() {
		close(entered)
		select {
		case <-release:
		case <-env.ctx.Done():
		}
	})
	agentsRepoId := env.interceptLease(func() error {
		beforeLease()
		return nil
	})
	env.start()
	defer resume()
	select {
	case <-entered:
	case <-env.ctx.Done():
		t.Fatal("the watch did not start its lease")
	}
	env.requireCount(1)
	before, err := env.reader.Status(env.ctx, "builder")
	if err != nil || before == nil || before.Status == nil {
		t.Fatalf("the initial accepted status: %+v, %v", before, err)
	}
	if got := env.world.watcherCount(agentsRepoId); got != 0 {
		t.Fatalf("the repo should have no lease yet, got %d", got)
	}
	env.world.timers.Advance(time.Minute)
	env.writeStatus()
	after, err := env.reader.Status(env.ctx, "builder")
	if err != nil || after == nil || after.Status == nil || after.Version <= before.Version {
		t.Fatalf("the accepted replacement: %+v, %v", after, err)
	}
	env.requireCount(1)
	env.requireQuiet()
	resume()
	env.awaitChange(1)
	env.awaitPass(1)
	env.requireQuiet()
}

// A failed inbox baseline neither consumes the next status push nor delays its freshness timer to the inbox retry.
func TestAgentsPersonStateDoesNotWaitForInboxRetry(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	env.world.settings.WatchRetryWait = 30 * time.Minute
	env.reader.args.Store = func() (SidecarStore, error) { return nil, ErrAgentsOutboxUnavailable }
	clock := env.world.timers
	clock.Advance(15 * time.Minute)
	env.start()
	select {
	case err := <-env.passed:
		if !errors.Is(err, ErrAgentsOutboxUnavailable) {
			t.Fatalf("the inbox pass returned %v", err)
		}
	case <-env.ctx.Done():
		t.Fatal("the watch did not report the failed inbox pass")
	}
	if err := clock.AwaitTimers(env.ctx, 1); err != nil {
		t.Fatal(err)
	}
	env.requireCount(0)
	env.requireQuiet()
	env.writeStatus()
	env.awaitChange(1)
	if err := clock.AwaitTimers(env.ctx, 2); err != nil {
		t.Fatal(err)
	}
	clock.Advance(15 * time.Minute)
	env.awaitChange(0)
	select {
	case err := <-env.passed:
		t.Fatalf("the inbox retried before the expiry, returned %v", err)
	default:
	}
}

// A complete zero count leaves the primary lease retry pending after a refusal, even when the inbox passed.
func TestAgentsPersonStateRetriesRefusedLeaseFromZero(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	env.world.settings.WatchPassMinInterval = 0
	clock := env.world.timers
	clock.Advance(15 * time.Minute)
	first := true
	repoId := env.interceptLease(func() error {
		if first {
			first = false
			return ErrEvsSubscriptionInvalid
		}
		return nil
	})
	env.start()
	env.awaitPass(1)
	env.requireCount(0)
	env.requireQuiet()
	if got := env.world.watcherCount(repoId); got != 0 {
		t.Fatalf("the first lease was refused, got %d subscriptions", got)
	}
	env.writeStatus()
	env.requireCount(1)
	env.requireQuiet()
	retry := env.world.settings.WatchRetryWait
	clock.Advance(retry - time.Nanosecond)
	if got := env.world.watcherCount(repoId); got != 0 {
		t.Fatalf("the retry is not due, got %d subscriptions", got)
	}
	clock.Advance(time.Nanosecond)
	env.awaitChange(1)
	if got := env.world.watcherCount(repoId); got != 1 {
		t.Fatalf("the primary lease retry left %d subscriptions", got)
	}
	// the inbox is read once more, for what came to it before the lease
	env.awaitPass(1)
	clock.Advance(15*time.Minute - retry)
	env.awaitChange(0)
	select {
	case err := <-env.passed:
		t.Fatalf("the status needed a second inbox pass, returned %v", err)
	default:
	}
}

// A watch's delivered messages, each by its body.
func (self *testAgentsPersonStateEnv) deliverTo(told chan<- string) func(*AgentThreadMessage, *AgentNotification) error {
	return func(message *AgentThreadMessage, _ *AgentNotification) error {
		told <- message.Body
		return nil
	}
}

// Has the clock pass wait, once the watch waits for timerCount timers, and the pass it makes then.
func (self *testAgentsPersonStateEnv) passAfter(passed <-chan error, timerCount int, wait time.Duration) error {
	self.t.Helper()
	if err := self.world.timers.AwaitTimers(self.ctx, timerCount); err != nil {
		self.t.Fatalf("the watch asks for no lease again: %v", err)
	}
	self.world.timers.Advance(wait)
	select {
	case err := <-passed:
		return err
	case <-self.ctx.Done():
		self.t.Fatal("the watch made no pass")
		return nil
	}
}

// The network's log names an agent's new repo a moment before evs keeps a lease of it, and no change says when it does. The
// person's watch reads the repo and asks again a moment later, so that a reply that lands there afterwards is told.
func TestPersonWatchAsksAgainForALeaseItWasRefused(t *testing.T) {
	const pause = 50 * time.Millisecond
	env := newTestAgentsUnreadCardEnv(t)
	env.world.settings.WatchPassMinInterval = pause
	leased := &atomic.Bool{}
	repoId := env.refuseLease("builder", leased)
	told := make(chan string, 8)
	watch, passed := env.beginDelivery(nil, env.deliverTo(told))
	<-passed
	if baselined, err := testAgentsPersonBaselined(watch); err != nil || !baselined {
		t.Fatalf("the first pass, which read every repo, took no baseline: %v", err)
	}
	leased.Store(true)
	if err := env.passAfter(passed, 2, pause); err != nil {
		t.Fatal(err)
	}
	if got := env.world.watcherCount(repoId); got != 1 {
		t.Fatalf("%d leases of the agent's repo", got)
	}
	if err := env.world.timers.AwaitTimers(env.ctx, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := env.writer.Send(env.ctx, &AgentSendArgs{From: "scout", To: "builder", Body: "from scout"}); err != nil {
		t.Fatal(err)
	}
	if err := env.passAfter(passed, 1, pause); err != nil {
		t.Fatal(err)
	}
	testAgentsPersonExpectMessages(t, told, "from scout")
}

// evs may refuse the lease of one repo for as long as the watch runs. What comes to the others is told at once, and what
// comes to that repo at the next try.
func TestPersonWatchWithoutOneLeaseTellsWhatTheOthersHear(t *testing.T) {
	const pause = 50 * time.Millisecond
	env := newTestAgentsUnreadCardEnv(t)
	env.world.settings.WatchPassMinInterval = pause
	env.refuseLease("builder", &atomic.Bool{})
	told := make(chan string, 8)
	_, passed := env.beginDelivery(nil, env.deliverTo(told))
	<-passed
	var unleased *agentsUnleasedError
	if err := env.passAfter(passed, 2, pause); !errors.As(err, &unleased) {
		t.Fatalf("the pass without a lease answered %v", err)
	}
	send := func(from AgentName, to AgentName, body string) {
		t.Helper()
		if _, err := env.writer.Send(env.ctx, &AgentSendArgs{From: from, To: to, Body: body}); err != nil {
			t.Fatal(err)
		}
	}
	// the pause after a pass, and twice as long until the next try
	if err := env.world.timers.AwaitTimers(env.ctx, 2); err != nil {
		t.Fatal(err)
	}
	send("builder", "scout", "to scout")
	if err := env.passAfter(passed, 2, pause); !errors.As(err, &unleased) {
		t.Fatalf("the pass for the other repo's change answered %v", err)
	}
	testAgentsPersonExpectMessages(t, told, "to scout")
	if err := env.world.timers.AwaitTimers(env.ctx, 2); err != nil {
		t.Fatal(err)
	}
	send("scout", "builder", "to builder")
	if err := env.passAfter(passed, 2, 4*pause); !errors.As(err, &unleased) {
		t.Fatalf("the pass at the next try answered %v", err)
	}
	testAgentsPersonExpectMessages(t, told, "to builder")
}

// A message to every agent that landed in the agents repo while evs refused its lease changes nothing that the lease then
// reports, where another read of the device was past it. It is told once the lease is had.
func TestPersonWatchReadsTheAgentsRepoOnceItsLeaseIsHad(t *testing.T) {
	env := newTestAgentsUnreadCardEnv(t)
	refused := &atomic.Bool{}
	refused.Store(true)
	repoId := env.interceptLease(func() error {
		if refused.Load() {
			return ErrEvsSubscriptionInvalid
		}
		return nil
	})
	told := make(chan string, 8)
	watch, err := env.reader.WatchPerson(env.ctx, &AgentPersonWatchArgs{
		Deliver: env.deliverTo(told), Changed: func() {}, Passed: func(err error) { env.passed <- err },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer watch.Close()
	env.awaitPass(1)
	if _, err := env.writer.Broadcast(env.ctx, &AgentSendArgs{From: "builder", Body: "to every agent"}); err != nil {
		t.Fatal(err)
	}
	if got := env.world.watcherCount(repoId); got != 0 || len(told) != 0 {
		t.Fatalf("%d leases before the watch was given one, %d messages told", got, len(told))
	}
	refused.Store(false)
	env.world.timers.Advance(env.world.settings.WatchRetryWait)
	select {
	case err := <-env.passed:
		if err != nil {
			t.Fatal(err)
		}
	case <-env.ctx.Done():
		t.Fatal("the watch had the lease and did not read what came before it")
	}
	testAgentsPersonExpectMessages(t, told, "to every agent")
	if got := env.world.watcherCount(repoId); got != 1 {
		t.Errorf("%d leases of the agents repo", got)
	}
}

func TestAgentsPersonWatchRefusedAdmissionKeepsInboxUnread(t *testing.T) {
	for _, test := range []struct {
		name      string
		baselined bool
	}{
		{name: "new inbox", baselined: false},
		{name: "existing inbox", baselined: true},
	} {
		func() {
			t.Logf("case %s", test.name)
			env := newTestAgentsPersonStateEnv(t)
			env.world.settings.WatchPassMinInterval = 0
			if test.baselined {
				first := env.start()
				env.awaitPass(1)
				first.Close()
			}
			message, err := env.reader.SendAsPerson(env.ctx, &AgentPersonSendArgs{To: "builder", Body: "unread"})
			if err != nil {
				t.Fatal(err)
			}
			threadId, err := ParseAgentThreadId(message.Thread)
			if err != nil {
				t.Fatal(err)
			}
			messageId, err := ParseAgentMessageId(message.Id)
			if err != nil {
				t.Fatal(err)
			}
			told := make(chan *AgentThreadMessage, 8)
			listener := func(message *AgentThreadMessage, notification *AgentNotification) { told <- message }
			var prepared *AgentPersonWatch
			loser, err := env.reader.WatchPerson(env.ctx, &AgentPersonWatchArgs{
				Message: listener,
				Admit: func(watch *AgentPersonWatch) error {
					prepared = watch
					return context.Canceled
				},
			})
			if loser != nil || !errors.Is(err, context.Canceled) || prepared == nil {
				t.Fatalf("refused startup returned %+v, %v", loser, err)
			}
			select {
			case <-prepared.done:
			default:
				t.Fatal("the refused watch was left running")
			}
			if got, err := testAgentsPersonBaselined(prepared); err != nil || got != test.baselined {
				t.Fatalf("the refused watch changed the baseline to %t, %v", got, err)
			}
			seen := &agentsStoreTaken{client: env.reader}
			if taken, err := seen.Taken(agentsPersonSeenName, threadId, messageId); err != nil || taken {
				t.Fatalf("the refused watch took the unread message: %t, %v", taken, err)
			}
			select {
			case got := <-told:
				t.Fatalf("the refused watch told %+v", got)
			default:
			}
			replacement, err := env.reader.WatchPerson(env.ctx, &AgentPersonWatchArgs{
				Message: listener,
				Passed:  func(err error) { env.passed <- err },
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(replacement.Close)
			env.awaitPass(0)
			if test.baselined {
				select {
				case got := <-told:
					if got.MessageId != messageId {
						t.Fatalf("the replacement told %+v", got)
					}
				default:
					t.Fatal("the replacement missed the unread message")
				}
			}
			if taken, err := seen.Taken(agentsPersonSeenName, threadId, messageId); err != nil || !taken {
				t.Fatalf("the replacement's seen record: %t, %v", taken, err)
			}
			replacement.Poke()
			env.awaitPass(0)
			select {
			case got := <-told:
				t.Fatalf("the replacement told an extra message: %+v", got)
			default:
			}
		}()
	}
}

func TestAgentsPersonWatchCloseJoinsAdmittedStartup(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	admitting := make(chan *AgentPersonWatch, 1)
	proceed := make(chan struct{})
	resume := sync.OnceFunc(func() { close(proceed) })
	defer resume()
	started := make(chan error, 1)
	go func() {
		_, err := env.reader.WatchPerson(env.ctx, &AgentPersonWatchArgs{
			Changed: func() { env.changed <- struct{}{} },
			Admit: func(watch *AgentPersonWatch) error {
				admitting <- watch
				<-proceed
				return nil
			},
		})
		started <- err
	}()
	var watch *AgentPersonWatch
	select {
	case watch = <-admitting:
	case <-env.ctx.Done():
		t.Fatal("the watch did not reach admission")
	}
	closed := make(chan struct{})
	go func() {
		watch.Close()
		close(closed)
	}()
	select {
	case <-watch.ctx.Done():
	case <-env.ctx.Done():
		t.Fatal("the closer did not cancel the watch")
	}
	select {
	case <-closed:
		t.Fatal("Close returned before the admitted startup was joined")
	default:
	}
	resume()
	select {
	case <-closed:
	case <-env.ctx.Done():
		t.Fatal("Close did not join the watch")
	}
	select {
	case err := <-started:
		if err != nil {
			t.Fatal(err)
		}
	case <-env.ctx.Done():
		t.Fatal("the admitted startup did not return")
	}
	if baselined, err := testAgentsPersonBaselined(watch); err != nil || baselined {
		t.Fatalf("the canceled startup took a baseline: %t, %v", baselined, err)
	}
	if got := env.world.watcherCount(env.world.agentsRepo().repoId); got != 0 {
		t.Fatalf("the canceled startup left %d subscriptions", got)
	}
	env.requireQuiet()
}

func (self *testAgentsPersonStateEnv) beginDelivery(lifetime context.Context, deliver func(*AgentThreadMessage, *AgentNotification) error) (*AgentPersonWatch, <-chan error) {
	self.t.Helper()
	passed := make(chan error, 8)
	watch, err := self.reader.WatchPerson(self.ctx, &AgentPersonWatchArgs{
		Lifetime: lifetime,
		Deliver:  deliver,
		Passed:   func(err error) { passed <- err },
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(watch.Close)
	return watch, passed
}

func (self *testAgentsPersonStateEnv) awaitDeliveryPass(passed <-chan error, want error) {
	self.t.Helper()
	select {
	case err := <-passed:
		if !errors.Is(err, want) {
			self.t.Fatalf("watch pass returned %v, want %v", err, want)
		}
	case <-self.ctx.Done():
		self.t.Fatal("the watch did not finish its inbox pass")
	}
}

func (self *testAgentsPersonStateEnv) openUnreadThread() *AgentSendToolResult {
	self.t.Helper()
	self.world.settings.WatchPassMinInterval = 0
	baseline := self.start()
	self.awaitPass(1)
	baseline.Close()
	message, err := self.reader.SendAsPerson(self.ctx, &AgentPersonSendArgs{To: "builder", Body: "first"})
	if err != nil {
		self.t.Fatal(err)
	}
	return message
}

func testAgentsPersonExpectMessages(t *testing.T, messages <-chan string, want ...string) {
	t.Helper()
	for _, expected := range want {
		select {
		case got := <-messages:
			if got != expected {
				t.Fatalf("got message %s, want %s", got, expected)
			}
		default:
			t.Fatalf("missing message %s", expected)
		}
	}
	select {
	case got := <-messages:
		t.Fatalf("unexpected extra message %s", got)
	default:
	}
}

// A replacement may read while the earlier callback holds the claim. It pauses this thread, and the first message
// is delivered by the replacement only if the earlier handoff declined.
func TestAgentsPersonWatchSerializesDeliveryAcrossWatches(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
	}{
		{name: "admitted"},
		{name: "declined", err: context.Canceled},
	} {
		func() {
			t.Logf("case %s", test.name)
			env := newTestAgentsPersonStateEnv(t)
			firstMessage := env.openUnreadThread()
			secondMessage, err := env.reader.SendAsPerson(env.ctx, &AgentPersonSendArgs{
				Thread: firstMessage.Thread, To: "builder", Body: "second",
			})
			if err != nil {
				t.Fatal(err)
			}
			lifetime, cancel := context.WithCancel(env.ctx)
			defer cancel()
			entered := make(chan string, 4)
			release := make(chan struct{})
			resume := sync.OnceFunc(func() { close(release) })
			defer resume()
			first, _ := env.beginDelivery(lifetime, func(message *AgentThreadMessage, _ *AgentNotification) error {
				entered <- message.IdHex
				<-release
				return test.err
			})
			select {
			case got := <-entered:
				if got != firstMessage.Id {
					t.Fatalf("the first watch entered with %s, want %s", got, firstMessage.Id)
				}
			case <-env.ctx.Done():
				t.Fatal("the first watch did not enter delivery")
			}
			received := make(chan string, 4)
			_, passed := env.beginDelivery(nil, func(message *AgentThreadMessage, _ *AgentNotification) error {
				received <- message.IdHex
				return nil
			})
			env.awaitDeliveryPass(passed, nil)
			testAgentsPersonExpectMessages(t, received)
			cancel()
			resume()
			first.Close()
			env.awaitDeliveryPass(passed, nil)
			if test.err == nil {
				testAgentsPersonExpectMessages(t, received, secondMessage.Id)
			} else {
				testAgentsPersonExpectMessages(t, received, firstMessage.Id, secondMessage.Id)
			}
			testAgentsPersonExpectMessages(t, entered)
		}()
	}
}

type testAgentsPersonSeenStore struct {
	SidecarStore
	name                 string
	refuse               func() error
	afterPublish         bool
	afterMissingBaseline func()
}

func (self testAgentsPersonSeenStore) Directory(name, class string) (SidecarStore, error) {
	directory, err := self.SidecarStore.Directory(name, class)
	if err != nil {
		return nil, err
	}
	self.SidecarStore = directory
	return self, nil
}

func (self testAgentsPersonSeenStore) Open(name string) (io.ReadCloser, error) {
	reader, err := self.SidecarStore.Open(name)
	if name == agentsPersonBaselineFile && self.afterMissingBaseline != nil && errors.Is(err, ErrSidecarStoreAbsent) {
		self.afterMissingBaseline()
	}
	return reader, err
}

func (self testAgentsPersonSeenStore) Create(name string) (SidecarStoreWriter, error) {
	writer, err := self.SidecarStore.Create(name)
	if err != nil || name != self.name {
		return writer, err
	}
	return testAgentsPersonSeenWriter{SidecarStoreWriter: writer, refuse: self.refuse, afterPublish: self.afterPublish}, nil
}

type testAgentsPersonSeenWriter struct {
	SidecarStoreWriter
	refuse       func() error
	afterPublish bool
}

func (self testAgentsPersonSeenWriter) Commit() error {
	if self.afterPublish {
		if err := self.SidecarStoreWriter.Commit(); err != nil {
			return err
		}
		return self.refuse()
	}
	if err := self.refuse(); err != nil {
		return err
	}
	return self.SidecarStoreWriter.Commit()
}

func TestAgentsPersonWatchRecommitsVisibleCustomBaselineAfterFailure(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	env.world.settings.WatchPassMinInterval = 0
	var allowCommit, newDirectory atomic.Bool
	var attempts atomic.Int32
	refused := errors.New("visible baseline commit failed")
	store := env.reader.args.Store
	env.reader.args.Store = func() (SidecarStore, error) {
		current, err := store()
		if err != nil || newDirectory.Load() {
			return current, err
		}
		return testAgentsPersonSeenStore{
			SidecarStore: current, name: agentsPersonBaselineFile, afterPublish: true,
			refuse: func() error {
				attempts.Add(1)
				if !allowCommit.Load() {
					return refused
				}
				return nil
			},
		}, nil
	}
	received := make(chan string, 4)
	deliver := func(message *AgentThreadMessage, _ *AgentNotification) error {
		received <- message.IdHex
		return nil
	}
	first, firstPassed := env.beginDelivery(nil, deliver)
	env.awaitDeliveryPass(firstPassed, refused)
	if visible, err := testAgentsPersonBaselined(first); err != nil || !visible {
		t.Fatalf("the failed baseline should have been readable: %t, %v", visible, err)
	}
	first.Close()
	newDirectory.Store(true)
	fresh, err := env.reader.SendAsPerson(env.ctx, &AgentPersonSendArgs{To: "builder", Body: "after publication"})
	if err != nil {
		t.Fatal(err)
	}
	replacement, passed := env.beginDelivery(nil, deliver)
	env.awaitDeliveryPass(passed, refused)
	testAgentsPersonExpectMessages(t, received)
	if got := attempts.Load(); got != 2 {
		t.Fatalf("the replacement did not retry on the original directory: %d attempts", got)
	}
	clock := env.world.timers
	if err := clock.AwaitTimers(env.ctx, 1); err != nil {
		t.Fatal(err)
	}
	allowCommit.Store(true)
	clock.Advance(env.world.settings.WatchRetryWait)
	env.awaitDeliveryPass(passed, nil)
	testAgentsPersonExpectMessages(t, received, fresh.Id)
	replacement.Poke()
	env.awaitDeliveryPass(passed, nil)
	testAgentsPersonExpectMessages(t, received)
	if got := attempts.Load(); got != 3 {
		t.Fatalf("the successful baseline should not be recommitted again: %d attempts", got)
	}
}

func TestAgentsPersonWatchRetriesSeenCommitAfterDelivery(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	message := env.openUnreadThread()
	if _, err := env.writer.Register(env.ctx, &AgentRegisterArgs{Name: "reviewer", Harness: "ur-harness 1.0", Model: "local-gemma"}); err != nil {
		t.Fatal(err)
	}
	repoId, err := env.reader.AgentRepo(env.ctx, "builder")
	if err != nil {
		t.Fatal(err)
	}
	threadId, err := ParseAgentThreadId(message.Thread)
	if err != nil {
		t.Fatal(err)
	}
	messageId, err := ParseAgentMessageId(message.Id)
	if err != nil {
		t.Fatal(err)
	}
	var hideOriginal atomic.Bool
	repo := env.reader.args.Repo
	env.reader.args.Repo = func(id Id) AgentsRepoAccess {
		access := repo(id)
		if id != repoId {
			return access
		}
		return testAgentsPersonBaselineRepo{
			AgentsRepoAccess: access, agentsRepoSubscriber: access.(agentsRepoSubscriber),
			listInbox: func(context.Context) bool { return !hideOriginal.Load() },
		}
	}

	commitFailed := errors.New("seen marker commit failed")
	var allowCommit atomic.Bool
	var attempts atomic.Int32
	store := env.reader.args.Store
	env.reader.args.Store = func() (SidecarStore, error) {
		current, err := store()
		if err != nil || hideOriginal.Load() {
			return current, err
		}
		return testAgentsPersonSeenStore{SidecarStore: current, name: message.Thread + ".json", refuse: func() error {
			attempts.Add(1)
			if !allowCommit.Load() {
				return commitFailed
			}
			return nil
		}}, nil
	}
	received := make(chan string, 4)
	deliver := func(message *AgentThreadMessage, _ *AgentNotification) error {
		received <- message.IdHex
		return nil
	}
	first, passed := env.beginDelivery(nil, deliver)
	env.awaitDeliveryPass(passed, commitFailed)
	testAgentsPersonExpectMessages(t, received, message.Id)
	seen := &agentsStoreTaken{client: env.reader}
	if taken, err := seen.Taken(agentsPersonSeenName, threadId, messageId); err != nil || taken {
		t.Fatalf("the failed marker appeared committed: %t, %v", taken, err)
	}
	first.Close()
	hideOriginal.Store(true)
	fresh, err := env.reader.SendAsPerson(env.ctx, &AgentPersonSendArgs{To: "reviewer", Body: "new thread"})
	if err != nil {
		t.Fatal(err)
	}
	replacement, passed := env.beginDelivery(nil, deliver)
	env.awaitDeliveryPass(passed, commitFailed)
	testAgentsPersonExpectMessages(t, received)

	clock := env.world.timers
	if err := clock.AwaitTimers(env.ctx, 1); err != nil {
		t.Fatal(err)
	}
	clock.Advance(env.world.settings.WatchRetryWait - time.Nanosecond)
	if got := attempts.Load(); got != 2 {
		t.Fatalf("the replacement retried before its backoff elapsed: %d attempts", got)
	}
	allowCommit.Store(true)
	clock.Advance(time.Nanosecond)
	env.awaitDeliveryPass(passed, nil)
	if got := attempts.Load(); got != 3 {
		t.Fatalf("the omitted message should have one successful retry on its original directory, got %d attempts", got)
	}
	testAgentsPersonExpectMessages(t, received, fresh.Id)
	if taken, err := seen.Taken(agentsPersonSeenName, threadId, messageId); err != nil || !taken {
		t.Fatalf("the accepted marker was not retried: %t, %v", taken, err)
	}
	hideOriginal.Store(false)
	replacement.Poke()
	env.awaitDeliveryPass(passed, nil)
	testAgentsPersonExpectMessages(t, received)
}

// An unavailable replacement store leaves the old claim in place. A verified replacement can retire it while
// its callback is still running, and the callback's return cannot write a seen marker into either enrollment.
func TestAgentsPersonWatchRetiresSeenClaimOnVerifiedReplacement(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	message := env.openUnreadThread()
	threadId, err := ParseAgentThreadId(message.Thread)
	if err != nil {
		t.Fatal(err)
	}
	messageId, err := ParseAgentMessageId(message.Id)
	if err != nil {
		t.Fatal(err)
	}
	alternate := env.world.client(env.world.otherDevice)
	if _, err := alternate.Register(env.ctx, &AgentRegisterArgs{Name: "reviewer", Harness: "ur-harness 1.0", Model: "local-gemma"}); err != nil {
		t.Fatal(err)
	}
	place, err := env.reader.placeWithRepo()
	if err != nil {
		t.Fatal(err)
	}
	prepared := &AgentPersonWatch{client: env.reader, ctx: env.ctx}
	old, err := prepared.personSeen(place)
	if err != nil {
		t.Fatal(err)
	}
	var replace, available atomic.Bool
	env.reader.args.Self = func() (Id, error) {
		if replace.Load() {
			return env.world.otherDevice, nil
		}
		return env.world.phone, nil
	}
	initial := env.reader.args.Store
	env.reader.args.Store = func() (SidecarStore, error) {
		if !replace.Load() {
			return initial()
		}
		if !available.Load() {
			return nil, ErrSidecarStoreLocked
		}
		return alternate.args.Store()
	}

	admitted := make(chan string, 1)
	release := make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	original, originalPass := env.beginDelivery(nil, func(message *AgentThreadMessage, _ *AgentNotification) error {
		admitted <- message.IdHex
		<-release
		return nil
	})
	select {
	case id := <-admitted:
		if id != message.Id {
			t.Fatalf("the first watch admitted %s, want %s", id, message.Id)
		}
	case <-env.ctx.Done():
		t.Fatal("the first callback did not start")
	}
	unexpected := make(chan string, 4)
	replacement, replacementPass := env.beginDelivery(nil, func(message *AgentThreadMessage, _ *AgentNotification) error {
		unexpected <- message.IdHex
		return nil
	})
	env.awaitDeliveryPass(replacementPass, nil)
	key := agentsPersonMessageKey{owner: old.owner, thread: threadId, message: messageId}
	requireHeld := func(retired bool) {
		t.Helper()
		env.reader.takenLock.Lock()
		defer env.reader.takenLock.Unlock()
		claim := env.reader.personMessageClaims[key]
		if claim == nil || !claim.busy || claim.retired != retired {
			t.Fatalf("the blocked callback should hold its claim with retired=%t", retired)
		}
	}

	replace.Store(true)
	replacement.Poke()
	env.awaitDeliveryPass(replacementPass, ErrSidecarStoreLocked)
	requireHeld(false)
	clock := env.world.timers
	if err := clock.AwaitTimers(env.ctx, 1); err != nil {
		t.Fatal(err)
	}
	available.Store(true)
	clock.Advance(env.world.settings.WatchRetryWait)
	env.awaitDeliveryPass(replacementPass, errAgentsPersonSeenOwnerChanged)
	requireHeld(true)

	resume()
	env.awaitDeliveryPass(originalPass, errAgentsPersonSeenOwnerChanged)
	original.Close()
	if err := clock.AwaitTimers(env.ctx, 1); err != nil {
		t.Fatal(err)
	}
	clock.Advance(env.world.settings.WatchRetryWait)
	env.awaitDeliveryPass(replacementPass, nil)
	if baselined, err := testAgentsPersonBaselined(replacement); err != nil || !baselined {
		t.Fatalf("the replacement did not establish its own baseline: %t, %v", baselined, err)
	}
	current := &agentsStoreTaken{client: env.reader}
	for _, store := range []*agentsStoreTaken{&old.store, current} {
		if taken, err := store.Taken(agentsPersonSeenName, threadId, messageId); err != nil || taken {
			t.Fatalf("the retired callback changed a seen record: %t, %v", taken, err)
		}
	}
	testAgentsPersonExpectMessages(t, unexpected)
	env.reader.takenLock.Lock()
	defer env.reader.takenLock.Unlock()
	if _, retained := env.reader.personMessageClaims[key]; retained {
		t.Fatal("the finished retired callback left a claim")
	}
}

type testAgentsPersonNativeScope struct {
	t        *testing.T
	instance *SidecarInstance
	medium   *syncFaultBackend
	row      SidecarNetworkRecord
	keys     *sidecarIdentityKeys
	resident *SidecarIdentity
	// the resident's signed binding: a signature's ML-DSA half is randomized, so only these bytes install it again
	// exactly
	residentBinding []byte
	watch           *AgentPersonWatch
}

func newTestAgentsPersonNativeScope(t *testing.T) *testAgentsPersonNativeScope {
	t.Helper()
	medium := &syncFaultBackend{SidecarStoreBackend: NewSidecarMemoryBackend()}
	instance := newInstanceOn(t, medium, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	store := storeOf(t, instance, testNetworkId, agentsStoreName)
	keys, err := newSidecarIdentityKeys(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.erase)
	env := &testAgentsPersonNativeScope{t: t, instance: instance, medium: medium, row: instance.Networks()[0], keys: keys}
	// The legacy instance row has no generation field. Its actual signed identity is generation one.
	env.residentBinding = env.sign(env.row, keys, 1)
	env.resident = env.install(keys, env.residentBinding)
	repoId, memberId := NewId(), NewId()
	state := &ConfigState{
		networkId: testNetworkId,
		base:      &configBase{},
		settings:  &bridge.ProjectionSettings{AuthFeatures: uint32(AuthFeatureAgentRepos)},
		sidecars: map[Id]*bridge.SidecarRow{env.row.SidecarId: {
			MemberId: memberId.Bytes(), IdentityKeySha256: testSigningKeyHash(env.resident.IdentityPublicKey),
			IdentityAlg: configIdentityAlgDouble,
		}},
	}
	authority := &agentsStateAuthority{state: state, acl: &AclState{rows: &protocol.AclRows{
		Repos: []*protocol.AclRepo{{RepoId: repoId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_AGENTS, OwnerMemberId: memberId.Bytes()}},
	}}}
	evs := &EvsClient{args: &EvsClientArgs{
		NetworkId: testNetworkId,
		Store:     store,
		Identity:  func() *SidecarIdentity { return env.resident },
	}}
	client, err := NewAgentsClient(&AgentsClientArgs{
		Self:      func() (Id, error) { return env.resident.SidecarId, nil },
		Authority: func() (AgentsAuthority, error) { return authority, nil },
		Repo:      func(id Id) AgentsRepoAccess { return evs.Repo(id) },
		Store:     func() (SidecarStore, error) { return store, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	env.watch = &AgentPersonWatch{client: client, ctx: t.Context(), args: &AgentPersonWatchArgs{}, wake: make(chan struct{}, 1)}
	return env
}

func (self *testAgentsPersonNativeScope) persist(row SidecarNetworkRecord, keys *sidecarIdentityKeys, generation int64) *SidecarIdentity {
	self.t.Helper()
	return self.install(keys, self.sign(row, keys, generation))
}

// A fresh signed binding for row at generation. Its ML-DSA half is randomized, so two calls sign different bytes.
func (self *testAgentsPersonNativeScope) sign(row SidecarNetworkRecord, keys *sidecarIdentityKeys, generation int64) []byte {
	self.t.Helper()
	binding, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: row.NetworkId, SidecarId: row.SidecarId, ClientId: row.ClientId, Generation: generation,
		IssuedAt: time.Unix(1760000000, 0),
	}, keys.identitySeed, keys.clientKeySeed)
	if err != nil {
		self.t.Fatal(err)
	}
	return binding
}

// Persists the signed binding into the network's keychain as its identity record.
func (self *testAgentsPersonNativeScope) install(keys *sidecarIdentityKeys, binding []byte) *SidecarIdentity {
	self.t.Helper()
	verified, err := VerifySidecarIdentityBinding(binding)
	if err != nil {
		self.t.Fatal(err)
	}
	identity, err := persistSidecarIdentity(self.instance.secrets(verified.NetworkId, sidecarCoreSecretsNamespace), keys, binding)
	if err != nil {
		self.t.Fatal(err)
	}
	return identity
}

func (self *testAgentsPersonNativeScope) seen(want error) *agentsPersonSeen {
	self.t.Helper()
	place, err := self.watch.client.placeWithRepo()
	if err != nil {
		self.t.Fatal(err)
	}
	seen, err := self.watch.personSeen(place)
	if !errors.Is(err, want) || (seen == nil) != (want != nil) {
		self.t.Fatalf("capturing the native seen store returned %v, want %v", err, want)
	}
	return seen
}

func (self *testAgentsPersonNativeScope) storedPath(name string) string {
	return networkFilePath(self.row.NetworkId, agentsStoreName+"/"+agentsTakenDirectory+"/"+string(agentsPersonSeenName)+"/"+name)
}

func testAgentsPersonNativeMessage() *AgentMessageRead {
	return &AgentMessageRead{
		Message: &AgentMessage{Thread: AgentThreadId{1}, Id: AgentMessageId{2}},
		Trust:   &AgentMessageTrust{Class: AgentMessageTrustPerson},
	}
}

func testAgentsPersonOpenMarker(t *testing.T, seen *agentsPersonSeen, read *AgentMessageRead) SidecarStoreWriter {
	t.Helper()
	writer, err := seen.store.directory.Create(read.Message.Thread.String() + ".json")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writer.Close() })
	if _, err := io.WriteString(writer, `["`+read.Message.Id.String()+`"]`); err != nil {
		t.Fatal(err)
	}
	return writer
}

// A committed new signed generation fences a stale running generation even while both use the same open keychain.
func TestAgentsPersonSeenMarkerRefusesCommittedGenerationOnOpenKeychain(t *testing.T) {
	env := newTestAgentsPersonNativeScope(t)
	old := env.seen(nil)
	read := testAgentsPersonNativeMessage()
	writer := testAgentsPersonOpenMarker(t, old, read)
	next := env.row
	next.ClientId, next.Generation = NewId(), 2
	keys, err := env.keys.withNewClientKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer keys.erase()
	var replacement *SidecarIdentity
	env.watch.args.Deliver = func(*AgentThreadMessage, *AgentNotification) error {
		replacement = env.persist(next, keys, next.Generation)
		env.seen(ErrAgentsUnavailable)
		if err := env.instance.RecordNetwork(next); err != nil {
			t.Fatal(err)
		}
		env.seen(ErrAgentsUnavailable)
		if err := writer.Commit(); !errors.Is(err, ErrAgentsUnavailable) {
			t.Fatalf("a writer opened in the old generation returned %v after the new generation committed", err)
		}
		return nil
	}
	if waiting, err := env.watch.takeMessage(old, read, AgentNameMe, true); waiting || !errors.Is(err, ErrAgentsUnavailable) {
		t.Fatalf("settling the accepted message against the old generation returned %t, %v", waiting, err)
	}
	key := agentsPersonMessageKey{owner: old.owner, thread: read.Message.Thread, message: read.Message.Id}
	claim := env.watch.client.personMessageClaims[key]
	if claim == nil || !claim.delivered || claim.busy || claim.retired {
		t.Fatal("the temporary mismatch did not keep the accepted receipt")
	}
	env.resident = replacement
	fresh := env.seen(nil)
	if fresh.owner.witness != old.owner.witness || fresh.owner == old.owner ||
		fresh.store.directory.(agentsPersonSeenDirectory).keychain != old.store.directory.(agentsPersonSeenDirectory).keychain {
		t.Fatal("the replacement did not prove a new generation on the same open keychain")
	}
	if err := env.watch.retireOtherSeenOwners(fresh); !errors.Is(err, errAgentsPersonSeenOwnerChanged) {
		t.Fatalf("the verified replacement returned %v", err)
	}
	if _, retained := env.watch.client.personMessageClaims[key]; retained {
		t.Fatal("the verified replacement retained the old owner's receipt")
	}
	if taken, err := fresh.store.Taken(agentsPersonSeenName, read.Message.Thread, read.Message.Id); err != nil || taken {
		t.Fatalf("the old generation marked a message in the replacement generation: %t, %v", taken, err)
	}
}

func TestAgentsPersonSeenMarkerRetriesAfterSameEnrollmentUnlock(t *testing.T) {
	env := newTestAgentsPersonNativeScope(t)
	old := env.seen(nil)
	read := testAgentsPersonNativeMessage()
	delivered := 0
	env.watch.args.Deliver = func(*AgentThreadMessage, *AgentNotification) error {
		delivered++
		env.instance.Lock()
		return nil
	}
	if waiting, err := env.watch.takeMessage(old, read, AgentNameMe, true); waiting || !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("settling the accepted message while locked returned %t, %v", waiting, err)
	}
	env.seen(ErrSidecarStoreLocked)
	if err := env.instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	fresh := env.seen(nil)
	if fresh.owner != old.owner ||
		fresh.store.directory.(agentsPersonSeenDirectory).keychain == old.store.directory.(agentsPersonSeenDirectory).keychain {
		t.Fatal("the reopened keychain should prove the same durable store with another handle")
	}
	if err := env.watch.retireOtherSeenOwners(fresh); err != nil {
		t.Fatal(err)
	}
	if err := env.watch.retrySeenMarkers(fresh); err != nil {
		t.Fatal(err)
	}
	if len(env.watch.client.personMessageClaims) != 0 {
		t.Fatal("the retried receipt is still pending")
	}
	if taken, err := fresh.store.Taken(agentsPersonSeenName, read.Message.Thread, read.Message.Id); err != nil || !taken {
		t.Fatalf("the reopened store did not record the accepted message: %t, %v", taken, err)
	}
	if waiting, err := env.watch.takeMessage(fresh, read, AgentNameMe, true); err != nil || waiting || delivered != 1 {
		t.Fatalf("the reopened store took the message twice: %d deliveries, %t, %v", delivered, waiting, err)
	}
}

// A cleared network store cannot inherit a receipt even if the test installs the same signed enrollment again.
func TestAgentsPersonSeenMarkerRefusesReplacementKeychain(t *testing.T) {
	env := newTestAgentsPersonNativeScope(t)
	old := env.seen(nil)
	read := testAgentsPersonNativeMessage()
	writer := testAgentsPersonOpenMarker(t, old, read)
	env.watch.args.Deliver = func(*AgentThreadMessage, *AgentNotification) error {
		return env.instance.forgetNetwork(testNetworkId)
	}
	if waiting, err := env.watch.takeMessage(old, read, AgentNameMe, true); waiting || !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("settling the accepted message after a wipe returned %t, %v", waiting, err)
	}
	if _, err := env.instance.createKeychain(testNetworkId); err != nil {
		t.Fatal(err)
	}
	env.seen(ErrAgentsUnavailable)
	env.install(env.keys, env.residentBinding)
	env.seen(ErrAgentsUnavailable)
	if err := env.instance.RecordNetwork(env.row); err != nil {
		t.Fatal(err)
	}
	fresh := env.seen(nil)
	if fresh.owner.witness == old.owner.witness {
		t.Fatal("the cleared store retained the old witness")
	}
	if fresh.store.directory.(agentsPersonSeenDirectory).identityHash != old.store.directory.(agentsPersonSeenDirectory).identityHash {
		t.Fatal("the cleared store did not reinstall the exact signed identity")
	}
	if err := env.watch.retireOtherSeenOwners(fresh); !errors.Is(err, errAgentsPersonSeenOwnerChanged) {
		t.Fatalf("the verified new store returned %v", err)
	}
	if err := writer.Commit(); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("the writer from the previous keychain returned %v", err)
	}
	if taken, err := fresh.store.Taken(agentsPersonSeenName, read.Message.Thread, read.Message.Id); err != nil || taken {
		t.Fatalf("the old marker reached the replacement keychain: %t, %v", taken, err)
	}
}

func TestAgentsPersonSeenMarkerRetriesVisibleDirectorySyncFailure(t *testing.T) {
	env := newTestAgentsPersonNativeScope(t)
	seen := env.seen(nil)
	read := testAgentsPersonNativeMessage()
	path := env.storedPath(read.Message.Thread.String() + ".json")
	deliveries := 0
	env.watch.args.Deliver = func(*AgentThreadMessage, *AgentNotification) error {
		deliveries++
		return nil
	}
	env.medium.failNextSync(path)
	if waiting, err := env.watch.takeMessage(seen, read, AgentNameMe, true); waiting || !errors.Is(err, errMediumFault) {
		t.Fatalf("settling the accepted message returned %t, %v", waiting, err)
	}
	if taken, err := seen.store.Taken(agentsPersonSeenName, read.Message.Thread, read.Message.Id); err != nil || !taken {
		t.Fatalf("the failed publication should be visible after rename: %t, %v", taken, err)
	}
	key := agentsPersonMessageKey{owner: seen.owner, thread: read.Message.Thread, message: read.Message.Id}
	claim := env.watch.client.personMessageClaims[key]
	if claim == nil || !claim.delivered {
		t.Fatal("the first failed sync lost the accepted receipt")
	}
	env.medium.failNextSync(path)
	if err := env.watch.retrySeenMarkers(seen); !errors.Is(err, errMediumFault) {
		t.Fatalf("a readable receipt did not retry the failed directory sync: %v", err)
	}
	if env.watch.client.personMessageClaims[key] != claim || claim.busy {
		t.Fatal("the receipt lost its retry owner after a second sync failure")
	}
	fresh := testAgentsPersonNativeMessage()
	fresh.Message.Id = AgentMessageId{3}
	if waiting, err := env.watch.takeMessage(seen, fresh, AgentNameMe, true); err != nil || !waiting || deliveries != 1 {
		t.Fatalf("new work passed the unconfirmed receipt: %t, %v, %d deliveries", waiting, err, deliveries)
	}
	if err := env.watch.retrySeenMarkers(seen); err != nil {
		t.Fatal(err)
	}
	if len(env.watch.client.personMessageClaims) != 0 {
		t.Fatal("the successful sync did not retire the receipt")
	}
	if waiting, err := env.watch.takeMessage(seen, read, AgentNameMe, true); err != nil || waiting || deliveries != 1 {
		t.Fatalf("the settled message was delivered again: %t, %v, %d deliveries", waiting, err, deliveries)
	}
}

// A seen witness whose rename is visible but whose directory sync failed is confirmed by a later successful sync, and
// a confirmed witness is not synced again.
func TestAgentsPersonWatchConfirmsVisibleNativeWitnessAfterSyncFailure(t *testing.T) {
	env := newTestAgentsPersonNativeScope(t)
	path := env.storedPath(agentsPersonSeenWitnessFile)
	env.medium.failNextSync(path)
	env.seen(errMediumFault)
	reader, err := env.medium.Open(path)
	if err != nil {
		t.Fatalf("the failed witness should have a visible rename: %v", err)
	}
	reader.Close()
	env.medium.failNextSync(path)
	env.seen(errMediumFault)
	confirmed := env.seen(nil)
	env.medium.failNextSync(path)
	if again := env.seen(nil); again.owner != confirmed.owner {
		t.Fatal("reading the confirmed witness changed the owner")
	}
	if err := env.medium.SyncDirectory(path); !errors.Is(err, errMediumFault) {
		t.Fatalf("a stable witness should keep its prior confirmation: %v", err)
	}
}

// A baseline whose rename is visible but whose directory sync failed admits no work until a sync confirms it, and a
// confirmed baseline is not synced again.
func TestAgentsPersonWatchConfirmsVisibleNativeBaselineAfterSyncFailure(t *testing.T) {
	env := newTestAgentsPersonNativeScope(t)
	seen := env.seen(nil)
	path := env.storedPath(agentsPersonBaselineFile)
	env.medium.failNextSync(path)
	if err := env.watch.finishBaseline(seen); !errors.Is(err, errMediumFault) {
		t.Fatalf("the first baseline returned %v", err)
	}
	if visible, err := agentsPersonBaselineExists(seen.store.directory); err != nil || !visible {
		t.Fatalf("the failed baseline should have a visible rename: %t, %v", visible, err)
	}
	deliveries := 0
	env.watch.args.Deliver = func(*AgentThreadMessage, *AgentNotification) error {
		deliveries++
		return nil
	}
	read := testAgentsPersonNativeMessage()
	env.medium.failNextSync(path)
	if waiting, err := env.watch.takeMessage(seen, read, AgentNameMe, false); waiting || !errors.Is(err, errMediumFault) || deliveries != 0 {
		t.Fatalf("an unconfirmed baseline admitted work: %t, %v, %d deliveries", waiting, err, deliveries)
	}
	if waiting, err := env.watch.takeMessage(seen, read, AgentNameMe, false); waiting || err != nil || deliveries != 1 {
		t.Fatalf("confirming the baseline did not deliver the new message: %t, %v, %d deliveries", waiting, err, deliveries)
	}
	env.medium.failNextSync(path)
	if err := env.watch.finishBaseline(seen); err != nil {
		t.Fatal(err)
	}
	if err := env.medium.SyncDirectory(path); !errors.Is(err, errMediumFault) {
		t.Fatalf("a stable baseline should keep its prior confirmation: %v", err)
	}
}

// A baseline file whose payload is not the baseline's is refused, not taken as confirmed.
func TestAgentsPersonWatchRefusesWrongNativeBaselinePayload(t *testing.T) {
	env := newTestAgentsPersonNativeScope(t)
	seen := env.seen(nil)
	writer, err := seen.store.directory.Create(agentsPersonBaselineFile)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := io.WriteString(writer, "invalid"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := env.watch.finishBaseline(seen); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Fatalf("an unexpected baseline payload was accepted: %v", err)
	}
}

// The first watch observes no baseline, then the second finishes an empty baseline and closes before the push.
// The first watch must treat the push as new even though its initial baseline read was stale.
func TestAgentsPersonWatchDeliversPushAfterConcurrentBaseline(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	env.world.settings.WatchPassMinInterval = 0
	entered, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	var firstRead atomic.Bool
	store := env.reader.args.Store
	env.reader.args.Store = func() (SidecarStore, error) {
		current, err := store()
		if err != nil {
			return nil, err
		}
		return testAgentsPersonSeenStore{SidecarStore: current, afterMissingBaseline: func() {
			if firstRead.CompareAndSwap(false, true) {
				close(entered)
				<-release
			}
		}}, nil
	}
	received := make(chan string, 4)
	deliver := func(message *AgentThreadMessage, _ *AgentNotification) error {
		received <- message.IdHex
		return nil
	}
	first, firstPassed := env.beginDelivery(nil, deliver)
	select {
	case <-entered:
	case <-env.ctx.Done():
		t.Fatal("the first watch did not observe the missing baseline")
	}
	second, secondPassed := env.beginDelivery(nil, deliver)
	env.awaitDeliveryPass(secondPassed, nil)
	if baselined, err := testAgentsPersonBaselined(second); err != nil || !baselined {
		t.Fatalf("the second watch did not take the empty baseline: %t, %v", baselined, err)
	}
	second.Close()
	testAgentsPersonExpectMessages(t, received)
	message, err := env.reader.SendAsPerson(env.ctx, &AgentPersonSendArgs{To: "builder", Body: "after baseline"})
	if err != nil {
		t.Fatal(err)
	}
	resume()
	env.awaitDeliveryPass(firstPassed, nil)
	testAgentsPersonExpectMessages(t, received, message.Id)
	first.Poke()
	env.awaitDeliveryPass(firstPassed, nil)
	testAgentsPersonExpectMessages(t, received)
}

// Keep a pre-baseline message between its silent admission and its seen write. A pass that sees an empty inbox
// cannot publish the shared baseline across that gap.
func TestAgentsPersonWatchBaselineWaitsForSilentSeenWrite(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	env.world.settings.WatchPassMinInterval = 0
	silent := &AgentPersonWatch{client: env.reader, ctx: env.ctx}
	place, err := env.reader.placeWithRepo()
	if err != nil {
		t.Fatal(err)
	}
	seen, err := silent.personSeen(place)
	if err != nil {
		t.Fatal(err)
	}
	baselined, err := agentsPersonBaselineExists(seen.store.directory)
	if err != nil || baselined {
		t.Fatalf("the inbox should start without a baseline: %t, %v", baselined, err)
	}
	key := agentsPersonMessageKey{owner: seen.owner, thread: AgentThreadId{1}, message: AgentMessageId{1}}
	claim, waiting, err := silent.claimMessage(&seen.store, key)
	if err != nil || waiting || claim == nil {
		t.Fatalf("the silent claim was refused: %+v, %t, %v", claim, waiting, err)
	}
	released := false
	defer func() {
		if !released {
			silent.releaseMessage(key, claim, false, false)
		}
	}()
	if baselined, waiting, err := silent.baselineForMessage(key, claim); err != nil || baselined || waiting {
		t.Fatalf("the message should precede the baseline: %t, %t, %v", baselined, waiting, err)
	}
	publisher, passed := env.beginDelivery(nil, nil)
	env.awaitDeliveryPass(passed, nil)
	if baselined, err := testAgentsPersonBaselined(publisher); err != nil || baselined {
		t.Fatalf("the baseline passed an unsettled silent write: %t, %v", baselined, err)
	}
	released = true
	if err := silent.releaseMessage(key, claim, false, true); err != nil {
		t.Fatal(err)
	}
	env.awaitDeliveryPass(passed, nil)
	if baselined, err := testAgentsPersonBaselined(publisher); err != nil || !baselined {
		t.Fatalf("the baseline did not publish after the write: %t, %v", baselined, err)
	}
}

type testAgentsPersonBaselineRepo struct {
	AgentsRepoAccess
	agentsRepoSubscriber
	listInbox func(context.Context) bool
}

func (self testAgentsPersonBaselineRepo) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	if args.Path == agentInboxDirectory && !self.listInbox(ctx) {
		return nil, ErrEvsPathAbsent
	}
	return self.AgentsRepoAccess.List(ctx, args)
}

// A publisher's empty listing cannot clear a silent marker that another watch classified but could not write.
// It retries that marker by identity after the original watch closes.
func TestAgentsPersonWatchBaselineRetriesFailedSilentMarker(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	env.world.settings.WatchPassMinInterval = 0
	historical, err := env.reader.SendAsPerson(env.ctx, &AgentPersonSendArgs{To: "builder", Body: "before baseline"})
	if err != nil {
		t.Fatal(err)
	}
	repoId, err := env.reader.AgentRepo(env.ctx, "builder")
	if err != nil {
		t.Fatal(err)
	}
	threadId, err := ParseAgentThreadId(historical.Thread)
	if err != nil {
		t.Fatal(err)
	}
	messageId, err := ParseAgentMessageId(historical.Id)
	if err != nil {
		t.Fatal(err)
	}

	entered, release := make(chan struct{}), make(chan struct{})
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	var firstList, hideHistory atomic.Bool
	repo := env.reader.args.Repo
	env.reader.args.Repo = func(id Id) AgentsRepoAccess {
		access := repo(id)
		if id != repoId {
			return access
		}
		return testAgentsPersonBaselineRepo{
			AgentsRepoAccess: access, agentsRepoSubscriber: access.(agentsRepoSubscriber),
			listInbox: func(ctx context.Context) bool {
				if firstList.CompareAndSwap(false, true) {
					close(entered)
					select {
					case <-release:
					case <-ctx.Done():
					}
					return false
				}
				return !hideHistory.Load()
			},
		}
	}

	commitFailed := errors.New("silent marker commit failed")
	var allowCommit atomic.Bool
	var attempts atomic.Int32
	store := env.reader.args.Store
	env.reader.args.Store = func() (SidecarStore, error) {
		current, err := store()
		if err != nil {
			return nil, err
		}
		return testAgentsPersonSeenStore{SidecarStore: current, name: historical.Thread + ".json", refuse: func() error {
			attempts.Add(1)
			if !allowCommit.Load() {
				return commitFailed
			}
			return nil
		}}, nil
	}

	received := make(chan string, 4)
	deliver := func(message *AgentThreadMessage, _ *AgentNotification) error {
		received <- message.IdHex
		return nil
	}
	publisher, publishing := env.beginDelivery(nil, deliver)
	select {
	case <-entered:
	case <-env.ctx.Done():
		t.Fatal("the publisher did not read its empty inbox")
	}
	original, originalPass := env.beginDelivery(nil, deliver)
	env.awaitDeliveryPass(originalPass, commitFailed)
	original.Close()
	hideHistory.Store(true)
	resume()
	env.awaitDeliveryPass(publishing, commitFailed)
	if baselined, err := testAgentsPersonBaselined(publisher); err != nil || baselined {
		t.Fatalf("the baseline passed a failed silent marker: %t, %v", baselined, err)
	}
	testAgentsPersonExpectMessages(t, received)

	clock := env.world.timers
	if err := clock.AwaitTimers(env.ctx, 1); err != nil {
		t.Fatal(err)
	}
	clock.Advance(env.world.settings.WatchRetryWait - time.Nanosecond)
	if got := attempts.Load(); got != 2 {
		t.Fatalf("the publisher retried before its backoff elapsed: %d attempts", got)
	}
	allowCommit.Store(true)
	clock.Advance(time.Nanosecond)
	env.awaitDeliveryPass(publishing, nil)
	if got := attempts.Load(); got != 3 {
		t.Fatalf("the absent historical message should have had one successful retry, got %d attempts", got)
	}
	seen := &agentsStoreTaken{client: env.reader}
	if taken, err := seen.Taken(agentsPersonSeenName, threadId, messageId); err != nil || !taken {
		t.Fatalf("the omitted historical marker was not committed: %t, %v", taken, err)
	}
	if baselined, err := testAgentsPersonBaselined(publisher); err != nil || !baselined {
		t.Fatalf("the baseline did not finish after the retry: %t, %v", baselined, err)
	}
	hideHistory.Store(false)
	publisher.Poke()
	env.awaitDeliveryPass(publishing, nil)
	testAgentsPersonExpectMessages(t, received)

	fresh, err := env.reader.SendAsPerson(env.ctx, &AgentPersonSendArgs{To: "builder", Body: "after baseline"})
	if err != nil {
		t.Fatal(err)
	}
	env.awaitDeliveryPass(publishing, nil)
	testAgentsPersonExpectMessages(t, received, fresh.Id)
}

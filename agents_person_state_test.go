//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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
	if err := clock.AwaitTimers(env.ctx, 1); err != nil {
		t.Fatal(err)
	}
	clock.Advance(15*time.Minute - retry)
	env.awaitChange(0)
	select {
	case err := <-env.passed:
		t.Fatalf("the status needed a second inbox pass, returned %v", err)
	default:
	}
}

func TestAgentsPersonWatchRefusedAdmissionKeepsInboxUnread(t *testing.T) {
	for _, test := range []struct {
		name      string
		baselined bool
	}{
		{"new inbox", false},
		{"existing inbox", true},
	} {
		t.Run(test.name, func(t *testing.T) {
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
		})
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
		t.Run(test.name, func(t *testing.T) {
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
		})
	}
}

type testAgentsPersonSeenStore struct {
	SidecarStore
	name                 string
	refuse               func() error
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
	return testAgentsPersonSeenWriter{SidecarStoreWriter: writer, refuse: self.refuse}, nil
}

type testAgentsPersonSeenWriter struct {
	SidecarStoreWriter
	refuse func() error
}

func (self testAgentsPersonSeenWriter) Commit() error {
	if err := self.refuse(); err != nil {
		return err
	}
	return self.SidecarStoreWriter.Commit()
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

// Even the same network path must not follow re-enrollment to a new keychain. That also applies to a writer
// which the old enrollment opened before its keychain closed.
func TestAgentsPersonSeenMarkerRefusesReplacementKeychain(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	store := storeOf(t, instance, testNetworkId, agentsStoreName)
	client := &AgentsClient{args: &AgentsClientArgs{Store: func() (SidecarStore, error) { return store, nil }}}
	prepared := &AgentPersonWatch{client: client, ctx: t.Context()}
	repoId := NewId()
	enrollment := instance.Networks()[0]
	evs := &EvsClient{args: &EvsClientArgs{
		NetworkId: testNetworkId,
		Store:     store,
		Identity: func() *SidecarIdentity {
			return &SidecarIdentity{
				NetworkId: testNetworkId, SidecarId: enrollment.SidecarId, ClientId: enrollment.ClientId, Generation: 1,
			}
		},
	}}
	place := &agentsPlace{
		sidecarId: enrollment.SidecarId, memberId: NewId(), agentsRepoId: repoId,
		agentsRepo: &EvsRepo{client: evs, repoId: repoId},
		authority:  &agentsStateAuthority{state: &ConfigState{networkId: testNetworkId}},
	}
	old, err := prepared.personSeen(place)
	if err != nil {
		t.Fatal(err)
	}
	thread, message := AgentThreadId{1}, AgentMessageId{2}
	writer, err := old.store.directory.Create(thread.String() + ".json")
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := io.WriteString(writer, `["`+message.String()+`"]`); err != nil {
		t.Fatal(err)
	}

	if err := instance.forgetNetwork(testNetworkId); err != nil {
		t.Fatal(err)
	}
	if _, err := instance.createKeychain(testNetworkId); err != nil {
		t.Fatal(err)
	}
	if seen, err := prepared.personSeen(place); !errors.Is(err, errAgentsPersonSeenOwnerChanged) || seen != nil {
		t.Fatalf("the empty keychain looked like a verified enrollment: %v", err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	enrollment = instance.Networks()[0]
	place.sidecarId = enrollment.SidecarId
	fresh, err := prepared.personSeen(place)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.owner.keychain == old.owner.keychain {
		t.Fatal("the replacement retained the old keychain")
	}
	if err := writer.Commit(); !errors.Is(err, ErrSidecarStoreLocked) {
		t.Fatalf("the writer from the previous keychain committed with %v", err)
	}
	if writer, err := old.store.directory.Create(agentsPersonBaselineFile); !errors.Is(err, ErrSidecarStoreLocked) || writer != nil {
		t.Fatalf("the previous keychain admitted a new writer: %v", err)
	}
	record := &fresh.store
	if taken, err := record.Taken(agentsPersonSeenName, thread, message); err != nil || taken {
		t.Fatalf("the old marker reached the replacement keychain: %t, %v", taken, err)
	}
	if err := record.Take(agentsPersonSeenName, thread, message); err != nil {
		t.Fatal(err)
	}
	if taken, err := record.Taken(agentsPersonSeenName, thread, message); err != nil || !taken {
		t.Fatalf("the current keychain did not record its marker: %t, %v", taken, err)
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

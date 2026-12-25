//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type testDaemonAgentsSnapshotRepo struct {
	AgentsRepoAccess
	blockFresh func(context.Context) error
}

func (self testDaemonAgentsSnapshotRepo) List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error) {
	if args.Fresh {
		if err := self.blockFresh(ctx); err != nil {
			return nil, err
		}
	}
	return self.AgentsRepoAccess.List(ctx, args)
}

func testDaemonAgentsBlockSnapshot(env *testAgentsPersonStateEnv) (<-chan struct{}, <-chan error) {
	entered := make(chan struct{})
	ended := make(chan error, 1)
	started := sync.OnceFunc(func() { close(entered) })
	var finished sync.Once
	repo := env.reader.args.Repo
	agentsRepoId := env.world.agentsRepo().repoId
	env.reader.args.Repo = func(repoId Id) AgentsRepoAccess {
		access := repo(repoId)
		if repoId != agentsRepoId {
			return access
		}
		return testDaemonAgentsSnapshotRepo{AgentsRepoAccess: access, blockFresh: func(ctx context.Context) error {
			started()
			var err error
			select {
			case <-ctx.Done():
				err = ctx.Err()
			case <-env.ctx.Done():
				err = env.ctx.Err()
			}
			finished.Do(func() { ended <- err })
			return err
		}}
	}
	return entered, ended
}

func testDaemonAgentsBeginBlockedWatch(t *testing.T, hub *daemonAgentsHub, env *testAgentsPersonStateEnv) (func(), <-chan error, <-chan error) {
	t.Helper()
	entered, ended := testDaemonAgentsBlockSnapshot(env)
	sessionDone := make(chan struct{})
	disconnect := sync.OnceFunc(func() { close(sessionDone) })
	t.Cleanup(disconnect)
	result := make(chan error, 1)
	go func() {
		_, err := hub.wait(env.ctx, env.reader, sessionDone, "", false)
		result <- err
	}()
	select {
	case <-entered:
	case <-env.ctx.Done():
		t.Fatal("the first watch did not enter its snapshot")
	}
	return disconnect, result, ended
}

func testDaemonAgentsAwaitCanceled(t *testing.T, ctx context.Context, result <-chan error) {
	t.Helper()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the disconnected watch returned %v", err)
		}
	case <-ctx.Done():
		t.Fatal("the disconnected watch stayed blocked")
	}
}

func TestDaemonAgentsWatchStartupDoesNotBlockAnotherNetwork(t *testing.T) {
	hub := newDaemonAgentsHub()
	slow, fast := newTestAgentsPersonStateEnv(t), newTestAgentsPersonStateEnv(t)
	disconnect, result, ended := testDaemonAgentsBeginBlockedWatch(t, hub, slow)
	type answer struct {
		reply *DaemonAgentsWatchReply
		err   error
	}
	other := make(chan answer, 1)
	go func() {
		reply, err := hub.wait(fast.ctx, fast.reader, nil, "", false)
		other <- answer{reply: reply, err: err}
	}()
	select {
	case got := <-other:
		if got.err != nil || got.reply == nil || got.reply.Cursor == "" {
			t.Fatalf("the other network's first poll returned %+v, %v", got.reply, got.err)
		}
	case <-fast.ctx.Done():
		t.Fatal("the other network could not start its watch")
	}
	t.Cleanup(func() {
		fast.world.timers.Advance(2 * max(fast.world.settings.DaemonWatchWait, fast.world.settings.WatchPassMinInterval))
	})
	select {
	case err := <-ended:
		t.Fatalf("the first snapshot ended before disconnect: %v", err)
	default:
	}
	disconnect()
	testDaemonAgentsAwaitCanceled(t, slow.ctx, result)
	testDaemonAgentsAwaitCanceled(t, slow.ctx, ended)
	hub.stateLock.Lock()
	_, held := hub.watches[slow.reader]
	hub.stateLock.Unlock()
	if held {
		t.Fatal("the disconnected network kept its starting watch")
	}
}

func TestDaemonAgentsWatchStartupWaitsForLastCaller(t *testing.T) {
	hub := newDaemonAgentsHub()
	env := newTestAgentsPersonStateEnv(t)
	disconnect, result, ended := testDaemonAgentsBeginBlockedWatch(t, hub, env)
	poll := &daemonAgentsWatchPoll{ctx: env.ctx}
	other := hub.watchOf(env.reader, poll)
	leave := sync.OnceFunc(func() { hub.leave(other, poll) })
	t.Cleanup(leave)
	disconnect()
	testDaemonAgentsAwaitCanceled(t, env.ctx, result)
	select {
	case err := <-ended:
		t.Fatalf("the shared startup ended while held: %v", err)
	default:
	}
	leave()
	testDaemonAgentsAwaitCanceled(t, env.ctx, ended)
}

func TestDaemonAgentsWatchStartupRefusesDisconnectedPoll(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	baseline := env.start()
	env.awaitPass(2)
	baseline.Close()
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
	entered, release := make(chan struct{}), make(chan struct{})
	enter := sync.OnceFunc(func() { close(entered) })
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	repo := env.reader.args.Repo
	repoId := env.world.agentsRepo().repoId
	env.reader.args.Repo = func(id Id) AgentsRepoAccess {
		access := repo(id)
		if id != repoId {
			return access
		}
		return testDaemonAgentsSnapshotRepo{AgentsRepoAccess: access, blockFresh: func(ctx context.Context) error {
			enter()
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}}
	}
	hub := newDaemonAgentsHub()
	sessionDone := make(chan struct{})
	poll := &daemonAgentsWatchPoll{ctx: env.ctx, sessionDone: sessionDone}
	pending := hub.watchOf(env.reader, poll)
	select {
	case <-entered:
	case <-env.ctx.Done():
		t.Fatal("the daemon did not prepare its watch")
	}
	// The session has ended while its departing request still holds the slot.
	close(sessionDone)
	resume()
	select {
	case <-pending.ready:
	case <-env.ctx.Done():
		t.Fatal("the disconnected startup did not join")
	}
	if !errors.Is(pending.startErr, context.Canceled) || pending.watch != nil {
		t.Fatalf("the disconnected startup published %+v, %v", pending.watch, pending.startErr)
	}
	seen := &agentsStoreTaken{client: env.reader}
	if got, err := seen.Taken(agentsPersonSeenName, threadId, messageId); err != nil || got {
		t.Fatalf("the disconnected daemon startup consumed the unread message: %t, %v", got, err)
	}
}

// The daemon restarts while an app keeps the cursor of the watch that ended, or of one an older daemon counted from
// zero: its next poll answers a gap, so the app reads its views again, and hides nothing that the new watch told, as
// the messages that came while no daemon ran. From there on the cursor is the new watch's own.
func TestDaemonAgentsWatchTellsAllPastAnEarlierWatch(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	begin := func() (*daemonAgentsHub, *daemonAgentsHubWatch) {
		watch := newDaemonAgentsHubWatch(env.reader)
		close(watch.ready)
		hub := newDaemonAgentsHub()
		hub.watches[env.reader] = watch
		return hub, watch
	}
	poll := func(hub *daemonAgentsHub, cursor string) *DaemonAgentsWatchReply {
		t.Helper()
		reply, err := hub.wait(env.ctx, env.reader, nil, cursor, true)
		if err != nil {
			t.Fatalf("a poll from cursor %s: %v", cursor, err)
		}
		return reply
	}
	tell := func(watch *daemonAgentsHubWatch, subjects ...string) {
		for _, subject := range subjects {
			watch.told(&AgentThreadMessage{Trust: AgentMessageTrustPerson, Subject: subject}, nil)
		}
	}

	earlierHub, earlier := begin()
	first := poll(earlierHub, "")
	tell(earlier, "one", "two", "three")
	before := poll(earlierHub, first.Cursor)
	if len(first.Messages) != 0 || len(before.Messages) != 3 || before.Gap || before.Changed {
		t.Fatalf("the earlier watch: %+v, then %+v", first, before)
	}

	for _, cursor := range []string{before.Cursor, "3", "0"} {
		env.world.timers.Advance(time.Second)
		hub, watch := begin()
		tell(watch, "four", "five")
		reply := poll(hub, cursor)
		if len(reply.Messages) != 2 || reply.Messages[0].Message.Subject != "four" || !reply.Gap || !reply.Changed {
			t.Errorf("the first poll after the restart, from cursor %s: %+v", cursor, reply)
			continue
		}
		tell(watch, "six")
		if reply = poll(hub, reply.Cursor); len(reply.Messages) != 1 || reply.Messages[0].Message.Subject != "six" || reply.Gap || reply.Changed {
			t.Errorf("the next poll, once from cursor %s: %+v", cursor, reply)
		}
	}
}

// A gap says that messages past the cursor are held no longer, and nothing else: a change of the view before a message
// takes a number too, and loses none.
func TestDaemonAgentsWatchGapIsOfMessagesAlone(t *testing.T) {
	env := newTestAgentsPersonStateEnv(t)
	env.world.settings.DaemonWatchMessageCount = 2
	watch := newDaemonAgentsHubWatch(env.reader)
	cursor := watch.seq
	watch.changed()
	for count, gap := range []bool{false, false, true} {
		watch.told(&AgentThreadMessage{Trust: AgentMessageTrustPerson, Subject: "one more"}, nil)
		reply, _ := watch.answer(cursor, true)
		if reply.Gap != gap || !reply.Changed || len(reply.Messages) != min(count+1, 2) {
			t.Errorf("after a change and %d messages, two of them held: %+v", count+1, reply)
		}
	}
	// a caller that read the first message misses none of the two held
	if reply, _ := watch.answer(cursor+2, true); reply.Gap || reply.Changed || len(reply.Messages) != 2 {
		t.Errorf("past the message held no longer: %+v", reply)
	}
}

//go:build !ios_extension && !sidecar_http

// Threads (§20.7, R2-05, R-SKILL-9): a thread opened in the recipient's repo and answered any number of times in the
// same directory; two of a member's devices answering as me without seeing each other land two files under their own
// ids, every reader ordering them alike in both landing orders; a retry after a lost answer writes no second file, and
// the outbox lands a message composed before a crash once; a file's first version is the message, later ones alarmed;
// a path another message holds gives up the id, alarmed.

package sidecar

import (
	"context"
	"errors"
	"math"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// The laptop's agent fix, its agent orchestrator, and the person's me on the laptop and the phone.
type testAgentThreadEnv struct {
	world  *testAgentCardsWorld
	laptop *AgentsClient
	phone  *AgentsClient
	me     *AgentMeRegistration
	fix    *AgentRegistration
	boss   *AgentRegistration
}

func newTestAgentThreadEnv(t *testing.T) *testAgentThreadEnv {
	t.Helper()
	world := newTestAgentCardsWorld(t)
	env := &testAgentThreadEnv{world: world, laptop: world.client(world.laptop), phone: world.client(world.phone)}
	var err error
	if env.me, err = env.laptop.RegisterMe(world.ctx, &AgentRegisterMeArgs{Harness: "ur 1.0"}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.phone.RegisterMe(world.ctx, &AgentRegisterMeArgs{Harness: "ur 1.0"}); err != nil {
		t.Fatal(err)
	}
	if env.fix, err = env.laptop.Register(world.ctx, &AgentRegisterArgs{Name: "fix", Harness: "ur 1.0", Model: "local-gemma"}); err != nil {
		t.Fatal(err)
	}
	if env.boss, err = env.laptop.Register(world.ctx, &AgentRegisterArgs{Name: "orchestrator", Harness: "ur 1.0", Model: "local-gemma"}); err != nil {
		t.Fatal(err)
	}
	return env
}

// The files a thread's directory holds in repoId.
func (self *testAgentThreadEnv) fileCount(repoId Id, thread AgentThreadId) int {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	count := 0
	for path := range self.world.repo(repoId).paths {
		if parsed, _, ok := ParseAgentMessagePath(path); ok && parsed == thread {
			count += 1
		}
	}
	return count
}

func TestSendOpensAndRepliesInOneThread(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	sent, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Subject: "tests", Body: "run them",
		RunId: testConfigId("boss run"), ToolCallId: "call_1"})
	if err != nil {
		t.Fatal(err)
	}
	if sent.RepoId != env.fix.InboxRepoId || sent.Message.Seq != 1 || sent.Message.Kind != AgentMessageKindMessage ||
		sent.Message.To.Name != "fix" || sent.Message.To.RepoId != env.fix.InboxRepoId {
		t.Fatalf("the opening message: %+v in %s", sent.Message, sent.RepoId)
	}
	for i := 0; i < 3; i += 1 {
		from, to := AgentName("fix"), AgentName("orchestrator")
		if i%2 == 1 {
			from, to = to, from
		}
		reply, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: from, To: to, Thread: sent.Message.Thread, ThreadRepoId: sent.RepoId, Body: "again"})
		if err != nil {
			t.Fatal(err)
		}
		if reply.RepoId != sent.RepoId || reply.Message.Seq != uint64(i+2) || reply.Message.Kind != AgentMessageKindReply {
			t.Fatalf("reply %d: %+v in %s", i, reply.Message, reply.RepoId)
		}
	}
	closed, err := env.laptop.Close(world.ctx, &AgentCloseArgs{From: "fix", To: "orchestrator", Thread: sent.Message.Thread, RepoId: sent.RepoId})
	if err != nil {
		t.Fatal(err)
	}
	thread, err := env.phone.Thread(world.ctx, sent.RepoId, sent.Message.Thread)
	if err != nil {
		t.Fatal(err)
	}
	if len(thread.Messages) != 5 || !thread.Closed || thread.HighestSeq != 5 || closed.Message.Seq != 5 {
		t.Fatalf("the thread: %d messages, closed %t, highest %d", len(thread.Messages), thread.Closed, thread.HighestSeq)
	}
	for i, message := range thread.Messages {
		if message.Message.Seq != uint64(i+1) || !message.Trust.Trusted() || !message.Trust.FromVerified {
			t.Errorf("message %d: seq %d, %+v", i, message.Message.Seq, message.Trust)
		}
	}
	// a broadcast opens a thread to every agent in the agents repo
	all, err := env.laptop.Broadcast(world.ctx, &AgentSendArgs{From: "orchestrator", Subject: "status", Body: "report"})
	if err != nil {
		t.Fatal(err)
	}
	if all.RepoId != env.fix.AgentsRepoId || !all.Message.ToAll() {
		t.Fatalf("the broadcast: %+v in %s", all.Message, all.RepoId)
	}
	if _, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "nobody", Body: "x"}); !errors.Is(err, ErrAgentCardAbsent) {
		t.Fatalf("a send to no card: %v", err)
	}
	if _, err := env.phone.Send(world.ctx, &AgentSendArgs{From: "fix", To: "orchestrator", Body: "x"}); !errors.Is(err, ErrAgentsNotWriter) {
		t.Fatalf("a send from another sidecar's agent: %v", err)
	}
}

func TestTwoDevicesReplyAsMeDisconnected(t *testing.T) {
	for _, laptopFirst := range []bool{true, false} {
		env := newTestAgentThreadEnv(t)
		world := env.world
		report, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "fix", To: "me", Subject: "done", Body: "the limiter passes"})
		if err != nil {
			t.Fatal(err)
		}
		first, second := env.laptop, env.phone
		if !laptopFirst {
			first, second = second, first
		}
		reply := func(client *AgentsClient) *AgentSendResult {
			result, err := client.Send(world.ctx, &AgentSendArgs{Person: true, To: "fix", Thread: report.Message.Thread,
				ThreadRepoId: report.RepoId, Body: "thanks"})
			if err != nil {
				t.Fatal(err)
			}
			return result
		}
		// the second device writes while the first's write is in flight: neither saw the other's reply
		var late *AgentSendResult
		func() {
			world.stateLock.Lock()
			defer world.stateLock.Unlock()
			world.beforeWrite = func() { late = reply(second) }
		}()
		early := reply(first)
		if early.Message.Seq != 2 || late.Message.Seq != 2 || early.Message.Id == late.Message.Id {
			t.Fatalf("two replies as me: seqs %d %d, ids %s %s", early.Message.Seq, late.Message.Seq, early.Message.Id, late.Message.Id)
		}
		if count := env.fileCount(report.RepoId, report.Message.Thread); count != 3 {
			t.Fatalf("%d files in the thread", count)
		}
		// every reader shows one order: by seq, equal seqs by id
		orders := [][]AgentMessageId{}
		for _, reader := range []*AgentsClient{env.laptop, env.phone} {
			thread, err := reader.Thread(world.ctx, report.RepoId, report.Message.Thread)
			if err != nil {
				t.Fatal(err)
			}
			order := []AgentMessageId{}
			for _, message := range thread.Messages {
				order = append(order, message.Message.Id)
				if message.Message.From.Person && message.Trust.Class != AgentMessageTrustPerson {
					t.Errorf("a person's reply reads %s", message.Trust.Class)
				}
			}
			orders = append(orders, order)
		}
		if len(orders[0]) != 3 || orders[0][1] != orders[1][1] || orders[0][2] != orders[1][2] {
			t.Fatalf("two readers' orders: %v and %v", orders[0], orders[1])
		}
		lower, higher := early.Message.Id, late.Message.Id
		if string(higher[:]) < string(lower[:]) {
			lower, higher = higher, lower
		}
		if orders[0][1] != lower || orders[0][2] != higher {
			t.Fatalf("equal seqs out of id order: %v", orders[0])
		}
	}
}

func TestRetryAfterLostReplyWritesNoSecondFile(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	// the write lands and its answer is lost: the retry reads the path, finds its own bytes and writes nothing
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.loseAnswers = 1
	}()
	sent, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "once", RunId: testConfigId("run"), ToolCallId: "call_1"})
	if err != nil {
		t.Fatal(err)
	}
	if !sent.Duplicate || env.fileCount(sent.RepoId, sent.Message.Thread) != 1 {
		t.Fatalf("a retry after a lost answer: duplicate %t, %d files", sent.Duplicate, env.fileCount(sent.RepoId, sent.Message.Thread))
	}
	world.stateLock.Lock()
	versions := len(world.repo(sent.RepoId).paths[sent.Path])
	world.stateLock.Unlock()
	if versions != 1 {
		t.Fatalf("%d versions of the message", versions)
	}
	// a message composed before a crash, kept in the outbox, lands once at the next flush, and the outbox empties
	composed := &AgentMessage{Id: AgentMessageIdForCall(testConfigId("run"), "call_2"), Thread: sent.Message.Thread, Seq: 2,
		From: sent.Message.From, To: &AgentAddress{MemberId: world.member, Name: "fix", RepoId: env.fix.InboxRepoId},
		Kind: AgentMessageKindReply, Body: "after the crash", Created: world.now()}
	data, err := EncodeAgentMessage(composed, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	agentId := env.boss.AgentId
	if err := env.laptop.outboxPut(sent.RepoId, composed, data, &agentId, false); err != nil {
		t.Fatal(err)
	}
	landed, err := env.laptop.FlushOutbox(world.ctx)
	if err != nil || len(landed) != 1 || landed[0].Id != composed.Id {
		t.Fatalf("the flush: %v, %v", landed, err)
	}
	if again, err := env.laptop.FlushOutbox(world.ctx); err != nil || len(again) != 0 {
		t.Fatalf("a second flush: %v, %v", again, err)
	}
	thread, err := env.phone.Thread(world.ctx, sent.RepoId, sent.Message.Thread)
	if err != nil || len(thread.Messages) != 2 || thread.Messages[1].Message.Body != "after the crash" {
		t.Fatalf("the thread after the flush: %+v, %v", thread, err)
	}
}

func TestFirstVersionIsTheMessage(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	sent, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "the first words"})
	if err != nil {
		t.Fatal(err)
	}
	rewritten := *sent.Message
	rewritten.Body = "the words changed after the message was sent"
	data, err := EncodeAgentMessage(&rewritten, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.repo(sent.RepoId).put(world.phone, sent.Path, data)
	}()
	thread, err := env.phone.Thread(world.ctx, sent.RepoId, sent.Message.Thread)
	if err != nil {
		t.Fatal(err)
	}
	if len(thread.Messages) != 1 || thread.Messages[0].Message.Body != "the first words" || len(thread.Messages[0].Rewritten) != 1 {
		t.Fatalf("the message past a rewrite: %+v", thread.Messages[0])
	}
	if world.alarmCount() != 1 {
		t.Fatalf("%d alarms for one rewrite", world.alarmCount())
	}
}

// A writer picks its message's seq, so a thread may hold the last number there is. It is still answered, and closed.
func TestThreadAtTheLastSeqIsAnswered(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	sent, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "run the tests"})
	if err != nil {
		t.Fatal(err)
	}
	id, err := NewAgentMessageId()
	if err != nil {
		t.Fatal(err)
	}
	last := &AgentMessage{Id: id, Thread: sent.Message.Thread, Seq: math.MaxUint64, From: AgentMessageFrom{MemberId: world.member, Person: true},
		To: sent.Message.To, Kind: AgentMessageKindReply, Body: "the last number", Created: world.now()}
	data, err := EncodeAgentMessage(last, world.settings)
	if err != nil {
		t.Fatal(err)
	}
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.repo(sent.RepoId).put(world.phone, last.Path(), data)
	}()
	if _, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "fix", To: "orchestrator", Thread: sent.Message.Thread,
		ThreadRepoId: sent.RepoId, Body: "all pass"}); err != nil {
		t.Fatalf("an answer past the last number: %v", err)
	}
	if _, err := env.laptop.Close(world.ctx, &AgentCloseArgs{From: "fix", To: "orchestrator", Thread: sent.Message.Thread, RepoId: sent.RepoId}); err != nil {
		t.Fatalf("a close past the last number: %v", err)
	}
	thread, err := env.phone.Thread(world.ctx, sent.RepoId, sent.Message.Thread)
	if err != nil || len(thread.Messages) != 4 || !thread.Closed {
		t.Fatalf("the thread: %+v, %v", thread, err)
	}
}

// A repo whose next history of a path fails, once.
type testAgentsUnansweredRepo struct {
	AgentsRepoAccess
	path string
	fail *atomic.Bool
}

// Fails once, while armed, for the one path.
func (self *testAgentsUnansweredRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if args.Path == self.path && self.fail.CompareAndSwap(true, false) {
		return nil, errors.New("evs did not answer")
	}
	return self.AgentsRepoAccess.History(ctx, args)
}

// A message whose sender's card evs did not answer for is no bad entry: the read fails with no alarm, and the next one
// takes the message as the member's own agent's.
func TestThreadWaitsForASendersUnreadCard(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	sent, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "run the tests"})
	if err != nil {
		t.Fatal(err)
	}
	fail := &atomic.Bool{}
	access := env.phone.args.Repo
	env.phone.args.Repo = func(repoId Id) AgentsRepoAccess {
		return &testAgentsUnansweredRepo{AgentsRepoAccess: access(repoId), path: AgentCardPath("orchestrator"), fail: fail}
	}
	fail.Store(true)
	if read, err := env.phone.Thread(world.ctx, sent.RepoId, sent.Message.Thread); err == nil {
		t.Fatalf("the thread was judged without its sender's card: %+v", read)
	}
	if fail.Load() || world.alarmCount() != 0 {
		t.Fatalf("the unread card, asked for %t, raised %+v", !fail.Load(), world.alarms)
	}
	read, err := env.phone.Thread(world.ctx, sent.RepoId, sent.Message.Thread)
	if err != nil || len(read.Messages) != 1 || read.Messages[0].Trust.Class != AgentMessageTrustMemberRun || !read.Messages[0].Trust.FromVerified {
		t.Fatalf("the thread once the card is read: %+v, %v", read, err)
	}
	if world.alarmCount() != 0 {
		t.Fatalf("an honest message raised %+v", world.alarms)
	}
}

// A repo whose history of a path fails while away says so.
type testAgentsRefusedRepo struct {
	AgentsRepoAccess
	path string
	away *atomic.Bool
}

// Fails for the one path while it is away.
func (self *testAgentsRefusedRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if args.Path == self.path && self.away.Load() {
		return nil, errors.New("evs did not answer")
	}
	return self.AgentsRepoAccess.History(ctx, args)
}

// Has client's store give everything but name's card while the switch it returns is on.
func refuseTestAgentCard(client *AgentsClient, name AgentName) *atomic.Bool {
	away := &atomic.Bool{}
	access := client.args.Repo
	client.args.Repo = func(repoId Id) AgentsRepoAccess {
		repo := access(repoId)
		if repo == nil {
			return nil
		}
		return &testAgentsRefusedRepo{AgentsRepoAccess: repo, path: AgentCardPath(name), away: away}
	}
	away.Store(true)
	return away
}

// A store that fails one card for good hides no message by it: once the card stayed unread for CardUnreadTimeout, its
// agent's message reads unverified, with its alarm, and the lists go on without the card. A failure long after another
// one, or in a read its caller gave up, starts no such wait, and a card read again confirms its messages again.
func TestCardUnreadForGoodHidesNoMessage(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	sent, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "run the tests"})
	if err != nil {
		t.Fatal(err)
	}
	away := refuseTestAgentCard(env.phone, "orchestrator")
	timeout := world.settings.CardUnreadTimeout
	unread := func(ctx context.Context, step string) {
		t.Helper()
		if read, err := env.phone.Thread(ctx, sent.RepoId, sent.Message.Thread); err == nil || errors.Is(err, ErrAgentCardWithheld) {
			t.Fatalf("%s: the thread was judged without its sender's card: %+v, %v", step, read, err)
		}
		if cards, err := env.phone.Cards(ctx, true); err == nil || errors.Is(err, ErrAgentCardWithheld) {
			t.Fatalf("%s: the cards were listed without one that was not read: %d, %v", step, len(cards), err)
		}
		if world.alarmCount() != 0 {
			t.Fatalf("%s raised %+v", step, world.alarms)
		}
	}
	gaveUp, giveUp := context.WithCancel(world.ctx)
	giveUp()
	unread(gaveUp, "a read given up")
	world.clock.Set(world.now().Add(timeout))
	unread(world.ctx, "the first failure")
	world.clock.Set(world.now().Add(2*timeout + world.settings.WatchRetryWait))
	unread(world.ctx, "a failure long after it")
	world.clock.Set(world.now().Add(timeout - time.Second))
	unread(world.ctx, "a failure just short of the wait")
	world.clock.Set(world.now().Add(time.Second))
	for range 2 {
		read, err := env.phone.Thread(world.ctx, sent.RepoId, sent.Message.Thread)
		if err != nil || len(read.Messages) != 1 || read.Messages[0].Message.Body != "run the tests" ||
			read.Messages[0].Trust.Class != AgentMessageTrustUntrusted || read.Messages[0].Trust.FromVerified {
			t.Fatalf("the thread whose sender's card stays unread: %+v, %v", read, err)
		}
		if shown := agentInboxMessageOf(read.Messages[0]); !read.Messages[0].Trust.SenderUnread || !shown.SenderUnread {
			t.Fatalf("the message does not say that its trust may change: %+v", shown)
		}
		cards, err := env.phone.Cards(world.ctx, true)
		if err != nil || len(cards) == 0 || slices.ContainsFunc(cards, func(card *AgentCardView) bool { return card.Name == "orchestrator" }) {
			t.Fatalf("the cards beside one that stays unread: %d, %v", len(cards), err)
		}
	}
	if world.alarmCount() != 1 || world.alarms[0].Reason != SidecarRecordAlarmBadEntry {
		t.Fatalf("the message nothing confirms raised %+v", world.alarms)
	}
	away.Store(false)
	if read, err := env.phone.Thread(world.ctx, sent.RepoId, sent.Message.Thread); err != nil || read.Messages[0].Trust.Class != AgentMessageTrustMemberRun ||
		read.Messages[0].Trust.SenderUnread {
		t.Fatalf("the thread once the card is read: %+v, %v", read, err)
	}
	away.Store(true)
	if read, err := env.phone.Thread(world.ctx, sent.RepoId, sent.Message.Thread); err == nil {
		t.Fatalf("a new failure did not start a new wait: %+v", read)
	}
}

func TestCreateOnlyCollisionAlarms(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	sent, err := env.laptop.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "mine", RunId: testConfigId("run"), ToolCallId: "call_1"})
	if err != nil {
		t.Fatal(err)
	}
	// the same run and call composing other words: the path holds another message, so the id is given up
	_, err = env.laptop.Send(world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "other words", RunId: testConfigId("run"),
		ToolCallId: "call_1", Thread: sent.Message.Thread, ThreadRepoId: sent.RepoId})
	if !errors.Is(err, ErrAgentMessageIdTaken) {
		t.Fatalf("a collision: %v", err)
	}
	if env.fileCount(sent.RepoId, sent.Message.Thread) != 1 || world.alarmCount() != 1 || world.alarms[0].Reason != SidecarRecordAlarmIdReuse {
		t.Fatalf("after the collision: %d files, alarms %+v", env.fileCount(sent.RepoId, sent.Message.Thread), world.alarms)
	}
	if waiting, err := env.laptop.outboxList(); err != nil || len(waiting) != 0 {
		t.Fatalf("the outbox kept a message whose id is taken: %d, %v", len(waiting), err)
	}
}

// A message to an agent whose approval was used before is not sent again: the answer says so with the time, and names
// the thread and the message that went, never the ones this call composed and did not write.
func TestATaintedSendDoneBeforeSaysWhereAndWhen(t *testing.T) {
	thread, err := NewAgentThreadId()
	if err != nil {
		t.Fatal(err)
	}
	composed, err := NewAgentThreadId()
	if err != nil {
		t.Fatal(err)
	}
	id := AgentMessageIdForEffect([]byte("the first use"))
	tainted := &AgentTaintedSend{prepared: &agentPreparedSend{repoId: NewId(), message: &AgentMessage{
		Thread: composed, Seq: 1, Kind: AgentMessageKindMessage, To: &AgentAddress{Name: "fix"}}}}
	at := time.Date(2026, 12, 26, 15, 4, 5, 0, time.UTC)
	path := AgentMessagePath(thread, id)
	sent, err := tainted.Outcome(&SidecarOutcome{State: ApprovalOutcomeDone, EffectRef: []byte(path), RecordedTime: at})
	if err != nil || !sent.Duplicate || !sent.SentTime.Equal(at) || sent.Path != path || sent.Message.Thread != thread || sent.Message.Id != id {
		t.Fatalf("a message sent before: %+v, %v", sent, err)
	}
	if tainted.prepared.message.Thread != composed {
		t.Error("the composed message was changed")
	}
	result := agentSendToolResultOf(sent, nil)
	if want := "Not sent again: this same message to fix was already sent at 2026-12-26T15:04:05Z, in thread " + ToolIdTextOf(thread.String()) + "."; result.text() != want ||
		result.SentTime != "2026-12-26T15:04:05Z" {
		t.Errorf("the answer %q, %q", result.text(), result.SentTime)
	}
}

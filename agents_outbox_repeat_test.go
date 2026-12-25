//go:build !ios_extension && !sidecar_http && !js

// A resumed run's call made again while its message waits, once the outbox sent it and once it landed (§20.7's ids row,
// §24.7), and what the outbox keeps through a store's refusal and for how long.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// One call's message from orchestrator to fix.
func (self *testAgentThreadEnv) call(call string, body string) (*AgentSendResult, error) {
	return self.laptop.Send(self.world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: body, RunId: testConfigId("run"), ToolCallId: call})
}

// How many messages the laptop's outbox holds.
func (self *testAgentThreadEnv) waitingCount(t *testing.T) int {
	t.Helper()
	waiting, err := self.laptop.outboxList()
	if err != nil {
		t.Fatal(err)
	}
	return len(waiting)
}

// evs refuses the next write for good.
func (self *testAgentThreadEnv) refuse() *EvsError {
	refusal := &EvsError{Status: http.StatusForbidden, Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT}
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	self.world.nextWriteErrs = []error{refusal}
	return refusal
}

func TestOutboxKnowsACallMadeAgain(t *testing.T) {
	env := newTestAgentOutboxEnv(t)
	world := env.world
	env.away(1)
	if _, err := env.call("call_1", "run them"); !errors.Is(err, ErrAgentMessageWaits) {
		t.Fatal(err)
	}
	waiting, err := env.laptop.outboxList()
	if err != nil || len(waiting) != 1 {
		t.Fatalf("%d messages wait: %v", len(waiting), err)
	}
	first := waiting[0].message
	world.timers.Advance(world.settings.OutboxRetryWait)
	// the run resumes while the message waits still
	env.away(1)
	if _, err := env.call("call_1", "run them"); !errors.Is(err, ErrAgentMessageWaits) || env.waitingCount(t) != 1 {
		t.Fatalf("the call made again while its message waits: %v, %d wait", err, env.waitingCount(t))
	}
	if landed, err := env.laptop.FlushOutbox(world.ctx); err != nil || len(landed) != 1 || landed[0].Thread != first.Thread {
		t.Fatalf("the flush landed %d messages: %v", len(landed), err)
	}
	// and after the outbox sent it
	again, err := env.call("call_1", "run them")
	if err != nil || !again.Duplicate || again.Path != first.Path() {
		t.Fatalf("the call made again after its message went out: %+v, %v", again, err)
	}
	if standing := env.fixInbox(t); !slices.Equal(standing, []string{"run them"}) || world.alarmCount() != 0 {
		t.Fatalf("the inbox holds %q with %d alarms", standing, world.alarmCount())
	}
	// other words under a call id a model used before are another message
	if other, err := env.call("call_1", "and these"); err != nil || other.Duplicate || other.Message.Thread == first.Thread {
		t.Fatalf("other words under the same call: %+v, %v", other, err)
	}
	// what is kept of the message goes with the outbox's window
	world.timers.Advance(world.settings.OutboxWindow)
	if _, err := env.laptop.FlushOutbox(world.ctx); err != nil {
		t.Fatal(err)
	}
	if again, err := env.call("call_1", "run them"); err != nil || again.Duplicate {
		t.Fatalf("a call known past the window: %+v, %v", again, err)
	}
}

// A host that ends between a message's landing and its leaving the outbox, and one that ends right after, know the call.
func TestOutboxKnowsACallAfterARestart(t *testing.T) {
	env := newTestAgentOutboxEnv(t)
	world := env.world
	env.away(1)
	if _, err := env.call("call_1", "run them"); !errors.Is(err, ErrAgentMessageWaits) {
		t.Fatal(err)
	}
	if _, err := env.laptop.FlushOutbox(world.ctx); err != nil {
		t.Fatal(err)
	}
	env.laptop = world.client(world.laptop)
	again, err := env.call("call_1", "run them")
	if err != nil || !again.Duplicate || len(env.fixInbox(t)) != 1 {
		t.Fatalf("the call made again after a restart: %+v, %v", again, err)
	}
}

// A resumed run's reply made again behind itself in its thread is the one that landed, with no alarm; other words under
// the same id are not.
func TestReplyMadeAgainIsOne(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	sent, err := env.laptop.Send(env.world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: "run them"})
	if err != nil {
		t.Fatal(err)
	}
	reply := func(body string) (*AgentSendResult, error) {
		return env.laptop.Send(env.world.ctx, &AgentSendArgs{From: "fix", To: "orchestrator", Thread: sent.Message.Thread, ThreadRepoId: sent.RepoId,
			Body: body, RunId: testConfigId("fix run"), ToolCallId: "call_1"})
	}
	first, err := reply("they pass")
	if err != nil {
		t.Fatal(err)
	}
	again, err := reply("they pass")
	if err != nil || !again.Duplicate || again.Message.Seq != first.Message.Seq || env.fileCount(sent.RepoId, sent.Message.Thread) != 2 || env.world.alarmCount() != 0 {
		t.Fatalf("the reply made again: %+v, %v, %d alarms", again, err, env.world.alarmCount())
	}
	if _, err := reply("they fail"); !errors.Is(err, ErrAgentMessageIdTaken) || env.world.alarmCount() != 1 {
		t.Fatalf("other words under its id: %v, %d alarms", err, env.world.alarmCount())
	}
}

// A store's no at the send keeps nothing: its sender hears it and decides. Once a sender was told that its message waits,
// a refusal drops it no more, since nobody would send it again: it goes out once the store takes it.
func TestOutboxKeepsAMessageItsSenderLeftToIt(t *testing.T) {
	env := newTestAgentOutboxEnv(t)
	world := env.world
	refusal := env.refuse()
	if _, err := env.call("call_1", "one"); !errors.Is(err, refusal) || errors.Is(err, ErrAgentMessageWaits) || env.waitingCount(t) != 0 {
		t.Fatalf("a refused send: %v, %d wait", err, env.waitingCount(t))
	}
	env.away(1)
	if _, err := env.call("call_2", "two"); !errors.Is(err, ErrAgentMessageWaits) {
		t.Fatal(err)
	}
	refusal = env.refuse()
	if landed, err := env.laptop.FlushOutbox(world.ctx); !errors.Is(err, refusal) || len(landed) != 0 || env.waitingCount(t) != 1 {
		t.Fatalf("a flush that is refused: %d landed, %d wait, %v", len(landed), env.waitingCount(t), err)
	}
	refusal = env.refuse()
	if _, err := env.call("call_2", "two"); !errors.Is(err, refusal) || !errors.Is(err, ErrAgentMessageWaits) || env.waitingCount(t) != 1 {
		t.Fatalf("the call made again and refused: %v, %d wait", err, env.waitingCount(t))
	}
	if landed, err := env.laptop.FlushOutbox(world.ctx); err != nil || len(landed) != 1 || !slices.Equal(env.fixInbox(t), []string{"two"}) {
		t.Fatalf("the store takes it: %d landed, %v", len(landed), err)
	}
}

// Across members the recipient has the message once it is deposited, so a store that then refuses the sender's own copy
// refuses no send: told so, the sender would send it twice.
func TestDepositedMessageIsNotRefused(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	refusal := &EvsError{Status: http.StatusPaymentRequired}
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.nextWriteErrs = []error{refusal}
	}()
	send := func() (*AgentSendResult, error) {
		return env.a.Send(world.ctx, &AgentSendArgs{From: "alice", ToAddress: env.bobAddress(), Subject: "review", Body: "look at the diff",
			RunId: testConfigId("alice run"), ToolCallId: "call_1"})
	}
	if _, err := send(); !errors.Is(err, refusal) || !errors.Is(err, ErrAgentMessageWaits) || world.standingDeposits(env.bob.InboxRepoId) != 1 {
		t.Fatalf("a send whose copy is refused: %v, %d deposits", err, world.standingDeposits(env.bob.InboxRepoId))
	}
	// the call made again deposits nothing more and writes the copy
	if _, err := send(); err != nil || world.standingDeposits(env.bob.InboxRepoId) != 1 {
		t.Fatalf("the call made again: %v, %d deposits", err, world.standingDeposits(env.bob.InboxRepoId))
	}
	if waiting, err := env.a.outboxList(); err != nil || len(waiting) != 0 {
		t.Fatalf("%d messages wait: %v", len(waiting), err)
	}
}

// What waited for the outbox's window is dropped, and the rest goes out the oldest first.
func TestOutboxSendsTheOldestFirstWithinItsWindow(t *testing.T) {
	env := newTestAgentOutboxEnv(t)
	world := env.world
	bodies := []string{"zero", "one", "two", "three", "four", "five"}
	for i, body := range bodies {
		env.away(1)
		if _, err := env.call("call_"+body, body); !errors.Is(err, ErrAgentMessageWaits) {
			t.Fatal(err)
		}
		if i == 0 {
			world.timers.Advance(world.settings.OutboxWindow - world.settings.OutboxRetryMaxWait)
		} else {
			world.timers.Advance(world.settings.OutboxRetryWait)
		}
	}
	world.timers.Advance(world.settings.OutboxRetryMaxWait)
	landed, err := env.laptop.FlushOutbox(world.ctx)
	if err != nil {
		t.Fatal(err)
	}
	sent := []string{}
	for _, message := range landed {
		sent = append(sent, message.Body)
	}
	if !slices.Equal(sent, bodies[1:]) || env.waitingCount(t) != 0 || len(env.fixInbox(t)) != len(sent) {
		t.Fatalf("the flush landed %q, %d wait", sent, env.waitingCount(t))
	}
}

// What waits goes out as soon as another send lands, before its wait has ended.
func TestOutboxGoesWithTheNextSend(t *testing.T) {
	env := newTestAgentOutboxEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	defer cancel()
	env.away(1)
	if _, err := env.call("call_1", "one"); !errors.Is(err, ErrAgentMessageWaits) {
		t.Fatal(err)
	}
	env.away(1)
	written, stop := env.runOutbox(t, env.laptop)
	if err := env.world.timers.AwaitTimers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := env.call("call_2", "two"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case <-written:
		case <-ctx.Done():
			t.Fatal("the outbox waits on, though another message landed")
		}
	}
	stop()
	standing := env.fixInbox(t)
	slices.Sort(standing)
	if !slices.Equal(standing, []string{"one", "two"}) {
		t.Fatalf("the inbox holds %q", standing)
	}
}

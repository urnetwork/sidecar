//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"net/http"
	"testing"
	"testing/synctest"

	"github.com/urnetwork/sidecar/protocol"
)

// A laptop's agents whose clock a test moves and whose outbox sends by itself, as a running Sidecar's does.
type testAgentsOutboxEnv struct {
	*testAgentThreadEnv
	t *testing.T
}

func newTestAgentsOutboxEnv(t *testing.T) *testAgentsOutboxEnv {
	t.Helper()
	env := &testAgentsOutboxEnv{testAgentThreadEnv: newTestAgentThreadEnv(t), t: t}
	env.world.timers = newHarnessTestClock()
	env.laptop = env.world.client(env.world.laptop)
	return env
}

// The laptop's store takes no write, or takes them again.
func (self *testAgentsOutboxEnv) away(away bool) {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	self.world.writeRefused[self.world.laptop] = away
}

// One call's message to fix.
func (self *testAgentsOutboxEnv) send(call string, body string) (*AgentSendResult, error) {
	return self.laptop.Send(self.world.ctx, &AgentSendArgs{From: "orchestrator", To: "fix", Body: body, RunId: testConfigId("run"), ToolCallId: call})
}

// What waits, once every pass has ended.
func (self *testAgentsOutboxEnv) waiting() []*agentsOutboxMessage {
	self.t.Helper()
	synctest.Wait()
	waiting, err := self.laptop.outboxList()
	if err != nil {
		self.t.Fatal(err)
	}
	return waiting
}

// A message its store did not take waits and goes out by itself, once, after waits that double; its sender is told that
// it waits, and a resumed run that makes the call again sends no second one. Nothing is timed while nothing waits.
func TestAgentsOutboxSendsByItself(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := newTestAgentsOutboxEnv(t)
		env.laptop.startOutbox(t.Context())
		if waiting := env.waiting(); len(waiting) != 0 || env.world.timers.TimerCount() != 0 {
			t.Fatalf("with nothing sent %d messages wait and %d timers stand", len(waiting), env.world.timers.TimerCount())
		}
		env.away(true)
		if _, err := env.send("call_1", "run them"); !errors.Is(err, ErrAgentMessageWaiting) || !errors.Is(err, ErrEvsWriteInvalid) {
			t.Fatalf("a send its store did not take: %v", err)
		}
		waiting := env.waiting()
		if len(waiting) != 1 || env.world.timers.TimerCount() != 1 {
			t.Fatalf("%d messages wait on %d timers", len(waiting), env.world.timers.TimerCount())
		}
		message, repoId := waiting[0].message, waiting[0].repoId
		retry := env.world.settings.WatchRetryWait
		env.world.timers.Advance(retry)
		if len(env.waiting()) != 1 || env.world.timers.TimerCount() != 1 {
			t.Fatal("a pass that sent nothing times no other")
		}
		env.away(false)
		env.world.timers.Advance(retry)
		if len(env.waiting()) != 1 {
			t.Fatal("the second wait is no longer than the first")
		}
		env.world.timers.Advance(retry)
		if waiting := env.waiting(); len(waiting) != 0 || env.fileCount(repoId, message.Thread) != 1 || env.world.timers.TimerCount() != 0 {
			t.Fatalf("%d messages wait, the thread holds %d, %d timers stand", len(waiting), env.fileCount(repoId, message.Thread), env.world.timers.TimerCount())
		}
		again, err := env.send("call_1", "run them")
		if err != nil || !again.Duplicate || again.Message.Thread != message.Thread || again.Path != message.Path() ||
			env.fileCount(repoId, message.Thread) != 1 || env.world.alarmCount() != 0 {
			t.Fatalf("the call made again: %+v, %v, %d alarms", again, err, env.world.alarmCount())
		}
		// another message under a call id a model used before is its own
		if other, err := env.send("call_1", "and these"); err != nil || other.Duplicate || other.Message.Thread == message.Thread {
			t.Fatalf("other words under the same call: %+v, %v", other, err)
		}
		// what is remembered of the message goes with the outbox's window
		env.world.timers.Advance(env.world.settings.OutboxWindow)
		if _, err := env.laptop.FlushOutbox(env.world.ctx); err != nil {
			t.Fatal(err)
		}
		if again, err := env.send("call_1", "run them"); err != nil || again.Duplicate {
			t.Fatalf("a call remembered past the window: %+v, %v", again, err)
		}
	})
}

// What waits goes out as soon as another send lands, and after a restart; a closed client times nothing.
func TestAgentsOutboxGoesWithTheNextSend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := newTestAgentsOutboxEnv(t)
		env.away(true)
		// no outbox started, as in a process that never enrolled: the message is kept, and nobody is told that it goes
		if _, err := env.send("call_1", "one"); err == nil || errors.Is(err, ErrAgentMessageWaiting) {
			t.Fatalf("a send with no outbox at work: %v", err)
		}
		if len(env.waiting()) != 1 || env.world.timers.TimerCount() != 0 {
			t.Fatal("the message is not kept, or is timed")
		}
		env.away(false)
		env.laptop = env.world.client(env.world.laptop)
		env.laptop.startOutbox(t.Context())
		if len(env.waiting()) != 0 {
			t.Fatal("the restart sent nothing")
		}
		env.away(true)
		if _, err := env.send("call_2", "two"); !errors.Is(err, ErrAgentMessageWaiting) {
			t.Fatal(err)
		}
		env.away(false)
		if _, err := env.send("call_3", "three"); err != nil {
			t.Fatal(err)
		}
		if len(env.waiting()) != 0 || env.world.timers.TimerCount() != 0 {
			t.Fatal("a message waits on, though another landed")
		}
		env.away(true)
		if _, err := env.send("call_4", "four"); !errors.Is(err, ErrAgentMessageWaiting) {
			t.Fatal(err)
		}
		env.laptop.closeOutbox()
		if _, err := env.send("call_5", "five"); err == nil || errors.Is(err, ErrAgentMessageWaiting) || env.world.timers.TimerCount() != 0 {
			t.Fatalf("a closed client: %v, %d timers", err, env.world.timers.TimerCount())
		}
	})
}

// A store's own no leaves nothing waiting: the sender hears it and decides.
func TestAgentsOutboxKeepsNoRefusedMessage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := newTestAgentsOutboxEnv(t)
		env.laptop.startOutbox(t.Context())
		refusal := &EvsError{Status: http.StatusForbidden, Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT}
		func() {
			env.world.stateLock.Lock()
			defer env.world.stateLock.Unlock()
			env.world.nextWriteErrs = []error{refusal}
		}()
		if _, err := env.send("call_1", "one"); !errors.Is(err, refusal) || errors.Is(err, ErrAgentMessageWaiting) {
			t.Fatalf("a refused send: %v", err)
		}
		if len(env.waiting()) != 0 || env.world.timers.TimerCount() != 0 {
			t.Fatal("a refused message waits")
		}
	})
}

// An attached run's message is its host's to write again, never the outbox's, and nothing waits past the window.
func TestAgentsOutboxLeavesRunsAndDropsOldMessages(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		env := newTestAgentsOutboxEnv(t)
		sent, err := env.send("call_1", "one")
		if err != nil {
			t.Fatal(err)
		}
		words := "done"
		put := func(call string, kind AgentMessageKind, run *AgentAttachedRun) {
			t.Helper()
			message := &AgentMessage{Id: AgentMessageIdForCall(testConfigId("run"), call), Thread: sent.Message.Thread, Seq: 2, From: sent.Message.From,
				To: sent.Message.To, Kind: kind, Run: run, Created: env.world.now()}
			if run == nil {
				message.Body = "later"
			}
			data, err := EncodeAgentMessage(message, env.world.settings)
			if err != nil {
				t.Fatal(err)
			}
			if err := env.laptop.outboxPut(sent.RepoId, message, data, &env.boss.AgentId, false); err != nil {
				t.Fatal(err)
			}
		}
		put("call_2", AgentMessageKindRun, &AgentAttachedRun{Op: "result", Text: &words, StopReason: "done"})
		env.laptop.startOutbox(t.Context())
		if waiting := env.waiting(); len(waiting) != 1 || env.fileCount(sent.RepoId, sent.Message.Thread) != 1 || env.world.timers.TimerCount() != 0 {
			t.Fatalf("a run's message: %d wait, %d in the thread", len(waiting), env.fileCount(sent.RepoId, sent.Message.Thread))
		}
		put("call_3", AgentMessageKindReply, nil)
		env.world.timers.Advance(env.world.settings.OutboxWindow)
		env.laptop.startOutbox(t.Context())
		if waiting := env.waiting(); len(waiting) != 0 || env.fileCount(sent.RepoId, sent.Message.Thread) != 1 {
			t.Fatalf("past the window %d wait and the thread holds %d", len(waiting), env.fileCount(sent.RepoId, sent.Message.Thread))
		}
	})
}

// A resumed run's reply made again behind itself in its thread is the one that landed, with no alarm; other words under
// the same id are not.
func TestAgentsReplyMadeAgainIsOne(t *testing.T) {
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

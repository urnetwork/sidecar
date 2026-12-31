//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// What an app's own core does for its agents by itself, on a phone that is alone in its network and holds its storage:
// the app opens its replica and nothing else (agents_upkeep.go).

package cli

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A phone whose network stands, with the agents named, as the first start of the app leaves it.
func newTestAgentsPhone(t *testing.T, names ...string) (*testPhoneIsland, *sidecar.Sidecar) {
	t.Helper()
	return newTestAgentsPhoneWith(t, func(settings *sidecar.SidecarSettings) {}, names...)
}

// newTestAgentsPhone with the app's settings changed.
func newTestAgentsPhoneWith(t *testing.T, change func(settings *sidecar.SidecarSettings), names ...string) (*testPhoneIsland, *sidecar.Sidecar) {
	t.Helper()
	isStarting := true
	phone := newTestPhoneIsland(t, func(running *sidecar.Sidecar) error {
		if isStarting {
			startUrConfigFollower(running, sidecar.NewNoopLogger())
		}
		return nil
	}, change)
	running, err := phone.instance.AddSidecarIn(phone.networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := phone.passTime()
	_, err = running.ConfigFollower().WaitStanding(phone.ctx)
	stop()
	if err != nil {
		t.Fatalf("the first setup: %v", err)
	}
	isStarting = false
	running = phone.restarted()
	stop = phone.passTime()
	defer stop()
	client, err := running.AgentsClient()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if _, err := client.Register(phone.ctx, &sidecar.AgentRegisterArgs{Name: name}); err != nil {
			t.Fatalf("the agent %s: %v", name, err)
		}
	}
	return phone, running
}

// The app closed and started again, its replica open. Time passes meanwhile: the close ends what its record still sends
// and its store still purges by the clock.
func (self *testPhoneIsland) restarted() *sidecar.Sidecar {
	self.t.Helper()
	stop := self.passTime()
	err := self.instance.Restart()
	stop()
	if err != nil {
		self.t.Fatal(err)
	}
	running, _ := self.open()
	return running
}

// Lets time pass until done, which says what it still sees when not.
func (self *testPhoneIsland) await(what string, done func() (bool, string)) {
	self.t.Helper()
	stop := self.passTime()
	defer stop()
	for {
		ok, sees := done()
		if ok {
			return
		}
		if self.ctx.Err() != nil {
			self.t.Fatalf("%s: %v; %s", what, self.ctx.Err(), sees)
		}
		runtime.Gosched()
	}
}

// The texts name's inbox holds, in order, with how many versions each has beyond its first.
func (self *testPhoneIsland) inbox(running *sidecar.Sidecar, name sidecar.AgentName) (texts []string, rewritten int) {
	self.t.Helper()
	client, err := running.AgentsClient()
	if err != nil {
		self.t.Fatal(err)
	}
	repoId, err := client.AgentRepo(self.ctx, name)
	if err != nil {
		self.t.Fatal(err)
	}
	threads, err := client.Threads(self.ctx, repoId)
	if err != nil {
		self.t.Fatal(err)
	}
	for _, threadId := range threads {
		thread, err := client.Thread(self.ctx, repoId, threadId)
		if err != nil {
			self.t.Fatal(err)
		}
		for _, message := range thread.Messages {
			texts = append(texts, message.Message.Body)
			rewritten += len(message.Rewritten)
		}
	}
	return texts, rewritten
}

// A message whose write is cut off goes by itself, once: while the app stays open, and after it was closed before the
// next try.
func TestAMessageWhoseWriteWasCutOffIsSentByTheAppItself(t *testing.T) {
	phone, running := newTestAgentsPhone(t, "asker", "fix")
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })
	// a send of asker's whose write never begins, as when the connection is lost or the app is killed there. Where
	// isClosing, the app tries nothing more until it is closed
	cutOff := func(running *sidecar.Sidecar, body string, isClosing bool) {
		t.Helper()
		client, err := running.AgentsClient()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(phone.ctx)
		defer cancel()
		sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
			if name == "agents_thread.write.before" {
				cancel()
			}
			for isClosing && name == "agents_outbox.flush.before" && !running.Closed() && phone.ctx.Err() == nil {
				runtime.Gosched()
			}
		}})
		if !isClosing {
			defer sidecar.SetTestHooks(nil)
		}
		// the app may send it by itself from here on
		if _, err := client.Send(ctx, &sidecar.AgentSendArgs{From: "asker", To: "fix", Body: body}); !errors.Is(err, sidecar.ErrAgentMessageWaits) {
			t.Fatalf("the write that was cut off: %v", err)
		}
	}
	arrives := func(running *sidecar.Sidecar, count int) {
		t.Helper()
		phone.await("the message arrives", func() (bool, string) {
			texts, _ := phone.inbox(running, "fix")
			return len(texts) == count, ""
		})
	}

	cutOff(running, "the limiter fails on Mondays", false)
	arrives(running, 1)

	cutOff(running, "it fails on Tuesdays too", true)
	running = phone.restarted()
	sidecar.SetTestHooks(nil)
	arrives(running, 2)

	// a further start sends nothing again
	running = phone.restarted()
	stop := phone.passTime()
	defer stop()
	if texts, rewritten := phone.inbox(running, "fix"); len(texts) != 2 || rewritten != 0 {
		t.Fatalf("fix's inbox holds %q, %d written again", texts, rewritten)
	}
}

// The person ends an agent while nothing can be written: its key is gone at once, and the app takes the agent off the
// list by itself. A message the agent still had waiting is not sent.
func TestAnEndedAgentLeavesTheListAndSendsNothingMore(t *testing.T) {
	phone, running := newTestAgentsPhone(t, "asker", "fix")
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })
	client, err := running.AgentsClient()
	if err != nil {
		t.Fatal(err)
	}
	// the outbox sends nothing before the agent has ended
	hasEnded := make(chan struct{})
	release := sync.OnceFunc(func() { close(hasEnded) })
	t.Cleanup(release)
	// ends what is under way at the barrier named, as when the connection is lost there
	cutOffAt := func(barrier string) context.Context {
		ctx, cancel := context.WithCancel(phone.ctx)
		t.Cleanup(cancel)
		sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
			if name == barrier {
				cancel()
			}
			if name == "agents_outbox.flush.before" {
				<-hasEnded
			}
		}})
		return ctx
	}
	if _, err := client.Send(cutOffAt("agents_thread.write.before"), &sidecar.AgentSendArgs{From: "fix", To: "asker", Body: "too late"}); err == nil {
		t.Fatal("the message was sent before the agent ended")
	}
	end, err := running.EndAgent(cutOffAt("identity.agent_subkey.revoke.after"), "fix")
	if err != nil {
		t.Fatal(err)
	}
	sidecar.SetTestHooks(nil)
	release()
	if end.Name != "fix" || end.Retired {
		t.Fatalf("the end of an agent whose card could not be written: %+v", end)
	}
	if _, err := running.EndAgent(phone.ctx, "fix"); !errors.Is(err, sidecar.ErrAgentNotHere) {
		t.Fatalf("an agent ended twice: %v", err)
	}
	phone.await("the ended agent stays in the list", func() (bool, string) {
		view, err := client.Card(phone.ctx, "fix")
		if err != nil {
			return false, err.Error()
		}
		return view.Card.IsRetired(), "its card stands"
	})
	// longer than the outbox waits for its next try, at passTime's pace: a jump ends the phone's own check of its store under way, and
	// the store then takes no call until the next check, for longer than a call tries again
	for next := phone.net.Clock().Now().Add(sidecar.DefaultSkillSettings().OutboxRetryWait); phone.net.Clock().Now().Before(next); {
		testPassStep(phone.ctx, phone.net.Clock(), 100*time.Millisecond)
	}
	phone.await("the outbox still holds the ended agent's message", func() (bool, string) {
		sent, err := client.FlushOutbox(phone.ctx)
		if err != nil {
			return false, err.Error()
		}
		return len(sent) == 0, "it was sent"
	})
	phone.await("the other agent's card", func() (bool, string) {
		view, err := client.Card(phone.ctx, "asker")
		if err != nil {
			return false, err.Error()
		}
		if view.Card.IsRetired() {
			t.Fatal("another agent ended with it")
		}
		return true, ""
	})
	// time passes from here on: a call that the store asks to come again waits for that on this clock
	stop := phone.passTime()
	defer stop()
	if texts, _ := phone.inbox(running, "asker"); len(texts) != 0 {
		t.Fatalf("an ended agent's messages were sent: %q", texts)
	}
	if _, err := client.Send(phone.ctx, &sidecar.AgentSendArgs{From: "fix", To: "asker", Body: "still here"}); err == nil {
		t.Fatal("an ended agent sent a message")
	}
	// the name starts another agent, under another name for now. Its repo is asked for again until the store has read the
	// entry that makes it
	next, err := client.Register(phone.ctx, &sidecar.AgentRegisterArgs{Name: "fix"})
	if err != nil {
		t.Fatal(err)
	}
	if next.Name != "fix-2" {
		t.Fatalf("a new agent took the ended one's name: %s", next.Name)
	}
}

// An agent nobody heard from for a month leaves the list by itself, while the app stays open.
func TestASilentAgentLeavesTheListAfterAMonth(t *testing.T) {
	settings := sidecar.DefaultSkillSettings()
	if settings.RetireAfterIdle != 30*24*time.Hour || settings.RetireCheckInterval != 24*time.Hour {
		t.Fatalf("an agent leaves the list after %s, looked for each %s", settings.RetireAfterIdle, settings.RetireCheckInterval)
	}
	// a month's days as hours: every timer of the app runs through them, which takes minutes for the month itself
	settings.RetireAfterIdle /= 24
	settings.RetireCheckInterval /= 24
	phone, running := newTestAgentsPhoneWith(t, func(changed *sidecar.SidecarSettings) {
		changed.Skill.RetireAfterIdle, changed.Skill.RetireCheckInterval = settings.RetireAfterIdle, settings.RetireCheckInterval
	}, "fix")
	client, err := running.AgentsClient()
	if err != nil {
		t.Fatal(err)
	}
	registered := phone.net.Clock().Now()
	// whether the card, once it can be read, says so
	retired := func() bool {
		t.Helper()
		isRetired := false
		phone.await("the agent's card", func() (bool, string) {
			view, err := client.Card(phone.ctx, "fix")
			if err != nil {
				return false, err.Error()
			}
			isRetired = view.Card.IsRetired()
			return true, ""
		})
		return isRetired
	}
	days := func(until time.Time) {
		for phone.net.Clock().Now().Before(until) {
			testPassStep(phone.ctx, phone.net.Clock(), settings.RetireCheckInterval)
		}
	}
	days(registered.Add(settings.RetireAfterIdle - 2*settings.RetireCheckInterval))
	// a look at the cards that is over rests until the next, and has only just begun to
	phone.await("the daily look at the cards is over", func() (bool, string) {
		rested := phone.net.Clock().Now().Add(settings.RetireCheckInterval)
		return slices.ContainsFunc(phone.net.Clock().PendingTimers(), func(at time.Time) bool {
			return rested.Add(-settings.RetireCheckInterval/24).Before(at) && !rested.Before(at)
		}), "it goes on"
	})
	if retired() {
		t.Fatal("the agent left the list before a month of silence")
	}
	// a step ends the requests of the pass it meets, whose next one is a step later, so each leaves a pass its time
	for !retired() {
		phone.net.Clock().Advance(settings.RetireCheckInterval)
		stop := phone.passTime()
		select {
		case <-phone.ctx.Done():
			t.Fatal("the silent agent stays in the list")
		case <-time.After(time.Second):
		}
		stop()
	}
}

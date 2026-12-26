//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// What an app's own core does for its agents by itself, on a phone that is alone in its network and holds its storage:
// the app opens its replica and nothing else (agents_upkeep.go).

package cli

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A phone whose network stands, with the agents named, as the first start of the app leaves it.
func newTestAgentsPhone(t *testing.T, names ...string) (*testPhoneIsland, *sidecar.Sidecar) {
	t.Helper()
	isStarting := true
	phone := newTestPhoneIsland(t, func(running *sidecar.Sidecar) error {
		if isStarting {
			startUrConfigFollower(running, sidecar.NewNoopLogger())
		}
		return nil
	})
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

// The app closed and started again, its replica open.
func (self *testPhoneIsland) restarted() *sidecar.Sidecar {
	self.t.Helper()
	if err := self.instance.Restart(); err != nil {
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
		select {
		case <-self.ctx.Done():
			self.t.Fatalf("%s: %v; %s", what, self.ctx.Err(), sees)
		case <-time.After(20 * time.Millisecond):
		}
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
	// a send of asker's whose write never begins, as when the connection is lost or the app is killed there
	cutOff := func(running *sidecar.Sidecar, body string) {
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
		}})
		defer sidecar.SetTestHooks(nil)
		if _, err := client.Send(ctx, &sidecar.AgentSendArgs{From: "asker", To: "fix", Body: body}); err == nil {
			t.Fatal("the write that was cut off counted as sent")
		}
		if texts, _ := phone.inbox(running, "fix"); len(texts) != 0 && texts[len(texts)-1] == body {
			t.Fatal("the write was not cut off")
		}
	}
	arrives := func(running *sidecar.Sidecar, count int) {
		t.Helper()
		phone.await("the message arrives", func() (bool, string) {
			texts, _ := phone.inbox(running, "fix")
			return len(texts) == count, ""
		})
	}

	cutOff(running, "the limiter fails on Mondays")
	arrives(running, 1)

	cutOff(running, "it fails on Tuesdays too")
	running = phone.restarted()
	arrives(running, 2)

	// a further start sends nothing again
	running = phone.restarted()
	stop := phone.passTime()
	defer stop()
	if texts, rewritten := phone.inbox(running, "fix"); len(texts) != 2 || rewritten != 0 {
		t.Fatalf("fix's inbox holds %q, %d written again", texts, rewritten)
	}
}

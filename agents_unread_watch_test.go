//go:build !ios_extension && !sidecar_http

// The watches past a card its store will not give: the store says nothing as it gives the card again, so they look.

package sidecar

import "testing"

// Two agents beside the person's view, each with a message of the other in its repo, scout's card not given to reader.
func newTestAgentsUnreadCardEnv(t *testing.T) *testAgentsPersonStateEnv {
	t.Helper()
	env := newTestAgentsPersonStateEnv(t)
	env.world.settings.WatchPassMinInterval = 0
	if _, err := env.writer.Register(env.ctx, &AgentRegisterArgs{Name: "scout", Harness: "ur-harness 1.0", Model: "local-gemma"}); err != nil {
		t.Fatal(err)
	}
	return env
}

// Has the watch's clock pass WatchRetryWait and waits for the pass it makes then, timerCount timers standing before it.
func (self *testAgentsPersonStateEnv) passAgain(passed <-chan error, timerCount int) error {
	self.t.Helper()
	if err := self.world.timers.AwaitTimers(self.ctx, timerCount); err != nil {
		self.t.Fatalf("the watch reads no more: %v", err)
	}
	self.world.timers.Advance(self.world.settings.WatchRetryWait)
	select {
	case err := <-passed:
		return err
	case <-self.ctx.Done():
		self.t.Fatal("the watch made no pass")
		return nil
	}
}

// A card given again changes no repo. The person's view still hears it: the message in the repo that card names, which no
// pass found without it, and that the view changed, whose inbox then shows the card's agent verified again, where its
// message had come unverified, saying that this may change.
func TestPersonWatchLooksAgainForACardNotRead(t *testing.T) {
	env := newTestAgentsUnreadCardEnv(t)
	baseline := env.start()
	env.awaitPass(1)
	baseline.Close()
	fromScout, err := env.writer.Send(env.ctx, &AgentSendArgs{From: "scout", To: "builder", Body: "from scout"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.writer.Send(env.ctx, &AgentSendArgs{From: "builder", To: "scout", Body: "to scout"}); err != nil {
		t.Fatal(err)
	}
	away := refuseTestAgentCard(env.reader, "scout")
	told, passed := make(chan *AgentThreadMessage, 8), make(chan error, 8)
	watch, err := env.reader.WatchPerson(env.ctx, &AgentPersonWatchArgs{
		Deliver: func(message *AgentThreadMessage, _ *AgentNotification) error {
			told <- message
			return nil
		},
		Changed: func() {},
		Passed:  func(err error) { passed <- err },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer watch.Close()
	// the list of the cards waits CardUnreadTimeout for the card, and then the message does
	err = <-passed
	for range 2 * env.world.settings.CardUnreadTimeout / env.world.settings.WatchRetryWait {
		if err == nil {
			t.Fatal("a pass did not wait for the card")
		}
		err = env.passAgain(passed, 2)
	}
	if err != nil || len(told) != 1 {
		t.Fatalf("the pass that waits no more told %d messages: %v", len(told), err)
	}
	if message := <-told; message.Body != "from scout" || message.Trust != AgentMessageTrustUntrusted || !message.SenderUnread {
		t.Fatalf("the message beside the card not given: %+v", message)
	}
	away.Store(false)
	if err := env.passAgain(passed, 2); err != nil || len(told) != 1 {
		t.Fatalf("the pass after the card is given again told %d messages: %v", len(told), err)
	}
	if message := <-told; message.Body != "to scout" || message.Trust != AgentMessageTrustMemberRun || message.SenderUnread {
		t.Fatalf("the message in the repo the card names: %+v", message)
	}
	inbox, err := env.reader.PersonInbox(env.ctx, &AgentPersonInboxArgs{Thread: fromScout.Message.Thread.String()})
	if err != nil || len(inbox.Threads) != 1 || len(inbox.Threads[0].Messages) != 1 {
		t.Fatalf("the thread: %+v, %v", inbox, err)
	}
	if message := inbox.Threads[0].Messages[0]; !message.FromVerified || message.SenderUnread {
		t.Fatalf("the message once the card is given again: %+v", message)
	}
}

// The view changes once as a card is left out, and once as it is given again.
func TestPersonWatchTellsOfACardLeftOutAndGivenAgain(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	watch := &AgentPersonWatch{client: env.phone, ctx: world.ctx, args: &AgentPersonWatchArgs{}}
	started := world.now()
	if watch.noteWithout(started, true) {
		t.Error("the view changed with every card read")
	}
	away := loseTestAgentCard(t, world, env.phone, "orchestrator")
	for i, given := range []bool{false, false, true, true} {
		away.Store(!given)
		if _, err := env.phone.Cards(world.ctx, true); err != nil {
			t.Fatal(err)
		}
		if changed := watch.noteWithout(started, true); changed != (i%2 == 0) {
			t.Errorf("read %d, the card given %t: the view changed %t", i, given, changed)
		}
	}
}

// A card that nobody asks for any more, as one of a repo the member left, is waited for no more: the first whole pass that
// does not ask for it ends that, and one that failed, which may have asked for nothing, does not.
func TestPersonWatchEndsTheWaitForACardNobodyAsksFor(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	world := env.world
	watch := &AgentPersonWatch{client: env.phone, ctx: world.ctx, args: &AgentPersonWatchArgs{}}
	loseTestAgentCard(t, world, env.phone, "orchestrator")
	if !watch.noteWithout(world.now(), true) || len(watch.without) != 1 {
		t.Fatalf("the watch goes on without %+v", watch.without)
	}
	world.clock.Set(world.now().Add(world.settings.WatchRetryWait))
	for i, whole := range []bool{false, true, true} {
		if changed := watch.noteWithout(world.now(), whole); changed != (i == 1) || (len(watch.without) == 0) != whole {
			t.Errorf("pass %d, whole %t: the view changed %t, and the watch goes on without %+v", i, whole, changed, watch.without)
		}
	}
}

// An agent's watch looks again too: a reply in the repo that the card names comes with the card.
func TestInboxWatchLooksAgainForACardNotRead(t *testing.T) {
	env := newTestAgentsUnreadCardEnv(t)
	opened, err := env.writer.Send(env.ctx, &AgentSendArgs{From: "builder", To: "scout", Body: "run the tests"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.writer.Send(env.ctx, &AgentSendArgs{From: "scout", To: "builder", Thread: opened.Message.Thread,
		ThreadRepoId: opened.RepoId, Body: "all pass"}); err != nil {
		t.Fatal(err)
	}
	away := refuseTestAgentCard(env.writer, "scout")
	delivery, passed := newTestAgentsDelivery("builder"), make(chan error, 8)
	watch, err := env.writer.Watch(env.ctx, &AgentWatchArgs{Agents: []AgentName{"builder"}, Delivery: delivery, Passed: func(err error) { passed <- err }})
	if err != nil {
		t.Fatal(err)
	}
	defer watch.Close()
	err = <-passed
	for range env.world.settings.CardUnreadTimeout / env.world.settings.WatchRetryWait {
		if err == nil {
			t.Fatal("a pass did not wait for the card")
		}
		err = env.passAgain(passed, 1)
	}
	if delivered := delivery.drain(); err != nil || len(delivered) != 0 {
		t.Fatalf("the pass without the card handed over %d messages: %v", len(delivered), err)
	}
	away.Store(false)
	if err := env.passAgain(passed, 1); err != nil {
		t.Fatal(err)
	}
	if delivered := delivery.drain(); len(delivered) != 1 || delivered[0].Message.Message.Body != "all pass" || !delivered[0].Message.Trust.FromVerified {
		t.Fatalf("the pass after the card is given again handed over %+v", delivered)
	}
}

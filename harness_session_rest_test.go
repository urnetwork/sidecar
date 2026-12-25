//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

// A session that nothing works in gives its claim up and takes it again (harness_session_rest.go).

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// An agent that has just answered, whose session has its claim.
func newTestRestingAgent(t *testing.T, tools map[string]*HarnessToolSpec) (*testOfflineSession, *harnessTestWorld, *harnessAgent) {
	t.Helper()
	session, world, agent := newTestOfflineAgent(t, nil, tools)
	world.router.script(harnessTextCall("Here."))
	harnessPromptIdle(t, agent, "Hello.")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	return session, world, agent
}

// Moves the device's clock on until the session is given up, and says how long that took.
func (self *testOfflineSession) rests(t *testing.T, agent *harnessAgent) time.Duration {
	t.Helper()
	from := self.clock.Now()
	self.await(t, "the session is given up", agent.lease, agent.lease.isResting)
	testGivenUp(t, agent.lease)
	return self.clock.Now().Sub(from)
}

// Waits until the vault has the giving up: the lease counts as at rest from a moment before.
func testGivenUp(t *testing.T, lease *harnessSessionLease) {
	t.Helper()
	select {
	case lease.taking <- struct{}{}:
		<-lease.taking
	case <-t.Context().Done():
		t.Fatal("the giving up has no end")
	}
	if !lease.isResting() {
		t.Fatal("the session was not given up")
	}
}

// How the agent's next prompt ends, and the device that its end names.
func testPromptEnd(t *testing.T, agent *harnessAgent, text string) (reason string, deviceId string) {
	t.Helper()
	log := harnessCollect(t, agent)
	harnessPromptIdle(t, agent, text)
	events := log.until(t, HarnessEventAgentSettled)
	last := events[len(events)-1]
	return harnessStopReason(last), testEventDevice(last)
}

func testEventDevice(event *HarnessEvent) string {
	deviceId := ""
	event.Decode("device", &deviceId)
	return deviceId
}

// A minute after its last step the session is free for another device at once. The next prompt here takes it again with one write.
func TestSessionAtRestIsFree(t *testing.T) {
	session, world, agent := newTestRestingAgent(t, nil)
	if took := session.rests(t, agent); took < 50*time.Second || 70*time.Second < took {
		t.Fatalf("given up after %s", took)
	}
	if free, isAway, err := session.second.available(t.Context(), session.runId, agent.lease.claim.Holder); err != nil || !free || isAway {
		t.Fatalf("free %t, away %t, %v", free, isAway, err)
	}
	// nothing is asked and nothing renewed meanwhile
	before := session.link.requests()
	for range 600 {
		session.clock.Advance(time.Second)
	}
	if count := session.link.requests() - before; count != 0 || !agent.lease.isResting() || agent.lease.live() {
		t.Fatalf("%d requests while nothing works", count)
	}

	if err := agent.lease.wake(t.Context()); err != nil || !agent.lease.live() {
		t.Fatal("not taken again:", err)
	}
	// the write reads its path once itself, and nothing looks at the claim before
	asked := session.link.askedAfter(before)
	count := func(want string) int {
		return len(slices.DeleteFunc(slices.Clone(asked), func(one string) bool { return one != want }))
	}
	if count("POST push") != 1 || count("POST read") != 1 {
		t.Fatalf("taken again with %q", asked)
	}
	if _, err := session.second.acquire(t.Context(), session.runId); !errors.Is(err, ErrSessionClaimHeld) {
		t.Fatal("another device gets it:", err)
	}
	session.rests(t, agent)
	world.router.script(harnessTextCall("Here again."))
	if reason, _ := testPromptEnd(t, agent, "And now?"); reason != HarnessStopEnded || len(world.router.made()) != 2 {
		t.Fatalf("the prompt ended with %q", reason)
	}
}

// Another device went on with the session meanwhile: the prompt isn't taken, its end names that device, and nothing of it is in the record.
func TestSessionAtRestIsTaken(t *testing.T) {
	for _, stands := range []bool{true, false} {
		func() {
			t.Log(map[bool]string{true: "it went on there", false: "it is given back"}[stands])
			session, world, agent := newTestRestingAgent(t, nil)
			session.rests(t, agent)
			taken, err := session.second.acquire(t.Context(), session.runId)
			if err != nil {
				t.Fatal(err)
			}
			want := HarnessStopSessionHeld
			if stands {
				taken.release()
				want = HarnessStopSessionMoved
			}
			log := harnessCollect(t, agent)
			reason, deviceId := testPromptEnd(t, agent, "What I typed.")
			if reason != want || deviceId != taken.claim.Holder.String() {
				t.Fatalf("the prompt ended with %q and names %q", reason, deviceId)
			}
			agent.waitWorkClosed()
			left := log.until(t, HarnessEventSessionLeft)
			moved := false
			last := left[len(left)-1]
			if last.Decode("moved", &moved); moved != stands || testEventDevice(last) != taken.claim.Holder.String() {
				t.Fatalf("the agent's last event says moved %t to %q", moved, testEventDevice(last))
			}
			nodes, _ := (&harnessTestRunReader{journal: world.journal}).Nodes(t.Context(), session.runId)
			for _, node := range nodes {
				if message := node.Entry.Message(); message != nil && strings.Contains(message.Text(), "What I typed.") {
					t.Fatal("the prompt is in the record")
				}
			}
			if len(world.router.made()) != 1 {
				t.Fatalf("%d model calls", len(world.router.made()))
			}
			if stands {
				return
			}
			taken.passOn(false)
			var again *harnessAgent
			testAwaitSteps(t, "the agent", session.clock, session.first.settings.SessionClaimAskAgainAfter, func() bool {
				again, _ = agent.harness.agentOf(agent.id)
				return again != nil && again != agent
			})
			world.router.script(harnessTextCall("Here again."))
			if reason, _ := testPromptEnd(t, again, "What I typed."); reason != HarnessStopEnded {
				t.Fatalf("the second try ended with %q", reason)
			}
		}()
	}
}

// What works or waits keeps the claim: a tool at work, a message that waits, a joined device, and entries that aren't in the vault yet.
func TestSessionAtWorkKeepsItsClaim(t *testing.T) {
	began, goOn := make(chan struct{}, 1), make(chan struct{})
	spec := harnessLoopTool("work", "", HarnessToolTierRead, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
		began <- struct{}{}
		select {
		case <-goOn:
			return &HarnessToolResult{Text: "done", Trust: HarnessToolTrusted}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	session, world, agent := newTestRestingAgent(t, map[string]*HarnessToolSpec{spec.Name: spec})
	keeps := func(when string) {
		t.Helper()
		end := session.clock.Now().Add(5 * time.Minute)
		session.await(t, "five minutes: "+when, agent.lease, func() bool {
			if agent.lease.isResting() {
				t.Fatalf("given up: %s", when)
			}
			return !session.clock.Now().Before(end)
		})
		if !agent.lease.live() {
			t.Fatalf("not renewed: %s", when)
		}
	}
	world.router.script(harnessToolsCall([3]string{"call_1", spec.Name, "{}"}), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "Work on it.")
	<-began
	keeps("a tool works")
	close(goOn)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}

	release := agent.lease.hold()
	keeps("another device is joined")
	release()

	setSent := func(sent func(ctx context.Context) error) {
		agent.lease.stateLock.Lock()
		defer agent.lease.stateLock.Unlock()
		agent.lease.sent = sent
	}
	setSent(func(ctx context.Context) error { return ErrRecordNotLanded })
	keeps("the vault doesn't have all of it")
	setSent(nil)
	session.rests(t, agent)
}

// The app leaves the screen: the session is given up at once, unless a turn is open.
func TestSessionGivenUpInTheBackground(t *testing.T) {
	session, _, agent := newTestRestingAgent(t, nil)
	screen := &testScreen{}
	agent.harness.foreground = screen
	agent.harness.HostForegroundChanged(t.Context())
	evsTestAwait(t, "the session is given up", func() bool { return agent.lease.isResting() && !agent.lease.live() })
	testGivenUp(t, agent.lease)
	// the renewal that was due doesn't take it back
	for range 300 {
		session.clock.Advance(time.Second)
		if agent.lease.live() {
			t.Fatal("taken again though nothing works")
		}
	}
	if _, err := session.second.acquire(t.Context(), session.runId); err != nil {
		t.Fatal("not free:", err)
	}
}

type testScreen struct{}

func (self *testScreen) Foreground() bool { return false }

// The answer to the giving up is lost, before the vault had it or after. The session is this device's still, or its own to take again.
func TestSessionGivenUpWithoutAnAnswer(t *testing.T) {
	for _, isWritten := range []bool{true, false} {
		func() {
			t.Log(map[bool]string{true: "written", false: "not written"}[isWritten])
			session, world, agent := newTestRestingAgent(t, nil)
			session.link.set(func(request *http.Request) (*http.Response, error) {
				if request.Method == http.MethodGet || !isWritten {
					return nil, errTestNoRoute
				}
				if response, err := session.link.RoundTripper.RoundTrip(request); err == nil {
					response.Body.Close()
				}
				return nil, errTestNoRoute
			})
			agent.lease.rest(t.Context())
			if agent.lease.live() || agent.lease.isResting() {
				t.Fatal("the device relies on a claim that it may have given up")
			}
			world.router.script(harnessTextCall("Offline."), harnessTextCall("Online."))
			if reason, _ := testPromptEnd(t, agent, "And now?"); reason != HarnessStopEnded {
				t.Fatalf("offline the prompt ended with %q", reason)
			}
			session.link.set(nil)
			session.await(t, "the claim", agent.lease, agent.lease.live)
			if reason, _ := testPromptEnd(t, agent, "And now?"); reason != HarnessStopEnded {
				t.Fatalf("online the prompt ended with %q", reason)
			}
		}()
	}
}

// A prompt that begins while the giving up is under way waits for it, then takes the session again and is answered.
func TestSessionPromptDuringTheGivingUp(t *testing.T) {
	session, world, agent := newTestRestingAgent(t, nil)
	asked, goOn := make(chan struct{}, 16), make(chan struct{})
	hold := testLinkHolds(goOn)
	session.link.set(func(request *http.Request) (*http.Response, error) {
		asked <- struct{}{}
		return hold(request)
	})
	go agent.lease.rest(context.WithoutCancel(t.Context()))
	<-asked
	world.router.script(harnessTextCall("Here again."))
	log := harnessCollect(t, agent)
	harnessPromptIdle(t, agent, "And now?")
	if agent.lease.live() || len(world.router.made()) != 1 {
		t.Fatal("the prompt relies on a claim that is being given up")
	}
	close(goOn)
	session.link.set(nil)
	events := log.until(t, HarnessEventAgentSettled)
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopEnded || !agent.lease.live() {
		t.Fatalf("the prompt ended with %q", reason)
	}
}

// A prompt in the very moment in which the session is given up is answered, whichever comes first.
func TestSessionGivenUpAsAPromptBegins(t *testing.T) {
	_, world, agent := newTestRestingAgent(t, nil)
	for i := range 40 {
		world.router.script(harnessTextCall("Here."))
		rested := make(chan struct{})
		go func() {
			defer close(rested)
			for range i % 8 * 200 {
				runtime.Gosched()
			}
			agent.lease.rest(context.WithoutCancel(t.Context()))
		}()
		if reason, _ := testPromptEnd(t, agent, "Hello again."); reason != HarnessStopEnded {
			t.Fatalf("prompt %d ended with %q", i, reason)
		}
		<-rested
		if agent.isClosed() {
			t.Fatal("the agent closed")
		}
	}
}

// Without a network the prompt after a rest goes on here, and says nothing of it.
func TestSessionAtRestGoesOnOffline(t *testing.T) {
	session, world, agent := newTestRestingAgent(t, nil)
	session.rests(t, agent)
	session.link.set(testLinkFails(errTestNoRoute))
	world.router.script(harnessTextCall("Here."))
	if reason, _ := testPromptEnd(t, agent, "And now?"); reason != HarnessStopEnded {
		t.Fatalf("the prompt ended with %q", reason)
	}
	session.link.set(nil)
	session.await(t, "the claim", agent.lease, agent.lease.live)
	session.rests(t, agent)
}

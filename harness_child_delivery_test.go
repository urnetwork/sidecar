//go:build !ios_extension && !sidecar_http && !js

// Exercise idle wakeup and mid-turn steering with a marked, untrusted child.

package sidecar

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Exercise idle wakeup and mid-turn steering with a marked, untrusted child.
func TestHarnessChildDelivery(t *testing.T) {
	for _, busy := range []bool{false, true} {
		router := newHarnessScriptedRouter(t)
		world := newHarnessLaunchTestWorld(t, router, nil)
		parent := world.agent(t, &HarnessAgentSpec{Name: "lead"})
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		next := func() *InferRequest {
			select {
			case request := <-router.called:
				return request
			case <-ctx.Done():
				t.Fatal(ctx.Err())
				return nil
			}
		}
		release := make(chan struct{})
		if busy {
			router.script(&harnessScriptedCall{events: harnessTextCall("current work").events, release: release})
			if err := parent.Prompt(ctx, "start", nil); err != nil {
				t.Fatal(err)
			}
			next()
		}
		child, err := world.harness.Launch(ctx, parent.Id(), &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel})
		if err != nil {
			t.Fatal(err)
		}
		if err := child.Run().Taint(ctx, RunTaintUntrustedData); err != nil {
			t.Fatal(err)
		}
		if err := child.Run().Mark(ctx, HarnessMarkPrivate); err != nil {
			t.Fatal(err)
		}
		router.script(harnessTextCall("the child's evidence"), harnessTextCall("noted"))
		if err := child.Prompt(ctx, "check", nil); err != nil {
			t.Fatal(err)
		}
		next()
		if err := child.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		marks, err := parent.Run().Marks()
		if err != nil || marks&HarnessMarkPrivate == 0 || !parent.Run().Tainted() {
			t.Fatal("answer arrived before its mark and taint")
		}
		if busy {
			if len(router.made()) != 2 {
				t.Fatal("answer interrupted a live turn")
			}
			close(release)
		}
		request := next()
		if request.AgentId == nil || *request.AgentId != parent.Id() {
			t.Fatal("answer did not wake its parent")
		}
		last := request.Messages[len(request.Messages)-1].Text()
		if !strings.Contains(last, HarnessUntrustedBegin) || !strings.Contains(last, "the child's evidence") {
			t.Fatalf("missing or unfenced reply %q", last)
		}
		if err := parent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		if len(router.made()) != 2+map[bool]int{false: 0, true: 1}[busy] {
			t.Fatal("duplicate child answer")
		}
	}
}

// Take a parked answer and a job after the final steering read but before
// the preceding prompt gives up its run. Exactly one run owns both notices.
func TestHarnessChildDeliveryLateAnswers(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	world.router.script(harnessTextCall("received both"))
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	if _, err := agent.startRun(); err != nil {
		t.Fatal(err)
	}
	func() {
		defer agent.endRun()
		if pending := agent.takeSteering(); len(pending) != 0 {
			t.Fatal("unexpected steering")
		}
		if err := agent.deliverLater(ctx, "approved action"); err != nil {
			t.Fatal(err)
		}
		origin := HarnessRunOrigin(agent.run.Id(), agent.id, false)
		if err := agent.deliverResultMessage(ctx, origin, "completed job", nil, "job"); err != nil {
			t.Fatal(err)
		}
		if len(world.router.made()) != 0 {
			t.Fatal("a second run started before the first settled")
		}
		agent.stateLock.Lock()
		defer agent.stateLock.Unlock()
		if len(agent.steering) != 2 || !agent.steering[0].wake || !agent.steering[1].wake {
			t.Fatalf("notices do not share the idle transition: %+v", agent.steering)
		}
	}()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	requests := world.router.made()
	if len(requests) != 1 {
		t.Fatalf("got %d requests", len(requests))
	}
	var answers []string
	for _, message := range requests[0].Messages {
		if text := message.Text(); text == "approved action" || text == "completed job" {
			answers = append(answers, text)
		}
	}
	if strings.Join(answers, ",") != "approved action,completed job" {
		t.Fatalf("got %v", answers)
	}
}

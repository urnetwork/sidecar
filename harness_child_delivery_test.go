//go:build !ios_extension && !sidecar_http && !js

// Exercise idle wakeup and mid-turn steering with a marked, untrusted child.

package sidecar

import (
	"context"
	"slices"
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
		if err := agent.deliverLater(ctx, "approved action", false); err != nil {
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

// A busy parent reads a child's answer once: as agent_wait's result where it waited for that child, and as a message
// where it did not. A plan step's message still ends the step.
func TestHarnessChildAnswerArrivesOnce(t *testing.T) {
	for _, c := range []struct {
		args     string
		step     bool
		messages int
	}{
		{args: `{"agent":"helper"}`},
		{args: `{"agents":["helper"],"mode":"any"}`},
		{args: `{"agents":["helper"],"mode":"all"}`, step: true},
		// the wait ends without the child's answer, which then comes as a message
		{args: `{"agents":["helper"],"mode":"all","timeout_ms":0}`, messages: 1},
	} {
		router := newHarnessScriptedRouter(t)
		world := newHarnessLaunchTestWorld(t, router, nil)
		parent := world.agent(t, &HarnessAgentSpec{Name: "lead"})
		ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
		defer cancel()
		held, leadHeld := make(chan struct{}), make(chan struct{})
		router.script(&harnessScriptedCall{events: harnessTextCall("start").events, release: leadHeld})
		if err := parent.Prompt(ctx, "begin", nil); err != nil {
			t.Fatal(err)
		}
		harnessLaunchRequest(t, router)
		parent.Steer("wait for the helper")
		router.script(&harnessScriptedCall{events: harnessTextCall("the only answer").events, release: held})
		var receipt *harnessStepReceipt
		if c.step {
			receipt = &harnessStepReceipt{Goal: 1, Step: "draft", Launch: "launch", State: AgentWorkDoing}
		}
		child, err := world.harness.launchStep(ctx, parent.Id(), &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel, Instructions: "help"}, receipt)
		if err != nil {
			t.Fatal(err)
		}
		harnessLaunchRequest(t, router)
		router.script(harnessToolsCall([3]string{"wait", HarnessToolAgentWait, c.args}), harnessTextCall("read"), harnessTextCall("read again"))
		close(leadHeld)
		harnessLaunchRequest(t, router)
		if c.messages != 0 {
			harnessLaunchRequest(t, router)
		}
		close(held)
		if err := child.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		harnessLaunchRequest(t, router)
		if err := parent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		requests := router.made()
		last := requests[len(requests)-1]
		answers, messages := 0, 0
		for _, message := range last.Messages {
			text := message.Text()
			answers += strings.Count(text, "the only answer")
			if message.Role == InferRoleUser && strings.Contains(text, "Child answer") {
				messages++
			}
		}
		if answers != 1 || messages != c.messages {
			t.Errorf("%s: the parent read the answer %d times, %d of them messages", c.args, answers, messages)
		}
		if ended := slices.ContainsFunc(last.Messages, func(message *InferMessage) bool {
			return message.Role == InferRoleUser && strings.Contains(message.Text(), "finished its plan step")
		}); ended != c.step {
			t.Errorf("%s: the parent was told a plan step ended: %t", c.args, ended)
		}
	}
}

//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What a parent hears of a child that ended with no answer.

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The message a parent got about its child's end in request, "" where it got none.
func harnessChildEndText(request *InferRequest) string {
	for _, message := range request.Messages {
		if text := message.Text(); message.Role == InferRoleUser && strings.Contains(text, harnessChildNoAnswer) {
			return text
		}
	}
	return ""
}

// A child whose model call fails, or whose answer its launch's checks refuse, wakes its parent and says why (D-PAR-6).
// What a refused reader wrote stays with it.
func TestHarnessChildWithNoAnswerTellsItsParentWhy(t *testing.T) {
	for _, c := range []struct {
		name   string
		schema string
		call   *harnessScriptedCall
		says   []string
		never  string
	}{
		{name: "failed call", call: &harnessScriptedCall{refuse: &InferError{Code: InferErrorModelRefused, Model: harnessTestModel, Message: "the request was refused"}},
			says: []string{`"stop_reason":"error"`, string(InferErrorModelRefused), harnessTestModel}},
		{name: "refused answer", schema: `{"type":"object","properties":{"ok":{"type":"boolean"}}}`, call: harnessTextCall("words no schema allows"),
			says: []string{`"stop_reason":"ended"`, "its answer was withheld"}, never: "words no schema allows"},
	} {
		router := newHarnessScriptedRouter(t)
		world := newHarnessLaunchTestWorld(t, router, nil)
		parent := world.agent(t, &HarnessAgentSpec{Name: "lead"})
		ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
		defer cancel()
		child, err := world.harness.Launch(ctx, parent.Id(), &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel, AnswerSchema: []byte(c.schema)})
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		router.script(c.call, harnessTextCall("I'll go on without it."))
		if err := child.Prompt(ctx, "check", nil); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		harnessLaunchRequest(t, router)
		request := harnessLaunchRequest(t, router)
		if request.AgentId == nil || *request.AgentId != parent.Id() {
			t.Fatalf("%s: the child's end did not wake its parent", c.name)
		}
		told := harnessChildEndText(request)
		for _, words := range append(c.says, "helper") {
			if !strings.Contains(told, words) {
				t.Fatalf("%s: the parent was told %q, without %q", c.name, told, words)
			}
		}
		if c.never != "" && strings.Contains(told, c.never) {
			t.Fatalf("%s: the refused answer reached the parent: %q", c.name, told)
		}
		if err := parent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		if made := len(router.made()); made != 2 {
			t.Fatalf("%s: %d model calls, not the child's and its parent's", c.name, made)
		}
	}
}

// A child the person stops starts nobody again: the person may be stopping the whole run. Its parent hears of it with
// its next prompt. One its parent stopped is not told again, since agent_stop answered that.
func TestHarnessStoppedChildIsToldWithoutStartingItsParent(t *testing.T) {
	for _, byParent := range []bool{false, true} {
		router := newHarnessScriptedRouter(t)
		world := newHarnessLaunchTestWorld(t, router, nil)
		parent := world.agent(t, &HarnessAgentSpec{Name: "lead"})
		ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
		defer cancel()
		child, err := world.harness.Launch(ctx, parent.Id(), &HarnessLaunchSpec{Name: "helper", Model: harnessTestModel})
		if err != nil {
			t.Fatal(err)
		}
		held := make(chan struct{})
		defer close(held)
		router.script(&harnessScriptedCall{events: harnessTextCall("never said").events, release: held})
		if err := child.Prompt(ctx, "check", nil); err != nil {
			t.Fatal(err)
		}
		harnessLaunchRequest(t, router)
		if byParent {
			if _, err := harnessAgentToolCall(t, world, parent, HarnessToolAgentStop, `{"agent":"helper"}`); err != nil {
				t.Fatal(err)
			}
		} else {
			child.Abort()
		}
		if err := child.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		if err := parent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		if made := len(router.made()); made != 1 {
			t.Fatalf("by parent %t: a stopped child started its parent, %d model calls", byParent, made)
		}
		router.script(harnessTextCall("one step"), harnessTextCall("done"))
		if err := parent.Prompt(ctx, "go on", nil); err != nil {
			t.Fatal(err)
		}
		if err := parent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		requests := router.made()
		told := harnessChildEndText(requests[len(requests)-1])
		if byParent && told != "" || !byParent && !strings.Contains(told, "it was stopped") {
			t.Fatalf("by parent %t: the parent was told %q", byParent, told)
		}
	}
}

// A child on another host that ended with no answer this host may read: its parent is told once, by a message or by the
// agent_wait it made, and not at all where the parent itself ended the child.
func TestHarnessRemoteChildWithNoAnswerTellsItsParentOnce(t *testing.T) {
	for _, how := range []string{"message", "wait", "stopped"} {
		router := newHarnessScriptedRouter(t)
		world := newHarnessLaunchTestWorld(t, router, nil)
		parent := world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
		ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
		defer cancel()
		child := &HarnessRemoteChild{parent: parent, target: RemoteHarnessTarget{Name: "box"}, offer: &harnessChildOffer{Model: harnessTestModel},
			registration: harnessChildRegistration{Agent: NewId(), Run: NewId(), Name: "helper"}, cancel: func() {}, done: make(chan struct{})}
		parent.stateLock.Lock()
		parent.remoteChildren = map[Id]harnessRemoteReference{child.registration.Agent: child}
		parent.stateLock.Unlock()
		if how == "stopped" {
			child.Cancel()
		}
		child.settle("", false)
		if how == "wait" {
			result, err := harnessAgentToolCall(t, world, parent, HarnessToolAgentWait, `{"agent":"box/helper"}`)
			if err != nil {
				t.Fatal(err)
			}
			out := harnessAgentTestOut(t, result)
			if out.Status != "settled" || out.StopReason != HarnessStopError || out.StopMessage == "" {
				t.Fatalf("agent_wait does not say why the child ended: %+v", out)
			}
		}
		router.script(harnessTextCall("I'll go on without it."))
		if err := parent.hearRemoteChild(child); err != nil {
			t.Fatal(err)
		}
		if how == "message" {
			told := harnessChildEndText(harnessLaunchRequest(t, router))
			if !strings.Contains(told, "its host returned no usable answer") || !strings.Contains(told, `"where":"box"`) {
				t.Fatalf("the parent was told %q", told)
			}
		}
		if err := parent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		if made := len(router.made()); made != 0 && how != "message" {
			t.Fatalf("%s: the parent was told again", how)
		}
	}
}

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

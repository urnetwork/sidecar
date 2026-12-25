//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The person on the joining device wrote after the stop, so the text starts one run once the stopped one has ended. It
// is refused where that takes too long.
func TestHarnessJoinPromptAfterStop(t *testing.T) {
	world, agent, log, release := newHarnessTestSettled(t, "after the stop")
	defer release()
	runId := agent.run.Id()
	_, claims, _ := testSessionClaimPair(t, runId)
	lease, err := claims.acquire(t.Context(), runId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lease.release)
	agent.lease = lease
	agent.Abort()
	command := NewHarnessRpcCommand("one", HarnessRpcPrompt)
	command.Origin = HarnessPersonOrigin()
	if err := command.SetField("message", "go on"); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := agent.joinedPrompt(short, runId, command); !errors.Is(err, ErrHarnessAgentStopping) {
		t.Fatalf("a run that doesn't end in time: %v", err)
	}
	asked := make(chan error, 1)
	go func() {
		_, err := agent.joinedPrompt(t.Context(), runId, command)
		asked <- err
	}()
	testAwaitParked(t, "select", "(*harnessAgent).joinedPrompt(", "(*harnessAgent).WaitForIdle(")
	select {
	case err := <-asked:
		t.Fatalf("answered before the stopped run ended: %v", err)
	default:
	}
	release()
	if err := <-asked; err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	harnessTestIdle(t, agent)
	requests := world.router.made()
	if len(requests) != 2 {
		t.Fatalf("%d requests", len(requests))
	}
	if last := requests[1].Messages[len(requests[1].Messages)-1]; last.Text() != "go on" {
		t.Fatalf("the next run is asked %q", last.Text())
	}
}

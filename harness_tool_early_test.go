//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"slices"
	"testing"
	"time"
)

// A run that its deadline stops as a response ends runs none of the response's calls. A read that started ahead of that
// end is let go with them: the stop waits for no read still at work, each is recorded beside its call, and one that had
// become a job is no message its agent waits for.
func TestHarnessEarlyReadIsLetGoAtTheDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), ScaledForTest(60*time.Second))
	defer cancel()
	for _, isJob := range []bool{false, true} {
		settings := DefaultHarnessSettings()
		if !isJob {
			settings.JobForegroundLimit = 24 * time.Hour
		}
		started, finish := make(chan struct{}), make(chan struct{})
		look := harnessLoopIndependentRead("look", func(ctx context.Context, _ []byte) (*HarnessToolResult, error) {
			close(started)
			select {
			case <-finish:
				return &HarnessToolResult{Text: "what it saw", Trust: HarnessToolTrusted}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{"look": look}, &HarnessArgs{Settings: settings})
		response := harnessToolsCall([3]string{"look", "look", `{}`})
		response.release = make(chan struct{})
		world.router.script(response)
		agent := world.agent(t, nil).(*harnessAgent)
		ended := make(chan struct{}, 64)
		agent.followWork(func() { ended <- struct{}{} })
		log := harnessCollect(t, agent)
		if err := agent.Prompt(ctx, "Look at it in 20 minutes", nil); err != nil {
			t.Fatal(err)
		}
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("the read did not start ahead of its response's end")
		}
		if isJob {
			world.clock.Advance(settings.JobForegroundLimit)
			log.until(t, HarnessEventJobStart)
		}
		world.clock.Advance(20 * time.Minute)
		close(response.release)
		events := log.until(t, HarnessEventAgentSettled)
		if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopEnded || len(world.router.made()) != 1 {
			t.Fatalf("a job %t: the run ended %q after %d calls", isJob, reason, len(world.router.made()))
		}
		if err := agent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		close(finish)
		for !agent.atRest() {
			select {
			case <-ended:
			case <-ctx.Done():
				t.Fatalf("a job %t: the agent never came to rest", isJob)
			}
		}
		recorded := func() bool {
			world.journal.stateLock.Lock()
			defer world.journal.stateLock.Unlock()
			return slices.ContainsFunc(world.journal.order, func(id string) bool {
				node := world.journal.runNodes[agent.run.Id()][id]
				return node.Entry.Type() == HarnessPiEntryMessage && node.Entry.Message().ToolCallId() == "look"
			})
		}()
		if !recorded {
			t.Errorf("a job %t: what became of the read is in no record", isJob)
		}
		if calls := len(world.router.made()); calls != 1 {
			t.Errorf("a job %t: a read nobody asked for any more took %d calls", isJob, calls-1)
		}
	}
}

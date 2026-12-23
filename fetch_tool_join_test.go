//go:build !ios_extension && !sidecar_http && !js

// Identical web_fetch calls at once (fetch_tool.go's rates row; DESIGN-THIRD-PASS §53.4, R-MANY-2, R-MANY-3): a run's
// calls for one page are one fetch, counted once, each call's text its own; no fetch is shared across runs, or with a
// run that has been tainted since it left.

package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

const testWebFetchJoinUrl = "https://joined.example/page"

// One call's answer.
type testWebFetchAnswer struct {
	result *HarnessToolResult
	err    error
}

// A web_fetch world whose site answers once held closes.
func newTestWebFetchHeldWorld(t *testing.T) (*testWebFetchWorld, chan struct{}) {
	t.Helper()
	world := newTestWebFetchWorld(t, nil)
	held := make(chan struct{})
	world.fetcher.fetch = func(ctx context.Context, rawUrl string) (*FetchedPage, error) {
		select {
		case <-held:
			return testWebFetchPage(rawUrl, "alpha beta gamma delta"), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return world, held
}

// Starts one call of run with args.
func (self *testWebFetchWorld) startCall(ctx context.Context, run *HarnessRun, args string) chan *testWebFetchAnswer {
	call := NewHarnessCall(&HarnessCallArgs{Run: run, AgentName: "builder", Profile: HarnessProfileLocal,
		ToolCallId: NewId().String(), ToolName: WebFetchToolName})
	answers := make(chan *testWebFetchAnswer, 1)
	go func() {
		result, err := self.tool.Execute(harnessCallContext(ctx, call), call.ToolCallId(), []byte(args), nil)
		answers <- &testWebFetchAnswer{result: result, err: err}
	}()
	return answers
}

// The fetches counted toward run.
func (self *testWebFetchWorld) runCount(run *HarnessRun) int {
	self.tool.stateLock.Lock()
	defer self.tool.stateLock.Unlock()
	return self.tool.runFetchCounts[run.Id()]
}

// Calls of one run for a page at once make one fetch, which counts once and outlasts the call that made it. Each call
// gets the window it asked for, untrusted, and the next call finds the page in the run's cache.
func TestWebFetchesAtOnceAreOne(t *testing.T) {
	world, held := newTestWebFetchHeldWorld(t)
	key := webFetchKey{runId: world.run.Id(), url: testWebFetchJoinUrl}
	firstCtx, leave := context.WithCancel(t.Context())
	defer leave()
	first := world.startCall(firstCtx, world.run, `{"url":"`+testWebFetchJoinUrl+`"}`)
	awaitWorkJoinCallers(t, world.tool.fetches, key, 1)
	whole := world.startCall(t.Context(), world.run, `{"url":"`+testWebFetchJoinUrl+`"}`)
	later := world.startCall(t.Context(), world.run, `{"url":"`+testWebFetchJoinUrl+`","start":11}`)
	awaitWorkJoinCallers(t, world.tool.fetches, key, 3)
	leave()
	if answer := <-first; !errors.Is(answer.err, context.Canceled) {
		t.Fatalf("the call that gave up: %v", answer.err)
	}
	close(held)
	for name, test := range map[string]struct {
		answers chan *testWebFetchAnswer
		alpha   bool
	}{"the whole page": {answers: whole, alpha: true}, "a later window": {answers: later}} {
		answer := <-test.answers
		if answer.err != nil {
			t.Fatalf("%s: %v", name, answer.err)
		}
		if text := answer.result.Text; answer.result.Trust != HarnessToolUntrusted || !strings.Contains(text, "gamma") || strings.Contains(text, "alpha") != test.alpha {
			t.Errorf("%s answered %q as %s", name, text, answer.result.Trust)
		}
	}
	if answer := <-world.startCall(t.Context(), world.run, `{"url":"`+testWebFetchJoinUrl+`"}`); answer.err != nil {
		t.Errorf("a call after them: %v", answer.err)
	}
	if asked, count := world.fetcher.asked(), world.runCount(world.run); len(asked) != 1 || count != 1 {
		t.Errorf("%d fetches, %d counted", len(asked), count)
	}
}

// Two runs that ask for one page at once fetch it twice, each counted its own: neither learns what the other reads
// (Q-MANY-3).
func TestWebFetchesOfTwoRunsAreTwo(t *testing.T) {
	world, held := newTestWebFetchHeldWorld(t)
	other := newHarnessTestRun(t, world.runs, &HarnessRunArgs{Gate: world.gate, Approvals: world.approvals, Emit: world.emitter.emit})
	answers := []chan *testWebFetchAnswer{}
	for _, run := range []*HarnessRun{world.run, other} {
		answers = append(answers, world.startCall(t.Context(), run, `{"url":"`+testWebFetchJoinUrl+`"}`))
		awaitWorkJoinCallers(t, world.tool.fetches, webFetchKey{runId: run.Id(), url: testWebFetchJoinUrl}, 1)
	}
	close(held)
	for _, answer := range answers {
		if answer := <-answer; answer.err != nil {
			t.Fatal(answer.err)
		}
	}
	if asked := world.fetcher.asked(); len(asked) != 2 || world.runCount(world.run) != 1 || world.runCount(other) != 1 {
		t.Errorf("%d fetches, %d and %d counted", len(asked), world.runCount(world.run), world.runCount(other))
	}
}

// A run tainted while its fetch is out makes its next call for the page as a tainted run: held to the fetch rule on its
// own, not answered by the fetch that left before.
func TestWebFetchJoinsNothingFromBeforeATaint(t *testing.T) {
	world, held := newTestWebFetchHeldWorld(t)
	before := world.startCall(t.Context(), world.run, `{"url":"`+testWebFetchJoinUrl+`"}`)
	awaitSearchState(t, "the fetch never left", func() bool { return len(world.fetcher.asked()) == 1 })
	if err := world.run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if answer := <-world.startCall(t.Context(), world.run, `{"url":"`+testWebFetchJoinUrl+`"}`); !errors.Is(answer.err, ErrWebFetchAskAgain) {
		t.Fatalf("a tainted run's call: %v", answer.err)
	}
	close(held)
	if answer := <-before; answer.err != nil {
		t.Fatalf("the call before the taint: %v", answer.err)
	}
	if asked := world.fetcher.asked(); len(asked) != 1 {
		t.Errorf("%d fetches", len(asked))
	}
}

// Calls that share a fetch refused at a limit of the device are each told a time of their own to try again, and none
// counts.
func TestWebFetchesRefusedTogetherRetryApart(t *testing.T) {
	world := newTestWebFetchLimitsWorld(t, 30, func(settings *FetchSettings) {
		settings.DeviceFetchSecondMaxCount, settings.DeviceFetchWindow = 1, time.Hour
	})
	if _, err := world.client.rate.Take(t.Context(), &DeviceCall{Until: world.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	answers := []chan *testWebFetchAnswer{}
	for i := range 3 {
		answers = append(answers, world.startCall(t.Context(), world.run, `{"url":"http://site.example/shared"}`))
		awaitWorkJoinCallers(t, world.tool.fetches, webFetchKey{runId: world.run.Id(), url: "http://site.example/shared"}, i+1)
	}
	awaitDeviceWaiters(t, world.client.rate, 1)
	world.clock.Advance(world.settings.FetchTimeout / 2)
	retries := map[time.Duration]bool{}
	for _, answer := range answers {
		answer := <-answer
		refusal := (*FetchError)(nil)
		if !errors.As(answer.err, &refusal) || refusal.Code != FetchCodeRateLimited || refusal.RetryAfter <= 0 {
			t.Fatalf("a shared fetch past the rate: %v", answer.err)
		}
		retries[refusal.RetryAfter] = true
	}
	if len(retries) != len(answers) {
		t.Errorf("%d calls refused together are told to try again at %d times", len(answers), len(retries))
	}
	if runCount, agentCount, _ := world.counts(); runCount != 0 || agentCount != 0 {
		t.Errorf("counted %d for the run and %d for its agents", runCount, agentCount)
	}
}

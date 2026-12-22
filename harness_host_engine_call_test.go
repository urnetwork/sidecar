//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"testing"
	"time"
)

// Shows each call to the engine as the router hands it over.
type testEngineCallRouter struct {
	*harnessScriptedRouter
	seen func(ctx context.Context)
}

// See harnessSelectionRouter.
func (self *testEngineCallRouter) inferObserved(ctx context.Context, request *InferRequest, _ *InferCatalogResolution, _ *inferDispatchedCall) (<-chan *InferEvent, error) {
	self.seen(ctx)
	return self.Infer(ctx, request)
}

// DUE-30. An agent's turns are not its only calls to the device's own model:
// the review of its result and a judge are calls too. Each takes the device's
// admission in its agent's place, so a later agent's stands behind every first
// pass's at the engine, and a first pass's own speed is measured from all of them.
func TestHarnessHostsEveryEngineCallIsAdmitted(t *testing.T) {
	router := &testEngineCallRouter{harnessScriptedRouter: newHarnessScriptedRouter(t), seen: func(context.Context) {}}
	world, value := newHarnessWorkEventWorld(t, &HarnessArgs{Router: router})
	agent := value.(*harnessAgent)
	answer := func() *harnessScriptedCall {
		return &harnessScriptedCall{events: []*InferEvent{{Kind: InferEventStart}, {Kind: InferEventText, Text: "[]"},
			{Kind: InferEventUsage, Usage: &InferUsage{InputTokens: 10, OutputTokens: 11}}}}
	}
	router.script(answer())
	if err := agent.Prompt(t.Context(), "Write the page.", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	local := &InferCatalogResolution{Name: "local-small-off", Entry: &InferCatalogEntry{Kind: InferCatalogKindLocal, Provider: "local",
		Model: "small", Label: ComputeLabelLocal, ContextWindow: 32 * 1024, MaxOutput: 1024}}
	calls := map[string]func() error{
		"review": func() error {
			request := &InferRequest{Model: local.Name, ToolChoice: "none", Messages: []*InferMessage{{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: "{}"}}}}}
			return agent.reviewDispatch(t.Context(), request, local, func(*InferEvent) {})
		},
		"judge": func() error {
			_, err := agent.advisoryCall(t.Context(), "Grade the result.", local, harnessAdvisoryJudge)
			return err
		},
	}
	for name, call := range calls {
		for _, later := range []bool{false, true} {
			sample := testHarnessHostSample(world.clock, Id{1})
			pool := testHarnessHostPool(t, world.clock, &sample).hosts
			host := pool.hosts[sample.SidecarId]
			world.harness.hosts = pool
			agent.spec.laterStep = later
			// The first prompt is delivered, and only its step says what the agent is.
			agent.deadline.lock.Lock()
			agent.deadline.current.FirstReady = time.Time{}
			agent.deadline.lock.Unlock()
			reached := false
			router.seen = func(ctx context.Context) {
				reached = true
				if marked, _ := ctx.Value(inferLaterCallKey{}).(bool); marked != later {
					t.Errorf("a %s with later %t reached the engine marked %t", name, later, marked)
				}
				pool.stateLock.Lock()
				defer pool.stateLock.Unlock()
				if len(host.active) != 1 {
					t.Errorf("a %s with later %t holds %d places", name, later, len(host.active))
				}
				for lease := range host.active {
					if work := lease.request.work; !work.localEngine || work.kind != "model/"+local.Name || (work.rank == harnessHostLater) != later {
						t.Errorf("a %s with later %t was admitted as %+v", name, later, work)
					}
				}
				world.clock.Advance(time.Second)
			}
			router.script(answer())
			if err := call(); err != nil || !reached {
				t.Fatalf("a %s with later %t reached the engine %t: %v", name, later, reached, err)
			}
			pool.stateLock.Lock()
			if len(host.active) != 0 {
				t.Errorf("a finished %s keeps %d places", name, len(host.active))
			}
			if measured := host.sample.FirstToken != 0; measured == later {
				t.Errorf("a %s with later %t measured the first pass's first token %t", name, later, measured)
			}
			pool.stateLock.Unlock()
		}
	}
}

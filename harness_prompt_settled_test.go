//go:build !ios_extension && !js

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

// Holds a run between its agent_settled and its end, where a person's text belongs to the next run.
type harnessTestSettledHook struct {
	settled func(agent HarnessAgent)
}

func (self *harnessTestSettledHook) TurnStart(agent HarnessAgent) {}
func (self *harnessTestSettledHook) TurnEnd(agent HarnessAgent)   {}
func (self *harnessTestSettledHook) ToolCallSlow(agent HarnessAgent, toolCallId string, toolName string) {
}
func (self *harnessTestSettledHook) runSettled(agent HarnessAgent) { self.settled(agent) }

// An agent whose first run stands in that moment until the answered func is called.
func newHarnessTestSettled(t *testing.T, answers ...string) (*harnessTestWorld, *harnessAgent, *harnessEventLog, func()) {
	t.Helper()
	world := newHarnessTestWorld(t, nil, nil, nil)
	reached, release := make(chan struct{}), make(chan struct{})
	first := sync.Once{}
	world.harness.turnHooks = append(slices.Clone(world.harness.turnHooks), &harnessTestSettledHook{settled: func(agent HarnessAgent) {
		first.Do(func() {
			close(reached)
			<-release
		})
	}})
	world.router.script(harnessTextCall("first answer"))
	for _, answer := range answers {
		world.router.script(harnessTextCall(answer))
	}
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "start", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	select {
	case <-reached:
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("the run never settled")
	}
	return world, agent, log, sync.OnceFunc(func() { close(release) })
}

// How often the journal holds each of the texts as a message of the person.
func (self *harnessTestJournal) countTexts(runId Id, texts ...string) []int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	counts := make([]int, len(texts))
	for _, node := range self.runNodes[runId] {
		message, ok := harnessPersonMessageOf(node.Entry)
		if !ok {
			continue
		}
		if i := slices.Index(texts, message.text); i != -1 {
			counts[i] += 1
		}
	}
	return counts
}

func harnessTestIdle(t *testing.T, agent *harnessAgent) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
}

// A prompt right on agent_settled is always taken, and each is answered and journaled once.
func TestHarnessPromptRightOnSettled(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	texts := []string{}
	for i := range 100 {
		texts = append(texts, fmt.Sprintf("prompt %d", i))
		world.router.script(harnessTextCall(fmt.Sprintf("answer %d", i)))
	}
	for _, text := range texts {
		if err := agent.Prompt(t.Context(), text, nil); err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		log.until(t, HarnessEventAgentSettled)
	}
	harnessTestIdle(t, agent)
	if requests := len(world.router.made()); requests != len(texts) {
		t.Fatalf("%d requests for %d prompts", requests, len(texts))
	}
	for i, count := range world.journal.countTexts(agent.run.Id(), texts...) {
		if count != 1 {
			t.Fatalf("%s is in the journal %d times", texts[i], count)
		}
	}
}

// Each way in answers without another prompt.
func TestHarnessTextAfterSettledStartsNextRun(t *testing.T) {
	for name, send := range map[string]func(agent *harnessAgent) error{
		"prompt": func(agent *harnessAgent) error { return agent.Prompt(context.Background(), "go on", nil) },
		"follow-up": func(agent *harnessAgent) error {
			return agent.FollowUpAs(context.Background(), HarnessPersonOrigin(), "go on")
		},
		"steer": func(agent *harnessAgent) error {
			return agent.SteerAs(context.Background(), HarnessPersonOrigin(), "go on")
		},
	} {
		t.Run(name, func(t *testing.T) {
			world, agent, log, release := newHarnessTestSettled(t, "second answer")
			defer release()
			if err := send(agent); err != nil {
				t.Fatal(err)
			}
			if requests := len(world.router.made()); requests != 1 {
				t.Fatalf("the next run started before the settled one ended: %d requests", requests)
			}
			release()
			log.until(t, HarnessEventAgentSettled)
			harnessTestIdle(t, agent)
			requests := world.router.made()
			if len(requests) != 2 {
				t.Fatalf("%d requests", len(requests))
			}
			if last := requests[1].Messages[len(requests[1].Messages)-1]; last.Text() != "go on" {
				t.Fatalf("the next run is asked %q", last.Text())
			}
			if counts := world.journal.countTexts(agent.run.Id(), "go on"); counts[0] != 1 {
				t.Fatalf("in the journal %d times", counts[0])
			}
			if steering, followUps := agent.queues(); len(steering)+len(followUps) != 0 {
				t.Fatalf("still queued: %v %v", steering, followUps)
			}
		})
	}
}

// The first starts the run and the others join it as follow-ups do, in the order they came, a prompt's image with it.
func TestHarnessTextsAfterSettledKeepTheirOrder(t *testing.T) {
	world, agent, log, release := newHarnessTestSettled(t, "to the first", "to the others")
	defer release()
	if err := agent.Prompt(t.Context(), "first", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.FollowUpAs(t.Context(), HarnessPersonOrigin(), "second"); err != nil {
		t.Fatal(err)
	}
	if err := agent.Prompt(t.Context(), "third", [][]byte{[]byte("\x89PNG")}); err != nil {
		t.Fatal(err)
	}
	if _, followUps := agent.queues(); !slices.Equal(followUps, []string{"first", "second", "third"}) {
		t.Fatalf("queued %v", followUps)
	}
	release()
	log.until(t, HarnessEventAgentSettled)
	harnessTestIdle(t, agent)
	requests := world.router.made()
	if len(requests) != 3 {
		t.Fatalf("%d requests", len(requests))
	}
	if last := requests[1].Messages[len(requests[1].Messages)-1]; last.Text() != "first" {
		t.Fatalf("the next run starts with %q", last.Text())
	}
	asked := []string{}
	for _, message := range requests[2].Messages {
		if text := message.Text(); message.Role == InferRoleUser && slices.Contains([]string{"first", "second", "third"}, text) {
			asked = append(asked, text)
		}
	}
	if !slices.Equal(asked, []string{"first", "second", "third"}) {
		t.Fatalf("asked %v", asked)
	}
	if counts := world.journal.countTexts(agent.run.Id(), "first", "second", "third"); !slices.Equal(counts, []int{1, 1, 1}) {
		t.Fatalf("in the journal %v times", counts)
	}
}

// A hook of the settled run that prompts gets its answer at once and never holds the run's end.
func TestHarnessSettledHookPrompts(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	once, prompted := sync.Once{}, make(chan error, 1)
	world.harness.turnHooks = append(slices.Clone(world.harness.turnHooks), &harnessTestSettledHook{settled: func(agent HarnessAgent) {
		once.Do(func() { prompted <- agent.Prompt(context.Background(), "and now this", nil) })
	}})
	world.router.script(harnessTextCall("first answer"), harnessTextCall("second answer"))
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "start", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	log.until(t, HarnessEventAgentSettled)
	if err := <-prompted; err != nil {
		t.Fatal(err)
	}
	harnessTestIdle(t, agent)
	if requests := len(world.router.made()); requests != 2 {
		t.Fatalf("%d requests", requests)
	}
}

// Nothing starts by itself after a stop: each way in is refused until the stopped run has ended, and what was taken
// before it stays queued and goes with what the person sends next.
func TestHarnessStopAfterSettledStartsNothing(t *testing.T) {
	world, agent, log, release := newHarnessTestSettled(t, "to the next one", "to what was kept")
	defer release()
	if err := agent.Prompt(t.Context(), "kept", nil); err != nil {
		t.Fatal(err)
	}
	agent.Abort()
	for name, err := range map[string]error{
		"prompt":    agent.Prompt(t.Context(), "after the stop", nil),
		"follow-up": agent.FollowUpAs(t.Context(), HarnessPersonOrigin(), "after the stop"),
		"steer":     agent.SteerAs(t.Context(), HarnessPersonOrigin(), "after the stop"),
	} {
		if !errors.Is(err, ErrHarnessAgentRunning) || !errors.Is(err, ErrHarnessAgentStopping) {
			t.Fatalf("a %s after the stop: %v", name, err)
		}
	}
	release()
	harnessTestIdle(t, agent)
	if requests := len(world.router.made()); requests != 1 || agent.Running() {
		t.Fatalf("%d requests, running %v", requests, agent.Running())
	}
	if _, followUps := agent.queues(); !slices.Equal(followUps, []string{"kept"}) {
		t.Fatalf("queued %v", followUps)
	}
	if err := agent.FollowUpAs(t.Context(), HarnessPersonOrigin(), "next"); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	harnessTestIdle(t, agent)
	requests := world.router.made()
	if len(requests) != 3 {
		t.Fatalf("%d requests", len(requests))
	}
	if last := requests[1].Messages[len(requests[1].Messages)-1]; last.Text() != "next" {
		t.Fatalf("the person's next text comes after %q", last.Text())
	}
	if counts := world.journal.countTexts(agent.run.Id(), "kept", "next", "after the stop"); !slices.Equal(counts, []int{1, 1, 0}) {
		t.Fatalf("in the journal %v times", counts)
	}
}

// Two follow-ups at once to an idle agent are one run with both texts, in their order.
func TestHarnessFollowUpsStartIdleAgent(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	release := make(chan struct{})
	first := harnessTextCall("to the first")
	first.release = release
	world.router.script(first, harnessTextCall("to the second"))
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	for _, text := range []string{"first", "second"} {
		if err := agent.FollowUpAs(t.Context(), HarnessPersonOrigin(), text); err != nil {
			t.Fatal(err)
		}
	}
	close(release)
	starts := 0
	for _, event := range log.until(t, HarnessEventAgentSettled) {
		if event.Type == HarnessEventAgentStart {
			starts += 1
		}
	}
	harnessTestIdle(t, agent)
	requests := world.router.made()
	if starts != 1 || len(requests) != 2 {
		t.Fatalf("%d runs, %d requests", starts, len(requests))
	}
	for i, text := range []string{"first", "second"} {
		if last := requests[i].Messages[len(requests[i].Messages)-1]; last.Text() != text {
			t.Fatalf("request %d asks %q", i, last.Text())
		}
	}
	if counts := world.journal.countTexts(agent.run.Id(), "first", "second"); !slices.Equal(counts, []int{1, 1}) {
		t.Fatalf("in the journal %v times", counts)
	}
}

// Only a person's own text starts an idle agent. A program's, an agent's, a schedule's and that of nobody the core can
// name wait for the next prompt, and so does what a hook writes as if the person had.
func TestHarnessOtherFollowUpsWaitForPrompt(t *testing.T) {
	for name, send := range map[string]func(agent *harnessAgent) error{
		"agent": func(agent *harnessAgent) error {
			return agent.FollowUpAs(context.Background(), HarnessRunOrigin(NewId(), NewId(), false), "go on")
		},
		"unknown": func(agent *harnessAgent) error {
			return agent.FollowUpAs(context.Background(), HarnessUnknownOrigin("an extension"), "go on")
		},
		"none":         func(agent *harnessAgent) error { return agent.FollowUpAs(context.Background(), nil, "go on") },
		"hook":         func(agent *harnessAgent) error { agent.FollowUp("go on"); return nil },
		"hook's steer": func(agent *harnessAgent) error { agent.Steer("go on"); return nil },
		"agent's steer": func(agent *harnessAgent) error {
			return agent.SteerAs(context.Background(), HarnessRunOrigin(NewId(), NewId(), false), "go on")
		},
	} {
		t.Run(name, func(t *testing.T) {
			world := newHarnessTestWorld(t, nil, nil, nil)
			agent := world.agent(t, nil).(*harnessAgent)
			if err := send(agent); err != nil {
				t.Fatal(err)
			}
			steering, followUps := agent.queues()
			if agent.Running() || len(world.router.made()) != 0 || !slices.Equal(append(steering, followUps...), []string{"go on"}) {
				t.Fatalf("running %v, queued %v %v", agent.Running(), steering, followUps)
			}
		})
	}
	// a schedule's text without its checked launch is refused as before
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	if err := agent.FollowUpAs(t.Context(), &HarnessOrigin{Kind: HarnessOriginSchedule}, "go on"); !errors.Is(err, ErrProgramScheduleRefused) || agent.Running() {
		t.Fatalf("a schedule's follow-up: %v", err)
	}
}

// A follow-up to an idle agent whose budget is spent is refused where a prompt is, before the router sees it, and says
// the same.
func TestHarnessFollowUpBudgetSpent(t *testing.T) {
	refusals := []string{}
	for _, send := range []func(agent *harnessAgent) error{
		func(agent *harnessAgent) error { return agent.Prompt(context.Background(), "second", nil) },
		func(agent *harnessAgent) error {
			return agent.FollowUpAs(context.Background(), HarnessPersonOrigin(), "second")
		},
	} {
		world := newHarnessTestWorld(t, nil, nil, nil)
		agent := world.agent(t, &HarnessAgentSpec{Budget: &HarnessBudget{Id: NewId(), RunNanoUsd: harnessRunBudgetTestWorstCase}}).(*harnessAgent)
		log := harnessCollect(t, agent)
		world.router.script(harnessRunBudgetTextCall("one", harnessRunBudgetTestCharge))
		if stop, message := harnessRunBudgetPrompt(t, agent, log, "first"); stop != HarnessStopEnded {
			t.Fatalf("a call within the budget stopped %q: %s", stop, message)
		}
		if err := send(agent); err != nil {
			t.Fatal(err)
		}
		events := log.until(t, HarnessEventAgentSettled)
		harnessTestIdle(t, agent)
		message := ""
		events[len(events)-1].Decode("errorMessage", &message)
		if stop := harnessStopReason(events[len(events)-1]); stop != HarnessStopError || !harnessRunBudgetRefusal(message) || len(world.router.made()) != 1 {
			t.Fatalf("stopped %q after %d requests: %s", stop, len(world.router.made()), message)
		}
		refusals = append(refusals, message)
	}
	if refusals[0] != refusals[1] {
		t.Fatalf("a prompt says %q, a follow-up %q", refusals[0], refusals[1])
	}
}

// A closed agent takes nothing more, and what it kept never runs.
func TestHarnessCloseAfterSettledStartsNothing(t *testing.T) {
	world, agent, _, release := newHarnessTestSettled(t)
	defer release()
	if err := agent.Prompt(t.Context(), "kept", nil); err != nil {
		t.Fatal(err)
	}
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		agent.Close()
	}()
	for !agent.isClosed() {
		time.Sleep(time.Millisecond)
	}
	if err := agent.Prompt(t.Context(), "after the close", nil); !errors.Is(err, ErrHarnessAgentClosed) {
		t.Fatalf("a prompt after the close: %v", err)
	}
	release()
	<-closed
	if requests := len(world.router.made()); requests != 1 {
		t.Fatalf("%d requests", requests)
	}
}

// What was queued while a run worked waits for the person where that run failed, as before.
func TestHarnessQueuedTextStaysAfterFailedRun(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	if _, err := agent.startRun(); err != nil {
		t.Fatal(err)
	}
	if err := agent.FollowUpAs(t.Context(), HarnessPersonOrigin(), "later"); err != nil {
		t.Fatal(err)
	}
	agent.stateLock.Lock()
	agent.lastStopReason = HarnessStopError
	agent.stateLock.Unlock()
	agent.markSettled()
	agent.endRun()
	if _, followUps := agent.queues(); agent.Running() || len(followUps) != 1 || len(world.router.made()) != 0 {
		t.Fatalf("running %v, queued %v", agent.Running(), followUps)
	}
}

// Nothing follows a schedule's run that didn't end well: a prompt is refused as before, a follow-up waits, and the
// schedule ends with that run's outcome.
func TestHarnessScheduleFailedStartsNothing(t *testing.T) {
	for name, fail := range map[string]func(agent *harnessAgent, schedule *programScheduledRun){
		"failed delivery": func(agent *harnessAgent, schedule *programScheduledRun) { agent.failedDelivery = &HarnessReview{} },
		"stopped": func(agent *harnessAgent, schedule *programScheduledRun) {
			agent.run.schedule, agent.lastStopReason = schedule, HarnessStopError
		},
	} {
		t.Run(name, func(t *testing.T) {
			world, agent, _, release := newHarnessTestSettled(t)
			defer release()
			schedule := &programScheduledRun{}
			schedule.life.started, schedule.life.pending = true, 1
			agent.stateLock.Lock()
			fail(agent, schedule)
			scheduled := agent.run.schedule != nil
			agent.stateLock.Unlock()
			if err := agent.Prompt(t.Context(), "taken", nil); !errors.Is(err, ErrHarnessAgentRunning) || errors.Is(err, ErrHarnessAgentStopping) {
				t.Fatalf("a prompt: %v", err)
			}
			if err := agent.FollowUpAs(t.Context(), HarnessPersonOrigin(), "waits"); err != nil {
				t.Fatal(err)
			}
			release()
			harnessTestIdle(t, agent)
			if _, followUps := agent.queues(); agent.Running() || len(world.router.made()) != 1 || !slices.Equal(followUps, []string{"waits"}) {
				t.Fatalf("running %v, %d requests, queued %v", agent.Running(), len(world.router.made()), followUps)
			}
			if !scheduled {
				return
			}
			// endRun leaves the schedule after the agent is idle
			for deadline := time.Now().Add(testScaled(30 * time.Second)); ; time.Sleep(time.Millisecond) {
				schedule.life.stateLock.Lock()
				pending, outcome := schedule.life.pending, schedule.life.outcome
				schedule.life.stateLock.Unlock()
				if pending == 0 && errors.Is(outcome, ErrProgramScheduledStopped) {
					return
				}
				if time.Now().After(deadline) {
					t.Fatalf("the schedule has %d pending, outcome %v", pending, outcome)
				}
			}
		})
	}
}

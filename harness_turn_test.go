//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Parallel calls start in call order and end as they settle: the second call settles first, its end ahead of the
// first's, and the results are journaled and emitted in call order.
func TestHarnessParallelToolsStartInCallOrder(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	firstRelease := make(chan struct{})
	tools := map[string]*HarnessToolSpec{
		"slow": harnessLoopIndependentRead("slow", func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			<-firstRelease
			return &HarnessToolResult{Text: "slow done", Trust: HarnessToolTrusted}, nil
		}),
		"fast": harnessLoopIndependentRead("fast", func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "fast done", Trust: HarnessToolTrusted}, nil
		}),
	}
	world := newHarnessTestWorld(t, router, tools, nil)
	router.script(harnessToolsCall([3]string{"call_1", "slow", `{}`}, [3]string{"call_2", "fast", `{}`}), harnessTextCall("ok"))
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	agent.Prompt(context.Background(), "go", nil)
	// the first call is held until an end went out, which only the second's can be; its Execute returning is not
	// enough, since its end is emitted after it returns
	events := log.until(t, HarnessEventToolExecutionEnd)
	close(firstRelease)
	events = append(events, log.until(t, HarnessEventAgentSettled)...)
	sequence := []string{}
	for _, event := range events {
		switch event.Type {
		case HarnessEventToolExecutionStart, HarnessEventToolExecutionEnd:
			id := ""
			event.Decode("toolCallId", &id)
			sequence = append(sequence, string(event.Type)+":"+id)
		case HarnessEventMessageEnd:
			if message := event.Message(); message.Role() == HarnessPiRoleToolResult {
				sequence = append(sequence, "result:"+message.ToolCallId())
			}
		}
	}
	want := []string{"tool_execution_start:call_1", "tool_execution_start:call_2", "tool_execution_end:call_2",
		"tool_execution_end:call_1", "result:call_1", "result:call_2"}
	if !slices.Equal(sequence, want) {
		t.Fatalf("got %v\nwant %v", sequence, want)
	}
}

// Unkeyed calls touch everything. Even with mixed legacy modes, each follows the earlier result.
func TestHarnessSequentialToolMakesBatchSequential(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	var stateLock sync.Mutex
	running := 0
	overlapped := false
	execute := func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
		stateLock.Lock()
		running += 1
		overlapped = overlapped || 1 < running
		stateLock.Unlock()
		defer func() {
			stateLock.Lock()
			running -= 1
			stateLock.Unlock()
		}()
		return &HarnessToolResult{Text: "ok", Trust: HarnessToolTrusted}, nil
	}
	tools := map[string]*HarnessToolSpec{
		"ordered": harnessLoopTool("ordered", HarnessToolSequential, HarnessToolTierRead, execute),
		"free":    harnessLoopTool("free", "", HarnessToolTierRead, execute),
	}
	world := newHarnessTestWorld(t, router, tools, nil)
	router.script(harnessToolsCall([3]string{"call_1", "free", `{}`}, [3]string{"call_2", "ordered", `{}`},
		[3]string{"call_3", "free", `{}`}), harnessTextCall("ok"))
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	agent.Prompt(context.Background(), "go", nil)
	events := log.until(t, HarnessEventAgentSettled)
	sequence := []string{}
	for _, event := range events {
		switch event.Type {
		case HarnessEventToolExecutionStart:
			sequence = append(sequence, "start")
		case HarnessEventToolExecutionEnd:
			sequence = append(sequence, "end")
		case HarnessEventMessageEnd:
			if event.Message().Role() == HarnessPiRoleToolResult {
				sequence = append(sequence, "result")
			}
		}
	}
	if want := strings.Repeat("start end result ", 3); strings.Join(sequence, " ")+" " != want || overlapped {
		t.Fatalf("a sequential batch: %v (overlapped %v)", sequence, overlapped)
	}
}

// A response cut by length fails every tool call it carries, none run, and the turn goes on.
func TestHarnessLengthStopFailsToolCalls(t *testing.T) {
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	entry.MaxOutput = 100
	router := newHarnessScriptedRouter(t, entry)
	ran := false
	tools := map[string]*HarnessToolSpec{"write_it": harnessLoopTool("write_it", "", HarnessToolTierWrite,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			ran = true
			return &HarnessToolResult{Text: "wrote", Trust: HarnessToolTrusted}, nil
		})}
	world := newHarnessTestWorld(t, router, tools, nil)
	cut := harnessToolsCall([3]string{"call_1", "write_it", `{"content":"half`}, [3]string{"call_2", "write_it", `{}`})
	// the usage reaches the model's output maximum
	for _, event := range cut.events {
		if event.Kind == InferEventUsage {
			event.Usage.OutputTokens = 100
		}
	}
	router.script(cut, harnessTextCall("retrying properly"))
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	agent.Prompt(context.Background(), "write", nil)
	events := log.until(t, HarnessEventAgentSettled)
	failed := 0
	for _, event := range events {
		if event.Type == HarnessEventMessageEnd {
			message := event.Message()
			if message.Role() == HarnessPiRoleAssistant && 0 < len(message.ToolCalls()) && message.StopReason() != HarnessPiStopLength {
				t.Fatalf("the cut response's stop reason: %q", message.StopReason())
			}
			if message.Role() == HarnessPiRoleToolResult && message.IsError() && strings.Contains(message.Text(), "output token limit") {
				failed += 1
			}
		}
	}
	if ran || failed != 2 {
		t.Fatalf("a cut response's calls: ran %v, %d failed", ran, failed)
	}
}

// A provider that says a token limit cut its answer is believed far below the maximum the catalog names: the calls of the
// cut response run nothing, and a cut final answer is continued rather than taken for the run's end.
func TestHarnessLengthStopTheProviderNames(t *testing.T) {
	ran := false
	tools := map[string]*HarnessToolSpec{"write_it": harnessLoopTool("write_it", "", HarnessToolTierWrite,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			ran = true
			return &HarnessToolResult{Text: "wrote", Trust: HarnessToolTrusted}, nil
		})}
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh))
	world := newHarnessTestWorld(t, router, tools, nil)
	called, cut := harnessToolsCall([3]string{"call_1", "write_it", `{}`}), harnessTextCall("half an")
	for _, scripted := range []*harnessScriptedCall{called, cut} {
		for _, event := range scripted.events {
			if event.Kind == InferEventUsage {
				event.Usage.outputCut = true
			}
		}
	}
	router.script(called, cut, harnessTextCall("answer"))
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	agent.Prompt(context.Background(), "write", nil)
	stops := []string{}
	failed := 0
	for _, event := range log.until(t, HarnessEventAgentSettled) {
		if event.Type != HarnessEventMessageEnd {
			continue
		}
		message := event.Message()
		switch message.Role() {
		case HarnessPiRoleAssistant:
			stops = append(stops, message.StopReason())
		case HarnessPiRoleToolResult:
			if message.IsError() && strings.Contains(message.Text(), "output token limit") {
				failed += 1
			}
		}
	}
	if ran || failed != 1 || !slices.Equal(stops, []string{HarnessPiStopLength, HarnessPiStopLength, HarnessPiStopStop}) {
		t.Fatalf("the tool ran %v, %d calls failed, the responses stopped %v", ran, failed, stops)
	}
}

// A prompt's calls all read one prompt count, steered or not; a follow-up taken up once no work remains is another
// prompt, and so is the person's next.
func TestHarnessRunPromptCount(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	counts := []uint64{}
	var agent HarnessAgent
	tools := map[string]*HarnessToolSpec{"count": harnessLoopTool("count", HarnessToolSequential, HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			call, _ := HarnessCallFromContext(ctx)
			counts = append(counts, call.Run().PromptCount())
			if len(counts) == 1 {
				agent.Steer("and again")
				agent.FollowUp("then this")
			}
			return &HarnessToolResult{Text: "counted", Trust: HarnessToolTrusted}, nil
		})}
	world := newHarnessTestWorld(t, router, tools, nil)
	count := func() { router.script(harnessToolsCall([3]string{"call", "count", `{}`})) }
	// the first prompt: a call, a steered one, and its close; the follow-up's call and close; the next prompt's
	count()
	count()
	router.script(harnessTextCall("done"))
	count()
	router.script(harnessTextCall("done too"))
	count()
	router.script(harnessTextCall("done again"))
	agent = world.agent(t, nil)
	log := harnessCollect(t, agent)
	for _, prompt := range []string{"go", "go on"} {
		if err := agent.Prompt(context.Background(), prompt, nil); err != nil {
			t.Fatal(err)
		}
		log.until(t, HarnessEventAgentSettled)
		if err := agent.WaitForIdle(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(counts, []uint64{1, 1, 2, 3}) {
		t.Errorf("the prompt counts: %v", counts)
	}
}

// MaxTurnCount turns per prompt end the run with stop reason max_turns.
func TestHarnessMaxTurnsStops(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	tools := map[string]*HarnessToolSpec{"again": harnessLoopTool("again", "", HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "again", Trust: HarnessToolTrusted}, nil
		})}
	world := newHarnessTestWorld(t, router, tools, nil)
	for i := 0; i < 5; i += 1 {
		router.script(harnessToolsCall([3]string{"call", "again", `{}`}))
	}
	agent := world.agent(t, &HarnessAgentSpec{MaxTurnCount: 3})
	log := harnessCollect(t, agent)
	agent.Prompt(context.Background(), "loop", nil)
	events := log.until(t, HarnessEventAgentSettled)
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopMaxTurns {
		t.Fatalf("stop reason %q", reason)
	}
	if requests := len(router.made()); requests != 3 {
		t.Fatalf("%d requests for 3 turns", requests)
	}
	turnStarts, turnEnds := 0, 0
	for _, event := range events {
		switch event.Type {
		case HarnessEventTurnStart:
			turnStarts += 1
		case HarnessEventTurnEnd:
			turnEnds += 1
		}
	}
	if turnStarts != 3 || turnEnds != 3 {
		t.Fatalf("%d turn starts, %d turn ends", turnStarts, turnEnds)
	}
}

// A drained follow-up gets its own turn allowance in the same run. Its tool and steer share that allowance.
func TestHarnessFollowUpGetsOwnTurnLimit(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	var agent HarnessAgent
	var toolPrompts []uint64
	tools := map[string]*HarnessToolSpec{"again": harnessLoopTool("again", HarnessToolSequential, HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			toolPrompts = append(toolPrompts, agent.Run().PromptCount())
			agent.Steer("continue the same follow-up")
			return &HarnessToolResult{Text: "again", Trust: HarnessToolTrusted}, nil
		})}
	world := newHarnessTestWorld(t, router, tools, nil)
	release := make(chan struct{})
	first := harnessTextCall("first prompt done")
	first.release = release
	router.script(first, harnessToolsCall([3]string{"call_1", "again", "{}"}), harnessTextCall("past the cap"))
	agent = world.agent(t, &HarnessAgentSpec{MaxTurnCount: 1})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "start", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventMessageUpdate)
	if err := agent.FollowUpAs(t.Context(), HarnessPersonOrigin(), "start the follow-up"); err != nil {
		t.Fatal(err)
	}
	close(release)
	events := log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopMaxTurns {
		t.Fatalf("stop reason %q", reason)
	}
	requests := router.made()
	if len(requests) != 2 {
		t.Fatalf("%d requests for two prompts with one turn each", len(requests))
	}
	if agent.Run().PromptCount() != 2 || !slices.Equal(toolPrompts, []uint64{2}) {
		t.Fatalf("prompt count %d, tool prompts %v", agent.Run().PromptCount(), toolPrompts)
	}
	messages := requests[1].Messages
	if len(messages) == 0 {
		t.Fatal("the second request has no messages")
	}
	if last := messages[len(messages)-1]; last.Role != InferRoleUser || last.Text() != "start the follow-up" {
		t.Fatalf("the second request ends with %s %q", last.Role, last.Text())
	}
}

// On a phone the loop starts no item while the app is in the background: a batch pauses at the call boundary, the run
// settling with stop reason backgrounded, and Resume runs what is left, from where it stopped.
func TestHarnessPhonePausesAtItemBoundary(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	foreground := &harnessTestForeground{foreground: true}
	ran := []string{}
	var ranLock sync.Mutex
	tools := map[string]*HarnessToolSpec{"step": harnessLoopTool("step", HarnessToolSequential, HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			ranLock.Lock()
			ran = append(ran, string(args))
			first := len(ran) == 1
			ranLock.Unlock()
			if first {
				// the app leaves the foreground during the first call
				foreground.set(false)
			}
			return &HarnessToolResult{Text: "stepped", Trust: HarnessToolTrusted}, nil
		})}
	world := newHarnessTestWorld(t, router, tools, &HarnessArgs{Foreground: foreground})
	router.script(harnessToolsCall([3]string{"call_1", "step", `{"n":1}`}, [3]string{"call_2", "step", `{"n":2}`}),
		harnessTextCall("both steps done"))
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	agent.Prompt(context.Background(), "two steps", nil)
	events := log.until(t, HarnessEventAgentSettled)
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopBackgrounded {
		t.Fatalf("stop reason %q", reason)
	}
	ranLock.Lock()
	if !slices.Equal(ran, []string{`{"n":1}`}) {
		t.Fatalf("ran %v before pausing", ran)
	}
	ranLock.Unlock()
	if len(router.made()) != 1 {
		t.Fatalf("%d requests before resuming", len(router.made()))
	}
	foreground.set(true)
	// the run may still look once whether the app came back, and then takes itself up
	if err := agent.(*harnessAgent).Resume(context.Background()); err != nil && !errors.Is(err, ErrHarnessAgentRunning) {
		t.Fatal(err)
	}
	events = log.until(t, HarnessEventAgentSettled)
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopEnded {
		t.Fatalf("after resuming, stop reason %q", reason)
	}
	ranLock.Lock()
	defer ranLock.Unlock()
	if !slices.Equal(ran, []string{`{"n":1}`, `{"n":2}`}) || len(router.made()) != 2 {
		t.Fatalf("after resuming: ran %v, %d requests", ran, len(router.made()))
	}
	// the second request carries both results, in call order
	messages := router.made()[1].Messages
	if messages[len(messages)-1].ToolCallId != "call_2" || messages[len(messages)-2].ToolCallId != "call_1" {
		t.Fatal("the resumed request does not carry both results in call order")
	}
}

// Background checks spend no turn, and the resumed prompt keeps the turn it already used.
func TestHarnessForegroundResumeKeepsPreModelTurnCount(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	foreground := &harnessTestForeground{foreground: true}
	tools := map[string]*HarnessToolSpec{"again": harnessLoopTool("again", "", HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "again", Trust: HarnessToolTrusted}, nil
		})}
	world := newHarnessTestWorld(t, router, tools, &HarnessArgs{Foreground: foreground})
	first := harnessTextCall("ready for the steer")
	first.release = make(chan struct{})
	router.script(first, harnessToolsCall([3]string{"call_1", "again", "{}"}), harnessTextCall("past the cap"))
	agent := world.agent(t, &HarnessAgentSpec{MaxTurnCount: 2})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "start", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventMessageUpdate)
	agent.Steer("continue this prompt")
	foreground.set(false)
	close(first.release)
	waitHarnessTurnStop(t, agent, log, HarnessStopBackgrounded)
	for range 2 {
		if err := agent.Resume(t.Context()); err != nil {
			t.Fatal(err)
		}
		waitHarnessTurnStop(t, agent, log, HarnessStopBackgrounded)
	}
	if requests := len(router.made()); requests != 1 {
		t.Fatalf("%d requests before foreground", requests)
	}
	foreground.set(true)
	if err := agent.Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	waitHarnessTurnStop(t, agent, log, HarnessStopMaxTurns)
	requests := router.made()
	if len(requests) != 2 || agent.Run().PromptCount() != 1 {
		t.Fatalf("%d requests and %d prompts after resume", len(requests), agent.Run().PromptCount())
	}
	steers := 0
	for _, message := range requests[1].Messages {
		if message.Role == InferRoleUser && message.Text() == "continue this prompt" {
			steers++
		}
	}
	results := harnessJournaledToolCallIds(world.journal, agent.Run().Id())
	if steers != 1 || !slices.Equal(results, []string{"call_1"}) {
		t.Fatalf("after resume: %d steers and tool results %v", steers, results)
	}
}

// The cap wins at the next model boundary when the app also left the foreground.
func TestHarnessForegroundCapPrecedesPause(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	foreground := &harnessTestForeground{foreground: true}
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Foreground: foreground})
	first := harnessTextCall("now at the cap")
	first.release = make(chan struct{})
	router.script(first, harnessTextCall("past the cap"))
	agent := world.agent(t, &HarnessAgentSpec{MaxTurnCount: 1})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "start", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventMessageUpdate)
	agent.Steer("continue this prompt")
	foreground.set(false)
	close(first.release)
	waitHarnessTurnStop(t, agent, log, HarnessStopMaxTurns)
	foreground.set(true)
	if err := agent.Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	if agent.Running() || len(router.made()) != 1 {
		t.Fatalf("the capped prompt resumed with %d requests", len(router.made()))
	}
}

// Repeated pauses in a sequential batch keep its completed prefix and the same counted model turn.
func TestHarnessForegroundResumeKeepsSequentialTurnCount(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	foreground := &harnessTestForeground{foreground: true}
	tools := map[string]*HarnessToolSpec{"step": harnessLoopTool("step", HarnessToolSequential, HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			if string(args) != `{"n":3}` {
				foreground.set(false)
			}
			return &HarnessToolResult{Text: "stepped", Trust: HarnessToolTrusted}, nil
		})}
	world := newHarnessTestWorld(t, router, tools, &HarnessArgs{Foreground: foreground})
	router.script(harnessToolsCall([3]string{"call_1", "step", `{"n":1}`}, [3]string{"call_2", "step", `{"n":2}`},
		[3]string{"call_3", "step", `{"n":3}`}), harnessTextCall("past the cap"))
	agent := world.agent(t, &HarnessAgentSpec{MaxTurnCount: 1})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "three steps", nil); err != nil {
		t.Fatal(err)
	}
	events := waitHarnessTurnStop(t, agent, log, HarnessStopBackgrounded)
	for _, phase := range []struct {
		foreground bool
		stop       string
		completed  int
	}{
		{foreground: false, stop: HarnessStopBackgrounded, completed: 1},
		{foreground: true, stop: HarnessStopBackgrounded, completed: 2},
		{foreground: false, stop: HarnessStopBackgrounded, completed: 2},
		{foreground: true, stop: HarnessStopMaxTurns, completed: 3},
	} {
		foreground.set(phase.foreground)
		if err := agent.Resume(t.Context()); err != nil {
			t.Fatal(err)
		}
		events = append(events, waitHarnessTurnStop(t, agent, log, phase.stop)...)
		if results := harnessJournaledToolCallIds(world.journal, agent.Run().Id()); len(results) != phase.completed {
			t.Fatalf("%s: after resume got tool results %v, want %d", phase.stop, results, phase.completed)
		}
	}
	assertHarnessResumedToolTurn(t, world.journal, agent, events, []string{"call_1", "call_2", "call_3"})
	if len(router.made()) != 1 {
		t.Fatalf("the paused tool turn used %d model requests", len(router.made()))
	}
}

// Pausing before a parallel batch retains the assistant turn and starts each tool once on resume.
func TestHarnessForegroundResumeKeepsParallelTurnCount(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	foreground := &harnessTestForeground{foreground: true}
	tools := map[string]*HarnessToolSpec{"read_it": harnessLoopTool("read_it", "", HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "read", Trust: HarnessToolTrusted}, nil
		})}
	world := newHarnessTestWorld(t, router, tools, &HarnessArgs{Foreground: foreground})
	first := harnessToolsCall([3]string{"call_1", "read_it", "{}"}, [3]string{"call_2", "read_it", "{}"})
	first.release = make(chan struct{})
	router.script(first, harnessTextCall("past the cap"))
	agent := world.agent(t, &HarnessAgentSpec{MaxTurnCount: 1})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "read both", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventMessageUpdate)
	foreground.set(false)
	close(first.release)
	events = append(events, waitHarnessTurnStop(t, agent, log, HarnessStopBackgrounded)...)
	for _, event := range events {
		if event.Type == HarnessEventToolExecutionStart {
			t.Fatal("a parallel tool started in the background")
		}
	}
	foreground.set(true)
	if err := agent.Resume(t.Context()); err != nil {
		t.Fatal(err)
	}
	events = append(events, waitHarnessTurnStop(t, agent, log, HarnessStopMaxTurns)...)
	assertHarnessResumedToolTurn(t, world.journal, agent, events, []string{"call_1", "call_2"})
	if len(router.made()) != 1 {
		t.Fatalf("the paused batch used %d model requests", len(router.made()))
	}
}

// A refused busy resume keeps the pause, and two idle resumes start one cancellable continuation.
func TestHarnessForegroundResumeClaimsPauseOnce(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	foreground := &harnessTestForeground{}
	var agent HarnessAgent
	busy := make(chan error, 1)
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Foreground: foreground,
		Observer: func(agentId Id, event *HarnessEvent) {
			if event.Type == HarnessEventAgentSettled && harnessStopReason(event) == HarnessStopBackgrounded {
				// This observer runs on the old occurrence before it marks the agent idle.
				select {
				case busy <- agent.Resume(context.Background()):
				default:
				}
			}
		}})
	held := harnessTextCall("stop while streaming")
	held.release = make(chan struct{})
	router.script(held)
	agent = world.agent(t, &HarnessAgentSpec{MaxTurnCount: 1})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "start", nil); err != nil {
		t.Fatal(err)
	}
	waitHarnessTurnStop(t, agent, log, HarnessStopBackgrounded)
	select {
	case err := <-busy:
		if !errors.Is(err, ErrHarnessAgentRunning) {
			t.Fatalf("resume before idle: %v", err)
		}
	default:
		t.Fatal("no resume was attempted before idle")
	}

	foreground.set(true)
	start := make(chan struct{})
	resumed := make(chan error, 2)
	for range 2 {
		go func() {
			<-start
			resumed <- agent.Resume(t.Context())
		}()
	}
	close(start)
	for range 2 {
		if err := <-resumed; err != nil {
			t.Fatal(err)
		}
	}
	log.until(t, HarnessEventMessageUpdate)
	agent.Abort()
	waitHarnessTurnStop(t, agent, log, HarnessStopAborted)
	if len(router.made()) != 1 || agent.Run().PromptCount() != 1 {
		t.Fatalf("resumed %d requests and %d prompts", len(router.made()), agent.Run().PromptCount())
	}
}

// Closing an idle app-paused prompt makes even a later foreground resume unavailable.
func TestHarnessClosedPausedPromptCannotResume(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	foreground := &harnessTestForeground{}
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Foreground: foreground})
	router.script(harnessTextCall("closed prompt resumed"))
	agent := world.agent(t, &HarnessAgentSpec{MaxTurnCount: 1})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(t.Context(), "start", nil); err != nil {
		t.Fatal(err)
	}
	waitHarnessTurnStop(t, agent, log, HarnessStopBackgrounded)
	agent.Close()
	foreground.set(true)
	if err := agent.Resume(t.Context()); !errors.Is(err, ErrHarnessAgentClosed) {
		t.Fatalf("resume after close: %v", err)
	}
	if agent.Running() || len(router.made()) != 0 {
		t.Fatal("the closed prompt still has work")
	}
}

// Waits for the stop event and for the occurrence to release its running state.
func waitHarnessTurnStop(t *testing.T, agent HarnessAgent, log *harnessEventLog, expected string) []*HarnessEvent {
	t.Helper()
	events := log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	settled := events[len(events)-1]
	if reason := harnessStopReason(settled); reason != expected {
		var message string
		settled.Decode("errorMessage", &message)
		t.Fatalf("stop reason %q %q, want %q", reason, message, expected)
	}
	return events
}

// The tool results kept by the journal in append order.
func harnessJournaledToolCallIds(journal *harnessTestJournal, runId Id) []string {
	journal.stateLock.Lock()
	defer journal.stateLock.Unlock()
	var result []string
	for _, id := range journal.order {
		if node := journal.runNodes[runId][id]; node != nil {
			if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleToolResult {
				result = append(result, message.ToolCallId())
			}
		}
	}
	return result
}

// Checks that the resumed tool turn settled once, with each start and each journaled result in call order.
func assertHarnessResumedToolTurn(t *testing.T, journal *harnessTestJournal, agent HarnessAgent, events []*HarnessEvent, expected []string) {
	t.Helper()
	var starts []string
	turns := 0
	for _, event := range events {
		switch event.Type {
		case HarnessEventToolExecutionStart:
			var id string
			event.Decode("toolCallId", &id)
			starts = append(starts, id)
		case HarnessEventTurnEnd:
			turns++
		}
	}
	results := harnessJournaledToolCallIds(journal, agent.Run().Id())
	if turns != 1 || agent.Run().PromptCount() != 1 || !slices.Equal(starts, expected) || !slices.Equal(results, expected) {
		t.Fatalf("resumed %d turns, %d prompts, tool starts %v and results %v", turns, agent.Run().PromptCount(), starts, results)
	}
}

// A model without a TEE gets its label right after its message starts, with no result; for a TEE's model the verified
// result alone says it, so a message the seller proved nothing for shows no label of its own.
func TestHarnessMessageCarriesItsLabelWithoutATee(t *testing.T) {
	for _, test := range []struct {
		label ComputeLabel
		want  []string
	}{
		{label: ComputeLabelNone, want: []string{"none"}},
		{label: ComputeLabelAp, want: []string{}},
		{label: ComputeLabelA1, want: []string{}},
	} {
		router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", test.label, InferEffortHigh))
		world := newHarnessTestWorld(t, router, nil, nil)
		router.script(harnessTextCall("Noted."))
		agent := world.agent(t, nil)
		log := harnessCollect(t, agent)
		if err := agent.Prompt(t.Context(), "Note this.", nil); err != nil {
			t.Fatal(err)
		}
		events := log.until(t, HarnessEventAgentSettled)
		labels := []string{}
		for i, event := range events {
			if event.Type != HarnessEventAttestation {
				continue
			}
			label, model := "", ""
			event.Decode("label", &label)
			event.Decode("model", &model)
			before := events[i-1]
			if model != harnessTestModel || event.Field("result") != nil || before.Type != HarnessEventMessageStart ||
				before.Message().Role() != HarnessPiRoleAssistant {
				t.Fatalf("%s: the label event %v for %q follows %s", test.label, event.FieldNames(), model, before.Type)
			}
			labels = append(labels, label)
		}
		if !slices.Equal(labels, test.want) {
			t.Fatalf("%s: the message's labels are %q", test.label, labels)
		}
	}
}

// A phone's foreground state as a test sets it.
type harnessTestForeground struct {
	stateLock  sync.Mutex
	foreground bool
}

func (self *harnessTestForeground) Foreground() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.foreground
}

func (self *harnessTestForeground) set(foreground bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.foreground = foreground
}

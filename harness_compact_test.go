//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The thresholds §7.4 gives: a 32k-token window compacts at 24,576 and keeps 8,192; a 200k window compacts at 183,616
// and keeps 20,000.
func TestHarnessCompactionThresholds(t *testing.T) {
	settings := DefaultHarnessSettings()
	if threshold, keep := harnessCompactionThresholds(settings, 32768); threshold != 24576 || keep != 8192 {
		t.Fatalf("32k: %d, %d", threshold, keep)
	}
	if threshold, keep := harnessCompactionThresholds(settings, 200000); threshold != 183616 || keep != 20000 {
		t.Fatalf("200k: %d, %d", threshold, keep)
	}

	// the cut never splits a call from its result: a kept span that would start at a tool result starts at its call
	message := func(role string) *harnessContextNode {
		var piMessage *HarnessPiMessage
		switch role {
		case "user":
			piMessage = NewHarnessPiUserMessage("question", nil, 1)
		case "assistant":
			piMessage = NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: []*HarnessPiBlock{
				NewHarnessPiToolCallBlock(&HarnessPiToolCall{Id: "c", Name: "read", Arguments: []byte(`{}`)})}})
		case "result":
			piMessage = NewHarnessPiToolResultMessage("c", "read", nil, nil, false, 1)
		}
		return &harnessContextNode{entry: NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", testHarnessTime, piMessage), tokens: 1000}
	}
	nodes := []*harnessContextNode{message("user"), message("assistant"), message("result"), message("result"),
		message("user"), message("assistant"), message("result")}
	// keeping 1,000 tokens would start at the last call's result: the cut moves back to its call
	if cut := harnessCompactionCut(nodes, 1000); cut != 5 {
		t.Fatalf("cut at %d", cut)
	}
	// keeping 3,000 starts at the user message before it
	if cut := harnessCompactionCut(nodes, 3000); cut != 4 {
		t.Fatalf("cut at %d", cut)
	}
	// keeping 4,000 would start at a result of the first call: back to the call
	if cut := harnessCompactionCut(nodes, 4000); cut != 1 {
		t.Fatalf("cut at %d", cut)
	}
	// keeping everything leaves nothing to compact
	if cut := harnessCompactionCut(nodes, 100000); cut != 0 {
		t.Fatalf("cut at %d", cut)
	}

	// through the loop: a 32k window's context past 24,576 tokens compacts before the call, keeping its newest messages
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	entry.ContextWindow = 32768
	router := newHarnessScriptedRouter(t, entry)
	world := newHarnessTestWorld(t, router, nil, nil)
	router.script(harnessTextCall("first"), harnessTextCall("the summary of what came before"), harnessTextCall("after"))
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	// a 100,000-byte prompt takes 25,000 tokens
	agent.Prompt(context.Background(), strings.Repeat("a", 100000), nil)
	log.until(t, HarnessEventAgentSettled)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Prepare from the completed first exchange, before the next prompt.
	native := agent.(*harnessAgent)
	if err := native.compactIfDue(t.Context()); err != nil || native.ahead == nil {
		t.Fatalf("no summary ahead of the next call: %v", err)
	}
	select {
	case <-native.ahead.done:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	harnessPromptIdle(t, agent, "a short question")
	events := log.until(t, HarnessEventAgentSettled)
	compacted := false
	for _, event := range events {
		if event.Type == HarnessEventCompactionEnd {
			reason := ""
			event.Decode("reason", &reason)
			result := struct {
				Summary string `json:"summary"`
			}{}
			event.Decode("result", &result)
			compacted = reason == HarnessCompactionThreshold && strings.HasPrefix(result.Summary, "the summary of what came before\n\nThe person's words\n[result_read id ") && strings.Contains(result.Summary, "]\n"+strings.Repeat("a", 200))
		}
	}
	if !compacted {
		t.Fatalf("no threshold compaction: %v", harnessEventTypesOf(events))
	}
	requests := router.made()
	if len(requests) != 3 {
		t.Fatalf("%d requests", len(requests))
	}
	// the compaction call's context is exactly what it replaced: the long prompt and the first answer, then the
	// instruction
	compaction := requests[1]
	last := compaction.Messages[len(compaction.Messages)-1]
	if !strings.HasPrefix(last.Text(), "Summarize the conversation above") || len(compaction.Tools) != 0 {
		t.Fatalf("the compaction call ends with %q", last.Text())
	}
	// the next call carries the summary and the kept messages, and not the long prompt
	after := requests[2]
	for _, message := range after.Messages {
		if strings.Contains(message.Text(), strings.Repeat("a", 1000)) {
			t.Fatal("the compacted prompt is still in the context")
		}
	}
	if !strings.Contains(after.Messages[1].Text(), "the summary of what came before") ||
		after.Messages[len(after.Messages)-1].Text() != "a short question" {
		t.Fatalf("after compaction: %q ... %q", after.Messages[1].Text(), after.Messages[len(after.Messages)-1].Text())
	}
}

// A continued run can replace its prior context on demand. Its summary sees
// both conversations, and the next turn uses just the summary and new input.
func TestHarnessManualCompactionAfterContinue(t *testing.T) {
	ctx := t.Context()
	const firstPrompt, firstAnswer = "Plan the rehearsal.", "Reserve the music room."
	const continuedPrompt, continuedAnswer = "When should we start?", "Start at three."
	const summary, instructions = "Rehearse in the music room at three.", "Keep the room and the start time."
	const nextPrompt = "Give me the short reminder."
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	router.script(harnessTextCall(firstAnswer), harnessTextCall(continuedAnswer), harnessTextCall(summary), harnessTextCall("Music room at three."))
	first := world.agent(t, nil)
	firstLog := harnessCollect(t, first)
	harnessPromptIdle(t, first, firstPrompt)
	firstLog.until(t, HarnessEventAgentSettled)
	if err := first.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	firstAgent := first.(*harnessAgent)
	var history []*HarnessPiEntry
	for _, node := range firstAgent.contextNodes {
		history = append(history, node.entry)
	}
	continued, err := world.harness.Continue(ctx, &HarnessAgentSpec{Model: harnessTestModel}, &HarnessContinuation{
		ParentRunId: first.Run().Id(), ParentNodeId: firstAgent.leafNodeId, Nodes: history,
	})
	if err != nil {
		t.Fatal(err)
	}
	log := harnessCollect(t, continued)
	harnessPromptIdle(t, continued, continuedPrompt)
	log.until(t, HarnessEventAgentSettled)
	if err := continued.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	if err := continued.Compact(ctx, instructions); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventCompactionEnd)
	end := events[len(events)-1]
	var reason string
	var result HarnessCompactionResult
	if !end.Decode("reason", &reason) || reason != HarnessCompactionManual || !end.Decode("result", &result) || result.Summary != summary+"\n\nThe person's words\n"+continuedPrompt {
		t.Fatal("manual compaction did not report the summary of the continued run")
	}
	// With no old messages retained, the journal entry names itself as the
	// first kept node and still links back to its previous leaf.
	entry := world.journal.node(continued.Run().Id(), result.FirstKeptEntryId)
	if entry == nil || entry.Entry.Type() != HarnessPiEntryCompaction {
		t.Fatal("the summary was not the first kept journal entry")
	}
	parentId, _ := entry.Entry.ParentId()
	parent := world.journal.node(continued.Run().Id(), parentId)
	if parent == nil || parent.Entry.Message() == nil || parent.Entry.Message().Text() != continuedAnswer {
		t.Fatal("the summary did not preserve the journal link to the previous answer")
	}

	harnessPromptIdle(t, continued, nextPrompt)
	events = log.until(t, HarnessEventAgentSettled)
	if harnessStopReason(events[len(events)-1]) != HarnessStopEnded {
		t.Fatal("the turn after compaction did not complete")
	}
	requests := router.made()
	if len(requests) != 4 {
		t.Fatalf("got %d model calls, want four", len(requests))
	}
	for _, expectation := range []struct {
		label string
		call  *InferRequest
		texts []string
	}{
		// each prompt opens with its situation note (harness_situation_prompt.go)
		{label: "summary call", call: requests[2], texts: []string{"situation", firstPrompt, firstAnswer, "situation", continuedPrompt, continuedAnswer, harnessCompactionInstruction + "\n\n" + instructions}},
		{label: "after compaction", call: requests[3], texts: []string{"Summary of the conversation so far:\n" + summary + "\n\nThe person's words\n" + continuedPrompt, "situation", nextPrompt}},
	} {
		messages := expectation.call.Messages
		if len(messages) != len(expectation.texts)+1 || messages[0].Role != InferRoleSystem {
			t.Fatalf("%s has %d messages or no system message", expectation.label, len(messages))
		}
		var texts []string
		for _, message := range messages[1:] {
			text := message.Text()
			if strings.HasPrefix(text, "Situation\n") {
				text = "situation"
			}
			texts = append(texts, text)
		}
		if !slices.Equal(texts, expectation.texts) {
			t.Fatalf("%s context = %q, want %q", expectation.label, texts, expectation.texts)
		}
	}
}

// A provider refusing a request as too large compacts the context (reason overflow) and calls again.
func TestHarnessCompactionOnTooLargeRefusal(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	// keep only the newest message, so the overflow's compaction replaces the rest
	settings := DefaultHarnessSettings()
	settings.CompactionKeepTokenCount = 1
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Settings: settings})
	router.script(harnessTextCall("first"), harnessTextCall("second"),
		&harnessScriptedCall{refuse: &InferError{Code: InferErrorContextLength, Model: harnessTestModel, Message: "too large"}},
		harnessTextCall("summary"), harnessTextCall("after the overflow"))
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	agent.Prompt(context.Background(), "one", nil)
	log.until(t, HarnessEventAgentSettled)
	harnessPromptIdle(t, agent, "two")
	log.until(t, HarnessEventAgentSettled)
	harnessPromptIdle(t, agent, "three")
	events := log.until(t, HarnessEventAgentSettled)
	reason := ""
	for _, event := range events {
		if event.Type == HarnessEventCompactionStart {
			event.Decode("reason", &reason)
		}
	}
	final := events[len(events)-4].Message()
	if reason != HarnessCompactionOverflow || final == nil || final.Text() != "after the overflow" ||
		harnessStopReason(events[len(events)-1]) != HarnessStopEnded {
		t.Fatalf("an overflow: reason %q, %v", reason, harnessEventTypesOf(events))
	}
}

// The device's own journal takes the compaction of a run of any length. The branch's first entry names each entry it
// replaced, thousands of short ids in a long run, and the journal keeps an entry past 16 KiB only by setting its largest
// strings apart, so it refused the compaction, and every later prompt of that run ended with the refusal.
func TestHarnessCompactionRecordsALongRun(t *testing.T) {
	for _, count := range []int{4, 2000} {
		world := newHarnessRecordTestWorld(t, nil, nil)
		agent := world.agent(t, nil).(*harnessAgent)
		world.router.script(harnessTextCall("Ready."))
		harnessPromptIdle(t, agent, "Count the boxes.")
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		for i := range count {
			message := NewHarnessPiUserMessage(fmt.Sprintf("Box %d is blue.", i), nil, agent.harness.clock.Now().UnixMilli())
			if _, err := agent.journalMessage(t.Context(), message, false, ""); err != nil {
				t.Fatal(err)
			}
		}
		point := agent.turnPoint()
		lead := harnessCompactionLeadOf(agent.harness.settings, point.nodes, 1<<20)
		if _, _, err := agent.compactByBranch(t.Context(), point.nodes, lead, len(point.nodes), "Every box is blue.", point.leaf, point.system); err != nil {
			t.Fatalf("%d messages: %v", count, err)
		}
		if held := agent.turnPoint().nodes; len(held) != lead.pinned+1 {
			t.Fatalf("%d messages: the context holds %d entries after its compaction, %d of them pinned", count, len(held), lead.pinned)
		}
		var start *harnessContextEditStart
		for _, node := range testPinsRecordedNodes(t, world) {
			if edit, ok := harnessContextEditStartOf(node.Entry); ok {
				start = edit
			}
		}
		if start == nil || start.Tail != agent.turnPoint().leaf || start.From != point.leaf ||
			(len(start.Targets) == 0) != (agent.harness.settings.ContextEditTargetCount < count) {
			t.Fatalf("%d messages: the record's compaction reads %+v", count, start)
		}
		replaced := map[string]bool{}
		for _, id := range start.targets() {
			replaced[id] = true
		}
		for i, node := range point.nodes[lead.pinned:] {
			if !replaced[node.entry.Id()] {
				t.Fatalf("%d messages: entry %d of the replaced is not among the %d named", count, i, len(replaced))
			}
		}
	}
}

// Manual compaction replaces an idle run's entire context, including one ending with a tool result.
func TestHarnessManualCompactionKeepsNoMessages(t *testing.T) {
	for _, withTool := range []bool{false, true} {
		ctx := context.Background()
		router := newHarnessScriptedRouter(t)
		var tools map[string]*HarnessToolSpec
		first := harnessTextCall("answer")
		if withTool {
			tools = map[string]*HarnessToolSpec{"lookup": harnessLoopTool("lookup", "", HarnessToolTierRead,
				func(context.Context, []byte) (*HarnessToolResult, error) {
					return &HarnessToolResult{Text: "tool answer", Trust: HarnessToolTrusted}, nil
				})}
			first = harnessToolsCall([3]string{"lookup_1", "lookup", `{}`})
		}
		world := newHarnessTestWorld(t, router, tools, nil)
		router.script(first, harnessTextCall("summary"))
		agent := world.agent(t, &HarnessAgentSpec{MaxTurnCount: 1})
		log := harnessCollect(t, agent)
		harnessPromptIdle(t, agent, "question")
		log.until(t, HarnessEventAgentSettled)
		if err := agent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		if err := agent.Compact(ctx, ""); err != nil {
			t.Fatalf("manual compaction (tool=%t): %v", withTool, err)
		}
		events := log.until(t, HarnessEventCompactionEnd)
		var result HarnessCompactionResult
		events[len(events)-1].Decode("result", &result)
		node := world.journal.node(agent.Run().Id(), result.FirstKeptEntryId)
		if node == nil {
			t.Fatalf("manual compaction (tool=%t): missing first kept journal entry", withTool)
		}
		summary, firstKept, _, ok := node.Entry.Compaction()
		if !ok || summary != "summary\n\nThe person's words\nquestion" || firstKept != node.Entry.Id() {
			t.Fatalf("manual compaction (tool=%t): first kept entry is not the new summary", withTool)
		}
		requests := router.made()
		if len(requests) != 2 {
			t.Fatalf("manual compaction (tool=%t): got %d model calls", withTool, len(requests))
		}
		if withTool {
			messages := requests[1].Messages
			if len(messages) < 2 || messages[len(messages)-2].Role != InferRoleTool {
				t.Fatal("compaction did not summarize a context ending with a tool result")
			}
		}
	}
}

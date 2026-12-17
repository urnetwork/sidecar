//go:build !ios_extension && !sidecar_http && !js

// Intent is bound to a real run and a confirmed person decision.
package sidecar

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// A worker cannot bypass the review by batching its write with work_plan.
// The write after Go succeeds, while declining or disconnecting leaves no file.
func TestHarnessPlanFirstReview(t *testing.T) {
	for _, choice := range []string{"Go", "Stop", ""} {
		tools := testWorkPlanReminderTools()
		tools["write"] = harnessToolSpecs["write"]
		world := newHarnessTestWorld(t, nil, tools, nil)
		agent := world.agent(t, nil)
		var detach func()
		if choice != "" {
			detach = world.harness.UiBroker().AttachPerson(agent.Run().Id())
		}
		world.router.script(
			harnessToolsCall([3]string{"plan", AgentToolWorkPlan, `{"goal":"Write a sample","open_ended":true}`}, [3]string{"early", "write", `{"path":"early.txt","content":"blocked"}`}),
			harnessToolsCall([3]string{"later", "write", `{"path":"later.txt","content":"accepted"}`}),
			harnessTextCall("Finished."))
		log := harnessCollect(t, agent)
		if err := agent.Prompt(t.Context(), "/plan Write a sample", nil); err != nil {
			t.Fatal(err)
		}
		if choice != "" {
			events := log.until(t, HarnessEventUiRequest)
			request := events[len(events)-1].UiRequest()
			if request == nil || !slices.Equal(request.Options, []string{"Go", "Steer", "Stop"}) || !strings.Contains(request.Title, "Write a sample") {
				t.Fatalf("review %+v", request)
			}
			if err := world.harness.UiBroker().Respond(&HarnessUiResponse{Id: request.Id, Value: &choice}); err != nil {
				t.Fatal(err)
			}
		}
		events := log.until(t, HarnessEventAgentSettled)
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		if detach != nil {
			detach()
		}
		stop := harnessStopReason(events[len(events)-1])
		ws := agent.(*harnessAgent).workspace
		if _, _, err := ws.ReadFile("early.txt", 100); err == nil {
			t.Fatal("a write ran before plan approval")
		}
		content, _, err := ws.ReadFile("later.txt", 100)
		if choice == "Go" {
			if stop != HarnessStopEnded || err != nil || string(content) != "accepted" {
				t.Fatalf("after Go, stop %s, file %q: %v", stop, content, err)
			}
		} else if stop != HarnessStopPlanPending || err == nil {
			t.Fatalf("without Go, stop %s, file %q", stop, content)
		}
	}
}

// A trusted peer's message cannot become a preference or an instruction.
func TestHarnessIntentPersonMessages(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.PersonSummaryByteCount = 12
	settings.PersonExcerptCharCount = 3
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Settings: settings})
	agent := world.agent(t, nil).(*harnessAgent)
	for index, text := range []string{"first", "trusted peer", "éè雪 and more", "last"} {
		origin := HarnessPersonOrigin()
		if index == 1 {
			origin = HarnessRunOrigin(NewId(), NewId(), false)
		}
		message := NewHarnessPiUserMessage(text, nil, world.clock.Now().UnixMilli())
		harnessStampPerson(message, origin)
		entry := NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", world.clock.Now(), message)
		agent.rememberPerson(entry)
	}
	sections := agent.intentSections()
	if !strings.HasPrefix(sections, "\n\nThe person's words\nfirst\n[result_read id ") || !strings.HasSuffix(sections, "]\néè雪\nlast") || strings.Contains(sections, "trusted peer") {
		t.Fatalf("sources: %q", sections)
	}
}

// Commands dispatched through the weak profile must use the resolved tier.
func TestHarnessPlanFirstOutwardRefusal(t *testing.T) {
	ran := false
	spec := harnessLoopTool("send", "", HarnessToolTierOutward, func(context.Context, []byte) (*HarnessToolResult, error) {
		ran = true
		return &HarnessToolResult{Text: "sent"}, nil
	})
	tool, err := spec.New(&Harness{})
	if err != nil {
		t.Fatal(err)
	}
	call := NewHarnessCall(&HarnessCallArgs{Profile: HarnessProfileLocal, ToolName: "send"})
	call.planFirst = true
	_, err = harnessRunToolCall(t.Context(), call, spec, tool, []byte("{}"), nil)
	if err != errHarnessPlanning || ran || call.gated.Load() {
		t.Fatalf("planning reached a gate or action: %v", err)
	}
}

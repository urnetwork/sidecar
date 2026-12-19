//go:build !ios_extension && !sidecar_http && !js

// Session recording requires the native scripted Harness router.
package sidecar

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Through a whole Harness run, recorded: the model calls web_search, reads the results, and the session entries keep
// SRCH's stub (the answer's hash, the nonce, the price) and never a result's text or its details.
func TestWebSearchToolStubRecordedInSession(t *testing.T) {
	toolWorld := newTestWebSearchToolWorld(t)
	router := newHarnessScriptedRouter(t, testInferRemoteEntry("engy", "glm-5.2", ComputeLabelNone, InferEffortHigh))
	world := newHarnessRecordTestWorld(t, router, map[string]*HarnessToolSpec{WebSearchToolName: harnessTestSpec(toolWorld.tool, true, HarnessProfileLocal)})
	router.script(harnessToolsCall([3]string{"call_s", WebSearchToolName, testWebSearchToolArgs}), harnessTextCall("found"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "searcher"})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(context.Background(), "search", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	sessionDrafts, _ := world.record.ofKind(RecordKindSessionEntry)
	stubbed := false
	for _, draft := range sessionDrafts {
		entry := harnessRecordBody(t, draft, &protocol.SessionEntryBody{})
		item := string(entry.GetItem())
		for _, result := range []string{"first excerpt", "second excerpt", "one.search.example", "a synthetic warning"} {
			if strings.Contains(item, result) {
				t.Fatalf("a session entry keeps a result: %s", item)
			}
		}
		if strings.Contains(item, `"answer_sha256":"aa`) && strings.Contains(item, `"price_nano_usd":12000000`) {
			stubbed = true
		}
	}
	if !stubbed {
		t.Fatal("no session entry keeps the search's stub")
	}
	requests := router.made()
	if text := requests[len(requests)-1].Messages[len(requests[len(requests)-1].Messages)-1].Text(); !strings.Contains(text, "first excerpt") {
		t.Fatalf("the model read %q", text)
	}
}

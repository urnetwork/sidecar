//go:build !ios_extension && !sidecar_http && !js

// The live check on an agent's real route (DESIGN-COMPUTE §37.8; SCRUB-2, SCRUB-6): a prompt through Harness.Prompt
// and a tool's result reach the scripted model with the person's redacted value and ur's API key as markers, an asked
// token as written and noted against the model it went to, and the run's fills holding the markers' values. Synthetic
// values only.

package sidecar

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// A Harness with the person's list: the model reads only markers for what the list redacts, across a prompt, a tool
// call and its result.
func TestHarnessLiveCheckModelSeesOnlyMarkers(t *testing.T) {
	list := newTestRedactionList(t, nil, 21)
	codename := "proj-" + testScrubToken("", "abcdefghijklmnopqrstuvwxyz", 12, 31)
	if _, err := list.Redact([]byte(codename)); err != nil {
		t.Fatal(err)
	}
	urKey := testScrubToken("urn_", testScrubUpper, 52, 32)
	pat := testScrubToken("ghp_", testScrubAlnum, 36, 33)
	router := newHarnessScriptedRouter(t)
	tools := map[string]*HarnessToolSpec{"lookup": harnessLoopTool("lookup", "", HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "found " + codename + " with key " + urKey, Trust: HarnessToolTrusted}, nil
		})}
	world := newHarnessTestWorld(t, router, tools, &HarnessArgs{Redactions: func() *RedactionList { return list }})
	router.script(harnessToolsCall([3]string{"call_1", "lookup", `{"q":"status"}`}), harnessTextCall("Done."))
	agent := world.agent(t, &HarnessAgentSpec{Name: "deployer"})
	log := harnessCollect(t, agent)
	prompt := "Deploy " + codename + " using " + urKey + " and push with " + pat
	if err := agent.Prompt(context.Background(), prompt, nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	requests := router.made()
	if len(requests) != 2 {
		t.Fatalf("%d requests", len(requests))
	}
	for i, request := range requests {
		encoded, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		text := string(encoded)
		if strings.Contains(text, codename) || strings.Contains(text, urKey) {
			t.Fatalf("request %d holds a redacted value: %s", i, text)
		}
		if !strings.Contains(text, "[REDACTED:redact:") || !strings.Contains(text, "[REDACTED:urn-api-key:") {
			t.Fatalf("request %d holds no marker: %s", i, text)
		}
		// asked, not yet answered: it goes as written (CO-75)
		if !strings.Contains(text, pat) {
			t.Fatalf("request %d lost the asked token", i)
		}
	}
	last := requests[1].Messages[len(requests[1].Messages)-1]
	if last.Role != InferRoleTool || !strings.HasPrefix(last.Text(), "found [REDACTED:redact:") {
		t.Fatalf("the tool's result reached the model as %q", last.Text())
	}
	if fills := agent.Run().ScrubFills(); fills.Count() != 2 {
		t.Fatalf("fills %d", fills.Count())
	}
	view, err := list.List()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, entry := range view.Entries {
		if entry.Rule != "github-pat" {
			continue
		}
		found = true
		if entry.State != RedactionStateAsked || len(entry.SentTo) != 1 || entry.SentTo[0].Provider != "engy" ||
			entry.SentTo[0].RunId == nil || *entry.SentTo[0].RunId != agent.Run().Id() {
			t.Fatalf("the asked token's entry: %+v", entry)
		}
	}
	if !found || len(view.Asks) != 1 || view.Asks[0].RunId == nil || *view.Asks[0].RunId != agent.Run().Id() {
		t.Fatalf("asks %+v", view.Asks)
	}
}

// With no list, as on a tagged sidecar, the model still never reads ur's own formats.
func TestHarnessLiveCheckWithoutAListKeepsUrFormats(t *testing.T) {
	urKey := testScrubToken("urn_", testScrubUpper, 52, 34)
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	router.script(harnessTextCall("ok"))
	agent := world.agent(t, &HarnessAgentSpec{Name: "plain"})
	log := harnessCollect(t, agent)
	if err := agent.Prompt(context.Background(), "the key is "+urKey, nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	encoded, _ := json.Marshal(router.made())
	if strings.Contains(string(encoded), urKey) || !strings.Contains(string(encoded), "[REDACTED:urn-api-key:") {
		t.Fatalf("%s", encoded)
	}
}

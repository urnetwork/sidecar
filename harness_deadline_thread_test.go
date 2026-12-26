//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// What a run leaves at its deadline stays open for the next plan.
package sidecar

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// DUE-9. A run its deadline stops leaves one open thread with its later items
// in ranked order, however often it settles after that. More than its step can
// show are counted, and none is cut short.
func TestHarnessLaterListBecomesOneThread(t *testing.T) {
	const plan = `{"goal":"Plan the market","done":"Every part parses","first_pass":["stalls"],"estimate":3,"deadline":"20 minutes","later":[{"text":"Draw the map","kind":"do","why":"guests asked"},{"text":"Place the signs","kind":"do","why":"guests asked"},{"text":"Print the labels for the stalls","kind":"do","why":"guests asked"},{"text":"Collect the photos of last year","kind":"do","why":"guests asked"}],"steps":[{"id":"stalls","title":"Place the stalls","state":"doing","makes":["stalls.json"],"estimate":3},{"id":"map","title":"Draw the map","state":"todo","pass":"later","makes":["map.json"],"estimate":2},{"id":"signs","title":"Place the signs","state":"todo","pass":"later","makes":["signs.json"],"estimate":30},{"id":"labels","title":"Print the labels for the stalls","state":"todo","pass":"later","makes":["labels.json"],"estimate":30},{"id":"photos","title":"Collect the photos of last year","state":"todo","pass":"later","makes":["photos.json"],"estimate":30}]}`
	store, log := newThreadTestStore(nil)
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		"write": harnessToolSpecs["write"], AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
	}, &HarnessArgs{Threads: store})
	t.Cleanup(func() { world.clock.Advance(time.Second) })
	agent := world.agent(t, nil).(*harnessAgent)
	world.router.script(harnessToolsCall([3]string{"plan", AgentToolWorkPlan, plan}), harnessTextCall("The stalls are next."))
	harnessPromptIdle(t, agent, "Plan the market in 20 minutes")
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	later := func() []*Thread {
		t.Helper()
		versions, err := store.List(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		found := []*Thread{}
		for _, version := range versions {
			if version.Thread.What == ThreadWhatLaterList {
				found = append(found, version.Thread)
			}
		}
		return found
	}
	if open := later(); len(open) != 0 {
		t.Fatalf("a run inside its time left %d later lists", len(open))
	}
	// past the grace too, which the open step would fit
	world.clock.Advance(26 * time.Minute)
	log.readsBounded(t, func() {
		for range 2 {
			// each wakes the stopped run, which settles without asking its model
			if err := agent.deliverRunMessage(t.Context(), HarnessRunOrigin(agent.run.Id(), agent.id, false), "A job ended."); err != nil {
				t.Fatal(err)
			}
			if err := agent.WaitForIdle(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
	})
	open := later()
	if len(open) != 1 || open[0].Title != "4 left for later" ||
		open[0].Next != "Plan these next, in order: Draw the map; Place the signs; Print the labels for the stalls; and 1 more on the run's card" ||
		open[0].State != ThreadStateOpen || *open[0].Source.RunId != agent.run.Id() {
		t.Fatalf("the stopped run left the later lists %+v", open)
	}
	agent.stateLock.Lock()
	left := slices.Clone(agent.lastLeftOpen)
	agent.stateLock.Unlock()
	if !slices.ContainsFunc(left, func(view *HarnessThreadView) bool {
		return view.What == "later list" && view.Id == strings.ReplaceAll(open[0].Id.String(), "-", "")
	}) {
		t.Fatalf("the run's end lists %d open threads and not its later list", len(left))
	}
}

// DUE-9. A later list too long for its thread's next step keeps whole items in
// ranked order and says how many more the run's card lists.
func TestHarnessLaterListKeepsWholeItems(t *testing.T) {
	maxCharCount := DefaultThreadSettings().NextMaxCharCount
	left := []string{"Draw the map of the square", "Place the signs at both gates", "Print the labels for the stalls", "Collect the photos"}
	if next := harnessLaterListNext(left, maxCharCount); next != "Plan these next, in order: Draw the map of the square; Place the signs at both gates; and 2 more on the run's card" {
		t.Fatalf("the long list reads %q", next)
	}
	if next := harnessLaterListNext(left[:2], maxCharCount); next != "Plan these next, in order: Draw the map of the square; Place the signs at both gates" {
		t.Fatalf("the short list reads %q", next)
	}
	// one item longer than the step alone is still cut
	if next := harnessLaterListNext([]string{strings.Repeat("a", 200)}, maxCharCount); len([]rune(next)) != maxCharCount || !strings.HasSuffix(next, "…") {
		t.Fatalf("the long item reads %q", next)
	}
}

// DUE-9. A stopped run's card lists what it leaves in ranked order, and the
// calls its deadline withdrew.
func TestHarnessRunCardListsWhatIsLeft(t *testing.T) {
	scope := &agentWorkIntent{}
	for _, text := range []string{"Draw the map", "Place the signs", "Print the labels"} {
		scope.Later = append(scope.Later, agentWorkLaterItem{Text: text, Kind: agentWorkIntentDo})
	}
	left := harnessLeftForLater(scope, []HarnessPassResult{{Stage: "delivered"}, {Stage: "tried, not kept", Index: 1}, {Stage: "kept", Index: 2}}, []string{"evs_write"})
	if !slices.Equal(left, []string{"Draw the map", "Print the labels", "evs_write, not approved in time"}) {
		t.Fatalf("the run leaves %q", left)
	}
	card := &HarnessRunCard{Left: left, Steps: []HarnessCardStep{{Title: "Draw the map", State: AgentWorkFailed, Later: true}}}
	text := strings.Join(card.Lines(), "\n")
	for _, want := range []string{"Left for later · Draw the map · Print the labels · evs_write, not approved in time", "Draw the map · tried, not kept"} {
		if !strings.Contains(text, want) {
			t.Fatalf("the card shows no %q in\n%s", want, text)
		}
	}
}

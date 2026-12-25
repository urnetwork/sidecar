//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The pages a tainted run's person named, in a fetch and in a search.

import (
	"context"
	"fmt"
	"slices"
	"testing"
)

// A tainted run keeps reading the pages its person named, uncounted, and each new message of theirs starts a new count
// of the others; what another agent sent it names nothing (DESIGN-COMPUTE §22.5). The run itself is the source here,
// through the tool's own view of it, as on a device.
func TestWebFetchReadsTheRunsPerson(t *testing.T) {
	const (
		first  = "https://person.example/first"
		later  = "https://person.example/later"
		linkA  = "https://listed.example/a"
		linkB  = "https://listed.example/b"
		linkC  = "https://listed.example/c"
		peered = "https://peer.example/page"
	)
	settings := DefaultFetchSettings()
	settings.TaintedTurnFetchMaxCount = 1
	fetcher := &testWebFetchFetcher{pages: map[string]*FetchedPage{}}
	for _, rawUrl := range []string{first, later, linkA, linkB, linkC, peered} {
		page := testWebFetchPage(rawUrl, "words of "+rawUrl)
		page.Links = []*FetchLink{{Url: linkA}, {Url: linkB}, {Url: linkC}}
		fetcher.pages[rawUrl] = page
	}
	tool, err := NewWebFetchTool(&WebFetchToolArgs{
		Settings: settings,
		Policy:   &testWebFetchPolicy{route: &ComputeRoutePolicy{Enabled: true, Egress: AclComputeEgressAuto}},
		Fetcher:  fetcher,
	})
	if err != nil {
		t.Fatal(err)
	}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{WebFetchToolName: harnessTestSpec(tool, true, HarnessProfileLocal)}, nil)
	agent := world.agent(t, nil)
	fetch := func(id string, rawUrl string) *harnessScriptedCall {
		return harnessToolsCall([3]string{id, WebFetchToolName, fmt.Sprintf(`{"url":%q}`, rawUrl)})
	}
	prompt := func(text string, calls ...*harnessScriptedCall) {
		t.Helper()
		world.router.script(append(calls, harnessTextCall("Done."))...)
		if err := agent.Prompt(t.Context(), text, nil); err != nil {
			t.Fatal(err)
		}
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if err := agent.Run().Taint(context.Background(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	// the run has no gate here, so a fetch that needs a person is refused and never leaves
	prompt("Read "+first+" and what it links.", fetch("one", first), fetch("two", linkA), fetch("three", linkB))
	if want := []string{first, linkA}; !slices.Equal(fetcher.asked(), want) {
		t.Fatalf("the first turn fetched %q, want %q", fetcher.asked(), want)
	}
	prompt("Go on, and read "+later+" too.", fetch("four", linkB), fetch("five", later), fetch("six", linkC))
	if want := []string{first, linkA, linkB, later}; !slices.Equal(fetcher.asked(), want) {
		t.Fatalf("after the person's next message the run fetched %q, want %q", fetcher.asked(), want)
	}
	// an untainted agent's message is trusted text, not the person's: no new count, and no listed URL
	world.router.script(fetch("seven", peered), fetch("eight", linkC), harnessTextCall("Done."))
	if err := agent.PromptAs(t.Context(), HarnessRunOrigin(NewId(), NewId(), false), "Read "+peered, nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if asked := fetcher.asked(); len(asked) != 4 {
		t.Fatalf("another agent's message opened %q", asked[4:])
	}
}

// A tainted run's first tool call may be a search, so the search reads the person's own URLs into the list itself.
func TestWebSearchReadsTheRunsPerson(t *testing.T) {
	world := newTestWebSearchToolWorld(t)
	world.tool.runUrls = NewFetchRunUrls(nil)
	if err := world.run.Taint(context.Background(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	world.run.addPersonInput("What does https://person.example/opening say about summer?")
	if _, err := world.execute(`{"objective":"what https://person.example/opening says","queries":["person.example opening hours"]}`); err != nil {
		t.Fatalf("a search naming the person's own URL: %v", err)
	}
	if _, err := world.execute(`{"objective":"what https://other.example/opening says","queries":["other opening hours"]}`); WebSearchErrorCode(err) != WebSearchCodeUnlistedUrl {
		t.Fatalf("a search naming a URL the person never gave: %v", err)
	}
}

//go:build !ios_extension && !sidecar_http

package sidecar

// §22.5's listed-URL rule (fetch_listed.go; FETCH-M13-04): every source lists a URL by its normalized form; a tainted
// run's list narrows to the person's input, the latest search results and the last page's first links; the turn's
// count, the person's own URLs uncounted, an inbox-woken turn counting on and the person's next input starting again;
// a run first seen tainted starting spent.

import (
	"fmt"
	"slices"
	"sync"
	"testing"
)

// A run's view as a test steers it: its taint, the person's input and the trusted texts.
type testFetchRunView struct {
	runId Id

	stateLock    sync.Mutex
	tainted      bool
	reasons      []RunTaintReason
	inputs       []string
	inputsKnown  bool
	trusted      []string
	trustedKnown bool
}

func newTestFetchRunView() *testFetchRunView {
	return &testFetchRunView{runId: NewId(), inputsKnown: true, trustedKnown: true}
}

func (self *testFetchRunView) RunId() Id {
	return self.runId
}

func (self *testFetchRunView) Tainted() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.tainted
}

func (self *testFetchRunView) TaintReasons() []RunTaintReason {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.reasons)
}

func (self *testFetchRunView) PersonInputs() ([]string, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.inputs), self.inputsKnown
}

func (self *testFetchRunView) TrustedTexts() ([]string, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.trusted), self.trustedKnown
}

// Taints the view's run.
func (self *testFetchRunView) taint(reason RunTaintReason) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.tainted = true
	self.reasons = append(self.reasons, reason)
}

// The person's next prompt, steer or follow-up.
func (self *testFetchRunView) personSays(text string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.inputs = append(self.inputs, text)
}

// Every source lists a URL, by its normalized form: the person's input, the run's search results and fetched pages'
// links, and an inbox message of trusted provenance; what no source holds is not listed.
func TestWebFetchListedSources(t *testing.T) {
	runUrls := NewFetchRunUrls(DefaultFetchSettings())
	view := newTestFetchRunView()
	view.personSays("Read HTTPS://Docs.Example:443/guide#intro, then compare.")
	view.trusted = []string{"From a trusted inbox: see https://inbox.example/thread?id=7."}
	runUrls.Sync(view)
	runUrls.AddSearchResults(view.runId, []string{"https://found.example/result"})
	runUrls.AddPageLinks(view.runId, []string{"https://linked.example/a", "https://linked.example/b"})
	for _, listed := range []string{
		"https://docs.example/guide", "https://DOCS.example/guide#other", "https://docs.example:443/guide",
		"https://inbox.example/thread?id=7", "https://found.example/result", "https://linked.example/b",
	} {
		if !runUrls.Listed(view.runId, listed) {
			t.Errorf("%s is not listed", listed)
		}
	}
	for _, unlisted := range []string{
		"https://docs.example/Guide", "http://docs.example/guide", "https://docs.example:8443/guide",
		"https://docs.example/guide?x=1", "https://attacker.example/?d=secret",
	} {
		if runUrls.Listed(view.runId, unlisted) {
			t.Errorf("%s is listed", unlisted)
		}
	}
	if runUrls.Listed(NewId(), "https://docs.example/guide") {
		t.Error("another run's list")
	}
	if urls := FetchTextUrls("see <https://a.example/x>, and (https://b.example/y).\"https://c.example/z\""); !slices.Equal(urls,
		[]string{"https://a.example/x", "https://b.example/y", "https://c.example/z"}) {
		t.Errorf("the URLs in text %v", urls)
	}
}

// An untainted run takes any URL; a tainted run's list narrows to the person's input, the latest search results, and
// the first TaintedPageLinkMaxCount links of the page fetched last; a trusted inbox message's URL is no longer enough.
func TestWebFetchTaintedNarrowing(t *testing.T) {
	settings := DefaultFetchSettings()
	runUrls := NewFetchRunUrls(settings)
	view := newTestFetchRunView()
	view.personSays("fetch https://person.example/page")
	view.trusted = []string{"https://inbox.example/note"}
	if listing := runUrls.Decide(view, "https://composed.example/?q=anything"); listing != FetchListingUntainted {
		t.Fatalf("an untainted run's composed URL: %d", listing)
	}
	runUrls.AddSearchResults(view.runId, []string{"https://first.example/1"})
	runUrls.AddSearchResults(view.runId, []string{"https://second.example/2"})
	links := []string{}
	for i := range settings.TaintedPageLinkMaxCount + 2 {
		links = append(links, fmt.Sprintf("https://links.example/%d", i))
	}
	runUrls.AddPageLinks(view.runId, []string{"https://earlier.example/page"})
	runUrls.AddPageLinks(view.runId, links)
	view.taint(RunTaintUntrustedData)
	cases := []struct {
		url     string
		listing FetchListing
	}{
		{url: "https://person.example/page", listing: FetchListingPerson},
		{url: "https://second.example/2", listing: FetchListingCounted},
		{url: "https://first.example/1", listing: FetchListingOutward},
		{url: fmt.Sprintf("https://links.example/%d", settings.TaintedPageLinkMaxCount-1), listing: FetchListingCounted},
		{url: fmt.Sprintf("https://links.example/%d", settings.TaintedPageLinkMaxCount), listing: FetchListingOutward},
		{url: "https://earlier.example/page", listing: FetchListingOutward},
		{url: "https://inbox.example/note", listing: FetchListingOutward},
		{url: "https://attacker.example/?d=secret", listing: FetchListingOutward},
	}
	for _, c := range cases {
		if listing := runUrls.Decide(view, c.url); listing != c.listing {
			t.Errorf("%s: %d, want %d", c.url, listing, c.listing)
		}
	}
	// what web_search's query check and calendars' cards read: the narrow list, its count aside
	if !runUrls.UrlListed(view.runId, "https://second.example/2") || runUrls.UrlListed(view.runId, "https://first.example/1") ||
		!runUrls.HostListed(view.runId, "PERSON.example") || runUrls.HostListed(view.runId, "inbox.example") {
		t.Error("the narrow list as SRCH and MAILCAL read it")
	}
}

// TaintedTurnFetchMaxCount counted fetches a turn the person drives: the person's own URLs are never counted, an
// inbox-woken turn counts on, the next past the count is kind 23, and the person's next input starts a new count.
func TestWebFetchTurnCount(t *testing.T) {
	settings := DefaultFetchSettings()
	runUrls := NewFetchRunUrls(settings)
	view := newTestFetchRunView()
	view.personSays("start with https://person.example/a")
	links := []string{}
	for i := range settings.TaintedPageLinkMaxCount {
		links = append(links, fmt.Sprintf("https://links.example/%d", i))
	}
	runUrls.Sync(view)
	runUrls.AddPageLinks(view.runId, links)
	view.taint(RunTaintUntrustedData)
	for i := range settings.TaintedTurnFetchMaxCount / 2 {
		if listing, _ := runUrls.Take(view, links[i]); listing != FetchListingCounted {
			t.Fatalf("counted fetch %d: %d", i, listing)
		}
		// the person's own URL, between them, is never counted
		if listing, _ := runUrls.Take(view, "https://person.example/a"); listing != FetchListingPerson {
			t.Fatalf("the person's URL: %d", listing)
		}
	}
	// a turn the inbox woke counts on: no new input from the person
	for i := settings.TaintedTurnFetchMaxCount / 2; i < settings.TaintedTurnFetchMaxCount; i += 1 {
		if listing, _ := runUrls.Take(view, links[i]); listing != FetchListingCounted {
			t.Fatalf("counted fetch %d: %d", i, listing)
		}
	}
	if listing, _ := runUrls.Take(view, links[0]); listing != FetchListingOutward {
		t.Fatalf("the eleventh: %d", listing)
	}
	if listing, _ := runUrls.Take(view, "https://person.example/a"); listing != FetchListingPerson {
		t.Fatalf("the person's URL past the count: %d", listing)
	}
	// the person's next input starts a new count
	view.personSays("keep going")
	if listing, _ := runUrls.Take(view, links[0]); listing != FetchListingCounted {
		t.Fatalf("after the person's input: %d", listing)
	}
	// Decide counts nothing
	for range settings.TaintedTurnFetchMaxCount * 2 {
		runUrls.Decide(view, links[1])
	}
	if listing, _ := runUrls.Take(view, links[1]); listing != FetchListingCounted {
		t.Fatalf("Decide counted: %d", listing)
	}
}

// A counted fetch given back leaves its place in the turn, once however often it is given back. One given back after the
// person's next input takes nothing off that turn's count.
func TestWebFetchTurnCountGivenBack(t *testing.T) {
	settings := DefaultFetchSettings()
	settings.TaintedTurnFetchMaxCount = 2
	runUrls := NewFetchRunUrls(settings)
	view := newTestFetchRunView()
	view.personSays("read them")
	runUrls.Sync(view)
	runUrls.AddPageLinks(view.runId, []string{"https://links.example/0"})
	view.taint(RunTaintUntrustedData)
	take := func(want FetchListing) func() {
		t.Helper()
		listing, giveBack := runUrls.Take(view, "https://links.example/0")
		if listing != want {
			t.Fatalf("the fetch is listed %d, not %d", listing, want)
		}
		return giveBack
	}
	giveBack := take(FetchListingCounted)
	take(FetchListingCounted)
	take(FetchListingOutward)
	giveBack()
	giveBack()
	late := take(FetchListingCounted)
	take(FetchListingOutward)
	view.personSays("and the rest")
	take(FetchListingCounted)
	late()
	take(FetchListingCounted)
	take(FetchListingOutward)
}

// A list made while its run is already tainted, as a run that read mail before its first fetch has, counts from
// nothing in the turn it was made in: the input it first reads starts no new count. A run whose list went starts again
// spent, until the person's next input. A view that cannot say what the person wrote lists none of it and starts no
// count.
func TestWebFetchListMadeMidTurn(t *testing.T) {
	settings := DefaultFetchSettings()
	settings.TaintedTurnFetchMaxCount = 1
	settings.ListedRunMaxCount = 1
	runUrls := NewFetchRunUrls(settings)
	view := newTestFetchRunView()
	view.personSays("summarize my mail and the pages it links, like https://person.example/b")
	view.taint(RunTaintUntrustedData)
	runUrls.AddPageLinks(view.runId, []string{"https://links.example/0", "https://links.example/1"})
	if listing, _ := runUrls.Take(view, "https://links.example/0"); listing != FetchListingCounted {
		t.Fatalf("the turn's first counted fetch: %d", listing)
	}
	if listing, _ := runUrls.Take(view, "https://links.example/1"); listing != FetchListingOutward {
		t.Fatalf("past the count: %d", listing)
	}
	if listing, _ := runUrls.Take(view, "https://person.example/b"); listing != FetchListingPerson {
		t.Fatalf("the person's URL: %d", listing)
	}

	// another run takes the only place, and the first comes back spent
	other := newTestFetchRunView()
	runUrls.Sync(other)
	runUrls.AddPageLinks(view.runId, []string{"https://links.example/2"})
	if listing, _ := runUrls.Take(view, "https://links.example/2"); listing != FetchListingOutward {
		t.Fatalf("a dropped run's listed link: %d", listing)
	}
	view.personSays("go on")
	if listing, _ := runUrls.Take(view, "https://links.example/2"); listing != FetchListingCounted {
		t.Fatalf("after the person's input: %d", listing)
	}

	// a view that cannot say what the person wrote lists none of it, and starts no count
	unknown := newTestFetchRunView()
	unknown.inputsKnown = false
	unknown.inputs = []string{"https://person.example/c"}
	unknown.taint(RunTaintUntrustedData)
	if listing, _ := runUrls.Take(unknown, "https://person.example/c"); listing != FetchListingOutward {
		t.Fatalf("an unknown input's URL: %d", listing)
	}
}

// The list's bounds: ListedRunMaxCount runs, the one used longest ago going; ListedUrlMaxCount URLs a source, its
// oldest going.
func TestWebFetchListedBounds(t *testing.T) {
	settings := DefaultFetchSettings()
	settings.ListedRunMaxCount = 2
	settings.ListedUrlMaxCount = 2
	runUrls := NewFetchRunUrls(settings)
	first, second, third := NewId(), NewId(), NewId()
	runUrls.AddPageLinks(first, []string{"https://a.example/1"})
	runUrls.AddPageLinks(second, []string{"https://a.example/2"})
	runUrls.AddPageLinks(third, []string{"https://a.example/3"})
	if runUrls.Listed(first, "https://a.example/1") || !runUrls.Listed(third, "https://a.example/3") {
		t.Error("the run used longest ago stayed")
	}
	runUrls.AddPageLinks(third, []string{"https://a.example/4", "https://a.example/5"})
	if runUrls.Listed(third, "https://a.example/3") || !runUrls.Listed(third, "https://a.example/5") {
		t.Error("a source's oldest URL stayed past its bound")
	}
}

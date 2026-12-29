//go:build !ios_extension && !sidecar_http && !js

// A web search that was paid and whose answer never came to the record (harness_paid_search.go), on one device: the process ends between the
// two, the app starts again and the same session goes on. The searcher counts what it was paid, and no payment here is a real one.

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	// what the agent is told of a lost search, and what it is told of the one that stayed here to say so
	testPaidSearchLost   = "may have paid Parallel for a web search on "
	testPaidSearchStayed = "this search did not go out and paid nothing"
)

// A searcher that is paid, and in whose next answer the process may end.
type testPaidSearcher struct {
	*testWebSearchSearcher
	after atomic.Pointer[func()]
}

func (self *testPaidSearcher) Search(ctx context.Context, query *WebSearchQuery) (*WebSearchAnswer, error) {
	answer, err := self.testWebSearchSearcher.Search(ctx, query)
	if after := self.after.Swap(nil); err == nil && after != nil {
		(*after)()
	}
	return answer, err
}

func (self *testPaidSearcher) paid() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.payments)
}

// A device with one agent that searches the web.
type testPaidSearchWorld struct {
	*testActWorld
	searcher *testPaidSearcher
}

func newTestPaidSearchWorld(t *testing.T) *testPaidSearchWorld {
	t.Helper()
	search := newTestWebSearchToolWorld(t)
	self := &testPaidSearchWorld{searcher: &testPaidSearcher{testWebSearchSearcher: search.searcher}}
	tool, err := NewWebSearchTool(&WebSearchToolArgs{Searcher: self.searcher, Policy: search.policy, Network: search.network,
		Disclosures: search.disclosures, RunUrls: search.runUrls, Clock: search.clock})
	if err != nil {
		t.Fatal(err)
	}
	self.testActWorld = newTestActWorld(t, func(world *testActWorld, args *HarnessArgs) {
		world.tools[tool.Name()] = harnessTestSpec(tool, true, HarnessProfileLocal)
	})
	return self
}

// The person asks for a search, and the agent's model calls the tool once. A later answer of the model is only text.
func (self *testPaidSearchWorld) search() {
	self.t.Helper()
	self.calls += 1
	self.script(harnessToolsCall([3]string{fmt.Sprintf("call-%d", self.calls), WebSearchToolName, testWebSearchToolArgs}), harnessTextCall("Here."))
	harnessPromptIdle(self.t, self.keeper, "Search for it.")
	self.idle()
}

// The process ends once the next search is paid: from then on it writes nothing.
func (self *testPaidSearchWorld) dieOncePaid() {
	die := func() {
		self.journal.stateLock.Lock()
		defer self.journal.stateLock.Unlock()
		self.journal.gate = func(node *HarnessJournalNode) error { return errTestActGone }
	}
	self.searcher.after.Store(&die)
}

// How often the searches paid, and how often the model's newest context says that one is lost and that one stayed here.
func (self *testPaidSearchWorld) want(paid int, lost int, stayed int, when string) {
	self.t.Helper()
	requests := self.router.made()
	text := harnessRequestText(requests[len(requests)-1])
	if got := self.searcher.paid(); got != paid || strings.Count(text, testPaidSearchLost) != lost || strings.Count(text, testPaidSearchStayed) != stayed {
		self.t.Fatalf("%s: %d paid, want %d; the model hears of %d lost ones, want %d, and of %d that stayed, want %d; it was told last: %s", when,
			got, paid, strings.Count(text, testPaidSearchLost), lost, strings.Count(text, testPaidSearchStayed), stayed, self.told())
	}
}

// The agent hears that a search was paid and its answer lost before it can pay again, and hears it once.
func TestHarnessPaidSearchCutOffByARestartIsTold(t *testing.T) {
	world := newTestPaidSearchWorld(t)
	world.dieOncePaid()
	world.search()
	if paid := world.searcher.paid(); paid != 1 {
		t.Fatalf("%d paid before the restart, want 1", paid)
	}
	asked := len(world.router.made())
	world.restart()
	if paid := world.searcher.paid(); paid != 1 {
		t.Fatalf("the restart alone: %d paid, want 1", paid)
	}
	world.search()
	// the first call after the restart, which asks for the search, was told
	if text := harnessRequestText(world.router.made()[asked]); strings.Count(text, testPaidSearchLost) != 1 || !strings.Contains(text, "it pays again") {
		t.Fatalf("the model asked again without hearing of the lost search: %s", text)
	}
	world.want(2, 1, 0, "asked for again")
	world.restart()
	world.search()
	world.want(3, 1, 0, "after another restart")
}

// A search whose answer is in the record is no lost one.
func TestHarnessPaidSearchAnsweredBeforeARestart(t *testing.T) {
	world := newTestPaidSearchWorld(t)
	world.search()
	world.restart()
	world.search()
	world.want(2, 0, 0, "both answered")
}

// A search that can't leave its mark doesn't pay.
func TestHarnessPaidSearchWithoutAMarkPaysNothing(t *testing.T) {
	world := newTestPaidSearchWorld(t)
	func() {
		world.journal.stateLock.Lock()
		defer world.journal.stateLock.Unlock()
		world.journal.gate = func(node *HarnessJournalNode) error {
			if harnessIsPaidSearchEntry(node.Entry) {
				return errTestActGone
			}
			return nil
		}
	}()
	world.search()
	if asked, paid := world.searcher.count(), world.searcher.paid(); asked != 1 || paid != 0 {
		t.Fatalf("%d searches asked and %d paid, want 1 and 0", asked, paid)
	}
}

// Where no answer in the record told the agent, the next search stays here and says so. A restart before it changes nothing, and after one the
// agent isn't told again.
func TestHarnessNextSearchTellsOfALostOne(t *testing.T) {
	for _, isRestarted := range []bool{false, true} {
		world := newTestPaidSearchWorld(t)
		world.script(harnessTextCall("Hello."))
		harnessPromptIdle(t, world.keeper, "Hello.")
		world.idle()
		lost := []*harnessPaidSearch{{id: NewId(), engine: WebSearchEngineParallel, paidAt: time.UnixMilli(1)}}
		if err := world.keeper.(*harnessAgent).carryPaidSearches(t.Context(), lost); err != nil {
			t.Fatal(err)
		}
		if isRestarted {
			world.restart()
		}
		world.search()
		world.want(0, 1, 1, "the first search")
		if isRestarted {
			world.restart()
		}
		world.search()
		world.want(1, 1, 1, "the second search")
	}
}

// Which searches a record leaves lost.
func TestHarnessLostSearchesOfARecord(t *testing.T) {
	runId, first, second := NewId(), NewId(), NewId()
	entry := func(mark *harnessPaidSearchMark) *HarnessJournalNode {
		if mark.Run == (Id{}) {
			mark.Run = runId
		}
		data, err := json.Marshal(mark)
		if err != nil {
			t.Fatal(err)
		}
		return &HarnessJournalNode{RunId: runId, Entry: NewHarnessPiCustomEntry(NewHarnessPiEntryId(), "", time.UnixMilli(1), harnessPaidSearchEntry, data)}
	}
	paid := func(searchId Id, call string) *HarnessJournalNode {
		return entry(&harnessPaidSearchMark{Search: searchId, Call: call, Engine: WebSearchEngineParallel, Millis: 1})
	}
	told := func(searchId Id, by string) *HarnessJournalNode {
		return entry(&harnessPaidSearchMark{Search: searchId, Told: true, By: by})
	}
	answer := func(call string, isReceipt bool) *HarnessJournalNode {
		result := &harnessCallResult{toolCall: &HarnessPiToolCall{Id: call, Name: WebSearchToolName}, text: "synthetic", isReceipt: isReceipt}
		return &HarnessJournalNode{RunId: runId, Untrusted: true, Entry: NewHarnessPiMessageEntry(NewHarnessPiEntryId(), "", time.UnixMilli(1), result.message(1, true))}
	}
	untrusted := paid(first, "call-1")
	untrusted.Untrusted = true
	unread := answer("call-1", false)
	unread.untrustedAccounting = true
	for _, c := range []struct {
		name  string
		nodes []*HarnessJournalNode
		lost  []Id
	}{
		{name: "paid, and nothing after it", nodes: []*HarnessJournalNode{paid(first, "call-1")}, lost: []Id{first}},
		{name: "answered", nodes: []*HarnessJournalNode{paid(first, "call-1"), answer("call-1", false)}},
		{name: "another call answered", nodes: []*HarnessJournalNode{paid(first, "call-1"), answer("call-2", false)}, lost: []Id{first}},
		{name: "a receipt is no answer", nodes: []*HarnessJournalNode{paid(first, "call-1"), answer("call-1", true)}, lost: []Id{first}},
		{name: "a refused payment and the next one are one search", nodes: []*HarnessJournalNode{paid(first, "call-1"), paid(first, "call-1")}, lost: []Id{first}},
		{name: "told by the answer to its own call", nodes: []*HarnessJournalNode{paid(first, "call-1"), answer("call-1", true), told(first, "")}},
		{name: "told by the next search", nodes: []*HarnessJournalNode{paid(first, "call-1"), told(first, "call-2"), answer("call-2", false)}},
		{name: "the search that was to tell was cut off too", nodes: []*HarnessJournalNode{paid(first, "call-1"), told(first, "call-2"), answer("call-2", true)}, lost: []Id{first}},
		{name: "two at once", nodes: []*HarnessJournalNode{paid(first, "call-1"), paid(second, "call-2"), answer("call-1", false)}, lost: []Id{second}},
		{name: "one of the run before", nodes: []*HarnessJournalNode{paid(first, ""), answer("", false)}, lost: []Id{first}},
		{name: "another run's mark", nodes: []*HarnessJournalNode{entry(&harnessPaidSearchMark{Run: NewId(), Search: first, Call: "call-1"})}},
		{name: "a mark that an untrusted writer left", nodes: []*HarnessJournalNode{untrusted}},
		{name: "an answer that doesn't count", nodes: []*HarnessJournalNode{paid(first, "call-1"), unread}, lost: []Id{first}},
	} {
		lost := []Id{}
		for _, search := range harnessLostSearches(runId, c.nodes) {
			lost = append(lost, search.id)
			if search.toldBy != "" {
				t.Fatalf("%s: a lost search counts as told by %s", c.name, search.toldBy)
			}
		}
		if !slices.Equal(lost, c.lost) {
			t.Fatalf("%s: %v are lost, want %v", c.name, lost, c.lost)
		}
	}
}

// The mark of a search that callId paid in the run of runId, for the external tests.
func PaidSearchEntryForTest(runId Id, agentId Id, callId string, parentKey string, at time.Time) (*HarnessPiEntry, error) {
	data, err := json.Marshal(&harnessPaidSearchMark{Run: runId, Agent: agentId, Search: NewId(), Call: callId, Engine: WebSearchEngineParallel, Millis: at.UnixMilli()})
	if err != nil {
		return nil, err
	}
	return NewHarnessPiCustomEntry(NewHarnessPiEntryId(), parentKey, at, harnessPaidSearchEntry, data), nil
}

// Tells agent of its lost searches as its search for callId does, nil where it knows of all.
func TellLostSearchesForTest(ctx context.Context, agent HarnessAgent, callId string) error {
	return agent.(*harnessAgent).tellLostSearches(ctx, callId)
}

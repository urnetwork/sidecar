//go:build !ios_extension && !sidecar_http

// A web search that was paid and whose answer isn't in the record: the app ended between the two (DESIGN-COMPUTE §21.6, §24.7). No approval
// stands before a search, so it isn't among the outward acts (harness_act_mark.go), and an agent that knew nothing of it would ask again and
// pay a second time.
//
// Before a search pays, the run's record gets a mark, beside the path that the model reads. Where that can't be written, the payment doesn't
// leave. The search is lost once the process that paid is gone and the record holds the mark, but no result of its call.
//
// No search of the run pays again until its agent has been told of the lost one: in the answer to the call that the restart cut off, or else
// by the next search it asks for, which stays here, pays nothing and says so. The one after that goes out. A run that goes on from this one,
// on whichever device, takes over what this one's agent wasn't told. Nothing here pays, or asks for a search, by itself.
//
// The mark says that the payment was about to leave, never that it was charged. It names the engine, never the query, so that nothing is
// left elsewhere once the conversation is erased. A child's searches are in its own record and are told to the child; an agent that goes on
// without it doesn't hear of them. A search from a terminal, or one that another program asks for over MCP, has no agent here and no mark.

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// The custom entry that a mark is.
const harnessPaidSearchEntry = "ur-paid-search"

// One record in a run's journal about a search that pays.
type harnessPaidSearchMark struct {
	Run    Id `json:"run"`
	Agent  Id `json:"agent"`
	Search Id `json:"search"`
	// the call whose search pays next, empty for one of the run that this one continues
	Call   string `json:"call,omitempty"`
	Engine string `json:"engine,omitempty"`
	// when it paid
	Millis int64 `json:"millis,omitempty"`
	// the agent hears that the search is lost: from the result of the call By, or, without By, from an answer that is in the record already
	Told bool   `json:"told,omitempty"`
	By   string `json:"by,omitempty"`
}

// A search that was paid and has no answer in the record.
type harnessPaidSearch struct {
	id     Id
	call   string
	engine string
	paidAt time.Time
	// the call whose result tells the agent, empty for none yet
	toldBy string
}

// The lost searches that a run's agent hasn't been told of, oldest first. One that this process paid itself is none of them: its call answers.
type harnessPaidSearches struct {
	stateLock sync.Mutex
	lost      []*harnessPaidSearch
}

// Has the agent told of searches too, after those before them.
func (self *harnessPaidSearches) add(searches []*harnessPaidSearch) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.lost = append(self.lost, searches...)
}

// Takes out those that isMeant names.
func (self *harnessPaidSearches) take(isMeant func(search *harnessPaidSearch) bool) []*harnessPaidSearch {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	taken, left := []*harnessPaidSearch{}, []*harnessPaidSearch{}
	for _, search := range self.lost {
		if isMeant(search) {
			taken = append(taken, search)
		} else {
			left = append(left, search)
		}
	}
	self.lost = left
	return taken
}

// Whether entry is a mark of a paid search, which no context is built on.
func harnessIsPaidSearchEntry(entry *HarnessPiEntry) bool {
	return entry.Type() == HarnessPiEntryCustom && entry.object.str("customType") == harnessPaidSearchEntry
}

// Whether entry is a mark beside the path, of an outward act or a paid search: no run goes on from it.
func harnessIsMarkEntry(entry *HarnessPiEntry) bool {
	return harnessIsActEntry(entry) || harnessIsPaidSearchEntry(entry)
}

// The searches of the run whose id is runId that were paid, have no answer in nodes, its record, and that its agent wasn't told of.
func harnessLostSearches(runId Id, nodes []*HarnessJournalNode) []*harnessPaidSearch {
	lost := []*harnessPaidSearch{}
	for _, node := range nodes {
		if node == nil || node.Entry == nil || node.untrustedAccounting {
			continue
		}
		if message := node.Entry.Message(); message != nil {
			for _, callId := range harnessResultsIn(message) {
				lost = slices.DeleteFunc(lost, func(search *harnessPaidSearch) bool {
					return callId != "" && (search.call == callId || search.toldBy == callId)
				})
			}
			continue
		}
		mark := &harnessPaidSearchMark{}
		if !harnessIsPaidSearchEntry(node.Entry) || node.Untrusted || json.Unmarshal(node.Entry.Field("data"), mark) != nil || mark.Run != runId {
			continue
		}
		at := slices.IndexFunc(lost, func(search *harnessPaidSearch) bool { return search.id == mark.Search })
		switch {
		case !mark.Told && at < 0:
			lost = append(lost, &harnessPaidSearch{id: mark.Search, call: mark.Call, engine: mark.Engine, paidAt: time.UnixMilli(mark.Millis)})
		case !mark.Told:
			// a refused payment's next one, for the same search
			lost[at].engine, lost[at].paidAt = mark.Engine, time.UnixMilli(mark.Millis)
		case 0 <= at && mark.By != "":
			lost[at].toldBy = mark.By
		case 0 <= at:
			lost = slices.Delete(lost, at, at+1)
		}
	}
	for _, search := range lost {
		// that call was cut off too, so nobody was told
		search.toldBy = ""
	}
	return lost
}

// What the record of a run leaves to a run that goes on from it.
func sessionLostSearches(view *SessionRunView) []*harnessPaidSearch {
	nodes, _ := sessionEntryNodes(view)
	return harnessLostSearches(view.RunId, nodes)
}

// Writes the mark of the search that callId asked for and that pays engine next. On an error nothing may be paid.
func (self *harnessAgent) markPaidSearch(ctx context.Context, searchId Id, callId string, engine string) error {
	if self == nil {
		return nil
	}
	return self.writePaidSearch(ctx, &harnessPaidSearchMark{Search: searchId, Call: callId, Engine: engine, Millis: self.harness.clock.Now().UnixMilli()})
}

// Writes the lost searches of the run that this one continues as its own, before it may search.
func (self *harnessAgent) carryPaidSearches(ctx context.Context, searches []*harnessPaidSearch) error {
	carried := []*harnessPaidSearch{}
	for _, search := range searches {
		// its call is another run's, and an id like it may come again here
		if err := self.writePaidSearch(ctx, &harnessPaidSearchMark{Search: search.id, Engine: search.engine, Millis: search.paidAt.UnixMilli()}); err != nil {
			return err
		}
		carried = append(carried, &harnessPaidSearch{id: search.id, engine: search.engine, paidAt: search.paidAt})
	}
	self.run.paidSearches.add(carried)
	return nil
}

// Tells the agent of its lost searches as the error of the search that callId asks for, which then doesn't go out. Nil where it knows of all.
func (self *harnessAgent) tellLostSearches(ctx context.Context, callId string) error {
	if self == nil {
		return nil
	}
	lost := self.run.paidSearches.take(func(search *harnessPaidSearch) bool { return true })
	if len(lost) == 0 {
		return nil
	}
	self.markSearchesTold(ctx, lost, callId)
	return webSearchRefusal(WebSearchCodeAnswerLost, nil, "this search did not go out and paid nothing. Before it, this session may have paid %s, and "+
		"that answer was lost when the app stopped. If the work still needs a search, make the call again: it pays again", harnessPaidSearchText(lost))
}

// What the answer to a call that a restart cut off says of the search lost, which it paid, empty where it paid none.
func harnessCutSearchText(lost []*harnessPaidSearch) string {
	if len(lost) == 0 {
		return ""
	}
	return fmt.Sprintf("it may have paid %s. The daemon restarted before the answer came, so the answer is lost, and nothing runs the search now. "+
		"If the work still needs it, make the call again: it pays again", harnessPaidSearchText(lost))
}

// Marks that the agent hears of lost, from the result of callId, or from an answer in the record for none. Where that can't be written, the
// agent hears it once more after the next restart.
func (self *harnessAgent) markSearchesTold(ctx context.Context, lost []*harnessPaidSearch, callId string) {
	for _, search := range lost {
		if err := self.writePaidSearch(context.WithoutCancel(ctx), &harnessPaidSearchMark{Search: search.id, Told: true, By: callId}); err != nil {
			self.harness.log.Warningf("[harness]that the agent heard of a lost search could not be written: %v", err)
			return
		}
	}
}

// Appends mark to the run's journal.
func (self *harnessAgent) writePaidSearch(ctx context.Context, mark *harnessPaidSearchMark) error {
	mark.Run, mark.Agent = self.run.runId, self.id
	data, err := json.Marshal(mark)
	if err != nil {
		return err
	}
	entry := NewHarnessPiCustomEntry(NewHarnessPiEntryId(), self.turnPoint().leaf, self.harness.clock.Now(), harnessPaidSearchEntry, data)
	return self.appendJournalNode(ctx, entry, nil, false, "", nil)
}

// Whom lost paid and when, such as "Brave for a web search on 2026-12-29 at 05:12 UTC".
func harnessPaidSearchText(lost []*harnessPaidSearch) string {
	texts := []string{}
	for _, search := range lost {
		engine := "an engine"
		if search.engine != "" {
			engine = HarnessSanitizeLine(WebSearchEngineName(search.engine))
		}
		texts = append(texts, engine+" for a web search on "+search.paidAt.UTC().Format("2006-01-02 at 15:04")+" UTC")
	}
	return strings.Join(texts, " and ")
}

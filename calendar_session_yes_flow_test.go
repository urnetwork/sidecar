//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// A session's first change to a Google calendar as two agents of it live it (DESIGN-COMPUTE §23.9, §34.6; owner decision
// 1709), through CF-17's world (calendar_flow_export_test.go): both changes park on the one card, which says what a yes
// also does; the person's phone answers it, each agent hears what became of its own change, and the next change goes at once
// after a yes and asks again after a no. Synthetic values only.

package sidecar_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The person says yes: both changes are made, and a later one with nobody asked.
func TestCalendarFlowSessionYes(t *testing.T) {
	testCalendarFlowSession(t, true)
}

// The person says no: neither is made, and a later one asks.
func TestCalendarFlowSessionNo(t *testing.T) {
	testCalendarFlowSession(t, false)
}

func testCalendarFlowSession(t *testing.T, approves bool) {
	stand := newTestCalendarYesLinks(t, sidecar.ServiceConfirmSession)
	model, err := computetest.NewScriptedModel(&computetest.ScriptedModelArgs{})
	if err != nil {
		t.Fatal(err)
	}
	router, err := model.Router(nil)
	if err != nil {
		t.Fatal(err)
	}
	world := sidecar.NewCalendarFlowWorldForTest(t, &sidecar.CalendarFlowWorldArgsForTest{Router: router, Links: stand.links, Transport: stand.transport,
		Acknowledged: "connect:google"}, computetest.ScriptedModelDefaultName)
	// the child works to its parent's deadline, so a note about it follows what the person said (ScriptedMatch.AfterUserText)
	adds := func(says string, id string, label string, title string, hour int) *computetest.ScriptedTurn {
		// each names a day, so a word of the Harness's about the time may follow it
		return &computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{AfterUserText: says},
			ToolCalls: []*computetest.ScriptedToolCall{{Id: id, Name: sidecar.CalendarToolAdd,
				Arguments: `{"calendar":"` + label + `","events":[` + testCalendarYesEvent(title, hour, "") + `]}`}}}
	}
	parked := func(id string) *computetest.ScriptedTurn {
		return &computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{ToolCallId: id, ToolResultText: `"parked"`}, Text: []string{"It waits for your approval."}}
	}
	turns := []*computetest.ScriptedTurn{adds("Add lunch", "lunch", "work", "Lunch", 12), parked("lunch"), adds("Add a walk", "walk", "home", "Walk", 17), parked("walk")}
	later := &computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{ToolCallId: "dinner", ToolResultText: `"added"`}, Text: []string{"Dinner is in."}}
	heard := []string{"Your call lunch", "Your call walk"}
	if !approves {
		later = parked("dinner")
	}
	for _, text := range heard {
		turns = append(turns, &computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{AfterUserText: text}, Text: []string{"Understood."}})
	}
	if err := model.Script(append(turns, adds("Add dinner", "dinner", "work", "Dinner", 19), later)...); err != nil {
		t.Fatal(err)
	}

	// the first agent's change opens the card, for a run that read nothing
	world.Prompt("Add lunch on Tuesday.")
	waited := world.Until(sidecar.HarnessEventApprovalPending)
	approvalId := testCalendarFlowCard(t, waited[len(waited)-1])
	world.Until(sidecar.HarnessEventAgentSettled)
	world.Idle()

	// the other agent's waits on the same one
	child := world.Child()
	child.Prompt("Add a walk on Tuesday.")
	waited = child.Until(sidecar.HarnessEventCallParked)
	if call := waited[len(waited)-1].ParkedCall(); call == nil || call.ApprovalId != approvalId || world.RequestCount() != 1 {
		t.Fatalf("the other agent waits on %+v, with %d requests", call, world.RequestCount())
	}
	child.Until(sidecar.HarnessEventAgentSettled)
	child.Idle()
	if stand.written() != 0 {
		t.Fatalf("%d events written before the person decided", stand.written())
	}

	// one decision, and each hears of its own change
	selected, outcome, written := []uint32{0}, sidecar.HarnessParkedRan, 2
	if !approves {
		selected, outcome, written = nil, sidecar.HarnessParkedDenied, 0
	}
	stand.nextSecond()
	world.Decide(approvalId, selected)
	for _, agent := range []*sidecar.CalendarFlowWorldForTest{world, child} {
		resumed := agent.Until(sidecar.HarnessEventCallResumed)
		if call := resumed[len(resumed)-1].ParkedCall(); call == nil || call.Outcome != outcome || call.ApprovalId != approvalId {
			t.Fatalf("the change ended as %+v", call)
		}
		agent.Until(sidecar.HarnessEventAgentSettled)
		agent.Idle()
	}
	if stand.written() != written || world.RequestCount() != 1 {
		t.Fatalf("%d events written, %d requests: the agents heard %q and %q", stand.written(), world.RequestCount(), testCalendarFlowHeard(world), testCalendarFlowHeard(child))
	}

	// the session's next change
	stand.nextSecond()
	world.Prompt("Add dinner on Tuesday.")
	// the end of its call: what came before it is of this change or of an earlier turn's end
	events := world.Until(sidecar.HarnessEventToolExecutionEnd)
	world.Until(sidecar.HarnessEventAgentSettled)
	world.Idle()
	asked := slices.IndexFunc(events, func(event *sidecar.HarnessEvent) bool { return event.Type == sidecar.HarnessEventApprovalPending })
	if approves && (asked != -1 || stand.written() != 3 || world.RequestCount() != 1) {
		t.Fatalf("after the yes: asked %v, %d events written, %d requests: the agent heard %q", asked != -1, stand.written(), world.RequestCount(), testCalendarFlowHeard(world))
	}
	if !approves && (asked == -1 || stand.written() != 0 || world.RequestCount() != 2 || testCalendarFlowCard(t, events[asked]) == approvalId) {
		t.Fatalf("after the no: asked %v, %d events written, %d requests: the agent heard %q", asked != -1, stand.written(), world.RequestCount(), testCalendarFlowHeard(world))
	}
}

// Each event that the agent's world read, by its type, with a message's text beside it.
func testCalendarFlowHeard(world *sidecar.CalendarFlowWorldForTest) []string {
	heard := []string{}
	for _, event := range world.Events() {
		says := string(event.Type)
		if message := event.Message(); message != nil && event.Type == sidecar.HarnessEventMessageEnd {
			says += ": " + message.Text()
		}
		heard = append(heard, says)
	}
	return heard
}

// The card of a session's first change, which a clean run asks for: its request.
func testCalendarFlowCard(t *testing.T, event *sidecar.HarnessEvent) sidecar.Id {
	t.Helper()
	approvalIdText, kind, tainted, evidence := "", "", true, []string{}
	page := &sidecar.ApprovalPage{}
	event.Decode("approvalId", &approvalIdText)
	event.Decode("kind", &kind)
	event.Decode("tainted", &tainted)
	event.Decode("evidence", &evidence)
	event.Decode("page", page)
	says := slices.ContainsFunc(page.Meanings, func(note *sidecar.ApprovalNote) bool {
		return note.Id == sidecar.ApprovalNoteDoesCalendarSession && strings.Contains(note.Text, "the rest of this session on this calendar account")
	})
	if kind != "calendar_write" || tainted || !says || !slices.Equal(evidence, []string{"device", "presence"}) {
		t.Fatalf("the card: %q, tainted %v, evidence %v, meanings %+v", kind, tainted, evidence, page.Meanings)
	}
	approvalId, err := sidecar.ParseId(approvalIdText)
	if err != nil {
		t.Fatal(err)
	}
	return approvalId
}

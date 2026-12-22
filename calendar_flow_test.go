//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// CF-17 end to end (DESIGN-COMPUTE §23.10, §3.4; MAILCAL-M13-10), "summarize my unread mail and add the events to my
// calendar", on computetest.ScriptedModel behind INFER's own router and computetest.FakeCalendarServer behind the
// calendar's transport, through the world calendar_flow_export_test.go stands: mail_list(unread) tainting the run
// before its page reaches the model, which reads it between the untrusted-data markers; mail_read; calendar_add of
// three events citing the message; kind 25 for the tainted run, its approval_pending answered by the person's phone
// with the second event switched off; each selected event written once by a create-only PUT (If-None-Match: *) and
// the switched-off one never sent; the cards, written, declined and written, after the journaled result; the
// result as the record keeps it; and the mail_summary card citing the message. Synthetic values only.

package sidecar_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// CF-17 (see the file header).
func TestCalendarFlowCf17(t *testing.T) {
	testCalendarFlowCf17(t, false, false)
}

// Keep the approved event choices in the same turn as the summary.
func TestCalendarFlowCf17Inline(t *testing.T) {
	testCalendarFlowCf17(t, true, false)
}

// A denied calendar request must leave the proposed events unwritten.
func TestCalendarFlowCf17Denied(t *testing.T) {
	testCalendarFlowCf17(t, false, true)
}

// Keep the inline transcript. A parked call first reports the ticket and only later the gate's answer.
func testCalendarFlowCf17(t *testing.T, inline, deny bool) {
	stand := newTestCalendarStand(t)
	links := &testCalendarToolLinks{secrets: map[sidecar.Id]string{}}
	link := stand.caldavLink("personal")
	link.Default = true
	links.add(link, testCalendarPassword)
	model, err := computetest.NewScriptedModel(&computetest.ScriptedModelArgs{})
	if err != nil {
		t.Fatal(err)
	}
	router, err := model.Router(nil)
	if err != nil {
		t.Fatal(err)
	}
	world := sidecar.NewCalendarFlowWorldForTest(t, &sidecar.CalendarFlowWorldArgsForTest{
		Router: router, Inline: inline,
		Mail:      [][]byte{sidecar.CalendarFlowMessageForTest("Offsite plan", "Kickoff at nine, Review at eleven, Party at four, all on 15 December.")},
		Links:     links,
		Transport: stand.transport,
	}, computetest.ScriptedModelDefaultName)
	ids := world.MailIds()
	if len(ids) != 1 {
		t.Fatalf("the mailbox lists %v", ids)
	}
	id := ids[0]
	event := func(title string, hour string) string {
		return `{"title":"` + title + `","start":"2026-12-15T` + hour + `:00:00Z","end":"2026-12-15T` + hour + `:30:00Z","source":"` + id + `"}`
	}
	answer := "Ada's offsite plan (" + id + "): Kickoff and Party are on your calendar; you left Review out."
	summaryText := answer
	if !inline {
		summaryText = "Ada's offsite plan (" + id + "): Kickoff, Review and Party are awaiting your calendar approval."
	}
	turns := []*computetest.ScriptedTurn{
		{Match: &computetest.ScriptedMatch{UserText: "Summarize my unread mail"},
			ToolCalls: []*computetest.ScriptedToolCall{{Id: "list", Name: sidecar.HarnessToolMailList, Arguments: `{"unread":true}`}}},
		{Match: &computetest.ScriptedMatch{ToolCallId: "list"},
			ToolCalls: []*computetest.ScriptedToolCall{{Id: "read", Name: sidecar.HarnessToolMailRead, Arguments: `{"id":"` + id + `"}`}}},
		{Match: &computetest.ScriptedMatch{ToolCallId: "read"},
			ToolCalls: []*computetest.ScriptedToolCall{{Id: "add", Name: sidecar.CalendarToolAdd,
				Arguments: `{"events":[` + event("Kickoff", "09") + `,` + event("Review", "11") + `,` + event("Party", "16") + `]}`}}},
		{Match: &computetest.ScriptedMatch{ToolCallId: "add"}, Text: []string{summaryText}},
	}
	if !inline {
		turns[3].Match.ToolResultText = `"parked"`
		receipt := "it was approved and ran: "
		if deny {
			receipt = "the person denied it, so it did not run"
			answer = "You declined Ada's calendar events. Nothing was added."
		}
		turns = append(turns, &computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{UserText: receipt}, Text: []string{answer}})
	}
	if err := model.Script(turns...); err != nil {
		t.Fatal(err)
	}
	world.Prompt("Summarize my unread mail and add the events to my calendar.")

	// kind 25 for the tainted run: the batch waits on the person
	waited := world.Until(sidecar.HarnessEventApprovalPending)
	pending := waited[len(waited)-1]
	approvalIdText, kind, tainted := "", "", false
	pending.Decode("approvalId", &approvalIdText)
	pending.Decode("kind", &kind)
	pending.Decode("tainted", &tainted)
	if kind != "calendar_write" || !tainted {
		t.Fatalf("approval_pending: %s %q %v", approvalIdText, kind, tainted)
	}
	approvalId, err := sidecar.ParseId(approvalIdText)
	if err != nil {
		t.Fatal(err)
	}
	if _, runTainted := world.RunTainted(); !runTainted {
		t.Fatal("the run is not tainted after reading outside mail")
	}
	// the list reached the model after the taint, between the untrusted-data markers
	calls := model.Calls()
	if len(calls) < 2 || !model.Saw([]byte(sidecar.HarnessUntrustedBegin)) {
		t.Fatalf("the model's calls: %d", len(calls))
	}
	if !inline {
		world.Until(sidecar.HarnessEventAgentSettled)
		world.Idle()
		ticket := 0
		for _, event := range world.Events() {
			switch event.Type {
			case "calendar_event", sidecar.HarnessEventCallResumed:
				t.Fatal("the parked call produced a result before the person decided")
			case sidecar.HarnessEventCallParked:
				call := event.ParkedCall()
				if call == nil || call.ApprovalId != approvalId || call.CallId != "add" || call.Row != "K-58" {
					t.Fatal("wrong calendar ticket")
				}
				ticket++
			}
		}
		if ticket != 1 || len(model.Calls()) != 4 {
			t.Fatal("expected one ticket and a pending summary")
		}
	}
	if writes := stand.fake.Writes(); len(writes) != 0 {
		t.Fatalf("written before the approval: %+v", writes)
	}

	// The phone approves with Review switched off, or signs a refusal of the entire batch.
	selected := []uint32{0, 2}
	if deny {
		selected = nil
	}
	world.Decide(approvalId, selected)
	world.Until(sidecar.HarnessEventAgentSettled)
	world.Idle()
	events := world.Events()
	if model.Saw([]byte(testCalendarPassword)) {
		t.Fatal("the tool exposed the calendar credential to the model")
	}
	writes := stand.fake.Writes()
	titles := []string{}
	for _, write := range writes {
		if write.Method != "PUT" || write.IfNoneMatch != "*" || !write.Applied {
			t.Errorf("a write that is no create-only PUT: %+v", write)
		}
		titles = append(titles, string(write.Body))
	}
	if deny {
		if len(writes) != 0 {
			t.Fatal("wrote after denial")
		}
	} else if len(writes) != 2 || !strings.Contains(titles[0], "SUMMARY:Kickoff") || !strings.Contains(titles[1], "SUMMARY:Party") {
		t.Fatalf("the writes: %d", len(writes))
	}

	// the tool's result, as the record keeps it, and the cards after it
	result := &sidecar.CalendarWriteResult{}
	resultSeq := uint64(0)
	cards := []string{}
	var summary *sidecar.HarnessMailSummary
	var final string
	receipts, resumes, results := 0, 0, 0
	for _, event := range events {
		raw, err := event.MarshalJSON()
		if err != nil || strings.Contains(string(raw), testCalendarPassword) {
			t.Fatal("invalid event or exposed calendar credential")
		}
		switch {
		case event.Type == sidecar.HarnessEventCallResumed:
			call := event.ParkedCall()
			want := sidecar.HarnessParkedRan
			if deny {
				want = sidecar.HarnessParkedDenied
			}
			if inline || call == nil || call.CallId != "add" || call.ApprovalId != approvalId || call.Outcome != want {
				t.Fatal("wrong resumed result")
			}
			resumes++
		case event.Type == sidecar.HarnessEventMessageEnd && event.Message().Role() == sidecar.HarnessPiRoleAssistant:
			final = event.Message().Text()
		case event.Type == sidecar.HarnessEventMessageEnd && event.Message().Role() == sidecar.HarnessPiRoleUser && strings.HasPrefix(event.Message().Text(), "[sidecar] Your call add "):
			if resumes != 1 || !strings.Contains(event.Message().Text(), approvalIdText) {
				t.Fatal("resumed message was not for the approved call")
			}
			results++
			if !deny {
				_, body, ok := strings.Cut(event.Message().Text(), "it was approved and ran: ")
				if !ok || json.Unmarshal([]byte(body), result) != nil {
					t.Fatal("missing or invalid calendar receipt")
				}
				resultSeq = event.Seq
			}
		case event.Type == sidecar.HarnessEventMessageEnd && event.Message().Role() == sidecar.HarnessPiRoleToolResult &&
			event.Message().ToolName() == sidecar.CalendarToolAdd:
			receipts++
			if !inline {
				var ticket sidecar.HarnessParkedCall
				if json.Unmarshal(event.Message().Details(), &ticket) != nil || ticket.ApprovalId != approvalId {
					t.Fatal("wrong parked receipt")
				}
				continue
			}
			if err := json.Unmarshal(event.Message().Details(), result); err != nil {
				t.Fatal(err)
			}
			resultSeq = event.Seq
		case event.Type == "calendar_event":
			card := struct {
				ResultSeq uint64 `json:"result_seq"`
				State     string `json:"state"`
				Index     int    `json:"index"`
			}{}
			if !event.Decode("card", &card) || event.Seq <= resultSeq || resultSeq == 0 || card.ResultSeq != resultSeq {
				t.Fatalf("a card before the result, or one that does not read: %s", event.Field("card"))
			}
			cards = append(cards, card.State+" "+string(rune('0'+card.Index)))
		case event.Type == sidecar.HarnessEventMailSummary:
			summary = event.MailSummary()
		}
	}
	states := []string{}
	for _, answer := range result.Events {
		states = append(states, answer.State)
	}
	if receipts != 1 || final != answer || inline && (resumes != 0 || results != 0) || !inline && (resumes != 1 || results != 1 || len(model.Calls()) != 5) {
		t.Fatalf("unexpected calendar transcript, receipts %d resumed %d results %d", receipts, resumes, results)
	}
	if deny {
		if len(states) != 0 || len(cards) != 0 || resultSeq != 0 {
			t.Fatal("projection after a denial")
		}
	} else {
		if !slices.Equal(states, []string{sidecar.CalendarStateAdded, sidecar.CalendarStateDeclined, sidecar.CalendarStateAdded}) {
			t.Fatalf("the result's events: %v", states)
		}
		if !slices.Equal(cards, []string{"written 0", "declined 1", "written 2"}) {
			t.Fatalf("the cards: %v", cards)
		}
	}
	if summary == nil || !slices.Equal(summary.Cited, []string{id}) || summary.Text != summaryText {
		t.Fatalf("the mail summary: %+v", summary)
	}
	if settled := events[len(events)-1]; settled.Type != sidecar.HarnessEventAgentSettled {
		t.Fatalf("the run ended with %s", settled.Type)
	}
}

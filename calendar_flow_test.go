//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// CF-17 end to end (DESIGN-COMPUTE §23.10, §3.4; MAILCAL-M13-10), "summarize my unread mail and add the events to my
// calendar", on computetest.ScriptedModel behind INFER's own router and computetest.FakeCalendarServer behind the
// calendar's transport, through the world calendar_flow_export_test.go stands: mail_list(unread) tainting the run
// before its page reaches the model, which reads it between the untrusted-data markers; mail_read; calendar_add of
// three events citing the message; kind 25 for the tainted run, its approval_pending answered by the person's phone
// with the second event switched off; each selected event written once by a create-only PUT (If-None-Match: *) and
// the switched-off one never sent; the cards, written, declined and written, after the tool's result; the tool's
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
		Router:    router,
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
	if err := model.Script(
		&computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{UserText: "Summarize my unread mail"},
			ToolCalls: []*computetest.ScriptedToolCall{{Id: "list", Name: sidecar.HarnessToolMailList, Arguments: `{"unread":true}`}}},
		&computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{ToolCallId: "list"},
			ToolCalls: []*computetest.ScriptedToolCall{{Id: "read", Name: sidecar.HarnessToolMailRead, Arguments: `{"id":"` + id + `"}`}}},
		&computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{ToolCallId: "read"},
			ToolCalls: []*computetest.ScriptedToolCall{{Id: "add", Name: sidecar.CalendarToolAdd,
				Arguments: `{"events":[` + event("Kickoff", "09") + `,` + event("Review", "11") + `,` + event("Party", "16") + `]}`}}},
		&computetest.ScriptedTurn{Match: &computetest.ScriptedMatch{ToolCallId: "add"}, Text: []string{answer}},
	); err != nil {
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
	if writes := stand.fake.Writes(); len(writes) != 0 {
		t.Fatalf("written before the approval: %+v", writes)
	}

	// the person's phone approves the batch with Review switched off
	world.Decide(approvalId, []uint32{0, 2})
	events := world.Until(sidecar.HarnessEventAgentSettled)
	writes := stand.fake.Writes()
	titles := []string{}
	for _, write := range writes {
		if write.Method != "PUT" || write.IfNoneMatch != "*" || !write.Applied {
			t.Errorf("a write that is no create-only PUT: %+v", write)
		}
		titles = append(titles, string(write.Body))
	}
	if len(writes) != 2 || !strings.Contains(titles[0], "SUMMARY:Kickoff") || !strings.Contains(titles[1], "SUMMARY:Party") {
		t.Fatalf("the writes: %d", len(writes))
	}

	// the tool's result, as the record keeps it, and the cards after it
	result := &sidecar.CalendarWriteResult{}
	resultSeq := uint64(0)
	cards := []string{}
	var summary *sidecar.HarnessMailSummary
	for _, event := range events {
		switch {
		case event.Type == sidecar.HarnessEventMessageEnd && event.Message().Role() == sidecar.HarnessPiRoleToolResult &&
			event.Message().ToolName() == sidecar.CalendarToolAdd:
			if err := json.Unmarshal(event.Message().Details(), result); err != nil {
				t.Fatal(err)
			}
			resultSeq = event.Seq
		case event.Type == "calendar_event":
			card := struct {
				State string `json:"state"`
				Index int    `json:"index"`
			}{}
			if !event.Decode("card", &card) || event.Seq <= resultSeq || resultSeq == 0 {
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
	if !slices.Equal(states, []string{sidecar.CalendarStateAdded, sidecar.CalendarStateDeclined, sidecar.CalendarStateAdded}) {
		t.Fatalf("the result's events: %v", states)
	}
	if !slices.Equal(cards, []string{"written 0", "declined 1", "written 2"}) {
		t.Fatalf("the cards: %v", cards)
	}
	if summary == nil || !slices.Equal(summary.Cited, []string{id}) || summary.Text != answer {
		t.Fatalf("the mail summary: %+v", summary)
	}
	if settled := events[len(events)-1]; settled.Type != sidecar.HarnessEventAgentSettled {
		t.Fatalf("the run ended with %s", settled.Type)
	}
}

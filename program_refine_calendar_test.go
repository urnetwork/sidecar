//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// HIMP-14. The fake CalDAV service sees a single create after the phone's approval.
package sidecar_test

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// No trial may ask for an approval or reach the calendar. The final run starts tainted
// even though the program is trusted and the person's request names the exact event.
func TestProgramRefineCalendarDeliveryOnly(t *testing.T) {
	stand := newTestCalendarStand(t)
	links := &testCalendarToolLinks{secrets: map[sidecar.Id]string{}}
	link := stand.caldavLink("personal")
	link.Default = true
	links.add(link, testCalendarPassword)
	arguments := testCalendarAddArgs(stand, "Weekly release", 11, "")
	world := sidecar.StartRefinedCalendarForTest(t, &sidecar.CalendarFlowWorldArgsForTest{
		Links: links, Transport: stand.transport,
	}, string(arguments))
	waited := world.Until(sidecar.HarnessEventApprovalPending)
	pending := waited[len(waited)-1]
	var id, kind string
	var tainted bool
	pending.Decode("approvalId", &id)
	pending.Decode("kind", &kind)
	pending.Decode("tainted", &tainted)
	if kind != "calendar_write" || !tainted || len(stand.fake.Writes()) != 0 {
		t.Fatalf("before approval: kind=%q tainted=%t writes=%d", kind, tainted, len(stand.fake.Writes()))
	}
	approval, err := sidecar.ParseId(id)
	if err != nil {
		t.Fatal(err)
	}
	// Let the delivery report its parked call. The signed decision then wakes that same run.
	world.Until(sidecar.HarnessEventAgentSettled)
	world.Idle()
	runId, _ := world.RunTainted()
	var ticket *sidecar.HarnessParkedCall
	var report string
	for _, event := range world.Events() {
		switch event.Type {
		case sidecar.HarnessEventMessageEnd:
			if event.Message().Role() == sidecar.HarnessPiRoleAssistant {
				report = event.Message().Text()
			}
		case "calendar_event", sidecar.HarnessEventCallResumed:
			t.Fatal("calendar result before approval")
		case sidecar.HarnessEventCallParked:
			call := event.ParkedCall()
			if ticket != nil || call == nil || call.RunId != runId || call.ApprovalId != approval ||
				call.CallId != "delivery" || call.ToolName != sidecar.CalendarToolAdd || call.Row != "K-58" {
				t.Fatal("expected just the delivery's parked calendar call")
			}
			ticket = call
		}
	}
	if ticket == nil || report != "Waiting for calendar approval." || len(stand.fake.Writes()) != 0 {
		t.Fatal("the delivery must wait for approval before writing")
	}
	world.Decide(approval, []uint32{0})
	world.Until(sidecar.HarnessEventAgentSettled)
	world.Idle()
	writes := stand.fake.Writes()
	if len(writes) != 1 || writes[0].Method != "PUT" || writes[0].IfNoneMatch != "*" || !writes[0].Applied || !strings.Contains(string(writes[0].Body), "SUMMARY:Weekly release") {
		t.Fatalf("calendar writes: %+v", writes)
	}
	approvals, results, resumes, wakes := 0, 0, 0, 0
	var final string
	for _, event := range world.Events() {
		if event.Type == sidecar.HarnessEventApprovalPending {
			approvals++
		}
		if event.Type == sidecar.HarnessEventCallResumed {
			call := event.ParkedCall()
			if call == nil || call.Id != ticket.Id || call.AgentId != ticket.AgentId || call.RunId != runId ||
				call.ApprovalId != approval || call.CallId != "delivery" || call.Outcome != sidecar.HarnessParkedRan {
				t.Fatal("the approved delivery did not resume")
			}
			resumes++
		}
		if event.Type != sidecar.HarnessEventMessageEnd {
			continue
		}
		message := event.Message()
		switch {
		case message.Role() == sidecar.HarnessPiRoleToolResult && message.ToolName() == sidecar.CalendarToolAdd:
			results++
		case message.Role() == sidecar.HarnessPiRoleUser && strings.HasPrefix(message.Text(), "[sidecar] Your call delivery "):
			if resumes != 1 || !strings.Contains(message.Text(), id) {
				t.Fatal("the resumed message did not match the approval")
			}
			wakes++
		case message.Role() == sidecar.HarnessPiRoleAssistant:
			final = message.Text()
		}
	}
	if resumes != 1 || wakes != 1 || final != "Added once." {
		t.Fatalf("resumes=%d wakes=%d final=%q", resumes, wakes, final)
	}
	if approvals != 1 || results != 1 {
		t.Fatalf("approvals=%d calendar results=%d", approvals, results)
	}
}

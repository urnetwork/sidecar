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
	world.Decide(approval, []uint32{0})
	world.Until(sidecar.HarnessEventAgentSettled)
	writes := stand.fake.Writes()
	if len(writes) != 1 || writes[0].Method != "PUT" || writes[0].IfNoneMatch != "*" || !writes[0].Applied || !strings.Contains(string(writes[0].Body), "SUMMARY:Weekly release") {
		t.Fatalf("calendar writes: %+v", writes)
	}
	approvals, results := 0, 0
	for _, event := range world.Events() {
		if event.Type == sidecar.HarnessEventApprovalPending {
			approvals++
		}
		if event.Type == sidecar.HarnessEventMessageEnd && event.Message().Role() == sidecar.HarnessPiRoleToolResult && event.Message().ToolName() == sidecar.CalendarToolAdd {
			results++
		}
	}
	if approvals != 1 || results != 1 {
		t.Fatalf("approvals=%d calendar results=%d", approvals, results)
	}
}

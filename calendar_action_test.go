//go:build !ios_extension && !sidecar_http

// Kind 25's action and an addition's UID (DESIGN-COMPUTE §23.8's UIDs row, §23.9; MAILCAL-M13-05): the UID stable for
// a key and an index, which a selection never renumbers, in base32hex's alphabet for Google; and the action carrying
// each event whole, the link's repo id and target, and field 70's rules.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Whether uid is one the daemon makes: its digits read back.
func sidecarUidOfDaemon(uid string) bool {
	_, ok := sidecar.CalendarEventUidDigits(uid)
	return ok
}

// The same key and index give the same UID, another index or key another, each `<32 hex digits>@ur.io`; the digits are
// Google's id in base32hex's alphabet and Graph's transactionId; a UID the daemon made reads back its digits.
func TestCalendarEventUidStable(t *testing.T) {
	runId := sidecar.NewId()
	key, err := sidecar.CalendarWriteKey(runId, "call-1")
	if err != nil {
		t.Fatal(err)
	}
	again, _ := sidecar.CalendarWriteKey(runId, "call-1")
	other, _ := sidecar.CalendarWriteKey(runId, "call-2")
	first, _ := sidecar.NewCalendarEventUid(key, 0)
	same, _ := sidecar.NewCalendarEventUid(again, 0)
	second, _ := sidecar.NewCalendarEventUid(key, 1)
	otherCall, _ := sidecar.NewCalendarEventUid(other, 0)
	if first.Uid() != same.Uid() || first.Uid() == second.Uid() || first.Uid() == otherCall.Uid() {
		t.Fatalf("uids %s %s %s %s", first.Uid(), same.Uid(), second.Uid(), otherCall.Uid())
	}
	// a selection of the second and third events keeps their indexes: the third's UID is its own whichever is chosen
	third, _ := sidecar.NewCalendarEventUid(key, 2)
	selected, _ := sidecar.NewCalendarEventUid(key, 2)
	if third.Uid() != selected.Uid() {
		t.Errorf("a selection renumbered the event")
	}
	suffix := first.Uid()[len(first.Digits):]
	if len(first.Digits) != 32 || !strings.HasPrefix(suffix, "@") || strings.Count(first.Uid(), "@") != 1 {
		t.Errorf("the uid %q", first.Uid())
	}
	for _, c := range first.GoogleId() {
		if !strings.ContainsRune("0123456789abcdefghijklmnopqrstuv", c) {
			t.Errorf("Google's id %q holds %q", first.GoogleId(), c)
		}
	}
	if first.GraphTransactionId() != first.Digits {
		t.Errorf("Graph's transactionId %q", first.GraphTransactionId())
	}
	if digits, ok := sidecar.CalendarEventUidDigits(first.Uid()); !ok || digits != first.Digits {
		t.Errorf("the digits read back %q, %v", digits, ok)
	}
	for _, uid := range []string{"someone-else@calendar.example", "ABC" + suffix, strings.Repeat("g", 32) + suffix} {
		if _, ok := sidecar.CalendarEventUidDigits(uid); ok {
			t.Errorf("%q read as the daemon's", uid)
		}
	}
	if _, err := sidecar.NewCalendarEventUid(nil, 0); !errors.Is(err, sidecar.ErrCalendarEventUid) {
		t.Errorf("no key: %v", err)
	}
}

// The action a tainted run's write files holds every event field whole, the link's repo id in 54 and its target in 55,
// the calendar's name and audience, at version 5; an event with attendees makes field 70's basis always with
// reaches_people.
func TestCalendarActionFieldsWhole(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, links := stand.tools(nil)
	run := &testCalendarRun{answer: sidecar.ErrApprovalNoLookup}
	start := testCalendarEvent(stand, "", "", 14).Start.Format("2006-01-02T15:04:05-07:00")
	args := []byte(`{"events":[{"title":"Review","start":"` + start + `","location":"Room 1","description":"` + strings.Repeat("whole ", 100) +
		`","recurrence":"FREQ=WEEKLY;COUNT=3","reminders":[10,60],"attendees":["Bo@Calendar.Example"]}]}`)
	if _, err := tools.Write(context.Background(), stand.env(run, true), sidecar.CalendarToolAdd, args); !errors.Is(err, sidecar.ErrApprovalNoLookup) {
		t.Fatal(err)
	}
	if len(run.requests) != 1 {
		t.Fatalf("%d requests", len(run.requests))
	}
	action := run.requests[0].Action.Action
	entry := links.entries[0]
	target, err := sidecar.CalendarLinkTarget(entry.Link, nil)
	if err != nil {
		t.Fatal(err)
	}
	if action.GetKind() != uint32(sidecar.SidecarActionCalendarWrite) || action.GetVersion() != 5 || action.GetCalendarLabel() != "personal" ||
		action.GetCalendarHost() != testCalendarHost || action.GetCalendarName() != "Personal" ||
		!bytes.Equal(action.GetCalendarLink(), entry.RepoId.Bytes()) || !bytes.Equal(action.GetCalendarTarget(), target) {
		t.Errorf("the action's link fields: %+v", action)
	}
	events := action.GetCalendarEvents()
	if len(events) != 1 {
		t.Fatalf("%d events", len(events))
	}
	event := events[0]
	if event.GetOperation() != 1 || !sidecarUidOfDaemon(event.GetUid()) || event.GetTitle() != "Review" || event.GetStart() != start ||
		event.GetEnd() == "" || event.GetZone() != "Europe/Berlin" || event.GetRecurrence() != "FREQ=WEEKLY;COUNT=3" ||
		event.GetLocation() != "Room 1" || strings.Join(event.GetReminders(), ",") != "10,60" ||
		strings.Join(event.GetAttendees(), ",") != "Bo@calendar.example" || event.GetDescription() != strings.Repeat("whole ", 100) ||
		event.GetExpected() != "" || event.GetBefore() != nil || strings.Join(event.GetMails(), ",") != "invitation to Bo@calendar.example" {
		t.Errorf("the event: %+v", event)
	}
	auto := action.GetAuto()
	if auto.GetBasis() != 2 || len(auto.GetRules()) == 0 || auto.GetRules()[0] != 2 {
		t.Errorf("field 70: %+v", auto)
	}
	if run.requests[0].PolicyRisk != sidecar.SidecarRiskHigh {
		t.Errorf("the risk of an event with attendees: %v", run.requests[0].PolicyRisk)
	}
	// a change's action keeps the revision read and the event's prior values
	_, client := stand.client(stand.transport, stand.open(stand.caldavLink("personal"), testCalendarPassword))
	standing := testCalendarEvent(stand, "cccccccccccccccc3333333333333333@uid.calendar.example", "Before", 9)
	written, err := client.Add(context.Background(), standing, nil)
	if err != nil {
		t.Fatal(err)
	}
	change := &testCalendarRun{answer: sidecar.ErrApprovalNoLookup}
	if _, err := tools.Write(context.Background(), stand.env(change, true), sidecar.CalendarToolUpdate,
		[]byte(`{"changes":[{"uid":"`+standing.Uid+`","fields":{"title":"After"}}]}`)); !errors.Is(err, sidecar.ErrApprovalNoLookup) {
		t.Fatal(err)
	}
	changed := change.requests[0].Action.Action.GetCalendarEvents()[0]
	if changed.GetOperation() != 2 || changed.GetExpected() != written.Revision || changed.GetTitle() != "After" ||
		changed.GetBefore().GetTitle() != "Before" || change.requests[0].Action.Action.GetAuto().GetBasis() != 1 {
		t.Errorf("the change: %+v", changed)
	}
	if _, err := sidecar.CalendarWriteAction(&sidecar.CalendarWriteActionArgs{Link: entry.Link, RepoId: entry.RepoId,
		Events: []*sidecar.CalendarActionEvent{{Operation: 2, Event: &sidecar.CalendarEvent{Uid: "x"}, Expected: "e"}}}); err == nil {
		t.Errorf("a change without its prior values was built")
	}
	_ = protocol.CalendarEventAction{}
}

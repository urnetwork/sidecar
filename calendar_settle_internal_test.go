//go:build !ios_extension && !sidecar_http

package sidecar

// §23.9's table for a change left sending whose event still stands at the revision it names (calendarSettledOf;
// MAILCAL-M13-12): sent again where the provider holds a change to that revision; with no conditional write (Graph),
// sent again only for an event without attendees, and uncertain for one with them, since a late first request could
// still apply and mail. A removal at the revision named goes again either way. Synthetic values only.

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Each provider kind's answer for a change and a removal at the revision named, with and without attendees.
func TestCalendarSettledUnconditionalChange(t *testing.T) {
	read := &CalendarEvent{Uid: "a@uid.calendar.example", Revision: "k1"}
	for _, c := range []struct {
		operation   uint32
		attendees   []string
		conditional bool
		want        calendarSettled
	}{
		{operation: approvalComputeEventOperationChange, attendees: []string{"bo@outside.example"}, conditional: true, want: calendarSettledAgain},
		{operation: approvalComputeEventOperationChange, attendees: []string{"bo@outside.example"}, conditional: false, want: calendarSettledUncertain},
		{operation: approvalComputeEventOperationChange, conditional: false, want: calendarSettledAgain},
		{operation: approvalComputeEventOperationRemove, attendees: []string{"bo@outside.example"}, conditional: false, want: calendarSettledAgain},
	} {
		event := &protocol.CalendarEventAction{Operation: c.operation, Uid: read.Uid, Expected: "k1", Attendees: c.attendees}
		if got := calendarSettledOf(event, read, time.UTC, c.conditional); got != c.want {
			t.Errorf("operation %d, attendees %v, conditional %v: %d, want %d", c.operation, c.attendees, c.conditional, got, c.want)
		}
	}
}

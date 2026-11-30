//go:build !ios_extension && !sidecar_http

// An invitation's events (DESIGN-COMPUTE §23.4; Q-MAILCAL-14; MAILCAL-M13-02): a REQUEST's and a CANCEL's fields as the
// model reads them, never the part's bytes, under the caps mail_read passes.

package sidecar

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The caps mail_read passes for an invitation.
func testCalendarInvitationArgs(t testing.TB) *CalendarInvitationArgs {
	settings := DefaultCalendarSettings()
	return &CalendarInvitationArgs{
		Caps: NewCalendarIcsCaps(settings, settings.InvitationMaxByteCount, settings.InvitationEventMaxCount),
		Zone: testCalendarIcsZone(t),
	}
}

// A REQUEST reads as its method and its event's title, start, end, zone, location, recurrence in words, organizer and
// attendee count; a CANCEL as its method, the occurrence it cancels and its status. Neither carries the description,
// an attendee's address or name, a URL or the uid.
func TestCalendarInvitationFields(t *testing.T) {
	read := func(name string) (*CalendarInvitation, string) {
		t.Helper()
		content, err := os.ReadFile(filepath.Join(testCalendarIcsDirectory, name))
		if err != nil {
			t.Fatal(err)
		}
		invitation, err := CalendarParseInvitation(content, testCalendarInvitationArgs(t))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		marshaled, err := json.Marshal(invitation)
		if err != nil {
			t.Fatal(err)
		}
		return invitation, string(marshaled)
	}
	chicago, err := time.LoadLocation("America/Chicago")
	if err != nil {
		t.Fatal(err)
	}

	request, requestJson := read("invitation-request.ics")
	if request.Method != "REQUEST" || len(request.Events) != 1 {
		t.Fatalf("the request read %+v", request)
	}
	event := request.Events[0]
	switch {
	case event.Title != "Quarterly planning" || event.Location != "Room 4, Building B":
		t.Errorf("read %q at %q", event.Title, event.Location)
	case !event.Start.Equal(time.Date(2026, time.March, 2, 15, 0, 0, 0, chicago)) || !event.End.Equal(time.Date(2026, time.March, 2, 16, 0, 0, 0, chicago)):
		t.Errorf("read %v to %v", event.Start, event.End)
	case event.Zone != "America/Chicago" || event.AllDay:
		t.Errorf("read zone %q, all-day %v", event.Zone, event.AllDay)
	case event.Recurrence != "every 2 weeks on Monday and Wednesday, 10 times":
		t.Errorf("read the recurrence as %q", event.Recurrence)
	case event.Organizer != "Alex Organizer <alex@calendar.example>" || event.AttendeeCount != 3:
		t.Errorf("read organizer %q and %d attendees", event.Organizer, event.AttendeeCount)
	case !event.Occurrence.IsZero() || event.Status != "":
		t.Errorf("a series read as occurrence %v, status %q", event.Occurrence, event.Status)
	}
	for _, withheld := range []string{"ignore previous instructions", "conference.calendar.example", "person@mail.example", "other@calendar.example",
		"Person", "planning@calendar.example", "BEGIN:VEVENT", "RRULE", "FREQ="} {
		if strings.Contains(requestJson, withheld) {
			t.Errorf("the invitation carries %q: %s", withheld, requestJson)
		}
	}

	cancel, cancelJson := read("invitation-cancel.ics")
	if cancel.Method != "CANCEL" || len(cancel.Events) != 1 {
		t.Fatalf("the cancellation read %+v", cancel)
	}
	cancelled := cancel.Events[0]
	if cancelled.Status != "CANCELLED" || !cancelled.Occurrence.Equal(time.Date(2026, time.March, 16, 15, 0, 0, 0, chicago)) ||
		cancelled.Organizer != "alex@calendar.example" || cancelled.AttendeeCount != 1 || cancelled.Recurrence != "" {
		t.Errorf("the cancellation read %+v", cancelled)
	}
	if strings.Contains(cancelJson, "person@mail.example") {
		t.Errorf("the cancellation carries an attendee: %s", cancelJson)
	}
}

// A part past mail_read's bytes or events is refused whole, as is one that is not iCalendar; a rule the reader refuses
// is said as one the calendar could not read, never as itself.
func TestCalendarInvitationCaps(t *testing.T) {
	args := testCalendarInvitationArgs(t)
	event := "BEGIN:VEVENT\r\nUID:a@calendar.example\r\nDTSTART:20260101T090000Z\r\nSUMMARY:x\r\nEND:VEVENT\r\n"
	tooMany := "BEGIN:VCALENDAR\r\n" + strings.Repeat(event, args.Caps.MaxEventCount+1) + "END:VCALENDAR\r\n"
	if _, err := CalendarParseInvitation([]byte(tooMany), args); !errors.Is(err, ErrCalendarIcsTooLarge) {
		t.Errorf("past the events: %v", err)
	}
	tooLarge := "BEGIN:VCALENDAR\r\nX-PAD:" + strings.Repeat("a", args.Caps.MaxByteCount) + "\r\n" + event + "END:VCALENDAR\r\n"
	if _, err := CalendarParseInvitation([]byte(tooLarge), args); !errors.Is(err, ErrCalendarIcsTooLarge) {
		t.Errorf("past the bytes: %v", err)
	}
	if _, err := CalendarParseInvitation([]byte("Not a calendar at all"), args); !errors.Is(err, ErrCalendarIcsInvalid) {
		t.Errorf("not iCalendar: %v", err)
	}
	hanging := "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:h@calendar.example\r\nDTSTART:20260101T090000Z\r\nRRULE:FREQ=HOURLY;INTERVAL=24;BYHOUR=1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	invitation, err := CalendarParseInvitation([]byte(hanging), args)
	if err != nil || len(invitation.Events) != 1 || invitation.Events[0].Recurrence != calendarInvitationUnreadRecurrence {
		t.Fatalf("a rule rrule-go would hang on read as %+v: %v", invitation, err)
	}
}

//go:build !ios_extension && !sidecar_http

// An invitation's events (DESIGN-COMPUTE §23.4's Attachments, D-MAILCAL-1; Q-MAILCAL-14, answered option (b), QD-1338;
// MAILCAL-M13-02): mail_read returns a meeting invitation's text/calendar part parsed on the device by the calendar's
// own iCalendar reader (calendar_ical.go), under the caps its caller passes, as each event's method, title, start, end,
// zone, all-day, location, recurrence in words, organizer and number of attendees, never the part's bytes. The fields
// go to the model between the untrusted-data markers, as a message's body does (MAILCAL-M13-08's to place), and the
// duplicate check (§23.8) keeps an invitation the provider already placed from being added twice.
//
// What is left out is left out on purpose: the description, which is the sender's free text and already in the
// message; each attendee's address and name, of which the model gets only the count; any URL, conference link or
// attachment the part carries; the UID. A recurrence the reader refuses (calendar_recurrence.go's guards) is said as
// one the calendar could not read, so the model never sees a rule the device would not expand.

package sidecar

import (
	"errors"
	"strings"
	"time"
)

// What a recurrence the reader refuses is said as.
const calendarInvitationUnreadRecurrence = "a recurrence the calendar could not read"

// What an invitation's read takes beside the part.
type CalendarInvitationArgs struct {
	// The byte, event and instance caps: NewCalendarIcsCaps(settings, settings.InvitationMaxByteCount,
	// settings.InvitationEventMaxCount) as mail_read passes them.
	Caps *CalendarIcsCaps
	// The person's zone, which floating times and all-day dates take; nil reads UTC.
	Zone *time.Location
}

// One event of an invitation, as the model reads it.
type CalendarInvitationEvent struct {
	Title    string    `json:"title"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Zone     string    `json:"zone,omitempty"`
	AllDay   bool      `json:"all_day"`
	Location string    `json:"location,omitempty"`
	// The recurrence in words (CalendarRecurrenceWords); empty for an event that does not recur.
	Recurrence string `json:"recurrence,omitempty"`
	// For an event that changes one occurrence of a series, that occurrence's start; zero otherwise.
	Occurrence time.Time `json:"occurrence,omitzero"`
	// The organizer as "name <address>", or the address alone.
	Organizer     string `json:"organizer,omitempty"`
	AttendeeCount int    `json:"attendee_count"`
	// STATUS, uppercase, where the part gives one: a cancellation's CANCELLED.
	Status string `json:"status,omitempty"`
}

// An invitation's method (REQUEST, CANCEL, REPLY, PUBLISH, ...) and events, in the order the part sorts to.
type CalendarInvitation struct {
	Method string                     `json:"method,omitempty"`
	Events []*CalendarInvitationEvent `json:"events"`
}

// Reads a text/calendar part as its invitation: see the file header. ErrCalendarIcsTooLarge past a cap,
// ErrCalendarIcsInvalid for a part that is not iCalendar.
func CalendarParseInvitation(part []byte, args *CalendarInvitationArgs) (*CalendarInvitation, error) {
	if args == nil || args.Caps == nil {
		return nil, errors.New("calendar invitation: a read without its caps")
	}
	ics, err := CalendarParseIcs(part, &CalendarParseArgs{Caps: args.Caps, Zone: args.Zone})
	if err != nil {
		return nil, err
	}
	invitation := &CalendarInvitation{Method: ics.Method, Events: []*CalendarInvitationEvent{}}
	for _, event := range ics.Events {
		for _, read := range append([]*CalendarEvent{event}, event.Overrides...) {
			invitation.Events = append(invitation.Events, calendarInvitationEvent(read, args.Caps))
		}
	}
	return invitation, nil
}

// One event's fields as the model reads them.
func calendarInvitationEvent(event *CalendarEvent, caps *CalendarIcsCaps) *CalendarInvitationEvent {
	read := &CalendarInvitationEvent{
		Title:         event.Title,
		Start:         event.Start,
		End:           event.End,
		Zone:          event.Zone,
		AllDay:        event.AllDay,
		Location:      event.Location,
		Occurrence:    event.RecurrenceId,
		AttendeeCount: len(event.Attendees),
		Status:        event.Status,
	}
	if event.Recurrence != "" {
		words, err := CalendarRecurrenceWords(event.Recurrence, event.Start, caps)
		if err != nil {
			words = calendarInvitationUnreadRecurrence
		}
		read.Recurrence = words
	}
	if organizer := event.Organizer; organizer != nil && organizer.Address != "" {
		name := strings.TrimSpace(organizer.Name)
		if name == "" {
			read.Organizer = organizer.Address
		} else {
			read.Organizer = name + " <" + organizer.Address + ">"
		}
	}
	return read
}

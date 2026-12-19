//go:build !ios_extension && !sidecar_http && !js

// A calendar invitation needs explicit standing coverage for its exact destination.
package sidecar

import (
	"testing"
	"time"
)

// Exercise the real kind 25 builder. A person can approve invitations on
// this calendar. Another rule, an untrusted input or a replacement account
// still requires a fresh review. All data stays in memory.
func TestChannel5CalendarInvitation(t *testing.T) {
	repo := NewId()
	link := &CalendarLink{
		Format: 1, Form: CalendarLinkFormCaldav, Label: "personal",
		Calendar: &CalendarLinkCalendar{Name: "Personal"}, Writable: true,
		Account: "https://calendar.example.test/person/",
		Url:     "https://calendar.example.test/person/personal/",
		Salt:    make([]byte, calendarLinkSaltByteCount), TimeZone: "UTC",
	}
	target, err := CalendarLinkTarget(link, nil)
	if err != nil {
		t.Fatal(err)
	}
	scope := &ProgramStandingApproval{
		Tools: []string{CalendarToolAdd, CalendarToolUpdate},
		Scope: ProgramStandingScope{Calendars: []*ProgramStandingCalendar{{Link: repo, Target: ProgramSha256(target)}}},
	}
	start := time.Date(2030, time.January, 3, 15, 0, 0, 0, time.UTC)
	invited := &CalendarEvent{
		Uid: "planning@calendar.example.test", Title: "Planning", Start: start, End: start.Add(time.Hour), Zone: "UTC",
		Attendees: []*CalendarAttendee{{Address: "person@example.test"}},
	}
	event := &CalendarActionEvent{Operation: approvalComputeEventOperationAdd, Event: invited}
	args := &CalendarWriteActionArgs{Link: link, RepoId: repo, Events: []*CalendarActionEvent{event}, Secrets: &testSafetySecrets{}}
	check := func(what, tool string, want bool) {
		t.Helper()
		stored, err := CalendarWriteAction(args)
		if err != nil {
			t.Fatal(what, err)
		}
		if got := programStandingActionCovered(scope, tool, stored.Action, false); got != want {
			t.Errorf("%s covered %t, want %t for rules %v", what, got, want, stored.Action.GetAuto().GetRules())
		}
		if programStandingActionCovered(scope, tool, stored.Action, true) {
			t.Fatal(what, "tainted invitation covered")
		}
	}
	check("invitation", CalendarToolAdd, true)
	check("different tool", CalendarToolUpdate, false)
	invited.Description = "unseen\U000E0069"
	check("hidden text", CalendarToolAdd, false)
	invited.Description = ""
	args.Secrets = nil
	check("unavailable check", CalendarToolAdd, false)
	args.Secrets = &testSafetySecrets{}
	event.Operation, event.Expected, event.Before = approvalComputeEventOperationChange, "first", invited
	event.Event = &CalendarEvent{Uid: invited.Uid, Title: "Moved", Start: start, End: invited.End, Zone: "UTC"}
	check("removing attendees", CalendarToolUpdate, true)
	link.Account = "https://calendar.example.test/other/"
	check("changed account", CalendarToolUpdate, false)
}

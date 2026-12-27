//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// This read-only fixture panics on any attempted write.
type harnessCalendarReadback struct {
	CalendarClient
	event   *CalendarEvent
	failure error
}

// Return only the fixture selected before the check.
func (self *harnessCalendarReadback) Get(ctx context.Context, uid string) (*CalendarEvent, error) {
	return self.event, self.failure
}

// The same UID alone cannot verify a write. An unavailable read also
// cannot be mistaken for a confirmed removal.
func TestHarnessAmplifierCalendarReadback(t *testing.T) {
	start := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	source := CalendarEvent{Uid: "fixture", Title: "meeting", Start: start, End: start.Add(time.Hour)}
	action := &CalendarActionEvent{Operation: approvalComputeEventOperationAdd, Event: &source}
	copy := source
	client := &harnessCalendarReadback{event: &copy}
	var checks harnessReadback
	checks.calendar(t.Context(), client, time.UTC, action, CalendarStateAdded)
	copy.Title = "modified"
	checks.calendar(t.Context(), client, time.UTC, action, CalendarStateUpdated)
	action.Operation = approvalComputeEventOperationRemove
	client.event = nil
	client.failure = calendarRefusal(CalendarCodeUnreachable, nil)
	checks.calendar(t.Context(), client, time.UTC, action, CalendarStateDeleted)
	client.failure = calendarRefusal(CalendarCodeNotFound, nil)
	checks.calendar(t.Context(), client, time.UTC, action, CalendarStateDeleted)
	checks.calendar(t.Context(), client, time.UTC, action, CalendarStatePending)
	if checks.verified != 2 || checks.unknown != 1 || checks.different != 1 {
		t.Fatalf("readbacks %+v", checks)
	}
	if text := checks.verifiedText(); text != "2 writes verified by readback" {
		t.Fatalf("the verified writes read %q", text)
	}
}

// A write that differs says what differs, and never what the provider holds there (§31.7).
func TestHarnessCalendarReadbackNamesTheDifference(t *testing.T) {
	start := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	source := CalendarEvent{Uid: "fixture", Title: "meeting", Location: "Room 4", Start: start, End: start.Add(time.Hour)}
	for _, tc := range []struct {
		state      string
		occurrence time.Time
		change     func(held *CalendarEvent)
		failure    error
		want       string
	}{
		{state: CalendarStateAdded, change: func(held *CalendarEvent) { held.Title = "provider-canary-title" }, want: "the event's title"},
		{state: CalendarStateUpdated, change: func(held *CalendarEvent) { held.Start, held.End = start.Add(time.Hour), start.Add(2*time.Hour) }, want: "the event's start and end"},
		{state: CalendarStateUpdated, change: func(held *CalendarEvent) {
			held.Start, held.Location, held.Description = start.Add(time.Minute), "provider-canary-place", "provider-canary-text"
		}, want: "the event's start, location and description"},
		{state: CalendarStateAdded, change: func(held *CalendarEvent) {
			held.Attendees = []*CalendarAttendee{{Address: "provider-canary@guest.example"}}
		}, want: "the event's guests"},
		{state: CalendarStateAdded, failure: calendarRefusal(CalendarCodeNotFound, nil), want: "the event is not there"},
		{state: CalendarStateDeleted, want: "the event is still there"},
		{state: CalendarStateDeleted, occurrence: start, want: "the occurrence is still there"},
		{state: CalendarStateUpdated, occurrence: start, want: "the occurrence is not there"},
	} {
		held := source
		if tc.change != nil {
			tc.change(&held)
		}
		client := &harnessCalendarReadback{event: &held, failure: tc.failure}
		if tc.failure != nil {
			client.event = nil
		}
		var checks harnessReadback
		checks.calendar(t.Context(), client, time.UTC, &CalendarActionEvent{Operation: approvalComputeEventOperationAdd, Event: &source, Occurrence: tc.occurrence}, tc.state)
		want := "1 write differs on readback: " + tc.want + ". Do not repeat an outward action."
		if text := checks.differenceText(); checks.different != 1 || checks.verified != 0 || checks.unknown != 0 || text != want {
			t.Errorf("a write %s reads back as %+v, %q, want %q", tc.state, checks, text, want)
		}
	}
}

// A service definition can allow a write without permitting its read. A
// later reconfiguration cannot redirect the check or turn it into a send.
func TestHarnessAmplifierServiceReadback(t *testing.T) {
	write := ServiceCall{RepoId: NewId(), Account: "fixture", Service: "fixture", Host: "example.invalid", Path: "/items/1", Class: ServiceRuleWrite, Method: http.MethodPut}
	read := write
	read.Method, read.Class, read.Ruled = http.MethodGet, ServiceRuleRead, true
	if !harnessSameResource(&write, &read) {
		t.Fatal("same resource refused")
	}
	read.Class = ServiceRuleWrite
	if harnessSameResource(&write, &read) {
		t.Fatal("write allowed as a check")
	}
	read.Class = ServiceRuleRead
	read.Host = "other.invalid"
	if harnessSameResource(&write, &read) {
		t.Fatal("changed resource allowed")
	}
	var checks harnessReadback
	change := &ServiceCallDetails{Method: http.MethodPatch, Request: []byte(`{"name":"blue","count":2}`)}
	checks.service(change, &ServiceCallDetails{Status: 200, Body: []byte(`{"count":2,"id":3,"name":"blue"}`)})
	checks.service(change, &ServiceCallDetails{Status: 200, Body: []byte(`{"count":2,"name":"red"}`)})
	checks.service(change, &ServiceCallDetails{Status: 503})
	checks.service(&ServiceCallDetails{Method: http.MethodDelete}, &ServiceCallDetails{Status: 404})
	if checks.verified != 2 || checks.different != 1 || checks.unknown != 1 {
		t.Fatalf("checks %+v", checks)
	}
	checks.service(change, &ServiceCallDetails{Status: 200, Body: []byte(`{"other":"provider-canary"}`)})
	checks.service(&ServiceCallDetails{Method: http.MethodDelete}, &ServiceCallDetails{Status: 200})
	const want = `3 writes differ on readback: the field "name"; the fields "count" and "name"; the item is still there. Do not repeat an outward action.`
	if text := checks.differenceText(); text != want {
		t.Fatalf("the differing writes read %q, want %q", text, want)
	}
}

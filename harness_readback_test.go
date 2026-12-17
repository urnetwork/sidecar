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
}

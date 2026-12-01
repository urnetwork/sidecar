//go:build !ios_extension && !sidecar_http

// What the calendar tools' core gives a caller that answers at once and holds disclosures, MCP's (DESIGN-COMPUTE §15.2,
// §23.9, §25.12; MAILCAL-M13-11), on computetest.FakeCalendarServer through the tools' stand (calendar_tools_test.go):
// a gate that answers approval_pending leaves the batch pending under the request's id with nothing written, so the
// same call again finds that request; and a link reached through a connection is held to connect:<service> before it
// is opened, a call with no check refused such a link, so a refused call reads nothing and taints nothing.

package sidecar_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A tainted batch whose gate answers approval_pending at once: each live event pending, the request's id named, a
// duplicate still exists, nothing written; the same call again files the same action, its UIDs unchanged.
func TestCalendarWritePendingAnswersAtOnce(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, _ := stand.tools(nil)
	_, client := stand.client(stand.transport, stand.open(stand.caldavLink("personal"), testCalendarPassword))
	standing := testCalendarEvent(stand, "cccccccccccccccc3333333333333333@uid.calendar.example", "Yoga", 7)
	if _, err := client.Add(context.Background(), standing, nil); err != nil {
		t.Fatal(err)
	}
	approvalId := sidecar.NewId()
	run := &testCalendarRun{answer: &sidecar.ApprovalPendingError{ApprovalId: approvalId}}
	env := stand.env(run, true)
	lunch := testCalendarEvent(stand, "", "Lunch with Bo", 12)
	webinar := testCalendarEvent(stand, "", "Webinar", 15)
	args := []byte(`{"events":[` +
		`{"title":"Lunch with Bo","start":"` + lunch.Start.Format("2006-01-02T15:04:05-07:00") + `"},` +
		`{"title":"yoga","start":"` + standing.Start.Format("2006-01-02T15:04:05-07:00") + `"},` +
		`{"title":"Webinar","start":"` + webinar.Start.Format("2006-01-02T15:04:05-07:00") + `"}]}`)
	writesBefore := len(stand.fake.Writes())
	result, err := tools.Write(context.Background(), env, sidecar.CalendarToolAdd, args)
	if err != nil {
		t.Fatal(err)
	}
	answers := testCalendarAnswers(t, result)
	states := []string{}
	for _, answer := range answers.Events {
		states = append(states, answer.State)
	}
	if answers.ApprovalId != approvalId.String() || !answers.Outward ||
		!slices.Equal(states, []string{sidecar.CalendarStatePending, sidecar.CalendarStateExists, sidecar.CalendarStatePending}) {
		t.Fatalf("the answer: %+v, states %v", answers, states)
	}
	if len(stand.fake.Writes()) != writesBefore || len(run.requests) != 1 {
		t.Fatalf("%d writes while pending, %d requests", len(stand.fake.Writes())-writesBefore, len(run.requests))
	}
	if events := run.requests[0].Action.Action.GetCalendarEvents(); len(events) != 2 {
		t.Fatalf("the batch's action holds %d events", len(events))
	}

	// the same call again, the decision still to come: the same action filed, the same id answered
	again, err := tools.Write(context.Background(), env, sidecar.CalendarToolAdd, args)
	if err != nil {
		t.Fatal(err)
	}
	if testCalendarAnswers(t, again).ApprovalId != approvalId.String() || len(run.requests) != 2 ||
		string(run.requests[1].Action.Bytes) != string(run.requests[0].Action.Bytes) {
		t.Errorf("a second call's action differs, or its answer: %+v", testCalendarAnswers(t, again))
	}
}

// A google link, as MAILCAL-M13-12 will read one, beside the stand's caldav link.
func testCalendarGoogleLink(links *testCalendarToolLinks, label string) sidecar.Id {
	connectionId := sidecar.NewId()
	return links.add(&sidecar.CalendarLink{
		Format:     1,
		Label:      label,
		Form:       sidecar.CalendarLinkFormGoogle,
		Connection: &connectionId,
		Calendar:   &sidecar.CalendarLinkCalendar{Id: "primary", Name: "Work"},
		Salt:       make([]byte, 16),
		Writable:   true,
		TimeZone:   "Europe/Berlin",
		Egress:     sidecar.AclComputeEgressAuto,
	}, "")
}

// A link reached through a connection waits on connect:<service>: a call whose check refuses it answers that refusal
// with nothing read, its run untainted; a caller with no check is refused such a link; a caldav or ics link names no
// disclosure, so a call naming the caldav calendar alone never asks.
func TestCalendarOauthLinkWaitsOnDisclosure(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, links := stand.tools(nil)
	testCalendarGoogleLink(links, "work")
	if id := sidecar.CalendarLinkDisclosureId(stand.caldavLink("personal")); id != "" {
		t.Errorf("a caldav link waits on %q", id)
	}

	refusal := &sidecar.DisclosureRequiredError{Id: "connect:google", Version: 2, Summary: "Your agents use your Google account"}
	asked := []string{}
	run := &testCalendarRun{}
	env := stand.env(run, false)
	env.Disclosure = func(ctx context.Context, id string) error {
		asked = append(asked, id)
		return refusal
	}
	requestsBefore := len(stand.fake.Requests())
	_, err := tools.List(context.Background(), env, testCalendarListArgs(stand, ""))
	if !errors.Is(err, sidecar.ErrDisclosureRequired) || !slices.Equal(asked, []string{"connect:google"}) {
		t.Fatalf("every calendar: %v, asked %v", err, asked)
	}
	if run.tainted || len(stand.fake.Requests()) != requestsBefore {
		t.Fatalf("a refused list tainted %v or read %d", run.tainted, len(stand.fake.Requests())-requestsBefore)
	}
	_, err = tools.Write(context.Background(), env, sidecar.CalendarToolAdd,
		testCalendarAddArgs(stand, "Offsite", 9, ""))
	if err != nil {
		// the default is personal, which waits on nothing: only a call naming work asks
		t.Fatalf("the default calendar: %v", err)
	}
	_, err = tools.Write(context.Background(), env, sidecar.CalendarToolAdd,
		[]byte(`{"calendar":"work","events":[{"title":"Offsite","start":"2030-01-02T09:00:00+01:00"}]}`))
	if !errors.Is(err, sidecar.ErrDisclosureRequired) {
		t.Fatalf("a write to work: %v", err)
	}

	// the person's own calendar alone asks nothing
	asked = nil
	if _, err := tools.List(context.Background(), env, testCalendarListArgs(stand, `,"calendar":"personal"`)); err != nil || len(asked) != 0 {
		t.Fatalf("personal alone: %v, asked %v", err, asked)
	}

	// no check: refused before anything is read
	unchecked := stand.env(&testCalendarRun{}, false)
	requestsBefore = len(stand.fake.Requests())
	if _, err := tools.List(context.Background(), unchecked, testCalendarListArgs(stand, `,"calendar":"work"`)); err == nil ||
		len(stand.fake.Requests()) != requestsBefore {
		t.Fatalf("no check: %v, %d requests", err, len(stand.fake.Requests())-requestsBefore)
	}
}

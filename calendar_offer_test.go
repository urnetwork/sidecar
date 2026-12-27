//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// What a calendar_add answers where no calendar takes events: three of them, one whose time doesn't read, one said twice,
// and one that failed for another reason.
func calendarOfferTestResult() *CalendarWriteResult {
	meeting := &CalendarProposal{Index: 0, Title: "Planning", Start: "2026-12-29T10:00:00+01:00", End: "2026-12-29T11:00:00+01:00", Zone: "Europe/Berlin",
		Location: "Room 2", Description: "Bring the numbers", Recurrence: "FREQ=WEEKLY;COUNT=3", Reminders: []int{15}, Attendees: []string{"a@example.com"}}
	failed := func(index int, code CalendarErrorCode) *CalendarEventAnswer {
		return &CalendarEventAnswer{Index: index, State: CalendarStateFailed, Code: code}
	}
	return &CalendarWriteResult{
		Kind: "calendar_write", Tool: CalendarToolAdd,
		Events: []*CalendarEventAnswer{failed(0, CalendarCodeNoLink), failed(1, CalendarCodeReadOnlyLink), failed(2, CalendarCodeNoLink),
			failed(3, CalendarCodeInvalidSource)},
		Proposals: []*CalendarProposal{
			{Index: 1, Title: "Holiday", Start: "2026-12-30", End: "2027-01-02", AllDay: true}, meeting, meeting, nil,
			{Index: 2, Title: "Never", Start: "soon", End: "later"},
			{Index: 3, Title: "Forged", Start: "2026-12-30", End: "2026-12-31", AllDay: true},
			{Index: 9, Title: "Of no call", Start: "2026-12-30", End: "2026-12-31", AllDay: true},
		},
	}
}

// The offers are the call's own events in its order, under the UIDs the live card's have, and a file that invites nobody.
func TestCalendarOffersOfACall(t *testing.T) {
	runId := NewId()
	offers := CalendarOffersOf(runId, "call-1", calendarOfferTestResult())
	if len(offers) != 2 || offers[0].Proposal().Title != "Planning" || offers[1].Proposal().Title != "Holiday" {
		t.Fatalf("%d events are offered", len(offers))
	}
	key, err := CalendarWriteKey(runId, "call-1")
	if err != nil {
		t.Fatal(err)
	}
	if uid, err := NewCalendarEventUid(key, 1); err != nil || uid.Uid() != offers[1].Uid {
		t.Errorf("the second event's UID is %q: %v", offers[1].Uid, err)
	}
	if again := CalendarOffersOf(runId, "call-1", calendarOfferTestResult()); again[0].Uid != offers[0].Uid {
		t.Error("the same event has another UID when it is read again")
	}
	if other := CalendarOffersOf(runId, "call-2", calendarOfferTestResult()); other[0].Uid == offers[0].Uid {
		t.Error("another call's event has the same UID")
	}
	start, end := offers[1].Times()
	if !start.Equal(time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)) || end.Sub(start) != 72*time.Hour {
		t.Errorf("the all-day event goes from %v to %v", start, end)
	}
	content, err := offers[0].Ics(time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"UID:" + offers[0].Uid, "SUMMARY:Planning", "RRULE:FREQ=WEEKLY;COUNT=3", "TZID=Europe/Berlin"} {
		if !strings.Contains(string(content), text) {
			t.Errorf("the file has no %s:\n%s", text, content)
		}
	}
	if strings.Contains(string(content), "METHOD:") || strings.Contains(string(content), "ORGANIZER") || strings.Contains(string(content), "ATTENDEE") {
		t.Errorf("the file is an invitation:\n%s", content)
	}
	if repeat := offers[0].Repeat(); repeat == nil || repeat.Every != "weekly" || repeat.Count != 3 || repeat.Interval != 1 || !repeat.Simple {
		t.Errorf("it repeats as %+v", repeat)
	}
	byDay := calendarOfferTestResult()
	byDay.Proposals[1].Recurrence = "FREQ=WEEKLY;BYDAY=MO,WE"
	if repeat := CalendarOffersOf(runId, "call-1", byDay)[0].Repeat(); repeat == nil || repeat.Simple || !strings.Contains(repeat.Rule, "BYDAY=MO,WE") {
		t.Errorf("a repeat on two days reads as %+v", repeat)
	}
	if offers[1].Repeat() != nil {
		t.Error("an event that doesn't repeat does")
	}
	other := calendarOfferTestResult()
	other.Tool = CalendarToolDelete
	if len(CalendarOffersOf(runId, "call-1", other)) != 0 || len(CalendarOffersOf(runId, "call-1", nil)) != 0 {
		t.Error("another call offers events")
	}
}

// Read back from the record, a session offers each event once, with what the person answered.
func TestCalendarOffersOfASession(t *testing.T) {
	details, err := json.Marshal(calendarOfferTestResult())
	if err != nil {
		t.Fatal(err)
	}
	node := func(tool string) *SessionReadNode {
		item := `{"type":"message","id":"a","message":{"role":"toolResult","toolCallId":"call-1","toolName":"` + tool + `","details":` + string(details) + `}}`
		nodeId := NewId()
		return &SessionReadNode{Body: &protocol.SessionEntryBody{NodeId: nodeId.Bytes(), Item: []byte(item)}}
	}
	view := &SessionRunView{RunId: NewId(), Nodes: []*SessionReadNode{node(CalendarToolList), node(CalendarToolAdd), node(CalendarToolAdd), {}}}
	uid := CalendarOffersOf(view.RunId, "call-1", calendarOfferTestResult())[1].Uid
	offers := calendarOffersOfView(view, map[string]*CalendarOfferAnswer{uid: {Uid: uid, State: CalendarOfferDeclined}})
	if len(offers) != 2 || offers[0].State != "" || offers[1].State != CalendarOfferDeclined {
		t.Fatalf("the session offers %d events", len(offers))
	}
}

// An answer holds on each of the person's devices, can be taken back, and an event that is saved isn't only opened after.
func TestCalendarOfferAnswers(t *testing.T) {
	store := &goAppTestStore{changes: NewMonitorValue(0), pathFiles: map[string]string{}, pathVersions: map[string]int{}}
	at := time.UnixMilli(1000)
	answers := &CalendarOfferAnswers{store: store, now: func() time.Time { at = at.Add(time.Millisecond); return at }}
	offers := CalendarOffersOf(NewId(), "call-1", calendarOfferTestResult())
	state := func(uid string) string {
		uidAnswers, err := (&CalendarOfferAnswers{store: store}).All(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if uidAnswers[uid] == nil {
			return ""
		}
		return uidAnswers[uid].State
	}
	for _, step := range []struct{ answer, want string }{
		{answer: CalendarOfferOpened, want: CalendarOfferOpened}, {answer: CalendarOfferAdded, want: CalendarOfferAdded},
		{answer: CalendarOfferOpened, want: CalendarOfferAdded}, {answer: CalendarOfferDeclined, want: CalendarOfferDeclined}, {},
	} {
		if err := answers.Answer(t.Context(), offers[0].Uid, step.answer); err != nil || state(offers[0].Uid) != step.want {
			t.Errorf("after %q the answer is %q: %v", step.answer, state(offers[0].Uid), err)
		}
	}
	if err := answers.Answer(t.Context(), offers[0].Uid, "approved"); !errors.Is(err, ErrCalendarOfferInvalid) {
		t.Errorf("an answer that is none: %v", err)
	}
	if err := answers.Answer(t.Context(), "somebody@else", CalendarOfferAdded); !errors.Is(err, ErrCalendarOfferInvalid) {
		t.Errorf("an event that ur never made: %v", err)
	}
	if err := answers.Answer(t.Context(), offers[1].Uid, CalendarOfferDeclined); err != nil {
		t.Fatal(err)
	}
	for i := range calendarOfferAnswerMaxCount {
		key, _ := CalendarWriteKey(NewId(), "call")
		uid, err := NewCalendarEventUid(key, i)
		if err != nil {
			t.Fatal(err)
		}
		if i < 3 || calendarOfferAnswerMaxCount-3 < i {
			if err := answers.Answer(t.Context(), uid.Uid(), CalendarOfferOpened); err != nil {
				t.Fatal(err)
			}
		}
	}
	if state(offers[1].Uid) != CalendarOfferDeclined {
		t.Error("an answer is gone before its place is needed")
	}
}

//go:build !ios_extension && !sidecar_http

// The calendar writes (DESIGN-COMPUTE §23.8, §23.9; Q-MAILCAL-7; MAILCAL-M13-05), on computetest.FakeCalendarServer
// through the tools' stand (calendar_tools_test.go): W in an untainted run with no attendees, written at once and held
// to the agent's hourly writes; kind 25 through the run's gate in a tainted run and for any event with attendees,
// nothing written before it; each change's revision read first; a recurring event's scope required; duplicates
// answered exists; sources refused until the run's mail reads land, and flagged against the message; a tainted run's
// text held to the card and its URLs flagged; an ics link only read, its events offered as proposals.

package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A write's per-event answers.
func testCalendarAnswers(t *testing.T, result *sidecar.HarnessToolResult) *sidecar.CalendarWriteResult {
	t.Helper()
	answers := &sidecar.CalendarWriteResult{}
	if err := json.Unmarshal(result.Details, answers); err != nil {
		t.Fatal(err)
	}
	return answers
}

// calendar_add's arguments for one event at an hour of the stand's next day in Berlin.
func testCalendarAddArgs(stand *testCalendarStand, title string, hour int, extra string) []byte {
	event := testCalendarEvent(stand, "", title, hour)
	return []byte(`{"events":[{"title":"` + title + `","start":"` + event.Start.Format("2006-01-02T15:04:05-07:00") + `"` + extra + `}]}`)
}

// The writes the fake applied.
func testCalendarApplied(stand *testCalendarStand) int {
	applied := 0
	for _, write := range stand.fake.Writes() {
		if write.Applied {
			applied += 1
		}
	}
	return applied
}

// In an untainted run an addition with no attendees is W: written at once, no approval asked, its UID the call's.
func TestCalendarAddUntaintedIsW(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, _ := stand.tools(nil)
	run := &testCalendarRun{}
	env := stand.env(run, false)
	result, err := tools.Write(context.Background(), env, sidecar.CalendarToolAdd, testCalendarAddArgs(stand, "Lunch with Bo", 12, ""))
	if err != nil {
		t.Fatal(err)
	}
	answers := testCalendarAnswers(t, result)
	key, _ := sidecar.CalendarWriteKey(env.RunId, env.ToolCallId)
	uid, _ := sidecar.NewCalendarEventUid(key, 0)
	if len(answers.Events) != 1 || answers.Events[0].State != sidecar.CalendarStateAdded || answers.Events[0].Uid != uid.Uid() ||
		answers.Outward || len(run.requests) != 0 || testCalendarApplied(stand) != 1 || result.Trust != sidecar.HarnessToolTrusted {
		t.Fatalf("answers %+v, %d requests, %d applied", answers.Events, len(run.requests), testCalendarApplied(stand))
	}
}

// In a tainted run the addition is kind 25: filed through the run's gate, nothing written before it, and the call
// fails closed while the gate refuses (until MAILCAL-M13-07's Lookup).
func TestCalendarAddTaintedFilesKind25(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, _ := stand.tools(nil)
	run := &testCalendarRun{answer: sidecar.ErrApprovalNoLookup}
	_, err := tools.Write(context.Background(), stand.env(run, true), sidecar.CalendarToolAdd, testCalendarAddArgs(stand, "Webinar", 15, ""))
	if !errors.Is(err, sidecar.ErrApprovalNoLookup) || len(run.requests) != 1 || run.requests[0].Kind != sidecar.SidecarActionCalendarWrite {
		t.Fatalf("%v, %d requests", err, len(run.requests))
	}
	if testCalendarApplied(stand) != 0 {
		t.Errorf("%d writes before the approval", testCalendarApplied(stand))
	}
	if effect := run.requests[0].Effect; effect == nil {
		t.Fatal("no effect")
	} else if _, err := effect.Run(context.Background(), []byte("key")); !errors.Is(err, sidecar.ErrSidecarEffectNotDone) {
		t.Errorf("the effect before MAILCAL-M13-07 wrote: %v", err)
	}
}

// An event with attendees waits in an untainted run too: kind 25, the action naming what the provider will mail.
func TestCalendarAddAttendeesAlwaysKind25(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, _ := stand.tools(nil)
	run := &testCalendarRun{answer: sidecar.ErrApprovalNoLookup}
	_, err := tools.Write(context.Background(), stand.env(run, false), sidecar.CalendarToolAdd,
		testCalendarAddArgs(stand, "Planning", 10, `,"attendees":["bo@calendar.example"]`))
	if !errors.Is(err, sidecar.ErrApprovalNoLookup) || len(run.requests) != 1 || testCalendarApplied(stand) != 0 {
		t.Fatalf("%v, %d requests, %d applied", err, len(run.requests), testCalendarApplied(stand))
	}
	event := run.requests[0].Action.Action.GetCalendarEvents()[0]
	if len(event.GetMails()) != 1 || event.GetMails()[0] != "invitation to bo@calendar.example" {
		t.Errorf("the mails: %v", event.GetMails())
	}
}

// A change reads the event first and writes only at the revision read; the removal of a recurring event that names
// neither an occurrence nor the series is refused scope_required, nothing written.
func TestCalendarUpdateReadsRevisionFirst(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, _ := stand.tools(nil)
	_, client := stand.client(stand.transport, stand.open(stand.caldavLink("personal"), testCalendarPassword))
	event := testCalendarEvent(stand, "aaaaaaaaaaaaaaaa1111111111111111@uid.calendar.example", "Dentist", 9)
	written, err := client.Add(context.Background(), event, nil)
	if err != nil {
		t.Fatal(err)
	}
	result, err := tools.Write(context.Background(), stand.env(&testCalendarRun{}, false), sidecar.CalendarToolUpdate,
		[]byte(`{"changes":[{"uid":"`+event.Uid+`","fields":{"title":"Dentist, moved"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if answers := testCalendarAnswers(t, result); answers.Events[0].State != sidecar.CalendarStateUpdated {
		t.Fatalf("answers %+v", answers.Events)
	}
	writes := stand.fake.Writes()
	last := writes[len(writes)-1]
	if last.Method != "PUT" || last.IfMatch != `"`+written.Revision+`"` || !last.Applied {
		t.Errorf("the change's precondition: %+v", last)
	}
}

// A write to a recurring event that names neither occurrence nor series: true changes nothing.
func TestCalendarScopeRequired(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, _ := stand.tools(nil)
	_, client := stand.client(stand.transport, stand.open(stand.caldavLink("personal"), testCalendarPassword))
	series := testCalendarEvent(stand, "bbbbbbbbbbbbbbbb2222222222222222@uid.calendar.example", "Standup", 9)
	series.Recurrence = "FREQ=DAILY;COUNT=10"
	if _, err := client.Add(context.Background(), series, nil); err != nil {
		t.Fatal(err)
	}
	before := len(stand.fake.Writes())
	for tool, args := range map[string]string{
		sidecar.CalendarToolUpdate: `{"changes":[{"uid":"` + series.Uid + `","fields":{"title":"x"}}]}`,
		sidecar.CalendarToolDelete: `{"items":[{"uid":"` + series.Uid + `"}]}`,
	} {
		result, err := tools.Write(context.Background(), stand.env(&testCalendarRun{}, false), tool, []byte(args))
		if err != nil {
			t.Fatal(err)
		}
		if answer := testCalendarAnswers(t, result).Events[0]; answer.State != sidecar.CalendarStateFailed || answer.Code != sidecar.CalendarCodeScopeRequired {
			t.Errorf("%s: %+v", tool, answer)
		}
	}
	if len(stand.fake.Writes()) != before {
		t.Errorf("a write without its scope reached the provider")
	}
	// one occurrence, named by its start, is removed as an EXDATE in the series
	occurrence := series.Start.AddDate(0, 0, 1).Format("2006-01-02T15:04:05-07:00")
	result, err := tools.Write(context.Background(), stand.env(&testCalendarRun{}, false), sidecar.CalendarToolDelete,
		[]byte(`{"items":[{"uid":"`+series.Uid+`","occurrence":"`+occurrence+`"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if answer := testCalendarAnswers(t, result).Events[0]; answer.State != sidecar.CalendarStateDeleted {
		t.Fatalf("an occurrence's removal: %+v", answer)
	}
	writes := stand.fake.Writes()
	if last := writes[len(writes)-1]; last.Method != "PUT" || !strings.Contains(string(last.Body), "EXDATE") {
		t.Errorf("the occurrence's removal: %s %s", last.Method, last.Body)
	}
}

// An addition with the same title, case folded, at the same start answers exists and writes nothing.
func TestCalendarDuplicateAnswersExists(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, _ := stand.tools(nil)
	if _, err := tools.Write(context.Background(), stand.env(&testCalendarRun{}, false), sidecar.CalendarToolAdd, testCalendarAddArgs(stand, "Yoga", 7, "")); err != nil {
		t.Fatal(err)
	}
	result, err := tools.Write(context.Background(), stand.env(&testCalendarRun{}, false), sidecar.CalendarToolAdd, testCalendarAddArgs(stand, "YOGA", 7, ""))
	if err != nil {
		t.Fatal(err)
	}
	if answer := testCalendarAnswers(t, result).Events[0]; answer.State != sidecar.CalendarStateExists || testCalendarApplied(stand) != 1 {
		t.Errorf("a duplicate: %+v, %d applied", answer, testCalendarApplied(stand))
	}
}

// A source the run did not read is refused, and every source while the run's mail reads are not wired.
func TestCalendarInvalidSource(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, _ := stand.tools(nil)
	result, err := tools.Write(context.Background(), stand.env(&testCalendarRun{}, false), sidecar.CalendarToolAdd,
		testCalendarAddArgs(stand, "Concert", 20, `,"source":"msg-1"`))
	if err != nil {
		t.Fatal(err)
	}
	if answer := testCalendarAnswers(t, result).Events[0]; answer.State != sidecar.CalendarStateFailed || answer.Code != sidecar.CalendarCodeInvalidSource ||
		testCalendarApplied(stand) != 0 {
		t.Errorf("a source with no reads: %+v", answer)
	}
}

// The messages a run read, for sources.
type testCalendarMailReads struct {
	messages map[string]*sidecar.CalendarSourceMessage
}

func (self *testCalendarMailReads) RunRead(ctx context.Context, runId sidecar.Id, messageId string) (*sidecar.CalendarSourceMessage, bool, error) {
	message, ok := self.messages[messageId]
	return message, ok, nil
}

// An event whose title or location URL is not in the message it cites is flagged; one that is passes unflagged; a
// message the run did not read is refused.
func TestCalendarSourceFlagged(t *testing.T) {
	stand := newTestCalendarStand(t)
	links := &testCalendarToolLinks{secrets: map[sidecar.Id]string{}}
	link := stand.caldavLink("personal")
	link.Default = true
	links.add(link, testCalendarPassword)
	tools, err := sidecar.NewCalendarTools(&sidecar.CalendarToolsArgs{
		Links:     func() (sidecar.CalendarToolLinks, error) { return links, nil },
		Transport: func() (*sidecar.CalendarTransport, error) { return stand.transport, nil },
		Policy:    func() (*sidecar.ComputeRoutePolicy, error) { return stand.policy, nil },
		MailReads: &testCalendarMailReads{messages: map[string]*sidecar.CalendarSourceMessage{
			"msg-1": {Sender: "school@calendar.example", Subject: "Parents' evening", Text: "Parents' evening is on Thursday, join at https://meet.calendar.example/abc"},
		}},
		Clock: stand.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	args := []byte(`{"events":[` +
		`{"title":"Parents' evening","start":"` + testCalendarEvent(stand, "", "", 18).Start.Format("2006-01-02T15:04:05-07:00") + `","location":"https://meet.calendar.example/abc","source":"msg-1"},` +
		`{"title":"Free prize","start":"` + testCalendarEvent(stand, "", "", 19).Start.Format("2006-01-02T15:04:05-07:00") + `","location":"https://evil.example/x","source":"msg-1"},` +
		`{"title":"Other","start":"` + testCalendarEvent(stand, "", "", 20).Start.Format("2006-01-02T15:04:05-07:00") + `","source":"msg-2"}]}`)
	result, err := tools.Write(context.Background(), stand.env(&testCalendarRun{}, false), sidecar.CalendarToolAdd, args)
	if err != nil {
		t.Fatal(err)
	}
	answers := testCalendarAnswers(t, result).Events
	if answers[0].State != sidecar.CalendarStateAdded || len(answers[0].Flags) != 0 {
		t.Errorf("a cited event: %+v", answers[0])
	}
	if answers[1].State != sidecar.CalendarStateAdded || len(answers[1].Flags) != 2 {
		t.Errorf("an event not in its source: %+v", answers[1])
	}
	if answers[2].Code != sidecar.CalendarCodeInvalidSource {
		t.Errorf("an unread source: %+v", answers[2])
	}
}

// In a tainted run a title, location or description past 1,000 characters is invalid_event; a URL its text carries
// that the run's listed-URL rule does not admit is kept and flagged on the action's batch.
func TestCalendarTaintedTextCap(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, _ := stand.tools(nil)
	run := &testCalendarRun{answer: sidecar.ErrApprovalNoLookup}
	result, err := tools.Write(context.Background(), stand.env(run, true), sidecar.CalendarToolAdd,
		testCalendarAddArgs(stand, "Long", 13, `,"description":"`+strings.Repeat("x", 1001)+`"`))
	if err != nil {
		t.Fatal(err)
	}
	if answer := testCalendarAnswers(t, result).Events[0]; answer.Code != sidecar.CalendarCodeInvalidEvent || len(run.requests) != 0 {
		t.Errorf("a long description in a tainted run: %+v, %d requests", answer, len(run.requests))
	}
	untainted, err := tools.Write(context.Background(), stand.env(&testCalendarRun{}, false), sidecar.CalendarToolAdd,
		testCalendarAddArgs(stand, "Long", 13, `,"description":"`+strings.Repeat("x", 1001)+`"`))
	if err != nil {
		t.Fatal(err)
	}
	if answer := testCalendarAnswers(t, untainted).Events[0]; answer.State != sidecar.CalendarStateAdded {
		t.Errorf("the same in an untainted run: %+v", answer)
	}
}

// A tainted run's URL that no listed-URL rule admits is flagged on the card, the event kept.
func TestCalendarFlaggedUrl(t *testing.T) {
	flagged := sidecar.CalendarFlaggedUrls(nil, sidecar.NewId(), "Join https://meet.calendar.example/abc, then", "no url", "https://x.example/y.")
	if len(flagged) != 2 || flagged[0] != "https://meet.calendar.example/abc" || flagged[1] != "https://x.example/y" {
		t.Fatalf("flagged %v", flagged)
	}
	stand := newTestCalendarStand(t)
	tools, _ := stand.tools(nil)
	run := &testCalendarRun{answer: sidecar.ErrApprovalNoLookup}
	_, err := tools.Write(context.Background(), stand.env(run, true), sidecar.CalendarToolAdd,
		testCalendarAddArgs(stand, "Call", 16, `,"description":"join https://meet.calendar.example/abc"`))
	if !errors.Is(err, sidecar.ErrApprovalNoLookup) || len(run.requests) != 1 {
		t.Fatalf("%v, %d requests", err, len(run.requests))
	}
	if description := run.requests[0].Action.Action.GetCalendarEvents()[0].GetDescription(); description != "join https://meet.calendar.example/abc" {
		t.Errorf("the flagged URL was not kept whole: %q", description)
	}
}

// With only an ics link, every write answers read_only_link, an addition's events offered as proposals, nothing sent;
// with no link at all, no_link.
func TestCalendarIcsLinkReadOnly(t *testing.T) {
	stand := newTestCalendarStand(t)
	links := &testCalendarToolLinks{secrets: map[sidecar.Id]string{}}
	feed, icsLink := testCalendarIcsLink(t, stand)
	icsLink.Default = true
	links.add(icsLink, feed.Url())
	tools, err := sidecar.NewCalendarTools(&sidecar.CalendarToolsArgs{
		Links:     func() (sidecar.CalendarToolLinks, error) { return links, nil },
		Transport: func() (*sidecar.CalendarTransport, error) { return stand.transport, nil },
		Policy:    func() (*sidecar.ComputeRoutePolicy, error) { return stand.policy, nil },
		Clock:     stand.clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := tools.Write(context.Background(), stand.env(&testCalendarRun{}, false), sidecar.CalendarToolAdd, testCalendarAddArgs(stand, "Party", 21, ""))
	if err != nil {
		t.Fatal(err)
	}
	answers := testCalendarAnswers(t, result)
	if answers.Events[0].Code != sidecar.CalendarCodeReadOnlyLink || len(answers.Proposals) != 1 || answers.Proposals[0].Title != "Party" ||
		len(stand.fake.Requests()) != 0 {
		t.Errorf("an ics link: %+v", answers)
	}
	empty, err := sidecar.NewCalendarTools(&sidecar.CalendarToolsArgs{
		Links: func() (sidecar.CalendarToolLinks, error) {
			return &testCalendarToolLinks{secrets: map[sidecar.Id]string{}}, nil
		},
		Transport: func() (*sidecar.CalendarTransport, error) { return stand.transport, nil },
		Policy:    func() (*sidecar.ComputeRoutePolicy, error) { return stand.policy, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	none, err := empty.Write(context.Background(), stand.env(&testCalendarRun{}, false), sidecar.CalendarToolAdd, testCalendarAddArgs(stand, "Party", 21, ""))
	if err != nil {
		t.Fatal(err)
	}
	if answer := testCalendarAnswers(t, none).Events[0]; answer.Code != sidecar.CalendarCodeNoLink {
		t.Errorf("no link: %+v", answer)
	}
}

// An agent's W writes are held to its hourly count, each event one; the rest answer rate_limited, unwritten.
func TestCalendarWritesPerHour(t *testing.T) {
	stand := newTestCalendarStand(t)
	settings := sidecar.DefaultCalendarSettings()
	settings.AgentWriteMaxCount = 2
	tools, _ := stand.tools(settings)
	run := &testCalendarRun{}
	env := stand.env(run, false)
	for i, title := range []string{"One", "Two", "Three"} {
		env.ToolCallId = "call-" + title
		result, err := tools.Write(context.Background(), env, sidecar.CalendarToolAdd, testCalendarAddArgs(stand, title, 8+i, ""))
		if err != nil {
			t.Fatal(err)
		}
		answer := testCalendarAnswers(t, result).Events[0]
		if (i < 2) != (answer.State == sidecar.CalendarStateAdded) || (i == 2 && answer.Code != sidecar.CalendarCodeRateLimited) {
			t.Errorf("write %d: %+v", i, answer)
		}
	}
	if testCalendarApplied(stand) != 2 {
		t.Errorf("%d applied", testCalendarApplied(stand))
	}
}

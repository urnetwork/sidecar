//go:build !ios_extension && !sidecar_http

// The calendar tools' core (DESIGN-COMPUTE §23.8, §23.9; MAILCAL-M13-05), on computetest.FakeCalendarServer through
// the transport's stand (calendar_http_test.go), the member's links held in memory with their secrets: calendar_list
// tainting its run before any calendar is read, giving the model its fields and never an attendee's address, and
// holding its window; the network's switch turning all four tools off.

package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The member's links, each with its secret (sidecar.CalendarToolLinks).
type testCalendarToolLinks struct {
	stateLock sync.Mutex
	entries   []*sidecar.CalendarLinkEntry
	secrets   map[sidecar.Id]string
	// what Open answers instead, where it is set
	refused error
}

func (self *testCalendarToolLinks) List(ctx context.Context) ([]*sidecar.CalendarLinkEntry, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*sidecar.CalendarLinkEntry{}, self.entries...), nil
}

func (self *testCalendarToolLinks) Open(ctx context.Context, repoId sidecar.Id) (*sidecar.CalendarLinkOpened, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.refused != nil {
		return nil, self.refused
	}
	for _, entry := range self.entries {
		if entry.RepoId == repoId {
			return sidecar.NewCalendarLinkOpenedForTest(repoId, entry.Link.Clone(), []byte(self.secrets[repoId])), nil
		}
	}
	return nil, sidecar.ErrCalendarLinkNotFound
}

// link kept as the member's, with secret.
func (self *testCalendarToolLinks) add(link *sidecar.CalendarLink, secret string) sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	repoId := sidecar.NewId()
	if link.Saved == nil {
		link.Saved = &sidecar.CalendarLinkSaved{SidecarId: sidecar.NewId(), AtMs: 1}
	}
	self.entries = append(self.entries, &sidecar.CalendarLinkEntry{RepoId: repoId, Link: link, Version: 1})
	self.secrets[repoId] = secret
	return repoId
}

// One run's calls of the tools: its taint as it happens, and each action its gate was asked for.
type testCalendarRun struct {
	stateLock sync.Mutex
	tainted   bool
	// how many requests the fake had seen when the run was tainted
	requestsAtTaint int
	requests        []*sidecar.HarnessAuthorizeRequest
	// what the gate answers
	answer error
}

// The tools over the stand, alice's personal calendar linked as the default; and the links.
func (self *testCalendarStand) tools(settings *sidecar.CalendarSettings) (*sidecar.CalendarTools, *testCalendarToolLinks) {
	self.t.Helper()
	links := &testCalendarToolLinks{secrets: map[sidecar.Id]string{}}
	link := self.caldavLink("personal")
	link.Default = true
	links.add(link, testCalendarPassword)
	tools, err := sidecar.NewCalendarTools(&sidecar.CalendarToolsArgs{
		Settings:  settings,
		Links:     func() (sidecar.CalendarToolLinks, error) { return links, nil },
		Transport: func() (*sidecar.CalendarTransport, error) { return self.transport, nil },
		Policy:    func(context.Context) (*sidecar.ComputeRoutePolicy, error) { return self.policy, nil },
		Clock:     self.clock,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return tools, links
}

// A call's env in run, tainted or not, its gate recording each request and answering run.answer.
func (self *testCalendarStand) env(run *testCalendarRun, tainted bool) *sidecar.CalendarToolEnv {
	run.tainted = tainted
	return &sidecar.CalendarToolEnv{
		AgentId:    sidecar.NewId(),
		RunId:      sidecar.NewId(),
		ToolCallId: "call-" + sidecar.NewId().String(),
		Tainted:    tainted,
		Taint: func(ctx context.Context) error {
			run.stateLock.Lock()
			defer run.stateLock.Unlock()
			if !run.tainted {
				run.requestsAtTaint = len(self.fake.Requests())
			}
			run.tainted = true
			return nil
		},
		Authorize: func(ctx context.Context, request *sidecar.HarnessAuthorizeRequest) (*sidecar.SidecarOutcome, error) {
			run.stateLock.Lock()
			defer run.stateLock.Unlock()
			run.requests = append(run.requests, request)
			return nil, run.answer
		},
	}
}

// calendar_list's arguments over the stand's next days.
func testCalendarListArgs(stand *testCalendarStand, extra string) []byte {
	return []byte(`{"start":"` + stand.clock.Now().UTC().Format(time.RFC3339) + `","end":"` +
		stand.clock.Now().UTC().AddDate(0, 0, 3).Format(time.RFC3339) + `"` + extra + `}`)
}

// calendar_list taints its run before any calendar is read, and its result is untrusted text between the markers; a
// taint that does not persist reads nothing.
func TestCalendarListTaintsFirst(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, _ := stand.tools(nil)
	run := &testCalendarRun{}
	env := stand.env(run, false)
	result, err := tools.List(context.Background(), env, testCalendarListArgs(stand, ""))
	if err != nil {
		t.Fatal(err)
	}
	if !run.tainted || run.requestsAtTaint != 0 || len(stand.fake.Requests()) == 0 {
		t.Fatalf("tainted %v with %d requests before it", run.tainted, run.requestsAtTaint)
	}
	if result.Trust != sidecar.HarnessToolUntrusted || !strings.HasPrefix(result.Text, sidecar.HarnessUntrustedBegin) {
		t.Errorf("the result: %+v", result)
	}
	failing := stand.env(&testCalendarRun{}, false)
	failing.Taint = func(ctx context.Context) error { return errors.New("the run file did not sync") }
	before := len(stand.fake.Requests())
	if _, err := tools.List(context.Background(), failing, testCalendarListArgs(stand, "")); err == nil || len(stand.fake.Requests()) != before {
		t.Errorf("a failed taint: %v, %d requests", err, len(stand.fake.Requests())-before)
	}
}

// The model reads each event's fields, the number of attendees and never their addresses, and the description's first
// 1,000 characters; a query keeps the events that hold it.
func TestCalendarListModelFields(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, _ := stand.tools(nil)
	_, client := stand.client(stand.transport, stand.open(stand.caldavLink("personal"), testCalendarPassword))
	event := testCalendarEvent(stand, "9999999999999999aaaaaaaaaaaaaaaa@uid.calendar.example", "Board review", 11)
	event.Description = strings.Repeat("d", 1500)
	event.Location = "Room 4"
	event.Attendees = []*sidecar.CalendarAttendee{{Address: "secret-attendee@calendar.example"}, {Address: "another@calendar.example"}}
	if _, err := client.Add(context.Background(), event, nil); err != nil {
		t.Fatal(err)
	}
	other := testCalendarEvent(stand, "8888888888888888cccccccccccccccc@uid.calendar.example", "Gym", 18)
	if _, err := client.Add(context.Background(), other, nil); err != nil {
		t.Fatal(err)
	}
	result, err := tools.List(context.Background(), stand.env(&testCalendarRun{}, false), testCalendarListArgs(stand, `,"query":"board"`))
	if err != nil {
		t.Fatal(err)
	}
	sidecar.ObserveHarnessToolAnswerForTest(sidecar.CalendarToolList, result)
	listed := &sidecar.CalendarListResult{}
	if err := json.Unmarshal(result.Details, listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Calendars) != 1 || listed.Calendars[0].Label != "personal" || !listed.Calendars[0].Writable || !listed.Calendars[0].Default ||
		listed.Calendars[0].Host != testCalendarHost {
		t.Errorf("the calendars: %+v", listed.Calendars)
	}
	if len(listed.Events) != 1 {
		t.Fatalf("the events: %+v", listed.Events)
	}
	got := listed.Events[0]
	if got.Title != "Board review" || got.Attendees != 2 || got.Location != "Room 4" || len([]rune(got.Description)) != 1000 ||
		got.Calendar != "personal" || got.Zone != "Europe/Berlin" || got.Organizer == "" {
		t.Errorf("the event: %+v", got)
	}
	for _, never := range []string{"secret-attendee", "another@", testCalendarPassword, "/dav/"} {
		if strings.Contains(result.Text, never) {
			t.Errorf("the model reads %q", never)
		}
	}
}

// On a device that the link's secret is not sealed to, one admitted minutes ago or ur.io's page, the model is told that
// the calendar is linked: "no_link" would have the person add the link they have. A link that is gone is no link.
func TestCalendarListNamesALinkNotHere(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, links := stand.tools(nil)
	for refused, want := range map[error]sidecar.CalendarErrorCode{
		sidecar.ErrDeviceSealNoEntry:    sidecar.CalendarCodeLinkNotHere,
		sidecar.ErrDeviceSealRefused:    sidecar.CalendarCodeLinkNotHere,
		sidecar.ErrDeviceSealPlatform:   sidecar.CalendarCodeLinkNotHere,
		sidecar.ErrCalendarLinkNotFound: sidecar.CalendarCodeNoLink,
	} {
		links.refused = refused
		result, err := tools.List(context.Background(), stand.env(&testCalendarRun{}, false), testCalendarListArgs(stand, ""))
		if err != nil {
			t.Fatal(err)
		}
		listed := &sidecar.CalendarListResult{}
		if err := json.Unmarshal(result.Details, listed); err != nil {
			t.Fatal(err)
		}
		if len(listed.Calendars) != 1 || listed.Calendars[0].Error != want {
			t.Errorf("a link that opens with %q is listed as %+v, want %s", refused, listed.Calendars, want)
		}
	}
	if requests := stand.fake.Requests(); len(requests) != 0 {
		t.Errorf("%d requests to the provider with no secret", len(requests))
	}
}

// A window past 92 days, an end before its start or a query past 200 characters is refused before anything is read.
func TestCalendarListWindowCap(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, _ := stand.tools(nil)
	now := stand.clock.Now().UTC()
	for _, args := range []string{
		`{"start":"` + now.Format(time.RFC3339) + `","end":"` + now.AddDate(0, 0, 93).Format(time.RFC3339) + `"}`,
		`{"start":"` + now.Format(time.RFC3339) + `","end":"` + now.AddDate(0, 0, -1).Format(time.RFC3339) + `"}`,
		`{"start":"` + now.Format(time.RFC3339) + `","end":"` + now.AddDate(0, 0, 1).Format(time.RFC3339) + `","query":"` + strings.Repeat("q", 201) + `"}`,
		`{"start":"tomorrow","end":"later"}`,
	} {
		if _, err := tools.List(context.Background(), stand.env(&testCalendarRun{}, false), []byte(args)); err == nil {
			t.Errorf("%s was taken", args)
		}
	}
	if requests := stand.fake.Requests(); len(requests) != 0 {
		t.Errorf("%d requests for refused windows", len(requests))
	}
	// 92 days exactly is taken
	edge := `{"start":"` + now.Format(time.RFC3339) + `","end":"` + now.AddDate(0, 0, 92).Format(time.RFC3339) + `"}`
	if _, err := tools.List(context.Background(), stand.env(&testCalendarRun{}, false), []byte(edge)); err != nil {
		t.Errorf("92 days: %v", err)
	}
}

// With the network's calendar route off, all four tools refuse, and nothing is read or written.
func TestCalendarDisabledByPolicy(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, _ := stand.tools(nil)
	stand.policy = &sidecar.ComputeRoutePolicy{Enabled: false, Egress: sidecar.AclComputeEgressAuto}
	run := &testCalendarRun{}
	if _, err := tools.List(context.Background(), stand.env(run, false), testCalendarListArgs(stand, "")); err == nil || run.tainted {
		t.Errorf("calendar_list: %v, tainted %v", err, run.tainted)
	}
	for _, tool := range []string{sidecar.CalendarToolAdd, sidecar.CalendarToolUpdate, sidecar.CalendarToolDelete} {
		if _, err := tools.Write(context.Background(), stand.env(&testCalendarRun{}, false), tool, []byte(`{}`)); err == nil {
			t.Errorf("%s was taken", tool)
		}
	}
	if requests := stand.fake.Requests(); len(requests) != 0 {
		t.Errorf("%d requests with the tools off", len(requests))
	}
}

// A listing of a day is that day in the calendar's own zone: an evening west of Greenwich is on it, and the evening
// before is not; a window given as times is those times; and one with no hour between its ends is refused. Beside the event's
// own hour stands that of the network's clocks.
func TestCalendarListDayIsTheCalendars(t *testing.T) {
	stand := newTestCalendarStand(t)
	newYork, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	chicago, err := time.LoadLocation("America/Chicago")
	if err != nil {
		t.Fatal(err)
	}
	networks := &sidecar.TimeZone{Location: chicago, Name: "America/Chicago", IsNetworks: true}
	links := &testCalendarToolLinks{secrets: map[sidecar.Id]string{}}
	link := stand.caldavLink("personal")
	link.TimeZone, link.Default = "America/New_York", true
	links.add(link, testCalendarPassword)
	tools, err := sidecar.NewCalendarTools(&sidecar.CalendarToolsArgs{
		Links:     func() (sidecar.CalendarToolLinks, error) { return links, nil },
		Transport: func() (*sidecar.CalendarTransport, error) { return stand.transport, nil },
		Policy:    func(context.Context) (*sidecar.ComputeRoutePolicy, error) { return stand.policy, nil },
		Clock:     stand.clock,
		TimeZone:  func() *sidecar.TimeZone { return networks },
	})
	if err != nil {
		t.Fatal(err)
	}
	_, client := stand.client(stand.transport, stand.open(link, testCalendarPassword))
	for i, event := range []*sidecar.CalendarEvent{
		{Title: "The evening before", Start: time.Date(2026, time.December, 9, 20, 0, 0, 0, newYork)},
		{Title: "Breakfast", Start: time.Date(2026, time.December, 10, 8, 0, 0, 0, newYork)},
		{Title: "Concert", Start: time.Date(2026, time.December, 10, 20, 0, 0, 0, newYork)},
	} {
		uid, err := sidecar.NewCalendarEventUid([]byte("a day in New York"), i)
		if err != nil {
			t.Fatal(err)
		}
		event.Uid, event.End, event.Zone = uid.Uid(), event.Start.Add(2*time.Hour), "America/New_York"
		if _, err := client.Add(context.Background(), event, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, window := range []struct {
		start string
		end   string
		want  []string
	}{
		{start: "2026-12-10", end: "2026-12-11", want: []string{"Breakfast", "Concert"}},
		{start: "2026-12-10T00:00:00Z", end: "2026-12-11T00:00:00Z", want: []string{"The evening before", "Breakfast"}},
	} {
		stand.clock.Advance(sidecar.DefaultCalendarSettings().DeviceCallWindow)
		result, err := tools.List(context.Background(), stand.env(&testCalendarRun{}, true),
			[]byte(`{"start":"`+window.start+`","end":"`+window.end+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		listed := &sidecar.CalendarListResult{}
		if err := json.Unmarshal(result.Details, listed); err != nil {
			t.Fatal(err)
		}
		titles := []string{}
		for _, event := range listed.Events {
			titles = append(titles, event.Title)
			if event.Title == "Breakfast" && (event.Start != "2026-12-10T08:00:00-05:00" || event.NetworkStart != "2026-12-10T07:00:00-06:00" || event.NetworkEnd != "2026-12-10T09:00:00-06:00") {
				t.Errorf("an event of New York in a network of Chicago is %+v", event)
			}
		}
		if !slices.Equal(titles, window.want) {
			t.Errorf("%s to %s lists %q", window.start, window.end, titles)
		}
	}
	if _, err := tools.List(context.Background(), stand.env(&testCalendarRun{}, true), []byte(`{"start":"2026-12-10","end":"2026-12-10"}`)); !errors.Is(err, sidecar.ErrCalendarToolArgs) {
		t.Errorf("a window with no hour in it: %v", err)
	}
}

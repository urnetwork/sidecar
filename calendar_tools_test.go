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
}

func (self *testCalendarToolLinks) List(ctx context.Context) ([]*sidecar.CalendarLinkEntry, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*sidecar.CalendarLinkEntry{}, self.entries...), nil
}

func (self *testCalendarToolLinks) Open(ctx context.Context, repoId sidecar.Id) (*sidecar.CalendarLinkOpened, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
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
		Policy:    func() (*sidecar.ComputeRoutePolicy, error) { return self.policy, nil },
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

// calendar.list (MAILCAL-M13-10, D-MCP-23): the daemon taints the caller's runs by the pid the system reported for the
// call, before the provider sees any request, and answers the person's events with no agent's rate spent; a caller
// whose pid is unread, and a taint that fails, read nothing; no link answers its code as a refusal.
func TestDaemonCalendarListTaintsBeforeRead(t *testing.T) {
	stand := newTestCalendarStand(t)
	tools, links := stand.tools(nil)
	var stateLock sync.Mutex
	taintedPids, requestsAtTaint := []int{}, []int{}
	var taintErr error
	methods := sidecar.DaemonCalendarListMethods(&sidecar.DaemonCalendarListBackends{
		Tools: func(*sidecar.Sidecar) (*sidecar.CalendarTools, error) { return tools, nil },
		TaintAncestors: func(ctx context.Context, _ *sidecar.Sidecar, pid int) error {
			stateLock.Lock()
			defer stateLock.Unlock()
			taintedPids = append(taintedPids, pid)
			requestsAtTaint = append(requestsAtTaint, len(stand.fake.Requests()))
			return taintErr
		},
	})
	if len(methods) != 1 || methods[0].Name != sidecar.DaemonMethodCalendarList || methods[0].Confirm || !methods[0].Network {
		t.Fatalf("the methods: %+v", methods)
	}
	call := func(pid int) (any, error) {
		params, err := json.Marshal(&sidecar.DaemonCalendarListParams{CalendarListRequest: sidecar.CalendarListRequest{
			Start: stand.clock.Now().UTC().Format(time.RFC3339), End: stand.clock.Now().UTC().AddDate(0, 0, 3).Format(time.RFC3339)}})
		if err != nil {
			t.Fatal(err)
		}
		return methods[0].Handler(context.Background(), &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{PeerPid: int64(pid)},
			Params: params, Sidecar: &sidecar.Sidecar{}})
	}
	before := len(stand.fake.Requests())
	answer, err := call(4242)
	result, ok := answer.(*sidecar.CalendarListResult)
	if err != nil || !ok || len(result.Calendars) != 1 || result.Calendars[0].Error != "" {
		t.Fatalf("the listing: %+v %v", answer, err)
	}
	if !slices.Equal(taintedPids, []int{4242}) || requestsAtTaint[0] != before || len(stand.fake.Requests()) == before {
		t.Fatalf("tainted %v at %v requests, from %d", taintedPids, requestsAtTaint, before)
	}

	before = len(stand.fake.Requests())
	if _, err := call(0); err == nil || len(stand.fake.Requests()) != before || len(taintedPids) != 1 {
		t.Fatalf("an unread caller: %v", err)
	}
	taintErr = errors.New("the run file did not sync")
	if answer, err := call(4242); err == nil || answer != nil || len(stand.fake.Requests()) != before {
		t.Fatalf("a failed taint: %+v %v", answer, err)
	}
	taintErr = nil
	links.entries = nil
	answer, err = call(4242)
	refusal, ok := answer.(*sidecar.DaemonCalendarRefusalReply)
	if err != nil || !ok || refusal.Refusal.Code != string(sidecar.CalendarCodeNoLink) {
		t.Fatalf("no link: %+v %v", answer, err)
	}
}

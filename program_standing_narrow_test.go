//go:build !ios_extension && !sidecar_http

// A schedule's narrowed scope (QD-1790; DESIGN-COMPUTE §29.10, §29.13): a kind-59 version whose narrowed_scope_json
// narrows the tools, mail recipients and domains, calendars, connections, fetch hosts or budgets runs with no new
// approval under that narrower scope, which the run's start answers and Scope reads for the gate and channel 5's
// spend check; one that widens any of them never starts a run and is named; bytes that are not the canonical JSON of
// the format never start one either; and a version with no narrowing reads as the approval's scope.
package sidecar_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// An approved schedule: the world, the approval and its kind-29 action, its id, and the version its effect wrote.
type testNarrowedSchedule struct {
	world      *testStandingWorld
	approved   *sidecar.ProgramStandingApproval
	canonical  []byte
	approvalId sidecar.Id
	schedule   *protocol.ProgramScheduleBody
}

// The standing world's request approved, and the schedule's version written.
func newTestNarrowedSchedule(t *testing.T) *testNarrowedSchedule {
	t.Helper()
	world := newTestStandingWorld(t)
	review := world.review(world.request())
	world.approve(review)
	_, schedule := world.schedule(review.Approval.Schedule.ScheduleId)
	return &testNarrowedSchedule{
		world: world, approved: review.Approval, canonical: review.Action.Bytes, approvalId: world.gate.approvalId,
		schedule: schedule,
	}
}

// The schedule's version carrying narrowedJson.
func (self *testNarrowedSchedule) version(narrowedJson []byte) *protocol.ProgramScheduleBody {
	version := proto.Clone(self.schedule).(*protocol.ProgramScheduleBody)
	version.NarrowedScopeJson = narrowedJson
	return version
}

// What the run's start decides for version, which must not fail to read.
func (self *testNarrowedSchedule) start(t *testing.T, version *protocol.ProgramScheduleBody) *sidecar.ProgramStandingStart {
	t.Helper()
	start, err := self.world.standing.Check(t.Context(), self.approvalId, self.canonical, version)
	if err != nil || start == nil {
		t.Fatalf("the run's start: %+v, %v", start, err)
	}
	return start
}

// A narrowing holding exactly the approval's tools, scope and budgets, its own copy of each.
func testNarrowedOf(t *testing.T, approved *sidecar.ProgramStandingApproval) *sidecar.ProgramStandingNarrowed {
	t.Helper()
	members, err := json.Marshal(&sidecar.ProgramStandingNarrowed{
		Format: approved.Format, Tools: approved.Tools, Scope: approved.Scope, RunBudget: approved.RunBudget,
		MonthBudget: approved.MonthBudget,
	})
	if err != nil {
		t.Fatal(err)
	}
	narrowed := &sidecar.ProgramStandingNarrowed{}
	if err := json.Unmarshal(members, narrowed); err != nil {
		t.Fatal(err)
	}
	return narrowed
}

// narrowed's RFC 8785 JSON as it stands, written without Body's checks, as another device could write it.
func testNarrowedJson(t *testing.T, narrowed *sidecar.ProgramStandingNarrowed) []byte {
	t.Helper()
	encoded, err := json.Marshal(narrowed)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := sidecar.CanonicalJson(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return canonical
}

// A version that narrows the tools, mail recipients and domains, connections, fetch hosts, budgets and windows runs
// with no new approval, and the run's start and Scope both answer the narrower scope, in the forms a body writes; a
// version with no narrowing, as the approval's effect writes it, reads as the approval's scope.
func TestNarrowedScopeReadsAsTheEffectiveScope(t *testing.T) {
	schedule := newTestNarrowedSchedule(t)
	approved := schedule.approved
	if len(schedule.schedule.GetNarrowedScopeJson()) != 0 {
		t.Fatal("the approval's effect wrote a narrowing")
	}
	// no narrowing: the approval's scope, its windows the version's
	start := schedule.start(t, schedule.schedule)
	if start.Verdict != sidecar.ProgramStandingProceed || start.Scope == nil ||
		!reflect.DeepEqual(start.Scope.Tools, approved.Tools) || !reflect.DeepEqual(start.Scope.Scope, approved.Scope) ||
		start.Scope.RunBudget != approved.RunBudget || start.Scope.MonthBudget != approved.MonthBudget ||
		start.Scope.Schedule != approved.Schedule || !reflect.DeepEqual(start.Scope.Agents, approved.Agents) || start.Scope.Widens != nil {
		t.Fatalf("a version with no narrowing: %+v", start)
	}

	narrowed, err := sidecar.NewProgramStandingNarrowed([]string{"mail.send", "mail.send"}, &sidecar.ProgramStandingScope{
		// one at a domain the approval covers, and one listed in the form a person enters it
		MailRecipients: []string{"someone@Example.ORG", "team@bücher.example"},
		Calendars:      approved.Scope.Calendars,
		Connections:    []*sidecar.ProgramStandingConnection{{Label: "Tracker", Methods: []string{"get"}}},
	}, 1_000_000_000, 10_000_000_000, nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := narrowed.Body(approved, nil)
	if err != nil {
		t.Fatal(err)
	}
	link, err := json.Marshal(approved.Scope.Calendars[0].Link)
	if err != nil {
		t.Fatal(err)
	}
	golden := fmt.Sprintf(`{"format":1,"month_budget":{"amount":10000000000,"period":2},"run_budget":{"amount":1000000000,"period":3},`+
		`"scope":{"calendars":[{"label":"Team","link":%s,"target":"%s"}],"connections":[{"label":"Tracker","methods":["GET"]}],`+
		`"fetch_hosts":[],"mail_domains":[],"mail_recipients":["someone@example.org","team@xn--bcher-kva.example"]},"tools":["mail.send"]}`,
		link, approved.Scope.Calendars[0].Target)
	if string(body) != golden {
		t.Fatalf("the narrowing's bytes\n%s\nwant\n%s", body, golden)
	}
	parsed, err := sidecar.ParseProgramStandingNarrowed(body, approved, nil)
	if err != nil || !slices.Equal(parsed.Tools, narrowed.Tools) || parsed.RunBudget != narrowed.RunBudget {
		t.Fatalf("the narrowing read back: %+v, %v", parsed, err)
	}
	if again, err := parsed.Body(approved, nil); err != nil || string(again) != golden {
		t.Fatalf("the narrowing read back writes %s, %v", again, err)
	}

	version := schedule.version(body)
	version.PauseLimitMinutes = 120
	start = schedule.start(t, version)
	if start.Verdict != sidecar.ProgramStandingProceed || start.Scope == nil {
		t.Fatalf("a narrowed version: %+v", start)
	}
	scope := start.Scope
	for _, covered := range []struct {
		what string
		is   bool
		want bool
	}{
		{what: "tool mail.send", is: scope.CoversTool("mail.send"), want: true},
		{what: "tool fetch", is: scope.CoversTool("fetch")},
		{what: "tool calendar.write", is: scope.CoversTool("calendar.write")},
		{what: "mail to someone@example.org", is: scope.CoversMailRecipient("someone@example.org"), want: true},
		{what: "mail to team@xn--bcher-kva.example", is: scope.CoversMailRecipient("team@xn--bcher-kva.example"), want: true},
		{what: "mail to another at example.org", is: scope.CoversMailRecipient("another@example.org")},
		{what: "mail to ops@example.com", is: scope.CoversMailRecipient("ops@example.com")},
		{what: "the Team calendar", is: scope.CoversCalendar(testStandingCalendarLink, approved.Scope.Calendars[0].Target), want: true},
		{what: "Tracker with GET", is: scope.CoversConnection("Tracker", "GET"), want: true},
		{what: "Tracker with POST", is: scope.CoversConnection("Tracker", "POST")},
		{what: "fetch from status.example.com", is: scope.CoversFetchHost("status.example.com")},
	} {
		if covered.is != covered.want {
			t.Errorf("the narrowed scope covers %s: %t", covered.what, covered.is)
		}
	}
	if scope.RunBudget.Amount != 1_000_000_000 || scope.MonthBudget.Amount != 10_000_000_000 ||
		scope.Schedule.PauseLimitMinutes != 120 || scope.Schedule.CatchUpMinutes != approved.Schedule.CatchUpMinutes ||
		scope.Schedule.ScheduleId != approved.Schedule.ScheduleId || !reflect.DeepEqual(scope.Agents, approved.Agents) ||
		scope.Widens != nil {
		t.Errorf("the narrowed scope's budgets, windows and agents: %+v", scope)
	}
	// the approval's own scope is unchanged by reading a narrowing
	if !approved.CoversTool("fetch") || approved.RunBudget.Amount != 2_000_000_000 || approved.Schedule.PauseLimitMinutes == 120 {
		t.Error("reading a narrowing changed the approval")
	}
	// Scope, for the gate and channel 5's spend check, answers what the run's start answers
	read, err := schedule.world.standing.Scope(schedule.approvalId, schedule.canonical, version)
	if err != nil || !reflect.DeepEqual(read, scope) {
		t.Errorf("Scope over the narrowed version: %+v, %v", read, err)
	}
	// a narrowing that keeps everything widens nothing
	same, err := testNarrowedOf(t, approved).Body(approved, nil)
	if err != nil {
		t.Fatal(err)
	}
	if start := schedule.start(t, schedule.version(same)); start.Verdict != sidecar.ProgramStandingProceed ||
		!reflect.DeepEqual(start.Scope.Scope, approved.Scope) {
		t.Errorf("a narrowing that keeps the approval's scope: %+v", start)
	}
	// a narrowing never makes a version the approval does not cover run
	paused := schedule.version(body)
	paused.State = 2
	if start := schedule.start(t, paused); start.Verdict != sidecar.ProgramStandingNotCovered {
		t.Errorf("a paused narrowed version: %+v", start)
	}
	if _, err := schedule.world.standing.Scope(schedule.approvalId, schedule.canonical, paused); !errors.Is(err, sidecar.ErrProgramStandingNotCovered) {
		t.Errorf("Scope over a paused version: %v", err)
	}
}

// A narrowing that widens any of the tools, mail recipients or domains, calendars, connections, fetch hosts or
// budgets over the approval is refused wherever it is read or written, naming what widens, and a version carrying it
// never starts a run.
func TestNarrowedScopeThatWidensIsRefused(t *testing.T) {
	schedule := newTestNarrowedSchedule(t)
	approved := schedule.approved
	otherLink := sidecar.NewId()
	otherTarget := approved.Scope.Calendars[0].Target
	for _, widening := range []struct {
		line  string
		widen func(narrowed *sidecar.ProgramStandingNarrowed)
	}{
		{line: "tool shell", widen: func(narrowed *sidecar.ProgramStandingNarrowed) {
			narrowed.Tools = append(narrowed.Tools, "shell")
		}},
		{line: "mail to boss@example.net", widen: func(narrowed *sidecar.ProgramStandingNarrowed) {
			narrowed.Scope.MailRecipients = append(narrowed.Scope.MailRecipients, "boss@example.net")
		}},
		{line: "mail to any address at example.net", widen: func(narrowed *sidecar.ProgramStandingNarrowed) {
			narrowed.Scope.MailDomains = append(narrowed.Scope.MailDomains, "example.net")
		}},
		{line: fmt.Sprintf("calendar Other (link %s, calendar %s)", otherLink, otherTarget), widen: func(narrowed *sidecar.ProgramStandingNarrowed) {
			narrowed.Scope.Calendars = append(narrowed.Scope.Calendars, &sidecar.ProgramStandingCalendar{Link: otherLink, Target: otherTarget, Label: "Other"})
		}},
		{line: "connection Tracker with DELETE", widen: func(narrowed *sidecar.ProgramStandingNarrowed) {
			narrowed.Scope.Connections[0].Methods = append(narrowed.Scope.Connections[0].Methods, "DELETE")
		}},
		{line: "connection Billing with GET", widen: func(narrowed *sidecar.ProgramStandingNarrowed) {
			narrowed.Scope.Connections = append(narrowed.Scope.Connections, &sidecar.ProgramStandingConnection{Label: "Billing", Methods: []string{"GET"}})
		}},
		{line: "fetch from news.example.com", widen: func(narrowed *sidecar.ProgramStandingNarrowed) {
			narrowed.Scope.FetchHosts = append(narrowed.Scope.FetchHosts, "news.example.com")
		}},
		{line: "git repository code.example/acme/app", widen: func(narrowed *sidecar.ProgramStandingNarrowed) {
			narrowed.Scope.GitRepositories = append(narrowed.Scope.GitRepositories, "code.example/acme/app")
		}},
		{line: "budget $3.00 a run, from $2.00", widen: func(narrowed *sidecar.ProgramStandingNarrowed) {
			narrowed.RunBudget.Amount = 3_000_000_000
		}},
		{line: "budget $41.00 a month, from $40.00", widen: func(narrowed *sidecar.ProgramStandingNarrowed) {
			narrowed.MonthBudget.Amount = 41_000_000_000
		}},
	} {
		narrowed := testNarrowedOf(t, approved)
		widening.widen(narrowed)
		// the lists in the one order a body writes, so only the widening is refused
		slices.Sort(narrowed.Tools)
		slices.Sort(narrowed.Scope.MailRecipients)
		slices.Sort(narrowed.Scope.MailDomains)
		slices.Sort(narrowed.Scope.FetchHosts)
		slices.Sort(narrowed.Scope.Connections[0].Methods)
		slices.SortFunc(narrowed.Scope.Calendars, func(a *sidecar.ProgramStandingCalendar, b *sidecar.ProgramStandingCalendar) int {
			return a.Link.Cmp(b.Link)
		})
		slices.SortFunc(narrowed.Scope.Connections, func(a *sidecar.ProgramStandingConnection, b *sidecar.ProgramStandingConnection) int {
			return strings.Compare(a.Label, b.Label)
		})
		wider := testNarrowedJson(t, narrowed)
		if _, err := narrowed.Body(approved, nil); !errors.Is(err, sidecar.ErrProgramStandingWidens) || !strings.Contains(err.Error(), widening.line) {
			t.Errorf("writing a narrowing that widens %q: %v", widening.line, err)
		}
		if _, err := sidecar.ParseProgramStandingNarrowed(wider, approved, nil); !errors.Is(err, sidecar.ErrProgramStandingWidens) ||
			!strings.HasSuffix(err.Error(), ": "+widening.line) {
			t.Errorf("reading a narrowing that widens %q: %v", widening.line, err)
		}
		version := schedule.version(wider)
		if start := schedule.start(t, version); start.Verdict != sidecar.ProgramStandingNotCovered ||
			start.Scope != nil || !strings.Contains(start.Reason, widening.line) {
			t.Errorf("the run's start under a narrowing that widens %q: %+v", widening.line, start)
		}
		if _, err := schedule.world.standing.Scope(schedule.approvalId, schedule.canonical, version); !errors.Is(err, sidecar.ErrProgramStandingWidens) {
			t.Errorf("Scope under a narrowing that widens %q: %v", widening.line, err)
		}
	}
	codes := schedule.world.log.codes()
	if count := len(slices.DeleteFunc(codes, func(code sidecar.SupportLogCode) bool {
		return code != sidecar.SupportLogCodeProgramsStandingStartNotCovered
	})); count != 10 {
		t.Errorf("%d not-covered starts logged for 10 widenings", count)
	}
}

// A narrowed_scope_json that is not exactly the canonical JSON of the format, in its bounds and forms, is refused
// without naming a widening, and a version carrying it never starts a run; so is a narrowing whose members are not in
// the forms a person may enter.
func TestNarrowedScopeMustBeCanonical(t *testing.T) {
	schedule := newTestNarrowedSchedule(t)
	approved := schedule.approved
	body, err := testNarrowedOf(t, approved).Body(approved, nil)
	if err != nil {
		t.Fatal(err)
	}
	canonicalOf := func(change func(narrowed *sidecar.ProgramStandingNarrowed)) []byte {
		narrowed := testNarrowedOf(t, approved)
		change(narrowed)
		return testNarrowedJson(t, narrowed)
	}
	for _, refused := range []struct {
		what  string
		bytes []byte
	}{
		{what: "not JSON", bytes: []byte("narrower")},
		{what: "a space", bytes: append([]byte("{ "), body[1:]...)},
		{what: "a newline after it", bytes: append(append([]byte{}, body...), '\n')},
		{what: "bytes after it", bytes: append(append([]byte{}, body...), []byte("{}")...)},
		{what: "members out of order", bytes: []byte(strings.Replace(string(body), `{"format":1,`, "{", 1)[:len(body)-len(`"format":1,`)-1] + `,"format":1}`)},
		{what: "a member twice", bytes: []byte(strings.Replace(string(body), `{"format":1,`, `{"format":1,"format":1,`, 1))},
		{what: "a member the format does not know", bytes: []byte(strings.Replace(string(body), `{"format":1,`, `{"agents":[],"format":1,`, 1))},
		{what: "a null list", bytes: []byte(strings.Replace(string(body), `"fetch_hosts":["status.example.com"]`, `"fetch_hosts":null`, 1))},
		{what: "another format", bytes: canonicalOf(func(narrowed *sidecar.ProgramStandingNarrowed) { narrowed.Format = 2 })},
		{what: "unsorted tools", bytes: canonicalOf(func(narrowed *sidecar.ProgramStandingNarrowed) { slices.Reverse(narrowed.Tools) })},
		{what: "a tool twice", bytes: canonicalOf(func(narrowed *sidecar.ProgramStandingNarrowed) { narrowed.Tools = []string{"fetch", "fetch"} })},
		{what: "a host not in lowercase punycode", bytes: canonicalOf(func(narrowed *sidecar.ProgramStandingNarrowed) {
			narrowed.Scope.FetchHosts = []string{"Status.example.com"}
		})},
		{what: "a recipient not in punycode", bytes: canonicalOf(func(narrowed *sidecar.ProgramStandingNarrowed) {
			narrowed.Scope.MailRecipients = []string{"team@bücher.example"}
		})},
		{what: "a connection with no method", bytes: canonicalOf(func(narrowed *sidecar.ProgramStandingNarrowed) {
			narrowed.Scope.Connections[0].Methods = []string{}
		})},
		{what: "a run's budget above the month's", bytes: canonicalOf(func(narrowed *sidecar.ProgramStandingNarrowed) {
			narrowed.RunBudget.Amount, narrowed.MonthBudget.Amount = 2_000_000_000, 1_000_000_000
		})},
		{what: "a month's budget of a run's period", bytes: canonicalOf(func(narrowed *sidecar.ProgramStandingNarrowed) {
			narrowed.MonthBudget.Period = narrowed.RunBudget.Period
		})},
	} {
		if string(refused.bytes) == string(body) {
			t.Fatalf("%s: the case did not change the bytes", refused.what)
		}
		if _, err := sidecar.ParseProgramStandingNarrowed(refused.bytes, approved, nil); !errors.Is(err, sidecar.ErrProgramActionInvalid) ||
			errors.Is(err, sidecar.ErrProgramStandingWidens) {
			t.Errorf("%s: %v", refused.what, err)
		}
		version := schedule.version(refused.bytes)
		if start := schedule.start(t, version); start.Verdict != sidecar.ProgramStandingNotCovered || start.Scope != nil ||
			!strings.HasPrefix(start.Reason, "the schedule's narrowed scope does not read") {
			t.Errorf("the run's start under %s: %+v", refused.what, start)
		}
		if _, err := schedule.world.standing.Scope(schedule.approvalId, schedule.canonical, version); !errors.Is(err, sidecar.ErrProgramActionInvalid) {
			t.Errorf("Scope under %s: %v", refused.what, err)
		}
	}
	// the person's entries that no body can hold
	if _, err := sidecar.NewProgramStandingNarrowed(nil, &sidecar.ProgramStandingScope{MailRecipients: []string{"nobody"}}, 0, 0, nil); !errors.Is(err, sidecar.ErrProgramActionInvalid) {
		t.Errorf("a recipient that is not local@domain: %v", err)
	}
	if _, err := sidecar.NewProgramStandingNarrowed(nil, &sidecar.ProgramStandingScope{FetchHosts: []string{"bad host"}}, 0, 0, nil); !errors.Is(err, sidecar.ErrProgramActionInvalid) {
		t.Errorf("a host with a space: %v", err)
	}
	everything, err := sidecar.NewProgramStandingNarrowed(nil, nil, 0, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := everything.Body(nil, nil); !errors.Is(err, sidecar.ErrProgramStandingInvalid) {
		t.Errorf("a narrowing of no approval: %v", err)
	}
	// narrowing everything away is a narrowing: the run starts and may do nothing outward and spend nothing
	none, err := everything.Body(approved, nil)
	if err != nil {
		t.Fatal(err)
	}
	if start := schedule.start(t, schedule.version(none)); start.Verdict != sidecar.ProgramStandingProceed ||
		len(start.Scope.Tools) != 0 || start.Scope.CoversMailRecipient("ops@example.com") || start.Scope.RunBudget.Amount != 0 {
		t.Errorf("a narrowing of everything away: %+v", start)
	}
}

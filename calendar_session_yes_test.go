//go:build !ios_extension && !sidecar_http && !js

// The person's yes before an agent changes a calendar of a service that asks for one (DESIGN-COMPUTE §23.9; owner decision
// 1709), on computetest.FakeCalendarServer's Google front through the world calendar_session_yes_export_test.go stands:
// which change asks, whose yes counts and how far it holds, what a no and a yes to a part leave, that one card is all there
// is while it waits and where a change asks for more than one reason. Synthetic values only.

package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A member's calendars at one service: work and home on one account, and theirs on another.
type testCalendarYes struct {
	t           *testing.T
	fake        *computetest.FakeCalendarServer
	connections *testCalendarOauthConnections
	links       *testCalendarToolLinks
	transport   *sidecar.CalendarTransport
	// what the device's limit on calls a second counts by, which stands still between calls
	clock     *sidecartest.FakeClock
	world     *sidecar.CalendarYesWorldForTest
	callCount int
}

// The calendars at a service whose definition says confirm.
func newTestCalendarYesLinks(t *testing.T, confirm sidecar.ServiceConfirmRule) *testCalendarYes {
	t.Helper()
	fake, _, clock := newTestCalendarGoogle(t)
	ours, theirs := sidecar.NewId(), sidecar.NewId()
	stand := &testCalendarYes{t: t, fake: fake, clock: clock, links: &testCalendarToolLinks{secrets: map[sidecar.Id]string{}},
		connections: &testCalendarOauthConnections{fake: fake, token: testCalendarGoogleToken, confirm: confirm,
			account: &sidecar.CalendarConnectionAccount{Issuer: "https://accounts.google.example", Subject: "subject-1"},
			connectionIdAccounts: map[sidecar.Id]*sidecar.CalendarConnectionAccount{
				theirs: {Issuer: "https://accounts.google.example", Subject: "subject-2"}}}}
	for _, calendar := range []struct {
		label        string
		connectionId sidecar.Id
	}{{label: "work", connectionId: ours}, {label: "home", connectionId: ours}, {label: "theirs", connectionId: theirs}} {
		id := calendar.label + "@calendar.example"
		if calendar.label != "work" {
			// work is newTestCalendarGoogle's own
			if _, err := fake.AddCalendar(testCalendarGoogleAccount, &computetest.FakeCalendarArgs{Id: id, Name: calendar.label, TimeZone: "Europe/Berlin"}); err != nil {
				t.Fatal(err)
			}
		}
		stand.links.add(&sidecar.CalendarLink{Format: 1, Label: calendar.label, Form: sidecar.CalendarLinkFormGoogle, Connection: &calendar.connectionId,
			Calendar: &sidecar.CalendarLinkCalendar{Id: id, Name: calendar.label, Account: "ada@calendar.example"},
			Salt:     make([]byte, 16), Writable: true, TimeZone: "Europe/Berlin", Egress: sidecar.AclComputeEgressAuto}, "")
	}
	// the clock here stands still, so a call past the device's rate would wait forever; calendar_http_test.go has the rate
	settings := sidecar.DefaultCalendarSettings()
	settings.DeviceCallMaxCount = 1000
	transport, err := sidecar.NewCalendarTransport(&sidecar.CalendarTransportArgs{
		Settings: settings,
		Egress:   func() (*sidecar.ServiceEgress, error) { return nil, context.Canceled },
		Policy: func(context.Context) (*sidecar.ComputeRoutePolicy, error) {
			return &sidecar.ComputeRoutePolicy{Enabled: true}, nil
		},
		Connections: func() (sidecar.CalendarOauthConnections, error) { return stand.connections, nil },
		Clock:       clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	stand.transport = transport
	return stand
}

// Those calendars, with the tools over a gate.
func newTestCalendarYes(t *testing.T, confirm sidecar.ServiceConfirmRule) *testCalendarYes {
	t.Helper()
	stand := newTestCalendarYesLinks(t, confirm)
	stand.world = sidecar.NewCalendarYesWorldForTest(t, stand.links, stand.transport)
	return stand
}

// An event on 15 December at an hour, with fields beside its times.
func testCalendarYesEvent(title string, hour int, fields string) string {
	return fmt.Sprintf(`{"title":%q,"start":"2026-12-15T%02d:00:00Z","end":"2026-12-15T%02d:30:00Z"%s}`, title, hour, hour, fields)
}

// A new call of a run's agent that adds events to the calendar called label.
func (self *testCalendarYes) add(runId sidecar.Id, label string, events ...string) *sidecar.CalendarYesCallForTest {
	return self.call(runId, sidecar.CalendarToolAdd, `{"calendar":"`+label+`","events":[`+strings.Join(events, ",")+`]}`)
}

// A new call of a tool, by an agent of its own in the run.
func (self *testCalendarYes) call(runId sidecar.Id, tool string, args string) *sidecar.CalendarYesCallForTest {
	self.callCount += 1
	return &sidecar.CalendarYesCallForTest{RunId: runId, AgentId: sidecar.NewId(), CallId: fmt.Sprintf("call-%d", self.callCount), Tool: tool, Args: []byte(args)}
}

// Lets the second pass in which the device's earlier calls count, as it does between an agent's calls.
func (self *testCalendarYes) nextSecond() {
	self.clock.Advance(time.Second)
}

// Makes the call a second after the one before it: what it answers for each event, and the request it waits on, if any.
func (self *testCalendarYes) write(call *sidecar.CalendarYesCallForTest) ([]string, sidecar.Id) {
	self.t.Helper()
	self.nextSecond()
	result, err := self.world.Write(call)
	if err != nil {
		self.t.Fatal(err)
	}
	answers := testCalendarAnswers(self.t, result)
	states := []string{}
	for _, answer := range answers.Events {
		states = append(states, answer.State)
	}
	if answers.ApprovalId == "" {
		return states, sidecar.Id{}
	}
	approvalId, err := sidecar.ParseId(answers.ApprovalId)
	if err != nil {
		self.t.Fatal(err)
	}
	return states, approvalId
}

// The call is made, and waits on the person: its request.
func (self *testCalendarYes) waits(what string, call *sidecar.CalendarYesCallForTest) sidecar.Id {
	self.t.Helper()
	written := self.written()
	states, approvalId := self.write(call)
	if approvalId == (sidecar.Id{}) || slices.ContainsFunc(states, func(state string) bool { return state != sidecar.CalendarStatePending }) || self.written() != written {
		self.t.Fatalf("%s didn't wait for the person: %v, %d written", what, states, self.written()-written)
	}
	return approvalId
}

// The call is made and answers states, with nobody asked.
func (self *testCalendarYes) goes(what string, call *sidecar.CalendarYesCallForTest, want ...string) {
	self.t.Helper()
	requests := len(self.world.Requests())
	states, approvalId := self.write(call)
	if approvalId != (sidecar.Id{}) || !slices.Equal(states, want) || len(self.world.Requests()) != requests {
		self.t.Fatalf("%s answered %v and not %v, with %d new requests", what, states, want, len(self.world.Requests())-requests)
	}
}

// The call is made and refused by the person's no, with nothing written and nobody asked.
func (self *testCalendarYes) refused(what string, call *sidecar.CalendarYesCallForTest) {
	self.t.Helper()
	requests, written := len(self.world.Requests()), self.written()
	self.nextSecond()
	if _, err := self.world.Write(call); !errors.Is(err, sidecar.ErrApprovalDenied) || len(self.world.Requests()) != requests || self.written() != written {
		self.t.Fatalf("%s ended with %v, %d new requests and %d written", what, err, len(self.world.Requests())-requests, self.written()-written)
	}
}

// The writes that Google applied.
func (self *testCalendarYes) written() int {
	applied := 0
	for _, write := range self.fake.Writes() {
		if write.Applied {
			applied += 1
		}
	}
	return applied
}

// A session in which the person said yes to the first change, on the account of work and home.
func (self *testCalendarYes) agreed() sidecar.Id {
	self.t.Helper()
	runId := self.world.Run(sidecar.Id{})
	first := self.add(runId, "work", testCalendarYesEvent("Breakfast", 7, ""))
	self.world.Decide(self.waits("a session's first change", first), 0)
	self.goes("the approved change", first, sidecar.CalendarStateAdded)
	return runId
}

// The first change of a session waits for the person, once: the same call finds its own request, and after the yes every
// further change goes at once, on each calendar of the account, by each tool and by a subagent too. Listing asks nothing.
func TestCalendarSessionFirstChangeAsksOnce(t *testing.T) {
	stand := newTestCalendarYes(t, sidecar.ServiceConfirmSession)
	runId := stand.world.Run(sidecar.Id{})
	first := stand.add(runId, "work", testCalendarYesEvent("Lunch", 12, ""))
	approvalId := stand.waits("the first change", first)
	always, rules, tainted := stand.world.Asks(approvalId)
	if !always || tainted || !slices.Equal(rules, []sidecar.SafetyRule{sidecar.SafetyRuleFirstInSession}) {
		t.Fatalf("the first change asks with basis always %v for %v, tainted %v", always, rules, tainted)
	}
	if again := stand.waits("the same call", first); again != approvalId {
		t.Fatal("the same call filed another request")
	}
	stand.world.Decide(approvalId, 0)
	stand.goes("the approved change", first, sidecar.CalendarStateAdded)
	stand.goes("the next change", stand.add(runId, "work", testCalendarYesEvent("Dinner", 19, "")), sidecar.CalendarStateAdded)
	stand.goes("a change on another calendar of the account", stand.add(runId, "home", testCalendarYesEvent("Bath", 20, "")), sidecar.CalendarStateAdded)
	stand.goes("a subagent's change", stand.add(stand.world.Run(runId), "home", testCalendarYesEvent("Walk", 17, "")), sidecar.CalendarStateAdded)

	stand.nextSecond()
	result, err := stand.world.Write(stand.add(runId, "work", testCalendarYesEvent("Nap", 14, "")))
	if err != nil {
		t.Fatal(err)
	}
	uid := testCalendarAnswers(t, result).Events[0].Uid
	stand.goes("a move", stand.call(runId, sidecar.CalendarToolUpdate, `{"calendar":"work","changes":[{"uid":"`+uid+`","fields":{"title":"Long nap"}}]}`), sidecar.CalendarStateUpdated)
	stand.goes("a removal", stand.call(runId, sidecar.CalendarToolDelete, `{"calendar":"work","items":[{"uid":"`+uid+`"}]}`), sidecar.CalendarStateDeleted)

	other := stand.world.Run(sidecar.Id{})
	stand.nextSecond()
	listed, err := stand.world.List(other, []byte(`{"calendar":"work","start":"2026-12-15T00:00:00Z","end":"2026-12-16T00:00:00Z"}`))
	if err != nil || !strings.Contains(listed.Text, "Lunch") {
		t.Fatalf("the listing: %+v %v", listed, err)
	}
	if count := len(stand.world.Requests()); count != 1 {
		t.Fatalf("%d requests in all", count)
	}
}

// The yes holds in its own session and for its own account: a fork, which is a run at the top of its own, and another
// account's calendar ask anew.
func TestCalendarSessionYesStaysInItsSession(t *testing.T) {
	stand := newTestCalendarYes(t, sidecar.ServiceConfirmSession)
	agreed := stand.agreed()
	for i, test := range []struct {
		name  string
		runId sidecar.Id
		label string
	}{
		{name: "another session", runId: stand.world.Run(sidecar.Id{}), label: "work"},
		{name: "another account", runId: agreed, label: "theirs"},
	} {
		approvalId := stand.waits(test.name, stand.add(test.runId, test.label, testCalendarYesEvent("Lunch", 10+i, "")))
		if _, rules, _ := stand.world.Asks(approvalId); !slices.Equal(rules, []sidecar.SafetyRule{sidecar.SafetyRuleFirstInSession}) {
			t.Errorf("%s asks for %v", test.name, rules)
		}
	}
	stand.goes("the session that has the yes", stand.add(agreed, "home", testCalendarYesEvent("Dinner", 19, "")), sidecar.CalendarStateAdded)
}

// Only the person's own yes counts. A standing grant that covers every action doesn't, no harness's prompt and no automatic
// check is asked, a program's decision made in a prompt's name approves nothing, and a tainted run's first change is no
// different.
func TestCalendarSessionYesIsThePersonsAlone(t *testing.T) {
	for _, tainted := range []bool{false, true} {
		stand := newTestCalendarYes(t, sidecar.ServiceConfirmSession)
		stand.world.GrantEverything()
		runId := stand.world.Run(sidecar.Id{})
		if tainted {
			stand.world.Taint(runId)
		}
		first := stand.add(runId, "work", testCalendarYesEvent("Lunch", 12, ""))
		approvalId := stand.waits("the first change", first)
		if stand.world.OthersAsked(approvalId) {
			t.Fatalf("tainted %v: somebody else was asked", tainted)
		}
		stand.world.PromptApproves(approvalId)
		if again := stand.waits("a change that a prompt approved", first); again != approvalId {
			t.Fatalf("tainted %v: the call filed another request", tainted)
		}
		if other := stand.waits("the next change", stand.add(runId, "home", testCalendarYesEvent("Dinner", 19, ""))); other != approvalId {
			t.Fatalf("tainted %v: a second card", tainted)
		}
		stand.world.Decide(approvalId, 0)
		stand.goes("the change that the person approved", first, sidecar.CalendarStateAdded)
	}
}

// A service whose definition asks for nothing is as CO-40 has it: an agent that read nothing changes its calendars at once.
func TestCalendarSessionYesOnlyWhereTheServiceAsks(t *testing.T) {
	stand := newTestCalendarYes(t, "")
	runId := stand.world.Run(sidecar.Id{})
	stand.goes("a first change", stand.add(runId, "work", testCalendarYesEvent("Lunch", 12, "")), sidecar.CalendarStateAdded)
	stand.world.Taint(runId)
	approvalId := stand.waits("a tainted run's change", stand.add(runId, "work", testCalendarYesEvent("Dinner", 19, "")))
	if always, rules, tainted := stand.world.Asks(approvalId); always || len(rules) != 0 || !tainted {
		t.Fatalf("a tainted run's change asks with basis always %v for %v, tainted %v", always, rules, tainted)
	}
}

// A no refuses the change it was asked for, however often its call is made, and gives nothing: the next change asks.
func TestCalendarSessionNoRefuses(t *testing.T) {
	stand := newTestCalendarYes(t, sidecar.ServiceConfirmSession)
	runId := stand.world.Run(sidecar.Id{})
	refused := stand.add(runId, "work", testCalendarYesEvent("Lunch", 12, ""))
	approvalId := stand.waits("the first change", refused)
	stand.world.Decide(approvalId)
	stand.refused("the refused change", refused)
	next := stand.add(runId, "work", testCalendarYesEvent("Dinner", 19, ""))
	second := stand.waits("the change after a no", next)
	if second == approvalId {
		t.Fatal("the change after a no waits on the refused request")
	}
	stand.world.Decide(second, 0)
	stand.goes("the change after a no, approved", next, sidecar.CalendarStateAdded)
	stand.refused("the refused change once the session has its yes", refused)
	if stand.written() != 1 {
		t.Fatalf("%d events written", stand.written())
	}
}

// Whoever leaves an event out gave no free hand: what they left on is written, what they left out isn't, however often the
// call is made, and the next change asks.
func TestCalendarSessionYesToAPartHoldsForItAlone(t *testing.T) {
	stand := newTestCalendarYes(t, sidecar.ServiceConfirmSession)
	runId := stand.world.Run(sidecar.Id{})
	first := stand.add(runId, "work", testCalendarYesEvent("Lunch", 12, ""), testCalendarYesEvent("Dinner", 19, ""))
	stand.world.Decide(stand.waits("the first change", first), 0)
	stand.goes("the change approved in part", first, sidecar.CalendarStateAdded, sidecar.CalendarStateDeclined)
	next := stand.add(runId, "work", testCalendarYesEvent("Walk", 17, ""))
	stand.world.Decide(stand.waits("the change after a yes to a part", next), 0)
	stand.goes("the change approved whole", next, sidecar.CalendarStateAdded)
	stand.goes("the change after it", stand.add(runId, "work", testCalendarYesEvent("Bath", 20, "")), sidecar.CalendarStateAdded)
	if stand.written() != 3 {
		t.Fatalf("%d events written", stand.written())
	}
}

// A first change that asks in any case, for a guest or because the run read what somebody else wrote, asks once for both.
// With the yes there, what always asks still does, for its own reason alone.
func TestCalendarSessionOneCardForEveryReason(t *testing.T) {
	guest := `,"attendees":["bo@guests.example"]`
	for _, test := range []struct {
		name        string
		tainted     bool
		fields      string
		first, next []sidecar.SafetyRule
	}{
		{name: "a tainted run", tainted: true, first: []sidecar.SafetyRule{sidecar.SafetyRuleFirstInSession}, next: []sidecar.SafetyRule{}},
		{name: "an event with a guest", fields: guest, first: []sidecar.SafetyRule{sidecar.SafetyRuleReachesPeople, sidecar.SafetyRuleFirstInSession},
			next: []sidecar.SafetyRule{sidecar.SafetyRuleReachesPeople}},
	} {
		stand := newTestCalendarYes(t, sidecar.ServiceConfirmSession)
		runId := stand.world.Run(sidecar.Id{})
		if test.tainted {
			stand.world.Taint(runId)
		}
		first := stand.add(runId, "work", testCalendarYesEvent("Lunch", 12, test.fields))
		approvalId := stand.waits(test.name+"'s first change", first)
		if always, rules, tainted := stand.world.Asks(approvalId); !always || !slices.Equal(rules, test.first) || tainted != test.tainted {
			t.Errorf("%s first asks with basis always %v for %v, tainted %v", test.name, always, rules, tainted)
		}
		stand.world.Decide(approvalId, 0)
		stand.goes(test.name+"'s approved change", first, sidecar.CalendarStateAdded)
		next := stand.waits(test.name+"'s next change", stand.add(runId, "work", testCalendarYesEvent("Dinner", 19, test.fields)))
		if _, rules, _ := stand.world.Asks(next); next == approvalId || !slices.Equal(rules, test.next) {
			t.Errorf("%s then asks for %v", test.name, rules)
		}
	}
}

// While one card waits, no other opens: the session's other changes to the account wait on it, and its yes lets each go by
// its own rules. A card taken back because its run ended leaves them to ask for themselves.
func TestCalendarSessionOthersWaitOnOneCard(t *testing.T) {
	for _, withdrawn := range []bool{false, true} {
		stand := newTestCalendarYes(t, sidecar.ServiceConfirmSession)
		runId := stand.world.Run(sidecar.Id{})
		first := stand.add(runId, "work", testCalendarYesEvent("Lunch", 12, ""))
		approvalId := stand.waits("the first change", first)
		plain := stand.add(stand.world.Run(runId), "home", testCalendarYesEvent("Walk", 17, ""))
		invited := stand.add(runId, "work", testCalendarYesEvent("Dinner", 19, `,"attendees":["bo@guests.example"]`))
		for what, call := range map[string]*sidecar.CalendarYesCallForTest{"a subagent's change": plain, "a change with a guest": invited} {
			if stand.waits(what, call) != approvalId {
				t.Fatalf("%s opened a second card", what)
			}
		}
		if count := len(stand.world.Requests()); count != 1 {
			t.Fatalf("%d requests", count)
		}
		if withdrawn {
			stand.world.Ends(first)
			if stand.waits("a change whose card was taken back", plain) == approvalId {
				t.Fatal("a change waits on a request that was taken back")
			}
			continue
		}
		stand.world.Decide(approvalId, 0)
		stand.goes("the subagent's change", plain, sidecar.CalendarStateAdded)
		if stand.waits("the change with a guest", invited) == approvalId {
			t.Fatal("the guest's card is the session's")
		}
		stand.goes("the approved change", first, sidecar.CalendarStateAdded)
	}
}

// What a run was waiting on it reads again: one that read what somebody else wrote while the session's card was open has
// its change asked for after all.
func TestCalendarSessionYesOfARunTaintedMeanwhile(t *testing.T) {
	stand := newTestCalendarYes(t, sidecar.ServiceConfirmSession)
	runId := stand.world.Run(sidecar.Id{})
	first := stand.add(runId, "work", testCalendarYesEvent("Lunch", 12, ""))
	approvalId := stand.waits("the first change", first)
	child := stand.world.Run(runId)
	other := stand.add(child, "home", testCalendarYesEvent("Walk", 17, ""))
	if stand.waits("a subagent's change", other) != approvalId {
		t.Fatal("a second card")
	}
	stand.world.Taint(child)
	stand.world.Decide(approvalId, 0)
	next := stand.waits("the change of a run that is tainted by now", other)
	if always, rules, tainted := stand.world.Asks(next); next == approvalId || always || len(rules) != 0 || !tainted {
		t.Fatalf("it asks with basis always %v for %v, tainted %v", always, rules, tainted)
	}
}

// The signed list's word: session is read, a definition without it asks for nothing, and any other word is refused, so a
// newer list's stricter word never reads as none.
func TestServiceDefinitionConfirm(t *testing.T) {
	for _, test := range []struct {
		word  any
		want  sidecar.ServiceConfirmRule
		reads bool
	}{
		{want: "", reads: true},
		{word: "session", want: sidecar.ServiceConfirmSession, reads: true},
		{word: "each"},
		{word: "Session"},
		{word: true},
	} {
		members := map[string]any{}
		if err := json.Unmarshal(testServiceFixture(t, "google"), &members); err != nil {
			t.Fatal(err)
		}
		delete(members, "confirm")
		if test.word != nil {
			members["confirm"] = test.word
		}
		data, err := json.Marshal(members)
		if err != nil {
			t.Fatal(err)
		}
		definition, err := sidecar.ParseServiceDefinition(data, nil)
		if (err == nil) != test.reads || err == nil && definition.Confirm != test.want {
			t.Errorf("confirm %v: %v", test.word, err)
		}
	}
}

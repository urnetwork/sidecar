//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Access to a blocked entry (listeners_access.go): who decides and for how long under a policy's requests rules, where a
// request stands, and that only a person's act asks, once, the people they were shown.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Members' devices reach their own, and each device's owner or sponsor decides about it, as in a new Team.
const testListenersAccessDocument = `{
  "grants": [ { "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"] } ],
  "requests": [ { "src": ["autogroup:member"], "dst": ["autogroup:member", "autogroup:tagged"], "allow": ["dial"], %s } ],
}`

// The approval gate as a request for access uses it: what waits, and what was asked. Its Filed answers are the test's.
type testListenersAccessRequests struct {
	source  *ListenersAccessSource
	filed   []*ListenersAccessFiled
	waiting int
	askErr  error
	asked   []string
	now     func() time.Time
}

func (self *testListenersAccessRequests) Source(ctx context.Context) (*ListenersAccessSource, error) {
	return self.source, nil
}

func (self *testListenersAccessRequests) Filed(ctx context.Context, endpoint ListenersAccessEndpoint) ([]*ListenersAccessFiled, error) {
	return self.filed, nil
}

func (self *testListenersAccessRequests) WaitingCount() (int, error) {
	return self.waiting, nil
}

func (self *testListenersAccessRequests) Ask(ctx context.Context, endpoint ListenersAccessEndpoint, until time.Time, reason string) error {
	if self.askErr != nil {
		return self.askErr
	}
	self.asked = append(self.asked, fmt.Sprintf("%d/%d until %s: %s", endpoint.Protocol, endpoint.Port, until.Sub(self.now()), reason))
	self.filed = append([]*ListenersAccessFiled{{RequestId: NewId(), State: ApprovalStatusPending, GrantId: NewId().Bytes(),
		AskedMs: self.now().UnixMilli(), UntilMs: until.UnixMilli()}}, self.filed...)
	return nil
}

func (self *testListenersAccessRequests) Cancel(ctx context.Context, requestId Id) error {
	for _, request := range self.filed {
		if request.RequestId == requestId {
			request.State = ApprovalStatusCancelled
		}
	}
	return nil
}

// A net under a document with one requests rule, and the other member's device asking for a port of the member's laptop.
type testListenersAccessWorld struct {
	t        *testing.T
	net      *testBridgeCompileNet
	world    *ListenersRuleWorldForTest
	requests *testListenersAccessRequests
}

func newTestListenersAccessWorld(t *testing.T, rule string) *testListenersAccessWorld {
	t.Helper()
	world := NewListenersRuleWorldForTest(t, fmt.Sprintf(testListenersAccessDocument, rule), nil)
	net := world.Net.net
	source := &ListenersAccessSource{Acl: world.rules.source.Acl, MemberId: world.rules.source.State.memberIdOf(world.Net.Other),
		MemberNames: map[Id]string{net.member: "dana@acme.example", net.ownerMemberId: "olga@acme.example"}}
	requests := &testListenersAccessRequests{source: source, now: world.clock.Now}
	world.component.args.Access = requests
	return &testListenersAccessWorld{t: t, net: net, world: world, requests: requests}
}

// The question about host's port 5432 from the other member's device, for forMs.
func (self *testListenersAccessWorld) question(host Id, forMs int64) *listenersAccessQuestion {
	return &listenersAccessQuestion{viewerId: self.world.Net.Other, endpoint: ListenersAccessEndpoint{HostId: host, Protocol: aclIpProtocolTcp, Port: 5432},
		badge: ListenersBadge{Kind: ListenersBadgeBlocked, Ask: true}, forMs: forMs}
}

func (self *testListenersAccessWorld) plan(host Id, forMs int64) *ListenersAccess {
	self.t.Helper()
	access, err := self.world.component.planAccess(self.t.Context(), self.question(host, forMs))
	if err != nil {
		self.t.Fatal(err)
	}
	return access
}

// The deciders and the terms in words.
func testListenersAccessWords(access *ListenersAccess) string {
	words := []string{access.State}
	for _, decider := range access.Deciders {
		word := decider.Name + " " + decider.For
		if decider.You {
			word += " you"
		}
		words = append(words, word)
	}
	words = append(words, access.Roles...)
	words = append(words, fmt.Sprintf("%d of them", access.Count))
	if access.AdminToo {
		words = append(words, "an admin too")
	}
	return strings.Join(words, ", ")
}

// The people named are those the rule names for that very device, before anything is filed: its owner, or a tagged
// device's sponsor; the roles by their words; and an admin beside them only where theirs alone would open nothing.
func TestListenersAccessNamesWhoDecides(t *testing.T) {
	hour, day := time.Hour.Milliseconds(), 24*time.Hour.Milliseconds()
	for _, c := range []struct {
		name, rule string
		server     bool
		forMs      int64
		want       string
		defaultMs  int64
		maxMs      int64
	}{
		{name: "the device's owner", rule: `"approver": ["autogroup:dst-owner"]`, want: "none, dana@acme.example owner, 1 of them", defaultMs: hour, maxMs: 30 * day},
		{name: "a tagged device's sponsor", rule: `"approver": ["autogroup:dst-owner"]`, server: true, want: "none, dana@acme.example sponsor, 1 of them", defaultMs: hour, maxMs: 30 * day},
		{name: "a role", rule: `"approver": ["autogroup:admin"], "maxExpiry": "24h"`, want: "none, admin, 1 of them", defaultMs: hour, maxMs: day},
		{name: "the owner and a role, two of them", rule: `"approver": ["autogroup:dst-owner", "autogroup:member"], "approvers": 2`,
			want: "none, dana@acme.example owner, member, 2 of them, an admin too", defaultMs: hour, maxMs: 30 * day},
		{name: "a rule of less than an hour", rule: `"approver": ["autogroup:dst-owner"], "maxExpiry": "30m"`, want: "none, dana@acme.example owner, 1 of them",
			defaultMs: hour / 2, maxMs: hour / 2},
		{name: "longer than the rule allows", rule: `"approver": ["autogroup:dst-owner"], "maxExpiry": "24h"`, forMs: 2 * day, want: "no_rule, 0 of them", maxMs: day},
	} {
		world := newTestListenersAccessWorld(t, c.rule)
		host := world.world.Net.Host
		if c.server {
			host = world.world.Net.Server
		}
		access := world.plan(host, c.forMs)
		if got := testListenersAccessWords(access); got != c.want || access.DefaultMs != c.defaultMs || access.MaxMs != c.maxMs {
			t.Errorf("%s: %s for %d of at most %d, want %s for %d of at most %d", c.name, got, access.DefaultMs, access.MaxMs, c.want, c.defaultMs, c.maxMs)
		}
		if access.MayAsk != (access.State == ListenersAccessNone) || (access.Key == "") != (access.State == ListenersAccessNoRule) || access.DeciderCount != len(access.Deciders) {
			t.Errorf("%s: %+v", c.name, access)
		}
		if len(world.requests.asked) != 0 {
			t.Errorf("%s: a plan asked %v", c.name, world.requests.asked)
		}
	}
}

// Only an entry that a rule keeps this device from is asked for: an open one is not, nor one that a request can't open.
func TestListenersAccessIsForABlockedEntryAlone(t *testing.T) {
	world := newTestListenersAccessWorld(t, `"approver": ["autogroup:dst-owner"]`)
	for _, badge := range []ListenersBadge{{}, {Kind: ListenersBadgeBlocked}} {
		question := world.question(world.world.Net.Host, 0)
		question.badge = badge
		access, err := world.world.component.planAccess(t.Context(), question)
		if err != nil || access.MayAsk {
			t.Errorf("%+v may be asked for: %+v, %v", badge, access, err)
		}
		if _, err := world.world.component.askAccess(t.Context(), question, &ListenersAccessAsk{Key: access.Key}); !errors.Is(err, ErrListenersAccessNoRule) {
			t.Errorf("%+v was asked for: %v", badge, err)
		}
	}
	if len(world.requests.asked) != 0 {
		t.Errorf("asked %v", world.requests.asked)
	}
}

// A request asks the people that were shown, for the time that was, once while it stands. One whose deciders changed
// since files nothing, and neither does one past the count of those that wait.
func TestListenersAccessAsksThePeopleShown(t *testing.T) {
	world := newTestListenersAccessWorld(t, `"approver": ["autogroup:dst-owner"]`)
	host := world.world.Net.Host
	ask := func(forMs int64, key string) (*ListenersAccess, error) {
		return world.world.component.askAccess(t.Context(), world.question(host, forMs), &ListenersAccessAsk{ForMs: forMs, Reason: "the \u202edatabase\nplease ", Key: key})
	}
	shown := world.plan(host, 0)
	other := newTestListenersAccessWorld(t, `"approver": ["autogroup:dst-owner", "autogroup:admin"]`).plan(host, 0)
	if other.Key == shown.Key {
		t.Fatal("other deciders have the same key")
	}
	for _, key := range []string{"", other.Key} {
		if _, err := ask(0, key); !errors.Is(err, ErrListenersAccessStale) {
			t.Errorf("asked people that were not shown: %v", err)
		}
	}
	world.requests.waiting = world.world.component.settings.AccessWaitingMaxCount
	if _, err := ask(0, shown.Key); !errors.Is(err, ErrListenersAccessTooMany) {
		t.Errorf("past the count: %v", err)
	}
	world.requests.waiting = 0
	if len(world.requests.asked) != 0 {
		t.Fatalf("a refused one asked %v", world.requests.asked)
	}
	access, err := ask(0, shown.Key)
	if err != nil || access.State != ListenersAccessWaiting || access.RequestId == nil || access.MayAsk ||
		access.UntilMs-access.AskedMs != time.Hour.Milliseconds() || access.AskedMs != world.world.clock.now.UnixMilli() {
		t.Fatalf("asked: %+v, %v", access, err)
	}
	again, err := ask(24*time.Hour.Milliseconds(), shown.Key)
	if err != nil || again.State != ListenersAccessWaiting || *again.RequestId != *access.RequestId {
		t.Errorf("asked again: %+v, %v", again, err)
	}
	if want := []string{"6/5432 until 1h0m0s: the database please"}; !slices.Equal(world.requests.asked, want) {
		t.Errorf("filed %q, want %q", world.requests.asked, want)
	}

	// taken back, and then nothing waits
	taken, err := world.world.component.cancelAccess(t.Context(), world.question(host, 0))
	if err != nil || taken.State != ListenersAccessNone || !taken.MayAsk {
		t.Errorf("taken back: %+v, %v", taken, err)
	}
	if _, err := world.world.component.cancelAccess(t.Context(), world.question(host, 0)); !errors.Is(err, ErrListenersAccessNotWaiting) {
		t.Errorf("taken back twice: %v", err)
	}
	if _, err := ask(24*time.Hour.Milliseconds(), shown.Key); err != nil || len(world.requests.asked) != 2 || !strings.Contains(world.requests.asked[1], "24h0m0s") {
		t.Errorf("asked for a day: %v, %v", world.requests.asked, err)
	}
}

// Where a request stands, by the newest that still does. A refusal stands for its time from the asking, a request whose
// access would be over stands for nothing, and an approval counts as access only once the network's log has the grant.
func TestListenersAccessStandsWhereItsRequestDoes(t *testing.T) {
	world := newTestListenersAccessWorld(t, `"approver": ["autogroup:dst-owner"]`)
	host, refusal := world.world.Net.Host, world.world.component.settings.AccessRefusalDuration
	at := func(state ApprovalStatusState, askedAgo time.Duration, untilIn time.Duration) *ListenersAccessFiled {
		now := world.world.clock.now
		return &ListenersAccessFiled{RequestId: NewId(), State: state, GrantId: NewId().Bytes(), AskedMs: now.Add(-askedAgo).UnixMilli(), UntilMs: now.Add(untilIn).UnixMilli()}
	}
	for _, c := range []struct {
		name  string
		filed []*ListenersAccessFiled
		want  string
	}{
		{name: "nothing", want: ListenersAccessNone},
		{name: "a request that waits", filed: []*ListenersAccessFiled{at(ApprovalStatusPending, time.Minute, time.Hour)}, want: ListenersAccessWaiting},
		{name: "one whose access is over", filed: []*ListenersAccessFiled{at(ApprovalStatusPending, 2*time.Hour, -time.Minute)}, want: ListenersAccessNone},
		{name: "one taken back", filed: []*ListenersAccessFiled{at(ApprovalStatusCancelled, time.Minute, time.Hour)}, want: ListenersAccessNone},
		{name: "a yes that the log has not", filed: []*ListenersAccessFiled{at(ApprovalStatusApproved, time.Minute, time.Hour)}, want: ListenersAccessApproved},
		{name: "a no", filed: []*ListenersAccessFiled{at(ApprovalStatusDenied, time.Minute, time.Hour)}, want: ListenersAccessRefused},
		{name: "a no of long ago", filed: []*ListenersAccessFiled{at(ApprovalStatusDenied, refusal, time.Hour)}, want: ListenersAccessNone},
		{name: "a new request after a no", filed: []*ListenersAccessFiled{at(ApprovalStatusPending, time.Minute, time.Hour), at(ApprovalStatusDenied, 2*time.Minute, time.Hour)},
			want: ListenersAccessWaiting},
	} {
		world.requests.filed = c.filed
		access := world.plan(host, 0)
		if access.State != c.want || access.MayAsk != (c.want == ListenersAccessNone) || (access.RequestId != nil) != (c.want != ListenersAccessNone) {
			t.Errorf("%s: %+v", c.name, access)
		}
		wantAgain := int64(0)
		if c.want == ListenersAccessRefused {
			wantAgain = c.filed[0].AskedMs + refusal.Milliseconds()
		}
		if access.AgainMs != wantAgain {
			t.Errorf("%s: again at %d, want %d", c.name, access.AgainMs, wantAgain)
		}
	}
}

// Nobody but a person asks for access or takes a request back: not an agent's tool, not an act without the person's
// confirmation, and not a caller under a harness. A component that nothing can be asked through says so.
func TestListenersAccessIsThePersonsActAlone(t *testing.T) {
	world := newTestListenersAccessWorld(t, `"approver": ["autogroup:dst-owner"]`)
	component := world.world.component
	entry := ListenersRuleEntry{Sidecar: world.world.Net.Host.String(), Kind: "socket", Proto: "tcp", Port: 5432}
	for _, c := range []struct {
		origin  SidecarActOrigin
		harness bool
	}{{origin: SidecarActMcp}, {origin: SidecarActHook}, {origin: SidecarActUnconfirmed}, {origin: SidecarActConfirmed, harness: true}} {
		if _, err := component.AskAccess(t.Context(), c.origin, c.harness, &ListenersAccessAsk{ListenersRuleEntry: entry}); !errors.Is(err, ErrListenersActRefused) {
			t.Errorf("%+v asked: %v", c, err)
		}
		if _, err := component.CancelAccess(t.Context(), c.origin, c.harness, &entry); !errors.Is(err, ErrListenersActRefused) {
			t.Errorf("%+v took back: %v", c, err)
		}
	}
	component.args.Access = nil
	if _, err := component.PlanAccess(t.Context(), &entry, 0); !errors.Is(err, ErrListenersAccessUnavailable) {
		t.Errorf("with nothing to ask through: %v", err)
	}
	if len(world.requests.asked) != 0 {
		t.Errorf("asked %v", world.requests.asked)
	}
}

// The daemon answers PlanAccess to a read, and asks or takes back only on a person's confirmation; each finds the entry
// in this device's own lists first.
func TestListenersAccessReachesTheDaemon(t *testing.T) {
	world := newTestListenersSubnetWorld(t)
	file := &protocol.ListenersFile{V: ListenersFileVersion, Sidecar: world.peer.Bytes(), Updated: world.now.UnixMilli(),
		Entries: []*protocol.ListenersEntry{{Kind: protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET,
			Proto: protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP, Port: 5432, Bind: "0.0.0.0", Desc: "postgres",
			DescBy: protocol.ListenersDescriptionSource_LISTENERS_DESCRIPTION_SOURCE_PROGRAM}}}
	data, err := MarshalListenersFile(file, DefaultListenersSettings())
	if err != nil {
		t.Fatal(err)
	}
	world.read = &ListenersFileRead{SidecarId: world.peer, Signer: world.peer, Version: 2, Data: data}
	underHarness := false
	handlers := map[string]*DaemonMethod{}
	for _, method := range NewDaemonListeners(&DaemonListenersArgs{
		Component:       func(call *DaemonCall) (*ListenersComponent, error) { return world.component, nil },
		HarnessAncestor: func(ctx context.Context, call *DaemonCall) bool { return underHarness },
	}).Methods() {
		handlers[method.Name] = method
	}
	plan, ask, cancel := handlers[DaemonMethodListenersPlanAccess], handlers[DaemonMethodListenersAskAccess], handlers[DaemonMethodListenersCancelAccess]
	if plan == nil || plan.Confirm || ask == nil || !ask.Confirm || cancel == nil || !cancel.Confirm {
		t.Fatal("the access methods are not served as their acts ask")
	}
	call := func(method *DaemonMethod, port int64, confirmed bool) error {
		raw, err := json.Marshal(&DaemonListenersAskAccessParams{ListenersAccessAsk: ListenersAccessAsk{
			ListenersRuleEntry: ListenersRuleEntry{Sidecar: world.peer.String(), Kind: "socket", Proto: "tcp", Port: port}, Key: "none"}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = method.Handler(t.Context(), &DaemonCall{Params: raw, Confirmed: confirmed})
		return err
	}
	if err := call(ask, 5432, true); !errors.Is(err, ErrListenersAccessUnavailable) {
		t.Errorf("nothing to ask through: %v", err)
	}
	world.component.args.Access = &testListenersAccessRequests{now: func() time.Time { return world.now }}
	for name, method := range map[string]*DaemonMethod{"ask": ask, "cancel": cancel} {
		if err := call(method, 5432, false); !errors.Is(err, ErrListenersActRefused) {
			t.Errorf("an unconfirmed %s: %v", name, err)
		}
		underHarness = true
		if err := call(method, 5432, true); !errors.Is(err, ErrListenersActRefused) {
			t.Errorf("a %s under a harness: %v", name, err)
		}
		underHarness = false
	}
	for name, method := range map[string]*DaemonMethod{"plan": plan, "ask": ask, "cancel": cancel} {
		if err := call(method, 5433, true); !errors.Is(err, ErrListenersEntryNotFound) {
			t.Errorf("%s of an entry no list holds: %v", name, err)
		}
		if err := call(method, 5432, true); !errors.Is(err, ErrListenersNoState) {
			t.Errorf("%s with no verified policy: %v", name, err)
		}
	}
}

//go:build !ios_extension && !sidecar_http

// A kind-25 write on a google link (calendar_oauth_link.go, calendar_component.go; MAILCAL-M13-12; DESIGN-COMPUTE
// §23.9's At dispatch row, §25.13): the action's target binds the connection's issuer and subject and its host is the
// connection's API host; at dispatch the recheck reads the connection's account again and the event is written once
// on computetest.FakeCalendarServer's Google front at its client-chosen id; a connection whose subject changed since
// the approval answers destination_changed with nothing written. Synthetic values only.

package sidecar_test

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A test's connections: one account on the fake, its calls carrying a bearer token the fake takes, its issuer and
// subject what the test says, or connectionIdAccounts for a connection it names; Google's front unless microsoft is set.
type testCalendarOauthConnections struct {
	fake      *computetest.FakeCalendarServer
	token     string
	account   *sidecar.CalendarConnectionAccount
	microsoft bool
	// what the service's definition asks before an agent's change
	confirm              sidecar.ServiceConfirmRule
	connectionIdAccounts map[sidecar.Id]*sidecar.CalendarConnectionAccount
}

func (self *testCalendarOauthConnections) accountOf(connectionId *sidecar.Id) *sidecar.CalendarConnectionAccount {
	account := *self.account
	if connectionId != nil && self.connectionIdAccounts[*connectionId] != nil {
		account = *self.connectionIdAccounts[*connectionId]
	}
	return &account
}

func (self *testCalendarOauthConnections) Open(ctx context.Context, link *sidecar.CalendarLink, ask func(context.Context, *sidecar.HarnessUiRequest) (*sidecar.HarnessUiResponse, error)) (*sidecar.CalendarOauthCall, error) {
	host, service := computetest.FakeCalendarGoogleHost, "google"
	if self.microsoft {
		host, service = computetest.FakeCalendarGraphHost, "microsoft"
	}
	return &sidecar.CalendarOauthCall{Doer: &testCalendarOauthDoer{client: self.fake.HttpClient(), token: self.token},
		Host: host, Definition: &sidecar.ServiceDefinition{Id: service, ModelRule: sidecar.ServiceModelAny, Confirm: self.confirm}, Account: self.accountOf(link.Connection)}, nil
}

func (self *testCalendarOauthConnections) Find(context.Context, sidecar.CalendarLinkForm, string) (*sidecar.CalendarOauthConnection, error) {
	return nil, sidecar.ErrCalendarLinkNoConnection
}

func (self *testCalendarOauthConnections) Account(_ context.Context, connectionId sidecar.Id) (*sidecar.CalendarConnectionAccount, string, error) {
	return self.accountOf(&connectionId), "ada@calendar.example", nil
}

// A google link's write approved and dispatched, its target bound to the connection; one whose connection's subject
// moved writes nothing.
func TestCalendarOauthWriteTargetsConnection(t *testing.T) {
	fake, _, clock := newTestCalendarGoogle(t)
	connections := &testCalendarOauthConnections{fake: fake, token: testCalendarGoogleToken,
		account: &sidecar.CalendarConnectionAccount{Issuer: "https://accounts.google.example", Subject: "subject-1"}}
	transport, err := sidecar.NewCalendarTransport(&sidecar.CalendarTransportArgs{
		Egress: func() (*sidecar.ServiceEgress, error) { return nil, context.Canceled },
		Policy: func(context.Context) (*sidecar.ComputeRoutePolicy, error) {
			return &sidecar.ComputeRoutePolicy{Enabled: true}, nil
		},
		Connections: func() (sidecar.CalendarOauthConnections, error) { return connections, nil },
		Clock:       clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	connection := sidecar.NewId()
	links := &testCalendarToolLinks{secrets: map[sidecar.Id]string{}}
	links.add(&sidecar.CalendarLink{Format: 1, Label: "work", Form: sidecar.CalendarLinkFormGoogle, Connection: &connection,
		Calendar: &sidecar.CalendarLinkCalendar{Id: "work@calendar.example", Name: "Work", Account: "ada@calendar.example"},
		Salt:     make([]byte, 16), Writable: true}, "")
	ledger, err := sidecar.NewApprovalLedger(sidecartest.NewFakeStore().Root(), sidecar.DefaultSidecarSettings().Mcp, clock)
	if err != nil {
		t.Fatal(err)
	}
	component, err := sidecar.NewCalendarComponent(&sidecar.CalendarComponentArgs{
		Links:     func() (sidecar.CalendarToolLinks, error) { return links, nil },
		Transport: func() (*sidecar.CalendarTransport, error) { return transport, nil },
		Ledger:    func() (*sidecar.ApprovalLedger, error) { return ledger, nil },
		Clock:     clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	world := &testCalendarDispatch{t: t, links: links, entry: links.entries[0], ledger: ledger, component: component}
	action := func(index int) *sidecar.StoredCanonicalAction {
		t.Helper()
		account := *connections.account
		stored, err := sidecar.CalendarWriteAction(&sidecar.CalendarWriteActionArgs{Link: world.entry.Link, RepoId: world.entry.RepoId,
			Calendar: "Work", Audience: &sidecar.CalendarAudience{}, Connection: &account, Host: computetest.FakeCalendarGoogleHost,
			Events: []*sidecar.CalendarActionEvent{{Operation: 1, Event: testCalendarGoogleEvent(t, clock, index)}}})
		if err != nil {
			t.Fatal(err)
		}
		return stored
	}
	ctx := context.Background()
	stored := action(0)
	if host := stored.Action.GetCalendarHost(); host != computetest.FakeCalendarGoogleHost {
		t.Fatalf("the action's host: %q", host)
	}
	use := world.use(stored, []uint32{0}, clock.Now().Add(time.Hour))
	if _, answers, err := world.run(ctx, use); err != nil || answers == nil || answers.Events[0].State != string(sidecar.CalendarReceiptDone) {
		t.Fatalf("the dispatch: %+v %v", answers, err)
	}
	digits, _ := sidecar.CalendarEventUidDigits(stored.Action.GetCalendarEvents()[0].GetUid())
	if _, ok := fake.GoogleEvent(testCalendarGoogleAccount, "work@calendar.example", digits); !ok {
		t.Fatal("the approved event was not written at its client-chosen id")
	}

	// the connection's subject moves between the approval and the dispatch: nothing is written
	moved := world.use(action(1), []uint32{0}, clock.Now().Add(time.Hour))
	connections.account = &sidecar.CalendarConnectionAccount{Issuer: "https://accounts.google.example", Subject: "subject-2"}
	writes := len(fake.Writes())
	if _, answers, _ := world.run(ctx, moved); answers == nil || answers.Events[0].Code != sidecar.CalendarCodeDestinationChanged {
		t.Fatalf("a moved connection: %+v", answers)
	}
	if len(fake.Writes()) != writes {
		t.Fatal("a moved connection's write reached Google")
	}
}

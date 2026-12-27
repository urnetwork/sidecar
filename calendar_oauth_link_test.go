//go:build !ios_extension && !sidecar_http

// The calendar's OAuth forms on connections (calendar_oauth_link.go; MAILCAL-M13-12; DESIGN-COMPUTE §25.13, §23.6) in
// the connected services' world (oauth_service_call_test.go): a microsoft link's call goes to its definition's API host
// through its connection's session with the connection's token, the calendar's own egress never reached; a 401 drops
// the token, refreshes once and sends again, and a fresh token refused again rejects the connection and answers
// link_rejected; a link whose form is not its connection's provider answers link_rejected with nothing sent; a
// connection this device cannot use yet asks the attached person, else answers connect_on_device. Synthetic values only.

package sidecar_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The service world, its work connection's repo id, and a Graph client of a microsoft link on it, opened as a call
// opens one: through the desktop's connections.
func testCalendarOauthWorld(t *testing.T) (*testServiceCalls, sidecar.Id, sidecar.CalendarOauthConnections, func(link *sidecar.CalendarLink) (sidecar.CalendarClient, func(), error)) {
	t.Helper()
	calls := newTestServiceCalls(t, nil)
	entries, err := calls.desktop.Store.List(testConnectContext(t))
	if err != nil {
		t.Fatal(err)
	}
	var repoId sidecar.Id
	for _, entry := range entries {
		if entry.Connection.Label == "work" {
			repoId = entry.RepoId
		}
	}
	if repoId == (sidecar.Id{}) {
		t.Fatal("no work connection")
	}
	connections := sidecar.NewCalendarOauthConnections(
		func() (*sidecar.ConnectionClient, error) { return calls.desktop.Client, nil },
		func() (*sidecar.ConnectionStore, error) { return calls.desktop.Store, nil },
	)
	open := func(link *sidecar.CalendarLink) (sidecar.CalendarClient, func(), error) {
		call, err := connections.Open(testConnectContext(t), link, nil)
		if err != nil {
			return nil, nil, err
		}
		client, err := sidecar.NewCalendarGraphClient(&sidecar.CalendarGraphClientArgs{Base: "https://" + call.Host + "/v1.0", Doer: call.Doer, Link: link})
		if err != nil {
			call.Close()
			return nil, nil, err
		}
		return client, call.Close, nil
	}
	return calls, repoId, connections, open
}

// The work connection's microsoft link to the calendar with id calendarId.
func testCalendarOauthLink(repoId sidecar.Id) *sidecar.CalendarLink {
	return &sidecar.CalendarLink{Label: "outlook", Form: sidecar.CalendarLinkFormMicrosoft, Connection: &repoId,
		Calendar: &sidecar.CalendarLinkCalendar{Id: "calendar-one", Name: "Calendar"}}
}

// A link's call reaches the definition's API host through the connection's session, with the connection's token and
// Graph's immutable ids; the calendar's own egress has no part in it.
func TestCalendarOauthUsesConnectionExit(t *testing.T) {
	calls, repoId, _, open := testCalendarOauthWorld(t)
	calls.api.answer(http.StatusOK, "application/json", `{"name":"Work calendar","canEdit":true}`)
	client, closeCall, err := open(testCalendarOauthLink(repoId))
	if err != nil {
		t.Fatal(err)
	}
	info, err := client.Calendar(context.Background())
	closeCall()
	if err != nil || info.Name != "Work calendar" || !info.Writable {
		t.Fatalf("the calendar: %+v %v", info, err)
	}
	taken := calls.api.taken()
	if len(taken) != 1 || taken[0].host != testServiceGraphHost || taken[0].path != "/v1.0/me/calendars/calendar-one" {
		t.Fatalf("the requests: %+v", taken)
	}
	authorization := taken[0].header.Get("Authorization")
	if !strings.HasPrefix(authorization, "Bearer ") || len(authorization) <= len("Bearer ") ||
		!strings.Contains(taken[0].header.Get("Prefer"), `IdType="ImmutableId"`) {
		t.Fatalf("the headers: %v", taken[0].header)
	}
}

// A 401 to a token the device held drops it, refreshes once and sends again; the fresh token refused again rejects the
// connection, and the call answers link_rejected; a later open answers it at once. A 401 to a token minted for the call
// itself rejects at once.
func TestCalendarOauthLinkRejected(t *testing.T) {
	calls, repoId, _, open := testCalendarOauthWorld(t)
	calendar := func() error {
		t.Helper()
		client, closeCall, err := open(testCalendarOauthLink(repoId))
		if err != nil {
			return err
		}
		defer closeCall()
		_, err = client.Calendar(context.Background())
		return err
	}
	// a first call, which leaves its token held on the device
	calls.api.answer(http.StatusOK, "application/json", `{"name":"Work calendar","canEdit":true}`)
	if err := calendar(); err != nil {
		t.Fatal(err)
	}
	calls.api.answer(http.StatusUnauthorized, "application/json", `{"error":{"code":"InvalidAuthenticationToken"}}`)
	err := calendar()
	if sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeLinkRejected || strings.Contains(err.Error(), "Bearer") {
		t.Fatalf("a refused fresh token: %v", err)
	}
	taken := calls.api.taken()
	if len(taken) != 3 || taken[1].header.Get("Authorization") != taken[0].header.Get("Authorization") ||
		taken[2].header.Get("Authorization") == taken[1].header.Get("Authorization") {
		t.Fatalf("the requests: %d", len(taken))
	}
	if connection := calls.testConnect.world.Connection(repoId); connection.State != sidecar.ConnectionStateRejected {
		t.Fatalf("the connection: %s", connection.State)
	}
	if _, _, err := open(testCalendarOauthLink(repoId)); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeLinkRejected {
		t.Fatalf("an open of a rejected connection's link: %v", err)
	}
	if len(calls.api.taken()) != 3 {
		t.Fatal("an open of a rejected connection's link sent a request")
	}
}

// A google link whose connection this device's platform holds no token for answers connect_on_device in a call no
// person can answer, and raises the connect request naming the connection in a run the person is attached to, answering
// connect_on_device once that is not answered; nothing is sent either way (§25.13's On each device row, §25.7).
func TestCalendarOauthConnectOnDevice(t *testing.T) {
	calls := newTestServiceCalls(t, nil)
	repoId := calls.connectGoogle(calls.desktop, "personal").Entry.RepoId
	phone := calls.testConnect.world.Device(&sidecar.ConnectDeviceArgsForTest{Platform: sidecar.DeviceSealPlatformIos})
	connections := sidecar.NewCalendarOauthConnections(
		func() (*sidecar.ConnectionClient, error) { return phone.Client, nil },
		func() (*sidecar.ConnectionStore, error) { return phone.Store, nil },
	)
	link := &sidecar.CalendarLink{Label: "personal", Form: sidecar.CalendarLinkFormGoogle, Connection: &repoId,
		Calendar: &sidecar.CalendarLinkCalendar{Id: "primary", Name: "Personal", Account: "ada@calendar.example"}}
	ctx := testConnectContext(t)
	_, err := connections.Open(ctx, link, nil)
	if sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeConnectOnDevice || !strings.Contains(err.Error(), "--here") {
		t.Fatalf("with no person: %v", err)
	}
	asked := []*sidecar.HarnessUiRequest{}
	_, err = connections.Open(ctx, link, func(ctx context.Context, request *sidecar.HarnessUiRequest) (*sidecar.HarnessUiResponse, error) {
		asked = append(asked, request)
		return nil, sidecar.ErrHarnessUiNoHandler
	})
	if sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeConnectOnDevice || len(asked) != 1 ||
		asked[0].Method != sidecar.HarnessUiConnect || !strings.Contains(string(asked[0].Connect), `"connection":"personal"`) {
		t.Fatalf("with a person: %v, asked %+v", err, asked)
	}
	if taken := calls.api.taken(); len(taken) != 0 {
		t.Fatalf("%d requests", len(taken))
	}
}

// A link whose form is not its connection's provider answers link_rejected with nothing sent.
func TestCalendarOauthLinkNeedsItsProvider(t *testing.T) {
	calls, repoId, _, open := testCalendarOauthWorld(t)
	link := testCalendarOauthLink(repoId)
	link.Form = sidecar.CalendarLinkFormGoogle
	link.Calendar.Account = "person@calendar.example"
	if _, _, err := open(link); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeLinkRejected {
		t.Fatalf("a google link on a microsoft connection: %v", err)
	}
	if taken := calls.api.taken(); len(taken) != 0 {
		t.Fatalf("a refused link sent %d requests", len(taken))
	}
}

// A microsoft link's save (§25.13): the member's connection carrying the calendar feature found, the account's calendars
// listed through it, a save naming none waiting on the person, and the one picked saved with the connection's repo id
// and the calendar's id and no secret; a connection label that names none answers no_connection, and a secret is
// refused, both before anything is sent.
func TestCalendarOauthLinkSave(t *testing.T) {
	calls, repoId, connections, _ := testCalendarOauthWorld(t)
	calls.api.answer(http.StatusOK, "application/json", `{"value":[`+
		`{"id":"calendar-one","name":"Calendar","canEdit":true,"isDefaultCalendar":true},{"id":"calendar-two","name":"Birthdays","canEdit":false}]}`)
	policy := func(context.Context) (*sidecar.ComputeRoutePolicy, error) {
		return &sidecar.ComputeRoutePolicy{Enabled: true}, nil
	}
	transport, err := sidecar.NewCalendarTransport(&sidecar.CalendarTransportArgs{
		Egress: func() (*sidecar.ServiceEgress, error) {
			return nil, errors.New("the calendar's own egress is not used")
		},
		Policy:      policy,
		Connections: func() (sidecar.CalendarOauthConnections, error) { return connections, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	saver := &testCalendarSaver{}
	saves := sidecar.NewCalendarLinkSaves(saver, transport, nil)
	ctx := testConnectContext(t)
	result, err := saves.Save(ctx, &sidecar.CalendarLinkCheckArgs{Label: "outlook", Form: sidecar.CalendarLinkFormMicrosoft}, true)
	if !errors.Is(err, sidecar.ErrCalendarLinkCheckIncomplete) || result == nil || len(result.Check.Calendars) != 2 ||
		result.Check.Connection != "work" || result.Check.Calendars[0].Id != "calendar-one" || len(saver.saves) != 0 {
		t.Fatalf("a save naming no calendar: %+v %v", result, err)
	}
	result, err = saves.Save(ctx, &sidecar.CalendarLinkCheckArgs{Label: "outlook", Form: sidecar.CalendarLinkFormMicrosoft,
		Calendar: "calendar-one"}, true)
	if err != nil || len(saver.saves) != 1 {
		t.Fatalf("the save: %+v %v", result, err)
	}
	saved := saver.saves[0]
	if saved.Connection == nil || *saved.Connection != repoId || saved.Calendar == nil || saved.Calendar.Id != "calendar-one" ||
		saved.Calendar.Name != "Calendar" || !saved.Writable || len(saved.Secret) != 0 || saved.Form != sidecar.CalendarLinkFormMicrosoft {
		t.Fatalf("what was saved: %+v", saved)
	}
	taken := len(calls.api.taken())
	if _, err := saves.Check(ctx, &sidecar.CalendarLinkCheckArgs{Label: "outlook", Form: sidecar.CalendarLinkFormMicrosoft,
		Connection: "nobody"}); !errors.Is(err, sidecar.ErrCalendarLinkNoConnection) || sidecar.CalendarLinkRefusalCode(err) != sidecar.DaemonCalendarCodeNoConnection {
		t.Fatalf("an unknown connection: %v", err)
	}
	if _, err := saves.Check(ctx, &sidecar.CalendarLinkCheckArgs{Label: "outlook", Form: sidecar.CalendarLinkFormMicrosoft,
		Secret: []byte("a-secret-canary")}); !errors.Is(err, sidecar.ErrCalendarLinkInvalid) {
		t.Fatalf("a secret on an OAuth link: %v", err)
	}
	if len(calls.api.taken()) != taken {
		t.Fatal("a refused check sent a request")
	}
}

// One saved OAuth link, opened as the store opens one: a link of a connection holds no secret.
type testCalendarOauthLinks struct {
	entry *sidecar.CalendarLinkEntry
}

func (self *testCalendarOauthLinks) List(context.Context) ([]*sidecar.CalendarLinkEntry, error) {
	return []*sidecar.CalendarLinkEntry{self.entry}, nil
}

func (self *testCalendarOauthLinks) Open(ctx context.Context, repoId sidecar.Id) (*sidecar.CalendarLinkOpened, error) {
	return sidecar.NewCalendarLinkOpenedForTest(repoId, self.entry.Link, nil), nil
}

// A Google calendar's calendar_list (§25.13's Models row): the run is marked limited_use before Google sees a request;
// a caller that can mark no run is refused the calendar, nothing sent.
func TestCalendarGoogleReadMarksLimitedUse(t *testing.T) {
	calls := newTestServiceCalls(t, nil)
	google := calls.connectGoogle(calls.desktop, "personal").Entry.RepoId
	calls.api.answer(http.StatusOK, "application/json", `{"items":[{"id":"lunch1","etag":"\"1\"","status":"confirmed",`+
		`"summary":"Lunch","start":{"dateTime":"2026-12-15T12:00:00Z"},"end":{"dateTime":"2026-12-15T13:00:00Z"},"iCalUID":"lunch@google.example"}]}`)
	connections := sidecar.NewCalendarOauthConnections(
		func() (*sidecar.ConnectionClient, error) { return calls.desktop.Client, nil },
		func() (*sidecar.ConnectionStore, error) { return calls.desktop.Store, nil },
	)
	policy := func(context.Context) (*sidecar.ComputeRoutePolicy, error) {
		return &sidecar.ComputeRoutePolicy{Enabled: true}, nil
	}
	transport, err := sidecar.NewCalendarTransport(&sidecar.CalendarTransportArgs{
		Egress: func() (*sidecar.ServiceEgress, error) {
			return nil, errors.New("the calendar's own egress is not used")
		},
		Policy:      policy,
		Connections: func() (sidecar.CalendarOauthConnections, error) { return connections, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	links := &testCalendarOauthLinks{entry: &sidecar.CalendarLinkEntry{RepoId: sidecar.NewId(), Link: &sidecar.CalendarLink{
		Format: 1, Label: "personal", Form: sidecar.CalendarLinkFormGoogle, Connection: &google,
		Calendar: &sidecar.CalendarLinkCalendar{Id: "primary", Name: "Personal", Account: "person@calendar.example"}}}}
	tools, err := sidecar.NewCalendarTools(&sidecar.CalendarToolsArgs{
		Links:     func() (sidecar.CalendarToolLinks, error) { return links, nil },
		Transport: func() (*sidecar.CalendarTransport, error) { return transport, nil },
		Policy:    policy,
	})
	if err != nil {
		t.Fatal(err)
	}
	marks, requestsAtMark := 0, -1
	env := &sidecar.CalendarToolEnv{AgentId: sidecar.NewId(), RunId: sidecar.NewId(),
		Taint:      func(ctx context.Context) error { return nil },
		Disclosure: func(ctx context.Context, id string) error { return nil },
		MarkRead: func(ctx context.Context) error {
			marks += 1
			requestsAtMark = len(calls.api.taken())
			return nil
		},
	}
	args := []byte(`{"start":"2026-12-15T00:00:00Z","end":"2026-12-16T00:00:00Z"}`)
	result, err := tools.List(testConnectContext(t), env, args)
	if err != nil || !strings.Contains(result.Text, "Lunch") {
		t.Fatalf("the listing: %+v %v", result, err)
	}
	if marks != 1 || requestsAtMark != 0 || len(calls.api.taken()) != 1 {
		t.Fatalf("marked %d times, at %d requests, of %d", marks, requestsAtMark, len(calls.api.taken()))
	}
	env.MarkRead = nil
	result, err = tools.List(testConnectContext(t), env, args)
	if err != nil || strings.Contains(result.Text, "Lunch") || !strings.Contains(result.Text, string(sidecar.CalendarCodeUnreachable)) ||
		len(calls.api.taken()) != 1 {
		t.Fatalf("a listing that marks no run: %+v %v, %d requests", result, err, len(calls.api.taken()))
	}

	// the person's own listing marks the runs above its caller first; with nothing to mark them by, none is read
	request := &sidecar.CalendarListRequest{Start: "2026-12-15T00:00:00Z", End: "2026-12-16T00:00:00Z"}
	marked := 0
	listing, err := tools.PersonList(testConnectContext(t), &sidecar.CalendarPersonListArgs{Request: request,
		Taint:      func(ctx context.Context) error { return nil },
		Disclosure: func(ctx context.Context, id string) error { return nil },
		MarkRead: func(ctx context.Context) error {
			marked += 1
			return nil
		}})
	if err != nil || marked != 1 || len(listing.Events) != 1 || len(calls.api.taken()) != 2 {
		t.Fatalf("the person's listing: %+v %v, marked %d", listing, err, marked)
	}
	listing, err = tools.PersonList(testConnectContext(t), &sidecar.CalendarPersonListArgs{Request: request,
		Taint:      func(ctx context.Context) error { return nil },
		Disclosure: func(ctx context.Context, id string) error { return nil }})
	if err != nil || len(listing.Events) != 0 || listing.Calendars[0].Error != sidecar.CalendarCodeUnreachable || len(calls.api.taken()) != 2 {
		t.Fatalf("a person's listing that marks nothing: %+v %v", listing, err)
	}
}

// A connection's issuer and subject, which a link's target binds, are read only from the member's own connection: the
// work connection's answers them and its account's name; a repo the member does not own as a connection answers
// link_rejected.
func TestCalendarOauthAccountIsTheMembersOwn(t *testing.T) {
	calls, repoId, connections, _ := testCalendarOauthWorld(t)
	ctx := testConnectContext(t)
	account, name, err := connections.Account(ctx, repoId)
	connection := calls.testConnect.world.Connection(repoId)
	if err != nil || account.Subject == "" || account.Subject != connection.Subject || account.Issuer != connection.Issuer.Iss ||
		name != connection.Account.Name {
		t.Fatalf("the work connection's account: %+v %q %v", account, name, err)
	}
	if _, _, err := connections.Account(ctx, sidecar.NewId()); sidecar.CalendarErrorCodeOf(err) != sidecar.CalendarCodeLinkRejected {
		t.Fatalf("a repo the member does not own: %v", err)
	}
}

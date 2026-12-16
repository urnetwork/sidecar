//go:build !ios_extension && !sidecar_http

// The calendar's OAuth forms on connections (DESIGN-COMPUTE §25.13, §23.6, §23.7; R-CONN-11, D-CONN-9; MAILCAL-M13-12):
// how a google or microsoft link's call reaches its provider. Such a link names a connection by its repo id and keeps
// the provider's calendar id; it holds no secret, the tokens being the connection's (§25.13's first row).
//
//	open     calendarToolOpen opens an OAuth link here (CalendarTransport.openOauth) in place of the calendar's own
//	         egress: CalendarOauthConnections.Open takes the connection's token for the call (ConnectionClient.Token)
//	         and a session on the connection's one exit under connect.egress, or direct with the connection, never
//	         calendar.egress, to its definition's default API host (§25.13's Exit row), and the link's client,
//	         CalendarGoogleClient or CalendarGraphClient, is built over them; the call's close ends the session and
//	         clears the token
//	feature  the connection must carry the calendar feature, whose scopes the link's calls take; one that lost it, or
//	         whose provider is not the link's form, answers link_rejected: the person sets the link again
//	401      a call's 401 drops the token and refreshes it once (ConnectionClient.Unauthorized), the request sent
//	         again with the fresh one; a fresh token refused again rejects the connection, and the call answers
//	         link_rejected, as a refresh answered invalid_grant does (§23.6, §25.7)
//	device   a connection not usable on this device answers as its own tools do (§25.13's On each device row): the
//	         caller's ask, a Harness run's, raises the connect request naming the connection, which a person attached
//	         to the run answers by making it usable here (ConnectionTokenArgs.Ask, §25.7); with none to ask, or no
//	         answer in time, connect_on_device, or account_mismatch for a sign-in here as another account
//
//	save     a link's check (calendar_save.go) finds the connection a link names (Find: the member's active
//	         connection of the service carrying the calendar feature, by its label or the only one) and lists the
//	         account's calendars through it, for the person to pick from; the link keeps the connection's repo id and
//	         the calendar's id, name and zone, and for google the account, never a token
//
//	mark     every call through a connection whose definition's model rule is not any (Google's limited_use) gives the
//	         caller's run the limited_use mark, fsynced, before anything of its provider returns (calendarToolMarked,
//	         MarkServiceRead's rule): a Harness run its own, ur calendar the runs above it (Sidecar.MarkAncestorRuns);
//	         a caller that cannot mark a run, MCP's tools for now, is refused such a calendar
//
// A link's check finds an existing connection only: making one is CONN's flow, from the app by the sdk's
// SidecarCalendar.Connect and on a desktop by ur connect, which ur calendar link set names when none carries the
// feature. Safe for concurrent use: each call opens its own.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"slices"
)

// The API paths under a definition's default API host: identifiers of the providers' APIs.
const (
	calendarGoogleApiPath = "/calendar/v3"
	calendarGraphApiPath  = "/v1.0"
	// The connection feature a calendar link's calls take (§25.13's Scopes row).
	calendarConnectionFeature = "calendar"
)

// A connection that no longer carries the calendar feature, or is of another provider than the link's form.
var errCalendarOauthFeature = errors.New("calendar: the link's connection does not carry the calendar feature")

// What an OAuth link's call is opened through: the connection's token and its exit.
type CalendarOauthConnections interface {
	// One call of link's connection: a doer through its exit with its token, and the API host its definition names.
	// Refused where the connection cannot be used here, ask raising the connect request first where it is not nil
	// (ConnectionTokenArgs.Ask); the answer's Close ends it.
	Open(ctx context.Context, link *CalendarLink, ask func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error)) (*CalendarOauthCall, error)
	// The member's active connection of form's service carrying the calendar feature that label names, or with label
	// empty the only one: ErrCalendarLinkNoConnection where none, or more than one, does.
	Find(ctx context.Context, form CalendarLinkForm, label string) (*CalendarOauthConnection, error)
	// The issuer and subject of the connection repoId names, which a link's target binds (§23.6), and its account's
	// name, as the member's record holds them; no token is read.
	Account(ctx context.Context, repoId Id) (*CalendarConnectionAccount, string, error)
}

// A connection a link may name.
type CalendarOauthConnection struct {
	RepoId Id
	Label  string
	// The account's name, an email or a user principal name.
	Account string
}

// No connection, or more than one, that a link of the form could name (see Find).
var ErrCalendarLinkNoConnection = errors.New("calendar: no single connection of that service carries the calendar feature: connect it, or name it with --connection")

// One open call of a connection.
type CalendarOauthCall struct {
	Doer CalendarOauthDoer
	// The definition's default API host.
	Host string
	// The connection's definition as the token was minted under, whose model rule a read is held to.
	Definition *ServiceDefinition
	// The connection's issuer and subject, which a link's target binds.
	Account *CalendarConnectionAccount
	close   func()
}

// Ends the call's session and clears its token.
func (self *CalendarOauthCall) Close() {
	if self.close != nil {
		self.close()
	}
}

// The connections of a ConnectionClient and its store (see the file header).
type calendarClientConnections struct {
	client func() (*ConnectionClient, error)
	store  func() (*ConnectionStore, error)
}

// Calls through client's connections, each opened at use.
func NewCalendarOauthConnections(client func() (*ConnectionClient, error), store func() (*ConnectionStore, error)) CalendarOauthConnections {
	return &calendarClientConnections{client: client, store: store}
}

// A connection's refusal as the calendar's code: a rejected one link_rejected, one not usable here connect_on_device or
// account_mismatch; the rest as they stand.
func calendarOauthRefusal(err error) error {
	code := ServiceErrorCodeOf(err)
	switch code {
	case ServiceCodeConnectionRejected:
		return calendarRefusal(CalendarCodeLinkRejected, err)
	case ServiceCodeConnectOnDevice, ServiceCodeAccountMismatch:
		return calendarRefusal(calendarServiceCode(code), err)
	}
	return err
}

// Whether connection carries the calendar feature, on.
func calendarConnectionCarries(connection *Connection) bool {
	return connection != nil && slices.ContainsFunc(connection.Features, func(feature *ConnectionFeature) bool {
		return feature != nil && feature.Name == calendarConnectionFeature && feature.On
	})
}

// See CalendarOauthConnections.
func (self *calendarClientConnections) Find(ctx context.Context, form CalendarLinkForm, label string) (*CalendarOauthConnection, error) {
	store, err := self.store()
	if err != nil {
		return nil, calendarRefusal(CalendarCodeUnreachable, err)
	}
	entries, err := store.List(ctx)
	if err != nil {
		return nil, err
	}
	found := []*CalendarOauthConnection{}
	for _, entry := range entries {
		connection := entry.Connection
		if connection == nil || connection.State != ConnectionStateActive || connection.Service == nil ||
			connection.Service.Id != string(form) || !calendarConnectionCarries(connection) || (label != "" && connection.Label != label) {
			continue
		}
		candidate := &CalendarOauthConnection{RepoId: entry.RepoId, Label: connection.Label}
		if connection.Account != nil {
			candidate.Account = connection.Account.Name
		}
		found = append(found, candidate)
	}
	if len(found) != 1 {
		return nil, ErrCalendarLinkNoConnection
	}
	return found[0], nil
}

// See CalendarOauthConnections.
func (self *calendarClientConnections) Account(ctx context.Context, repoId Id) (*CalendarConnectionAccount, string, error) {
	store, err := self.store()
	if err != nil {
		return nil, "", calendarRefusal(CalendarCodeUnreachable, err)
	}
	// the member's own secret repo, on a consented device, as a token's read holds it (ConnectionClient.Token)
	_, memberId, err := store.member(false)
	if err != nil {
		return nil, "", calendarRefusal(CalendarCodeLinkRejected, err)
	}
	if err := store.ownRepo(repoId, memberId); err != nil {
		return nil, "", calendarRefusal(CalendarCodeLinkRejected, err)
	}
	entry, err := store.Read(ctx, repoId)
	if err != nil {
		return nil, "", calendarOauthRefusal(err)
	}
	connection := entry.Connection
	if connection == nil || connection.Issuer == nil || connection.Issuer.Iss == "" || connection.Subject == "" {
		return nil, "", calendarRefusal(CalendarCodeLinkRejected, errCalendarOauthFeature)
	}
	name := ""
	if connection.Account != nil {
		name = connection.Account.Name
	}
	return &CalendarConnectionAccount{Issuer: connection.Issuer.Iss, Subject: connection.Subject}, name, nil
}

// See CalendarOauthConnections.
func (self *calendarClientConnections) Open(ctx context.Context, link *CalendarLink, ask func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error)) (*CalendarOauthCall, error) {
	if link == nil || !link.Form.Oauth() || link.Connection == nil {
		return nil, calendarRefusal(CalendarCodeNoLink, nil)
	}
	client, err := self.client()
	if err != nil {
		return nil, calendarRefusal(CalendarCodeUnreachable, err)
	}
	store, err := self.store()
	if err != nil {
		return nil, calendarRefusal(CalendarCodeUnreachable, err)
	}
	access, err := client.Token(ctx, &ConnectionTokenArgs{RepoId: *link.Connection, Ask: ask})
	if err != nil {
		return nil, calendarOauthRefusal(err)
	}
	if !calendarConnectionCarries(access.Connection) || access.Definition == nil || access.Definition.Id != string(link.Form) || access.Definition.ApiHosts == nil ||
		access.Definition.ApiHosts.Default == "" {
		access.Clear()
		return nil, calendarRefusal(CalendarCodeLinkRejected, errCalendarOauthFeature)
	}
	host := access.Definition.ApiHosts.Default
	session, err := client.Session(store, &ConnectionEntry{RepoId: access.RepoId, Connection: access.Connection}, access.Definition, []string{host})
	if err != nil {
		access.Clear()
		return nil, calendarOauthRefusal(err)
	}
	doer := &calendarConnectionDoer{client: client, session: session, access: access}
	account := &CalendarConnectionAccount{Subject: access.Connection.Subject}
	if access.Connection.Issuer != nil {
		account.Issuer = access.Connection.Issuer.Iss
	}
	return &CalendarOauthCall{Doer: doer, Host: host, Definition: access.Definition, Account: account, close: func() {
		session.Close()
		doer.clear()
	}}, nil
}

// A call's requests through its connection's session, with its token, refreshed once on a 401 (see the file header).
// Not safe for concurrent use: one call's requests go one at a time.
type calendarConnectionDoer struct {
	client  *ConnectionClient
	session *ServiceEgressSession
	access  *ConnectionAccess
}

// Clears the token held.
func (self *calendarConnectionDoer) clear() {
	if self.access != nil {
		self.access.Clear()
	}
}

// Sends request with the token held.
func (self *calendarConnectionDoer) send(request *http.Request) (*http.Response, error) {
	request.Header.Set("Authorization", connectBearerPrefix+string(self.access.AccessToken()))
	request.Header.Set("User-Agent", connectUserAgent())
	return self.session.Do(request)
}

// See CalendarOauthDoer.
func (self *calendarConnectionDoer) Do(request *http.Request) (*http.Response, error) {
	response, err := self.send(request)
	if err != nil || response.StatusCode != http.StatusUnauthorized {
		return response, err
	}
	response.Body.Close()
	// a 401 applied nothing (RFC 9110 section 15.5.2): the token is dropped and refreshed once, the request sent again
	again, err := self.client.Unauthorized(request.Context(), self.access)
	if err != nil {
		return nil, calendarOauthRefusal(err)
	}
	self.access.Clear()
	self.access = again
	retry := request.Clone(request.Context())
	if request.GetBody != nil {
		body, err := request.GetBody()
		if err != nil {
			return nil, calendarRefusal(CalendarCodeUnreachable, err)
		}
		retry.Body = body
	}
	response, err = self.send(retry)
	if err != nil || response.StatusCode != http.StatusUnauthorized {
		return response, err
	}
	response.Body.Close()
	// a fresh token refused: the grant is broken, and the connection is rejected
	third, err := self.client.Unauthorized(request.Context(), self.access)
	if err != nil {
		return nil, calendarOauthRefusal(err)
	}
	// a client that refreshed again rather than rejecting: its token is not used, and is cleared
	third.Clear()
	return nil, calendarRefusal(CalendarCodeLinkRejected, errCalendarHttpRefused)
}

// An OAuth form's call opened through its connection: its client, its close, the connection's definition whose model
// rule a read is held to (calendarToolMarked), the issuer and subject a target binds, and the API host it reaches.
type calendarOauthOpened struct {
	client     CalendarClient
	release    func()
	definition *ServiceDefinition
	account    *CalendarConnectionAccount
	host       string
}

// opened's OAuth form through connections (see the file header), ask raising the connect request where the connection
// is not usable here.
func (self *CalendarTransport) openOauth(ctx context.Context, opened *CalendarLinkOpened, ask func(ctx context.Context, request *HarnessUiRequest) (*HarnessUiResponse, error)) (*calendarOauthOpened, error) {
	if self.connections == nil {
		return nil, calendarRefusal(CalendarCodeUnreachable, errCalendarFormUnbuilt)
	}
	connections, err := self.connections()
	if err != nil {
		return nil, calendarRefusal(CalendarCodeUnreachable, err)
	}
	call, err := connections.Open(ctx, opened.Link, ask)
	if err != nil {
		return nil, err
	}
	if call.Definition == nil || call.Account == nil {
		call.Close()
		return nil, calendarRefusal(CalendarCodeLinkRejected, errCalendarOauthFeature)
	}
	var client CalendarClient
	switch opened.Link.Form {
	case CalendarLinkFormGoogle:
		client, err = NewCalendarGoogleClient(&CalendarGoogleClientArgs{Base: "https://" + call.Host + calendarGoogleApiPath, Doer: call.Doer,
			Link: opened.Link, Settings: self.settings, Clock: self.clock})
	case CalendarLinkFormMicrosoft:
		client, err = NewCalendarGraphClient(&CalendarGraphClientArgs{Base: "https://" + call.Host + calendarGraphApiPath, Doer: call.Doer,
			Link: opened.Link, Settings: self.settings})
	default:
		err = calendarRefusal(CalendarCodeNoLink, nil)
	}
	if err != nil {
		call.Close()
		return nil, err
	}
	return &calendarOauthOpened{client: client, release: call.Close, definition: call.Definition, account: call.Account, host: call.Host}, nil
}

// The issuer and subject of an OAuth link's connection, which its target binds, and the account's name; no token is
// read (CalendarOauthConnections.Account).
func (self *CalendarTransport) oauthAccount(ctx context.Context, link *CalendarLink) (*CalendarConnectionAccount, string, error) {
	if self.connections == nil {
		return nil, "", calendarRefusal(CalendarCodeUnreachable, errCalendarFormUnbuilt)
	}
	if link == nil || link.Connection == nil {
		return nil, "", calendarRefusal(CalendarCodeNoLink, nil)
	}
	connections, err := self.connections()
	if err != nil {
		return nil, "", calendarRefusal(CalendarCodeUnreachable, err)
	}
	return connections.Account(ctx, *link.Connection)
}

// A link's target (CalendarLinkTarget): an OAuth form's with its connection's issuer and subject, read through
// transport; every other form's on its own.
func calendarLinkTargetOf(ctx context.Context, transport *CalendarTransport, link *CalendarLink) ([]byte, error) {
	if link == nil || !link.Form.Oauth() {
		return CalendarLinkTarget(link, nil)
	}
	account, _, err := transport.oauthAccount(ctx, link)
	if err != nil {
		return nil, err
	}
	return CalendarLinkTarget(link, account)
}

// The calendars of the account a connection names, listed through it for a link's save; refused as an open is.
func (self *CalendarTransport) oauthCalendars(ctx context.Context, form CalendarLinkForm, connection *CalendarOauthConnection) ([]*CalendarOauthCalendar, string, error) {
	if self.connections == nil {
		return nil, "", calendarRefusal(CalendarCodeUnreachable, errCalendarFormUnbuilt)
	}
	connections, err := self.connections()
	if err != nil {
		return nil, "", calendarRefusal(CalendarCodeUnreachable, err)
	}
	repoId := connection.RepoId
	// a link as the save would make it, its calendar not chosen yet: the opening reads the connection and its host
	probe := &CalendarLink{Form: form, Connection: &repoId, Calendar: &CalendarLinkCalendar{Id: "-", Account: connection.Account}}
	// the person's own save, in no run: a connection not usable here answers connect_on_device, which names the fix
	call, err := connections.Open(ctx, probe, nil)
	if err != nil {
		return nil, "", err
	}
	defer call.Close()
	switch form {
	case CalendarLinkFormGoogle:
		client, err := NewCalendarGoogleClient(&CalendarGoogleClientArgs{Base: "https://" + call.Host + calendarGoogleApiPath, Doer: call.Doer,
			Link: probe, Settings: self.settings, Clock: self.clock})
		if err != nil {
			return nil, "", err
		}
		calendars, err := client.Calendars(ctx)
		return calendars, call.Host, err
	case CalendarLinkFormMicrosoft:
		client, err := NewCalendarGraphClient(&CalendarGraphClientArgs{Base: "https://" + call.Host + calendarGraphApiPath, Doer: call.Doer,
			Link: probe, Settings: self.settings})
		if err != nil {
			return nil, "", err
		}
		calendars, err := client.Calendars(ctx)
		return calendars, call.Host, err
	}
	return nil, "", calendarRefusal(CalendarCodeNoLink, nil)
}

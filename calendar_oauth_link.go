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
//	device   a connection not usable on this device answers what its tools answer: connect_on_device (the run's
//	         connect request, which asks the person, is the tools' to raise and is not wired here yet)
//
// Not built yet (MAILCAL-M13-12's other parts): saving an OAuth link (ur calendar link set --google|--microsoft, the
// sdk's Connect), the limited_use mark a Google calendar's read gives its run, and the recovery rows of §23.9 for
// Google and Graph. Safe for concurrent use: each call opens its own.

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
	// Refused where the connection cannot be used here; the answer's Close ends it.
	Open(ctx context.Context, link *CalendarLink) (*CalendarOauthCall, error)
}

// One open call of a connection.
type CalendarOauthCall struct {
	Doer CalendarOauthDoer
	// The definition's default API host.
	Host  string
	close func()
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

// A connection's refusal as the calendar's code: a rejected one link_rejected; the rest as they stand.
func calendarOauthRefusal(err error) error {
	if ServiceErrorCodeOf(err) == ServiceCodeConnectionRejected {
		return calendarRefusal(CalendarCodeLinkRejected, err)
	}
	return err
}

// See CalendarOauthConnections.
func (self *calendarClientConnections) Open(ctx context.Context, link *CalendarLink) (*CalendarOauthCall, error) {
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
	access, err := client.Token(ctx, &ConnectionTokenArgs{RepoId: *link.Connection})
	if err != nil {
		return nil, calendarOauthRefusal(err)
	}
	carries := access.Connection != nil && slices.ContainsFunc(access.Connection.Features, func(feature *ConnectionFeature) bool {
		return feature != nil && feature.Name == calendarConnectionFeature && feature.On
	})
	if !carries || access.Definition == nil || access.Definition.Id != string(link.Form) || access.Definition.ApiHosts == nil ||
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
	return &CalendarOauthCall{Doer: doer, Host: host, close: func() {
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
	if _, err := self.client.Unauthorized(request.Context(), self.access); err != nil {
		return nil, calendarOauthRefusal(err)
	}
	return nil, calendarRefusal(CalendarCodeLinkRejected, errCalendarHttpRefused)
}

// An OAuth form's client for opened, through connections (see the file header): the client and the call's close.
func (self *CalendarTransport) openOauth(ctx context.Context, opened *CalendarLinkOpened) (CalendarClient, func(), error) {
	if self.connections == nil {
		return nil, nil, calendarRefusal(CalendarCodeUnreachable, errCalendarFormUnbuilt)
	}
	connections, err := self.connections()
	if err != nil {
		return nil, nil, calendarRefusal(CalendarCodeUnreachable, err)
	}
	call, err := connections.Open(ctx, opened.Link)
	if err != nil {
		return nil, nil, err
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
		return nil, nil, err
	}
	return client, call.Close, nil
}

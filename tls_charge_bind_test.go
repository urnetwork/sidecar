//go:build !sidecar_http && !ios_extension

// §13.7's charge binds at the front (owner decisions 812 and 813) with a fake tlsedge client behind each stream's
// CallEdge: one bind per connection, whatever its requests; 421 for a second session on a connection that is bound or
// in doubt, and an uncounted request passing; ask passing unbound on every other answer, once per connection;
// required's top-up page, 503, sign-in again and 401; §6.11's protocol error resetting the stream; the charge claim;
// required's binds tried again only after their interval, backing off, and never for an answer another try cannot
// change; the edge-login request's ur_visitor_pays and prompt, and the declined sign-in's top-up page.

package sidecar

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A grant of a compact JWS's shape, synthetic: the front holds it opaque, and the fake edge never verifies it.
const tlsChargeTestGrant = "eyJhbGciOiJFUzI1NiJ9.eyJqdGkiOiJjaGFyZ2UtdGVzdCJ9.c3ludGhldGljLXNpZ25hdHVyZQ"

// The fixtures' ChargeBindTimeout, which no other timer of the front takes, so a test counts a bind's waits by it.
const tlsChargeTestBindTimeout = 7 * time.Second

// One TLS_CHARGE_BIND the fake edge took.
type tlsChargeTestCall struct {
	messageType protocol.MessageType
	bind        *protocol.TlsChargeBind
	timeout     time.Duration
}

// A tlsedge client as the front's binds reach it through CallEdge: it records each bind, holds it while the test holds
// binds, and answers what the test set, a status, an error or bytes of its own.
type tlsChargeTestEdge struct {
	t *testing.T
	// takes a value for each held bind whose call ended before the test released it
	ended chan struct{}

	stateLock sync.Mutex
	status    protocol.TlsChargeBindStatus
	err       error
	// bytes answered in place of a TlsChargeBindResult; nil for none
	answer []byte
	// while not nil, each bind waits for it to close, or for its call's end
	hold  chan struct{}
	calls []*tlsChargeTestCall
}

// An edge answering status.
func newTlsChargeTestEdge(t *testing.T, status protocol.TlsChargeBindStatus) *tlsChargeTestEdge {
	return &tlsChargeTestEdge{t: t, ended: make(chan struct{}, 16), status: status}
}

// Sets what the next binds answer: status, or err in its place where it is not nil.
func (self *tlsChargeTestEdge) set(status protocol.TlsChargeBindStatus, err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.status = status
	self.err = err
}

// Sets bytes the next binds answer in place of a result.
func (self *tlsChargeTestEdge) setAnswer(answer []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.answer = answer
}

// Holds every bind from now until release is called.
func (self *tlsChargeTestEdge) holdBinds() (release func()) {
	hold := make(chan struct{})
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.hold = hold
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.hold == hold {
			self.hold = nil
		}
		close(hold)
	}
}

// The binds taken so far, in order.
func (self *tlsChargeTestEdge) taken() []*tlsChargeTestCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]*tlsChargeTestCall(nil), self.calls...)
}

// See tlsFrontFixture.edge.
func (self *tlsChargeTestEdge) call(ctx context.Context, messageType protocol.MessageType, body []byte, timeout time.Duration) ([]byte, error) {
	bind := &protocol.TlsChargeBind{}
	if err := proto.Unmarshal(body, bind); err != nil {
		self.t.Errorf("a bind that does not decode: %v", err)
		return nil, err
	}
	hold, status, answerErr, answer := func() (chan struct{}, protocol.TlsChargeBindStatus, error, []byte) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.calls = append(self.calls, &tlsChargeTestCall{messageType: messageType, bind: bind, timeout: timeout})
		return self.hold, self.status, self.err, self.answer
	}()
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			self.ended <- struct{}{}
			return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_CANCELLED}
		case <-time.After(tlsFrontTestGuard):
			self.t.Error("a bind was held and never released")
			return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED}
		}
	}
	if answerErr != nil {
		return nil, answerErr
	}
	if answer != nil {
		return answer, nil
	}
	return proto.Marshal(&protocol.TlsChargeBindResult{Status: status})
}

// The next value of values, failing the test past the guard.
func tlsChargeTestAwait[T any](t *testing.T, values <-chan T) T {
	t.Helper()
	select {
	case value := <-values:
		return value
	case <-time.After(tlsFrontTestGuard):
		t.Fatal("nothing arrived")
		var zero T
		return zero
	}
}

// The routes of every charge fixture: /maybe optional, /open public, every other route required.
var tlsChargeTestRoutes = []AclTlsRoute{{Prefix: "/", Mode: AclTlsRouteModeRequired}, {Prefix: "/maybe", Mode: AclTlsRouteModeOptional},
	{Prefix: "/open", Mode: AclTlsRouteModePublic}}

// A front whose accounts endpoint, with open routes, has its visitors pay as visitorPays, each stream's edge being
// edge's where it is not nil, and none otherwise.
func newTlsChargeTestFixture(t *testing.T, visitorPays protocol.AclVisitorPays, edge *tlsChargeTestEdge) *tlsFrontFixture {
	t.Helper()
	return newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		grant := fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		grant.OpenRoutes = true
		grant.VisitorPays = visitorPays
		fixture.policy.setRules(tlsChargeTestRoutes, nil)
		fixture.settings.ChargeBindTimeout = tlsChargeTestBindTimeout
		if edge != nil {
			fixture.edge = edge.call
		}
	})
}

// An account session holding chargeGrant, "" for none, signed in age before the fixture's clock: its cookie.
func (self *tlsFrontFixture) sealChargeSession(t *testing.T, chargeGrant string, age time.Duration) string {
	t.Helper()
	issueTime := self.clock.Now().Add(-age)
	return self.sealSessionOf(t, &tlsSession{
		kind:        tlsSessionKindAccount,
		userId:      NewId(),
		networkId:   NewId(),
		networkName: "visitor-network",
		audience:    protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS,
		issueTime:   issueTime,
		expireTime:  issueTime.Add(self.settings.SessionLifetime),
		chargeGrant: chargeGrant,
	})
}

// The charge claim of the token the service got for session's request to path, which must pass.
func (self *tlsFrontFixture) serviceCharge(t *testing.T, client *http.Client, path string, session string) any {
	t.Helper()
	return tlsAudienceTestTokenClaims(t, "Bearer "+self.serviceToken(t, client, path, session))["charge"]
}

// The issuer's authorize query a response's redirect names, failing a response that is no redirect there.
func tlsChargeTestAuthorizeQuery(t *testing.T, response *http.Response) url.Values {
	t.Helper()
	location, err := url.Parse(response.Header.Get("Location"))
	if response.StatusCode != http.StatusFound || err != nil || location.Scheme+"://"+location.Host != tlsFrontTestIssuer ||
		location.Path != tlsEdgeLoginAuthorizePath {
		t.Fatalf("no sign-in: %d to %q", response.StatusCode, response.Header.Get("Location"))
	}
	return location.Query()
}

// §13.7's charge binds: a connection's first request counted under a session holding a grant sends one
// TLS_CHARGE_BIND, naming TlsEdgeOpen's connection id and the session's grant, within ChargeBindTimeout, and the
// connection's later requests send none, each passing with charge visitor; another connection binds on its own.
func TestTlsChargeBindOncePerConnection(t *testing.T) {
	for _, visitorPays := range []protocol.AclVisitorPays{protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED} {
		edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
		fixture := newTlsChargeTestFixture(t, visitorPays, edge)
		session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
		client := fixture.httpClient(tlsAlpnHttp11)
		for _, path := range []string{"/a", "/maybe", "/b/c"} {
			if charge := fixture.serviceCharge(t, client, path, session); charge != tlsVisitorTokenChargeVisitor {
				t.Errorf("%v %s: charge %v", visitorPays, path, charge)
			}
		}
		calls, connectionIds := edge.taken(), fixture.openedConnectionIds()
		if len(calls) != 1 || len(connectionIds) != 1 {
			t.Fatalf("%v: %d binds on %d connections", visitorPays, len(calls), len(connectionIds))
		}
		if call := calls[0]; call.messageType != protocol.MessageType_TLS_CHARGE_BIND || !bytes.Equal(call.bind.GetConnectionId(), connectionIds[0]) ||
			call.bind.GetGrant() != tlsChargeTestGrant || call.timeout != tlsChargeTestBindTimeout {
			t.Errorf("%v: the bind %v of %v within %s", visitorPays, call.messageType, call.bind, call.timeout)
		}
		if charge := fixture.serviceCharge(t, fixture.httpClient(tlsAlpnHttp11), "/a", session); charge != tlsVisitorTokenChargeVisitor {
			t.Errorf("%v: another connection's charge %v", visitorPays, charge)
		}
		calls, connectionIds = edge.taken(), fixture.openedConnectionIds()
		if len(calls) != 2 || len(connectionIds) != 2 || !bytes.Equal(calls[1].bind.GetConnectionId(), connectionIds[1]) {
			t.Errorf("%v: %d binds on %d connections after a second connection", visitorPays, len(calls), len(connectionIds))
		}
	}
}

// Every sign-in audience binds alike: members, members-device, accounts and invited, each by its own kind of session.
func TestTlsChargeBindUnderEverySignInAudience(t *testing.T) {
	const invite = "visitor@example.com"
	for _, audience := range []protocol.AclAudience{protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE,
		protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAudience_ACL_AUDIENCE_INVITED} {
		edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
		memberId, deviceSidecarId := NewId(), NewId()
		fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
			grant := fixture.policy.setGrant(audience, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
			grant.VisitorPays = protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED
			fixture.policy.setRules(nil, []string{invite})
			fixture.policy.members[memberId] = true
			fixture.policy.consentedDevices[[2]Id{deviceSidecarId, memberId}] = true
			fixture.edge = edge.call
		})
		issueTime := fixture.clock.Now()
		session := &tlsSession{networkName: "visitor-network", issueTime: issueTime, expireTime: issueTime.Add(fixture.settings.SessionLifetime), chargeGrant: tlsChargeTestGrant}
		switch audience {
		case protocol.AclAudience_ACL_AUDIENCE_MEMBERS:
			session.kind, session.memberId, session.userId, session.networkId = tlsSessionKindMembers, memberId, NewId(), fixture.networkId
		case protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE:
			session.kind, session.memberId, session.userId, session.networkId = tlsSessionKindMembersDevice, memberId, NewId(), fixture.networkId
			session.deviceSidecarId = deviceSidecarId
		default:
			session.kind, session.userId, session.networkId, session.audience = tlsSessionKindAccount, NewId(), NewId(), audience
			if audience == protocol.AclAudience_ACL_AUDIENCE_INVITED {
				session.inviteDigest = tlsInviteListDigest(tlsFrontTestOrigin, []string{invite})
			}
		}
		if charge := fixture.serviceCharge(t, fixture.httpClient(tlsAlpnHttp11), "/a", fixture.sealSessionOf(t, session)); charge != tlsVisitorTokenChargeVisitor {
			t.Errorf("%v: charge %v", audience, charge)
		}
		if calls := edge.taken(); len(calls) != 1 || calls[0].bind.GetGrant() != tlsChargeTestGrant {
			t.Errorf("%v: %d binds", audience, len(calls))
		}
	}
}

// Requests of one session that arrive together on one h2 connection wait on the one bind in flight, which tlsedge
// holds until each of them waits, and then all pass with charge visitor.
func TestTlsChargeBindConcurrentRequestsShareOneBind(t *testing.T) {
	edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
	fixture := newTlsChargeTestFixture(t, protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED, edge)
	session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
	client := fixture.httpClient(tlsAlpnH2)
	// the connection opens on a request that binds nothing: an optional route without a session
	if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/maybe", "", false)); response.StatusCode != http.StatusOK || response.ProtoMajor != 2 {
		t.Fatalf("the first request: %d over HTTP/%d", response.StatusCode, response.ProtoMajor)
	}
	fixture.backend.nextRequest(t)
	release := edge.holdBinds()
	const requestCount = 3
	requests := []*http.Request{}
	for range requestCount {
		requests = append(requests, tlsAudienceTestRequest(t, "/a", session, false))
	}
	statuses := make(chan int, requestCount)
	for _, request := range requests {
		go func() {
			response, err := client.Do(request)
			if err != nil {
				statuses <- 0
				return
			}
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
			statuses <- response.StatusCode
		}()
	}
	// each request waits on the bind, and the bind's call is held at the edge: each of them arms a timer of
	// ChargeBindTimeout
	fixture.clock.waitArmed(t, tlsChargeTestBindTimeout, requestCount+1)
	release()
	for range requestCount {
		if status := tlsChargeTestAwait(t, statuses); status != http.StatusOK {
			t.Errorf("a request answered %d", status)
		}
		claims := tlsAudienceTestTokenClaims(t, fixture.backend.nextRequest(t).header.Get("Authorization"))
		if claims["charge"] != tlsVisitorTokenChargeVisitor {
			t.Errorf("charge %v", claims["charge"])
		}
	}
	if calls := edge.taken(); len(calls) != 1 || len(fixture.openedConnectionIds()) != 1 {
		t.Errorf("%d binds on %d connections", len(calls), len(fixture.openedConnectionIds()))
	}
}

// A connection has one payer: once one session bound it, an uncounted request, an optional route's without a session or
// a public route's, passes on it as its route allows, and the binding session passes charged; a request counted under
// another session answers 421, reaching nothing, and ends the connection, so the browser's next request takes a new one,
// where the other session binds a connection of its own.
func TestTlsChargeBind421ForASecondSession(t *testing.T) {
	edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
	fixture := newTlsChargeTestFixture(t, protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, edge)
	first := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
	second := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
	client := fixture.httpClient(tlsAlpnHttp11)
	if charge := fixture.serviceCharge(t, client, "/a", first); charge != tlsVisitorTokenChargeVisitor {
		t.Fatalf("the binding session's charge %v", charge)
	}
	if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/maybe", "", false)); response.StatusCode != http.StatusOK {
		t.Errorf("an optional route without a session: %d", response.StatusCode)
	}
	if request := fixture.backend.nextRequest(t); request.path != "/maybe" || request.header.Get("Authorization") != "" {
		t.Errorf("the service saw %s with Authorization %q", request.path, request.header.Get("Authorization"))
	}
	if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/open", second, false)); response.StatusCode != http.StatusOK {
		t.Errorf("a public route with the other session's cookie: %d", response.StatusCode)
	}
	if request := fixture.backend.nextRequest(t); request.path != "/open" {
		t.Errorf("the service saw %s", request.path)
	}
	if charge := fixture.serviceCharge(t, client, "/b", first); charge != tlsVisitorTokenChargeVisitor {
		t.Errorf("the binding session's charge afterwards %v", charge)
	}
	if calls, connectionIds := edge.taken(), fixture.openedConnectionIds(); len(calls) != 1 || len(connectionIds) != 1 {
		t.Fatalf("%d binds on %d connections", len(calls), len(connectionIds))
	}
	response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/misdirected", second, false))
	if response.StatusCode != http.StatusMisdirectedRequest || !response.Close {
		t.Errorf("another session on the bound connection: %d, closing %t", response.StatusCode, response.Close)
	}
	if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/next", second, false)); response.StatusCode != http.StatusOK {
		t.Fatalf("the other session on the next connection: %d", response.StatusCode)
	}
	// the 421 reached nothing: the service's next request is the one after it
	request := fixture.backend.nextRequest(t)
	if claims := tlsAudienceTestTokenClaims(t, request.header.Get("Authorization")); request.path != "/next" || claims["charge"] != tlsVisitorTokenChargeVisitor {
		t.Errorf("the service saw %s, charge %v", request.path, claims["charge"])
	}
	calls, connectionIds := edge.taken(), fixture.openedConnectionIds()
	if len(calls) != 2 || len(connectionIds) != 2 || !bytes.Equal(calls[1].bind.GetConnectionId(), connectionIds[1]) {
		t.Errorf("%d binds on %d connections", len(calls), len(connectionIds))
	}
}

// Under ask any answer but BOUND, and none, passes the request unbound with charge none, the site paying: each of
// tlsedge's refusals, an Error, a stream no edge opened, a timeout; and a session with no grant sends no bind at all.
func TestTlsChargeBindAskPassesUnbound(t *testing.T) {
	ask := protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK
	for _, c := range []struct {
		name   string
		status protocol.TlsChargeBindStatus
		err    error
		noEdge bool
	}{
		{name: "bad grant", status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BAD_GRANT},
		{name: "another endpoint's", status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OTHER_ENDPOINT},
		{name: "outside the prefix", status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OUTSIDE_PREFIX},
		{name: "revoked", status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_REVOKED},
		{name: "balance empty", status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BALANCE_EMPTY},
		{name: "an Error", err: &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}},
		{name: "no edge", noEdge: true},
	} {
		edge := newTlsChargeTestEdge(t, c.status)
		edge.set(c.status, c.err)
		if c.noEdge {
			edge = nil
		}
		fixture := newTlsChargeTestFixture(t, ask, edge)
		session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
		if charge := fixture.serviceCharge(t, fixture.httpClient(tlsAlpnHttp11), "/a", session); charge != tlsVisitorTokenChargeNone {
			t.Errorf("%s: charge %v", c.name, charge)
		}
	}

	// a bind tlsedge does not answer within ChargeBindTimeout
	edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
	fixture := newTlsChargeTestFixture(t, ask, edge)
	session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
	release := edge.holdBinds()
	defer release()
	request := tlsAudienceTestRequest(t, "/a", session, false)
	client := fixture.httpClient(tlsAlpnHttp11)
	statuses := make(chan int, 1)
	go func() {
		response, err := client.Do(request)
		if err != nil {
			statuses <- 0
			return
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		statuses <- response.StatusCode
	}()
	fixture.clock.waitArmed(t, tlsChargeTestBindTimeout, 2)
	fixture.clock.advance(tlsChargeTestBindTimeout)
	if status := tlsChargeTestAwait(t, statuses); status != http.StatusOK {
		t.Fatalf("a bind with no answer: %d", status)
	}
	if claims := tlsAudienceTestTokenClaims(t, fixture.backend.nextRequest(t).header.Get("Authorization")); claims["charge"] != tlsVisitorTokenChargeNone {
		t.Errorf("a bind with no answer: charge %v", claims["charge"])
	}

	// no grant: the site pays, and nothing goes to tlsedge
	noGrant := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
	fixture = newTlsChargeTestFixture(t, ask, noGrant)
	if charge := fixture.serviceCharge(t, fixture.httpClient(tlsAlpnHttp11), "/a", fixture.sealChargeSession(t, "", time.Hour)); charge != tlsVisitorTokenChargeNone {
		t.Errorf("no grant: charge %v", charge)
	}
	if calls := noGrant.taken(); len(calls) != 0 {
		t.Errorf("no grant sent %d binds", len(calls))
	}
}

// Visitors who do not pay: an endpoint whose visitors_pay is off binds nothing, though the session holds a grant, and
// the site pays as before owner decision 812.
func TestTlsChargeBindOffBindsNothing(t *testing.T) {
	for _, visitorPays := range []protocol.AclVisitorPays{protocol.AclVisitorPays_ACL_VISITOR_PAYS_UNSPECIFIED, protocol.AclVisitorPays_ACL_VISITOR_PAYS_OFF} {
		edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
		fixture := newTlsChargeTestFixture(t, visitorPays, edge)
		session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
		if charge := fixture.serviceCharge(t, fixture.httpClient(tlsAlpnHttp11), "/a", session); charge != tlsVisitorTokenChargeNone {
			t.Errorf("%v: charge %v", visitorPays, charge)
		}
		if calls := edge.taken(); len(calls) != 0 {
			t.Errorf("%v: %d binds", visitorPays, len(calls))
		}
	}
}

// Under required BALANCE_EMPTY answers the top-up page in place, 402, linking to ur.io's top-up and back to where the
// visitor was going, and reaches nothing; /.well-known/ur/top-up serves the page on every route, with or without a
// session, GET and HEAD alone.
func TestTlsChargeBindRequiredTopUpPage(t *testing.T) {
	edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BALANCE_EMPTY)
	fixture := newTlsChargeTestFixture(t, protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED, edge)
	session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
	client := fixture.httpClient(tlsAlpnHttp11)
	request := tlsFrontTestNavigation(t, http.MethodGet, "/page?x=1")
	request.AddCookie(&http.Cookie{Name: tlsSessionCookieName, Value: session})
	response, body := tlsFrontTestDo(t, client, request)
	if response.StatusCode != http.StatusPaymentRequired || !strings.HasPrefix(response.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("balance empty: %d, %q", response.StatusCode, response.Header.Get("Content-Type"))
	}
	if !strings.Contains(body, `href="`+tlsTopUpLinkUrl+`"`) || !strings.Contains(body, `href="/page?x=1"`) {
		t.Errorf("the page %q", body)
	}
	if response.Header.Get("Referrer-Policy") != "no-referrer" || !strings.Contains(response.Header.Get("Content-Security-Policy"), "default-src 'none'") ||
		response.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("the page's headers %v", response.Header)
	}
	if strings.Contains(body, tlsFrontTestServerName) {
		t.Error("the page names the host")
	}
	// an API call takes the same answer
	if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/api", session, false)); response.StatusCode != http.StatusPaymentRequired {
		t.Errorf("balance empty on a fetch: %d", response.StatusCode)
	}
	if dials, _ := fixture.backend.counts(); dials != 0 {
		t.Errorf("%d dials", dials)
	}

	for _, c := range []struct {
		method  string
		session string
		status  int
	}{
		{method: http.MethodGet, session: session, status: http.StatusOK},
		{method: http.MethodGet, status: http.StatusOK},
		{method: http.MethodHead, status: http.StatusOK},
		{method: http.MethodPost, status: http.StatusMethodNotAllowed},
	} {
		request := tlsFrontTestNavigation(t, c.method, tlsTopUpPath)
		if c.session != "" {
			request.AddCookie(&http.Cookie{Name: tlsSessionCookieName, Value: c.session})
		}
		response, body := tlsFrontTestDo(t, client, request)
		if response.StatusCode != c.status {
			t.Errorf("%s %s with a session %t: %d", c.method, tlsTopUpPath, c.session != "", response.StatusCode)
		}
		if c.method == http.MethodGet && (!strings.Contains(body, `href="`+tlsTopUpLinkUrl+`"`) || !strings.Contains(body, `href="/"`)) {
			t.Errorf("%s %s: the page %q", c.method, tlsTopUpPath, body)
		}
	}
	if dials, _ := fixture.backend.counts(); dials != 0 {
		t.Errorf("%d dials", dials)
	}
}

// /.well-known/ur/top-up serves on every audience, whatever the endpoint's visitors pay, and reaches nothing.
func TestTlsChargeBindTopUpPageOnEveryAudience(t *testing.T) {
	for _, audience := range []protocol.AclAudience{protocol.AclAudience_ACL_AUDIENCE_MEMBERS, protocol.AclAudience_ACL_AUDIENCE_MEMBERS_DEVICE,
		protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAudience_ACL_AUDIENCE_INVITED, protocol.AclAudience_ACL_AUDIENCE_LINK,
		protocol.AclAudience_ACL_AUDIENCE_PUBLIC} {
		fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
			fixture.policy.setGrant(audience, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		})
		response, body := tlsFrontTestDo(t, fixture.httpClient(tlsAlpnHttp11), tlsFrontTestNavigation(t, http.MethodGet, tlsTopUpPath))
		if response.StatusCode != http.StatusOK || !strings.Contains(body, `href="`+tlsTopUpLinkUrl+`"`) {
			t.Errorf("%v: %d, %q", audience, response.StatusCode, body)
		}
		if dials, _ := fixture.backend.counts(); dials != 0 {
			t.Errorf("%v: %d dials", audience, dials)
		}
	}
}

// Under required a bind with no answer, an Error, a stream no edge opened, or a timeout on the clock, answers 503 with
// Retry-After, ChargeBindRetryInterval in seconds, and reaches nothing.
func TestTlsChargeBindRequiredAnswers503(t *testing.T) {
	required := protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED
	check := func(name string, response *http.Response, fixture *tlsFrontFixture) {
		t.Helper()
		if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Retry-After") != "5" {
			t.Errorf("%s: %d, Retry-After %q", name, response.StatusCode, response.Header.Get("Retry-After"))
		}
		if dials, _ := fixture.backend.counts(); dials != 0 {
			t.Errorf("%s: %d dials", name, dials)
		}
	}
	for _, c := range []struct {
		name   string
		err    error
		noEdge bool
	}{
		{name: "an Error", err: &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}},
		{name: "a deadline", err: &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED}},
		{name: "no edge", noEdge: true},
	} {
		edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
		edge.set(protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND, c.err)
		if c.noEdge {
			edge = nil
		}
		fixture := newTlsChargeTestFixture(t, required, edge)
		session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
		request := tlsFrontTestNavigation(t, http.MethodGet, "/page")
		request.AddCookie(&http.Cookie{Name: tlsSessionCookieName, Value: session})
		response, _ := tlsFrontTestDo(t, fixture.httpClient(tlsAlpnHttp11), request)
		check(c.name, response, fixture)
	}

	// tlsedge holds the bind past ChargeBindTimeout
	edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
	fixture := newTlsChargeTestFixture(t, required, edge)
	release := edge.holdBinds()
	defer release()
	request := tlsAudienceTestRequest(t, "/a", fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour), false)
	client := fixture.httpClient(tlsAlpnHttp11)
	responses := make(chan *http.Response, 1)
	go func() {
		response, err := client.Do(request)
		if err != nil {
			responses <- &http.Response{}
			return
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		responses <- response
	}()
	fixture.clock.waitArmed(t, tlsChargeTestBindTimeout, 2)
	fixture.clock.advance(tlsChargeTestBindTimeout)
	check("a timeout", tlsChargeTestAwait(t, responses), fixture)
}

// Under required a visitor whose session cannot bind is signed in again: one with no grant, or whose grant tlsedge
// refused, is sent to the issuer asking for accept_charge again (prompt=consent), and one outside its grant's prefix
// without a prompt, which renews the grant; a request that is no navigation answers 401; a session younger than
// ChargeSignInMinInterval answers 503, naming when it is old enough, or the top-up page where it holds no grant, so no
// sign-in loops. Under ask the prefix's renewal is a navigation's alone, of a session ChargeRenewMinInterval old.
func TestTlsChargeBindRequiredSignsInAgain(t *testing.T) {
	required, ask := protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED, protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK
	for _, c := range []struct {
		name        string
		visitorPays protocol.AclVisitorPays
		grant       string
		status      protocol.TlsChargeBindStatus
		// the session's age
		age        time.Duration
		navigation bool
		// the answer, for a sign-in its prompt, and for a 503 its Retry-After
		want       int
		prompt     string
		retryAfter string
	}{
		{name: "no grant", visitorPays: required, age: time.Hour, navigation: true, want: http.StatusFound, prompt: "consent"},
		{name: "no grant, a fetch", visitorPays: required, age: time.Hour, want: http.StatusUnauthorized},
		{name: "no grant, at the least age", visitorPays: required, age: time.Minute, navigation: true, want: http.StatusFound, prompt: "consent"},
		{name: "no grant, below it", visitorPays: required, age: time.Minute - time.Second, navigation: true, want: http.StatusPaymentRequired},
		{name: "no grant, below it, a fetch", visitorPays: required, want: http.StatusPaymentRequired},
		{name: "revoked", visitorPays: required, grant: tlsChargeTestGrant, status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_REVOKED,
			age: time.Hour, navigation: true, want: http.StatusFound, prompt: "consent"},
		{name: "bad grant", visitorPays: required, grant: tlsChargeTestGrant, status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BAD_GRANT,
			age: time.Hour, navigation: true, want: http.StatusFound, prompt: "consent"},
		{name: "another endpoint's", visitorPays: required, grant: tlsChargeTestGrant, status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OTHER_ENDPOINT,
			age: time.Hour, navigation: true, want: http.StatusFound, prompt: "consent"},
		{name: "revoked, a fetch", visitorPays: required, grant: tlsChargeTestGrant, status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_REVOKED,
			age: time.Hour, want: http.StatusUnauthorized},
		{name: "revoked, a young session", visitorPays: required, grant: tlsChargeTestGrant, status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_REVOKED,
			age: 20 * time.Second, navigation: true, want: http.StatusServiceUnavailable, retryAfter: "40"},
		{name: "outside the prefix", visitorPays: required, grant: tlsChargeTestGrant, status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OUTSIDE_PREFIX,
			age: time.Hour, navigation: true, want: http.StatusFound},
		{name: "outside the prefix, a fetch", visitorPays: required, grant: tlsChargeTestGrant,
			status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OUTSIDE_PREFIX, age: time.Hour, want: http.StatusUnauthorized},
		{name: "outside the prefix, a fresh session", visitorPays: required, grant: tlsChargeTestGrant,
			status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OUTSIDE_PREFIX, navigation: true, want: http.StatusServiceUnavailable, retryAfter: "60"},
		{name: "outside the prefix, soon after its sign-in", visitorPays: required, grant: tlsChargeTestGrant,
			status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OUTSIDE_PREFIX, age: 5 * time.Minute, navigation: true, want: http.StatusFound},
		{name: "ask, outside the prefix", visitorPays: ask, grant: tlsChargeTestGrant, status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OUTSIDE_PREFIX,
			age: time.Hour, navigation: true, want: http.StatusFound},
		{name: "ask, outside the prefix, soon after its sign-in", visitorPays: ask, grant: tlsChargeTestGrant,
			status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OUTSIDE_PREFIX, age: 5 * time.Minute, navigation: true, want: http.StatusOK},
		{name: "ask, outside the prefix, a fetch", visitorPays: ask, grant: tlsChargeTestGrant,
			status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OUTSIDE_PREFIX, age: time.Hour, want: http.StatusOK},
	} {
		edge := newTlsChargeTestEdge(t, c.status)
		fixture := newTlsChargeTestFixture(t, c.visitorPays, edge)
		session := fixture.sealChargeSession(t, c.grant, c.age)
		response, _ := tlsFrontTestDo(t, fixture.httpClient(tlsAlpnHttp11), tlsAudienceTestRequest(t, "/page", session, c.navigation))
		if response.StatusCode != c.want {
			t.Errorf("%s: %d", c.name, response.StatusCode)
			continue
		}
		if c.want == http.StatusFound {
			query := tlsChargeTestAuthorizeQuery(t, response)
			if query.Get("prompt") != c.prompt || query.Get(tlsEdgeLoginVisitorPaysParameter) != tlsEdgeLoginVisitorPays(c.visitorPays) {
				t.Errorf("%s: prompt %q, ur_visitor_pays %q", c.name, query.Get("prompt"), query.Get(tlsEdgeLoginVisitorPaysParameter))
			}
		}
		if retryAfter := response.Header.Get("Retry-After"); retryAfter != c.retryAfter {
			t.Errorf("%s: Retry-After %q", c.name, retryAfter)
		}
		if c.want != http.StatusOK {
			if dials, _ := fixture.backend.counts(); dials != 0 {
				t.Errorf("%s: %d dials", c.name, dials)
			}
		}
	}
}

// §6.11's zero row: status 0, a status this version does not know, an answer that does not decode or a response outside
// the protocol is a protocol error, which resets the connection's stream with PROTOCOL before anything reaches the
// service, under ask as under required.
func TestTlsChargeBindProtocolErrorResetsTheStream(t *testing.T) {
	unknown, err := proto.Marshal(&protocol.TlsChargeBindResult{Status: protocol.TlsChargeBindStatus(7)})
	if err != nil {
		t.Fatal(err)
	}
	unspecified, err := proto.Marshal(&protocol.TlsChargeBindResult{})
	if err != nil {
		t.Fatal(err)
	}
	for _, visitorPays := range []protocol.AclVisitorPays{protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED} {
		// no bytes: the call's response broke §6.6's shape
		for name, answer := range map[string][]byte{"status 0": unspecified, "status 7": unknown, "no result": {0xff, 0xff, 0xff}, "no response": nil} {
			edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
			edge.setAnswer(answer)
			if answer == nil {
				edge.set(protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND, ErrSubprotocolResponse)
			}
			fixture := newTlsChargeTestFixture(t, visitorPays, edge)
			session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
			conn := tls.Client(fixture.openStream(nil), tlsFrontTestClientConfig(tlsAlpnHttp11))
			if err := conn.Handshake(); err != nil {
				t.Fatal(err)
			}
			request := "GET /a HTTP/1.1\r\nHost: " + tlsFrontTestServerName + "\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: cors\r\n" +
				"Sec-Fetch-Dest: empty\r\nCookie: " + tlsSessionCookieName + "=" + session + "\r\n\r\n"
			if _, err := io.WriteString(conn, request); err != nil {
				t.Fatal(err)
			}
			if code := tlsFrontTestResetCode(t, conn); code != protocol.StreamResetCode_RST_PROTOCOL {
				t.Errorf("%v, %s: reset %s", visitorPays, name, code)
			}
			if dials, _ := fixture.backend.counts(); dials != 0 {
				t.Errorf("%v, %s: %d dials", visitorPays, name, dials)
			}
		}
	}
}

// Under required a bind that BALANCE_EMPTY, an Error or no answer ended stands for ChargeBindRetryInterval, and a request
// after it sends another, so a visitor who tops up gets in on the connection the browser kept.
func TestTlsChargeBindRequiredTriesAgainAfterItsInterval(t *testing.T) {
	for _, c := range []struct {
		name   string
		status protocol.TlsChargeBindStatus
		err    error
		want   int
	}{
		{name: "balance empty", status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BALANCE_EMPTY, want: http.StatusPaymentRequired},
		{name: "an Error", err: &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}, want: http.StatusServiceUnavailable},
		{name: "no answer", err: &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED}, want: http.StatusServiceUnavailable},
	} {
		edge := newTlsChargeTestEdge(t, c.status)
		edge.set(c.status, c.err)
		fixture := newTlsChargeTestFixture(t, protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED, edge)
		session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
		client := fixture.httpClient(tlsAlpnHttp11)
		answer := func() int {
			response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/a", session, false))
			return response.StatusCode
		}
		if status := answer(); status != c.want {
			t.Fatalf("%s: %d", c.name, status)
		}
		edge.set(protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND, nil)
		fixture.clock.advance(fixture.settings.ChargeBindRetryInterval - time.Millisecond)
		if status := answer(); status != c.want || len(edge.taken()) != 1 {
			t.Fatalf("%s, within the interval: %d after %d binds", c.name, status, len(edge.taken()))
		}
		fixture.clock.advance(time.Millisecond)
		if charge := fixture.serviceCharge(t, client, "/a", session); charge != tlsVisitorTokenChargeVisitor || len(edge.taken()) != 2 {
			t.Fatalf("%s, after the interval: charge %v after %d binds", c.name, charge, len(edge.taken()))
		}
		if len(fixture.openedConnectionIds()) != 1 {
			t.Fatalf("%s: %d connections", c.name, len(fixture.openedConnectionIds()))
		}
	}
}

// Required's binds back off: each in a row waits twice as long as the one before, up to ChargeBindRetryMaxInterval, and
// a 503 names what is left of the wait.
func TestTlsChargeBindRequiredBacksOff(t *testing.T) {
	edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
	edge.set(protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE})
	fixture := newTlsChargeTestFixture(t, protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED, edge)
	session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
	client := fixture.httpClient(tlsAlpnHttp11)
	for i, interval := range []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute, time.Minute} {
		for _, left := range []time.Duration{interval, time.Second} {
			response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/a", session, false))
			if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Retry-After") != strconv.Itoa(int(left/time.Second)) ||
				len(edge.taken()) != i+1 {
				t.Fatalf("bind %d with %s left: %d, Retry-After %q, after %d binds", i+1, left, response.StatusCode, response.Header.Get("Retry-After"), len(edge.taken()))
			}
			if left == interval {
				fixture.clock.advance(interval - time.Second)
			}
		}
		fixture.clock.advance(time.Second)
	}
}

// An answer another try cannot change is never asked for again on its connection: REVOKED under required answers a
// fetch 401 each time from its one bind.
func TestTlsChargeBindRequiredNeverRepeatsADefiniteRefusal(t *testing.T) {
	edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_REVOKED)
	fixture := newTlsChargeTestFixture(t, protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED, edge)
	session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
	client := fixture.httpClient(tlsAlpnHttp11)
	for range 3 {
		if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/a", session, false)); response.StatusCode != http.StatusUnauthorized {
			t.Errorf("revoked: %d", response.StatusCode)
		}
		fixture.clock.advance(fixture.settings.ChargeBindRetryMaxInterval)
	}
	if calls := edge.taken(); len(calls) != 1 {
		t.Errorf("%d binds", len(calls))
	}
}

// Under ask a connection binds once: whatever the answer but BOUND, its requests pass unbound for the connection's life,
// and the next connection binds anew.
func TestTlsChargeBindAskBindsOnceAConnection(t *testing.T) {
	for name, c := range map[string]struct {
		status protocol.TlsChargeBindStatus
		err    error
	}{
		"balance empty": {status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BALANCE_EMPTY},
		"revoked":       {status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_REVOKED},
		"an Error":      {err: &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}},
		"no answer":     {err: &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED}},
	} {
		edge := newTlsChargeTestEdge(t, c.status)
		edge.set(c.status, c.err)
		fixture := newTlsChargeTestFixture(t, protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, edge)
		session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
		client := fixture.httpClient(tlsAlpnHttp11)
		for range 3 {
			if charge := fixture.serviceCharge(t, client, "/a", session); charge != tlsVisitorTokenChargeNone {
				t.Errorf("%s: charge %v", name, charge)
			}
			edge.set(protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND, nil)
			fixture.clock.advance(fixture.settings.ChargeBindRetryMaxInterval)
		}
		if calls := edge.taken(); len(calls) != 1 || len(fixture.openedConnectionIds()) != 1 {
			t.Errorf("%s: %d binds on %d connections", name, len(calls), len(fixture.openedConnectionIds()))
		}
		if charge := fixture.serviceCharge(t, fixture.httpClient(tlsAlpnHttp11), "/a", session); charge != tlsVisitorTokenChargeVisitor {
			t.Errorf("%s: the next connection's charge %v", name, charge)
		}
	}
}

// A bind that went out and got no answer may have bound the connection at tlsedge, so the connection keeps its session:
// that session's requests and an uncounted one pass as their mode says, and another session's, with a grant or without,
// answers 421 and reaches nothing.
func TestTlsChargeBindInDoubtKeepsItsSession(t *testing.T) {
	for name, err := range map[string]error{
		"past its time":          &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED},
		"cancelled":              &SubprotocolError{Code: protocol.ErrorCode_ERR_CANCELLED},
		"the dispatcher's end":   errSubprotocolClosed,
		"another session's none": &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED},
	} {
		edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
		edge.set(protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND, err)
		fixture := newTlsChargeTestFixture(t, protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, edge)
		first := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
		otherGrant := tlsChargeTestGrant
		if name == "another session's none" {
			otherGrant = ""
		}
		second := fixture.sealChargeSession(t, otherGrant, time.Hour)
		client := fixture.httpClient(tlsAlpnHttp11)
		if charge := fixture.serviceCharge(t, client, "/a", first); charge != tlsVisitorTokenChargeNone {
			t.Fatalf("%s: the unanswered bind's charge %v", name, charge)
		}
		edge.set(protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND, nil)
		if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/maybe", "", false)); response.StatusCode != http.StatusOK {
			t.Errorf("%s: an uncounted request: %d", name, response.StatusCode)
		}
		fixture.backend.nextRequest(t)
		if charge := fixture.serviceCharge(t, client, "/b", first); charge != tlsVisitorTokenChargeNone {
			t.Errorf("%s: the same session's charge %v", name, charge)
		}
		if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/misdirected", second, false)); response.StatusCode != http.StatusMisdirectedRequest || !response.Close {
			t.Errorf("%s: another session: %d, closing %t", name, response.StatusCode, response.Close)
		}
		if calls, connectionIds := edge.taken(), fixture.openedConnectionIds(); len(calls) != 1 || len(connectionIds) != 1 {
			t.Errorf("%s: %d binds on %d connections", name, len(calls), len(connectionIds))
		}
		if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/next", second, false)); response.StatusCode != http.StatusOK {
			t.Fatalf("%s: the other session on the next connection: %d", name, response.StatusCode)
		}
		// the 421 reached nothing: the service's next request is the one after it
		if request := fixture.backend.nextRequest(t); request.path != "/next" {
			t.Errorf("%s: the service saw %s", name, request.path)
		}
	}
}

// Under required the session a connection in doubt keeps binds it on its next try, which settles the doubt: another
// session's request answers 421 before and after.
func TestTlsChargeBindInDoubtSettlesOnBound(t *testing.T) {
	edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
	edge.set(protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND, &SubprotocolError{Code: protocol.ErrorCode_ERR_DEADLINE_EXCEEDED})
	fixture := newTlsChargeTestFixture(t, protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED, edge)
	session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
	client := fixture.httpClient(tlsAlpnHttp11)
	if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/a", session, false)); response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("no answer: %d", response.StatusCode)
	}
	edge.set(protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND, nil)
	fixture.clock.advance(fixture.settings.ChargeBindRetryInterval)
	if charge := fixture.serviceCharge(t, client, "/a", session); charge != tlsVisitorTokenChargeVisitor {
		t.Errorf("the next try's charge %v", charge)
	}
	other := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
	if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/a", other, false)); response.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("another session: %d", response.StatusCode)
	}
	if calls := edge.taken(); len(calls) != 2 {
		t.Errorf("%d binds", len(calls))
	}
}

// A bind that bound nothing for certain, an answer that refused it, an Error or no edge, leaves the connection no
// session's: another session binds it, and the first is then the one answered 421.
func TestTlsChargeBindRefusedLeavesTheConnectionFree(t *testing.T) {
	for name, c := range map[string]struct {
		status protocol.TlsChargeBindStatus
		err    error
	}{
		"balance empty": {status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BALANCE_EMPTY},
		"bad grant":     {status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BAD_GRANT},
		"an Error":      {err: &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}},
		"no edge":       {err: ErrSocketConnNoEdge},
	} {
		edge := newTlsChargeTestEdge(t, c.status)
		edge.set(c.status, c.err)
		fixture := newTlsChargeTestFixture(t, protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, edge)
		first := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
		second := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
		client := fixture.httpClient(tlsAlpnHttp11)
		if charge := fixture.serviceCharge(t, client, "/a", first); charge != tlsVisitorTokenChargeNone {
			t.Fatalf("%s: the first session's charge %v", name, charge)
		}
		edge.set(protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND, nil)
		if charge := fixture.serviceCharge(t, client, "/a", second); charge != tlsVisitorTokenChargeVisitor {
			t.Errorf("%s: the second session's charge %v", name, charge)
		}
		if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/a", first, false)); response.StatusCode != http.StatusMisdirectedRequest {
			t.Errorf("%s: the first session after it: %d", name, response.StatusCode)
		}
		if calls, connectionIds := edge.taken(), fixture.openedConnectionIds(); len(calls) != 2 || len(connectionIds) != 1 {
			t.Errorf("%s: %d binds on %d connections", name, len(calls), len(connectionIds))
		}
	}
}

// A bind's call ends at ChargeBindTimeout on the front's clock, with its connection, and with the front, so tlsedge,
// which binds nothing for a caller that gave up, is told at once.
func TestTlsChargeBindCallEnds(t *testing.T) {
	for name, end := range map[string]func(fixture *tlsFrontFixture, visitor net.Conn){
		"its time": func(fixture *tlsFrontFixture, visitor net.Conn) {
			fixture.clock.advance(tlsChargeTestBindTimeout)
		},
		"its connection's end": func(fixture *tlsFrontFixture, visitor net.Conn) {
			visitor.Close()
		},
		"the front's end": func(fixture *tlsFrontFixture, visitor net.Conn) {
			fixture.front.Close()
		},
	} {
		edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
		release := edge.holdBinds()
		fixture := newTlsChargeTestFixture(t, protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED, edge)
		session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
		visitor := tls.Client(fixture.openStream(nil), tlsFrontTestClientConfig(tlsAlpnHttp11))
		if err := visitor.Handshake(); err != nil {
			t.Fatal(err)
		}
		request := "GET /a HTTP/1.1\r\nHost: " + tlsFrontTestServerName + "\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: cors\r\n" +
			"Sec-Fetch-Dest: empty\r\nCookie: " + tlsSessionCookieName + "=" + session + "\r\n\r\n"
		if _, err := io.WriteString(visitor, request); err != nil {
			t.Fatal(err)
		}
		// the request's wait and the call's own bound
		fixture.clock.waitArmed(t, tlsChargeTestBindTimeout, 2)
		end(fixture, visitor)
		select {
		case <-edge.ended:
		case <-time.After(tlsFrontTestGuard):
			t.Errorf("%s left the bind's call running", name)
		}
		release()
		if dials, _ := fixture.backend.counts(); dials != 0 {
			t.Errorf("%s: %d dials", name, dials)
		}
		visitor.Close()
	}
}

// I-7, I-13: through binds that bind, are refused and go unanswered, and the pages and redirects they end in, no log
// line carries a grant, a session, a connection id, the visitor's address, a host or a path.
func TestTlsChargeBindLogsNoSecret(t *testing.T) {
	logger := &tlsFrontTestLogger{}
	edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		grant := fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		grant.VisitorPays = protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED
		fixture.edge = edge.call
		fixture.log = logger
	})
	secrets := []string{tlsChargeTestGrant, tlsFrontTestServerName, "2001:db8::7", "secret-path"}
	for _, c := range []struct {
		status protocol.TlsChargeBindStatus
		err    error
		answer []byte
	}{
		{status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND},
		{status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BAD_GRANT},
		{status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OUTSIDE_PREFIX},
		{status: protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BALANCE_EMPTY},
		{err: &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE, Message: tlsChargeTestGrant}},
		{answer: []byte{0xff, 0xff, 0xff}},
	} {
		edge.set(c.status, c.err)
		edge.setAnswer(c.answer)
		session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
		secrets = append(secrets, session)
		client := fixture.httpClient(tlsAlpnHttp11)
		if response, err := client.Do(tlsAudienceTestRequest(t, "/secret-path", session, true)); err == nil {
			response.Body.Close()
		}
	}
	for _, connectionId := range fixture.openedConnectionIds() {
		secrets = append(secrets, hex.EncodeToString(connectionId), string(connectionId), base64.StdEncoding.EncodeToString(connectionId))
	}
	logger.stateLock.Lock()
	defer logger.stateLock.Unlock()
	for _, line := range logger.lines {
		for _, secret := range secrets {
			if strings.Contains(line, secret) {
				t.Errorf("a log line carries %.12q", secret)
			}
		}
	}
}

// A request that ends while it waits for its connection's bind reaches nothing, under ask too, where a bind with no
// answer passes every other request.
func TestTlsChargeBindEndedRequestReachesNothing(t *testing.T) {
	edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
	release := edge.holdBinds()
	defer release()
	fixture := newTlsChargeTestFixture(t, protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, edge)
	listenerEnd, _ := newSocketStreamPipe(1024)
	stream := &tlsFrontTestEdgeStream{socketStream: listenerEnd, call: edge.call}
	conn := newTlsFrontConn(fixture.front, newSocketConn(stream, &SocketAddr{}, &SocketAddr{}, nil, nil), &protocol.TlsEdgeOpen{ConnectionId: NewId().Bytes()})
	defer conn.reset(protocol.StreamResetCode_RST_CANCELLED)
	session := &tlsSession{chargeGrant: tlsChargeTestGrant, issueTime: fixture.clock.Now()}
	grant := &TlsPublishGrant{VisitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	decision := fixture.front.charges.decide(ctx, conn, &tlsAudiencePass{conn: conn, session: session}, grant, &tlsHttpSessionView{})
	if decision.outcome != tlsChargeUnavailable {
		t.Errorf("outcome %d", decision.outcome)
	}
}

// A bound connection keeps its payer past a change between ask and required (QD-1509): the binding session passes
// charged, and another session answers 421. Once the grant asks visitors to pay nothing, BR5's Off cutover (QD-1868),
// the binding session passes with charge none, another session still answers 421 on that connection, since tlsedge
// may charge the bound network until api's mark reaches it, and no bind goes out.
func TestTlsChargeBindKeepsItsPayerPastAModeChange(t *testing.T) {
	edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
	fixture := newTlsChargeTestFixture(t, protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED, edge)
	first := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
	second := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
	client := fixture.httpClient(tlsAlpnHttp11)
	if charge := fixture.serviceCharge(t, client, "/a", first); charge != tlsVisitorTokenChargeVisitor {
		t.Fatalf("charge %v", charge)
	}
	// ask: the payer stands (QD-1509)
	asked := fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
	asked.OpenRoutes = true
	asked.VisitorPays = protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK
	if charge := fixture.serviceCharge(t, client, "/a", first); charge != tlsVisitorTokenChargeVisitor {
		t.Errorf("the binding session's charge under ask: %v", charge)
	}
	if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/a", second, false)); response.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("another session under ask: %d", response.StatusCode)
	}
	// off: a grant of the same audience whose visitors do not pay
	client = fixture.httpClient(tlsAlpnHttp11)
	if charge := fixture.serviceCharge(t, client, "/a", first); charge != tlsVisitorTokenChargeVisitor {
		t.Fatalf("charge on a second connection %v", charge)
	}
	fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
	if charge := fixture.serviceCharge(t, client, "/a", first); charge != tlsVisitorTokenChargeNone {
		t.Errorf("the binding session's charge after off: %v", charge)
	}
	if response, _ := tlsFrontTestDo(t, client, tlsAudienceTestRequest(t, "/a", second, false)); response.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("another session after off: %d", response.StatusCode)
	}
	if calls := edge.taken(); len(calls) != 2 {
		t.Errorf("%d binds", len(calls))
	}
}

// BR5's Off cutover fences the front's binds (FenceChargeBinds; QD-1868): a request waiting on a bind taken before the
// fence passes unbound with charge none whatever the bind answers after, under ask, and a bind held before its send
// while the grant turns off never leaves the front.
func TestTlsChargeBindFenceWithholdsAnEarlierBind(t *testing.T) {
	edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
	fixture := newTlsChargeTestFixture(t, protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, edge)
	session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
	client := fixture.httpClient(tlsAlpnHttp11)
	release := edge.holdBinds()
	request := tlsAudienceTestRequest(t, "/a", session, false)
	statuses := make(chan int, 1)
	go func() {
		response, err := client.Do(request)
		if err != nil {
			statuses <- 0
			return
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		statuses <- response.StatusCode
	}()
	// the request waits on its bind, whose call the edge holds
	fixture.clock.waitArmed(t, tlsChargeTestBindTimeout, 2)
	fixture.front.FenceChargeBinds()
	release()
	if status := tlsChargeTestAwait(t, statuses); status != http.StatusOK {
		t.Fatalf("a request waiting across the fence answered %d", status)
	}
	if charge := tlsAudienceTestTokenClaims(t, fixture.backend.nextRequest(t).header.Get("Authorization"))["charge"]; charge != tlsVisitorTokenChargeNone {
		t.Errorf("a request waiting across the fence: charge %v", charge)
	}

	// a bind about to leave reads the grant again, and under off it never leaves
	if calls := len(edge.taken()); calls != 1 {
		t.Fatalf("%d binds before the off grant", calls)
	}
	binds := fixture.front.charges
	conn := &TlsFrontConn{front: fixture.front}
	held := &tlsChargeBind{generation: binds.generation.Load(), done: make(chan struct{})}
	fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
	if result := binds.call(conn, held); result != tlsChargeBindFailed {
		t.Errorf("a bind under off: %v", result)
	}
	stale := &tlsChargeBind{generation: binds.generation.Load() - 1, done: make(chan struct{})}
	if result := binds.call(conn, stale); result != tlsChargeBindFailed {
		t.Errorf("a bind of an earlier generation: %v", result)
	}
	if calls := len(edge.taken()); calls != 1 {
		t.Errorf("%d binds after the off grant", calls)
	}
}

// BR5's Off cutover as a publisher does it, the grant first and the fence after it (QD-1868): a visitor whose request
// waits on a bind meanwhile reads on with the site paying, under ask and under required, and is not turned away with a
// 503 because the publish they were checked under is another. One the new publish does not let in stays out.
func TestTlsChargeBindGrantChangesWhileARequestWaits(t *testing.T) {
	for _, test := range []struct {
		name     string
		from     protocol.AclVisitorPays
		audience protocol.AclAudience
		status   int
	}{
		{name: "ask to off", from: protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, status: http.StatusOK},
		{name: "required to off", from: protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED, audience: protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, status: http.StatusOK},
		{name: "to the members alone", from: protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, audience: protocol.AclAudience_ACL_AUDIENCE_MEMBERS, status: http.StatusUnauthorized},
	} {
		edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
		fixture := newTlsChargeTestFixture(t, test.from, edge)
		session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
		client := fixture.httpClient(tlsAlpnHttp11)
		release := edge.holdBinds()
		request := tlsAudienceTestRequest(t, "/a", session, false)
		statuses := make(chan int, 1)
		go func() {
			response, err := client.Do(request)
			if err != nil {
				statuses <- 0
				return
			}
			io.Copy(io.Discard, response.Body)
			response.Body.Close()
			statuses <- response.StatusCode
		}()
		fixture.clock.waitArmed(t, tlsChargeTestBindTimeout, 2)
		fixture.policy.setGrant(test.audience, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		fixture.front.FenceChargeBinds()
		release()
		if status := tlsChargeTestAwait(t, statuses); status != test.status {
			t.Fatalf("%s: a request waiting on its bind answered %d, not %d", test.name, status, test.status)
		}
		if test.status != http.StatusOK {
			continue
		}
		if charge := tlsAudienceTestTokenClaims(t, fixture.backend.nextRequest(t).header.Get("Authorization"))["charge"]; charge != tlsVisitorTokenChargeNone {
			t.Errorf("%s: a request waiting on its bind passed with charge %v", test.name, charge)
		}
	}
}

// Every edge-login request states the endpoint's visitors-pay mode as ur_visitor_pays, ask or required, and leaves it
// out for off (QD-1712), and a first sign-in carries no prompt.
func TestTlsChargeBindLoginStatesVisitorsPay(t *testing.T) {
	for _, c := range []struct {
		visitorPays protocol.AclVisitorPays
		want        string
	}{
		{visitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, want: "ask"},
		{visitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED, want: "required"},
		{visitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_OFF},
		{visitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_UNSPECIFIED},
	} {
		fixture := newTlsChargeTestFixture(t, c.visitorPays, nil)
		query, _ := tlsEdgeTestStart(t, fixture.httpClient(tlsAlpnHttp11), "/page")
		if values, has := query[tlsEdgeLoginVisitorPaysParameter]; (c.want == "" && has) || (c.want != "" && (len(values) != 1 || values[0] != c.want)) {
			t.Errorf("%v: ur_visitor_pays %q", c.visitorPays, values)
		}
		if _, has := query["prompt"]; has {
			t.Errorf("%v: a first sign-in asks a prompt", c.visitorPays)
		}
	}
}

// §13.7's visitors-pay row: under required a visitor who declined at the issuer gets the front's top-up page, 402, whose
// "try again" goes where they were going, and no session; under ask and off, and for any other error, 403.
func TestTlsChargeBindDeclinedSignInGetsTheTopUpPage(t *testing.T) {
	for _, c := range []struct {
		name        string
		visitorPays protocol.AclVisitorPays
		oauthError  string
		want        int
	}{
		{name: "required", visitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED, oauthError: "access_denied", want: http.StatusPaymentRequired},
		{name: "required, another error", visitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED, oauthError: "server_error", want: http.StatusForbidden},
		{name: "ask", visitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK, oauthError: "access_denied", want: http.StatusForbidden},
		{name: "off", visitorPays: protocol.AclVisitorPays_ACL_VISITOR_PAYS_OFF, oauthError: "access_denied", want: http.StatusForbidden},
	} {
		fixture := newTlsChargeTestFixture(t, c.visitorPays, nil)
		client := fixture.httpClient(tlsAlpnHttp11)
		query, preCookie := tlsEdgeTestStart(t, client, "/page?x=1")
		request := tlsFrontTestNavigation(t, http.MethodGet, tlsEdgeLoginCallbackPath+"?"+url.Values{"error": {c.oauthError}, "state": {query.Get("state")}}.Encode())
		request.Header.Set(tlsHttpHeaderFetchSite, "cross-site")
		request.AddCookie(&http.Cookie{Name: preCookie.Name, Value: preCookie.Value})
		response, body := tlsFrontTestDo(t, client, request)
		if response.StatusCode != c.want || tlsEdgeTestCookie(response, tlsSessionCookieName) != nil {
			t.Errorf("%s: %d, a session %t", c.name, response.StatusCode, tlsEdgeTestCookie(response, tlsSessionCookieName) != nil)
		}
		if page := strings.Contains(body, `href="`+tlsTopUpLinkUrl+`"`) && strings.Contains(body, `href="/page?x=1"`); page != (c.want == http.StatusPaymentRequired) {
			t.Errorf("%s: the page %q", c.name, body)
		}
		if dials, _ := fixture.backend.counts(); dials != 0 {
			t.Errorf("%s: %d dials", c.name, dials)
		}
	}
}

// A component handler (§13.9's system publishes) reads from the request's context that the visitor's network pays,
// as a token's charge says, on a connection the visitor's session bound.
func TestTlsChargeBindReachesAComponentHandler(t *testing.T) {
	edge := newTlsChargeTestEdge(t, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND)
	visitors := make(chan *TlsVisitor, 4)
	fixture := newTlsFrontFixture(t, func(fixture *tlsFrontFixture) {
		grant := fixture.policy.setGrant(protocol.AclAudience_ACL_AUDIENCE_ACCOUNTS, protocol.AclAppMode_ACL_APP_MODE_HTTP, nil)
		grant.VisitorPays = protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED
		fixture.settings.ChargeBindTimeout = tlsChargeTestBindTimeout
		fixture.edge = edge.call
		fixture.target = &TlsFrontTarget{
			Name:          tlsSystemPublishName,
			ServerNames:   []string{tlsFrontTestServerName},
			SystemPublish: true,
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				visitors <- TlsVisitorOf(r.Context())
				io.WriteString(w, "component")
			}),
		}
	})
	session := fixture.sealChargeSession(t, tlsChargeTestGrant, time.Hour)
	if response, body := tlsFrontTestDo(t, fixture.httpClient(tlsAlpnHttp11), tlsAudienceTestRequest(t, "/graph", session, false)); response.StatusCode != http.StatusOK || body != "component" {
		t.Fatalf("%d %q", response.StatusCode, body)
	}
	if visitor := tlsChargeTestAwait(t, visitors); visitor == nil || !visitor.Charged {
		t.Errorf("the handler saw %+v", visitor)
	}
}

// The front refuses charge settings it cannot run on: a bind with no time, or past a call's maximum, a retry with no
// interval or a longest below its first, and no least age for a sign-in again or a renewal.
func TestTlsChargeBindSettingsRefused(t *testing.T) {
	for name, change := range map[string]func(settings *TlsFrontSettings){
		"no bind time":              func(settings *TlsFrontSettings) { settings.ChargeBindTimeout = 0 },
		"a bind past a call's":      func(settings *TlsFrontSettings) { settings.ChargeBindTimeout = MaxCallTimeout + time.Second },
		"no retry interval":         func(settings *TlsFrontSettings) { settings.ChargeBindRetryInterval = 0 },
		"no longest retry interval": func(settings *TlsFrontSettings) { settings.ChargeBindRetryMaxInterval = 0 },
		"a longest below the first": func(settings *TlsFrontSettings) {
			settings.ChargeBindRetryMaxInterval = settings.ChargeBindRetryInterval - 1
		},
		"no least age for a sign-in":  func(settings *TlsFrontSettings) { settings.ChargeSignInMinInterval = 0 },
		"a negative least age for it": func(settings *TlsFrontSettings) { settings.ChargeSignInMinInterval = -time.Minute },
		"no least age for a renewal":  func(settings *TlsFrontSettings) { settings.ChargeRenewMinInterval = 0 },
	} {
		settings := DefaultTlsFrontSettings()
		change(settings)
		if err := settings.validate(); !errors.Is(err, errInvalidSettings) {
			t.Errorf("%s: %v", name, err)
		}
	}
	settings := DefaultTlsFrontSettings()
	settings.ChargeBindTimeout = MaxCallTimeout
	if err := settings.validate(); err != nil {
		t.Errorf("a bind of a call's maximum: %v", err)
	}
}

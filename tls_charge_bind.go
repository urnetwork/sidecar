//go:build !sidecar_http && !ios_extension

// §13.7's charge binds at the front (owner decisions 812 and 813; D-TLS-15; the tls-signin plan's track 5): where an
// endpoint's grant says its visitors pay, ask or required, the front binds a consenting visitor's connection at
// tlsedge, so the visitor's network pays for the connection's bytes both ways from the bind on (§13.6), and the
// service learns it from the TlsVisitorToken's charge, visitor (tls_visitor_token.go).
//
//	bind      on a connection's first request counted under a session that holds a TlsChargeGrant (§7.8), the front
//	          sends TLS_CHARGE_BIND, TlsChargeBind{connection_id: TlsEdgeOpen's, grant}, to the tlsedge client that
//	          opened the connection, on the dispatcher of the generation that admitted its stream
//	          (SocketConn.CallEdge), and the request waits for the answer at most ChargeBindTimeout; requests that
//	          come meanwhile wait on the same bind, so a connection never has two in flight
//	bound     the connection keeps the session it bound, whose network then pays: that session's requests carry
//	          charge visitor; one counted under any other session answers 421 with Connection: close, so the
//	          browser opens a new connection, since a connection has one payer; an uncounted one, a public route's
//	          or an optional route's without a session, passes as its route allows, the visitor's own browser's
//	          traffic
//	in doubt  a bind that went out and got no answer may have bound the connection at tlsedge, so the connection
//	          keeps that session too: its own requests go on as below, and another session's answer 421
//	ask       any other answer, or none, passes the request unbound with charge none, and the site pays; so does a
//	          session with no grant, which binds nothing. The answer stands for the connection's life, and the next
//	          connection binds anew. OUTSIDE_PREFIX also sends a navigation to sign in again without a prompt, which
//	          renews the grant at the visitor's address (§13.7), once the session is ChargeRenewMinInterval old
//	required  BALANCE_EMPTY answers the top-up page in place, 402. A session with no grant, and one whose grant
//	          tlsedge refused (BAD_GRANT, OTHER_ENDPOINT, REVOKED), sends a navigation to sign in again asking for
//	          accept_charge (prompt=consent), and OUTSIDE_PREFIX one without a prompt; anything else of theirs answers
//	          401, as a required route without a session does. A timeout, an Error, a refused call or no edge answers
//	          503 with Retry-After. None of it reaches the service
//	off       nothing is bound and the site pays, as before owner decision 812: a connection a bind bound under ask or
//	          required before the grant turned off passes its session's requests with charge none too (BR5's Off
//	          cutover, the owner's 12-04 decision 2; QD-1868), as the edge ends the binding once api's marks reach it,
//	          and another session's still answer 421
//	status 0  or a status this version does not know, or an answer outside the protocol: §6.11's protocol error, an
//	          edge's result answered by resetting the connection's stream with PROTOCOL
//
// Under required a bind that another try may change, BALANCE_EMPTY, an Error or no answer, stands only
// ChargeBindRetryInterval, doubled for each in a row up to ChargeBindRetryMaxInterval, after which a request sends one
// more, so a visitor who tops up gets in on the connection the browser kept. Any other answer stands for its session
// until another session binds or the connection ends, since the same grant from the same address answers the same
// again (connect/CODESTYLE.md: back off repeated failures, and stop retrying definitive ones for unchanged inputs).
//
// No sign-in loops: under required a session younger than ChargeSignInMinInterval is never sent to sign in again for
// its grant. It answers 503 in its place, or the top-up page where it holds no grant, as a visitor who refuses gets
// (§13.7's visitors-pay row), which the sign-in's callback answers too (tls_edge_login.go). A visitor who revoked a
// grant is asked again, never charged by a sign-in without a prompt: the front asks for consent, and the issuer forgets
// accept_charge at the revoke (QD-1719, tls-signin-charge-api). A visitor whose address at the issuer is never their
// address at the site, by IPv4 at one and IPv6 at the other or by a VPN of several exits, cannot bind: under ask the site
// pays for them, and under required they stay out (QD-1724). tlsedge's count of OUTSIDE_PREFIX answers shows how many.
//
// BR5's Off cutover (the owner's answer to tls-signin-br5-off-cutover-authority, QD-1868): once the publisher's Off
// re-file is current in this device's engine, it fences the front's binds (FenceChargeBinds), which moves the front to
// a new charge generation. A bind taken in an earlier generation keeps no answer it gets after the fence, so a request
// waiting on it passes as the grant now says, with the site paying; and no bind leaves the front while the grant it
// would bind under asks visitors to pay nothing, read again just before the send. A bind already sent is api's to end:
// the publisher's POST /oauth/endpoint-charges-end marks every grant of the endpoint, and tlsedge refuses a pending
// bind whose mark is set and ends a live one within §13.6's 5 s (tlsedgeservice/charge_revoke.go). The fence is in
// process only: a front that ends takes its connections, and their splices, with it.
//
// The top-up page also serves at /.well-known/ur/top-up on every route and audience: a minimal page linking to ur.io's
// top-up, whose copy and look are the UI developer's (UI-HANDOFF.md section 6).
//
// The reading the plan states: at the bind tlsedge answers BALANCE_EMPTY without resetting, so the top-up page shows,
// and a visitor's lease that runs out after a bind resets the connection under required (§13.6), as a revoked grant
// does within 5 s. Under ask tlsedge then returns the connection to the site's lease without telling the front, whose
// tokens for the bound session keep charge visitor until the connection ends.
//
// The front never verifies a grant, which is tlsedge's (tlsedgeservice/charge_rpc.go), and holds it opaque. The
// edge-login request states the endpoint's mode as ur_visitor_pays for an issuer that holds no grant (QD-1712;
// tls_edge_login.go). The bind's call sits between the barriers tls.front_charge_bind.before and .after, keyed by the
// connection's id. Nothing here logs a grant, a token, a session, a connection id or an address (I-7, I-13). Safe for
// concurrent use.

package sidecar

import (
	"context"
	"errors"
	"html"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The top-up page's path, one of the front's on every route, and where its link goes: ur.io's page that tops a
// URnetwork data balance up.
const (
	tlsTopUpPath    = "/.well-known/ur/top-up"
	tlsTopUpLinkUrl = "https://ur.io/buy-data"
)

// How a connection's binds answer one request counted under a session.
type tlsChargeBindResult int

const (
	// In flight: no answer yet.
	tlsChargeBindPending tlsChargeBindResult = iota
	// No bind: the session holds no grant, or the endpoint's visitors do not pay.
	tlsChargeBindNone
	// Another session bound the connection, or may have.
	tlsChargeBindOtherSession
	// BOUND: the session's network pays for the connection.
	tlsChargeBindBound
	// BALANCE_EMPTY: the session's network has nothing to pay with.
	tlsChargeBindBalanceEmpty
	// OUTSIDE_PREFIX: the connection's address is outside the grant's /64 or /32.
	tlsChargeBindOutsidePrefix
	// BAD_GRANT, OTHER_ENDPOINT or REVOKED: the session's grant binds nothing here.
	tlsChargeBindGrantRefused
	// An Error, a call refused before it went, or no edge: this bind bound nothing.
	tlsChargeBindFailed
	// No answer in time: tlsedge may have bound the connection.
	tlsChargeBindUnanswered
	// §6.11's protocol error: status 0, a status this version does not know, or an answer outside the protocol.
	tlsChargeBindProtocolError
)

// One bind of a connection: the session it binds and that session's grant, and its answer once it has one.
type tlsChargeBind struct {
	sessionId [tlsSessionIdByteCount]byte
	grant     string
	// the front's charge generation the bind was taken in (tlsChargeBinds.generation)
	generation uint64
	// closed once result and retryTime are set
	done chan struct{}
	// tlsChargeBindPending until done; written under the connection's stateLock, read under it or after done
	result tlsChargeBindResult
	// when another bind may go in its place under required; zero for an answer another try would not change
	retryTime time.Time
}

// Whether the bind's answer stands at now, so a request of its session takes it without another bind: under ask for
// the connection's life, and under required until retryTime.
func (self *tlsChargeBind) standsAt(now time.Time, required bool) bool {
	return !required || self.retryTime.IsZero() || now.Before(self.retryTime)
}

// Who pays for a connection's bytes, as its binds left it.
type tlsChargePayer int

const (
	// The site: no bind bound the connection.
	tlsChargePayerSite tlsChargePayer = iota
	// The site, or the session's network: a bind of the session's went out and got no answer.
	tlsChargePayerInDoubt
	// The session's network: its bind answered BOUND.
	tlsChargePayerVisitor
)

// One connection's payer at the front (TlsFrontConn.charge): who pays, and the latest bind.
type tlsChargeConn struct {
	stateLock sync.Mutex
	payer     tlsChargePayer
	// the session whose bind made payer in doubt or the visitor
	payerSessionId [tlsSessionIdByteCount]byte
	// the latest bind, in flight or answered; nil before the first
	latest *tlsChargeBind
	// the binds in a row that another try may change, which space the next
	retryCount int
}

// How the connection's binds meet a request of session at now: the result where they settle it; else
// tlsChargeBindPending with the bind to wait for, the one in flight, whoever's, or session's new one, which the caller
// runs where run is true. mayBind is whether session may send one; a new bind is of the front's charge generation.
func (self *tlsChargeConn) take(session *tlsSession, mayBind bool, required bool, now time.Time, generation uint64) (result tlsChargeBindResult, bind *tlsChargeBind, run bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case self.payer != tlsChargePayerSite && self.payerSessionId != session.sessionId:
		return tlsChargeBindOtherSession, nil, false
	case self.payer == tlsChargePayerVisitor:
		return tlsChargeBindBound, nil, false
	}
	if latest := self.latest; latest != nil {
		if latest.result == tlsChargeBindPending || (mayBind && latest.sessionId == session.sessionId && latest.standsAt(now, required)) {
			return latest.result, latest, false
		}
	}
	if !mayBind {
		return tlsChargeBindNone, nil, false
	}
	bind = &tlsChargeBind{sessionId: session.sessionId, grant: session.chargeGrant, generation: generation, done: make(chan struct{})}
	self.latest = bind
	return tlsChargeBindPending, bind, true
}

// Whether a session other than session bound the connection, or may have.
func (self *tlsChargeConn) otherPayer(session *tlsSession) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.payer != tlsChargePayerSite && self.payerSessionId != session.sessionId
}

// Keeps bind's answer, which came at endTime, and ends its wait. BOUND makes its session the payer and no answer leaves
// the payer in doubt, which only BOUND settles; any other answer changes nothing of who pays.
func (self *tlsChargeConn) finish(bind *tlsChargeBind, result tlsChargeBindResult, endTime time.Time, settings *TlsFrontSettings) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	bind.result = result
	switch result {
	case tlsChargeBindBound:
		self.payer = tlsChargePayerVisitor
		self.payerSessionId = bind.sessionId
	case tlsChargeBindUnanswered:
		self.payer = tlsChargePayerInDoubt
		self.payerSessionId = bind.sessionId
	}
	switch result {
	case tlsChargeBindBalanceEmpty, tlsChargeBindFailed, tlsChargeBindUnanswered:
		interval := settings.ChargeBindRetryInterval
		for i := 0; i < self.retryCount && interval < settings.ChargeBindRetryMaxInterval; i += 1 {
			interval = min(2*interval, settings.ChargeBindRetryMaxInterval)
		}
		self.retryCount += 1
		bind.retryTime = endTime.Add(interval)
	default:
		self.retryCount = 0
	}
	close(bind.done)
}

// What the front does with a request the audience check passed, as the endpoint's visitors pay.
type tlsChargeOutcome int

const (
	// The request passes, its token's charge none.
	tlsChargePass tlsChargeOutcome = iota + 1
	// The request passes on a connection its session bound, its token's charge visitor.
	tlsChargeVisitor
	// 421: another session bound the connection, or may have.
	tlsChargeMisdirected
	// Edge login again with no prompt, which renews the grant at the visitor's address.
	tlsChargeSignIn
	// Edge login again asking for accept_charge (prompt=consent).
	tlsChargeSignInConsent
	// 401: a sign-in is needed, and the request is no navigation.
	tlsChargeUnauthorized
	// The top-up page, in place.
	tlsChargeTopUp
	// 503 with Retry-After.
	tlsChargeUnavailable
	// The connection's stream resets with PROTOCOL.
	tlsChargeProtocolError
)

// One request's outcome, and for a 503 how long until another try may come out otherwise.
type tlsChargeDecision struct {
	outcome    tlsChargeOutcome
	retryAfter time.Duration
}

// One front's charge binds: its connections' binds, the requests that wait on them, and the top-up page.
type tlsChargeBinds struct {
	front *TlsFront
	// the charge generation, which FenceChargeBinds moves on (the file header's Off cutover)
	generation atomic.Uint64
}

// Moves the front's binds to a new charge generation (the file header's Off cutover): a bind taken before keeps no
// answer that comes after, and none is sent while the endpoint's grant asks visitors to pay nothing.
func (self *TlsFront) FenceChargeBinds() {
	self.charges.generation.Add(1)
}

// Whether the endpoint's grant asks its visitors to pay now, ask or required, as a bind about to leave reads it again.
func (self *tlsChargeBinds) asksCharge() bool {
	grant := self.front.policy.PublishGrant(self.front.target.Name, self.front.target.host(), self.front.clock.Now())
	return grant != nil && (grant.VisitorPays == protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK ||
		grant.VisitorPays == protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED)
}

// What a request that passed the audience check with pass, under grant and on view, comes to (the file header). It
// waits for its connection's bind at most ChargeBindTimeout, and no longer than ctx.
func (self *tlsChargeBinds) decide(ctx context.Context, conn *TlsFrontConn, pass *tlsAudiencePass, grant *TlsPublishGrant, view *tlsHttpSessionView) *tlsChargeDecision {
	if pass == nil || pass.session == nil || grant == nil {
		// uncounted: it passes as its route allows, on a bound connection too
		return &tlsChargeDecision{outcome: tlsChargePass}
	}
	session := pass.session
	settings := self.front.settings
	ask := grant.VisitorPays == protocol.AclVisitorPays_ACL_VISITOR_PAYS_ASK
	required := grant.VisitorPays == protocol.AclVisitorPays_ACL_VISITOR_PAYS_REQUIRED
	if !ask && !required {
		// off: the site pays, on a connection bound under an earlier grant's ask or required too (BR5's Off cutover);
		// another session than the one that bound it still takes a connection of its own, since tlsedge may charge the
		// bound one's network until api's mark reaches it
		if conn.charge.otherPayer(session) {
			return &tlsChargeDecision{outcome: tlsChargeMisdirected}
		}
		return &tlsChargeDecision{outcome: tlsChargePass}
	}
	result, retryTime := self.answer(ctx, conn, session, session.chargeGrant != "", required)
	now := self.front.clock.Now()
	if ctx.Err() != nil {
		// the request ended while it waited: it reaches nothing, and no one reads what it is answered
		return &tlsChargeDecision{outcome: tlsChargeUnavailable, retryAfter: settings.ChargeBindRetryInterval}
	}
	switch result {
	case tlsChargeBindBound:
		// whatever the endpoint's mode has become since the bind
		return &tlsChargeDecision{outcome: tlsChargeVisitor}
	case tlsChargeBindOtherSession:
		return &tlsChargeDecision{outcome: tlsChargeMisdirected}
	case tlsChargeBindProtocolError:
		return &tlsChargeDecision{outcome: tlsChargeProtocolError}
	}
	if !required {
		// ask, and off: the site pays, and a visitor whose address left the grant's prefix renews it
		if result == tlsChargeBindOutsidePrefix && view.navigation && !now.Before(session.issueTime.Add(settings.ChargeRenewMinInterval)) {
			return &tlsChargeDecision{outcome: tlsChargeSignIn}
		}
		return &tlsChargeDecision{outcome: tlsChargePass}
	}

	// required: a sign-in again as signIn asks it, or young's outcome while the session is too young for one
	signInAgain := func(signIn tlsChargeOutcome, young tlsChargeOutcome) *tlsChargeDecision {
		signInTime := session.issueTime.Add(settings.ChargeSignInMinInterval)
		switch {
		case now.Before(signInTime):
			return &tlsChargeDecision{outcome: young, retryAfter: signInTime.Sub(now)}
		case view.navigation:
			return &tlsChargeDecision{outcome: signIn}
		}
		return &tlsChargeDecision{outcome: tlsChargeUnauthorized}
	}
	switch result {
	case tlsChargeBindBalanceEmpty:
		return &tlsChargeDecision{outcome: tlsChargeTopUp}
	case tlsChargeBindNone:
		// no grant means no access: the sign-in that asks for accept_charge again, and the page a visitor who refuses
		// gets while one has just ended
		return signInAgain(tlsChargeSignInConsent, tlsChargeTopUp)
	case tlsChargeBindOutsidePrefix:
		return signInAgain(tlsChargeSignIn, tlsChargeUnavailable)
	case tlsChargeBindGrantRefused:
		return signInAgain(tlsChargeSignInConsent, tlsChargeUnavailable)
	}
	// no answer: the closed direction
	retryAfter := settings.ChargeBindRetryInterval
	if !retryTime.IsZero() {
		retryAfter = retryTime.Sub(now)
	}
	return &tlsChargeDecision{outcome: tlsChargeUnavailable, retryAfter: retryAfter}
}

// How conn's binds answer a request of session, which may send one of its own where mayBind is true, and when another
// bind may go in its place, zero where none may or the wait ended first. The request waits for the bind in flight, or
// its own, at most ChargeBindTimeout in all and no longer than ctx: past either its own bind reads as unanswered, and
// another session's, which may yet bind the connection, as that session's.
func (self *tlsChargeBinds) answer(ctx context.Context, conn *TlsFrontConn, session *tlsSession, mayBind bool, required bool) (tlsChargeBindResult, time.Time) {
	clock := self.front.clock
	// made by the first wait
	var expired chan struct{}
	stop := func() bool { return false }
	defer func() {
		stop()
	}()
	generation := self.generation.Load()
	for {
		result, bind, run := conn.charge.take(session, mayBind, required, clock.Now(), generation)
		if result != tlsChargeBindPending {
			if bind == nil {
				return result, time.Time{}
			}
			return result, bind.retryTime
		}
		if run {
			go self.run(conn, bind)
		}
		if expired == nil {
			expired = make(chan struct{})
			stop = clock.AfterFunc(self.front.settings.ChargeBindTimeout, func() {
				close(expired)
			})
		}
		select {
		case <-bind.done:
		case <-expired:
		case <-ctx.Done():
		}
		answered := false
		// select takes any of its ready cases at random: an answer that came is the answer
		select {
		case <-bind.done:
			answered = true
		default:
		}
		own := bind.sessionId == session.sessionId
		if answered && self.generation.Load() != generation {
			// the front was fenced while the request waited: no answer of the earlier generation passes it
			return tlsChargeBindFailed, time.Time{}
		}
		switch {
		case answered && own:
			return bind.result, bind.retryTime
		case answered:
			// another session's bind answered: look again at the connection as it stands now
		case own:
			return tlsChargeBindUnanswered, time.Time{}
		default:
			return tlsChargeBindOtherSession, time.Time{}
		}
	}
}

// Sends bind on conn and keeps its answer, which binds the connection on BOUND.
func (self *tlsChargeBinds) run(conn *TlsFrontConn, bind *tlsChargeBind) {
	testHookBarrier("tls.front_charge_bind.before", conn.barrierKey)
	result := self.call(conn, bind)
	conn.charge.finish(bind, result, self.front.clock.Now(), self.front.settings)
	testHookBarrier("tls.front_charge_bind.after", conn.barrierKey)
}

// One TLS_CHARGE_BIND on conn's stream to the tlsedge client that opened it, ended by ChargeBindTimeout, the
// connection's end or the front's, and what its answer means.
func (self *tlsChargeBinds) call(conn *TlsFrontConn, bind *tlsChargeBind) tlsChargeBindResult {
	settings := self.front.settings
	if bind.generation != self.generation.Load() || !self.asksCharge() {
		// fenced, or the endpoint's grant asks visitors to pay nothing now: the bind never leaves (BR5's Off cutover)
		return tlsChargeBindFailed
	}
	body, err := proto.Marshal(&protocol.TlsChargeBind{ConnectionId: conn.open.GetConnectionId(), Grant: bind.grant})
	if err != nil {
		return tlsChargeBindFailed
	}
	ctx, cancel := context.WithCancel(self.front.ctx)
	defer cancel()
	// on the front's clock beside the call's own timeout, so a bind never outlives the request's wait for it, and a
	// Cancel tells tlsedge to bind nothing more
	stop := self.front.clock.AfterFunc(settings.ChargeBindTimeout, cancel)
	defer stop()
	go func() {
		select {
		case <-conn.done():
			cancel()
		case <-ctx.Done():
		}
	}()
	answer, err := conn.stream.SocketConn.CallEdge(ctx, protocol.MessageType_TLS_CHARGE_BIND, body, settings.ChargeBindTimeout)
	if err != nil {
		return tlsChargeBindResultOfError(err)
	}
	return tlsChargeBindResultOf(answer)
}

// What a bind's failed call means: a response outside the protocol is §6.11's protocol error; an Error the edge
// answered, a send that was refused and a stream no edge opened bound nothing; and a call that ended without an answer,
// its time or the dispatcher's end, may have bound the connection.
func tlsChargeBindResultOfError(err error) tlsChargeBindResult {
	switch {
	case errors.Is(err, ErrSubprotocolResponse):
		return tlsChargeBindProtocolError
	case errors.Is(err, ErrSocketConnNoEdge):
		return tlsChargeBindFailed
	}
	code, ok := SubprotocolErrorCode(err)
	if !ok || code == protocol.ErrorCode_ERR_DEADLINE_EXCEEDED || code == protocol.ErrorCode_ERR_CANCELLED {
		return tlsChargeBindUnanswered
	}
	return tlsChargeBindFailed
}

// What a TlsChargeBindResult's bytes mean at the front (§13.7), status 0 and a status this version does not know
// being §6.11's protocol error, as an answer that does not decode is.
func tlsChargeBindResultOf(answer []byte) tlsChargeBindResult {
	result := &protocol.TlsChargeBindResult{}
	if err := proto.Unmarshal(answer, result); err != nil {
		return tlsChargeBindProtocolError
	}
	switch result.GetStatus() {
	case protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BOUND:
		return tlsChargeBindBound
	case protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BALANCE_EMPTY:
		return tlsChargeBindBalanceEmpty
	case protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OUTSIDE_PREFIX:
		return tlsChargeBindOutsidePrefix
	case protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_BAD_GRANT, protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_OTHER_ENDPOINT,
		protocol.TlsChargeBindStatus_TLS_CHARGE_BIND_STATUS_REVOKED:
		return tlsChargeBindGrantRefused
	}
	return tlsChargeBindProtocolError
}

// 503, with retryAfter in whole seconds, at least one, as Retry-After.
func (self *tlsChargeBinds) answerUnavailable(w http.ResponseWriter, retryAfter time.Duration) {
	retryAfterSeconds := (retryAfter + time.Second - 1) / time.Second
	w.Header().Set("Retry-After", strconv.FormatInt(max(int64(retryAfterSeconds), 1), 10))
	tlsHttpAnswer(w, http.StatusServiceUnavailable)
}

// GET /.well-known/ur/top-up, on every route and audience: the top-up page, 200, its "try again" the site's root.
func (self *tlsChargeBinds) topUp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		tlsHttpAnswer(w, http.StatusMethodNotAllowed)
		return
	}
	self.serveTopUp(w, r, http.StatusOK, "/")
}

// The top-up page with status, its "try again" going to returnPath. It names no host and no visitor.
func (self *tlsChargeBinds) serveTopUp(w http.ResponseWriter, r *http.Request, status int, returnPath string) {
	header := w.Header()
	header.Set("Content-Type", "text/html; charset=utf-8")
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	// ur.io learns nothing of the site the visitor came from
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	page := strings.NewReplacer("{{top_up}}", html.EscapeString(tlsTopUpLinkUrl), "{{to}}", html.EscapeString(returnPath)).Replace(tlsTopUpPage)
	io.WriteString(w, page)
}

// The top-up page, for a visitor whose balance is empty and for one who refused to pay: a link to top the balance up,
// and one to try again. {{top_up}} is ur.io's top-up and {{to}} the escaped return path. Plain until the UI developer
// gives its copy and look (UI-REQUESTS.md).
const tlsTopUpPage = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Pay for your own data</title>
<style>
body { font-family: system-ui, sans-serif; max-width: 34rem; margin: 4rem auto; padding: 0 1rem; line-height: 1.5; }
</style>
</head>
<body>
<h1>This site asks its visitors to pay for their own data</h1>
<p>Your URnetwork data balance pays for what you load here. Right now it is empty, or you have not agreed to pay from it.</p>
<p><a href="{{top_up}}">Top up your data balance</a>, then <a href="{{to}}">try again</a>.</p>
</body>
</html>
`
